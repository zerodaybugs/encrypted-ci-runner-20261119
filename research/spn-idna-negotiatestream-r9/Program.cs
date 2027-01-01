using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication.ExtendedProtection;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

record Row(
    string Name,
    string AllowedSpn,
    string ClientSpn,
    string AllowedALabel,
    string ClientALabel,
    bool CollectionContains,
    bool ExpectedSuccess,
    bool ClientAuthenticated,
    bool ServerAuthenticated,
    bool ClientEncrypted,
    bool ServerEncrypted,
    string? ClientException,
    string? ServerException,
    string? RemoteIdentitySha256,
    int ProtectedMutation,
    bool SecretReceiptMatched,
    bool Pass);

static class Program
{
    static string ALabel(string spn) => new Uri("http://" + spn[(spn.IndexOf('/') + 1)..]).IdnHost;

    static async Task WriteFrameAsync(Stream stream, byte[] data, CancellationToken cancellationToken)
    {
        byte[] length = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(length, data.Length);
        await stream.WriteAsync(length, cancellationToken);
        await stream.WriteAsync(data, cancellationToken);
        await stream.FlushAsync(cancellationToken);
    }

    static async Task<byte[]> ReadFrameAsync(Stream stream, CancellationToken cancellationToken)
    {
        byte[] length = new byte[4];
        await stream.ReadExactlyAsync(length, cancellationToken);
        int count = BinaryPrimitives.ReadInt32BigEndian(length);
        if (count is < 0 or > 65536) throw new InvalidDataException("invalid frame length");
        byte[] data = new byte[count];
        await stream.ReadExactlyAsync(data, cancellationToken);
        return data;
    }

    static async Task<Row> RunAsync(string name, string allowedSpn, string clientSpn, bool expectedSuccess)
    {
        var serviceNames = new ServiceNameCollection(new[] { allowedSpn });
        bool contains = serviceNames.Contains(clientSpn);
        string? clientException = null;
        string? serverException = null;
        bool clientAuthenticated = false;
        bool serverAuthenticated = false;
        bool clientEncrypted = false;
        bool serverEncrypted = false;
        string? identityHash = null;
        int mutation = 0;
        bool secretReceiptMatched = false;

        byte[] nonce = RandomNumberGenerator.GetBytes(32);
        byte[] serverSecret = RandomNumberGenerator.GetBytes(48);
        byte[] expectedSecretHash = SHA256.HashData(serverSecret);

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        TcpClient? clientTcp = null;
        TcpClient? serverTcp = null;
        NegotiateStream? clientStream = null;
        NegotiateStream? serverStream = null;

        try
        {
            Task<TcpClient> acceptTask = listener.AcceptTcpClientAsync(timeout.Token).AsTask();
            clientTcp = new TcpClient(AddressFamily.InterNetwork);
            await clientTcp.ConnectAsync(IPAddress.Loopback, port, timeout.Token);
            serverTcp = await acceptTask;

            clientStream = new NegotiateStream(clientTcp.GetStream(), leaveInnerStreamOpen: false);
            serverStream = new NegotiateStream(serverTcp.GetStream(), leaveInnerStreamOpen: false);

            var policy = new ExtendedProtectionPolicy(
                PolicyEnforcement.Always,
                ProtectionScenario.TransportSelected,
                serviceNames);

            Task clientAuth = clientStream.AuthenticateAsClientAsync(
                CredentialCache.DefaultNetworkCredentials,
                clientSpn,
                ProtectionLevel.EncryptAndSign,
                TokenImpersonationLevel.Identification);

            Task serverAuth = serverStream.AuthenticateAsServerAsync(
                (NetworkCredential)CredentialCache.DefaultCredentials,
                policy,
                ProtectionLevel.EncryptAndSign,
                TokenImpersonationLevel.Identification);

            try
            {
                await Task.WhenAll(clientAuth, serverAuth).WaitAsync(timeout.Token);
            }
            catch
            {
                if (clientAuth.IsFaulted)
                    clientException = clientAuth.Exception?.GetBaseException().GetType().FullName + ": " + clientAuth.Exception?.GetBaseException().Message;
                if (serverAuth.IsFaulted)
                    serverException = serverAuth.Exception?.GetBaseException().GetType().FullName + ": " + serverAuth.Exception?.GetBaseException().Message;
                if (clientException is null && clientAuth.IsCanceled) clientException = "Canceled";
                if (serverException is null && serverAuth.IsCanceled) serverException = "Canceled";
                if (clientException is null && serverException is null) throw;
            }

            clientAuthenticated = clientStream.IsAuthenticated;
            serverAuthenticated = serverStream.IsAuthenticated;
            clientEncrypted = clientStream.IsEncrypted;
            serverEncrypted = serverStream.IsEncrypted;

            bool authenticated = clientAuthenticated && serverAuthenticated;
            if (authenticated)
            {
                string remoteName = serverStream.RemoteIdentity.Name ?? string.Empty;
                identityHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(remoteName))).ToLowerInvariant();

                Task<byte[]> receiveNonce = ReadFrameAsync(serverStream, timeout.Token);
                await WriteFrameAsync(clientStream, nonce, timeout.Token);
                byte[] receivedNonce = await receiveNonce;
                if (!CryptographicOperations.FixedTimeEquals(nonce, receivedNonce))
                    throw new InvalidDataException("protected nonce mismatch");

                mutation = 1;
                Task<byte[]> receiveSecret = ReadFrameAsync(clientStream, timeout.Token);
                await WriteFrameAsync(serverStream, serverSecret, timeout.Token);
                byte[] receivedSecret = await receiveSecret;
                secretReceiptMatched = CryptographicOperations.FixedTimeEquals(expectedSecretHash, SHA256.HashData(receivedSecret));
            }
        }
        catch (Exception ex)
        {
            string text = ex.GetType().FullName + ": " + ex.Message;
            clientException ??= text;
            serverException ??= text;
        }
        finally
        {
            try { clientStream?.Dispose(); } catch { }
            try { serverStream?.Dispose(); } catch { }
            try { clientTcp?.Dispose(); } catch { }
            try { serverTcp?.Dispose(); } catch { }
            listener.Stop();
        }

        bool actualSuccess = clientAuthenticated && serverAuthenticated && clientEncrypted && serverEncrypted && mutation == 1 && secretReceiptMatched;
        bool failClosed = !actualSuccess && mutation == 0 && !secretReceiptMatched;
        bool pass = expectedSuccess ? actualSuccess : failClosed;

        return new Row(
            name,
            allowedSpn,
            clientSpn,
            ALabel(allowedSpn),
            ALabel(clientSpn),
            contains,
            expectedSuccess,
            clientAuthenticated,
            serverAuthenticated,
            clientEncrypted,
            serverEncrypted,
            clientException,
            serverException,
            identityHash,
            mutation,
            secretReceiptMatched,
            pass);
    }

    static async Task<int> Main(string[] args)
    {
        const string A = "HTTP/xn--mxa0b.test";
        const string B = "HTTP/xn--mxa8a.test";

        Row[] rows =
        [
            await RunAsync("same_a_label", A, A, true),
            await RunAsync("equivalent_unicode_alabel", A, "HTTP/ασ.test", true),
            await RunAsync("distinct_alabel_collision", A, B, true),
            await RunAsync("distinct_unicode_collision", "HTTP/ασ.test", "HTTP/ας.test", true),
            await RunAsync("reverse_distinct_alabel_collision", B, A, true),
            await RunAsync("unrelated_host", A, "HTTP/unrelated.test", false),
            await RunAsync("different_service_prefix", A, "HOST/xn--mxa0b.test", false),
        ];

        string assemblyPath = typeof(NegotiateStream).Assembly.Location;
        var collisionRows = rows.Where(x => x.Name.Contains("collision", StringComparison.Ordinal)).ToArray();
        var negativeRows = rows.Where(x => !x.ExpectedSuccess).ToArray();
        var result = new
        {
            schema = "zdb.spn-idna-negotiatestream/v9",
            capturedUtc = DateTimeOffset.UtcNow,
            os = RuntimeInformation.OSDescription,
            framework = RuntimeInformation.FrameworkDescription,
            runtime = Environment.Version.ToString(),
            systemNetSecurityAssemblySha256 = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(assemblyPath))).ToLowerInvariant(),
            extendedProtectionSupported = ExtendedProtectionPolicy.OSSupportsExtendedProtection,
            policyEnforcement = "Always",
            protectionScenario = "TransportSelected",
            protectionLevel = "EncryptAndSign",
            rows,
            positiveControl = rows.First(x => x.Name == "same_a_label").Pass,
            equivalentControl = rows.First(x => x.Name == "equivalent_unicode_alabel").Pass,
            collisionProtectedTerminal = collisionRows.All(x => x.Pass && x.ProtectedMutation == 1 && x.SecretReceiptMatched),
            negativeControlsFailClosed = negativeRows.All(x => x.Pass && x.ProtectedMutation == 0 && !x.SecretReceiptMatched),
            pass = rows.All(x => x.Pass),
        };

        string output = args.Length == 2 && args[0] == "--output" ? args[1] : "result.json";
        string json = JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(output, json);
        Console.WriteLine(json);
        return result.pass ? 0 : 7;
    }
}
