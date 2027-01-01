using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication.ExtendedProtection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

record ResponseHeaders(HttpStatusCode StatusCode, Dictionary<string, string> Headers);
record Row(
    string Name,
    string AllowedSpn,
    string ClientSpn,
    string AllowedALabel,
    string ClientALabel,
    bool CollectionContains,
    string CredentialMode,
    bool ExpectedSuccess,
    string Type1Status,
    string Type3Status,
    int? FirstStatus,
    int? SecondStatus,
    bool ContextProduced,
    bool IdentityAuthenticated,
    string? IdentitySha256,
    int ProtectedMutation,
    bool ProtectedReceiptMatched,
    bool FreshChallengeOnReject,
    string? Failure,
    bool Pass);

static class Program
{
    static string ALabel(string spn) => new Uri("http://" + spn[(spn.IndexOf('/') + 1)..]).IdnHost;

    static NetworkCredential Credential(string mode)
    {
        string user = Environment.GetEnvironmentVariable("SPN_LAB_USER") ?? throw new InvalidOperationException("missing user");
        string password = Environment.GetEnvironmentVariable("SPN_LAB_PASSWORD") ?? throw new InvalidOperationException("missing password");
        string domain = Environment.GetEnvironmentVariable("SPN_LAB_DOMAIN") ?? throw new InvalidOperationException("missing domain");
        return mode switch
        {
            "valid" => new NetworkCredential(user, password, domain),
            "wrong-password" => new NetworkCredential(user, password + "WRONG", domain),
            _ => throw new ArgumentOutOfRangeException(nameof(mode)),
        };
    }

    static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    static byte[] Request(int port, string authorization, string row) => Encoding.ASCII.GetBytes(
        $"HEAD /protected?row={Uri.EscapeDataString(row)} HTTP/1.1\r\n" +
        $"Host: localhost:{port}\r\n" +
        "Connection: keep-alive\r\n" +
        $"Authorization: NTLM {authorization}\r\n" +
        "Content-Length: 0\r\n\r\n");

    static async Task SendAllAsync(Socket socket, byte[] data, CancellationToken cancellationToken)
    {
        int sent = 0;
        while (sent < data.Length)
        {
            int count = await socket.SendAsync(data.AsMemory(sent), SocketFlags.None, cancellationToken);
            if (count == 0) throw new IOException("socket closed while sending");
            sent += count;
        }
    }

    static async Task<ResponseHeaders> ReadHeadersAsync(Socket socket, CancellationToken cancellationToken)
    {
        var builder = new StringBuilder();
        byte[] buffer = new byte[2048];
        while (true)
        {
            int count = await socket.ReceiveAsync(buffer, SocketFlags.None, cancellationToken);
            if (count == 0) throw new IOException("socket closed before response headers");
            builder.Append(Encoding.ASCII.GetString(buffer, 0, count));
            string text = builder.ToString();
            int end = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            if (end < 0) continue;

            string[] lines = text[..end].Split("\r\n", StringSplitOptions.None);
            string[] status = lines[0].Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (status.Length < 2 || !int.TryParse(status[1], out int code))
                throw new InvalidDataException("invalid HTTP status line");

            var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (string line in lines.Skip(1))
            {
                int colon = line.IndexOf(':');
                if (colon > 0) headers[line[..colon].Trim()] = line[(colon + 1)..].Trim();
            }
            return new((HttpStatusCode)code, headers);
        }
    }

    static string? NtlmChallenge(ResponseHeaders response)
    {
        if (!response.Headers.TryGetValue("WWW-Authenticate", out string? value)) return null;
        foreach (string part in value.Split(','))
        {
            string item = part.Trim();
            if (item.StartsWith("NTLM ", StringComparison.OrdinalIgnoreCase)) return item[5..].Trim();
        }
        return null;
    }

    static async Task<Row> RunAsync(
        string name,
        string allowedSpn,
        string clientSpn,
        string credentialMode,
        bool expectedSuccess)
    {
        var names = new ServiceNameCollection(new[] { allowedSpn });
        bool contains = names.Contains(clientSpn);
        int port = FreePort();
        string prefix = $"http://localhost:{port}/";
        string type1Status = "NotRun";
        string type3Status = "NotRun";
        int? firstStatus = null;
        int? secondStatus = null;
        bool contextProduced = false;
        bool identityAuthenticated = false;
        string? identityHash = null;
        int mutation = 0;
        bool receiptMatched = false;
        bool freshChallenge = false;
        string? failure = null;
        byte[] canary = RandomNumberGenerator.GetBytes(48);
        string canaryHash = Convert.ToHexString(SHA256.HashData(canary)).ToLowerInvariant();

        using var listener = new HttpListener();
        listener.Prefixes.Add(prefix);
        listener.AuthenticationSchemes = AuthenticationSchemes.Ntlm;
        listener.UnsafeConnectionNtlmAuthentication = false;
        listener.ExtendedProtectionPolicy = new ExtendedProtectionPolicy(
            PolicyEnforcement.WhenSupported,
            ProtectionScenario.TransportSelected,
            names);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));

        try
        {
            listener.Start();
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp)
            {
                NoDelay = true,
                ReceiveTimeout = 20000,
                SendTimeout = 20000,
            };
            await socket.ConnectAsync(IPAddress.Loopback, port, timeout.Token);
            Task<HttpListenerContext> contextTask = listener.GetContextAsync();

            using var clientAuth = new NegotiateAuthentication(new NegotiateAuthenticationClientOptions
            {
                Package = "NTLM",
                Credential = Credential(credentialMode),
                TargetName = clientSpn,
            });

            byte[]? type1 = clientAuth.GetOutgoingBlob(ReadOnlySpan<byte>.Empty, out var type1Code);
            type1Status = type1Code.ToString();
            if (type1 is null || type1Code != NegotiateAuthenticationStatusCode.ContinueNeeded)
                throw new InvalidOperationException("NTLM Type 1 generation failed: " + type1Code);

            await SendAllAsync(socket, Request(port, Convert.ToBase64String(type1), name + "-leg1"), timeout.Token);
            ResponseHeaders firstResponse = await ReadHeadersAsync(socket, timeout.Token);
            firstStatus = (int)firstResponse.StatusCode;
            if (firstResponse.StatusCode != HttpStatusCode.Unauthorized)
                throw new InvalidOperationException("unexpected Type 1 response: " + firstResponse.StatusCode);
            if (contextTask.IsCompleted)
                throw new InvalidOperationException("protected context produced before authentication challenge");

            string? challenge = NtlmChallenge(firstResponse);
            if (string.IsNullOrEmpty(challenge)) throw new InvalidOperationException("missing NTLM Type 2 challenge");
            byte[] type2 = Convert.FromBase64String(challenge);
            byte[]? type3 = clientAuth.GetOutgoingBlob(type2, out var type3Code);
            type3Status = type3Code.ToString();
            if (type3 is null || type3Code != NegotiateAuthenticationStatusCode.Completed)
                throw new InvalidOperationException("NTLM Type 3 generation failed: " + type3Code);

            Task<ResponseHeaders> secondResponseTask = Task.Run(async () =>
            {
                await SendAllAsync(socket, Request(port, Convert.ToBase64String(type3), name + "-leg2"), timeout.Token);
                return await ReadHeadersAsync(socket, timeout.Token);
            }, timeout.Token);

            Task completed = await Task.WhenAny(contextTask, secondResponseTask).WaitAsync(timeout.Token);
            if (completed == contextTask)
            {
                HttpListenerContext context = await contextTask;
                contextProduced = true;
                identityAuthenticated = context.User?.Identity?.IsAuthenticated == true;
                if (context.User?.Identity?.Name is string identity)
                {
                    identityHash = Convert.ToHexString(
                        SHA256.HashData(Encoding.UTF8.GetBytes(identity))).ToLowerInvariant();
                }

                if (identityAuthenticated)
                {
                    mutation = 1;
                    context.Response.StatusCode = (int)HttpStatusCode.NoContent;
                    context.Response.Headers["X-Protected-Receipt"] = canaryHash;
                }
                else
                {
                    context.Response.StatusCode = (int)HttpStatusCode.Forbidden;
                }
                context.Response.ContentLength64 = 0;
                context.Response.Close();

                ResponseHeaders secondResponse = await secondResponseTask;
                secondStatus = (int)secondResponse.StatusCode;
                receiptMatched = secondResponse.Headers.TryGetValue("X-Protected-Receipt", out string? receipt) &&
                                 string.Equals(receipt, canaryHash, StringComparison.Ordinal);
            }
            else
            {
                ResponseHeaders secondResponse = await secondResponseTask;
                secondStatus = (int)secondResponse.StatusCode;
                freshChallenge = secondResponse.StatusCode == HttpStatusCode.Unauthorized &&
                                 secondResponse.Headers.TryGetValue("WWW-Authenticate", out string? header) &&
                                 header.Contains("NTLM", StringComparison.OrdinalIgnoreCase);
            }
        }
        catch (Exception ex)
        {
            failure = ex.GetType().FullName + ": " + ex.Message;
        }
        finally
        {
            try { listener.Stop(); } catch { }
        }

        bool success = contextProduced && identityAuthenticated &&
                       secondStatus == (int)HttpStatusCode.NoContent &&
                       mutation == 1 && receiptMatched;
        bool failClosed = !contextProduced &&
                          secondStatus == (int)HttpStatusCode.Unauthorized &&
                          mutation == 0 && !receiptMatched && freshChallenge;
        bool pass = expectedSuccess ? success : failClosed;

        return new(
            name,
            allowedSpn,
            clientSpn,
            ALabel(allowedSpn),
            ALabel(clientSpn),
            contains,
            credentialMode,
            expectedSuccess,
            type1Status,
            type3Status,
            firstStatus,
            secondStatus,
            contextProduced,
            identityAuthenticated,
            identityHash,
            mutation,
            receiptMatched,
            freshChallenge,
            failure,
            pass);
    }

    static async Task<int> Main(string[] args)
    {
        const string A = "HTTP/xn--mxa0b.test";
        const string B = "HTTP/xn--mxa8a.test";
        bool expectCollision = bool.Parse(Environment.GetEnvironmentVariable("SPN_EXPECT_COLLISION") ?? "true");
        string variant = Environment.GetEnvironmentVariable("SPN_VARIANT") ?? "unknown";

        Row[] rows =
        [
            await RunAsync("same_a_label", A, A, "valid", true),
            await RunAsync("distinct_a_to_b", A, B, "valid", expectCollision),
            await RunAsync("distinct_b_to_a", B, A, "valid", expectCollision),
            await RunAsync("unrelated_host", A, "HTTP/unrelated.test", "valid", false),
            await RunAsync("different_service_prefix", A, "HOST/xn--mxa0b.test", "valid", false),
            await RunAsync("wrong_password_same_spn", A, A, "wrong-password", false),
        ];

        string securityAssembly = typeof(NegotiateAuthentication).Assembly.Location;
        string listenerAssembly = typeof(HttpListener).Assembly.Location;
        Row[] collisionRows = rows.Where(x => x.Name.StartsWith("distinct_", StringComparison.Ordinal)).ToArray();
        Row[] negativeRows = rows.Where(x => !x.ExpectedSuccess).ToArray();

        var result = new
        {
            schema = "zdb.spn-idna-final/v1",
            capturedUtc = DateTimeOffset.UtcNow,
            variant,
            expectCollision,
            os = RuntimeInformation.OSDescription,
            framework = RuntimeInformation.FrameworkDescription,
            runtime = Environment.Version.ToString(),
            authenticationScheme = "NTLM",
            policyEnforcement = "WhenSupported",
            protectionScenario = "TransportSelected",
            extendedProtectionSupported = ExtendedProtectionPolicy.OSSupportsExtendedProtection,
            systemNetSecurityAssembly = securityAssembly,
            systemNetSecurityAssemblySha256 = Convert.ToHexString(
                SHA256.HashData(File.ReadAllBytes(securityAssembly))).ToLowerInvariant(),
            httpListenerAssembly = listenerAssembly,
            httpListenerAssemblySha256 = Convert.ToHexString(
                SHA256.HashData(File.ReadAllBytes(listenerAssembly))).ToLowerInvariant(),
            rows,
            positiveControl = rows.Single(x => x.Name == "same_a_label").Pass,
            collisionResultMatchesExpectation = collisionRows.All(x => x.Pass),
            collisionProtectedTerminal = expectCollision
                ? collisionRows.All(x => x.ProtectedMutation == 1 && x.ProtectedReceiptMatched)
                : collisionRows.All(x => x.ProtectedMutation == 0 && !x.ProtectedReceiptMatched),
            negativeControlsFailClosed = negativeRows.All(x => x.Pass && x.ProtectedMutation == 0 && !x.ProtectedReceiptMatched),
            pass = rows.All(x => x.Pass),
        };

        string output = args.Length == 2 && args[0] == "--output" ? args[1] : "result.json";
        string json = JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(output, json);
        Console.WriteLine(json);
        return result.pass ? 0 : 7;
    }
}
