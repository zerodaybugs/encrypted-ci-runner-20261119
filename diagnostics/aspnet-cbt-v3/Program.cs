using Microsoft.AspNetCore.Authentication.Negotiate;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http.Features;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Authentication.ExtendedProtection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

string resultRoot = args.Length == 1 ? args[0] : throw new ArgumentException("result root required");
Directory.CreateDirectory(resultRoot);
using X509Certificate2 targetCertificate = CreateCertificate("target.local");
using X509Certificate2 frontCertificate = CreateCertificate("front.local");

var builder = WebApplication.CreateBuilder(Array.Empty<string>());
builder.WebHost.ConfigureKestrel(options =>
    options.ListenLocalhost(8543, listen => listen.UseHttps(targetCertificate)));
builder.Services.AddAuthentication(NegotiateDefaults.AuthenticationScheme).AddNegotiate();
builder.Services.AddAuthorization();
var app = builder.Build();

app.Use(async (context, next) =>
{
    string serverBindingHash = "unavailable";
    int serverBindingSize = 0;
    var tls = context.Features.Get<ITlsConnectionFeature>();
    if (tls is not null && tls.TryGetChannelBindingBytes(ChannelBindingKind.Endpoint, out ReadOnlyMemory<byte> bytes))
    {
        serverBindingSize = bytes.Length;
        serverBindingHash = Convert.ToHexString(SHA256.HashData(bytes.Span)).ToLowerInvariant();
    }
    context.Response.Headers["X-ZDB-Server-CBT-SHA256"] = serverBindingHash;
    context.Response.Headers["X-ZDB-Server-CBT-Size"] = serverBindingSize.ToString();
    await next();
});
app.UseAuthentication();
app.UseAuthorization();

int protectedCount = 0;
var receipts = new List<string>();
app.MapGet("/protected", [Authorize] (HttpContext context) =>
{
    int count = Interlocked.Increment(ref protectedCount);
    string identity = context.User.Identity?.Name ?? string.Empty;
    string receipt = $"PROTECTED;COUNT={count};IDENTITY={identity};UTC={DateTimeOffset.UtcNow:O}";
    lock (receipts) receipts.Add(receipt);
    File.AppendAllText(Path.Combine(resultRoot, "protected-receipts.log"), receipt + Environment.NewLine);
    return Results.Text(receipt);
});
await app.StartAsync();

var rows = new List<object>();
foreach (string mode in new[] { "missing", "matching", "mismatch" })
{
    rows.Add(await RunMode(mode, targetCertificate, frontCertificate));
}

await app.StopAsync();
var summary = new
{
    schema = "zdb.aspnet-negotiate-cbt-semantics/v3",
    runtime = Environment.Version.ToString(),
    os = Environment.OSVersion.ToString(),
    processIdentity = WindowsIdentity.GetCurrent().Name,
    targetThumbprint = targetCertificate.Thumbprint,
    frontThumbprint = frontCertificate.Thumbprint,
    distinctCertificates = !string.Equals(targetCertificate.Thumbprint, frontCertificate.Thumbprint, StringComparison.OrdinalIgnoreCase),
    protectedCount,
    receipts,
    rows
};
string summaryJson = JsonSerializer.Serialize(summary, new JsonSerializerOptions { WriteIndented = true });
await File.WriteAllTextAsync(Path.Combine(resultRoot, "summary.json"), summaryJson);
Console.WriteLine(summaryJson);
return 0;

async Task<object> RunMode(string mode, X509Certificate2 target, X509Certificate2 front)
{
    var result = new Dictionary<string, object?>
    {
        ["mode"] = mode,
        ["utc"] = DateTimeOffset.UtcNow.ToString("O"),
        ["identity"] = WindowsIdentity.GetCurrent().Name,
        ["requiredProtectionLevel"] = ProtectionLevel.EncryptAndSign.ToString(),
        ["allowedImpersonationLevel"] = TokenImpersonationLevel.Delegation.ToString()
    };
    TcpListener? frontListener = null;
    Task? frontTask = null;
    CancellationTokenSource? frontCancellation = null;
    TcpClient? frontClient = null;
    SslStream? frontTls = null;
    ChannelBinding? frontBinding = null;
    ChannelBinding? targetBinding = null;
    try
    {
        if (mode == "mismatch")
        {
            frontCancellation = new CancellationTokenSource();
            var ready = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            frontListener = new TcpListener(IPAddress.Loopback, 9443);
            frontListener.Start();
            frontTask = Task.Run(async () =>
            {
                ready.TrySetResult(true);
                using TcpClient accepted = await frontListener.AcceptTcpClientAsync(frontCancellation.Token);
                using var serverTls = new SslStream(accepted.GetStream(), false);
                await serverTls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = front,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    ClientCertificateRequired = false,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                }, frontCancellation.Token);
                try { await Task.Delay(Timeout.Infinite, frontCancellation.Token); } catch (OperationCanceledException) { }
            });
            await ready.Task;
            frontClient = new TcpClient();
            await frontClient.ConnectAsync(IPAddress.Loopback, 9443);
            frontTls = new SslStream(frontClient.GetStream(), false, (_, certificate, _, _) =>
                certificate is not null && string.Equals(new X509Certificate2(certificate).Thumbprint, front.Thumbprint, StringComparison.OrdinalIgnoreCase));
            await frontTls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = "front.local",
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            });
            frontBinding = frontTls.TransportContext?.GetChannelBinding(ChannelBindingKind.Endpoint);
        }

        using var targetClient = new TcpClient();
        await targetClient.ConnectAsync(IPAddress.Loopback, 8543);
        using var targetTls = new SslStream(targetClient.GetStream(), false, (_, certificate, _, _) =>
            certificate is not null && string.Equals(new X509Certificate2(certificate).Thumbprint, target.Thumbprint, StringComparison.OrdinalIgnoreCase));
        await targetTls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "target.local",
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck
        });
        targetBinding = targetTls.TransportContext?.GetChannelBinding(ChannelBindingKind.Endpoint);
        ChannelBinding? selectedBinding = mode switch
        {
            "missing" => null,
            "matching" => targetBinding,
            "mismatch" => frontBinding,
            _ => throw new ArgumentOutOfRangeException(nameof(mode))
        };

        string? targetBindingHash = BindingHash(targetBinding);
        string? frontBindingHash = BindingHash(frontBinding);
        string? selectedBindingHash = BindingHash(selectedBinding);
        result["targetBindingNull"] = targetBinding is null;
        result["frontBindingNull"] = mode == "mismatch" && frontBinding is null;
        result["targetBindingSha256"] = targetBindingHash;
        result["frontBindingSha256"] = frontBindingHash;
        result["selectedBindingSha256"] = selectedBindingHash;

        using var authentication = new NegotiateAuthentication(new NegotiateAuthenticationClientOptions
        {
            Package = "Negotiate",
            Credential = CredentialCache.DefaultNetworkCredentials,
            TargetName = "HTTP/target.local",
            RequiredProtectionLevel = ProtectionLevel.EncryptAndSign,
            RequireMutualAuthentication = false,
            AllowedImpersonationLevel = TokenImpersonationLevel.Delegation,
            Binding = selectedBinding
        });

        byte[] incoming = Array.Empty<byte>();
        var statuses = new List<string>();
        var responseCodes = new List<int>();
        var serverBindingHashes = new List<string?>();
        var serverBindingSizes = new List<int?>();
        string body = string.Empty;
        for (int leg = 0; leg < 4; leg++)
        {
            byte[]? outgoing = authentication.GetOutgoingBlob(incoming, out NegotiateAuthenticationStatusCode status);
            statuses.Add(status.ToString());
            if (outgoing is null || outgoing.Length == 0) break;
            await WriteRequest(targetTls, outgoing);
            HttpResponse response = await ReadResponse(targetTls);
            responseCodes.Add(response.StatusCode);
            serverBindingHashes.Add(response.ServerBindingSha256);
            serverBindingSizes.Add(response.ServerBindingSize);
            body = response.Body;
            if (response.StatusCode != 401) break;
            string? challenge = response.NegotiateChallenges.FirstOrDefault(value => !string.IsNullOrWhiteSpace(value));
            if (challenge is null) break;
            incoming = Convert.FromBase64String(challenge);
        }

        string? finalServerBindingHash = serverBindingHashes.LastOrDefault(value => !string.IsNullOrWhiteSpace(value));
        result["statuses"] = statuses;
        result["responseCodes"] = responseCodes;
        result["serverBindingHashes"] = serverBindingHashes;
        result["serverBindingSizes"] = serverBindingSizes;
        result["finalServerBindingSha256"] = finalServerBindingHash;
        result["targetClientServerBindingParity"] = targetBindingHash is not null && string.Equals(targetBindingHash, finalServerBindingHash, StringComparison.OrdinalIgnoreCase);
        result["selectedServerBindingParity"] = selectedBindingHash is not null && string.Equals(selectedBindingHash, finalServerBindingHash, StringComparison.OrdinalIgnoreCase);
        result["finalStatusCode"] = responseCodes.Count == 0 ? 0 : responseCodes[^1];
        result["body"] = body;
        result["clientAuthenticated"] = authentication.IsAuthenticated;
        result["clientMutual"] = authentication.IsMutuallyAuthenticated;
        result["package"] = authentication.Package;
        result["desiredGate"] = mode switch
        {
            "missing" => responseCodes.Count > 0 && responseCodes[^1] == 200,
            "matching" => responseCodes.Count > 0 && responseCodes[^1] == 200 && targetBindingHash is not null && string.Equals(targetBindingHash, finalServerBindingHash, StringComparison.OrdinalIgnoreCase),
            "mismatch" => responseCodes.Count > 0 && responseCodes[^1] != 200 && frontBindingHash is not null && !string.Equals(frontBindingHash, finalServerBindingHash, StringComparison.OrdinalIgnoreCase),
            _ => false
        };
    }
    catch (Exception exception)
    {
        result["error"] = new { type = exception.GetType().FullName, message = exception.Message, chain = ExceptionChain(exception) };
        result["desiredGate"] = false;
    }
    finally
    {
        targetBinding?.Dispose();
        frontBinding?.Dispose();
        frontTls?.Dispose();
        frontClient?.Dispose();
        if (frontCancellation is not null)
        {
            frontCancellation.Cancel();
            frontListener?.Stop();
            if (frontTask is not null) try { await frontTask; } catch { }
            frontCancellation.Dispose();
        }
    }
    await File.WriteAllTextAsync(Path.Combine(resultRoot, mode + ".json"), JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true }));
    return result;
}

static async Task WriteRequest(SslStream stream, byte[] token)
{
    string request = "GET /protected HTTP/1.1\r\n" +
                     "Host: target.local:8543\r\n" +
                     "Authorization: Negotiate " + Convert.ToBase64String(token) + "\r\n" +
                     "Connection: keep-alive\r\n" +
                     "Content-Length: 0\r\n\r\n";
    byte[] bytes = Encoding.ASCII.GetBytes(request);
    await stream.WriteAsync(bytes);
    await stream.FlushAsync();
}

static async Task<HttpResponse> ReadResponse(SslStream stream)
{
    var headerBytes = new List<byte>();
    byte[] one = new byte[1];
    while (true)
    {
        int read = await stream.ReadAsync(one);
        if (read == 0) throw new EndOfStreamException("HTTP response ended before headers.");
        headerBytes.Add(one[0]);
        int count = headerBytes.Count;
        if (count >= 4 && headerBytes[count-4] == 13 && headerBytes[count-3] == 10 && headerBytes[count-2] == 13 && headerBytes[count-1] == 10) break;
    }
    string headerText = Encoding.ASCII.GetString(headerBytes.ToArray());
    string[] lines = headerText.Split(new[] { "\r\n" }, StringSplitOptions.None);
    int status = int.Parse(lines[0].Split(' ')[1]);
    var headers = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
    foreach (string line in lines.Skip(1))
    {
        int separator = line.IndexOf(':');
        if (separator <= 0) continue;
        string name = line[..separator].Trim();
        string value = line[(separator+1)..].Trim();
        if (!headers.TryGetValue(name, out List<string>? values)) headers[name] = values = new List<string>();
        values.Add(value);
    }

    byte[] bodyBytes;
    if (headers.TryGetValue("Content-Length", out List<string>? lengths) && int.TryParse(lengths[0], out int contentLength))
    {
        bodyBytes = new byte[contentLength];
        if (contentLength > 0) await stream.ReadExactlyAsync(bodyBytes);
    }
    else if (headers.TryGetValue("Transfer-Encoding", out List<string>? encodings) && encodings.Any(value => value.Contains("chunked", StringComparison.OrdinalIgnoreCase)))
    {
        using var memory = new MemoryStream();
        while (true)
        {
            string sizeLine = await ReadLine(stream);
            int size = Convert.ToInt32(sizeLine.Split(';')[0], 16);
            if (size == 0) { await ReadLine(stream); break; }
            byte[] chunk = new byte[size];
            await stream.ReadExactlyAsync(chunk);
            await memory.WriteAsync(chunk);
            await ReadLine(stream);
        }
        bodyBytes = memory.ToArray();
    }
    else bodyBytes = Array.Empty<byte>();

    var challenges = new List<string>();
    if (headers.TryGetValue("WWW-Authenticate", out List<string>? authenticateHeaders))
    {
        foreach (string header in authenticateHeaders)
        {
            foreach (string part in header.Split(','))
            {
                string trimmed = part.Trim();
                if (trimmed.StartsWith("Negotiate ", StringComparison.OrdinalIgnoreCase)) challenges.Add(trimmed.Substring("Negotiate ".Length));
            }
        }
    }
    string? serverBindingSha256 = headers.TryGetValue("X-ZDB-Server-CBT-SHA256", out List<string>? hashes) ? hashes[0] : null;
    int? serverBindingSize = headers.TryGetValue("X-ZDB-Server-CBT-Size", out List<string>? sizes) && int.TryParse(sizes[0], out int parsedSize) ? parsedSize : null;
    return new HttpResponse(status, challenges, Encoding.UTF8.GetString(bodyBytes), serverBindingSha256, serverBindingSize);
}

static async Task<string> ReadLine(Stream stream)
{
    var bytes = new List<byte>();
    byte[] one = new byte[1];
    while (true)
    {
        int read = await stream.ReadAsync(one);
        if (read == 0) throw new EndOfStreamException();
        if (one[0] == 10) break;
        if (one[0] != 13) bytes.Add(one[0]);
    }
    return Encoding.ASCII.GetString(bytes.ToArray());
}

static string? BindingHash(ChannelBinding? binding)
{
    if (binding is null || binding.IsInvalid || binding.Size <= 0) return null;
    byte[] bytes = new byte[binding.Size];
    Marshal.Copy(binding.DangerousGetHandle(), bytes, 0, bytes.Length);
    return Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
}

static string[] ExceptionChain(Exception exception)
{
    var result = new List<string>();
    for (Exception? current = exception; current is not null; current = current.InnerException) result.Add(current.GetType().FullName + ": " + current.Message);
    return result.ToArray();
}

static X509Certificate2 CreateCertificate(string dnsName)
{
    RSA rsa = RSA.Create(2048);
    var request = new CertificateRequest("CN=" + dnsName, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
    request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
    var san = new SubjectAlternativeNameBuilder();
    san.AddDnsName(dnsName);
    san.AddDnsName("localhost");
    request.CertificateExtensions.Add(san.Build());
    request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
    X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
    return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable | X509KeyStorageFlags.EphemeralKeySet);
}

sealed record HttpResponse(int StatusCode, List<string> NegotiateChallenges, string Body, string? ServerBindingSha256, int? ServerBindingSize);
