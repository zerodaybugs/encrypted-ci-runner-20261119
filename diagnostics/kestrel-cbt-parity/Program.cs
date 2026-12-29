using Microsoft.AspNetCore.Connections.Features;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Authentication.ExtendedProtection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

string output = args.Length == 1 ? args[0] : throw new ArgumentException("output path required");
using X509Certificate2 certificate = CreateCertificate("localhost");
var serverBindingTcs = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);

var builder = WebApplication.CreateBuilder(Array.Empty<string>());
builder.WebHost.ConfigureKestrel(options =>
    options.ListenLocalhost(8543, listen => listen.UseHttps(certificate)));
var app = builder.Build();
app.Use(async (context, next) =>
{
    var tls = context.Features.Get<ITlsConnectionFeature>();
    if (tls is not null && tls.TryGetChannelBindingBytes(ChannelBindingKind.Endpoint, out ReadOnlyMemory<byte> bytes))
    {
        serverBindingTcs.TrySetResult(bytes.ToArray());
    }
    else
    {
        serverBindingTcs.TrySetException(new InvalidOperationException("Server endpoint CBT unavailable."));
    }
    await next();
});
app.MapGet("/probe", () => Results.Text("OK"));
await app.StartAsync();

byte[]? clientBytes = null;
byte[]? serverBytes = null;
string responseText = string.Empty;
Exception? failure = null;
try
{
    using var tcp = new TcpClient();
    await tcp.ConnectAsync(IPAddress.Loopback, 8543);
    using var tls = new SslStream(tcp.GetStream(), false, (_, presented, _, _) =>
        presented is not null && string.Equals(new X509Certificate2(presented).Thumbprint, certificate.Thumbprint, StringComparison.OrdinalIgnoreCase));
    await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
    {
        TargetHost = "localhost",
        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
        CertificateRevocationCheckMode = X509RevocationMode.NoCheck
    });
    using ChannelBinding? binding = tls.TransportContext?.GetChannelBinding(ChannelBindingKind.Endpoint);
    clientBytes = CopyBinding(binding);
    byte[] request = Encoding.ASCII.GetBytes("GET /probe HTTP/1.1\r\nHost: localhost:8543\r\nConnection: close\r\n\r\n");
    await tls.WriteAsync(request);
    await tls.FlushAsync();
    using var memory = new MemoryStream();
    byte[] buffer = new byte[4096];
    while (true)
    {
        int read = await tls.ReadAsync(buffer);
        if (read == 0) break;
        await memory.WriteAsync(buffer.AsMemory(0, read));
    }
    responseText = Encoding.UTF8.GetString(memory.ToArray());
    serverBytes = await serverBindingTcs.Task.WaitAsync(TimeSpan.FromSeconds(10));
}
catch (Exception exception)
{
    failure = exception;
}
finally
{
    await app.StopAsync();
}

var result = new
{
    schema = "zdb.kestrel-cbt-parity/v1",
    runtime = Environment.Version.ToString(),
    os = Environment.OSVersion.ToString(),
    certificateThumbprint = certificate.Thumbprint,
    clientAvailable = clientBytes is not null,
    serverAvailable = serverBytes is not null,
    clientSize = clientBytes?.Length,
    serverSize = serverBytes?.Length,
    clientSha256 = Hash(clientBytes),
    serverSha256 = Hash(serverBytes),
    byteIdentical = clientBytes is not null && serverBytes is not null && clientBytes.AsSpan().SequenceEqual(serverBytes),
    clientHex = clientBytes is null ? null : Convert.ToHexString(clientBytes),
    serverHex = serverBytes is null ? null : Convert.ToHexString(serverBytes),
    httpOk = responseText.Contains("200 OK", StringComparison.Ordinal),
    error = failure is null ? null : new { type = failure.GetType().FullName, message = failure.Message, chain = Chain(failure) }
};
string json = JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true });
Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(output))!);
await File.WriteAllTextAsync(output, json);
Console.WriteLine(json);
return result.byteIdentical && result.httpOk ? 0 : 20;

static byte[]? CopyBinding(ChannelBinding? binding)
{
    if (binding is null || binding.IsInvalid || binding.IsClosed || binding.Size <= 0) return null;
    byte[] bytes = new byte[binding.Size];
    Marshal.Copy(binding.DangerousGetHandle(), bytes, 0, bytes.Length);
    return bytes;
}

static string? Hash(byte[]? bytes) => bytes is null ? null : Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

static string[] Chain(Exception exception)
{
    var result = new List<string>();
    for (Exception? current = exception; current is not null; current = current.InnerException)
        result.Add(current.GetType().FullName + ": " + current.Message);
    return result.ToArray();
}

static X509Certificate2 CreateCertificate(string dnsName)
{
    using RSA rsa = RSA.Create(2048);
    var request = new CertificateRequest("CN=" + dnsName, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
    request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
    var san = new SubjectAlternativeNameBuilder();
    san.AddDnsName(dnsName);
    request.CertificateExtensions.Add(san.Build());
    request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
    using X509Certificate2 temporary = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
    return X509CertificateLoader.LoadPkcs12(temporary.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable | X509KeyStorageFlags.EphemeralKeySet);
}
