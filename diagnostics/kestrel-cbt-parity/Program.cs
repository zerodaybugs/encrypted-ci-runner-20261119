using Microsoft.AspNetCore.Http.Features;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Runtime.InteropServices;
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
app.MapPost("/probe", async (HttpContext context) =>
{
    using var reader = new StreamReader(context.Request.Body, Encoding.UTF8);
    string body = await reader.ReadToEndAsync();
    return Results.Text("OK:" + body);
});
await app.StartAsync();

byte[]? clientBytes = null;
byte[]? serverBytes = null;
string responseText = string.Empty;
Exception? failure = null;
try
{
    using var handler = new SocketsHttpHandler
    {
        UseProxy = false,
        SslOptions = new SslClientAuthenticationOptions
        {
            TargetHost = "localhost",
            RemoteCertificateValidationCallback = (_, presented, _, _) =>
                presented is not null && string.Equals(new X509Certificate2(presented).Thumbprint, certificate.Thumbprint, StringComparison.OrdinalIgnoreCase)
        }
    };
    using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };
    using var content = new ProbeContent(bytes => clientBytes = bytes);
    using HttpResponseMessage response = await client.PostAsync("https://localhost:8543/probe", content);
    responseText = await response.Content.ReadAsStringAsync();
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
    schema = "zdb.kestrel-cbt-parity/v2",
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
    httpOk = responseText == "OK:probe",
    responseText,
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

sealed class ProbeContent : HttpContent
{
    private readonly Action<byte[]?> _capture;

    public ProbeContent(Action<byte[]?> capture)
    {
        _capture = capture;
        Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("text/plain");
    }

    protected override bool TryComputeLength(out long length)
    {
        length = 5;
        return true;
    }

    protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
    {
        using ChannelBinding? binding = context?.GetChannelBinding(ChannelBindingKind.Endpoint);
        _capture(CopyBindingLocal(binding));
        await stream.WriteAsync(Encoding.ASCII.GetBytes("probe"));
    }

    private static byte[]? CopyBindingLocal(ChannelBinding? binding)
    {
        if (binding is null || binding.IsInvalid || binding.IsClosed || binding.Size <= 0) return null;
        byte[] bytes = new byte[binding.Size];
        Marshal.Copy(binding.DangerousGetHandle(), bytes, 0, bytes.Length);
        return bytes;
    }
}
