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

using RSA rsa = RSA.Create(2048);
var request = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, false));
var san = new SubjectAlternativeNameBuilder();
san.AddDnsName("localhost");
request.CertificateExtensions.Add(san.Build());
using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));

var listener = new TcpListener(IPAddress.Loopback, 9444);
listener.Start();
var serverTask = Task.Run(async () =>
{
    using TcpClient accepted = await listener.AcceptTcpClientAsync();
    await using var tls = new SslStream(accepted.GetStream(), leaveInnerStreamOpen: false);
    await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
    {
        ServerCertificate = certificate,
        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
    });

    var received = new List<byte>();
    byte[] buffer = new byte[4096];
    int headerEnd = -1;
    while (headerEnd < 0)
    {
        int read = await tls.ReadAsync(buffer);
        if (read == 0) throw new EndOfStreamException("HTTP headers ended early.");
        received.AddRange(buffer.AsSpan(0, read).ToArray());
        headerEnd = FindHeaderEnd(received);
    }

    string headers = Encoding.ASCII.GetString(received.Take(headerEnd).ToArray());
    int contentLength = headers.Split("\r\n", StringSplitOptions.RemoveEmptyEntries)
        .Where(line => line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
        .Select(line => int.Parse(line.Split(':', 2)[1].Trim()))
        .Single();
    int bodyOffset = headerEnd + 4;
    while (received.Count - bodyOffset < contentLength)
    {
        int read = await tls.ReadAsync(buffer);
        if (read == 0) throw new EndOfStreamException("HTTP body ended early.");
        received.AddRange(buffer.AsSpan(0, read).ToArray());
    }

    string body = Encoding.UTF8.GetString(received.Skip(bodyOffset).Take(contentLength).ToArray());
    byte[] responseBody = Encoding.UTF8.GetBytes("ok:" + body);
    byte[] responseHeaders = Encoding.ASCII.GetBytes(
        $"HTTP/1.1 200 OK\r\nContent-Length: {responseBody.Length}\r\nConnection: close\r\n\r\n");
    await tls.WriteAsync(responseHeaders);
    await tls.WriteAsync(responseBody);
    await tls.FlushAsync();
    return body;
});

using var handler = new SocketsHttpHandler
{
    UseProxy = false,
    SslOptions = new SslClientAuthenticationOptions
    {
        RemoteCertificateValidationCallback = (_, _, _, _) => true
    }
};
using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(20) };
using var content = new ProbeContent();
using var response = await client.PostAsync("https://localhost:9444/", content);
string responseBodyText = await response.Content.ReadAsStringAsync();
string receivedBody = await serverTask.WaitAsync(TimeSpan.FromSeconds(20));
listener.Stop();

var result = new
{
    schema = "zdb.generic.httpcontent-transportcontext/v2",
    runtime = Environment.Version.ToString(),
    os = Environment.OSVersion.ToString(),
    status = (int)response.StatusCode,
    responseBody = responseBodyText,
    receivedBody,
    content.SerializeCalled,
    content.TransportContextNull,
    content.ChannelBindingNull,
    content.ChannelBindingSize,
    content.ChannelBindingSha256,
    pass = content.SerializeCalled && !content.TransportContextNull && !content.ChannelBindingNull && content.ChannelBindingSize > 0
};
string json = JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true });
Console.WriteLine(json);
await File.WriteAllTextAsync($"probe-result-{Environment.Version.Major}.json", json);

static int FindHeaderEnd(List<byte> bytes)
{
    for (int i = 0; i <= bytes.Count - 4; i++)
    {
        if (bytes[i] == 13 && bytes[i + 1] == 10 && bytes[i + 2] == 13 && bytes[i + 3] == 10)
            return i;
    }
    return -1;
}

sealed class ProbeContent : HttpContent
{
    public bool SerializeCalled { get; private set; }
    public bool TransportContextNull { get; private set; }
    public bool ChannelBindingNull { get; private set; }
    public int ChannelBindingSize { get; private set; }
    public string? ChannelBindingSha256 { get; private set; }

    protected override bool TryComputeLength(out long length) { length = 5; return true; }

    protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
    {
        SerializeCalled = true;
        TransportContextNull = context is null;
        using ChannelBinding? binding = context?.GetChannelBinding(ChannelBindingKind.Endpoint);
        ChannelBindingNull = binding is null;
        if (binding is not null)
        {
            ChannelBindingSize = binding.Size;
            byte[] bytes = new byte[binding.Size];
            Marshal.Copy(binding.DangerousGetHandle(), bytes, 0, bytes.Length);
            ChannelBindingSha256 = Convert.ToHexString(SHA256.HashData(bytes));
        }
        await stream.WriteAsync(Encoding.ASCII.GetBytes("probe"));
    }
}
