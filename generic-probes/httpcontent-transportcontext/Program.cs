using System.Net;
using System.Runtime.InteropServices;
using System.Security.Authentication.ExtendedProtection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

const string Prefix = "https://localhost:9444/";
using var listener = new HttpListener();
listener.Prefixes.Add(Prefix);
listener.Start();
var serverTask = Task.Run(async () =>
{
    var context = await listener.GetContextAsync();
    var expectedLength = checked((int)context.Request.ContentLength64);
    var bodyBytes = new byte[expectedLength];
    var offset = 0;
    while (offset < bodyBytes.Length)
    {
        var read = await context.Request.InputStream.ReadAsync(bodyBytes.AsMemory(offset));
        if (read == 0) throw new EndOfStreamException($"Request ended after {offset} of {bodyBytes.Length} bytes.");
        offset += read;
    }
    var body = Encoding.UTF8.GetString(bodyBytes);
    var bytes = Encoding.UTF8.GetBytes("ok:" + body);
    context.Response.StatusCode = 200;
    context.Response.ContentLength64 = bytes.Length;
    await context.Response.OutputStream.WriteAsync(bytes);
    context.Response.Close();
    return body;
});
using var handler = new SocketsHttpHandler { UseProxy = false };
using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };
using var content = new ProbeContent();
using var response = await client.PostAsync(Prefix, content);
var responseBody = await response.Content.ReadAsStringAsync();
var receivedBody = await serverTask;
listener.Stop();
var result = new
{
    schema = "zdb.generic.httpcontent-transportcontext/v1",
    runtime = Environment.Version.ToString(),
    os = Environment.OSVersion.ToString(),
    status = (int)response.StatusCode,
    responseBody,
    receivedBody,
    content.SerializeCalled,
    content.TransportContextNull,
    content.ChannelBindingNull,
    content.ChannelBindingSize,
    content.ChannelBindingSha256,
    pass = content.SerializeCalled && !content.TransportContextNull && !content.ChannelBindingNull && content.ChannelBindingSize > 0
};
var json = JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true });
Console.WriteLine(json);
await File.WriteAllTextAsync($"probe-result-{Environment.Version.Major}.json", json);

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
            var bytes = new byte[binding.Size];
            Marshal.Copy(binding.DangerousGetHandle(), bytes, 0, bytes.Length);
            ChannelBindingSha256 = Convert.ToHexString(SHA256.HashData(bytes));
        }
        await stream.WriteAsync(Encoding.ASCII.GetBytes("probe"));
    }
}
