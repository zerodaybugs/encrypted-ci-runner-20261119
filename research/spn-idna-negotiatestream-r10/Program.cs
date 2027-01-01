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

record Row(string Name,string AllowedSpn,string ClientSpn,string AllowedALabel,string ClientALabel,bool CollectionContains,bool ExpectedSuccess,bool ClientAuthenticated,bool ServerAuthenticated,bool ClientEncrypted,bool ServerEncrypted,string[] ClientErrors,string[] ServerErrors,string? RemoteIdentitySha256,int ProtectedMutation,bool SecretReceiptMatched,bool Pass);

static class Program
{
    static string ALabel(string spn)=>new Uri("http://"+spn[(spn.IndexOf('/')+1)..]).IdnHost;
    static string[] Flatten(Exception? ex){var r=new List<string>(); for(var x=ex;x is not null;x=x.InnerException) r.Add(x.GetType().FullName+": "+x.Message); return r.ToArray();}
    static NetworkCredential Credential()=>new(Environment.GetEnvironmentVariable("SPN_LAB_USER")??throw new InvalidOperationException("missing user"),Environment.GetEnvironmentVariable("SPN_LAB_PASSWORD")??throw new InvalidOperationException("missing password"),Environment.GetEnvironmentVariable("SPN_LAB_DOMAIN")??throw new InvalidOperationException("missing domain"));

    static async Task WriteFrameAsync(Stream s,byte[] d,CancellationToken ct){byte[] l=new byte[4];BinaryPrimitives.WriteInt32BigEndian(l,d.Length);await s.WriteAsync(l,ct);await s.WriteAsync(d,ct);await s.FlushAsync(ct);}
    static async Task<byte[]> ReadFrameAsync(Stream s,CancellationToken ct){byte[] l=new byte[4];await s.ReadExactlyAsync(l,ct);int n=BinaryPrimitives.ReadInt32BigEndian(l);if(n is <0 or >65536)throw new InvalidDataException("invalid frame");byte[] d=new byte[n];await s.ReadExactlyAsync(d,ct);return d;}

    static async Task<Row> RunAsync(string name,string allowedSpn,string clientSpn,bool expected)
    {
        var names=new ServiceNameCollection(new[]{allowedSpn}); bool contains=names.Contains(clientSpn);
        bool ca=false,sa=false,ce=false,se=false,secretOk=false; string[] cerr=[],serr=[]; string? idHash=null; int mutation=0;
        byte[] nonce=RandomNumberGenerator.GetBytes(32), secret=RandomNumberGenerator.GetBytes(48), secretHash=SHA256.HashData(secret);
        using var listener=new TcpListener(IPAddress.Loopback,0);listener.Start();int port=((IPEndPoint)listener.LocalEndpoint).Port;
        using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(20)); TcpClient? ctcp=null,stcp=null;NegotiateStream? cs=null,ss=null;
        try
        {
            Task<TcpClient> accept=listener.AcceptTcpClientAsync(timeout.Token).AsTask();ctcp=new TcpClient(AddressFamily.InterNetwork);await ctcp.ConnectAsync(IPAddress.Loopback,port,timeout.Token);stcp=await accept;
            cs=new NegotiateStream(ctcp.GetStream());ss=new NegotiateStream(stcp.GetStream());
            var policy=new ExtendedProtectionPolicy(PolicyEnforcement.Always,ProtectionScenario.TransportSelected,names);
            var clientTask=cs.AuthenticateAsClientAsync(Credential(),clientSpn,ProtectionLevel.EncryptAndSign,TokenImpersonationLevel.Identification);
            var serverTask=ss.AuthenticateAsServerAsync(Credential(),policy,ProtectionLevel.EncryptAndSign,TokenImpersonationLevel.Identification);
            try{await Task.WhenAll(clientTask,serverTask).WaitAsync(timeout.Token);}catch{if(clientTask.IsFaulted)cerr=Flatten(clientTask.Exception?.GetBaseException());if(serverTask.IsFaulted)serr=Flatten(serverTask.Exception?.GetBaseException());if(cerr.Length==0&&clientTask.IsCanceled)cerr=["Canceled"];if(serr.Length==0&&serverTask.IsCanceled)serr=["Canceled"];}
            ca=cs.IsAuthenticated;sa=ss.IsAuthenticated;ce=cs.IsEncrypted;se=ss.IsEncrypted;
            if(ca&&sa)
            {
                idHash=Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(ss.RemoteIdentity.Name??string.Empty))).ToLowerInvariant();
                Task<byte[]> nr=ReadFrameAsync(ss,timeout.Token);await WriteFrameAsync(cs,nonce,timeout.Token);byte[] got=await nr;if(!CryptographicOperations.FixedTimeEquals(nonce,got))throw new InvalidDataException("nonce mismatch");
                mutation=1;Task<byte[]> sr=ReadFrameAsync(cs,timeout.Token);await WriteFrameAsync(ss,secret,timeout.Token);byte[] receivedSecret=await sr;byte[] receivedSecretHash=SHA256.HashData(receivedSecret);secretOk=CryptographicOperations.FixedTimeEquals(secretHash,receivedSecretHash);
            }
        }
        catch(Exception ex){if(cerr.Length==0)cerr=Flatten(ex);if(serr.Length==0)serr=Flatten(ex);}
        finally{try{cs?.Dispose();}catch{}try{ss?.Dispose();}catch{}try{ctcp?.Dispose();}catch{}try{stcp?.Dispose();}catch{}listener.Stop();}
        bool success=ca&&sa&&ce&&se&&mutation==1&&secretOk;bool pass=expected?success:(!success&&mutation==0&&!secretOk);
        return new(name,allowedSpn,clientSpn,ALabel(allowedSpn),ALabel(clientSpn),contains,expected,ca,sa,ce,se,cerr,serr,idHash,mutation,secretOk,pass);
    }

    static async Task<int> Main(string[] args)
    {
        const string A="HTTP/xn--mxa0b.test",B="HTTP/xn--mxa8a.test";
        Row[] rows=[await RunAsync("same_a_label",A,A,true),await RunAsync("equivalent_unicode_alabel",A,"HTTP/ασ.test",true),await RunAsync("distinct_alabel_collision",A,B,true),await RunAsync("distinct_unicode_collision","HTTP/ασ.test","HTTP/ας.test",true),await RunAsync("reverse_distinct_alabel_collision",B,A,true),await RunAsync("unrelated_host",A,"HTTP/unrelated.test",false),await RunAsync("different_service_prefix",A,"HOST/xn--mxa0b.test",false)];
        string ap=typeof(NegotiateStream).Assembly.Location;var col=rows.Where(x=>x.Name.Contains("collision",StringComparison.Ordinal)).ToArray();var neg=rows.Where(x=>!x.ExpectedSuccess).ToArray();
        var result=new{schema="zdb.spn-idna-negotiatestream/v10",capturedUtc=DateTimeOffset.UtcNow,os=RuntimeInformation.OSDescription,framework=RuntimeInformation.FrameworkDescription,runtime=Environment.Version.ToString(),systemNetSecurityAssemblySha256=Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(ap))).ToLowerInvariant(),extendedProtectionSupported=ExtendedProtectionPolicy.OSSupportsExtendedProtection,credentials="explicit-local-both-sides",policyEnforcement="Always",protectionScenario="TransportSelected",protectionLevel="EncryptAndSign",rows,positiveControl=rows.First(x=>x.Name=="same_a_label").Pass,equivalentControl=rows.First(x=>x.Name=="equivalent_unicode_alabel").Pass,collisionProtectedTerminal=col.All(x=>x.Pass&&x.ProtectedMutation==1&&x.SecretReceiptMatched),negativeControlsFailClosed=neg.All(x=>x.Pass&&x.ProtectedMutation==0&&!x.SecretReceiptMatched),pass=rows.All(x=>x.Pass)};
        string output=args.Length==2&&args[0]=="--output"?args[1]:"result.json";string json=JsonSerializer.Serialize(result,new JsonSerializerOptions{WriteIndented=true});File.WriteAllText(output,json);Console.WriteLine(json);return result.pass?0:7;
    }
}
