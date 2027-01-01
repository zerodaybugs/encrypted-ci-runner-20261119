using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication.ExtendedProtection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

record ResponseHeaders(HttpStatusCode StatusCode, Dictionary<string,string> Headers);
record Row(string Name,string AllowedSpn,string ClientSpn,string AllowedALabel,string ClientALabel,bool CollectionContains,bool ExpectedSuccess,string Type1Status,string Type3Status,int? FirstStatus,int? SecondStatus,bool ContextProduced,bool IdentityAuthenticated,string? IdentitySha256,int ProtectedMutation,bool ProtectedReceiptMatched,bool FreshChallengeOnReject,string? Failure,bool Pass);

static class Program
{
    static string ALabel(string spn)=>new Uri("http://"+spn[(spn.IndexOf('/')+1)..]).IdnHost;
    static NetworkCredential Credential()=>new(Environment.GetEnvironmentVariable("SPN_LAB_USER")??throw new InvalidOperationException("missing user"),Environment.GetEnvironmentVariable("SPN_LAB_PASSWORD")??throw new InvalidOperationException("missing password"),Environment.GetEnvironmentVariable("SPN_LAB_DOMAIN")??throw new InvalidOperationException("missing domain"));

    static int FreePort(){using var l=new TcpListener(IPAddress.Loopback,0);l.Start();int p=((IPEndPoint)l.LocalEndpoint).Port;l.Stop();return p;}
    static byte[] Request(int port,string auth,string row)=>Encoding.ASCII.GetBytes($"HEAD /protected?row={Uri.EscapeDataString(row)} HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: keep-alive\r\nAuthorization: NTLM {auth}\r\nContent-Length: 0\r\n\r\n");

    static async Task SendAllAsync(Socket socket,byte[] data,CancellationToken ct)
    {
        int sent=0;
        while(sent<data.Length){int n=await socket.SendAsync(data.AsMemory(sent),SocketFlags.None,ct);if(n==0)throw new IOException("socket closed while sending");sent+=n;}
    }

    static async Task<ResponseHeaders> ReadHeadersAsync(Socket socket,CancellationToken ct)
    {
        var builder=new StringBuilder();byte[] buffer=new byte[2048];
        while(true)
        {
            int n=await socket.ReceiveAsync(buffer,SocketFlags.None,ct);if(n==0)throw new IOException("socket closed before headers");builder.Append(Encoding.ASCII.GetString(buffer,0,n));string text=builder.ToString();int end=text.IndexOf("\r\n\r\n",StringComparison.Ordinal);if(end<0)continue;
            string[] lines=text[..end].Split("\r\n",StringSplitOptions.None);string[] status=lines[0].Split(' ',StringSplitOptions.RemoveEmptyEntries);if(status.Length<2||!int.TryParse(status[1],out int code))throw new InvalidDataException("invalid status line");var headers=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
            foreach(string line in lines.Skip(1)){int colon=line.IndexOf(':');if(colon>0)headers[line[..colon].Trim()]=line[(colon+1)..].Trim();}
            return new((HttpStatusCode)code,headers);
        }
    }

    static string? NtlmChallenge(ResponseHeaders response)
    {
        if(!response.Headers.TryGetValue("WWW-Authenticate",out string? value))return null;
        foreach(string part in value.Split(',')){string v=part.Trim();if(v.StartsWith("NTLM ",StringComparison.OrdinalIgnoreCase))return v[5..].Trim();}
        return null;
    }

    static async Task<Row> RunAsync(string name,string allowedSpn,string clientSpn,bool expected)
    {
        var names=new ServiceNameCollection(new[]{allowedSpn});bool contains=names.Contains(clientSpn);int port=FreePort();string prefix=$"http://localhost:{port}/";
        string type1Status="NotRun",type3Status="NotRun";int? first=null,second=null;bool contextProduced=false,identityAuthenticated=false;string? identityHash=null;int mutation=0;bool receiptMatch=false,freshChallenge=false;string? failure=null;
        byte[] canary=RandomNumberGenerator.GetBytes(48);string canaryHash=Convert.ToHexString(SHA256.HashData(canary)).ToLowerInvariant();
        using var listener=new HttpListener();listener.Prefixes.Add(prefix);listener.AuthenticationSchemes=AuthenticationSchemes.Ntlm;listener.UnsafeConnectionNtlmAuthentication=false;listener.ExtendedProtectionPolicy=new ExtendedProtectionPolicy(PolicyEnforcement.Always,ProtectionScenario.TransportSelected,names);
        using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(25));
        try
        {
            listener.Start();
            using var socket=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp){NoDelay=true,ReceiveTimeout=20000,SendTimeout=20000};await socket.ConnectAsync(IPAddress.Loopback,port,timeout.Token);
            Task<HttpListenerContext> contextTask=listener.GetContextAsync();
            using var clientAuth=new NegotiateAuthentication(new NegotiateAuthenticationClientOptions{Package="NTLM",Credential=Credential(),TargetName=clientSpn});
            byte[]? type1=clientAuth.GetOutgoingBlob(ReadOnlySpan<byte>.Empty,out var t1);type1Status=t1.ToString();if(type1 is null||t1!=NegotiateAuthenticationStatusCode.ContinueNeeded)throw new InvalidOperationException("type1 failed: "+t1);
            await SendAllAsync(socket,Request(port,Convert.ToBase64String(type1),name+"-leg1"),timeout.Token);ResponseHeaders r1=await ReadHeadersAsync(socket,timeout.Token);first=(int)r1.StatusCode;if(r1.StatusCode!=HttpStatusCode.Unauthorized)throw new InvalidOperationException("type1 status: "+r1.StatusCode);
            if(contextTask.IsCompleted)throw new InvalidOperationException("context produced before challenge");string? challenge=NtlmChallenge(r1);if(string.IsNullOrEmpty(challenge))throw new InvalidOperationException("missing NTLM challenge");
            byte[] type2=Convert.FromBase64String(challenge);byte[]? type3=clientAuth.GetOutgoingBlob(type2,out var t3);type3Status=t3.ToString();if(type3 is null||t3!=NegotiateAuthenticationStatusCode.Completed)throw new InvalidOperationException("type3 failed: "+t3);
            Task<ResponseHeaders> secondResponseTask=Task.Run(async()=>{await SendAllAsync(socket,Request(port,Convert.ToBase64String(type3),name+"-leg2"),timeout.Token);return await ReadHeadersAsync(socket,timeout.Token);},timeout.Token);
            Task completed=await Task.WhenAny(contextTask,secondResponseTask).WaitAsync(timeout.Token);
            if(completed==contextTask)
            {
                HttpListenerContext context=await contextTask;contextProduced=true;identityAuthenticated=context.User?.Identity?.IsAuthenticated==true;if(context.User?.Identity?.Name is string id)identityHash=Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(id))).ToLowerInvariant();
                if(identityAuthenticated){mutation=1;context.Response.StatusCode=(int)HttpStatusCode.NoContent;context.Response.Headers["X-Protected-Receipt"]=canaryHash;}else{context.Response.StatusCode=(int)HttpStatusCode.Forbidden;}
                context.Response.ContentLength64=0;context.Response.Close();ResponseHeaders r2=await secondResponseTask;second=(int)r2.StatusCode;receiptMatch=r2.Headers.TryGetValue("X-Protected-Receipt",out string? receipt)&&string.Equals(receipt,canaryHash,StringComparison.Ordinal);
            }
            else
            {
                ResponseHeaders r2=await secondResponseTask;second=(int)r2.StatusCode;freshChallenge=r2.StatusCode==HttpStatusCode.Unauthorized&&r2.Headers.TryGetValue("WWW-Authenticate",out string? h)&&h.Contains("NTLM",StringComparison.OrdinalIgnoreCase);
            }
        }
        catch(Exception ex){failure=ex.GetType().FullName+": "+ex.Message;}
        finally{try{listener.Stop();}catch{}}
        bool success=contextProduced&&identityAuthenticated&&second==(int)HttpStatusCode.NoContent&&mutation==1&&receiptMatch;bool failClosed=!contextProduced&&second==(int)HttpStatusCode.Unauthorized&&mutation==0&&!receiptMatch&&freshChallenge;bool pass=expected?success:failClosed;
        return new(name,allowedSpn,clientSpn,ALabel(allowedSpn),ALabel(clientSpn),contains,expected,type1Status,type3Status,first,second,contextProduced,identityAuthenticated,identityHash,mutation,receiptMatch,freshChallenge,failure,pass);
    }

    static async Task<int> Main(string[] args)
    {
        const string A="HTTP/xn--mxa0b.test",B="HTTP/xn--mxa8a.test";
        Row[] rows=[await RunAsync("same_a_label",A,A,true),await RunAsync("equivalent_unicode_alabel",A,"HTTP/ασ.test",true),await RunAsync("distinct_alabel_collision",A,B,true),await RunAsync("distinct_unicode_collision","HTTP/ασ.test","HTTP/ας.test",true),await RunAsync("reverse_distinct_alabel_collision",B,A,true),await RunAsync("unrelated_host",A,"HTTP/unrelated.test",false),await RunAsync("different_service_prefix",A,"HOST/xn--mxa0b.test",false)];
        string ap=typeof(HttpListener).Assembly.Location;var collisions=rows.Where(x=>x.Name.Contains("collision",StringComparison.Ordinal)).ToArray();var negatives=rows.Where(x=>!x.ExpectedSuccess).ToArray();var result=new{schema="zdb.spn-idna-httplistener/v12",capturedUtc=DateTimeOffset.UtcNow,os=RuntimeInformation.OSDescription,framework=RuntimeInformation.FrameworkDescription,runtime=Environment.Version.ToString(),httpListenerAssemblySha256=Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(ap))).ToLowerInvariant(),extendedProtectionSupported=ExtendedProtectionPolicy.OSSupportsExtendedProtection,authenticationScheme="NTLM",policyEnforcement="Always",protectionScenario="TransportSelected",rows,positiveControl=rows.First(x=>x.Name=="same_a_label").Pass,equivalentControl=rows.First(x=>x.Name=="equivalent_unicode_alabel").Pass,collisionProtectedTerminal=collisions.All(x=>x.Pass&&x.ProtectedMutation==1&&x.ProtectedReceiptMatched),negativeControlsFailClosed=negatives.All(x=>x.Pass&&x.ProtectedMutation==0&&!x.ProtectedReceiptMatched),pass=rows.All(x=>x.Pass)};
        string output=args.Length==2&&args[0]=="--output"?args[1]:"result.json";string json=JsonSerializer.Serialize(result,new JsonSerializerOptions{WriteIndented=true});File.WriteAllText(output,json);Console.WriteLine(json);return result.pass?0:7;
    }
}
