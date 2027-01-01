using System.Net;
using System.Net.Security;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;

record Step(int N,string Side,string Status,int InBytes,int OutBytes);
record Row(string Package,string ClientCredential,string ServerCredential,string? FinalClientStatus,string? FinalServerStatus,bool ClientAuthenticated,bool ServerAuthenticated,Step[] Steps,string? ErrorStage,string? Error,bool Completed);

static class Program
{
    static NetworkCredential Cred(string mode,string user,string password,string machine) => mode switch
    {
        "machine" => new NetworkCredential(user,password,machine),
        "dot" => new NetworkCredential(user,password,"."),
        "qualified" => new NetworkCredential(machine+"\\"+user,password),
        "upn" => new NetworkCredential(user+"@"+machine,password),
        _ => throw new ArgumentOutOfRangeException(nameof(mode)),
    };

    static Row Run(string package,string clientMode,string serverMode,string user,string password,string machine)
    {
        var steps=new List<Step>(); string stage="construct"; string? cs=null,ss=null;
        try
        {
            ICredentials clientCred=clientMode=="default"?CredentialCache.DefaultNetworkCredentials:Cred(clientMode,user,password,machine);
            NetworkCredential serverCred=serverMode=="default"?CredentialCache.DefaultNetworkCredentials:Cred(serverMode,user,password,machine);
            using var client=new NegotiateAuthentication(new NegotiateAuthenticationClientOptions
            {
                Package=package, Credential=clientCred, TargetName="HTTP/localhost",
                RequiredProtectionLevel=ProtectionLevel.None, RequireMutualAuthentication=false,
                AllowedImpersonationLevel=TokenImpersonationLevel.None,
            });
            using var server=new NegotiateAuthentication(new NegotiateAuthenticationServerOptions
            {
                Package=package, Credential=serverCred,
                RequiredProtectionLevel=ProtectionLevel.None,
                RequiredImpersonationLevel=TokenImpersonationLevel.None,
            });
            stage="client-initial";
            byte[]? ct=client.GetOutgoingBlob(ReadOnlySpan<byte>.Empty,out var cst); cs=cst.ToString(); steps.Add(new(1,"client",cs,0,ct?.Length??0));
            NegotiateAuthenticationStatusCode sst=NegotiateAuthenticationStatusCode.GenericFailure;
            for(int n=1;n<=20&&ct is not null;n++)
            {
                stage="server-"+n;
                byte[]? st=server.GetOutgoingBlob(ct,out sst); ss=sst.ToString(); steps.Add(new(n,"server",ss,ct.Length,st?.Length??0));
                if(sst==NegotiateAuthenticationStatusCode.Completed)
                {
                    if(st is {Length:>0}) { stage="client-final"; byte[]? f=client.GetOutgoingBlob(st,out cst); cs=cst.ToString(); steps.Add(new(n+1,"client-final",cs,st.Length,f?.Length??0)); }
                    break;
                }
                if(sst>=NegotiateAuthenticationStatusCode.GenericFailure||st is null) break;
                stage="client-"+n;
                ct=client.GetOutgoingBlob(st,out cst); cs=cst.ToString(); steps.Add(new(n+1,"client",cs,st.Length,ct?.Length??0));
                if(cst>=NegotiateAuthenticationStatusCode.GenericFailure) break;
            }
            bool completed=sst==NegotiateAuthenticationStatusCode.Completed;
            return new(package,clientMode,serverMode,cs,ss,client.IsAuthenticated,server.IsAuthenticated,steps.ToArray(),null,null,completed);
        }
        catch(Exception ex) { return new(package,clientMode,serverMode,cs,ss,false,false,steps.ToArray(),stage,ex.GetType().FullName+": "+ex.Message,false); }
    }

    static int Main(string[] args)
    {
        string user=Environment.GetEnvironmentVariable("SPN_LAB_USER")??throw new InvalidOperationException("missing user");
        string password=Environment.GetEnvironmentVariable("SPN_LAB_PASSWORD")??throw new InvalidOperationException("missing password");
        string machine=Environment.GetEnvironmentVariable("SPN_LAB_DOMAIN")??throw new InvalidOperationException("missing machine");
        string[] modes=["default","machine","dot","qualified","upn"];
        var rows=new List<Row>();
        foreach(string package in new[]{"NTLM","Negotiate"})
        foreach(string cm in modes)
        foreach(string sm in modes)
            rows.Add(Run(package,cm,sm,user,password,machine));
        var result=new
        {
            schema="zdb.windows-sspi-credential-bootstrap/v1",
            capturedUtc=DateTimeOffset.UtcNow,
            os=RuntimeInformation.OSDescription,
            framework=RuntimeInformation.FrameworkDescription,
            runtime=Environment.Version.ToString(),
            rows,
            completed=rows.Where(r=>r.Completed).Select(r=>new{r.Package,r.ClientCredential,r.ServerCredential,r.FinalClientStatus,r.FinalServerStatus}).ToArray(),
            completedCount=rows.Count(r=>r.Completed),
            pass=rows.Any(r=>r.Completed),
        };
        string output=args.Length==2&&args[0]=="--output"?args[1]:"result.json";
        string json=JsonSerializer.Serialize(result,new JsonSerializerOptions{WriteIndented=true}); File.WriteAllText(output,json); Console.WriteLine(json); return result.pass?0:7;
    }
}
