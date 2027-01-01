using System.Net;
using System.Net.Security;
using System.Runtime.InteropServices;
using System.Security.Authentication.ExtendedProtection;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

record Step(int N,string Side,string Status,int InBytes,int OutBytes);
record Row(string Runtime,string Package,string ServerCredentialMode,string Name,string Allowed,string Client,bool Contains,string? ClientStatus,string? ServerStatus,bool ClientAuthenticated,bool ServerAuthenticated,bool PolicySuccess,int ProtectedMutation,Step[] Steps,string? ErrorStage,string? Error);

static class Native
{
    [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    internal static extern bool LogonUser(string user,string domain,string password,int logonType,int provider,out SafeAccessTokenHandle token);
}

static class Program
{
    static Row Run(string package,string serverMode,string name,string allowed,string clientSpn,NetworkCredential credential)
    {
        var names=new ServiceNameCollection(new[]{allowed});
        var steps=new List<Step>();
        string stage="construct"; string? cs=null,ss=null;
        try
        {
            NetworkCredential serverCredential=serverMode=="explicit"?credential:CredentialCache.DefaultNetworkCredentials;
            using var client=new NegotiateAuthentication(new NegotiateAuthenticationClientOptions
            {
                Package=package,
                Credential=credential,
                TargetName=clientSpn,
                RequiredProtectionLevel=ProtectionLevel.None,
                RequireMutualAuthentication=false,
                AllowedImpersonationLevel=TokenImpersonationLevel.Identification,
            });
            using var server=new NegotiateAuthentication(new NegotiateAuthenticationServerOptions
            {
                Package=package,
                Credential=serverCredential,
                Policy=new ExtendedProtectionPolicy(PolicyEnforcement.WhenSupported,ProtectionScenario.TransportSelected,names),
                RequiredProtectionLevel=ProtectionLevel.None,
                RequiredImpersonationLevel=TokenImpersonationLevel.Identification,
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
            bool policy=sst==NegotiateAuthenticationStatusCode.Completed;
            return new(Environment.Version.ToString(),package,serverMode,name,allowed,clientSpn,names.Contains(clientSpn),cs,ss,client.IsAuthenticated,server.IsAuthenticated,policy,policy?1:0,steps.ToArray(),null,null);
        }
        catch(Exception ex)
        {
            return new(Environment.Version.ToString(),package,serverMode,name,allowed,clientSpn,names.Contains(clientSpn),cs,ss,false,false,false,0,steps.ToArray(),stage,ex.GetType().FullName+": "+ex.Message);
        }
    }

    static int Main(string[] args)
    {
        string user=Environment.GetEnvironmentVariable("SPN_LAB_USER")??throw new InvalidOperationException("missing user");
        string password=Environment.GetEnvironmentVariable("SPN_LAB_PASSWORD")??throw new InvalidOperationException("missing password");
        string domain=Environment.GetEnvironmentVariable("SPN_LAB_DOMAIN")??throw new InvalidOperationException("missing domain");
        var credential=new NetworkCredential(user,password,domain);
        bool logonOk=Native.LogonUser(user,domain,password,3,0,out var token);
        int logonError=Marshal.GetLastWin32Error();
        token?.Dispose();

        const string A="HTTP/xn--mxa0b.test",B="HTTP/xn--mxa8a.test";
        var rows=new List<Row>();
        foreach(string package in new[]{"NTLM","Negotiate"})
        foreach(string serverMode in new[]{"default","explicit"})
        {
            rows.Add(Run(package,serverMode,"same",A,A,credential));
            rows.Add(Run(package,serverMode,"equivalent_unicode_alabel",A,"HTTP/ασ.test",credential));
            rows.Add(Run(package,serverMode,"distinct_alabel_collision",A,B,credential));
            rows.Add(Run(package,serverMode,"unrelated_host",A,"HTTP/unrelated.test",credential));
            rows.Add(Run(package,serverMode,"different_service_prefix",A,"HOST/xn--mxa0b.test",credential));
        }
        var successfulModes=rows.Where(x=>x.Name=="same"&&x.PolicySuccess).Select(x=>new{x.Package,x.ServerCredentialMode}).ToArray();
        var result=new
        {
            schema="zdb.spn-idna-windows-diagnostic/v7",
            capturedUtc=DateTimeOffset.UtcNow,
            runtime=Environment.Version.ToString(),
            os=RuntimeInformation.OSDescription,
            logonOk,
            logonError,
            rows,
            successfulModes,
            anyNaturalSameSpnSuccess=successfulModes.Length>0,
            anyCollisionSuccess=rows.Any(x=>x.Name=="distinct_alabel_collision"&&x.PolicySuccess),
        };
        string output=args.Length==2&&args[0]=="--output"?args[1]:"result.json";
        string json=JsonSerializer.Serialize(result,new JsonSerializerOptions{WriteIndented=true}); File.WriteAllText(output,json); Console.WriteLine(json);
        return 0;
    }
}
