using System.Net;
using System.Net.Security;
using System.Runtime.InteropServices;
using System.Security.Authentication.ExtendedProtection;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;

record Step(int N,string Side,string Status,int InBytes,int OutBytes);
record Row(string Name,string Allowed,string Client,string AllowedA,string ClientA,bool Contains,string? ClientStatus,string? ServerStatus,Step[] Steps,bool Expected,bool PolicySuccess,int ProtectedMutation,bool Pass,string? ErrorStage,string? Error);

static class Program
{
    static string ALabel(string spn) => new Uri("http://" + spn[(spn.IndexOf('/') + 1)..]).IdnHost;

    static Row Run(string name,string allowed,string clientSpn,bool expected)
    {
        var names=new ServiceNameCollection(new[]{allowed});
        var steps=new List<Step>();
        string stage="construct"; string? cs=null,ss=null;
        try
        {
            using var client=new NegotiateAuthentication(new NegotiateAuthenticationClientOptions
            {
                Package="NTLM",
                Credential=CredentialCache.DefaultNetworkCredentials,
                TargetName=clientSpn,
                RequiredProtectionLevel=ProtectionLevel.None,
                RequireMutualAuthentication=false,
                AllowedImpersonationLevel=TokenImpersonationLevel.Identification,
            });
            using var server=new NegotiateAuthentication(new NegotiateAuthenticationServerOptions
            {
                Package="NTLM",
                Credential=CredentialCache.DefaultNetworkCredentials,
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
            int mutation=policy?1:0;
            return new(name,allowed,clientSpn,ALabel(allowed),ALabel(clientSpn),names.Contains(clientSpn),cs,ss,steps.ToArray(),expected,policy,mutation,policy==expected&&mutation==(expected?1:0),null,null);
        }
        catch(Exception ex)
        {
            return new(name,allowed,clientSpn,ALabel(allowed),ALabel(clientSpn),names.Contains(clientSpn),cs,ss,steps.ToArray(),expected,false,0,!expected,stage,ex.GetType().FullName+": "+ex.Message);
        }
    }

    static int Main(string[] args)
    {
        const string A="HTTP/xn--mxa0b.test",B="HTTP/xn--mxa8a.test";
        Row[] rows=
        [
            Run("same",A,A,true),
            Run("equivalent_unicode_alabel",A,"HTTP/ασ.test",true),
            Run("distinct_alabel_collision",A,B,true),
            Run("distinct_unicode_collision","HTTP/ασ.test","HTTP/ας.test",true),
            Run("reverse_distinct_alabel_collision",B,A,true),
            Run("unrelated_host",A,"HTTP/unrelated.test",false),
            Run("different_service_prefix",A,"HOST/xn--mxa0b.test",false),
        ];
        string ap=typeof(NegotiateAuthentication).Assembly.Location;
        var result=new
        {
            schema="zdb.spn-idna-windows-preflight/v6",
            capturedUtc=DateTimeOffset.UtcNow,
            os=RuntimeInformation.OSDescription,
            framework=RuntimeInformation.FrameworkDescription,
            runtime=Environment.Version.ToString(),
            assemblySha256=Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(ap))).ToLowerInvariant(),
            extendedProtectionSupported=ExtendedProtectionPolicy.OSSupportsExtendedProtection,
            credentials="DefaultNetworkCredentials",
            policyEnforcement="WhenSupported",
            protectionScenario="TransportSelected",
            rows,
            collisionPolicySuccess=rows.Where(x=>x.Name.Contains("collision",StringComparison.Ordinal)).All(x=>x.PolicySuccess&&x.ProtectedMutation==1),
            negativeControlsFailClosed=rows.Where(x=>!x.Expected).All(x=>!x.PolicySuccess&&x.ProtectedMutation==0),
            pass=rows.All(x=>x.Pass),
        };
        string output=args.Length==2&&args[0]=="--output"?args[1]:"result.json";
        string json=JsonSerializer.Serialize(result,new JsonSerializerOptions{WriteIndented=true}); File.WriteAllText(output,json); Console.WriteLine(json); return result.pass?0:7;
    }
}
