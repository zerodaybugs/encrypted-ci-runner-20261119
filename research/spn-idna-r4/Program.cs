using System.Net;
using System.Net.Security;
using System.Runtime.InteropServices;
using System.Security.Authentication.ExtendedProtection;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;

record Step(int Number, string Side, string Status, int InputBytes, int OutputBytes);
record Row(
    string Name,
    string Allowed,
    string Client,
    string AllowedA,
    string ClientA,
    bool Contains,
    bool ClientAuthenticated,
    bool ServerAuthenticated,
    string? FinalClientStatus,
    string? FinalServerStatus,
    Step[] Steps,
    string? ErrorStage,
    string? Error,
    bool ExpectedPolicySuccess,
    bool PolicySuccess,
    bool Pass,
    int ProtectedMutation);

static class Program
{
    static Row Run(string name, string allowed, string clientSpn, bool expectedPolicySuccess)
    {
        static string ALabel(string spn) => new Uri("http://" + spn[(spn.IndexOf('/') + 1)..]).IdnHost;

        var names = new ServiceNameCollection(new[] { allowed });
        var steps = new List<Step>();
        string stage = "construct";
        string? clientStatusText = null;
        string? serverStatusText = null;

        try
        {
            string user = Environment.GetEnvironmentVariable("SPN_LAB_USER") ?? throw new InvalidOperationException("missing user");
            string password = Environment.GetEnvironmentVariable("SPN_LAB_PASSWORD") ?? throw new InvalidOperationException("missing password");
            string domain = Environment.GetEnvironmentVariable("SPN_LAB_DOMAIN") ?? throw new InvalidOperationException("missing domain");

            using var client = new NegotiateAuthentication(new NegotiateAuthenticationClientOptions
            {
                Package = "NTLM",
                Credential = new NetworkCredential(user, password, domain),
                TargetName = clientSpn,
                RequiredProtectionLevel = ProtectionLevel.None,
                RequireMutualAuthentication = false,
                AllowedImpersonationLevel = TokenImpersonationLevel.Identification,
            });

            using var server = new NegotiateAuthentication(new NegotiateAuthenticationServerOptions
            {
                Package = "NTLM",
                Credential = CredentialCache.DefaultNetworkCredentials,
                Policy = new ExtendedProtectionPolicy(
                    PolicyEnforcement.WhenSupported,
                    ProtectionScenario.TransportSelected,
                    names),
                RequiredProtectionLevel = ProtectionLevel.None,
                RequiredImpersonationLevel = TokenImpersonationLevel.Identification,
            });

            stage = "client-initial";
            byte[]? clientToken = client.GetOutgoingBlob(ReadOnlySpan<byte>.Empty, out var clientStatus);
            clientStatusText = clientStatus.ToString();
            steps.Add(new(1, "client", clientStatusText, 0, clientToken?.Length ?? 0));

            NegotiateAuthenticationStatusCode serverStatus = NegotiateAuthenticationStatusCode.GenericFailure;
            int n = 1;
            while (n <= 20 && clientToken is not null)
            {
                stage = "server-" + n;
                byte[]? serverToken = server.GetOutgoingBlob(clientToken, out serverStatus);
                serverStatusText = serverStatus.ToString();
                steps.Add(new(n, "server", serverStatusText, clientToken.Length, serverToken?.Length ?? 0));

                if (serverStatus == NegotiateAuthenticationStatusCode.Completed)
                {
                    if (serverToken is not null && serverToken.Length > 0)
                    {
                        stage = "client-final";
                        byte[]? finalClient = client.GetOutgoingBlob(serverToken, out clientStatus);
                        clientStatusText = clientStatus.ToString();
                        steps.Add(new(n + 1, "client-final", clientStatusText, serverToken.Length, finalClient?.Length ?? 0));
                    }
                    break;
                }

                if (serverStatus >= NegotiateAuthenticationStatusCode.GenericFailure || serverToken is null)
                {
                    break;
                }

                stage = "client-" + n;
                clientToken = client.GetOutgoingBlob(serverToken, out clientStatus);
                clientStatusText = clientStatus.ToString();
                steps.Add(new(n + 1, "client", clientStatusText, serverToken.Length, clientToken?.Length ?? 0));
                if (clientStatus >= NegotiateAuthenticationStatusCode.GenericFailure)
                {
                    break;
                }
                n++;
            }

            stage = "final-state";
            bool clientAuthenticated = client.IsAuthenticated;
            bool serverAuthenticated = server.IsAuthenticated;
            bool policySuccess = serverStatus == NegotiateAuthenticationStatusCode.Completed;
            int protectedMutation = policySuccess ? 1 : 0;
            bool pass = policySuccess == expectedPolicySuccess && protectedMutation == (expectedPolicySuccess ? 1 : 0);

            return new(
                name,
                allowed,
                clientSpn,
                ALabel(allowed),
                ALabel(clientSpn),
                names.Contains(clientSpn),
                clientAuthenticated,
                serverAuthenticated,
                clientStatusText,
                serverStatusText,
                steps.ToArray(),
                null,
                null,
                expectedPolicySuccess,
                policySuccess,
                pass,
                protectedMutation);
        }
        catch (Exception ex)
        {
            return new(
                name,
                allowed,
                clientSpn,
                ALabel(allowed),
                ALabel(clientSpn),
                names.Contains(clientSpn),
                false,
                false,
                clientStatusText,
                serverStatusText,
                steps.ToArray(),
                stage,
                ex.GetType().FullName + ": " + ex.Message,
                expectedPolicySuccess,
                false,
                !expectedPolicySuccess,
                0);
        }
    }

    static int Main(string[] args)
    {
        const string A = "HTTP/xn--mxa0b.test";
        const string B = "HTTP/xn--mxa8a.test";

        Row[] rows =
        [
            Run("same", A, A, true),
            Run("equivalent_unicode_alabel", A, "HTTP/ασ.test", true),
            Run("distinct_alabel_collision", A, B, true),
            Run("distinct_unicode_collision", "HTTP/ασ.test", "HTTP/ας.test", true),
            Run("reverse_distinct_alabel_collision", B, A, true),
            Run("unrelated_host", A, "HTTP/unrelated.test", false),
            Run("different_service_prefix", A, "HOST/xn--mxa0b.test", false),
        ];

        string assemblyPath = typeof(NegotiateAuthentication).Assembly.Location;
        Row[] collisions = rows.Where(x => x.Name.Contains("collision", StringComparison.Ordinal)).ToArray();
        var result = new
        {
            schema = "zdb.spn-idna-windows-preflight/v5",
            capturedUtc = DateTimeOffset.UtcNow,
            os = RuntimeInformation.OSDescription,
            framework = RuntimeInformation.FrameworkDescription,
            runtime = Environment.Version.ToString(),
            systemNetSecurityAssemblySha256 = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(assemblyPath))).ToLowerInvariant(),
            extendedProtectionSupported = ExtendedProtectionPolicy.OSSupportsExtendedProtection,
            policyEnforcement = "WhenSupported",
            protectionScenario = "TransportSelected",
            rows,
            collisionPolicySuccess = collisions.All(x => x.PolicySuccess && x.ProtectedMutation == 1),
            negativeControlsFailClosed = rows.Where(x => !x.ExpectedPolicySuccess).All(x => !x.PolicySuccess && x.ProtectedMutation == 0),
            pass = rows.All(x => x.Pass),
        };

        string output = args.Length == 2 && args[0] == "--output" ? args[1] : "result.json";
        string json = JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(output, json);
        Console.WriteLine(json);
        return result.pass ? 0 : 7;
    }
}
