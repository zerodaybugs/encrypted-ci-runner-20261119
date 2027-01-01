using System.Net;
using System.Net.Security;
using System.Runtime.InteropServices;
using System.Security.Authentication.ExtendedProtection;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

record TokenStep(int Number, string Side, string Status, int InputBytes, int OutputBytes);
record Row(
    string Name,
    string AllowedServiceName,
    string ClientTargetName,
    string AllowedAuthorityALabel,
    string ClientAuthorityALabel,
    bool ServiceNameCollectionContains,
    string CredentialMode,
    string? FinalClientStatus,
    string? FinalServerStatus,
    bool ClientAuthenticated,
    bool ServerAuthenticated,
    bool PolicyAccepted,
    int ProtectedMutationBefore,
    int ProtectedMutationAfter,
    string? RemoteIdentitySha256,
    TokenStep[] TokenSteps,
    string? ErrorStage,
    string? Error,
    bool ExpectedPolicyAccepted,
    bool Pass);

static class Program
{
    private static string AuthorityALabel(string serviceName)
    {
        int slash = serviceName.IndexOf('/');
        string host = slash >= 0 ? serviceName[(slash + 1)..] : serviceName;
        return new Uri("http://" + host).IdnHost;
    }

    private static Row Run(
        string name,
        string allowedServiceName,
        string clientTargetName,
        string credentialMode,
        bool expectedPolicyAccepted,
        string user,
        string password,
        string machine)
    {
        var serviceNames = new ServiceNameCollection(new[] { allowedServiceName });
        var tokenSteps = new List<TokenStep>();
        int protectedMutation = 0;
        string stage = "construct";
        string? clientStatusText = null;
        string? serverStatusText = null;

        try
        {
            NetworkCredential clientCredential = credentialMode switch
            {
                "valid" => new NetworkCredential(user, password, machine),
                "wrong-password" => new NetworkCredential(user, password + "WRONG", machine),
                _ => throw new ArgumentOutOfRangeException(nameof(credentialMode)),
            };

            using var client = new NegotiateAuthentication(new NegotiateAuthenticationClientOptions
            {
                Package = "NTLM",
                Credential = clientCredential,
                TargetName = clientTargetName,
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
                    serviceNames),
                RequiredProtectionLevel = ProtectionLevel.None,
                RequiredImpersonationLevel = TokenImpersonationLevel.Identification,
            });

            stage = "client-initial";
            byte[]? clientToken = client.GetOutgoingBlob(ReadOnlySpan<byte>.Empty, out var clientStatus);
            clientStatusText = clientStatus.ToString();
            tokenSteps.Add(new(1, "client", clientStatusText, 0, clientToken?.Length ?? 0));

            NegotiateAuthenticationStatusCode serverStatus = NegotiateAuthenticationStatusCode.GenericFailure;
            for (int iteration = 1; iteration <= 20 && clientToken is not null; iteration++)
            {
                stage = $"server-{iteration}";
                byte[]? serverToken = server.GetOutgoingBlob(clientToken, out serverStatus);
                serverStatusText = serverStatus.ToString();
                tokenSteps.Add(new(iteration, "server", serverStatusText, clientToken.Length, serverToken?.Length ?? 0));

                if (serverStatus == NegotiateAuthenticationStatusCode.Completed)
                {
                    if (serverToken is { Length: > 0 })
                    {
                        stage = "client-final";
                        byte[]? finalClientToken = client.GetOutgoingBlob(serverToken, out clientStatus);
                        clientStatusText = clientStatus.ToString();
                        tokenSteps.Add(new(iteration + 1, "client-final", clientStatusText, serverToken.Length, finalClientToken?.Length ?? 0));
                    }
                    break;
                }

                if (serverStatus != NegotiateAuthenticationStatusCode.ContinueNeeded || serverToken is null)
                {
                    break;
                }

                stage = $"client-{iteration}";
                clientToken = client.GetOutgoingBlob(serverToken, out clientStatus);
                clientStatusText = clientStatus.ToString();
                tokenSteps.Add(new(iteration + 1, "client", clientStatusText, serverToken.Length, clientToken?.Length ?? 0));
                if (clientStatus != NegotiateAuthenticationStatusCode.ContinueNeeded &&
                    clientStatus != NegotiateAuthenticationStatusCode.Completed)
                {
                    break;
                }
            }

            bool policyAccepted = serverStatus == NegotiateAuthenticationStatusCode.Completed;
            string? remoteIdentitySha256 = null;
            if (policyAccepted)
            {
                string remoteName = server.RemoteIdentity.Name ?? string.Empty;
                remoteIdentitySha256 = Convert.ToHexString(
                    SHA256.HashData(Encoding.UTF8.GetBytes(remoteName))).ToLowerInvariant();
                protectedMutation++;
            }

            bool pass =
                policyAccepted == expectedPolicyAccepted &&
                protectedMutation == (expectedPolicyAccepted ? 1 : 0);

            return new(
                name,
                allowedServiceName,
                clientTargetName,
                AuthorityALabel(allowedServiceName),
                AuthorityALabel(clientTargetName),
                serviceNames.Contains(clientTargetName),
                credentialMode,
                clientStatusText,
                serverStatusText,
                client.IsAuthenticated,
                server.IsAuthenticated,
                policyAccepted,
                0,
                protectedMutation,
                remoteIdentitySha256,
                tokenSteps.ToArray(),
                null,
                null,
                expectedPolicyAccepted,
                pass);
        }
        catch (Exception ex)
        {
            return new(
                name,
                allowedServiceName,
                clientTargetName,
                AuthorityALabel(allowedServiceName),
                AuthorityALabel(clientTargetName),
                serviceNames.Contains(clientTargetName),
                credentialMode,
                clientStatusText,
                serverStatusText,
                false,
                false,
                false,
                0,
                protectedMutation,
                null,
                tokenSteps.ToArray(),
                stage,
                ex.GetType().FullName + ": " + ex.Message,
                expectedPolicyAccepted,
                !expectedPolicyAccepted && protectedMutation == 0);
        }
    }

    static int Main(string[] args)
    {
        string user = Environment.GetEnvironmentVariable("SPN_LAB_USER") ?? throw new InvalidOperationException("missing user");
        string password = Environment.GetEnvironmentVariable("SPN_LAB_PASSWORD") ?? throw new InvalidOperationException("missing password");
        string machine = Environment.GetEnvironmentVariable("SPN_LAB_DOMAIN") ?? throw new InvalidOperationException("missing machine");

        const string A = "HTTP/xn--mxa0b.test";
        const string B = "HTTP/xn--mxa8a.test";

        Row[] rows =
        [
            Run("same_a_label", A, A, "valid", true, user, password, machine),
            Run("equivalent_unicode_to_alabel", A, "HTTP/ασ.test", "valid", true, user, password, machine),
            Run("distinct_alabel_collision", A, B, "valid", true, user, password, machine),
            Run("distinct_unicode_collision", "HTTP/ασ.test", "HTTP/ας.test", "valid", true, user, password, machine),
            Run("reverse_distinct_alabel_collision", B, A, "valid", true, user, password, machine),
            Run("unrelated_host", A, "HTTP/unrelated.test", "valid", false, user, password, machine),
            Run("different_service_prefix", A, "HOST/xn--mxa0b.test", "valid", false, user, password, machine),
            Run("wrong_password_same_spn", A, A, "wrong-password", false, user, password, machine),
        ];

        string assemblyPath = typeof(NegotiateAuthentication).Assembly.Location;
        Row[] collisionRows = rows.Where(x => x.Name.Contains("collision", StringComparison.Ordinal)).ToArray();
        Row[] negativeRows = rows.Where(x => !x.ExpectedPolicyAccepted).ToArray();

        var result = new
        {
            schema = "zdb.spn-idna-extended-protection-policy/v1",
            capturedUtc = DateTimeOffset.UtcNow,
            os = RuntimeInformation.OSDescription,
            framework = RuntimeInformation.FrameworkDescription,
            runtime = Environment.Version.ToString(),
            package = "NTLM",
            policyEnforcement = "WhenSupported",
            protectionScenario = "TransportSelected",
            systemNetSecurityAssembly = assemblyPath,
            systemNetSecurityAssemblySha256 = Convert.ToHexString(
                SHA256.HashData(File.ReadAllBytes(assemblyPath))).ToLowerInvariant(),
            extendedProtectionSupported = ExtendedProtectionPolicy.OSSupportsExtendedProtection,
            rows,
            collisionPolicyAccepted = collisionRows.All(x => x.PolicyAccepted && x.ProtectedMutationAfter == 1),
            negativeControlsFailClosed = negativeRows.All(x => !x.PolicyAccepted && x.ProtectedMutationAfter == 0),
            pass = rows.All(x => x.Pass),
        };

        string output = args.Length == 2 && args[0] == "--output" ? args[1] : "matrix.json";
        string json = JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(output, json);
        Console.WriteLine(json);
        return result.pass ? 0 : 7;
    }
}
