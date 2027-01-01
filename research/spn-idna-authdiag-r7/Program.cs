using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

record Step(int Number, string Side, string Status, int InputBytes, int OutputBytes);
record Attempt(
    string Package,
    string TargetName,
    string ClientCredentialMode,
    string ServerCredentialMode,
    string? ClientFinalStatus,
    string? ServerFinalStatus,
    bool ClientAuthenticated,
    bool ServerAuthenticated,
    bool ServerCompleted,
    string? RemoteIdentitySha256,
    Step[] Steps,
    string? ErrorStage,
    string? Error);

static class Program
{
    static NetworkCredential Credential(string mode, string user, string password, string machine) => mode switch
    {
        "default" => CredentialCache.DefaultNetworkCredentials,
        "domain" => new NetworkCredential(user, password, machine),
        "dot" => new NetworkCredential(user, password, "."),
        "empty" => new NetworkCredential(user, password, string.Empty),
        "qualified" => new NetworkCredential($"{machine}\\{user}", password, string.Empty),
        _ => throw new ArgumentOutOfRangeException(nameof(mode)),
    };

    static Attempt Run(string package, string targetName, string clientMode, string serverMode, string user, string password, string machine)
    {
        var steps = new List<Step>();
        string stage = "construct";
        string? clientStatusText = null;
        string? serverStatusText = null;

        try
        {
            using var client = new NegotiateAuthentication(new NegotiateAuthenticationClientOptions
            {
                Package = package,
                Credential = Credential(clientMode, user, password, machine),
                TargetName = targetName,
                RequiredProtectionLevel = ProtectionLevel.None,
                RequireMutualAuthentication = false,
            });

            using var server = new NegotiateAuthentication(new NegotiateAuthenticationServerOptions
            {
                Package = package,
                Credential = Credential(serverMode, user, password, machine),
                RequiredProtectionLevel = ProtectionLevel.None,
            });

            stage = "client-initial";
            byte[]? clientToken = client.GetOutgoingBlob(ReadOnlySpan<byte>.Empty, out var clientStatus);
            clientStatusText = clientStatus.ToString();
            steps.Add(new(1, "client", clientStatusText, 0, clientToken?.Length ?? 0));

            NegotiateAuthenticationStatusCode serverStatus = NegotiateAuthenticationStatusCode.GenericFailure;
            for (int i = 1; i <= 20 && clientToken is not null; i++)
            {
                stage = $"server-{i}";
                byte[]? serverToken = server.GetOutgoingBlob(clientToken, out serverStatus);
                serverStatusText = serverStatus.ToString();
                steps.Add(new(i, "server", serverStatusText, clientToken.Length, serverToken?.Length ?? 0));

                if (serverStatus == NegotiateAuthenticationStatusCode.Completed)
                {
                    if (serverToken is { Length: > 0 })
                    {
                        stage = "client-final";
                        byte[]? finalToken = client.GetOutgoingBlob(serverToken, out clientStatus);
                        clientStatusText = clientStatus.ToString();
                        steps.Add(new(i + 1, "client-final", clientStatusText, serverToken.Length, finalToken?.Length ?? 0));
                    }
                    break;
                }

                if (serverStatus != NegotiateAuthenticationStatusCode.ContinueNeeded || serverToken is null)
                {
                    break;
                }

                stage = $"client-{i}";
                clientToken = client.GetOutgoingBlob(serverToken, out clientStatus);
                clientStatusText = clientStatus.ToString();
                steps.Add(new(i + 1, "client", clientStatusText, serverToken.Length, clientToken?.Length ?? 0));
                if (clientStatus != NegotiateAuthenticationStatusCode.ContinueNeeded && clientStatus != NegotiateAuthenticationStatusCode.Completed)
                {
                    break;
                }
            }

            string? identityHash = null;
            if (serverStatus == NegotiateAuthenticationStatusCode.Completed)
            {
                string name = server.RemoteIdentity.Name ?? string.Empty;
                identityHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(name))).ToLowerInvariant();
            }

            return new(
                package,
                targetName,
                clientMode,
                serverMode,
                clientStatusText,
                serverStatusText,
                client.IsAuthenticated,
                server.IsAuthenticated,
                serverStatus == NegotiateAuthenticationStatusCode.Completed,
                identityHash,
                steps.ToArray(),
                null,
                null);
        }
        catch (Exception ex)
        {
            return new(
                package,
                targetName,
                clientMode,
                serverMode,
                clientStatusText,
                serverStatusText,
                false,
                false,
                false,
                null,
                steps.ToArray(),
                stage,
                ex.GetType().FullName + ": " + ex.Message);
        }
    }

    static int Main(string[] args)
    {
        string user = Environment.GetEnvironmentVariable("SPN_LAB_USER") ?? throw new InvalidOperationException("missing user");
        string password = Environment.GetEnvironmentVariable("SPN_LAB_PASSWORD") ?? throw new InvalidOperationException("missing password");
        string machine = Environment.GetEnvironmentVariable("SPN_LAB_DOMAIN") ?? throw new InvalidOperationException("missing machine");

        string[] packages = ["NTLM", "Negotiate"];
        string[] targets = ["HOST/localhost", "HTTP/xn--mxa0b.test"];
        string[] clientModes = ["domain", "dot", "empty", "qualified", "default"];
        string[] serverModes = ["default", "domain", "dot", "empty", "qualified"];

        var attempts = new List<Attempt>();
        foreach (string package in packages)
        foreach (string target in targets)
        foreach (string clientMode in clientModes)
        foreach (string serverMode in serverModes)
            attempts.Add(Run(package, target, clientMode, serverMode, user, password, machine));

        var successes = attempts.Where(x => x.ServerCompleted).ToArray();
        var result = new
        {
            schema = "zdb.spn-idna-authdiag/v1",
            capturedUtc = DateTimeOffset.UtcNow,
            runtime = Environment.Version.ToString(),
            machine,
            attemptCount = attempts.Count,
            successCount = successes.Length,
            successfulTopologies = successes.Select(x => new
            {
                x.Package,
                x.TargetName,
                x.ClientCredentialMode,
                x.ServerCredentialMode,
                x.ClientFinalStatus,
                x.ServerFinalStatus,
                x.RemoteIdentitySha256,
            }),
            attempts,
            pass = successes.Length > 0,
        };

        string output = args.Length == 2 && args[0] == "--output" ? args[1] : "authdiag.json";
        string json = JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(output, json);
        Console.WriteLine(json);
        return successes.Length > 0 ? 0 : 7;
    }
}
