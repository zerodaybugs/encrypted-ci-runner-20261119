using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

internal static class Program
{
    private const string RequiredPolicy = "1.2.3.4";
    private const string WrongPolicy = "1.2.3.5";
    private const string ServerAuth = "1.3.6.1.5.5.7.3.1";

    public static int Main()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        string suffix = Guid.NewGuid().ToString("N");
        using RSA rootKey = RSA.Create(2048);
        CertificateRequest rootRequest = new($"CN=Managed-Root-{suffix}", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 2, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
        rootRequest.CertificateExtensions.Add(CertificatePolicies(RequiredPolicy));
        using X509Certificate2 root = rootRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(7));

        using RSA intermediateKey = RSA.Create(2048);
        CertificateRequest intermediateRequest = new($"CN=Managed-Intermediate-{suffix}", intermediateKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        intermediateRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 1, true));
        intermediateRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        intermediateRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(intermediateRequest.PublicKey, false));
        intermediateRequest.CertificateExtensions.Add(CertificatePolicies(RequiredPolicy));
        using X509Certificate2 intermediatePublic = intermediateRequest.Create(root, now.AddHours(-12), now.AddDays(6), Serial());
        using X509Certificate2 intermediate = intermediatePublic.CopyWithPrivateKey(intermediateKey);

        var rows = new List<object>();
        foreach ((string name, string[]? policies) in new[]
        {
            ("valid-requested-policy", new[] { RequiredPolicy }),
            ("leaf-missing-certificatePolicies", (string[]?)null),
            ("leaf-wrong-policy", new[] { WrongPolicy }),
        })
        {
            using X509Certificate2 leaf = CreateLeaf(name, policies, intermediate, now, suffix);
            using X509Chain chain = new();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(root);
            chain.ChainPolicy.ExtraStore.Add(intermediate);
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.DisableCertificateDownloads = true;
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
            chain.ChainPolicy.CertificatePolicy.Add(new Oid(RequiredPolicy));
            chain.ChainPolicy.ApplicationPolicy.Add(new Oid(ServerAuth));
            bool accepted = false; string? exception = null;
            try { accepted = chain.Build(leaf); }
            catch (Exception ex) { exception = ex.GetType().FullName + ": " + ex.Message; }
            rows.Add(new
            {
                name,
                leafHasCertificatePolicies = leaf.Extensions.Cast<X509Extension>().Any(e => e.Oid?.Value == "2.5.29.32"),
                accepted,
                exception,
                chainStatus = chain.ChainStatus.Select(x => x.Status.ToString()).ToArray(),
                elements = chain.ChainElements.Cast<X509ChainElement>().Select((e, i) => new { index = i, subject = e.Certificate.Subject, status = e.ChainElementStatus.Select(x => x.Status.ToString()).ToArray() }).ToArray(),
            });
        }

        Console.WriteLine(JsonSerializer.Serialize(new
        {
            schema = "msrc.dotnet.x509.windows-managed-policy-core.v1",
            framework = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription,
            runtimeVersion = Environment.Version.ToString(),
            os = System.Runtime.InteropServices.RuntimeInformation.OSDescription,
            cryptoAssembly = typeof(X509Chain).Assembly.FullName,
            cryptoAssemblyLocation = typeof(X509Chain).Assembly.Location,
            cryptoAssemblySha256 = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(typeof(X509Chain).Assembly.Location))).ToLowerInvariant(),
            requiredCertificatePolicy = RequiredPolicy,
            requiredApplicationPolicy = ServerAuth,
            rows,
        }, new JsonSerializerOptions { WriteIndented = true }));
        return 0;
    }

    private static X509Certificate2 CreateLeaf(string name, string[]? policies, X509Certificate2 issuer, DateTimeOffset now, string suffix)
    {
        using RSA key = RSA.Create(2048);
        CertificateRequest request = new($"CN={name}-{suffix}.policy.test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        OidCollection eku = new(); eku.Add(new Oid(ServerAuth));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(eku, false));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        if (policies is not null) request.CertificateExtensions.Add(CertificatePolicies(policies));
        return request.Create(issuer, now.AddHours(-6), now.AddDays(5), Serial());
    }

    private static X509Extension CertificatePolicies(params string[] policies)
    {
        AsnWriter writer = new(AsnEncodingRules.DER); writer.PushSequence();
        foreach (string oid in policies) { writer.PushSequence(); writer.WriteObjectIdentifier(oid); writer.PopSequence(); }
        writer.PopSequence(); return new X509Extension("2.5.29.32", writer.Encode(), critical: true);
    }
    private static byte[] Serial() { byte[] x = RandomNumberGenerator.GetBytes(16); x[0] &= 0x7F; if (x.All(b => b == 0)) x[^1] = 1; return x; }
}
