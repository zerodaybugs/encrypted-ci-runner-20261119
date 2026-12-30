using System.Formats.Asn1;
using System.Runtime.InteropServices;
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
        CertificateRequest rootRequest = new($"CN=Core-Root-{suffix}", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 2, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
        rootRequest.CertificateExtensions.Add(CertificatePolicies(RequiredPolicy));
        using X509Certificate2 root = rootRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(7));

        using RSA intermediateKey = RSA.Create(2048);
        CertificateRequest intermediateRequest = new($"CN=Core-Intermediate-{suffix}", intermediateKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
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
            ManagedResult managed = BuildManaged(root, intermediate, leaf);
            NativeResult native = NativeChain.Build(root, intermediate, leaf);
            rows.Add(new
            {
                name,
                leafHasCertificatePolicies = leaf.Extensions.Cast<X509Extension>().Any(e => e.Oid?.Value == "2.5.29.32"),
                managed,
                native,
            });
        }

        var output = new
        {
            schema = "msrc.dotnet.x509.native-windows-core.v1",
            framework = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription,
            runtimeVersion = Environment.Version.ToString(),
            os = System.Runtime.InteropServices.RuntimeInformation.OSDescription,
            cryptoAssembly = typeof(X509Chain).Assembly.FullName,
            cryptoAssemblyLocation = typeof(X509Chain).Assembly.Location,
            cryptoAssemblySha256 = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(typeof(X509Chain).Assembly.Location))).ToLowerInvariant(),
            requiredCertificatePolicy = RequiredPolicy,
            requiredApplicationPolicy = ServerAuth,
            rows,
        };
        Console.WriteLine(JsonSerializer.Serialize(output, new JsonSerializerOptions { WriteIndented = true }));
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

    private static ManagedResult BuildManaged(X509Certificate2 root, X509Certificate2 intermediate, X509Certificate2 leaf)
    {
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
        return new ManagedResult(accepted, exception, chain.ChainStatus.Select(x => x.Status.ToString()).ToArray());
    }

    private static X509Extension CertificatePolicies(params string[] policies)
    {
        AsnWriter writer = new(AsnEncodingRules.DER); writer.PushSequence();
        foreach (string oid in policies) { writer.PushSequence(); writer.WriteObjectIdentifier(oid); writer.PopSequence(); }
        writer.PopSequence(); return new X509Extension("2.5.29.32", writer.Encode(), critical: true);
    }

    private static byte[] Serial() { byte[] x = RandomNumberGenerator.GetBytes(16); x[0] &= 0x7F; if (x.All(b => b == 0)) x[^1] = 1; return x; }
    private sealed record ManagedResult(bool Accepted, string? Exception, string[] Status);
    private sealed record NativeResult(bool ApiCallSucceeded, bool Accepted, uint ErrorStatus, string ErrorStatusHex, int LastWin32Error, string? Exception);

    private static class NativeChain
    {
        private const int MatchAnd = 0;
        private const uint CacheOnlyUrlRetrieval = 0x00000004;
        private const uint DisableAia = 0x00002000;

        [StructLayout(LayoutKind.Sequential)] private struct CTL_USAGE { public int Count; public IntPtr Oids; }
        [StructLayout(LayoutKind.Sequential)] private struct CERT_USAGE_MATCH { public int Type; public CTL_USAGE Usage; }
        [StructLayout(LayoutKind.Sequential)] private struct CERT_CHAIN_PARA
        {
            public int Size;
            public CERT_USAGE_MATCH RequestedUsage;
            public CERT_USAGE_MATCH RequestedIssuancePolicy;
            public int UrlRetrievalTimeout;
            public int CheckFreshness;
            public int FreshnessTime;
            public IntPtr CacheResync;
            public IntPtr StrongSign;
            public int StrongSignFlags;
        }
        [StructLayout(LayoutKind.Sequential)] private struct TRUST_STATUS { public uint ErrorStatus; public uint InfoStatus; }
        [StructLayout(LayoutKind.Sequential)] private struct CHAIN_CONTEXT_HEAD { public uint Size; public TRUST_STATUS TrustStatus; }

        [DllImport("crypt32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CertGetCertificateChain(IntPtr engine, IntPtr certificate, IntPtr time, IntPtr additionalStore, ref CERT_CHAIN_PARA parameters, uint flags, IntPtr reserved, out IntPtr context);
        [DllImport("crypt32.dll")] private static extern void CertFreeCertificateChain(IntPtr context);

        public static NativeResult Build(X509Certificate2 root, X509Certificate2 intermediate, X509Certificate2 leaf)
        {
            using X509Certificate2 rootPublic = X509CertificateLoader.LoadCertificate(root.Export(X509ContentType.Cert));
            using X509Certificate2 intermediatePublic = X509CertificateLoader.LoadCertificate(intermediate.Export(X509ContentType.Cert));
            using X509Store rootStore = new(StoreName.Root, StoreLocation.CurrentUser);
            using X509Store caStore = new(StoreName.CertificateAuthority, StoreLocation.CurrentUser);
            IntPtr chain = IntPtr.Zero, usageArray = IntPtr.Zero, policyArray = IntPtr.Zero;
            List<IntPtr> strings = [];
            try
            {
                rootStore.Open(OpenFlags.ReadWrite); caStore.Open(OpenFlags.ReadWrite);
                rootStore.Add(rootPublic); caStore.Add(intermediatePublic);
                usageArray = Allocate([ServerAuth], strings); policyArray = Allocate([RequiredPolicy], strings);
                CERT_CHAIN_PARA p = new()
                {
                    Size = Marshal.SizeOf<CERT_CHAIN_PARA>(),
                    RequestedUsage = new CERT_USAGE_MATCH { Type = MatchAnd, Usage = new CTL_USAGE { Count = 1, Oids = usageArray } },
                    RequestedIssuancePolicy = new CERT_USAGE_MATCH { Type = MatchAnd, Usage = new CTL_USAGE { Count = 1, Oids = policyArray } },
                };
#pragma warning disable SYSLIB0026
                bool called = CertGetCertificateChain(IntPtr.Zero, leaf.Handle, IntPtr.Zero, IntPtr.Zero, ref p, CacheOnlyUrlRetrieval | DisableAia, IntPtr.Zero, out chain);
#pragma warning restore SYSLIB0026
                int last = Marshal.GetLastWin32Error();
                if (!called || chain == IntPtr.Zero) return new NativeResult(called, false, 0, "0x00000000", last, null);
                CHAIN_CONTEXT_HEAD head = Marshal.PtrToStructure<CHAIN_CONTEXT_HEAD>(chain);
                return new NativeResult(true, head.TrustStatus.ErrorStatus == 0, head.TrustStatus.ErrorStatus, $"0x{head.TrustStatus.ErrorStatus:X8}", last, null);
            }
            catch (Exception ex) { return new NativeResult(false, false, 0, "0x00000000", Marshal.GetLastWin32Error(), ex.GetType().FullName + ": " + ex.Message); }
            finally
            {
                if (chain != IntPtr.Zero) CertFreeCertificateChain(chain);
                foreach (IntPtr s in strings) Marshal.FreeCoTaskMem(s);
                if (usageArray != IntPtr.Zero) Marshal.FreeHGlobal(usageArray);
                if (policyArray != IntPtr.Zero) Marshal.FreeHGlobal(policyArray);
                try { caStore.Remove(intermediatePublic); } catch { }
                try { rootStore.Remove(rootPublic); } catch { }
            }
        }
        private static IntPtr Allocate(string[] oids, List<IntPtr> strings)
        {
            IntPtr array = Marshal.AllocHGlobal(IntPtr.Size * oids.Length);
            for (int i = 0; i < oids.Length; i++) { IntPtr s = Marshal.StringToCoTaskMemAnsi(oids[i]); strings.Add(s); Marshal.WriteIntPtr(array, i * IntPtr.Size, s); }
            return array;
        }
    }
}
