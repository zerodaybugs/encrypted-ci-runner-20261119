using System.Formats.Asn1;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

internal static class Program
{
    private const string RequiredPolicy = "1.2.3.4";
    private const string WrongPolicy = "1.2.3.5";
    private const string AnyPolicy = "2.5.29.32.0";
    private const string ServerAuth = "1.3.6.1.5.5.7.3.1";

    private sealed record PolicyCase(string Name, string[]? LeafPolicies, string[]? IntermediatePolicies, string[]? RootPolicies);

    public static int Main()
    {
        PolicyCase[] cases =
        [
            new("valid-requested-policy", [RequiredPolicy], [RequiredPolicy], [RequiredPolicy]),
            new("leaf-missing-certificatePolicies", null, [RequiredPolicy], [RequiredPolicy]),
            new("intermediate-missing-certificatePolicies", [RequiredPolicy], null, [RequiredPolicy]),
            new("root-missing-certificatePolicies", [RequiredPolicy], [RequiredPolicy], null),
            new("leaf-wrong-policy", [WrongPolicy], [RequiredPolicy], [RequiredPolicy]),
            new("intermediate-wrong-policy", [RequiredPolicy], [WrongPolicy], [RequiredPolicy]),
            new("leaf-explicit-anyPolicy", [AnyPolicy], [RequiredPolicy], [RequiredPolicy]),
            new("intermediate-explicit-anyPolicy", [RequiredPolicy], [AnyPolicy], [RequiredPolicy]),
            new("all-non-anchor-missing", null, null, [RequiredPolicy]),
        ];

        List<object> rows = [];
        foreach (PolicyCase testCase in cases)
        {
            using ChainFixture fixture = ChainFixture.Create(testCase);
            ManagedResult managed = BuildManaged(fixture);
            NativeResult? native = OperatingSystem.IsWindows() ? NativeChain.Build(fixture) : null;

            rows.Add(new
            {
                testCase.Name,
                leafHasCertificatePolicies = HasPolicies(fixture.Leaf),
                intermediateHasCertificatePolicies = HasPolicies(fixture.Intermediate),
                rootHasCertificatePolicies = HasPolicies(fixture.Root),
                managed,
                native,
            });
        }

        var output = new
        {
            schema = "msrc.dotnet.x509.windows-policy-oracle.v2",
            framework = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription,
            runtimeVersion = Environment.Version.ToString(),
            os = System.Runtime.InteropServices.RuntimeInformation.OSDescription,
            architecture = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture.ToString(),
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

    private static bool HasPolicies(X509Certificate2 cert) => cert.Extensions.Cast<X509Extension>().Any(e => e.Oid?.Value == "2.5.29.32");

    private static ManagedResult BuildManaged(ChainFixture fixture)
    {
        using X509Chain chain = new();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(fixture.Root);
        chain.ChainPolicy.ExtraStore.Add(fixture.Intermediate);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
        chain.ChainPolicy.CertificatePolicy.Add(new Oid(RequiredPolicy));
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid(ServerAuth));

        bool accepted = false;
        string? exception = null;
        try
        {
            accepted = chain.Build(fixture.Leaf);
        }
        catch (Exception ex)
        {
            exception = ex.GetType().FullName + ": " + ex.Message;
        }

        return new ManagedResult(
            accepted,
            exception,
            chain.ChainStatus.Select(s => s.Status.ToString()).ToArray(),
            chain.ChainElements.Cast<X509ChainElement>().Select((e, i) => new ElementResult(
                i,
                e.Certificate.Subject,
                e.Certificate.Thumbprint,
                e.ChainElementStatus.Select(s => s.Status.ToString()).ToArray())).ToArray());
    }

    private static X509Extension CertificatePolicies(params string[] policies)
    {
        AsnWriter writer = new(AsnEncodingRules.DER);
        writer.PushSequence();
        foreach (string oid in policies)
        {
            writer.PushSequence();
            writer.WriteObjectIdentifier(oid);
            writer.PopSequence();
        }
        writer.PopSequence();
        return new X509Extension("2.5.29.32", writer.Encode(), critical: true);
    }

    private static byte[] Serial()
    {
        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        if (serial.All(b => b == 0)) serial[^1] = 1;
        return serial;
    }

    private sealed class ChainFixture : IDisposable
    {
        public X509Certificate2 Root { get; }
        public X509Certificate2 Intermediate { get; }
        public X509Certificate2 Leaf { get; }

        private ChainFixture(X509Certificate2 root, X509Certificate2 intermediate, X509Certificate2 leaf)
        {
            Root = root;
            Intermediate = intermediate;
            Leaf = leaf;
        }

        public static ChainFixture Create(PolicyCase testCase)
        {
            string suffix = Guid.NewGuid().ToString("N");
            DateTimeOffset now = DateTimeOffset.UtcNow;

            using RSA rootKey = RSA.Create(2048);
            CertificateRequest rootRequest = new($"CN={testCase.Name}-Root-{suffix}", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 2, true));
            rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
            if (testCase.RootPolicies is not null) rootRequest.CertificateExtensions.Add(CertificatePolicies(testCase.RootPolicies));
            X509Certificate2 root = rootRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));

            using RSA intermediateKey = RSA.Create(2048);
            CertificateRequest intermediateRequest = new($"CN={testCase.Name}-Intermediate-{suffix}", intermediateKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            intermediateRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 1, true));
            intermediateRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            intermediateRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(intermediateRequest.PublicKey, false));
            if (testCase.IntermediatePolicies is not null) intermediateRequest.CertificateExtensions.Add(CertificatePolicies(testCase.IntermediatePolicies));
            X509Certificate2 intermediatePublic = intermediateRequest.Create(root, now.AddHours(-12), now.AddDays(20), Serial());
            X509Certificate2 intermediate = intermediatePublic.CopyWithPrivateKey(intermediateKey);
            intermediatePublic.Dispose();

            using RSA leafKey = RSA.Create(2048);
            CertificateRequest leafRequest = new($"CN={testCase.Name}.policy.test", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
            OidCollection eku = new();
            eku.Add(new Oid(ServerAuth));
            leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(eku, false));
            SubjectAlternativeNameBuilder san = new();
            san.AddDnsName($"{testCase.Name}.policy.test");
            leafRequest.CertificateExtensions.Add(san.Build());
            leafRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(leafRequest.PublicKey, false));
            if (testCase.LeafPolicies is not null) leafRequest.CertificateExtensions.Add(CertificatePolicies(testCase.LeafPolicies));
            X509Certificate2 leaf = leafRequest.Create(intermediate, now.AddHours(-6), now.AddDays(10), Serial());

            return new ChainFixture(root, intermediate, leaf);
        }

        public void Dispose()
        {
            Leaf.Dispose();
            Intermediate.Dispose();
            Root.Dispose();
        }
    }

    private sealed record ManagedResult(bool Accepted, string? Exception, string[] ChainStatus, ElementResult[] Elements);
    private sealed record ElementResult(int Index, string Subject, string Thumbprint, string[] Status);

    private sealed record NativeResult(
        bool ApiCallSucceeded,
        bool Accepted,
        uint ErrorStatus,
        string ErrorStatusHex,
        uint InfoStatus,
        string InfoStatusHex,
        int LastWin32Error,
        string? Exception);

    private static class NativeChain
    {
        private const int UsageMatchTypeAnd = 0;

        [StructLayout(LayoutKind.Sequential)]
        private struct CTL_USAGE
        {
            public int cUsageIdentifier;
            public IntPtr rgpszUsageIdentifier;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct CERT_USAGE_MATCH
        {
            public int dwType;
            public CTL_USAGE Usage;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct CERT_CHAIN_PARA
        {
            public int cbSize;
            public CERT_USAGE_MATCH RequestedUsage;
            public CERT_USAGE_MATCH RequestedIssuancePolicy;
            public int dwUrlRetrievalTimeout;
            public int fCheckRevocationFreshnessTime;
            public int dwRevocationFreshnessTime;
            public IntPtr pftCacheResync;
            public IntPtr pStrongSignPara;
            public int dwStrongSignFlags;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct CERT_TRUST_STATUS
        {
            public uint dwErrorStatus;
            public uint dwInfoStatus;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct CERT_CHAIN_CONTEXT
        {
            public uint cbSize;
            public CERT_TRUST_STATUS TrustStatus;
            public uint cChain;
            public IntPtr rgpChain;
            public uint cLowerQualityChainContext;
            public IntPtr rgpLowerQualityChainContext;
            [MarshalAs(UnmanagedType.Bool)] public bool fHasRevocationFreshnessTime;
            public uint dwRevocationFreshnessTime;
            public uint dwCreateFlags;
            public Guid ChainId;
        }

        [DllImport("crypt32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CertGetCertificateChain(
            IntPtr hChainEngine,
            IntPtr pCertContext,
            IntPtr pTime,
            IntPtr hAdditionalStore,
            ref CERT_CHAIN_PARA pChainPara,
            uint dwFlags,
            IntPtr pvReserved,
            out IntPtr ppChainContext);

        [DllImport("crypt32.dll")]
        private static extern void CertFreeCertificateChain(IntPtr pChainContext);

        public static NativeResult Build(ChainFixture fixture)
        {
            X509Certificate2 rootPublic = X509CertificateLoader.LoadCertificate(fixture.Root.Export(X509ContentType.Cert));
            X509Certificate2 intermediatePublic = X509CertificateLoader.LoadCertificate(fixture.Intermediate.Export(X509ContentType.Cert));
            using X509Store rootStore = new(StoreName.Root, StoreLocation.CurrentUser);
            using X509Store caStore = new(StoreName.CertificateAuthority, StoreLocation.CurrentUser);
            IntPtr chainContext = IntPtr.Zero;
            List<IntPtr> allocatedStrings = [];
            IntPtr requestedUsageArray = IntPtr.Zero;
            IntPtr requestedIssuanceArray = IntPtr.Zero;

            try
            {
                rootStore.Open(OpenFlags.ReadWrite);
                caStore.Open(OpenFlags.ReadWrite);
                rootStore.Add(rootPublic);
                caStore.Add(intermediatePublic);

                requestedUsageArray = AllocateOidArray([ServerAuth], allocatedStrings);
                requestedIssuanceArray = AllocateOidArray([RequiredPolicy], allocatedStrings);

                CERT_CHAIN_PARA chainPara = new()
                {
                    cbSize = Marshal.SizeOf<CERT_CHAIN_PARA>(),
                    RequestedUsage = new CERT_USAGE_MATCH
                    {
                        dwType = UsageMatchTypeAnd,
                        Usage = new CTL_USAGE { cUsageIdentifier = 1, rgpszUsageIdentifier = requestedUsageArray },
                    },
                    RequestedIssuancePolicy = new CERT_USAGE_MATCH
                    {
                        dwType = UsageMatchTypeAnd,
                        Usage = new CTL_USAGE { cUsageIdentifier = 1, rgpszUsageIdentifier = requestedIssuanceArray },
                    },
                };

#pragma warning disable SYSLIB0026
                bool callSucceeded = CertGetCertificateChain(
                    IntPtr.Zero,
                    fixture.Leaf.Handle,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    ref chainPara,
                    0,
                    IntPtr.Zero,
                    out chainContext);
#pragma warning restore SYSLIB0026
                int lastError = Marshal.GetLastWin32Error();

                if (!callSucceeded || chainContext == IntPtr.Zero)
                {
                    return new NativeResult(callSucceeded, false, 0, "0x00000000", 0, "0x00000000", lastError, null);
                }

                CERT_CHAIN_CONTEXT context = Marshal.PtrToStructure<CERT_CHAIN_CONTEXT>(chainContext);
                return new NativeResult(
                    callSucceeded,
                    context.TrustStatus.dwErrorStatus == 0,
                    context.TrustStatus.dwErrorStatus,
                    $"0x{context.TrustStatus.dwErrorStatus:X8}",
                    context.TrustStatus.dwInfoStatus,
                    $"0x{context.TrustStatus.dwInfoStatus:X8}",
                    lastError,
                    null);
            }
            catch (Exception ex)
            {
                return new NativeResult(false, false, 0, "0x00000000", 0, "0x00000000", Marshal.GetLastWin32Error(), ex.GetType().FullName + ": " + ex.Message);
            }
            finally
            {
                if (chainContext != IntPtr.Zero) CertFreeCertificateChain(chainContext);
                foreach (IntPtr p in allocatedStrings) Marshal.FreeCoTaskMem(p);
                if (requestedUsageArray != IntPtr.Zero) Marshal.FreeHGlobal(requestedUsageArray);
                if (requestedIssuanceArray != IntPtr.Zero) Marshal.FreeHGlobal(requestedIssuanceArray);
                try { caStore.Remove(intermediatePublic); } catch { }
                try { rootStore.Remove(rootPublic); } catch { }
                intermediatePublic.Dispose();
                rootPublic.Dispose();
            }
        }

        private static IntPtr AllocateOidArray(string[] oids, List<IntPtr> allocatedStrings)
        {
            IntPtr array = Marshal.AllocHGlobal(IntPtr.Size * oids.Length);
            for (int i = 0; i < oids.Length; i++)
            {
                IntPtr value = Marshal.StringToCoTaskMemAnsi(oids[i]);
                allocatedStrings.Add(value);
                Marshal.WriteIntPtr(array, i * IntPtr.Size, value);
            }
            return array;
        }
    }
}
