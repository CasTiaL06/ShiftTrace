using ShiftTrace.Core.Session;
using ShiftTrace.SecurityAudit;
using Xunit;

namespace ShiftTrace.Tests;

public class ChildLaunchTests
{
    private static readonly string[] Child = { "--child", "window", "--session-id", "s 1" };

    [Fact]
    public void DotnetHost_PrependsTheEntryAssembly()
    {
        var args = ChildLaunch.BuildArguments(@"C:\Program Files\dotnet\dotnet.exe", @"C:\ShiftTrace Test\ShiftTrace.Simulator.dll", Child);
        Assert.Equal(@"C:\ShiftTrace Test\ShiftTrace.Simulator.dll", args[0]);
        Assert.Equal(Child, args.Skip(1).ToArray());
    }

    [Fact]
    public void ApphostExe_DoesNotPrependAnything() =>
        Assert.Equal(Child, ChildLaunch.BuildArguments(@"C:\x\ShiftTrace.Simulator.exe", @"C:\x\ShiftTrace.Simulator.dll", Child).ToArray());

    [Fact]
    public void DotnetHostDetection_IsExactAndCaseInsensitive()
    {
        Assert.True(ChildLaunch.IsDotnetHost(@"C:\Program Files\dotnet\DOTNET.EXE"));
        Assert.True(ChildLaunch.IsDotnetHost("/usr/share/dotnet/dotnet"));
        Assert.False(ChildLaunch.IsDotnetHost(@"C:\tools\dotnetfoo.exe"));
        Assert.False(ChildLaunch.IsDotnetHost(@"C:\dotnet\ShiftTrace.Simulator.exe"));
    }

    [Fact]
    public void DotnetHostWithoutEntryAssembly_Throws()
    {
        Assert.Throws<InvalidOperationException>(() => ChildLaunch.BuildArguments("dotnet.exe", null, Child));
        Assert.Throws<InvalidOperationException>(() => ChildLaunch.BuildArguments("dotnet.exe", "  ", Child));
    }

    [Fact]
    public void ChildArguments_ArePreservedInOrderAndUnquoted()
    {
        var args = ChildLaunch.BuildArguments("dotnet", "/a/b.dll", Child);
        Assert.Equal(Child.Length + 1, args.Count);
        Assert.Equal("s 1", args[^1]);   // boşluklu değer tek argüman olarak kalır (ArgumentList ile aktarılır)
    }
}

public class DllPackageAuditTests
{
    private static string NewDir() { var d = Path.Combine(Path.GetTempPath(), "shifttrace-dllpkg-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(d); return d; }
    private static AuditPolicy Policy() => AuditPolicy.Load(Path.Combine(SourceScannerTests.RepoRoot(), "security", "audit-policy.json"));
    private static List<Finding> Failures(CheckResult r) => r.Findings.Where(f => f.Severity == Severity.Failure).ToList();
    private static void ManagedDll(string dir, string name) => File.Copy(typeof(Audits).Assembly.Location, Path.Combine(dir, name));
    private const string GoodConfig = "{ \"runtimeOptions\": { \"tfm\": \"net10.0\", \"framework\": { \"name\": \"Microsoft.NETCore.App\", \"version\": \"10.0.0\" }, \"configProperties\": { } } }";
    private static void Config(string dir, string stem, string json) => File.WriteAllText(Path.Combine(dir, stem + ".runtimeconfig.json"), json);

    // ---- expect-no-native ----
    [Fact]
    public void CleanDllOnlyPackage_Passes()
    {
        var d = NewDir();
        try
        {
            ManagedDll(d, "ShiftTrace.Fake.dll"); Config(d, "ShiftTrace.Fake", GoodConfig);
            var r = Audits.BinaryScan(new[] { d }, Policy(), Array.Empty<string>(), expectNoNative: true);
            Assert.True(r.Executed); Assert.Empty(Failures(r));
            Assert.True(Audits.PackageModel(new[] { d }).Executed);
        }
        finally { Directory.Delete(d, true); }
    }

    [Fact]
    public void AnyExe_IsRejectedInADllOnlyPackage_EvenIfManaged()
    {
        var d = NewDir();
        try
        {
            ManagedDll(d, "ShiftTrace.Fake.dll"); File.Copy(typeof(Audits).Assembly.Location, Path.Combine(d, "ShiftTrace.Fake.exe"));
            Assert.Contains(Failures(Audits.BinaryScan(new[] { d }, Policy(), Array.Empty<string>(), expectNoNative: true)), f => f.Message.Contains(".exe beklenmez"));
        }
        finally { Directory.Delete(d, true); }
    }

    [Fact]
    public void VerifiedApphost_IsStillRejectedInADllOnlyPackage()
    {
        var d = NewDir();
        try
        {
            var funcs = new[] { "LoadLibraryExW", "LoadLibraryA", "GetProcAddress" };
            ManagedDll(d, "ShiftTrace.Fake.dll");
            File.WriteAllBytes(Path.Combine(d, "ShiftTrace.Fake.exe"), SyntheticApphost.Published(funcs, "ShiftTrace.Fake.dll"));
            var tpl = Path.Combine(d, "..", "tpl-" + Guid.NewGuid().ToString("N") + ".exe"); File.WriteAllBytes(tpl, SyntheticApphost.Template(funcs));
            try { Assert.Contains(Failures(Audits.BinaryScan(new[] { d }, Policy(), new[] { tpl }, expectNoNative: true)), f => f.Message.Contains(".exe beklenmez")); }
            finally { File.Delete(tpl); }
        }
        finally { Directory.Delete(d, true); }
    }

    [Fact]
    public void NativeDll_IsRejectedInADllOnlyPackage()
    {
        var d = NewDir();
        try
        {
            File.WriteAllBytes(Path.Combine(d, "ShiftTrace.Native.dll"), TestPe.Build(new List<TSec> { new(".rdata", SyntheticApphost.ImportBlock(0x1000, "KERNEL32.dll", new[] { "GetTickCount" }), TestPe.RData) }, importSection: 0, importSize: 0x28));
            Assert.Contains(Failures(Audits.BinaryScan(new[] { d }, Policy(), Array.Empty<string>(), expectNoNative: true)), f => f.Message.Contains("yerel (native) dosya beklenmez"));
        }
        finally { Directory.Delete(d, true); }
    }

    [Fact]
    public void ForbiddenPInvokeInManagedDllStillFailsInADllOnlyPackage()
    {
        var d = BinaryScanTests.BuildFixture(tb => tb.DefinePInvokeMethod("OpenProcess", "kernel32.dll", System.Reflection.MethodAttributes.Public | System.Reflection.MethodAttributes.Static | System.Reflection.MethodAttributes.PinvokeImpl,
            System.Reflection.CallingConventions.Standard, typeof(IntPtr), new[] { typeof(uint) }, System.Runtime.InteropServices.CallingConvention.Winapi, System.Runtime.InteropServices.CharSet.Unicode), "ShiftTrace.Fixture");
        try { Assert.Contains(Failures(Audits.BinaryScan(new[] { d }, Policy(), Array.Empty<string>(), expectNoNative: true)), f => f.Message.Contains("Yasaklı P/Invoke")); }
        finally { Directory.Delete(d, true); }
    }

    [Fact]
    public void DefaultModeStillAllowsAVerifiedApphostWhenNotExpectingDllOnly()
    {
        // ApphostVerifier mekanizması korunur (nihai dağıtım için): expectNoNative=false iken doğrulanmış apphost kabul edilir.
        var d = NewDir();
        try
        {
            var funcs = new[] { "LoadLibraryExW", "LoadLibraryA", "GetProcAddress" };
            ManagedDll(d, "ShiftTrace.Fake.dll");
            File.WriteAllBytes(Path.Combine(d, "ShiftTrace.Fake.exe"), SyntheticApphost.Published(funcs, "ShiftTrace.Fake.dll"));
            var tpl = Path.Combine(Path.GetTempPath(), "tpl-" + Guid.NewGuid().ToString("N") + ".exe"); File.WriteAllBytes(tpl, SyntheticApphost.Template(funcs));
            try { Assert.Empty(Failures(Audits.BinaryScan(new[] { d }, Policy(), new[] { tpl }, expectNoNative: false))); }
            finally { File.Delete(tpl); }
        }
        finally { Directory.Delete(d, true); }
    }

    // ---- framework-dependent çalışma modeli ----
    [Fact]
    public void RuntimeConfig_RealPublishShape_IsAccepted()
    {
        var d = NewDir();
        try { ManagedDll(d, "ShiftTrace.Fake.dll"); Config(d, "ShiftTrace.Fake", GoodConfig); Assert.Empty(Failures(Audits.PackageModel(new[] { d }))); }
        finally { Directory.Delete(d, true); }
    }

    [Fact]
    public void RuntimeConfig_WithDesktopFrameworksArray_IsAccepted()
    {
        var d = NewDir();
        try
        {
            ManagedDll(d, "ShiftTrace.Fake.dll");
            Config(d, "ShiftTrace.Fake", "{ \"runtimeOptions\": { \"frameworks\": [ { \"name\": \"Microsoft.NETCore.App\", \"version\": \"10.0.0\" }, { \"name\": \"Microsoft.WindowsDesktop.App\", \"version\": \"10.0.0\" } ] } }");
            Assert.Empty(Failures(Audits.PackageModel(new[] { d })));
        }
        finally { Directory.Delete(d, true); }
    }

    [Fact]
    public void RuntimeConfig_MissingSelfContainedWrongFrameworkInvalidOrOrphan_AreRejected()
    {
        var d = NewDir();
        try
        {
            Assert.Contains(Failures(Audits.PackageModel(new[] { d })), f => f.Message.Contains("runtimeconfig.json yok"));
            ManagedDll(d, "ShiftTrace.Fake.dll");
            Config(d, "ShiftTrace.Fake", "{ \"runtimeOptions\": { \"includedFrameworks\": [ { \"name\": \"Microsoft.NETCore.App\", \"version\": \"10.0.0\" } ] } }");
            Assert.Contains(Failures(Audits.PackageModel(new[] { d })), f => f.Message.Contains("Self-contained"));
            Config(d, "ShiftTrace.Fake", "{ \"runtimeOptions\": { \"framework\": { \"name\": \"Microsoft.NETCore.App\", \"version\": \"8.0.0\" } } }");
            Assert.Contains(Failures(Audits.PackageModel(new[] { d })), f => f.Message.Contains("Beklenmeyen framework"));
            Config(d, "ShiftTrace.Fake", "{ \"runtimeOptions\": { \"framework\": { \"name\": \"Evil.App\", \"version\": \"10.0.0\" } } }");
            Assert.Contains(Failures(Audits.PackageModel(new[] { d })), f => f.Message.Contains("Beklenmeyen framework"));
            Config(d, "ShiftTrace.Fake", "{ bu json değil");
            Assert.Contains(Failures(Audits.PackageModel(new[] { d })), f => f.Message.Contains("okunamadı"));
            Config(d, "ShiftTrace.Orphan", GoodConfig);
            Assert.Contains(Failures(Audits.PackageModel(new[] { d })), f => f.Message.Contains("Yanında ShiftTrace.Orphan.dll yok"));
        }
        finally { Directory.Delete(d, true); }
    }

    [Fact]
    public void PackageModel_MissingDirectory_IsIncomplete() =>
        Assert.False(Audits.PackageModel(new[] { Path.Combine(Path.GetTempPath(), "yok-" + Guid.NewGuid().ToString("N")) }).Executed);

    // ---- CI / betik sözleşmesi (metin tabanlı koruma) ----
    [Fact]
    public void CiAndScripts_UseTheDllBasedPackagingContract()
    {
        var root = SourceScannerTests.RepoRoot();
        var ci = File.ReadAllText(Path.Combine(root, ".github", "workflows", "ci.yml"));
        var package = File.ReadAllText(Path.Combine(root, "scripts", "package.ps1"));
        var audit = File.ReadAllText(Path.Combine(root, "scripts", "audit.ps1"));
        Assert.Contains("package.ps1 -NoAppHost", ci);
        Assert.Contains("-ExpectNoNative", ci);
        Assert.Contains("audit-report.md", ci);
        Assert.Contains("UseAppHost=false", package);
        Assert.Contains("$WithAppHost", package);
        Assert.Contains("--expect-no-native", audit);
    }

    [Fact]
    public void ApphostVerifierMechanism_IsKeptInThePolicyAndTool()
    {
        var policy = Policy();
        Assert.Equal(new[] { "LoadLibraryExW", "LoadLibraryA", "GetProcAddress" }, policy.ApphostTolerated.ToArray());
        Assert.Contains("LoadLibraryA", policy.ForbiddenSourceTokens);
        Assert.Contains("LoadLibraryW", policy.ForbiddenSourceTokens);
        Assert.Equal(ApphostOutcome.Rejected, ApphostVerifier.Verify(Path.Combine(Path.GetTempPath(), "yok.exe"), Array.Empty<string>(), policy).Outcome);
    }
}
