using System.Diagnostics;
using System.Reflection;
using System.Reflection.Emit;
using System.Runtime.InteropServices;
using ShiftTrace.SecurityAudit;
using Xunit;

namespace ShiftTrace.Tests;

public class SourceScannerTests
{
    private static readonly string[] Tokens = { "OpenProcess", "WriteProcessMemory", "SendInput", "keybd_event", "Process.GetProcessById", "PostMessage" };
    private static List<SourceScanner.Hit> Scan(string src) => SourceScanner.Scan(src, Tokens);

    [Fact] public void DetectsRealUsage() => Assert.Equal(1, Scan("class A { void M() { OpenProcess(0, false, 1); } }").Count);
    [Fact] public void IgnoresLineAndBlockComments() => Assert.Empty(Scan("// OpenProcess\n/* WriteProcessMemory\n SendInput */\nclass A {}"));

    [Fact]
    public void IgnoresRegularVerbatimInterpolatedAndRawStrings()
    {
        var src = "var a = \"OpenProcess\"; var b = @\"SendInput\"; var c = $\"{x} keybd_event\"; var d = \"\"\"\nWriteProcessMemory\n\"\"\";";
        Assert.Empty(Scan(src));
    }

    [Fact]
    public void DetectsDllImportEntryPointEvenInsideString()
    {
        var hits = Scan("[DllImport(\"kernel32.dll\", EntryPoint = \"OpenProcess\")] static extern IntPtr Foo();");
        Assert.Equal(1, hits.Count); Assert.Equal("entrypoint", hits[0].Kind);
    }

    [Fact] public void DetectsDottedManagedCallsEvenWithWhitespace() { Assert.Equal(1, Scan("var p = Process.GetProcessById(5);").Count); Assert.Equal(1, Scan("var p = Process . GetProcessById(5);").Count); }

    [Fact]
    public void DoesNotFlagLongerIdentifiers()
    {
        Assert.Empty(Scan("MyOpenProcessHelper(); PostThreadMessageW(1,2,3,4); OpenProcessCount++;"));
    }

    [Fact] public void ReportsCorrectLineNumber() => Assert.Equal(3, Scan("class A\n{\n  void M() { SendInput(); }\n}").Single().Line);

    [Fact]
    public void StripKeepsLineCount()
    {
        var src = "a\n/* x\ny */\n\"s\"\nb";
        Assert.Equal(src.Count(c => c == '\n'), SourceScanner.StripCommentsAndStrings(src).Count(c => c == '\n'));
    }

    [Fact]
    public void Allowlist_IsProjectAndApiSpecific()
    {
        var p = PolicyFactory.Make(allow: new() { new AllowEntry("tools/Sim", "Process.Start", "test") });
        Assert.True(p.IsAllowed("tools/Sim", "Process.Start"));
        Assert.False(p.IsAllowed("tools/Other", "Process.Start"));
        Assert.False(p.IsAllowed("tools/Sim", "OpenProcess"));
    }

    [Fact]
    public void RepositoryPolicy_ForbidsTheCoreDangerousApis()
    {
        var policy = AuditPolicy.Load(Path.Combine(RepoRoot(), "security", "audit-policy.json"));
        foreach (var t in new[] { "OpenProcess", "QueryFullProcessImageName", "WINEVENT_INCONTEXT", "SetWindowsHookEx", "SendInput", "ReadProcessMemory" })
            Assert.True(policy.ForbiddenSourceTokens.Contains(t));
    }

    internal static string RepoRoot()
    {
        var env = Environment.GetEnvironmentVariable("SHIFTTRACE_REPO_ROOT");
        if (!string.IsNullOrEmpty(env)) return env;
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d is not null && !File.Exists(Path.Combine(d.FullName, "security", "audit-policy.json"))) d = d.Parent;
        return d?.FullName ?? throw new DirectoryNotFoundException("Depo kökü bulunamadı.");
    }
}

internal static class PolicyFactory
{
    public static AuditPolicy Make(List<AllowEntry>? allow = null, List<DependencyEntry>? deps = null) => new(
        new() { "OpenProcess" }, new() { "Process::GetProcessById" }, new() { "DeviceIoControl" }, allow ?? new(), new() { "GetProcAddress" },
        new(), new() { "Fixture", "ShiftTrace." }, new() { "MIT", "Apache-2.0" }, deps ?? new(), new() { ".sys" });
}

public class BinaryScanTests
{
    private static string BuildFixture(Action<TypeBuilder> define, string asmName = "FixtureAsm")
    {
        var dir = Path.Combine(Path.GetTempPath(), "shifttrace-fixture-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var ab = new PersistedAssemblyBuilder(new AssemblyName(asmName), typeof(object).Assembly);
        var mb = ab.DefineDynamicModule(asmName);
        var tb = mb.DefineType("Fixture", TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
        define(tb);
        tb.CreateType();
        ab.Save(Path.Combine(dir, asmName + ".dll"));
        return dir;
    }

    private static List<Finding> Failures(CheckResult r) => r.Findings.Where(f => f.Severity == Severity.Failure).ToList();

    [Fact]
    public void ForbiddenPInvoke_IsDetected()
    {
        var dir = BuildFixture(tb => tb.DefinePInvokeMethod("OpenProcess", "kernel32.dll", MethodAttributes.Public | MethodAttributes.Static | MethodAttributes.PinvokeImpl,
            CallingConventions.Standard, typeof(IntPtr), new[] { typeof(uint), typeof(bool), typeof(uint) }, CallingConvention.Winapi, CharSet.Unicode));
        try { var r = Audits.BinaryScan(new[] { dir }, PolicyFactory.Make()); Assert.True(r.Executed); Assert.True(Failures(r).Any(f => f.Message.Contains("Yasaklı P/Invoke"))); }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void ForbiddenManagedMember_IsDetected()
    {
        var dir = BuildFixture(tb =>
        {
            var m = tb.DefineMethod("Run", MethodAttributes.Public | MethodAttributes.Static, typeof(void), Type.EmptyTypes);
            var il = m.GetILGenerator();
            il.Emit(OpCodes.Ldc_I4_1);
            il.Emit(OpCodes.Call, typeof(Process).GetMethod("GetProcessById", new[] { typeof(int) })!);
            il.Emit(OpCodes.Pop); il.Emit(OpCodes.Ret);
        });
        try { var r = Audits.BinaryScan(new[] { dir }, PolicyFactory.Make()); Assert.True(Failures(r).Any(f => f.Message.Contains("Yasaklı yönetilen çağrı"))); }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void CleanAssembly_HasNoFailures()
    {
        var dir = BuildFixture(tb =>
        {
            var m = tb.DefineMethod("Answer", MethodAttributes.Public | MethodAttributes.Static, typeof(int), Type.EmptyTypes);
            var il = m.GetILGenerator(); il.Emit(OpCodes.Ldc_I4, 42); il.Emit(OpCodes.Ret);
        });
        try { var r = Audits.BinaryScan(new[] { dir }, PolicyFactory.Make()); Assert.True(r.Executed); Assert.Empty(Failures(r)); }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void AllowlistedPInvoke_DoesNotFail()
    {
        var dir = BuildFixture(tb => tb.DefinePInvokeMethod("OpenProcess", "kernel32.dll", MethodAttributes.Public | MethodAttributes.Static | MethodAttributes.PinvokeImpl,
            CallingConventions.Standard, typeof(IntPtr), new[] { typeof(uint) }, CallingConvention.Winapi, CharSet.Unicode));
        try
        {
            var policy = PolicyFactory.Make(allow: new() { new AllowEntry("FixtureAsm", "OpenProcess", "test") });
            Assert.Empty(Failures(Audits.BinaryScan(new[] { dir }, policy)));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void UnexpectedAssemblyName_IsFlagged()
    {
        var dir = BuildFixture(tb => { }, "SomethingElse");
        try { Assert.True(Failures(Audits.BinaryScan(new[] { dir }, PolicyFactory.Make())).Any(f => f.Message.Contains("Beklenmeyen"))); }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void DriverFiles_AreFlagged()
    {
        var dir = Path.Combine(Path.GetTempPath(), "shifttrace-drv-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, "evil.sys"), "x");
        try { Assert.True(Failures(Audits.BinaryScan(new[] { dir }, PolicyFactory.Make())).Any(f => f.Message.Contains(".sys"))); }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void MissingDirectory_IsIncompleteNotPass()
    {
        var r = Audits.BinaryScan(new[] { "/definitely/not/here" }, PolicyFactory.Make());
        Assert.False(r.Executed); Assert.NotNull(r.NotExecutedReason);
    }

    [Fact]
    public void MissingSourceRoots_IsIncompleteNotPass()
    {
        var r = Audits.SourceScan(Path.Combine(Path.GetTempPath(), "nope-" + Guid.NewGuid().ToString("N")), PolicyFactory.Make());
        Assert.False(r.Executed);
    }

    [Fact]
    public void ManagedFileIsRecognisedAsManaged() => Assert.True(MetadataScanner.IsManaged(typeof(Audits).Assembly.Location));

    [Fact]
    public void Sha256Sums_MatchesKnownVector()
    {
        var dir = Path.Combine(Path.GetTempPath(), "shifttrace-sha-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(dir);
        File.WriteAllBytes(Path.Combine(dir, "a.txt"), "abc"u8.ToArray());
        try { Assert.Contains("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  a.txt", Audits.Sha256Sums(dir)); }
        finally { Directory.Delete(dir, true); }
    }
}

public class DependencyAuditTests
{
    private static string Repo(string props, params (string path, string csproj)[] projects)
    {
        var d = Path.Combine(Path.GetTempPath(), "shifttrace-dep-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(d);
        File.WriteAllText(Path.Combine(d, "Directory.Packages.props"), props);
        foreach (var (path, csproj) in projects) { Directory.CreateDirectory(Path.Combine(d, Path.GetDirectoryName(path)!)); File.WriteAllText(Path.Combine(d, path), csproj); }
        return d;
    }

    private static string Props(string version) => $"<Project><ItemGroup><PackageVersion Include=\"xunit\" Version=\"{version}\" /></ItemGroup></Project>";
    private static AuditPolicy Pol() => PolicyFactory.Make(deps: new() { new DependencyEntry("xunit", "2.9.3", "Apache-2.0", true, "test") });
    private static List<Finding> Fail(CheckResult r) => r.Findings.Where(f => f.Severity == Severity.Failure).ToList();

    [Fact]
    public void ExactPinnedKnownPackage_Passes()
    {
        var d = Repo(Props("[2.9.3]"), ("tests/T/T.csproj", "<Project><ItemGroup><PackageReference Include=\"xunit\" /></ItemGroup></Project>"));
        try { Assert.Empty(Fail(Audits.Dependencies(d, Pol()))); } finally { Directory.Delete(d, true); }
    }

    [Fact]
    public void FloatingOrUnpinnedVersion_Fails()
    {
        var d = Repo(Props("2.9.3"));
        try { Assert.True(Fail(Audits.Dependencies(d, Pol())).Any(f => f.Message.Contains("sabitlenmemiş"))); } finally { Directory.Delete(d, true); }
    }

    [Fact]
    public void UnknownPackage_Fails()
    {
        var d = Repo("<Project><ItemGroup><PackageVersion Include=\"Evil.Pkg\" Version=\"[1.0.0]\" /></ItemGroup></Project>");
        try { Assert.True(Fail(Audits.Dependencies(d, Pol())).Any(f => f.Message.Contains("Politikada"))); } finally { Directory.Delete(d, true); }
    }

    [Fact]
    public void PackageInProductionProject_Fails()
    {
        var d = Repo(Props("[2.9.3]"), ("src/Core/Core.csproj", "<Project><ItemGroup><PackageReference Include=\"xunit\" /></ItemGroup></Project>"));
        try { Assert.True(Fail(Audits.Dependencies(d, Pol())).Any(f => f.Message.Contains("Üretim"))); } finally { Directory.Delete(d, true); }
    }

    [Fact]
    public void DisallowedLicense_Fails()
    {
        var d = Repo(Props("[2.9.3]"));
        var pol = PolicyFactory.Make(deps: new() { new DependencyEntry("xunit", "2.9.3", "GPL-3.0", true, "test") });
        try { Assert.True(Fail(Audits.Dependencies(d, pol)).Any(f => f.Message.Contains("Lisans"))); } finally { Directory.Delete(d, true); }
    }

    [Fact]
    public void MissingPropsFile_IsIncomplete()
    {
        var d = Path.Combine(Path.GetTempPath(), "shifttrace-dep-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(d);
        try { Assert.False(Audits.Dependencies(d, Pol()).Executed); } finally { Directory.Delete(d, true); }
    }

    [Fact]
    public void RealRepository_DependencyPolicyIsConsistent()
    {
        var root = SourceScannerTests.RepoRoot();
        var r = Audits.Dependencies(root, AuditPolicy.Load(Path.Combine(root, "security", "audit-policy.json")));
        Assert.True(r.Executed); Assert.Empty(Fail(r));
    }
}
