using System.Diagnostics;
using System.Reflection;
using System.Reflection.Emit;
using System.Runtime.InteropServices;
using System.Text;
using ShiftTrace.SecurityAudit;
using Xunit;

namespace ShiftTrace.Tests;

public class SourceScannerTests
{
    private static readonly string[] Tokens = { "OpenProcess", "WriteProcessMemory", "SendInput", "keybd_event", "Process.GetProcessById", "PostMessage" };
    private static List<SourceScanner.Hit> Scan(string src) => SourceScanner.Scan(src, Tokens);

    [Fact] public void DetectsRealUsage() => Assert.Single(Scan("class A { void M() { OpenProcess(0, false, 1); } }"));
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
        var hit = Assert.Single(hits); Assert.Equal("entrypoint", hit.Kind);
    }

    [Fact] public void DetectsDottedManagedCallsEvenWithWhitespace() { Assert.Single(Scan("var p = Process.GetProcessById(5);")); Assert.Single(Scan("var p = Process . GetProcessById(5);")); }

    [Fact]
    public void DoesNotFlagLongerIdentifiers()
    {
        Assert.Empty(Scan("MyOpenProcessHelper(); PostThreadMessageW(1,2,3,4); OpenProcessCount++;"));
    }

    [Fact] public void ReportsCorrectLineNumber() => Assert.Equal(3, Assert.Single(Scan("class A\n{\n  void M() { SendInput(); }\n}")).Line);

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
            Assert.Contains(t, policy.ForbiddenSourceTokens);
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
        try { var r = Audits.BinaryScan(new[] { dir }, PolicyFactory.Make()); Assert.True(r.Executed); Assert.Contains(Failures(r), f => f.Message.Contains("Yasaklı P/Invoke")); }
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
        try { var r = Audits.BinaryScan(new[] { dir }, PolicyFactory.Make()); Assert.Contains(Failures(r), f => f.Message.Contains("Yasaklı yönetilen çağrı")); }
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
        try { Assert.Contains(Failures(Audits.BinaryScan(new[] { dir }, PolicyFactory.Make())), f => f.Message.Contains("Beklenmeyen")); }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void DriverFiles_AreFlagged()
    {
        var dir = Path.Combine(Path.GetTempPath(), "shifttrace-drv-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, "evil.sys"), "x");
        try { Assert.Contains(Failures(Audits.BinaryScan(new[] { dir }, PolicyFactory.Make())), f => f.Message.Contains(".sys")); }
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
        try { Assert.Contains(Fail(Audits.Dependencies(d, Pol())), f => f.Message.Contains("sabitlenmemiş")); } finally { Directory.Delete(d, true); }
    }

    [Fact]
    public void UnknownPackage_Fails()
    {
        var d = Repo("<Project><ItemGroup><PackageVersion Include=\"Evil.Pkg\" Version=\"[1.0.0]\" /></ItemGroup></Project>");
        try { Assert.Contains(Fail(Audits.Dependencies(d, Pol())), f => f.Message.Contains("Politikada")); } finally { Directory.Delete(d, true); }
    }

    [Fact]
    public void PackageInProductionProject_Fails()
    {
        var d = Repo(Props("[2.9.3]"), ("src/Core/Core.csproj", "<Project><ItemGroup><PackageReference Include=\"xunit\" /></ItemGroup></Project>"));
        try { Assert.Contains(Fail(Audits.Dependencies(d, Pol())), f => f.Message.Contains("Üretim")); } finally { Directory.Delete(d, true); }
    }

    [Fact]
    public void DisallowedLicense_Fails()
    {
        var d = Repo(Props("[2.9.3]"));
        var pol = PolicyFactory.Make(deps: new() { new DependencyEntry("xunit", "2.9.3", "GPL-3.0", true, "test") });
        try { Assert.Contains(Fail(Audits.Dependencies(d, pol)), f => f.Message.Contains("Lisans")); } finally { Directory.Delete(d, true); }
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

public class NativePeAuditTests
{
    /// <summary>İçe aktarma tablosu olan, elle üretilmiş MİNİMAL PE32+ (gerçek bir Windows apphost'u DEĞİLDİR).</summary>
    internal static byte[] BuildMinimalPe(params string[] functions)
    {
        var b = new byte[0x400];
        void U16(int o, int v) => BitConverter.GetBytes((ushort)v).CopyTo(b, o);
        void U32(int o, long v) => BitConverter.GetBytes((uint)v).CopyTo(b, o);
        void U64(int o, long v) => BitConverter.GetBytes(v).CopyTo(b, o);
        int Off(int rva) => rva - 0x1000 + 0x200;
        b[0] = (byte)'M'; b[1] = (byte)'Z'; U32(0x3C, 0x40);
        b[0x40] = (byte)'P'; b[0x41] = (byte)'E';
        U16(0x44, 0x8664); U16(0x46, 1); U16(0x54, 0xF0); U16(0x56, 0x0022);
        const int oh = 0x58;
        U16(oh, 0x20B); b[oh + 2] = 1;
        U64(oh + 24, 0x140000000L); U32(oh + 32, 0x1000); U32(oh + 36, 0x200);
        U16(oh + 40, 6); U16(oh + 48, 6); U32(oh + 56, 0x2000); U32(oh + 60, 0x200); U16(oh + 68, 3); U32(oh + 108, 16);
        U32(oh + 120, 0x1000); U32(oh + 124, 0x28);
        const int sh = oh + 0xF0;
        Encoding.ASCII.GetBytes(".idata").CopyTo(b, sh);
        U32(sh + 8, 0x200); U32(sh + 12, 0x1000); U32(sh + 16, 0x200); U32(sh + 20, 0x200); U32(sh + 36, 0x40000040);
        U32(Off(0x1000), 0x1040); U32(Off(0x1000) + 12, 0x1060); U32(Off(0x1000) + 16, 0x1040);
        Encoding.ASCII.GetBytes("KERNEL32.dll").CopyTo(b, Off(0x1060));
        for (int i = 0; i < functions.Length; i++)
        {
            int hn = 0x1080 + i * 0x40;
            U64(Off(0x1040) + i * 8, hn);
            Encoding.ASCII.GetBytes(functions[i]).CopyTo(b, Off(hn) + 2);
        }
        return b;
    }

    private static string NewDir() { var d = Path.Combine(Path.GetTempPath(), "shifttrace-pe-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(d); return d; }
    private static AuditPolicy Policy(bool allowName) => PolicyFactory.Make() with
    {
        ForbiddenSourceTokens = new() { "OpenProcess", "GetProcAddress" },
        ApphostTolerated = new() { "GetProcAddress" },
        AllowedApphosts = allowName ? new() { "ShiftTrace.Fake.exe" } : new(),
    };
    private static List<Finding> Failures(CheckResult r) => r.Findings.Where(f => f.Severity == Severity.Failure).ToList();

    [Fact]
    public void PeImports_ParsesTheImportTable()
    {
        var dir = NewDir();
        try
        {
            var exe = Path.Combine(dir, "x.exe"); File.WriteAllBytes(exe, BuildMinimalPe("OpenProcess", "GetProcAddress"));
            Assert.True(PeImports.IsNativePe(exe));
            var imports = PeImports.Read(exe);
            Assert.Equal(2, imports.Count);
            Assert.Contains(new NativeImport("KERNEL32.dll", "OpenProcess"), imports);
            Assert.Contains(new NativeImport("KERNEL32.dll", "GetProcAddress"), imports);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void ListedApphostWithManagedSibling_OnlyNonTolerableImportsFail()
    {
        var dir = NewDir();
        try
        {
            File.WriteAllBytes(Path.Combine(dir, "ShiftTrace.Fake.exe"), BuildMinimalPe("OpenProcess", "GetProcAddress"));
            File.Copy(typeof(Audits).Assembly.Location, Path.Combine(dir, "ShiftTrace.Fake.dll"));
            var failures = Failures(Audits.BinaryScan(new[] { dir }, Policy(allowName: true)));
            Assert.Contains(failures, f => f.Message.Contains("KERNEL32.dll!OpenProcess"));
            Assert.DoesNotContain(failures, f => f.Message.Contains("GetProcAddress"));
            Assert.DoesNotContain(failures, f => f.Message.Contains("Politikada kayıtlı olmayan"));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void NativeExeNotInAllowlist_IsFlagged()
    {
        var dir = NewDir();
        try
        {
            File.WriteAllBytes(Path.Combine(dir, "ShiftTrace.Fake.exe"), BuildMinimalPe("GetProcAddress"));
            File.Copy(typeof(Audits).Assembly.Location, Path.Combine(dir, "ShiftTrace.Fake.dll"));
            Assert.Contains(Failures(Audits.BinaryScan(new[] { dir }, Policy(allowName: false))), f => f.Message.Contains("Politikada kayıtlı olmayan"));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void ListedNameWithoutManagedSibling_IsFlagged()
    {
        var dir = NewDir();
        try
        {
            File.WriteAllBytes(Path.Combine(dir, "ShiftTrace.Fake.exe"), BuildMinimalPe("GetProcAddress"));
            Assert.Contains(Failures(Audits.BinaryScan(new[] { dir }, Policy(allowName: true))), f => f.Message.Contains("Politikada kayıtlı olmayan"));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void IsAllowedApphost_RejectsNonPeFiles()
    {
        var dir = NewDir();
        try
        {
            var exe = Path.Combine(dir, "ShiftTrace.Fake.exe"); File.WriteAllText(exe, "not a pe file");
            File.Copy(typeof(Audits).Assembly.Location, Path.Combine(dir, "ShiftTrace.Fake.dll"));
            Assert.False(Audits.IsAllowedApphost(exe, Policy(allowName: true)));
        }
        finally { Directory.Delete(dir, true); }
    }
}
