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
    internal static string BuildFixture(Action<TypeBuilder> define, string asmName = "FixtureAsm")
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
    private static string NewDir() { var d = Path.Combine(Path.GetTempPath(), "shifttrace-pe-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(d); return d; }
    private static List<Finding> Failures(CheckResult r) => r.Findings.Where(f => f.Severity == Severity.Failure).ToList();
    private static AuditPolicy RepoPolicy() => AuditPolicy.Load(Path.Combine(SourceScannerTests.RepoRoot(), "security", "audit-policy.json"));

    [Fact]
    public void PeImports_ParsesTheImportTable()
    {
        var dir = NewDir();
        try
        {
            var exe = Path.Combine(dir, "x.exe");
            File.WriteAllBytes(exe, TestPe.Build(new List<TSec> { new(".rdata", SyntheticApphost.ImportBlock(0x1000, "KERNEL32.dll", new[] { "OpenProcess", "GetProcAddress" }), TestPe.RData) }, importSection: 0, importSize: 0x28));
            Assert.True(PeImports.IsNativePe(exe));
            var imports = PeImports.Read(exe);
            Assert.Equal(2, imports.Count);
            Assert.Contains(new NativeImport("KERNEL32.dll", "OpenProcess"), imports);
            Assert.Contains(new NativeImport("KERNEL32.dll", "GetProcAddress"), imports);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void ApphostVerifier_RejectsNonPeFiles()
    {
        var dir = NewDir();
        try
        {
            var exe = Path.Combine(dir, "ShiftTrace.Fake.exe"); File.WriteAllText(exe, "not a pe file");
            var tpl = Path.Combine(dir, "apphost.exe"); File.WriteAllBytes(tpl, SyntheticApphost.Template(new[] { "GetProcAddress" }));
            Assert.Equal(ApphostOutcome.Rejected, ApphostVerifier.Verify(exe, new[] { tpl }, RepoPolicy()).Outcome);
        }
        finally { Directory.Delete(dir, true); }
    }
}

public class ApphostVerificationTests
{
    private static readonly string[] RealImports = { "LoadLibraryExW", "LoadLibraryA", "GetProcAddress" };

    private sealed class Layout : IDisposable
    {
        public string Root { get; } = Path.Combine(Path.GetTempPath(), "shifttrace-apphost-" + Guid.NewGuid().ToString("N"));
        public string AppDir => Path.Combine(Root, "app");
        public string Template => Path.Combine(Root, "tpl", "apphost.exe");
        public string Exe => Path.Combine(AppDir, "ShiftTrace.Fake.exe");
        public Layout(byte[] template, byte[]? candidate, bool sibling = true, byte[]? siblingBytes = null)
        {
            Directory.CreateDirectory(AppDir); Directory.CreateDirectory(Path.GetDirectoryName(Template)!);
            File.WriteAllBytes(Template, template);
            if (candidate is not null) File.WriteAllBytes(Exe, candidate);
            if (sibling)
            {
                if (siblingBytes is null) File.Copy(typeof(Audits).Assembly.Location, Path.Combine(AppDir, "ShiftTrace.Fake.dll"));
                else File.WriteAllBytes(Path.Combine(AppDir, "ShiftTrace.Fake.dll"), siblingBytes);
            }
        }
        public void Dispose() => Directory.Delete(Root, true);
    }

    private static AuditPolicy Policy() => AuditPolicy.Load(Path.Combine(SourceScannerTests.RepoRoot(), "security", "audit-policy.json"));
    private static List<Finding> Failures(CheckResult r) => r.Findings.Where(f => f.Severity == Severity.Failure).ToList();
    private static ApphostOutcome Outcome(byte[] candidate, string[]? tplFuncs = null)
    {
        using var l = new Layout(SyntheticApphost.Template(tplFuncs ?? RealImports), candidate);
        return ApphostVerifier.Verify(l.Exe, new[] { l.Template }, Policy()).Outcome;
    }

    [Fact]
    public void VerifiedStandardApphost_IsAcceptedAndLoadLibraryAIsTolerated()
    {
        using var l = new Layout(SyntheticApphost.Template(RealImports), SyntheticApphost.Published(RealImports, "ShiftTrace.Fake.dll"));
        Assert.Equal(ApphostOutcome.Verified, ApphostVerifier.Verify(l.Exe, new[] { l.Template }, Policy()).Outcome);
        var r = Audits.BinaryScan(new[] { l.AppDir }, Policy(), new[] { l.Template });
        Assert.True(r.Executed);
        Assert.Empty(Failures(r));
        Assert.Contains(r.Findings, f => f.Message.StartsWith("Doğrulanmış standart"));
    }

    [Fact]
    public void FakeNativeExeWithSameNameAndNoSiblingDll_IsRejected()
    {
        using var l = new Layout(SyntheticApphost.Template(RealImports), SyntheticApphost.Published(RealImports, "ShiftTrace.Fake.dll", seed: 0x22), sibling: false);
        Assert.Equal(ApphostOutcome.Rejected, ApphostVerifier.Verify(l.Exe, new[] { l.Template }, Policy()).Outcome);
        Assert.Contains(Failures(Audits.BinaryScan(new[] { l.AppDir }, Policy(), new[] { l.Template })), f => f.Message.Contains("Doğrulanmamış"));
    }

    [Fact]
    public void FakeExeWithSiblingDll_IsRejectedBecauseTheCodeDiffers()
    {
        using var l = new Layout(SyntheticApphost.Template(RealImports), SyntheticApphost.Published(RealImports, "ShiftTrace.Fake.dll", seed: 0x22));
        var v = ApphostVerifier.Verify(l.Exe, new[] { l.Template }, Policy());
        Assert.Equal(ApphostOutcome.Rejected, v.Outcome);
        Assert.Contains(v.Problems, p => p.Contains(".text"));
        Assert.Contains(Failures(Audits.BinaryScan(new[] { l.AppDir }, Policy(), new[] { l.Template })), f => f.Message.Contains("Doğrulanmamış"));
    }

    [Fact]
    public void LoadLibraryAInApplicationCode_IsRejectedInBinaryAndSource()
    {
        var dir = BinaryScanTests.BuildFixture(tb => tb.DefinePInvokeMethod("LoadLibraryA", "kernel32.dll", MethodAttributes.Public | MethodAttributes.Static | MethodAttributes.PinvokeImpl,
            CallingConventions.Standard, typeof(IntPtr), new[] { typeof(string) }, CallingConvention.Winapi, CharSet.Ansi));
        try
        {
            var policy = Policy();
            var r = Audits.BinaryScan(new[] { dir }, policy, Array.Empty<string>());
            Assert.Contains(Failures(r), f => f.Message.Contains("Yasaklı P/Invoke") && f.Message.Contains("LoadLibraryA"));
            Assert.NotEmpty(SourceScanner.Scan("[DllImport(\"kernel32.dll\")] static extern IntPtr LoadLibraryA(string name);", policy.ForbiddenSourceTokens));
            Assert.NotEmpty(SourceScanner.Scan("[DllImport(\"kernel32.dll\", EntryPoint = \"LoadLibraryA\")] static extern IntPtr Load(string name);", policy.ForbiddenSourceTokens));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void LoadLibraryAImportInUnverifiedNativeFile_IsRejected()
    {
        // Şablonla eşleşmeyen yerel exe: LoadLibraryA hoşgörüsü UYGULANMAZ.
        using var l = new Layout(SyntheticApphost.Template(RealImports), SyntheticApphost.Published(RealImports, "ShiftTrace.Fake.dll", seed: 0x33));
        Assert.Contains(Failures(Audits.BinaryScan(new[] { l.AppDir }, Policy(), new[] { l.Template })), f => f.Message.Contains("Doğrulanmamış"));
        // Şablon hiç verilmezse de reddedilir.
        Assert.Contains(Failures(Audits.BinaryScan(new[] { l.AppDir }, Policy())), f => f.Message.Contains("şablonu sağlanmadı"));
    }

    [Fact]
    public void OtherForbiddenImportsInsideVerifiedApphost_AreRejected()
    {
        var funcs = new[] { "LoadLibraryA", "GetProcAddress", "OpenProcess" };
        using var l = new Layout(SyntheticApphost.Template(funcs), SyntheticApphost.Published(funcs, "ShiftTrace.Fake.dll"));
        Assert.Equal(ApphostOutcome.Verified, ApphostVerifier.Verify(l.Exe, new[] { l.Template }, Policy()).Outcome);
        var failures = Failures(Audits.BinaryScan(new[] { l.AppDir }, Policy(), new[] { l.Template }));
        Assert.Contains(failures, f => f.Message.Contains("KERNEL32.dll!OpenProcess"));
        Assert.DoesNotContain(failures, f => f.Message.Contains("LoadLibraryA"));
        Assert.DoesNotContain(failures, f => f.Message.Contains("GetProcAddress"));
    }

    [Fact]
    public void ToleranceDoesNotApplyToImportsFromOtherDlls()
    {
        using var l = new Layout(SyntheticApphost.Template(RealImports, "EVIL.dll"), SyntheticApphost.Published(RealImports, "ShiftTrace.Fake.dll", dll: "EVIL.dll"));
        Assert.Contains(Failures(Audits.BinaryScan(new[] { l.AppDir }, Policy(), new[] { l.Template })), f => f.Message.Contains("EVIL.dll!LoadLibraryA"));
    }

    [Fact]
    public void ImportsDifferingFromTemplate_AreRejected()
    {
        using var l = new Layout(SyntheticApphost.Template(RealImports), SyntheticApphost.Published(new[] { "LoadLibraryExW", "LoadLibraryA", "GetProcAddress", "OpenProcess" }, "ShiftTrace.Fake.dll"));
        var v = ApphostVerifier.Verify(l.Exe, new[] { l.Template }, Policy());
        Assert.Equal(ApphostOutcome.Rejected, v.Outcome);
        Assert.Contains(v.Problems, p => p.Contains(".rdata") || p.Contains("içe aktarma"));
    }

    [Fact]
    public void NoTemplateProvided_Fails()
    {
        using var l = new Layout(SyntheticApphost.Template(RealImports), SyntheticApphost.Published(RealImports, "ShiftTrace.Fake.dll"));
        var r = Audits.BinaryScan(new[] { l.AppDir }, Policy());
        Assert.True(r.Executed);
        Assert.NotEmpty(Failures(r));
    }

    [Fact]
    public void UnreadableOrInvalidTemplate_IsIncomplete()
    {
        using var l = new Layout(SyntheticApphost.Template(RealImports), SyntheticApphost.Published(RealImports, "ShiftTrace.Fake.dll"));
        var missing = Audits.BinaryScan(new[] { l.AppDir }, Policy(), new[] { Path.Combine(l.Root, "yok", "apphost.exe") });
        Assert.False(missing.Executed); Assert.NotNull(missing.NotExecutedReason); Assert.Empty(Failures(missing));
        var garbage = Path.Combine(l.Root, "garbage.exe"); File.WriteAllText(garbage, "bu bir apphost şablonu değil");
        Assert.False(Audits.BinaryScan(new[] { l.AppDir }, Policy(), new[] { garbage }).Executed);
    }

    [Fact]
    public void PlaceholderTampering_IsRejected()
    {
        Assert.Equal(ApphostOutcome.Rejected, Outcome(SyntheticApphost.Published(RealImports, "Other.dll")));                          // ad exe ile uyuşmuyor
        Assert.Equal(ApphostOutcome.Rejected, Outcome(SyntheticApphost.Published(RealImports, "sub\\ShiftTrace.Fake.dll")));           // dizin ayırıcı
        Assert.Equal(ApphostOutcome.Rejected, Outcome(SyntheticApphost.Published(RealImports, null)));                                 // bağlanmamış yer tutucu
        Assert.Equal(ApphostOutcome.Rejected, Outcome(SyntheticApphost.Published(RealImports, "ShiftTrace.Fake.dll", tweak: s => s[2].Data[SyntheticApphost.AppOffset + 40] = 0x41)));  // NUL sonrası artık veri
        Assert.Equal(ApphostOutcome.Rejected, Outcome(SyntheticApphost.Published(RealImports, "ShiftTrace.Fake.dll", tweak: s => s[2].Data[SyntheticApphost.SearchOffset] = 1)));       // .NET arama tamponu değişmiş
    }

    [Fact]
    public void ExtraSectionsOverlayAndExecutableRsrc_AreRejected()
    {
        Assert.Equal(ApphostOutcome.Rejected, Outcome(SyntheticApphost.Published(RealImports, "ShiftTrace.Fake.dll", tweak: s => s.Insert(4, new TSec(".evil", SyntheticApphost.Pattern(0x40, 9), TestPe.RData)))));
        Assert.Equal(ApphostOutcome.Rejected, Outcome(SyntheticApphost.Published(RealImports, "ShiftTrace.Fake.dll", overlay: new byte[] { 1, 2, 3 })));
        Assert.Equal(ApphostOutcome.Rejected, Outcome(SyntheticApphost.Published(RealImports, "ShiftTrace.Fake.dll", tweak: s => s[4] = s[4] with { Chars = TestPe.Code })));
    }

    [Fact]
    public void SubsystemOtherThanCuiOrGui_IsRejected() =>
        Assert.Equal(ApphostOutcome.Rejected, Outcome(SyntheticApphost.Published(RealImports, "ShiftTrace.Fake.dll", subsystem: 1)));

    [Fact]
    public void SiblingThatIsNotManaged_IsRejected()
    {
        using var l = new Layout(SyntheticApphost.Template(RealImports), SyntheticApphost.Published(RealImports, "ShiftTrace.Fake.dll"), siblingBytes: Encoding.ASCII.GetBytes("not an assembly"));
        Assert.Equal(ApphostOutcome.Rejected, ApphostVerifier.Verify(l.Exe, new[] { l.Template }, Policy()).Outcome);
    }

    [Fact]
    public void PinPolicy_RequiredPinRejectsUnpinnedAndReportsPinnedTemplates()
    {
        var tpl = SyntheticApphost.Template(RealImports);
        using var l = new Layout(tpl, SyntheticApphost.Published(RealImports, "ShiftTrace.Fake.dll"));
        var sha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(tpl)).ToLowerInvariant();
        var unpinned = Policy() with { RequirePinnedApphostTemplate = true, TrustedApphostTemplates = new() };
        Assert.Equal(ApphostOutcome.Rejected, ApphostVerifier.Verify(l.Exe, new[] { l.Template }, unpinned).Outcome);
        var pinned = unpinned with { TrustedApphostTemplates = new() { new TrustedTemplate(sha, "test") } };
        var v = ApphostVerifier.Verify(l.Exe, new[] { l.Template }, pinned);
        Assert.Equal(ApphostOutcome.Verified, v.Outcome); Assert.True(v.TemplatePinned);
    }

    [Fact]
    public void NativeExeWithoutTemplate_IsFlagged()
    {
        using var l = new Layout(SyntheticApphost.Template(RealImports), SyntheticApphost.Published(RealImports, "ShiftTrace.Fake.dll"));
        Assert.Contains(Failures(Audits.BinaryScan(new[] { l.AppDir }, Policy())), f => f.Message.Contains("Doğrulanmamış"));
    }

    [Fact]
    public void NativeExeWithoutSiblingDll_IsFlagged()
    {
        using var l = new Layout(SyntheticApphost.Template(RealImports), SyntheticApphost.Published(RealImports, "ShiftTrace.Fake.dll"), sibling: false);
        Assert.Contains(Failures(Audits.BinaryScan(new[] { l.AppDir }, Policy(), new[] { l.Template })), f => f.Message.Contains("Doğrulanmamış"));
    }

    [Fact]
    public void VerifiedApphost_OnlyNonTolerableImportsFail()
    {
        var funcs = new[] { "OpenProcess", "GetProcAddress" };
        using var l = new Layout(SyntheticApphost.Template(funcs), SyntheticApphost.Published(funcs, "ShiftTrace.Fake.dll"));
        var failures = Failures(Audits.BinaryScan(new[] { l.AppDir }, Policy(), new[] { l.Template }));
        Assert.Contains(failures, f => f.Message.Contains("KERNEL32.dll!OpenProcess"));
        Assert.DoesNotContain(failures, f => f.Message.Contains("GetProcAddress"));
        Assert.DoesNotContain(failures, f => f.Message.Contains("Doğrulanmamış"));
    }
}
