using System.Text;
using System.Text.Json;
using ShiftTrace.SecurityAudit;

// Kullanım:
//   audit --root <repo> --policy <json> [--bin <dir>]... [--apphost-template <apphost.exe>]... [--expect-no-native] [--out <dir>]
//   hash  --dir <dir> --out <SHA256SUMS.txt>
// Çıkış kodları: 0 = PASS, 1 = FAIL, 2 = INCOMPLETE (bir denetim yürütülemedi), 64 = kullanım hatası.
static string? Opt(string[] a, string name) { int i = Array.IndexOf(a, name); return i >= 0 && i + 1 < a.Length ? a[i + 1] : null; }
static List<string> Opts(string[] a, string name) { var l = new List<string>(); for (int i = 0; i < a.Length - 1; i++) if (a[i] == name) l.Add(a[i + 1]); return l; }

if (args.Length == 0) { Console.Error.WriteLine("Kullanım: audit|hash ..."); return 64; }
try
{
    if (args[0] == "hash")
    {
        var dir = Opt(args, "--dir"); var outFile = Opt(args, "--out");
        if (dir is null || outFile is null || !Directory.Exists(dir)) { Console.Error.WriteLine("hash: --dir (mevcut) ve --out gerekli."); return 2; }
        File.WriteAllText(outFile, Audits.Sha256Sums(dir));
        Console.WriteLine("SHA-256 yazıldı: " + outFile);
        return 0;
    }
    if (args[0] != "audit") { Console.Error.WriteLine("Bilinmeyen komut."); return 64; }

    var root = Opt(args, "--root"); var policyPath = Opt(args, "--policy");
    if (root is null || policyPath is null || !File.Exists(policyPath)) { Console.Error.WriteLine("audit: --root ve mevcut --policy gerekli."); return 2; }
    var policy = AuditPolicy.Load(policyPath);
    bool expectNoNative = args.Contains("--expect-no-native");
    var results = new List<CheckResult> { Audits.SourceScan(root, policy), Audits.Dependencies(root, policy), Audits.BinaryScan(Opts(args, "--bin"), policy, Opts(args, "--apphost-template"), expectNoNative) };

    if (expectNoNative) results.Add(Audits.PackageModel(Opts(args, "--bin")));
    int failures = results.SelectMany(r => r.Findings).Count(f => f.Severity == Severity.Failure);
    bool incomplete = results.Any(r => !r.Executed);
    string status = failures > 0 ? "FAIL" : incomplete ? "INCOMPLETE" : "PASS";

    var sb = new StringBuilder($"# ShiftTrace güvenlik denetimi: {status}\n\n");
    foreach (var r in results)
    {
        sb.AppendLine($"## {r.Name}: {(r.Executed ? (r.Findings.Any(f => f.Severity == Severity.Failure) ? "FAIL" : "ok") : "YÜRÜTÜLMEDİ - " + r.NotExecutedReason)}");
        foreach (var f in r.Findings) sb.AppendLine($"- [{f.Severity}] {f.Location}: {f.Message}");
        sb.AppendLine();
    }
    sb.AppendLine("> Statik denetim çalışma zamanı güvenliğini veya anti-cheat uyumluluğunu kanıtlamaz.");
    Console.WriteLine(sb.ToString());
    var outDir = Opt(args, "--out");
    if (outDir is not null)
    {
        Directory.CreateDirectory(outDir);
        File.WriteAllText(Path.Combine(outDir, "audit-report.md"), sb.ToString());
        File.WriteAllText(Path.Combine(outDir, "audit-report.json"), JsonSerializer.Serialize(new { status, results }, new JsonSerializerOptions { WriteIndented = true }));
    }
    return failures > 0 ? 1 : incomplete ? 2 : 0;
}
catch (Exception ex) when (ex is IOException or InvalidDataException or JsonException or UnauthorizedAccessException)
{
    Console.Error.WriteLine("Denetim tamamlanamadı (başarı üretilmedi): " + ex.Message);
    return 2;
}
