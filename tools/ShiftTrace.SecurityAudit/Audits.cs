using System.Security.Cryptography;
using System.Text.Json;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace ShiftTrace.SecurityAudit;

public static class Audits
{
    private static readonly string[] SourceRoots = { "src", "tools", "tests" };

    /// <summary>Kaynak taraması. Kök veya klasörler yoksa YÜRÜTÜLMEDİ sayılır (başarı üretilmez).</summary>
    public static CheckResult SourceScan(string root, AuditPolicy policy)
    {
        var findings = new List<Finding>();
        var dirs = SourceRoots.Select(r => Path.Combine(root, r)).Where(Directory.Exists).ToList();
        if (dirs.Count == 0) return new("source-scan", false, "src/tools/tests klasörleri bulunamadı.", findings);
        int files = 0;
        foreach (var file in dirs.SelectMany(d => Directory.EnumerateFiles(d, "*.cs", SearchOption.AllDirectories)))
        {
            var rel = Path.GetRelativePath(root, file).Replace('\\', '/');
            if (rel.Contains("/obj/") || rel.Contains("/bin/")) continue;
            files++;
            var project = string.Join('/', rel.Split('/').Take(2));
            foreach (var hit in SourceScanner.Scan(File.ReadAllText(file), policy.ForbiddenSourceTokens))
            {
                if (policy.IsAllowed(project, hit.Token))
                { findings.Add(new("source-scan", Severity.Info, $"{rel}:{hit.Line}", $"'{hit.Token}' politika istisnasıyla izinli ({project})")); continue; }
                findings.Add(new("source-scan", Severity.Failure, $"{rel}:{hit.Line}", $"Yasaklı kullanım: {hit.Token} ({hit.Kind})"));
            }
        }
        findings.Add(new("source-scan", Severity.Info, "-", $"{files} kaynak dosyası tarandı."));
        return new("source-scan", true, null, findings);
    }

    /// <summary>Derlenmiş çıktı denetimi: P/Invoke, yasaklı üyeler, dinamik çözümleme, yerel PE, beklenmeyen dosyalar.</summary>
    public static CheckResult BinaryScan(IEnumerable<string> dirs, AuditPolicy policy, IReadOnlyList<string>? apphostTemplates = null, bool expectNoNative = false)
    {
        var templates = apphostTemplates ?? Array.Empty<string>();
        string? inconclusive = null;
        var findings = new List<Finding>();
        var existing = dirs.Where(Directory.Exists).ToList();
        if (existing.Count == 0) return new("binary-scan", false, "Denetlenecek çıktı klasörü yok (önce derleyin).", findings);
        int count = 0;
        foreach (var file in existing.SelectMany(d => Directory.EnumerateFiles(d, "*", SearchOption.AllDirectories)))
        {
            var name = Path.GetFileName(file);
            var ext = Path.GetExtension(file).ToLowerInvariant();
            if (policy.ForbiddenFileExtensions.Contains(ext))
            { findings.Add(new("binary-scan", Severity.Failure, file, $"Yasaklı dosya türü ({ext}): sürücü/kernel bileşeni olabilir.")); continue; }
            // DLL tabanlı (UseAppHost=false) pakette hiçbir .exe beklenmez: yönetilen olsa bile.
            if (expectNoNative && ext == ".exe")
            { findings.Add(new("binary-scan", Severity.Failure, file, "DLL tabanlı pakette .exe beklenmez (UseAppHost=false olmalı).")); continue; }
            if (ext is not (".dll" or ".exe")) continue;
            count++;
            bool managed;
            try { managed = MetadataScanner.IsManaged(file); }
            catch (BadImageFormatException) { findings.Add(new("binary-scan", Severity.Failure, file, "PE olarak okunamadı.")); continue; }

            if (managed)
            {
                if (!policy.AllowedAssemblyPrefixes.Any(p => name.StartsWith(p, StringComparison.OrdinalIgnoreCase)))
                    findings.Add(new("binary-scan", Severity.Failure, file, "Beklenmeyen yönetilen assembly; inceleme ve politika kaydı gerekir."));
                var (pinv, members) = MetadataScanner.Read(file);
                var asm = Path.GetFileNameWithoutExtension(file);
                foreach (var p in pinv)
                {
                    bool forbidden = policy.ForbiddenSourceTokens.Concat(policy.ForbiddenImports).Any(t => p.Name == t || p.Name == t + "W" || p.Name == t + "A");
                    if (forbidden && !policy.IsAllowed(asm, p.Name))
                        findings.Add(new("binary-scan", Severity.Failure, file, $"Yasaklı P/Invoke: {p.Module}!{p.Name}"));
                    else findings.Add(new("binary-scan", Severity.Info, file, $"P/Invoke: {p.Module}!{p.Name}"));
                }
                foreach (var m in members)
                    foreach (var pat in policy.ForbiddenManagedMembers)
                        if (MetadataScanner.MatchesForbiddenMember(m, pat) && !policy.IsAllowed(asm, pat))
                            findings.Add(new("binary-scan", Severity.Failure, file, $"Yasaklı yönetilen çağrı: {m.Type}::{m.Member}"));
            }
            else
            {
                if (expectNoNative)
                { findings.Add(new("binary-scan", Severity.Failure, file, "DLL tabanlı pakette yerel (native) dosya beklenmez.")); continue; }
                bool allowed = policy.AllowedNativeFiles.Any(a => string.Equals(a, name, StringComparison.OrdinalIgnoreCase));
                ApphostVerification? v = null;
                if (!allowed)
                {
                    // Ad veya yanındaki dll TEK BAŞINA yeterli değildir: şablonla yapısal doğrulama gerekir.
                    v = ApphostVerifier.Verify(file, templates, policy);
                    if (v.Outcome == ApphostOutcome.Inconclusive)
                    {
                        inconclusive = "Apphost bütünlüğü doğrulanamadı: " + string.Join(" ", v.Problems);
                        findings.Add(new("binary-scan", Severity.Info, file, inconclusive));
                        continue;
                    }
                    if (v.Outcome != ApphostOutcome.Verified)
                    { findings.Add(new("binary-scan", Severity.Failure, file, "Doğrulanmamış yerel dosya (standart .NET apphost olduğu kanıtlanamadı): " + string.Join(" | ", v.Problems.Take(4)))); continue; }
                    findings.Add(new("binary-scan", Severity.Info, file, $"Doğrulanmış standart .NET apphost. Şablon: {v.TemplatePath} sha256={v.TemplateSha256} pinli={(v.TemplatePinned ? "evet" : "hayır")}"));
                }
                bool apphost = v?.Outcome == ApphostOutcome.Verified;
                foreach (var imp in PeImports.Read(file))
                {
                    bool forbidden = policy.ForbiddenImports.Concat(policy.ForbiddenSourceTokens).Any(t => imp.Function == t || imp.Function == t + "W" || imp.Function == t + "A");
                    // Hoşgörü YALNIZCA doğrulanmış apphost'ta ve yalnızca KERNEL32.dll'den gelen listelenmiş yükleyici işlevleri için geçerlidir.
                    bool tolerated = apphost && policy.ApphostTolerated.Contains(imp.Function) && string.Equals(imp.Dll, "KERNEL32.dll", StringComparison.OrdinalIgnoreCase);
                    if (forbidden && !tolerated) findings.Add(new("binary-scan", Severity.Failure, file, $"Yasaklı yerel içe aktarma: {imp.Dll}!{imp.Function}"));
                }
                if (allowed) findings.Add(new("binary-scan", Severity.Info, file, "Politikada kayıtlı yerel dosya."));
            }
        }
        findings.Add(new("binary-scan", Severity.Info, "-", $"{count} ikili dosya incelendi."));
        return new("binary-scan", inconclusive is null, inconclusive, findings);
    }

    /// <summary>Framework-dependent .NET 10 çalışma modeli: her paket klasöründe runtimeconfig.json, Microsoft.* 10.x framework, self-contained işareti yok.</summary>
    public static CheckResult PackageModel(IEnumerable<string> dirs)
    {
        var findings = new List<Finding>();
        var existing = dirs.Where(Directory.Exists).ToList();
        if (existing.Count == 0) return new("package-model", false, "Denetlenecek paket klasörü yok.", findings);
        const string suffix = ".runtimeconfig.json";
        foreach (var dir in existing)
        {
            var cfgs = Directory.EnumerateFiles(dir, "*" + suffix, SearchOption.TopDirectoryOnly).ToList();
            if (cfgs.Count == 0) { findings.Add(new("package-model", Severity.Failure, dir, "runtimeconfig.json yok; framework-dependent çalışma modeli doğrulanamadı.")); continue; }
            foreach (var cfg in cfgs)
            {
                string stem = Path.GetFileName(cfg)[..^suffix.Length];
                if (!File.Exists(Path.Combine(dir, stem + ".dll"))) findings.Add(new("package-model", Severity.Failure, cfg, $"Yanında {stem}.dll yok."));
                try
                {
                    using var doc = JsonDocument.Parse(File.ReadAllText(cfg));
                    var ro = doc.RootElement.GetProperty("runtimeOptions");
                    if (ro.TryGetProperty("includedFrameworks", out _)) findings.Add(new("package-model", Severity.Failure, cfg, "Self-contained işareti (includedFrameworks) var; framework-dependent bekleniyor."));
                    var fws = new List<JsonElement>();
                    if (ro.TryGetProperty("framework", out var f1)) fws.Add(f1);
                    if (ro.TryGetProperty("frameworks", out var fa) && fa.ValueKind == JsonValueKind.Array) fws.AddRange(fa.EnumerateArray());
                    if (fws.Count == 0) findings.Add(new("package-model", Severity.Failure, cfg, "Framework başvurusu yok."));
                    foreach (var f in fws)
                    {
                        string fname = f.GetProperty("name").GetString() ?? "", ver = f.GetProperty("version").GetString() ?? "";
                        if (fname.StartsWith("Microsoft.", StringComparison.Ordinal) && ver.StartsWith("10.", StringComparison.Ordinal))
                            findings.Add(new("package-model", Severity.Info, cfg, $"Framework-dependent: {fname} {ver}"));
                        else findings.Add(new("package-model", Severity.Failure, cfg, $"Beklenmeyen framework: {fname} {ver} (Microsoft.* 10.x bekleniyor)."));
                    }
                }
                catch (Exception ex) when (ex is JsonException or KeyNotFoundException or IOException or InvalidOperationException)
                { findings.Add(new("package-model", Severity.Failure, cfg, "runtimeconfig.json okunamadı/geçersiz: " + ex.Message)); }
            }
        }
        return new("package-model", true, null, findings);
    }

    /// <summary>Bağımlılıklar: tam sürüm sabitleme, politika kaydı, lisans listesi, üretim projelerinde paket yasağı.</summary>
    public static CheckResult Dependencies(string root, AuditPolicy policy)
    {
        var findings = new List<Finding>();
        var props = Path.Combine(root, "Directory.Packages.props");
        if (!File.Exists(props)) return new("dependencies", false, "Directory.Packages.props yok.", findings);
        var declared = XDocument.Load(props).Descendants("PackageVersion")
            .Select(e => (Id: (string?)e.Attribute("Include") ?? "", Version: (string?)e.Attribute("Version") ?? "")).ToList();
        foreach (var (id, ver) in declared)
        {
            if (!Regex.IsMatch(ver, @"^\[[0-9][^,\]]*\]$"))
                findings.Add(new("dependencies", Severity.Failure, id, $"Sürüm tam sabitlenmemiş: '{ver}' ([x.y.z] bekleniyor)."));
            var entry = policy.Dependencies.FirstOrDefault(d => d.Id == id);
            if (entry is null) { findings.Add(new("dependencies", Severity.Failure, id, "Politikada gerekçesi/lisansı kayıtlı değil.")); continue; }
            if (!ver.Contains(entry.Version)) findings.Add(new("dependencies", Severity.Failure, id, $"İncelenen sürüm {entry.Version}, bildirilen {ver}: yeniden inceleme gerekir."));
            if (!policy.AllowedLicenses.Contains(entry.License)) findings.Add(new("dependencies", Severity.Failure, id, $"Lisans izinli listede değil: {entry.License}"));
            findings.Add(new("dependencies", Severity.Info, id, $"{ver} · {entry.License} · {(entry.TestOnly ? "yalnızca test" : "üretim")} · {entry.Justification}"));
        }
        foreach (var csproj in Directory.EnumerateFiles(root, "*.csproj", SearchOption.AllDirectories))
        {
            var rel = Path.GetRelativePath(root, csproj).Replace('\\', '/');
            if (rel.Contains("/obj/") || rel.Contains("/bin/")) continue;
            var refs = XDocument.Load(csproj).Descendants("PackageReference").Select(e => (string?)e.Attribute("Include") ?? "").ToList();
            bool production = rel.StartsWith("src/") || (rel.StartsWith("tools/") && !rel.Contains("SecurityAudit"));
            foreach (var r in refs)
            {
                if (production) findings.Add(new("dependencies", Severity.Failure, rel, $"Üretim/araç projesinde paket referansı yasak: {r}"));
                if (declared.All(d => d.Id != r)) findings.Add(new("dependencies", Severity.Failure, rel, $"{r} merkezi sürüm listesinde yok."));
                var e = policy.Dependencies.FirstOrDefault(d => d.Id == r);
                if (e is { TestOnly: true } && !rel.StartsWith("tests/")) findings.Add(new("dependencies", Severity.Failure, rel, $"{r} yalnızca test projelerinde kullanılabilir."));
            }
        }
        findings.Add(new("dependencies", Severity.Info, "-", "Lisans değerleri politikadaki insan incelemesinden gelir; otomatik doğrulanmadı. Geçişli bağımlılık ve güvenlik açığı kontrolü: scripts/audit.ps1 (dotnet list package)."));
        return new("dependencies", true, null, findings);
    }

    public static string Sha256Sums(string dir)
    {
        var sb = new StringBuilder();
        foreach (var f in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories).OrderBy(x => x, StringComparer.Ordinal))
        {
            if (Path.GetFileName(f) == "SHA256SUMS.txt") continue;
            using var fs = File.OpenRead(f);
            sb.Append(Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant()).Append("  ").AppendLine(Path.GetRelativePath(dir, f).Replace('\\', '/'));
        }
        return sb.ToString();
    }
}
