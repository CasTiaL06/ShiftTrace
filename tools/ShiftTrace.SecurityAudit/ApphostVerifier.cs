using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace ShiftTrace.SecurityAudit;

public enum ApphostOutcome { Verified, Rejected, Inconclusive }

public sealed record ApphostVerification(ApphostOutcome Outcome, string? TemplatePath, string? TemplateSha256, bool TemplatePinned, IReadOnlyList<string> Problems);

/// <summary>
/// Bir yerel exe'nin, SDK'nın ürettiği STANDART .NET apphost olup olmadığını güvenilir bir ŞABLONLA yapısal olarak karşılaştırır.
/// Ad veya yanındaki .dll tek başına yeterli DEĞİLDİR. Kabul koşulları:
///  - tüm şablon bölümlerinin (VirtualAddress, boyut, nitelikler, içerik) aynı olması; yalnızca SDK'nın yazdığı iki "gömülü tampon" penceresi hariç;
///  - başlık alanlarının ve veri dizinlerinin aynı olması (Kaynak/Yeniden konumlandırma/Sertifika dizinleri hariç, bunlar da kısıtlı);
///  - içe aktarma tablosunun şablonla aynı olması; fazladan bölüm olarak yalnızca salt-okunur .rsrc; bölümlerden sonra fazladan bayt olmaması;
///  - gömülü uygulama adının "&lt;exe adı&gt;.dll" olması ve yanında o adlı YÖNETİLEN dll'in bulunması.
/// Pencere boyutları resmî kaynaktan: dotnet/runtime release/10.0 corehost.cpp (EMBED_MAX=1025) ve apphost/standalone/hostfxr_resolver.cpp (EMBED_SIZE=512).
/// Şablonun kendi kökeni (SDK kurulumu) bu doğrulamanın DIŞINDADIR; isteğe bağlı SHA-256 pini ek güvence verir.
/// </summary>
public static class ApphostVerifier
{
    private const string AppPathPlaceholder = "c3ab8ff13720e8ad9047dd39466b3c8974e592c2fa383d4a3960714caef0c4f2";
    private const int AppPathWindow = 1025;
    private const string DotnetSearchPlaceholder = "19ff3e9c3602ae8e841925bb461a0adb064a1f1903667a5e0d87e8f608f425ac";
    private const int DotnetSearchWindow = 512, DotnetSearchLead = 2;     // tampon, yer tutucudan 2 bayt önce başlar
    private const uint ScnCode = 0x20, ScnExecute = 0x20000000, ScnWrite = 0x80000000;

    private sealed record Window(int FileOffset, int Length, string Kind);

    public static ApphostVerification Verify(string exePath, IReadOnlyList<string> templatePaths, AuditPolicy policy)
    {
        if (templatePaths.Count == 0)
            return new(ApphostOutcome.Rejected, null, null, false, new[] { "Standart apphost şablonu sağlanmadı (--apphost-template); bütünlük doğrulanamadı." });
        byte[] exe;
        try { exe = File.ReadAllBytes(exePath); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        { return new(ApphostOutcome.Inconclusive, null, null, false, new[] { "Aday dosya okunamadı: " + ex.Message }); }

        var attempts = new List<(string Path, List<string> Problems)>();
        foreach (var tp in templatePaths)
        {
            byte[] tpl;
            try { tpl = File.ReadAllBytes(tp); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { continue; }
            var windows = FindWindows(tpl);
            if (windows is null) continue;                          // geçerli bir apphost şablonu değil → kullanılamaz
            string sha = Convert.ToHexString(SHA256.HashData(tpl)).ToLowerInvariant();
            bool pinned = policy.TrustedApphostTemplates.Any(p => string.Equals(p.Sha256, sha, StringComparison.OrdinalIgnoreCase));
            var problems = Compare(exe, tpl, windows, exePath);
            if (policy.RequirePinnedApphostTemplate && !pinned) problems.Add($"Şablon ({sha[..12]}…) politikada pinli değil.");
            if (problems.Count == 0) return new(ApphostOutcome.Verified, tp, sha, pinned, Array.Empty<string>());
            attempts.Add((tp, problems));
        }
        if (attempts.Count == 0)
            return new(ApphostOutcome.Inconclusive, null, null, false, new[] { "Sağlanan apphost şablonlarının hiçbiri okunamadı veya geçerli bir apphost şablonu değil." });
        var best = attempts.OrderBy(a => a.Problems.Count).First();
        return new(ApphostOutcome.Rejected, best.Path, null, false, best.Problems);
    }

    private static int IndexOf(byte[] hay, string ascii)
    {
        var needle = Encoding.ASCII.GetBytes(ascii);
        var span = hay.AsSpan();
        int first = span.IndexOf(needle);
        if (first < 0) return -1;
        return span[(first + 1)..].IndexOf(needle) >= 0 ? -2 : first;   // -2: birden çok
    }

    /// <summary>Şablonu doğrular (yerel PE32+, tek uygulama-adı tamponu, pencereler tek bölümde) ve pencereleri döndürür.</summary>
    private static List<Window>? FindWindows(byte[] tpl)
    {
        try
        {
            using var pe = new PEReader(new MemoryStream(tpl));
            var h = pe.PEHeaders;
            if (h.PEHeader is null || h.PEHeader.Magic != PEMagic.PE32Plus || pe.HasMetadata) return null;
            int app = IndexOf(tpl, AppPathPlaceholder);
            if (app < 0) return null;
            var list = new List<Window> { new(app, AppPathWindow, "app") };
            int search = IndexOf(tpl, DotnetSearchPlaceholder);
            if (search == -2) return null;
            if (search >= 0) list.Add(new(search - DotnetSearchLead, DotnetSearchWindow, "search"));
            foreach (var w in list)
                if (!h.SectionHeaders.Any(s => w.FileOffset >= s.PointerToRawData && w.FileOffset + w.Length <= s.PointerToRawData + s.SizeOfRawData)) return null;
            return list;
        }
        catch (BadImageFormatException) { return null; }
    }

    private static List<string> Compare(byte[] exe, byte[] tpl, List<Window> windows, string exePath)
    {
        var probs = new List<string>();
        PEReader cpe;
        try { cpe = new PEReader(new MemoryStream(exe)); _ = cpe.PEHeaders; }
        catch (BadImageFormatException) { return new() { "Aday geçerli bir PE dosyası değil." }; }
        using var tpe = new PEReader(new MemoryStream(tpl));
        using (cpe)
        {
            var ch = cpe.PEHeaders; var th = tpe.PEHeaders;
            var cp = ch.PEHeader; var tp = th.PEHeader!;
            if (cp is null || cp.Magic != PEMagic.PE32Plus) return new() { "Aday PE32+ değil." };
            if (cpe.HasMetadata) probs.Add("Aday yönetilen (CLI başlıklı) bir dosya; apphost değil.");
            void Eq<T>(string n, T a, T b) { if (!EqualityComparer<T>.Default.Equals(a, b)) probs.Add($"Başlık alanı farklı: {n}"); }
            Eq("Machine", ch.CoffHeader.Machine, th.CoffHeader.Machine); Eq("Characteristics", ch.CoffHeader.Characteristics, th.CoffHeader.Characteristics);
            Eq("ImageBase", cp.ImageBase, tp.ImageBase); Eq("AddressOfEntryPoint", cp.AddressOfEntryPoint, tp.AddressOfEntryPoint);
            Eq("SectionAlignment", cp.SectionAlignment, tp.SectionAlignment); Eq("FileAlignment", cp.FileAlignment, tp.FileAlignment);
            Eq("DllCharacteristics", cp.DllCharacteristics, tp.DllCharacteristics);
            Eq("MajorOSVersion", cp.MajorOperatingSystemVersion, tp.MajorOperatingSystemVersion); Eq("MinorOSVersion", cp.MinorOperatingSystemVersion, tp.MinorOperatingSystemVersion);
            Eq("MajorSubsystemVersion", cp.MajorSubsystemVersion, tp.MajorSubsystemVersion); Eq("MinorSubsystemVersion", cp.MinorSubsystemVersion, tp.MinorSubsystemVersion);
            Eq("SizeOfStackReserve", cp.SizeOfStackReserve, tp.SizeOfStackReserve); Eq("SizeOfStackCommit", cp.SizeOfStackCommit, tp.SizeOfStackCommit);
            Eq("SizeOfHeapReserve", cp.SizeOfHeapReserve, tp.SizeOfHeapReserve); Eq("SizeOfHeapCommit", cp.SizeOfHeapCommit, tp.SizeOfHeapCommit);
            // SDK yalnızca GUI uygulamaları için alt sistemi değiştirir; başka değer kabul edilmez.
            if (cp.Subsystem != tp.Subsystem && cp.Subsystem != Subsystem.WindowsGui) probs.Add($"Alt sistem beklenmiyor: {cp.Subsystem}");

            // Bölümler
            var tsecs = th.SectionHeaders; var csecs = ch.SectionHeaders;
            if (csecs.GroupBy(s => s.Name).Any(g => g.Count() > 1)) probs.Add("Yinelenen bölüm adı.");
            foreach (var ts in tsecs)
            {
                var matches = csecs.Where(s => s.Name == ts.Name).ToList();
                if (matches.Count != 1) { probs.Add($"Bölüm eksik: {ts.Name}"); continue; }
                var cs = matches[0];
                if (ts.Name != ".reloc" && cs.VirtualAddress != ts.VirtualAddress) probs.Add($"{ts.Name}: VirtualAddress farklı");
                if (cs.VirtualSize != ts.VirtualSize) probs.Add($"{ts.Name}: VirtualSize farklı");
                if (cs.SectionCharacteristics != ts.SectionCharacteristics) probs.Add($"{ts.Name}: nitelikler farklı");
                int n = Math.Min(ts.VirtualSize, ts.SizeOfRawData);
                if (cs.SizeOfRawData < n || (long)cs.PointerToRawData + n > exe.Length) { probs.Add($"{ts.Name}: ham veri eksik"); continue; }
                var masks = windows.Select(w => (Start: w.FileOffset - ts.PointerToRawData, End: w.FileOffset - ts.PointerToRawData + w.Length))
                                   .Where(m => m.End > 0 && m.Start < n).ToList();
                for (int i = 0; i < n; i++)
                {
                    if (masks.Any(m => i >= m.Start && i < m.End)) continue;
                    if (exe[cs.PointerToRawData + i] != tpl[ts.PointerToRawData + i]) { probs.Add($"{ts.Name}: içerik standart apphost ile eşleşmiyor (ilk fark bölüm ofseti 0x{i:X})."); break; }
                }
            }
            foreach (var cs in csecs.Where(c => tsecs.All(t => t.Name != c.Name)))
            {
                if (cs.Name != ".rsrc") { probs.Add($"Şablonda olmayan bölüm: {cs.Name}"); continue; }
                if (((uint)cs.SectionCharacteristics & (ScnCode | ScnExecute | ScnWrite)) != 0) probs.Add(".rsrc bölümü çalıştırılabilir/yazılabilir niteliklere sahip.");
            }
            var reloc = csecs.Where(s => s.Name == ".reloc").ToList();
            if (reloc.Count == 1 && csecs.Any(s => s.Name != ".reloc" && s.VirtualAddress >= reloc[0].VirtualAddress)) probs.Add(".reloc son bölüm değil.");

            // Veri dizinleri
            void Dir(string n, System.Reflection.PortableExecutable.DirectoryEntry c, System.Reflection.PortableExecutable.DirectoryEntry t)
            { if (c.RelativeVirtualAddress != t.RelativeVirtualAddress || c.Size != t.Size) probs.Add($"Veri dizini farklı: {n}"); }
            Dir("Export", cp.ExportTableDirectory, tp.ExportTableDirectory); Dir("Import", cp.ImportTableDirectory, tp.ImportTableDirectory);
            Dir("Exception", cp.ExceptionTableDirectory, tp.ExceptionTableDirectory); Dir("Debug", cp.DebugTableDirectory, tp.DebugTableDirectory);
            Dir("TLS", cp.ThreadLocalStorageTableDirectory, tp.ThreadLocalStorageTableDirectory); Dir("LoadConfig", cp.LoadConfigTableDirectory, tp.LoadConfigTableDirectory);
            Dir("BoundImport", cp.BoundImportTableDirectory, tp.BoundImportTableDirectory); Dir("IAT", cp.ImportAddressTableDirectory, tp.ImportAddressTableDirectory);
            Dir("DelayImport", cp.DelayImportTableDirectory, tp.DelayImportTableDirectory); Dir("CLR", cp.CorHeaderTableDirectory, tp.CorHeaderTableDirectory);
            if (cp.CertificateTableDirectory.Size != 0) probs.Add("Aday'da sertifika/imza tablosu var (SDK çıktısında beklenmez).");
            if (cp.BaseRelocationTableDirectory.Size != tp.BaseRelocationTableDirectory.Size
                || (reloc.Count == 1 && cp.BaseRelocationTableDirectory.RelativeVirtualAddress != reloc[0].VirtualAddress)) probs.Add("Yeniden konumlandırma dizini tutarsız.");
            if (cp.ResourceTableDirectory.Size > 0)
            {
                var rs = csecs.Where(s => s.Name == ".rsrc").ToList();
                int rva = cp.ResourceTableDirectory.RelativeVirtualAddress;
                if (rs.Count != 1 || rva < rs[0].VirtualAddress || rva >= rs[0].VirtualAddress + rs[0].VirtualSize) probs.Add("Kaynak dizini .rsrc bölümünü göstermiyor.");
            }

            // Kaplama (overlay): bölümlerden sonra ek veri olmamalı
            long end = csecs.Max(s => (long)s.PointerToRawData + s.SizeOfRawData);
            if (exe.Length > end) probs.Add($"Bölümlerden sonra {exe.Length - end} bayt ek veri var (kaplama/imza/ekli yük).");

            // İçe aktarma tablosu şablonla aynı
            try { if (!PeImports.Read(exe).SequenceEqual(PeImports.Read(tpl))) probs.Add("İçe aktarma tablosu şablondan farklı."); }
            catch (Exception ex) when (ex is InvalidDataException or ArgumentOutOfRangeException or IndexOutOfRangeException) { probs.Add("İçe aktarma tablosu okunamadı."); }

            // Gömülü tamponlar
            foreach (var w in windows)
            {
                var ts = tsecs.First(s => w.FileOffset >= s.PointerToRawData && w.FileOffset + w.Length <= s.PointerToRawData + s.SizeOfRawData);
                var cs = csecs.FirstOrDefault(s => s.Name == ts.Name);
                if (cs.Name is null) continue;                                    // bölüm eksikliği zaten raporlandı
                long start = (long)cs.PointerToRawData + (w.FileOffset - ts.PointerToRawData);
                if (start + w.Length > exe.Length) { probs.Add("Gömülü tampon dosya sınırı dışında."); continue; }
                var win = exe.AsSpan((int)start, w.Length);
                if (w.Kind == "search")
                {
                    if (!win.SequenceEqual(tpl.AsSpan(w.FileOffset, w.Length))) probs.Add("'.NET arama' tamponu değiştirilmiş; bu yapılandırma doğrulanmıyor.");
                    continue;
                }
                int nul = win.IndexOf((byte)0);
                if (nul <= 0) { probs.Add("Gömülü uygulama adı tamponu geçersiz."); continue; }
                string name = Encoding.ASCII.GetString(win[..nul]);
                if (name == AppPathPlaceholder) { probs.Add("Uygulama adı bağlanmamış (yer tutucu değişmemiş)."); continue; }
                if (!Regex.IsMatch(name, @"^[A-Za-z0-9._\-]{1,200}\.dll$")) probs.Add("Gömülü uygulama adı geçersiz (dizin ayırıcı/beklenmeyen karakter).");
                if (win[(nul + 1)..].IndexOfAnyExcept((byte)0) >= 0) probs.Add("Gömülü uygulama adından sonra sıfır olmayan veri var.");
                string expected = Path.GetFileNameWithoutExtension(exePath) + ".dll";
                if (!string.Equals(name, expected, StringComparison.OrdinalIgnoreCase)) probs.Add($"Gömülü ad ({name}) exe adıyla ({expected}) uyuşmuyor.");
                else
                {
                    var sibling = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(exePath))!, name);
                    bool ok;
                    try { ok = File.Exists(sibling) && MetadataScanner.IsManaged(sibling); } catch (BadImageFormatException) { ok = false; }
                    if (!ok) probs.Add($"Yanında yönetilen '{name}' yok.");
                }
            }
        }
        return probs;
    }
}
