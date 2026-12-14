# FAZ 01A Teslimat Raporu

> Güncelleme: FAZ 01A.1 düzeltmeleri için bkz. `docs/PHASE-01A.1-REPORT.md`.

**Nihai durum: CONDITIONAL PASS**

> Gerçek Windows testleri YAPILMADI. Burada yalnızca platform bağımsız mantık ve statik denetimler çalıştırılabildi. Aşağıdaki kabul kriterlerinden Windows'a bağlı olanlar **tamamlanmış sayılmaz**. Anti-cheat uyumluluğu hakkında hiçbir iddia yoktur. Geliştirme güvenlik sınırları, izole test sonuçları ve gerçek anti-cheat uyumluluğu birbirinin yerine kullanılamaz.

## 1. Tamamlanan özellikler
- ShiftTrace çözümü ve yapısı; marka tutarlı (eski ad aktif dosyalarda yok).
- **Core:** ayrı beklenen/gözlenen olay türleri, UTC + monotonik + Windows olay zamanı, kanıt seviyeleri, eksik veri nedeni; `dwmsEventTime` taşma güvenli; sınırlı kuyruk (düşen olay sayacı, tepe doluluk); eşleştirme (HWND/PID, tolerans, yinelenen, sıra ihlali); değerlendirici (Windows teslim etmedi ≠ uygulamada düştü); CSV/JSON rapor; 17 senaryo kataloğu ve doğrulama; oturum manifesti/ack; tekrar oynatma.
- **Platform.Windows:** `SetWinEventHook` (yalnızca OUTOFCONTEXT) ev sahibi: özel mesaj döngülü iş parçacığı, PID bazlı kayıt, delege ömrü, istisna sınırlama, güvenli unhook.
- **EventProbe:** `watch` (manifest/ack, kuyruk kapasitesi, yavaş tüketici, kuyruk politikası) ve `compare`.
- **Simulator (WPF):** 17 senaryo (16 istenen + manuel Alt-Tab), arayüz alanları, alt süreç senaryoları, JSON dışa aktarma, karşılaştırma.
- **SecurityAudit:** kaynak, P/Invoke, yönetilen üye, yerel PE, dosya türü, bağımlılık, SHA-256; INCOMPLETE/FAIL/PASS çıkış kodları.
- 70 birim testi, 3 Windows entegrasyon testi (ayrı proje), betikler, CI, Sandbox yapılandırması, 8 doküman.

## 2. Dosyalar
`src/ShiftTrace.Core` (7 kaynak), `src/ShiftTrace.Platform.Windows` (2), `tools/ShiftTrace.Simulator` (WPF: App, MainWindow, ScenarioRunner, ChildMode, SimContext, TestWindow, NativeConsole), `tools/ShiftTrace.EventProbe` (1), `tools/ShiftTrace.SecurityAudit` (6), `tests/ShiftTrace.Tests` (4), `tests/ShiftTrace.Tests.WindowsIntegration` (1), `scripts/` (build, test, package, audit, .wsb), `.github/workflows/ci.yml`, `security/audit-policy.json`, `docs/`, `test-results/`.

## 3. Kullanılan Windows API'lerinin tam listesi
**Platform.Windows (P/Invoke, hepsi `NativeMethods.cs`):** `SetWinEventHook` (OUTOFCONTEXT|SKIPOWNPROCESS, hmod=NULL), `UnhookWinEvent`, `GetWindowThreadProcessId`, `GetForegroundWindow`, `GetMessageW`, `PeekMessageW`, `TranslateMessage`, `DispatchMessageW`, `PostThreadMessageW`, `GetCurrentThreadId`.
Gerekçe: ilk dört spesifikasyondaki temel yöntemlerdir. Mesaj döngüsü (`GetMessageW`/`PeekMessageW`/`TranslateMessage`/`DispatchMessageW`) out-of-context hook teslimi için kayıt iş parçacığında zorunludur; `PostThreadMessageW` yalnızca **kendi** hook iş parçacığımıza komut/çıkış (`WM_QUIT`) iletir; `GetCurrentThreadId` onun kimliğini alır. Süreç handle'ı açan hiçbir API yoktur.
**Simulator:** `AllocConsole`, `FreeConsole` (kernel32; yalnızca kendi alt sürecinin konsolu). Yönetilen: WPF `Window.Show/Hide/Close/Activate/WindowState`, `WindowInteropHelper.EnsureHandle`, `System.Windows.Forms.Screen.AllScreens` (yalnızca monitör listesi), `Microsoft.Win32.SaveFileDialog`, `Process.Start`/`WaitForExitAsync`/`Id`/`ExitCode` **yalnızca kendi başlattığı alt süreçler için** (dar, politikada kayıtlı istisna). Mevcut PID: `Environment.ProcessId`.
**Çekirdek ve Probe:** ek yerel API yok; Probe `Process` sınıfını hiç kullanmaz.

## 4. Eklenen bağımlılıklar
Üretim/araç projelerinde NuGet paketi **yok**; yerel DLL **yok**. Yalnızca testlerde: Microsoft.NET.Test.Sdk [17.13.0] MIT, xunit [2.9.3] Apache-2.0, xunit.runner.visualstudio [3.0.2] Apache-2.0 (test altyapısı). Sürümler NuGet'e erişim olmadığından **doğrulanamadı**; ilk CI restore'u doğrular.

## 5. Güvenlik denetimi sonuçları (`test-results/`)
- Gerçek kaynak ağacı: **PASS** (27 `.cs` dosyası; tek bilgi kaydı: Simulator'daki dar `Process.Start` istisnası).
- Bağımlılıklar: **PASS** (3 test paketi tam sabit, politikada kayıtlı, lisans listede).
- İkili tarama: **PASS, ancak** denetlenen, Platform.Windows+Probe kaynaklarından Linux'ta `net10.0` olarak derlenmiş **geçici** çıktıdır (gerçek `net10.0-windows` derlemesi değil). P/Invoke listesi tam olarak 10 giriştir (3. bölüm ile aynı). Simulator ikilisi hiç denetlenemedi.
- Negatif deneme: kaynağa `OpenProcess` ve `Process.GetProcessById` eklenince **FAIL (çıkış 1)**; ikili klasör verilmeyince **INCOMPLETE (çıkış 2)**.
- **Test edilemeyen:** yerel PE içe aktarma ayrıştırıcısı (bu ortamda yerel PE yok), `dotnet list package --vulnerable` (ağ yok), SHA-256 betiği uçtan uca (yalnızca birim testi).
- Statik denetim çalışma zamanı güvenliğini veya anti-cheat uyumluluğunu **kanıtlamaz**.

## 6. Build sonuçları (`test-results/build-log.txt`)
- Core ve SecurityAudit: Release, 0 uyarı, 0 hata (uyarılar hata).
- Platform.Windows/EventProbe `net10.0-windows`: **bu ortamda restore edilemedi** (Windows hedefleme paketi yok). Kaynaklar `net10.0` olarak derlenip doğrulandı; gerçek Windows derlemesi **yapılmadı**.
- Simulator: **derlenmedi.** Mantık dosyaları elle yazılmış WPF taklit türleriyle derlendi; `MainWindow.xaml(.cs)` ve `App.xaml(.cs)` hiç derlenmedi. `TreatWarningsAsErrors` bu projede kapalı.
- **Derlenmiş çalıştırılabilir teslim edilmedi** (Windows build ortamı yok). `scripts/package.ps1` paketleri Windows'ta üretir.

## 7. Test sonuçları
- 70 birim testi **geçici xunit-uyumlu bir koşturucuyla** çalıştırıldı: **70 geçti, 0 başarısız** (`test-results/local-shim-run.txt`). Koşturma sırasında bir hata yakalandı ve düzeltildi (DllImport `EntryPoint` taraması dize içeriğini kaybediyordu).
- Gerçek xunit koşucusu **çalıştırılmadı** (NuGet yok); yerel koşturucu teslim paketinde değildir.

## 8. Çalıştırılamayan testler
Windows entegrasyon testleri (3, `[Trait Category=WindowsDesktop]`); simülatör senaryoları; Probe `watch`; olay kaybı deneyleri; Sandbox/VM kurulumu; CI iş akışı; Setup/Portable duman testi. Hiçbiri başarılı raporlanmamıştır.

## 9. Bilinen hatalar ve sınırlamalar
1. `SetWinEventHook`'taki PID filtresinin sistem kaynaklı olaylardaki (özellikle foreground) davranışı doğrulanmadı; odak test penceresi dışına çıkarsa gözlenmeyebilir.
2. QPC tabanlı monotonik saatin simülatör ve probe süreçleri arasında karşılaştırılabilir olduğu **varsayım**dır.
3. Eşleştirme sezgiseldir; eşleşmeme tek başına "Windows üretmedi" demek değildir.
4. Konsol senaryosu varsayılan terminal ayarına bağlıdır; çoklu monitör/DPI Sandbox'ta güvenilir değildir.
5. Probe, elle verilen PID'nin gerçekten bir Simulator sürecine ait olduğunu **doğrulayamaz** (süreç sorgusu yasak); `--allow-manual-pid` bu yüzden bilinçli bir bayraktır.
6. NuGet paket sürümleri ve Actions sürümleri doğrulanmadı; Actions etiketle sabit (SHA sabitleme gerekli).
7. Simulator'da MultiMonitor yerleşimi farklı DPI'larda yaklaşıktır.

## 10. Manuel test adımları
`docs/ISOLATED-TESTING.md` ve `docs/SIMULATOR-GUIDE.md`. Özet: (1) Windows'ta `scripts/build.ps1`, `test.ps1`, `package.ps1`, `audit.ps1`; (2) paketleri izole ortama taşıyın; (3) Probe'u manifestle başlatın, Simulator senaryolarını çalıştırın; (4) `compare` raporlarını inceleyin; (5) entegrasyon testlerini yalnızca izole ortamda `-Integration` ile çalıştırın.

## 11. FAZ 01B için kalan engeller
Gerçek Windows derleme ve çalıştırma doğrulaması (özellikle Simulator'ın derlenmesi); PID filtresi/foreground davranış deneyi; QPC süreçler arası doğrulaması; olay kaybı deneyleri; CI'ın ilk yeşil çalışması ve paket sürümlerinin doğrulanması; yerel PE denetim doğrulaması.

## Kabul kriterleri
| Kriter | Durum |
|---|---|
| Marka tutarlı | Karşılandı (tarama ile doğrulandı) |
| Gereksiz karmaşıklık yok | Karşılandı (Storage/App/SQLite yok) |
| Simülatör yalnızca kendi pencerelerini yönetiyor | Tasarımla karşılandı; **çalıştırılarak doğrulanmadı** |
| EventProbe yalnızca tanımlı süreçleri gözlemliyor | Tasarımla karşılandı (manifest/PID); doğrulanmadı |
| OUTOFCONTEXT dışı hook yok | Karşılandı (INCONTEXT sabiti tanımlı değil; denetimle doğrulandı) |
| Beklenen/gözlenen ayrımı | Karşılandı (ayrı türler, birim testli) |
| Olay kaybı ve kuyruk taşması raporlanıyor | Mantık birim testli; **gerçek deney yapılmadı** |
| Kapanışta temiz kaynak yönetimi | Kod yazıldı; **Windows'ta doğrulanmadı** |
| Yasaklı API denetimi | Karşılandı (çalıştırıldı, negatif testli) |
| Bağımlılıklar listelenmiş/incelenmiş | Karşılandı (sürümler doğrulanamadı) |
| İzole test talimatları | Karşılandı |
| Gerçek oyunlarla test yok | Karşılandı |
| Çalıştırılmamış test başarılı raporlanmamış | Karşılandı |

FAZ 01B'ye geçilmedi; onayınız bekleniyor.
