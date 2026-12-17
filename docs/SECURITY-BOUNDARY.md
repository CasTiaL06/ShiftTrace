# Güvenlik sınırı

**Önce:** Ana Steam hesabının ve envanterin güvenliği tüm proje özelliklerinden önemlidir. Bu belge geliştirme sınırlarını tanımlar; **anti-cheat uyumluluğu hakkında kanıt değildir.**

## Ayrım
| Kavram | Bu faz |
|---|---|
| Geliştirme güvenlik sınırları | Tanımlı ve otomatik denetlenir |
| İzole test sonuçları | Henüz üretilmedi (Windows ortamı yok) |
| Gerçek anti-cheat uyumluluğu | Test EDİLMEDİ, iddia YOK. Kod imzası bunu değiştirmez |

## Kurallar (FAZ 00 + FAZ 01A düzeltmeleri)
- Gerçek oyun testi yok; ana, ikincil veya tek kullanımlık Steam hesabı yok. "Uygulamayı oyundan önce başlatmak" bir güvenlik yöntemi sayılmaz.
- Koruma motoru kalıcı olarak iptal. Hiçbir pencere zorla öne alınmaz, kapatılmaz, gizlenmez, küçültülmez. Odak kazananı odak kaybının sorumlusu ilan etmek yok: kesin gözlem / çıkarım / bilinmeyen ayrı.
- `OpenProcess`, `QueryFullProcessImageName` ve süreç sorguları ilk sürümden **tamamen çıkarıldı** (devre dışı özellik olarak da bulunmaz). Süreç adı pasif yolla bilinemiyorsa PID gösterilir.
- Yönetilen API'ler de dolaylı handle açabilir: `Process.GetProcesses/GetProcessById/GetProcessesByName/GetCurrentProcess`, `MainModule` **yasak**. Mevcut PID için `Environment.ProcessId` kullanılır.
- Tek `Process.Start` istisnası: **Simulator**, yalnızca **kendi exe'sini** alt süreç olarak başlatır (PID'leri manifestte). Bu istisna `security/audit-policy.json`'da proje bazlı ve dardır; EventProbe/Platform/Core'a taşınamaz.
- Simülatör ve EventProbe nihai ShiftTrace dağıtım paketlerine dahil edilmez.

## Hook kuralları
Yalnızca `WINEVENT_OUTOFCONTEXT` (+`SKIPOWNPROCESS`); `hmodWinEventProc` daima `IntPtr.Zero`; `INCONTEXT` sabiti projede **tanımlı bile değildir**; sistem genelinde (PID 0) izleme desteklenmez; yalnızca simülatör PID'leri.

## Denetim
`tools/ShiftTrace.SecurityAudit` (bkz. DEPENDENCY-AUDIT.md, FORBIDDEN-APIS.md). **Statik tarama çalışma zamanı güvenliğini veya anti-cheat uyumluluğunu kanıtlamaz.** Denetim çalıştırılamazsa veya tamamlanamazsa sonuç PASS değil INCOMPLETE'tir (çıkış kodu 2).

## Yerel exe (apphost) kuralı
Yerel bir `.exe`, ancak SDK'nın apphost şablonuyla yapısal olarak doğrulanırsa kabul edilir; ad ve yan dll yetmez (bkz. DEPENDENCY-AUDIT.md). `LoadLibraryA/W` yasağı genel olarak sürer; yalnızca doğrulanmış apphost'taki KERNEL32 yükleyici içe aktarmaları hoşgörülür. Bu, anti-cheat güvencesi değil, yayın paketinin içeriği hakkında bir bütünlük denetimidir.

**FAZ 01A.3:** test paketleri DLL tabanlı olduğundan CI'da yerel `.exe`/DLL beklenmez ve bulunursa FAIL verir (`audit.ps1 -ExpectNoNative`). Apphost doğrulayıcısı ve politikası nihai dağıtım için korunur; güvenlik politikasında gevşetme veya yeni istisna yoktur.
