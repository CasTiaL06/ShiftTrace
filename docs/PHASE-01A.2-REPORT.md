# FAZ 01A.2: Apphost Güvenlik Denetimi Düzeltmesi (kısa rapor)

**Durum:** düzeltme uygulandı ve yerelde sınandı; **Windows CI'da doğrulanmadı.** FAZ 01B'ye geçilmedi; Actions sonucunuz ve onayınız bekleniyor.

## 1. LoadLibraryA kaynağı (doğrulandı)
- **Resmî kaynak:** dotnet/runtime `release/10.0`, `src/native/corehost/hostmisc/pal.windows.cpp`, `pal::get_current_os_rid_platform`: `LoadLibraryA("ntdll.dll")` ve ardından `GetProcAddress(..., "RtlGetVersion")`. `apphost/standalone/CMakeLists.txt` apphost'u `hostmisc` kütüphanesine bağlar. (`main` dalı apphost'u C'ye taşıyor; .NET 10 için `release/10.0` esas alındı.)
- **İkili kanıt:** gerçek .NET 10.0.0 `win-x64` `apphost.exe` şablonunun KERNEL32 içe aktarmaları arasında `LoadLibraryExW`, `LoadLibraryA`, `GetProcAddress` var; `OpenProcess` vb. yok. Bu dosya Microsoft NuGet paketinden **değil**, conda-forge'un `dotnet-sdk 10.0.100` (win-64) paketinden çıkarıldı (SHA-256 `78da88ee…9e27`); yalnızca yerel doğrulama içindir, pakete girmedi.
- **SDK'nın yamaları ölçüldü:** SDK'nın kendi `HostWriter` kodu Linux'ta gerçek şablona uygulandı. CUI için yalnızca uygulama adı tamponu (64 bayt) değişti; GUI için ek olarak alt sistem alanında 1 bayt. Windows'a özgü `.rsrc` (kaynak) güncellemesi **taklit edilemedi**.

## 2. Önceki mekanizmanın zayıflığı
A.1'in `allowedApphosts` (ad + yan dll) kuralı sahte bir yerel exe tarafından taklit edilebilirdi ve "ada dayalı istisna"ydı. **Tamamen kaldırıldı.**

## 3. Yeni mekanizma (`ApphostVerifier`) ve kapsamı
Yerel exe, build ortamının SDK apphost **şablonuyla** yapısal olarak karşılaştırılır: bölümler (VA/boyut/nitelik/içerik), başlık alanları, veri dizinleri, içe aktarma tablosu, kaplama yok, yalnızca salt-okunur `.rsrc` fazlası; SDK'nın yazdığı iki tampon (1025 B ad, 512 B arama; boyutlar resmî kaynaktan) dışında bayt farkı yok; gömülü ad `<exe>.dll` ve yanında **yönetilen** dll. Şablon yoksa **FAIL**, şablonlar kullanılamıyorsa **INCOMPLETE**. İsteğe bağlı SHA-256 pini (`requirePinnedApphostTemplate`, varsayılan kapalı).
**İstisna kapsamı:** yalnızca doğrulanmış apphost + `LoadLibraryExW/LoadLibraryA/GetProcAddress` + yalnızca `KERNEL32.dll`. (`LoadLibraryW` hoşgörüden çıkarıldı.) Diğer yasaklı API kontrolleri eksiksiz sürüyor; kaynak taraması `LoadLibraryA/W/ExA/ExW`, `PostMessageA/W`, `SendMessageA/W`, `SetWindowsHookExA/W`, `QueryFullProcessImageNameA/W` varyantlarıyla genişletildi (sıkılaştırma).

## 4. Sonuçlar
- **90 birim testi** geçici xUnit-uyumlu koşturucuyla: **90 geçti, 0 başarısız** (`test-results/local-shim-run.txt`). Gerçek xUnit değildir. Önceki 70 test aynen duruyor; eski 5 `NativePe` testinden 1'i aynen, **4'ü yeni anlamla yeniden yazıldı** (konuları olan ad-listesi istisnası kalktığı için); hiçbiri silinmedi, sayı korundu. 17 yeni test ekli. İstenen regresyonların tümü var: doğrulanmış apphost kabul; aynı adlı sahte exe ret; yan dll'li sahte exe ret; uygulama kodunda `LoadLibraryA` (binary + kaynak) ret; doğrulanmamış yerel dosyada `LoadLibraryA` ret; apphost içinde diğer yasaklı API'ler ret; doğrulanamazsa FAIL/INCOMPLETE; ek olarak ad/NUL/arama-tamponu kurcalama, ek bölüm, kaplama, çalıştırılabilir `.rsrc`, alt sistem, yönetilmeyen yan dll, başka DLL'den içe aktarma, pin.
- **Gerçek apphost'la yerel deney (11 senaryo, hepsi beklenen sonuç):** SDK-yamalı gerçek CUI+GUI apphost'lar kabul; bağlanmamış şablon, `.text`/`.rdata`'da 1 bayt değişikliği, eklenmiş veri, yan dll yok, ad uyuşmazlığı, şablon yok reddedildi; okunamayan şablon INCOMPLETE; pin zorunluluğu çalıştı (`test-results/real-apphost-local-verification.txt`).
- Güvenlik denetimi gerçek ağaçta PASS; uçtan uca CLI: şablonsuz FAIL (1), ad uyuşmazlığı FAIL (1), doğru apphost PASS (0).

## 5. Yapılamayanlar / riskler (açıkça)
1. **Windows'ta üretilmiş gerçek apphost ile test yapılamadı.** Windows'un `UpdateResource` adımı (`.rsrc` ekleme, `.reloc` taşıma, sağlama toplamı) taklit edilemedi; doğrulayıcı bunu "salt-okunur `.rsrc` fazlası + `.reloc` en sonda + aynı VA'lar" varsayımıyla tolere ediyor. Varsayım yanlışsa CI'da **FAIL** görürsünüz ve mesaj hangi bölümün/alanın farklı olduğunu söyler; lütfen o günlüğü iletin.
2. Şablonun kökeni SDK kurulumuna dayanır; Microsoft NuGet paketiyle karşılaştırılmadı. Politikadaki pin, yerel gözlemdir.
3. Gerçek xUnit/analizör, `net10.0-windows` derlemesi, CI: yine doğrulanmadı.
4. **`UseAppHost=false` değerlendirmesi:** uygulanabilir. Pakette yerel dosya kalmaz (binary-scan sorunsuz geçer). Bedeli: Simülatör için konsol penceresi, PATH'te `dotnet` gerekliliği; Simülatör alt süreç başlatma kodu buna uyarlandı (mantık dosyaları taklit türlerle derlendi, WPF/Windows'ta denenmedi). `scripts/package.ps1 -NoAppHost` yedek anahtardır; CI varsayılanı apphost doğrulamasıdır.

## Değişen dosyalar
`tools/ShiftTrace.SecurityAudit/{ApphostVerifier(yeni),Audits,Policy,PeImports,Program}.cs`, `security/audit-policy.json`, `tools/ShiftTrace.Simulator/ScenarioRunner.cs`, `scripts/{audit,package}.ps1`, `tests/ShiftTrace.Tests/{AuditTests.cs,TestPe.cs(yeni)}`, `docs/{DEPENDENCY-AUDIT,SECURITY-BOUNDARY,SIMULATOR-GUIDE}.md`, `docs/PHASE-01A.2-REPORT.md`, `test-results/*`. `ci.yml` değişmedi.
