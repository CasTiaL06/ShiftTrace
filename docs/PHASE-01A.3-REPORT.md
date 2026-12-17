# FAZ 01A.3: DLL Tabanlı Geliştirme Test Paketleri (kısa rapor)

**Durum:** değişiklikler uygulandı ve yerelde sınandı; **Windows CI'da doğrulanmadı.** FAZ 01B'ye geçilmedi; CI sonucunuz ve onayınız bekleniyor.

## Hatanın nedeni (A.2)
`.reloc son bölüm değil`: apphost doğrulayıcım, Windows'un kaynak güncellemesi sonrası `.reloc`'un son bölüm olacağını varsayıyordu; gerçek Windows çıktısı bunu çürüttü (bu çıkarım hata mesajına dayanır; tam günlüğü görmedim). `ApphostVerifier` ve testleri **değiştirilmedi**, nihai dağıtım için korunuyor.

## Yapılanlar
- **Varsayılan paketleme DLL tabanlı:** `package.ps1` varsayılan olarak `-p:UseAppHost=false` ile `-r win-x64 --self-contained false` yayınlar; `-WithAppHost` yalnızca gelecekteki değerlendirme içindir. Betik ayrıca pakette `.exe` ve eksik `runtimeconfig.json` varsa durur.
- **CI:** paketleme `package.ps1 -NoAppHost`, denetim `audit.ps1 -BinDirs ... -ExpectNoNative`; yeni "Denetim raporunu göster" adımı (`if: always()`) gerçek hata mesajını günlüğe basar.
- **Denetim aracı (yalnızca sıkılaştırma):** `--expect-no-native`: herhangi bir `.exe` (yönetilen olsa bile) ve herhangi bir yerel PE → FAIL; doğrulanmış apphost bile bu modda reddedilir. Yeni `package-model` denetimi: her pakette `*.runtimeconfig.json`, `Microsoft.*` 10.x framework, self-contained işareti yok, yanında aynı adlı dll. Kaynak, bağımlılık, yönetilen assembly (P/Invoke + üye çağrıları), yerel PE ve SHA-256 denetimleri aynen sürüyor; politikada değişiklik/istisna yok.
- **Simülatör alt süreçleri:** başlatma mantığı test edilebilir `ChildLaunch` (Core) olarak ayrıldı: host `dotnet` ise giriş dll'i ilk argüman olur. Simülatör'ün Probe komut metni `dotnet ShiftTrace.EventProbe.dll ...` oldu.
- **Sandbox:** `.wsb` açılışta paketler klasöründe PowerShell açar; `ISOLATED-TESTING.md`, `SIMULATOR-GUIDE.md`, `README.md`, `DEPENDENCY-AUDIT.md`, `SECURITY-BOUNDARY.md` DLL tabanlı çalıştırmaya (`dotnet ...dll`, tam yol, Desktop Runtime) göre güncellendi.

## Sonuçlar (yerel)
- **107 birim testi** geçici xUnit-uyumlu koşturucuyla: **107 geçti, 0 başarısız** (önceki 90 aynen + 17 yeni). Gerçek xUnit değildir. Kontrol sırasında koşturucumun dizi karşılaştırma hatası düzeltildi (ürün kodu değil).
- Yeni regresyonlar: `ChildLaunch` (dotnet host / apphost / büyük-küçük harf / yol eksikse hata / argüman sırası), DLL-only pakette `.exe`, doğrulanmış apphost, yerel dll ve yasaklı P/Invoke reddi; temiz paket kabulü; apphost mekanizmasının `expectNoNative=false` iken korunması; çalışma modeli (geçerli, Desktop `frameworks` dizisi, eksik/self-contained/yanlış framework/bozuk JSON/yetim config, dizin yok → INCOMPLETE); CI/betik sözleşmesi.
- **Gerçek yayın çıktısı üzerinde (vekil: konsol aracı SecurityAudit, `package.ps1` ile aynı bayraklar):** çıktı yalnızca `.dll`, `.pdb`, `.deps.json`, `.runtimeconfig.json` (`Microsoft.NETCore.App 10.0.0`); `--expect-no-native` denetimi **PASS**; `.exe` eklenince **FAIL (1)**, runtimeconfig silinince **FAIL (1)**. Güvenlik denetimi gerçek kaynak ağacında PASS.
- Heuristik grep (analizör değil): xUnit analizör kalıpları yok.

## Doğrulanamayanlar
1. **WPF/`net10.0-windows` paketinin gerçek yayını** ve `dotnet ShiftTrace.Simulator.dll` çalıştırması, alt süreç başlatma (Windows), Desktop framework'lü `runtimeconfig.json` biçimi (yalnızca sentetik örnekle sınandı), Sandbox akışı.
2. **PowerShell betikleri çalıştırılmadı** (burada `pwsh` yok): yalnızca parantez/tırnak dengesi, YAML ve XML sözdizimi doğrulandı. `package.ps1`'deki çok satırlı not metni önceki taslakta hatalıydı, düzeltildi; yine de CI'da ilk gerçek koşu bekleniyor.
3. Gerçek xUnit/analizörler, CI'ın tamamı. Anti-cheat uyumluluğu hakkında hiçbir iddia yoktur.
4. Simülatör'ü `dotnet.exe` ile başlatınca konsol penceresi açılır (beklenen).

## Değişen dosyalar
`scripts/{package,audit}.ps1`, `scripts/ShiftTrace-Sandbox.wsb`, `.github/workflows/ci.yml`, `src/ShiftTrace.Core/Session/ChildLaunch.cs` (yeni), `tools/ShiftTrace.Simulator/{ScenarioRunner,MainWindow.xaml}.cs`, `tools/ShiftTrace.SecurityAudit/{Audits,Program}.cs`, `tests/ShiftTrace.Tests/PackagingTests.cs` (yeni), `docs/*`, `README.md`, `test-results/*`.
