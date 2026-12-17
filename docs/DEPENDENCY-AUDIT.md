# Bağımlılık denetimi

## Mevcut durum
| Proje türü | NuGet paketi |
|---|---|
| `src/*`, `tools/Simulator`, `tools/EventProbe` | **Yok** (yalnızca .NET/WPF çerçevesi) |
| `tests/*` | `Microsoft.NET.Test.Sdk` [17.13.0] (MIT), `xunit` [2.9.3] (Apache-2.0), `xunit.runner.visualstudio` [3.0.2] (Apache-2.0): **yalnızca test** |
| Yerel (native) DLL | **Yok.** SQLite henüz eklenmedi; eklenirse ayrı inceleme ve gerekçe şart |

> Bu sürümler NuGet'e erişimim olmadığı için burada **doğrulanamadı** (hafızadan seçildi). İlk CI restore'u bunu doğrular; hata verirse sürümü güncelleyip politikayı yeniden inceleyin.

## Kurallar
- Sürümler `Directory.Packages.props` içinde **tam sabit** (`[x.y.z]`). Aralık/yüzen sürüm yasak.
- Her paket `security/audit-policy.json` içinde lisans, test/üretim ve gerekçe ile kayıtlı olmalı; lisans `MIT`/`Apache-2.0` listesinde olmalı. **Lisans değeri insan incelemesidir, otomatik doğrulanmaz.**
- Native DLL otomatik yasak DEĞİLDİR (ör. SQLite meşru olabilir); ancak her biri `allowedNativeFiles` kaydı, gerekçe ve içe aktarma incelemesi gerektirir. Sürücü, enjeksiyon, başka süreçlere müdahale veya doğrulanamayan riskli davranış içeren bağımlılık **yasak**.
- Yeni yayımlanmış paket sürümleri yaklaşık iki hafta bekletilir (tedarik zinciri).

## Otomatik denetimler (`scripts/audit.ps1`)
Kaynak taraması · yönetilen P/Invoke/üye denetimi · yerel PE içe aktarma denetimi · beklenmeyen DLL/sürücü dosyası · tam sürüm sabitleme · politika kaydı · `dotnet list package --include-transitive` (doğrudan+geçişli liste) · `--vulnerable` · NuGet Audit (restore) · SHA-256 çıktıları (`SHA256SUMS.txt`).

**Sınırlar:** statik denetim çalışma zamanı güvenliğini veya anti-cheat uyumluluğunu kanıtlamaz. GitHub Actions etiketle sabitli (`@v4`); üretimden önce tam commit SHA'sına sabitleyin. Yerel PE içe aktarma ayrıştırıcısı gerçek bir yerel PE üzerinde **test edilemedi** (bu ortamda yok).

## Paketleme modeli (FAZ 01A.3): DLL tabanlı test paketleri
Geliştirme test paketleri **varsayılan olarak `UseAppHost=false`**, framework-dependent ve win-x64 yayınlanır (`scripts/package.ps1`, CI: `-NoAppHost`). Pakette yerel `.exe`/DLL **olmamalıdır**; CI'da `scripts/audit.ps1 -ExpectNoNative` şunları zorunlu kılar: herhangi bir `.exe` (yönetilen olsa bile), herhangi bir yerel PE ve self-contained çalışma modeli **FAIL**; her pakette `*.runtimeconfig.json` bulunmalı ve `Microsoft.*` 10.x framework'ünü (self-contained işareti olmadan) göstermelidir. Kaynak, bağımlılık, yönetilen assembly (P/Invoke ve üye çağrıları) ve SHA-256 denetimleri aynen sürer. Aşağıdaki apphost doğrulayıcısı **nihai dağıtım aşamasında yeniden değerlendirilmek üzere korunur** (`-WithAppHost` + `audit.ps1` şablon doğrulaması).

> A.2 CI bulgusu: Windows'ta üretilen gerçek apphost'larda doğrulayıcı `.reloc son bölüm değil` ile reddetti. Bu, Windows'un kaynak güncellemesi sonrası bölüm sıralamasına dair varsayımımın (".rsrc, .reloc'tan önce") yanlış olduğunu gösteriyor. Doğrulayıcı bu aşamada DEĞİŞTİRİLMEDİ; nihai dağıtımda yeniden ele alınacak.

## Yerel (native) exe: apphost doğrulaması (FAZ 01A.2; şu an test paketlerinde kullanılmıyor)
Yayınlanan `ShiftTrace.Simulator.exe` ve `ShiftTrace.EventProbe.exe` standart .NET **apphost** dosyalarıdır. Standart apphost KERNEL32'den `LoadLibraryExW`, `LoadLibraryA` ve `GetProcAddress` içe aktarır (kaynak: dotnet/runtime `release/10.0`, `hostmisc/pal.windows.cpp` içindeki `pal::get_current_os_rid_platform`: `LoadLibraryA("ntdll.dll")` + `GetProcAddress(..., "RtlGetVersion")`; apphost `hostmisc`'e bağlanır). Bu yüzden bu üç içe aktarma **yalnızca doğrulanmış** apphost'ta hoşgörülür.

**Ad veya yanındaki .dll doğrulama değildir** (taklit edilebilir). Kural: yerel her `.exe`, SDK'nın apphost **şablonuyla** yapısal olarak karşılaştırılır (`ApphostVerifier`):
- Şablonun tüm bölümleri (VirtualAddress, boyut, nitelikler, içerik) aynı olmalı. SDK'nın yazdığı iki gömülü tampon dışında hiçbir bayt farklı olamaz: uygulama adı tamponu (1025 B) ve ".NET arama" tamponu (512 B; değişmemiş olmalı).
- Başlık alanları ve veri dizinleri aynı olmalı. Yalnızca SDK/Windows'un değiştirdiği alanlar serbest: alt sistem (CUI→GUI), sağlama toplamı, `.rsrc` (yalnızca salt-okunur, eklenmişse) ve `.reloc` konumu.
- İçe aktarma tablosu şablonla aynı; bölümlerden sonra ek veri (kaplama/imza) yok; fazladan bölüm yalnızca `.rsrc`.
- Gömülü ad `<exe adı>.dll` olmalı ve yanında o adlı **yönetilen** dll bulunmalı.
- Şablonlar yalnızca build ortamının SDK'sından gelir (`scripts/audit.ps1` bulur: SDK `packs/Microsoft.NETCore.App.Host.win-x64`, `sdk/*/AppHostTemplate`, NuGet önbelleği). **Şablon yoksa/okunamıyorsa doğrulama yapılamaz:** şablon hiç verilmediyse **FAIL**, verilen şablonlar kullanılamıyorsa **INCOMPLETE**.
- İsteğe bağlı SHA-256 pini: `trustedApphostTemplates` (varsayılan bilgi amaçlı; `requirePinnedApphostTemplate=true` ile zorunlu olur). Şablonun kendi kökeni (SDK kurulumu) bu doğrulamanın dışındadır; şablon imzasızdır (Authenticode yok).
- Hoşgörü kapsamı: doğrulanmış apphost + `apphostTolerated` listesindeki 3 işlev + **yalnızca KERNEL32.dll**. Apphost'taki diğer her yasaklı içe aktarma, doğrulanmamış yerel dosyalardaki ve uygulama kodundaki (P/Invoke dahil) `LoadLibraryA/W` **reddedilir**.

**Varsayılan yol (A.3):** `scripts/package.ps1` (`-NoAppHost` ile aynı): pakette hiç yerel `.exe` olmaz; araçlar `dotnet ShiftTrace.<Araç>.dll` ile çalışır. Simülatör için bir konsol penceresi (dotnet.exe) açılır ve `dotnet` gerekir. Apphost'lu paket için `-WithAppHost`.
