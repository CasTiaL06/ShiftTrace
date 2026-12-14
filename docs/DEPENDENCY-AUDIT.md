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

## Yerel (native) exe istisnası: apphost (FAZ 01A.1)
Yayınlanmış framework-dependent paketlerdeki `ShiftTrace.Simulator.exe` ve `ShiftTrace.EventProbe.exe` standart .NET **apphost** dosyalarıdır (yerel PE). Apphost içindeki yer tutucu dize derleme sırasında uygulama adıyla değiştirildiği için bayt-sezgisiyle tanımak güvenilmezdir. Bu yüzden izin **açık ve adla** verilir (`allowedApphosts` politikası) ve ancak şu koşullarla geçerlidir: ad listede kayıtlı, dosya yerel PE, **yanında aynı adlı yönetilen `.dll` var**. İçe aktarmalar yine denetlenir; yalnızca `apphostTolerated` listesindeki yükleyici işlevleri (`LoadLibraryExW`, `LoadLibraryW`, `GetProcAddress`) hoşgörülür. Listede olmayan her yerel dosya hâlâ **FAIL**dir. Bu mantık elle üretilmiş minimal bir PE ile birim testlidir; gerçek bir Windows apphost'u üzerinde henüz doğrulanmadı (ilk CI paketleme/denetim koşusu bunu gösterecek).
