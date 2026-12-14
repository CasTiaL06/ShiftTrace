# FAZ 01A.1: CI Build & xUnit Fix (kısa rapor)

**Durum: düzeltmeler uygulandı; GERÇEK xUnit/analizör doğrulaması yapılmadı.** FAZ 01B'ye geçilmedi; GitHub Actions sonuçlarınız ve onayınız bekleniyor.

## Not
Hata günlüğünün satırlarını görmedim; yalnızca kod listesini (CS0619, xUnit2014, xUnit1031, xUnit2013, xUnit2012, xUnit2017) ve dosyaları aldım. Aşağıdaki eşleştirme **çıkarımdır**. Burada NuGet'e erişim olmadığı için xUnit analizörlerini çalıştıramadım.

## Düzeltmeler
| Kod | Ne yaptım |
|---|---|
| CS0619 + xUnit2014 | `Assert.Throws<ObjectDisposedException>(() => host.RegisterPid(...))` Task döndüren bir lambdaydı (eski, hata-olarak-işaretli aşırı yükleme). `await Assert.ThrowsAsync<...>` ile değiştirildi; test `async Task` oldu. |
| xUnit1031 | Bloklayan işlemler (`.Result`, `.Wait()`, `Task.WaitAll`, `GetAwaiter().GetResult()`) `await` / `Task.WhenAll` oldu; 4 test `async Task` yapıldı (`Complete_WakesBlockedConsumerPromptly`, `ConcurrentProducers_ConserveEveryItem`, `ExpectedEventLog_AddRange...`, `RegisterOwnPid_...`). `Thread.Sleep` yerine `await Task.Delay`. |
| xUnit2013 | `Assert.Equal(1, x.Count)` → `Assert.Single(x)` (14 yer), `Assert.Equal(0, x.Count)` → `Assert.Empty(x)` (1 yer). |
| xUnit2012 | `Assert.True(x.Any(pred))` → `Assert.Contains(x, pred)` (10 yer). |
| xUnit2017 | `Assert.True(list.Contains(t))` → `Assert.Contains(t, list)`. |
| Tam tarama | Üç test dosyasının tamamı gözden geçirildi. Ek olarak analizör riski taşıyan iki kalıp temizlendi: `Assert.False(typeof(A) == typeof(B))` → `Assert.NotEqual`, ve `LatencyStats` için sayaç kıyası yerine kayıt eşitliği. Bir `Assert.True(...)` + `Assert.Contains(...)` karışıklığı yaratan regex düzenlemem hemen yakalanıp onarıldı. |

Test sayısı ve doğrulama kapsamı korundu: hiçbir test silinmedi/atlanmadı; `TreatWarningsAsErrors`, analizörler, `NoWarn`/pragma değiştirilmedi.

## CI ve araç incelemesi (olası sonraki hatalar)
1. **Paket denetimi apphost'ta düşerdi (olası):** yayınlanan `.exe` dosyaları yerel PE'dir; önceki "apphost" tespitim yer tutucu dizesine bakıyordu, ama bu dize yayınlanmış dosyada **uygulama adıyla değiştirilir**. Sonuç: `Politikada kayıtlı olmayan yerel dosya` FAIL'i. Düzeltme: **açık, adla** izin (`allowedApphosts`: yalnızca Simulator ve EventProbe exe'leri; yanında aynı adlı yönetilen `.dll` şart; içe aktarmalar yine denetlenir). Bayt-sezgisi kaldırıldı. Başka hiçbir yerel dosya izinli değil. (Güvenlik gevşetilmedi: tanıma daha açık ve daha dar oldu. Ama gerçek bir apphost üzerinde doğrulanmadı.)
2. `scripts/audit.ps1`: `$ErrorActionPreference='Stop'` altında `Write-Error` betiği 1 koduyla kesiyor, INCOMPLETE (2) kodu ulaşmıyordu. `[Console]::Error.WriteLine` ile düzeltildi. CI yine başarısız olur; yalnızca kod doğru.
3. Denetim aracı `obj/bin` süzgecini Windows ters eğik çizgilerinde yanlış uyguluyordu (`Dependencies`); göreli yol normalleştirilerek düzeltildi (şu an bir sonucu etkilemiyordu).
4. `ci.yml` değiştirilmedi: restore → build → birim test (`--no-build`) → paket → denetim sırası tutarlı. Windows masaüstü gerektiren entegrasyon testleri CI'da zaten çalıştırılmıyor.

## Burada doğrulananlar
- **75 birim testi** (önceki 70 + PE/apphost için 5 yeni) **geçici xUnit-uyumlu koşturucuyla** çalıştırıldı: 75 geçti, 0 başarısız (`test-results/local-shim-run.txt`). **Bu gerçek xUnit değildir**; analizör/derleme doğrulaması sağlamaz.
- Yeni testler yerel PE ayrıştırıcısını ilk kez (elle üretilmiş minimal PE ile) sınadı; bu gerçek bir Windows apphost'u değildir.
- Güvenlik denetimi gerçek kaynak ağacında **PASS**; kaynağa `Process.GetProcessById` eklenince **FAIL (1)**.
- Sezgisel grep ile (analizör değil) kalan şüpheli kalıp yok.

## Doğrulanmayanlar
Gerçek xUnit derlemesi ve analizörler, `net10.0-windows` derlemeleri, gerçek apphost denetimi, CI'ın tamamı, entegrasyon testleri. Bunlar sizin Actions koşunuzda görülecek.

## Değişen dosyalar
`tests/ShiftTrace.Tests/CoreTests.cs`, `tests/ShiftTrace.Tests/AuditTests.cs` (+5 test), `tests/ShiftTrace.Tests.WindowsIntegration/HookHostIntegrationTests.cs`, `tools/ShiftTrace.SecurityAudit/{Policy,Audits,PeImports}.cs`, `security/audit-policy.json`, `scripts/audit.ps1`, `docs/DEPENDENCY-AUDIT.md`, `docs/PHASE-01A-REPORT.md` (not), `docs/PHASE-01A.1-REPORT.md`, `test-results/*`.
