# ShiftTrace

Pasif, salt okunur bir **Windows pencere teşhis** uygulaması. Bu depo şu an **FAZ 01A** aşamasındadır: nihai uygulama değil, **test altyapısı ve güvenlik temeli**.

> **DEVELOPMENT TEST ONLY.** Buradaki araçlar yalnızca Steam ve anti-cheat yazılımı bulunmayan **izole** bir Windows ortamında kullanılmak içindir. Gerçek oyunlarla kullanmayın. Hiçbir sürüm anti-cheat uyumluluğu garantisi vermez.

## Üç ayrı kavram (birbirinin yerine kullanılamaz)
1. **Geliştirme güvenlik sınırları:** yasaklı API'ler, statik denetim, bağımlılık politikası (`docs/SECURITY-BOUNDARY.md`).
2. **İzole test sonuçları:** Sandbox/VM içinde simülatör + probe ile ölçülen olay davranışı (`docs/ISOLATED-TESTING.md`).
3. **Gerçek anti-cheat uyumluluğu:** BU FAZDA HİÇ TEST EDİLMEDİ ve hiçbir yerde iddia edilmez.

## İçerik
| Yol | Açıklama |
|---|---|
| `src/ShiftTrace.Core` | Olay modeli, sınırlı kuyruk, eşleştirme, değerlendirme, senaryo kataloğu (platform bağımsız) |
| `src/ShiftTrace.Platform.Windows` | `SetWinEventHook` (yalnızca OUTOFCONTEXT) sarmalayıcısı |
| `tools/ShiftTrace.Simulator` | WPF test simülatörü (yalnızca KENDİ pencerelerini yönetir) |
| `tools/ShiftTrace.EventProbe` | Simülatör süreçlerinin pencere olaylarını gözlemleyen minimal konsol aracı |
| `tools/ShiftTrace.SecurityAudit` | Yasaklı API, P/Invoke, PE, bağımlılık, SHA-256 denetimi |
| `tests/` | Birim testleri (platform bağımsız) ve Windows entegrasyon testleri (ayrı proje) |
| `security/audit-policy.json` | Denetim politikası ve bağımlılık kayıtları |

## Hızlı başlangıç (Windows, geliştirici makinesi: yalnızca derleme/birim test)
```powershell
./scripts/build.ps1
./scripts/test.ps1
./scripts/package.ps1
./scripts/audit.ps1 -BinDirs (Get-ChildItem artifacts/packages -Directory).FullName
```
Test paketleri **DLL tabanlıdır** (yerel `.exe` yok; framework-dependent, .NET 10 Desktop Runtime gerekir): `dotnet ShiftTrace.Simulator.dll`, `dotnet ShiftTrace.EventProbe.dll ...`. Çalıştırma (yalnızca izole ortamda): `docs/SIMULATOR-GUIDE.md`.

## Marka
Proje adı **ShiftTrace**'dir. Önceki araştırma raporu arşiv olarak ayrıdır ve bu depoda kullanılmaz.
