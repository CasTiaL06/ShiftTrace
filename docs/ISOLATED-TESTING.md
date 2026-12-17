# İzole test ortamı

**Hiçbir otomatik değişiklik yapılmaz:** Bu depo Windows özelliklerini kendiliğinden etkinleştirmez, bilgisayarınızın ayarlarını değiştirmez. Aşağıdaki adımlar SİZİN kararınızla uygulanır. İzole ortam kullanılamıyorsa bu bir **ENGEL**dir; ana bilgisayarda gerçek oyun testi önerilmez.

## Ortam kuralları
Steam, CS2, FACEIT, Vanguard ve diğer oyun anti-cheat yazılımları **kurulu olmamalı**; kişisel hesap ve dosya yok; mümkünse ağ kapalı; yönetici yetkisi gerekmez (`asInvoker`).

## Seçenek 1: Windows Sandbox (önerilen)
Gereksinimler (Microsoft belgeleri): Windows 11 veya Windows 10 (build 18305+/1903+) **Pro, Enterprise, Education** (Home desteklenmez); AMD64 (Windows 11 22H2+ ile Arm64); BIOS'ta sanallaştırma açık; en az 4 GB RAM (8 önerilir); en az 1 GB boş disk; en az 2 çekirdek. Aynı anda tek örnek çalışır.
**Bilinen sınırlar (üçüncü taraf kaynaklara göre):** yüksek DPI ve çoklu monitörde sınırlı destek: bu yüzden **MultiMonitor ve DPI senaryoları Sandbox'ta güvenilir sonuç vermez** (aşağıda "Fiziksel makine" bölümü).
1. Özelliği kendiniz etkinleştirin (Windows Özellikleri → Windows Sandbox) ve gerekirse yeniden başlatın.
2. `C:\ShiftTraceTest\packages` altına `artifacts/packages` içindeki iki portable klasörü ve .NET 10 Desktop Runtime kurulumunu koyun; `C:\ShiftTraceTest\results` **boş** bir klasör olsun.
3. `scripts/ShiftTrace-Sandbox.wsb` dosyasını açın (ağ ve GPU kapalı, panoya yönlendirme kapalı).
4. Sandbox içinde **.NET 10 Desktop Runtime (x64)** kurun (paketler framework-dependent ve DLL tabanlıdır; çalışma zamanı pakette YOKTUR; ağ kapalıysa kurulum dosyasını `packages` klasörüne önceden koyun).
5. İki PowerShell penceresi açın (Sandbox açılışında `packages` klasöründe bir PowerShell kendiliğinden açılır). Paketler DLL tabanlıdır; `dotnet` tam yoluyla çalıştırın:
   - Simülatör: `& "C:\Program Files\dotnet\dotnet.exe" .\ShiftTrace.Simulator-portable-DEVELOPMENT-TEST-ONLY\ShiftTrace.Simulator.dll`
   - Probe (Simülatör'ün gösterdiği manifest yoluyla): `& "C:\Program Files\dotnet\dotnet.exe" .\ShiftTrace.EventProbe-portable-DEVELOPMENT-TEST-ONLY\ShiftTrace.EventProbe.dll watch --manifest "<yol>\session.json"`
6. Ayrıntılı adımlar için `docs/SIMULATOR-GUIDE.md`. Bitince `%LOCALAPPDATA%\ShiftTrace\sessions` klasörünü `C:\ShiftTraceTest\results` içine kopyalayın; Sandbox kapanınca her şey silinir.

## Seçenek 2: Hyper-V sanal makine
Temiz bir Windows (Steam/anti-cheat yok), denetim noktası alın, ağ adaptörünü kaldırın, dosyaları ISO/sanal disk ile taşıyın. Çoklu monitör için sanal makine sınırları geçerlidir.

## Fiziksel makine (yalnızca MultiMonitor/DPI için)
Steam ve anti-cheat yazılımı bulunmayan, ayrı bir Windows kurulumu (ayrı disk/bölüm) gerekir. Mevcut oyun bilgisayarınızda **yapmayın**.

## Doğrulama kanıtı (önerilen)
Sysinternals Process Monitor ile "ShiftTrace.EventProbe, hedef dışı bir sürece handle/iş parçacığı/modül olayı üretmiyor" kaydı alın. Bu bir **davranış gözlemidir**, anti-cheat güvencesi değildir.

## Testler
`scripts/test.ps1` (birim testleri). `scripts/test.ps1 -Integration` yalnızca izole ortamda ve elle. Çalıştırılamayan test **atlandı** olarak işaretlenir, geçti sayılmaz.
