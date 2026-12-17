# ShiftTrace güvenlik denetimi: PASS

## source-scan: ok
- [Info] tools/ShiftTrace.Simulator/ScenarioRunner.cs:170: 'Process.Start' politika istisnasıyla izinli (tools/ShiftTrace.Simulator)
- [Info] -: 31 kaynak dosyası tarandı.

## dependencies: ok
- [Info] Microsoft.NET.Test.Sdk: [17.13.0] · MIT · yalnızca test · Test çalıştırıcı altyapısı (yalnızca test projeleri).
- [Info] xunit: [2.9.3] · Apache-2.0 · yalnızca test · Birim test çerçevesi (yalnızca test projeleri).
- [Info] xunit.runner.visualstudio: [3.0.2] · Apache-2.0 · yalnızca test · dotnet test için xunit bulucu (yalnızca test projeleri).
- [Info] -: Lisans değerleri politikadaki insan incelemesinden gelir; otomatik doğrulanmadı. Geçişli bağımlılık ve güvenlik açığı kontrolü: scripts/audit.ps1 (dotnet list package).

## binary-scan: ok
- [Info] -: 1 ikili dosya incelendi.

## package-model: ok
- [Info] /tmp/pub/ShiftTrace.SecurityAudit.runtimeconfig.json: Framework-dependent: Microsoft.NETCore.App 10.0.0

> Statik denetim çalışma zamanı güvenliğini veya anti-cheat uyumluluğunu kanıtlamaz.
