# ShiftTrace güvenlik denetimi: PASS

## source-scan: ok
- [Info] tools/ShiftTrace.Simulator/ScenarioRunner.cs:172: 'Process.Start' politika istisnasıyla izinli (tools/ShiftTrace.Simulator)
- [Info] -: 29 kaynak dosyası tarandı.

## dependencies: ok
- [Info] Microsoft.NET.Test.Sdk: [17.13.0] · MIT · yalnızca test · Test çalıştırıcı altyapısı (yalnızca test projeleri).
- [Info] xunit: [2.9.3] · Apache-2.0 · yalnızca test · Birim test çerçevesi (yalnızca test projeleri).
- [Info] xunit.runner.visualstudio: [3.0.2] · Apache-2.0 · yalnızca test · dotnet test için xunit bulucu (yalnızca test projeleri).
- [Info] -: Lisans değerleri politikadaki insan incelemesinden gelir; otomatik doğrulanmadı. Geçişli bağımlılık ve güvenlik açığı kontrolü: scripts/audit.ps1 (dotnet list package).

## binary-scan: ok
- [Info] /tmp/auditbin/probe/ShiftTrace.ProbePlatformCheck.dll: P/Invoke: user32.dll!SetWinEventHook
- [Info] /tmp/auditbin/probe/ShiftTrace.ProbePlatformCheck.dll: P/Invoke: user32.dll!UnhookWinEvent
- [Info] /tmp/auditbin/probe/ShiftTrace.ProbePlatformCheck.dll: P/Invoke: user32.dll!GetWindowThreadProcessId
- [Info] /tmp/auditbin/probe/ShiftTrace.ProbePlatformCheck.dll: P/Invoke: user32.dll!GetForegroundWindow
- [Info] /tmp/auditbin/probe/ShiftTrace.ProbePlatformCheck.dll: P/Invoke: user32.dll!GetMessageW
- [Info] /tmp/auditbin/probe/ShiftTrace.ProbePlatformCheck.dll: P/Invoke: user32.dll!PeekMessageW
- [Info] /tmp/auditbin/probe/ShiftTrace.ProbePlatformCheck.dll: P/Invoke: user32.dll!TranslateMessage
- [Info] /tmp/auditbin/probe/ShiftTrace.ProbePlatformCheck.dll: P/Invoke: user32.dll!DispatchMessageW
- [Info] /tmp/auditbin/probe/ShiftTrace.ProbePlatformCheck.dll: P/Invoke: user32.dll!PostThreadMessageW
- [Info] /tmp/auditbin/probe/ShiftTrace.ProbePlatformCheck.dll: P/Invoke: kernel32.dll!GetCurrentThreadId
- [Info] -: 3 ikili dosya incelendi.

> Statik denetim çalışma zamanı güvenliğini veya anti-cheat uyumluluğunu kanıtlamaz.
