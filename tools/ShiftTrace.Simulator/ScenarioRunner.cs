using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using ShiftTrace.Core.Evaluation;
using ShiftTrace.Core.Events;
using ShiftTrace.Core.Scenarios;
using ShiftTrace.Core.Session;

namespace ShiftTrace.Simulator;

/// <summary>
/// Senaryoları çalıştırır. YALNIZCA kendi test pencerelerini yönetir (WPF Window API'leri); başka hiçbir uygulamaya,
/// oyuna veya güvenlik mekanizmasına dokunmaz. Windows'un odak kurallarını aşmaya ÇALIŞMAZ: Activate() reddedilirse bu kaydedilir.
/// Otomatik klavye/fare girdisi üretilmez.
/// </summary>
internal sealed class ScenarioRunner
{
    private sealed class SkipException : Exception { public SkipException(string m) : base(m) { } }

    private readonly ScenarioConfig _cfg;
    private readonly string _dir, _sessionId;
    private readonly bool _waitForProbe;
    private readonly Action<string> _status;
    private readonly Action<double> _progress;
    private readonly SimContext _ctx;
    private readonly List<TestWindow> _open = new();
    private readonly List<int> _pids = new();

    public ScenarioRunner(ScenarioConfig cfg, string sessionDir, string sessionId, bool waitForProbe, Action<string> status, Action<double> progress)
    {
        _cfg = cfg; _dir = sessionDir; _sessionId = sessionId; _waitForProbe = waitForProbe; _status = status; _progress = progress;
        _ctx = new SimContext(sessionId);
        _pids.Add(_ctx.Pid);
    }

    private string ManifestPath => Path.Combine(_dir, "session.json");
    private string AckPath => Path.Combine(_dir, "probe-ack.json");
    private void WriteManifest(bool finished) =>
        AtomicJson.Write(ManifestPath, new SessionManifest(_sessionId, "ShiftTrace.Simulator", _pids.ToList(), finished, DateTimeOffset.UtcNow));

    public async Task<SimulatorRecording> RunAsync(CancellationToken ct)
    {
        var started = DateTimeOffset.UtcNow;
        bool aborted = false, skipped = false; string? skipReason = null;
        Directory.CreateDirectory(_dir);
        WriteManifest(false);
        try
        {
            if (_waitForProbe)
            {
                _status("Probe bekleniyor (en çok 45 sn)...");
                var (ok, reason) = await _ctx.WaitForAckAsync(AckPath, TimeSpan.FromSeconds(45), ct);
                if (!ok) { _ctx.Failures.Add("Probe onayı alınamadı: " + reason); aborted = true; throw new OperationCanceledException(); }
            }
            _status("Senaryo çalışıyor: " + ScenarioCatalog.Get(_cfg.Scenario).Name);
            await RunScenarioAsync(ct);
            _status("Senaryo tamamlandı.");
        }
        catch (OperationCanceledException) { aborted = true; if (_ctx.Failures.Count == 0) _ctx.Failures.Add("Çalışma durduruldu."); }
        catch (SkipException s) { skipped = true; skipReason = s.Message; _status("ATLANDI: " + s.Message); }
        catch (Exception ex) { aborted = true; _ctx.Failures.Add("Beklenmeyen hata: " + ex.GetType().Name + ": " + ex.Message); }
        finally
        {
            CleanupWindows();
            WriteManifest(true);
        }
        return new SimulatorRecording(_sessionId, _cfg, started, DateTimeOffset.UtcNow, _ctx.Expected.Snapshot(), _ctx.Actions.ToList(), _ctx.Failures.ToList(),
            aborted, skipped, skipReason, RuntimeInformation.OSDescription + " | " + RuntimeInformation.FrameworkDescription);
    }

    // ---- yardımcılar -------------------------------------------------------------------------------------------------
    private static async Task Pause(int ms, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (ms <= 0) await Task.Yield(); else await Task.Delay(ms, ct);
    }

    private TestWindow NewWindow(string title, double left = 80, double top = 80, bool borderless = false, bool maximized = false)
    {
        long t0 = _ctx.Now();
        var w = new TestWindow(title, left, top);
        if (borderless) w.MakeBorderlessMaximized(); else if (maximized) w.WindowState = WindowState.Maximized;
        long h = w.EnsureHwnd();
        _ctx.Expect(t0, WindowEventKind.Create, h, ExpectationRequirement.Required, $"{title}: pencere oluşturuldu");
        _ctx.Act("Oluştur: " + title);
        _open.Add(w);
        return w;
    }

    private async Task ShowAsync(TestWindow w, CancellationToken ct, bool pause = true)
    {
        long t0 = _ctx.Now();
        w.Show();
        long h = w.Hwnd;
        _ctx.Expect(t0, WindowEventKind.Show, h, ExpectationRequirement.Required, w.Title + ": gösterildi");
        _ctx.Expect(t0, WindowEventKind.Foreground, h, ExpectationRequirement.BestEffort, w.Title + ": odak (Windows reddedebilir)");
        _ctx.Act("Göster: " + w.Title);
        if (pause) await Pause(_cfg.DelayBetweenEventsMs, ct);
    }

    private void CloseWin(TestWindow w, string note = "")
    {
        long t0 = _ctx.Now(); long h = w.Hwnd;
        w.Close();
        _ctx.Expect(t0, WindowEventKind.Hide, h, ExpectationRequirement.BestEffort, w.Title + ": kapanışta gizlenme" + note);
        _ctx.Expect(t0, WindowEventKind.Destroy, h, ExpectationRequirement.Required, w.Title + ": yok edildi" + note);
        _ctx.Act("Kapat: " + w.Title + note);
        _open.Remove(w);
    }

    private async Task HideShowAsync(TestWindow w, CancellationToken ct)
    {
        long t0 = _ctx.Now(); long h = w.Hwnd;
        w.Hide();
        _ctx.Expect(t0, WindowEventKind.Hide, h, ExpectationRequirement.Required, w.Title + ": gizlendi");
        _ctx.Act("Gizle: " + w.Title);
        await Pause(_cfg.DelayBetweenEventsMs, ct);
        await ShowAsync(w, ct);
    }

    private async Task MinimizeRestoreAsync(TestWindow w, CancellationToken ct)
    {
        long t0 = _ctx.Now(); long h = w.Hwnd;
        w.WindowState = WindowState.Minimized;
        _ctx.Expect(t0, WindowEventKind.MinimizeStart, h, ExpectationRequirement.Required, w.Title + ": küçültüldü");
        _ctx.Act("Küçült: " + w.Title);
        await Pause(_cfg.DelayBetweenEventsMs, ct);
        long t1 = _ctx.Now();
        w.WindowState = WindowState.Normal;
        _ctx.Expect(t1, WindowEventKind.MinimizeEnd, h, ExpectationRequirement.Required, w.Title + ": geri yüklendi");
        _ctx.Expect(t1, WindowEventKind.Foreground, h, ExpectationRequirement.BestEffort, w.Title + ": odak (Windows reddedebilir)");
        _ctx.Act("Geri yükle: " + w.Title);
        await Pause(_cfg.DelayBetweenEventsMs, ct);
    }

    private async Task ActivateAsync(TestWindow w, CancellationToken ct)
    {
        long t0 = _ctx.Now(); long h = w.Hwnd;
        bool r = w.Activate();   // WPF; Windows'un foreground kurallarına tabidir. Reddedilirse hata değil SONUÇTUR.
        _ctx.Expect(t0, WindowEventKind.Foreground, h, ExpectationRequirement.BestEffort, w.Title + ": etkinleştirme denemesi");
        await Pause(_cfg.DelayBetweenEventsMs, ct);
        _ctx.Act("Etkinleştir: " + w.Title, true, $"Activate()={r}, IsActive={w.IsActive}");
    }

    private void CleanupWindows()
    {
        foreach (var w in _open.ToList())
        {
            try { CloseWin(w, " (temizlik)"); }
            catch (Exception ex) { _ctx.Failures.Add("Temizlik hatası: " + ex.GetType().Name + ": " + ex.Message); }
        }
    }

    // ---- alt süreçler ------------------------------------------------------------------------------------------------
    private Process SpawnChild(string mode, int lifetimeMs, int count, bool shutdownWhileOpen)
    {
        var host = Environment.ProcessPath ?? throw new InvalidOperationException("Süreç yolu yok");
        var psi = new ProcessStartInfo(host) { UseShellExecute = false };
        // UseAppHost=false (DLL tabanlı) dağıtımda çalışan süreç "dotnet"tir: uygulama dll'i ilk argüman olmalı.
        if (string.Equals(Path.GetFileNameWithoutExtension(host), "dotnet", StringComparison.OrdinalIgnoreCase))
            psi.ArgumentList.Add(System.Reflection.Assembly.GetEntryAssembly()?.Location ?? throw new InvalidOperationException("Giriş assembly yolu yok"));
        foreach (var a in new[] { "--child", mode, "--session-dir", _dir, "--session-id", _sessionId, "--lifetime-ms", lifetimeMs.ToString(), "--count", count.ToString() })
            psi.ArgumentList.Add(a);
        if (_waitForProbe) psi.ArgumentList.Add("--require-ack");
        if (shutdownWhileOpen) psi.ArgumentList.Add("--shutdown-while-open");
        var p = Process.Start(psi) ?? throw new InvalidOperationException("Alt süreç başlatılamadı");
        _pids.Add(p.Id);
        WriteManifest(false);   // Probe yeni PID için hook kaydeder; alt süreç ack gelene kadar pencere açmaz
        return p;
    }

    private async Task WaitChildrenAsync(IEnumerable<Process> children, CancellationToken ct)
    {
        foreach (var p in children.ToList())
        {
            using (p)
            {
                await p.WaitForExitAsync(ct);
                var result = AtomicJson.TryRead<ChildResult>(Path.Combine(_dir, $"expected-{p.Id}.json"));
                if (result is null) { _ctx.Failures.Add($"Alt süreç {p.Id}: sonuç dosyası yok (çıkış kodu {p.ExitCode})."); continue; }
                _ctx.Expected.AddRange(result.Expected);
                _ctx.Actions.AddRange(result.Actions);
                _ctx.Failures.AddRange(result.Failures.Select(f => $"[alt süreç {p.Id}] {f}"));
                if (p.ExitCode != 0) _ctx.Failures.Add($"Alt süreç {p.Id} çıkış kodu {p.ExitCode}.");
            }
        }
    }

    // ---- senaryolar --------------------------------------------------------------------------------------------------
    private async Task RunScenarioAsync(CancellationToken ct)
    {
        int R = _cfg.Repeat, N = _cfg.WindowCount, L = _cfg.WindowLifetimeMs, D = _cfg.DelayBetweenEventsMs;
        switch (_cfg.Scenario)
        {
            case ScenarioId.NormalCreate:
                for (int r = 0; r < R; r++) { var w = NewWindow($"normal {r + 1}", 80 + r * 30, 80 + r * 30); await ShowAsync(w, ct); await Pause(L, ct); _progress((r + 1.0) / R); }
                break;
            case ScenarioId.CloseWindow:
                for (int r = 0; r < R; r++) { var w = NewWindow($"kapanacak {r + 1}"); await ShowAsync(w, ct); await Pause(L, ct); CloseWin(w); await Pause(D, ct); _progress((r + 1.0) / R); }
                break;
            case ScenarioId.ShowHide:
                { var w = NewWindow("gizle-göster"); await ShowAsync(w, ct); for (int r = 0; r < R; r++) { await HideShowAsync(w, ct); _progress((r + 1.0) / R); } }
                break;
            case ScenarioId.MinimizeRestore:
                { var w = NewWindow("küçült-geri yükle"); await ShowAsync(w, ct); for (int r = 0; r < R; r++) { await MinimizeRestoreAsync(w, ct); _progress((r + 1.0) / R); } }
                break;
            case ScenarioId.FocusSwitch:
            case ScenarioId.RapidSwitching:
            case ScenarioId.SameProcessMultiWindow:
                {
                    int count = _cfg.Scenario == ScenarioId.SameProcessMultiWindow ? N : Math.Max(2, N);
                    var ws = Enumerable.Range(0, count).Select(i => NewWindow($"pencere {i + 1}", 60 + i * 50, 60 + i * 50)).ToList();
                    foreach (var w in ws) await ShowAsync(w, ct, pause: false);
                    await Pause(D, ct);
                    for (int r = 0; r < R; r++) { foreach (var w in ws) await ActivateAsync(w, ct); _progress((r + 1.0) / R); }
                }
                break;
            case ScenarioId.ShortLivedPopups:
                for (int r = 0; r < R; r++) { var w = NewWindow($"popup {r + 1}"); await ShowAsync(w, ct, pause: false); await Pause(L, ct); CloseWin(w); await Pause(D, ct); _progress((r + 1.0) / R); }
                break;
            case ScenarioId.VariableLifetimes:
                for (int r = 0; r < R; r++)
                {
                    var ws = Enumerable.Range(0, N).Select(i => NewWindow($"değişken {r + 1}.{i + 1}", 60 + i * 30, 60 + i * 30)).ToList();
                    foreach (var w in ws) await ShowAsync(w, ct, pause: false);
                    foreach (var w in ws) { await Pause(L, ct); CloseWin(w); }
                    _progress((r + 1.0) / R);
                }
                break;
            case ScenarioId.FullscreenLike:
            case ScenarioId.BorderlessFullscreen:
                for (int r = 0; r < R; r++)
                {
                    var w = NewWindow(_cfg.Scenario == ScenarioId.FullscreenLike ? "tam ekran benzeri" : "kenarlıksız tam ekran", borderless: _cfg.Scenario == ScenarioId.BorderlessFullscreen, maximized: true);
                    await ShowAsync(w, ct); await ActivateAsync(w, ct); await Pause(L, ct); CloseWin(w); await Pause(D, ct); _progress((r + 1.0) / R);
                }
                break;
            case ScenarioId.MultiMonitor:
                {
                    var screens = System.Windows.Forms.Screen.AllScreens;
                    if (screens.Length < 2) throw new SkipException("Tek monitör algılandı; çoklu monitör senaryosu atlandı (başarılı SAYILMAZ).");
                    for (int r = 0; r < R; r++)
                        foreach (var s in screens)
                        {
                            // Not: Left/Top DIP'tir; monitörler farklı DPI'daysa yerleşim yaklaşık olur (bilinen sınırlama).
                            var b = s.WorkingArea;
                            var w = NewWindow("monitör " + s.DeviceName.TrimStart('\\', '.'), b.Left + 40, b.Top + 40);
                            await ShowAsync(w, ct); await ActivateAsync(w, ct); await Pause(L, ct); CloseWin(w);
                        }
                }
                break;
            case ScenarioId.EventStorm:
                for (int r = 0; r < R; r++)
                {
                    var w = NewWindow($"fırtına {r + 1}"); await ShowAsync(w, ct, pause: false); CloseWin(w);
                    if (D > 0) await Pause(D, ct); else if (r % 20 == 0) await Task.Yield();
                    if (r % 20 == 0) _progress((r + 1.0) / R);
                }
                break;
            case ScenarioId.ConsoleOpenClose:
                for (int r = 0; r < R; r++) { await WaitChildrenAsync(new[] { SpawnChild("console", L, 1, false) }, ct); await Pause(D, ct); _progress((r + 1.0) / R); }
                break;
            case ScenarioId.SeparateProcessWindows:
                for (int r = 0; r < R; r++)
                {
                    var kids = Enumerable.Range(0, N).Select(_ => SpawnChild("window", L, 1, false)).ToList();
                    await WaitChildrenAsync(kids, ct); _progress((r + 1.0) / R);
                }
                break;
            case ScenarioId.ControlledShutdown:
                for (int r = 0; r < R; r++) { await WaitChildrenAsync(new[] { SpawnChild("window", L, N, true) }, ct); _progress((r + 1.0) / R); }
                break;
            case ScenarioId.ManualAltTab:
                {
                    for (int i = 0; i < Math.Max(2, N); i++) { var w = NewWindow($"manuel {i + 1}", 80 + i * 60, 80 + i * 60); await ShowAsync(w, ct, pause: false); }
                    _ctx.Act("Kullanıcıdan Alt+Tab bekleniyor (otomatik girdi ÜRETİLMEZ)");
                    for (int left = L; left > 0; left -= 1000)
                    {
                        _status($"Alt+Tab ile test pencereleri arasında geçin. Kalan: {left / 1000} sn (Durdur ile erken bitirebilirsiniz)");
                        _progress(1.0 - (double)left / L);
                        await Pause(Math.Min(1000, left), ct);
                    }
                }
                break;
            default: throw new InvalidOperationException("Desteklenmeyen senaryo.");
        }
        _progress(1.0);
    }
}
