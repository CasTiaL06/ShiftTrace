using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Windows;
using ShiftTrace.Core.Evaluation;
using ShiftTrace.Core.Scenarios;
using ShiftTrace.Core.Session;

namespace ShiftTrace.Simulator;

public partial class MainWindow : Window
{
    private CancellationTokenSource? _cts;
    private string? _sessionDir;
    private SimulatorRecording? _last;

    public MainWindow()
    {
        InitializeComponent();
        ScenarioBox.ItemsSource = ScenarioCatalog.All;
        ScenarioBox.SelectionChanged += (_, _) => ApplyDefaults();
        ScenarioBox.SelectedIndex = 0;
        Closing += (_, _) => _cts?.Cancel();
    }

    private ScenarioInfo Selected => (ScenarioInfo)ScenarioBox.SelectedItem;

    private void ApplyDefaults()
    {
        var s = Selected; var d = s.Defaults;
        RepeatBox.Text = d.Repeat.ToString(); LifetimeBox.Text = d.WindowLifetimeMs.ToString(); DelayBox.Text = d.DelayBetweenEventsMs.ToString(); CountBox.Text = d.WindowCount.ToString();
        DescriptionText.Text = s.Description + (s.UsesChildProcess ? " [alt süreç kullanır]" : "") + (s.Interactive ? " [kullanıcı etkileşimi gerekir]" : "");
    }

    private async void Start_Click(object sender, RoutedEventArgs e)
    {
        if (!int.TryParse(RepeatBox.Text, out var rep) || !int.TryParse(LifetimeBox.Text, out var life) || !int.TryParse(DelayBox.Text, out var delay) || !int.TryParse(CountBox.Text, out var cnt))
        { StatusText.Text = "Sayısal alanlar geçersiz."; return; }
        var cfg = new ScenarioConfig(Selected.Id, rep, life, delay, cnt);
        var errors = cfg.Validate();
        if (errors.Count > 0) { StatusText.Text = string.Join(" ", errors); return; }

        string id = DateTime.UtcNow.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N")[..6];
        _sessionDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ShiftTrace", "sessions", id);
        ProbeCommandBox.Text = $"dotnet ShiftTrace.EventProbe.dll watch --manifest \"{Path.Combine(_sessionDir, "session.json")}\"";
        ExpectedList.Items.Clear(); ActionList.Items.Clear(); FailureList.Items.Clear(); ReportBox.Clear();
        StartButton.IsEnabled = false; StopButton.IsEnabled = true; CompareButton.IsEnabled = false; ExportButton.IsEnabled = false;
        _cts = new CancellationTokenSource();
        try
        {
            var runner = new ScenarioRunner(cfg, _sessionDir, id, WaitProbeBox.IsChecked == true, t => StatusText.Text = t, p => Progress.Value = p);
            _last = await runner.RunAsync(_cts.Token);
            AtomicJson.Write(Path.Combine(_sessionDir, "simulator-recording.json"), _last);
            foreach (var x in _last.Expected.OrderBy(x => x.IssuedMonotonicMicros))
                ExpectedList.Items.Add($"{x.Kind} hwnd=0x{x.Hwnd:X} pid={x.Pid} [{x.Requirement}] {x.Description}");
            foreach (var a in _last.Actions) ActionList.Items.Add($"#{a.Seq} {(a.Success ? "ok" : "HATA")} {a.Description}{(a.Outcome is null ? "" : " → " + a.Outcome)}");
            foreach (var f in _last.Failures) FailureList.Items.Add(f);
            if (_last.Skipped) FailureList.Items.Add("ATLANDI: " + _last.SkipReason);
            StatusText.Text = (_last.Skipped ? "Atlandı. " : _last.Aborted ? "Yarıda kesildi/başarısız. " : "Tamamlandı. ") + "Kayıt: " + Path.Combine(_sessionDir, "simulator-recording.json");
            CompareButton.IsEnabled = true; ExportButton.IsEnabled = true;
        }
        catch (Exception ex) { StatusText.Text = "Çalıştırma hatası: " + ex.GetType().Name + ": " + ex.Message; }
        finally { StartButton.IsEnabled = true; StopButton.IsEnabled = false; _cts?.Dispose(); _cts = null; }
    }

    private void Stop_Click(object sender, RoutedEventArgs e) => _cts?.Cancel();

    private void Export_Click(object sender, RoutedEventArgs e)
    {
        if (_last is null || _sessionDir is null) return;
        var dlg = new Microsoft.Win32.SaveFileDialog { FileName = "simulator-recording.json", Filter = "JSON|*.json" };
        if (dlg.ShowDialog(this) == true) File.Copy(Path.Combine(_sessionDir, "simulator-recording.json"), dlg.FileName, overwrite: true);
    }

    private void Compare_Click(object sender, RoutedEventArgs e)
    {
        if (_last is null || _sessionDir is null) return;
        var probe = AtomicJson.TryRead<ProbeRecording>(Path.Combine(_sessionDir, "probe-recording.json"));
        if (probe is null) { ReportBox.Text = "probe-recording.json bulunamadı. Probe'u durdurun (Ctrl+C) ve tekrar deneyin. Probe çıktısı yoksa karşılaştırma YAPILMAZ."; return; }
        var report = RunEvaluator.Evaluate(_last, probe);
        AtomicJson.Write(Path.Combine(_sessionDir, "report.json"), report);
        File.WriteAllText(Path.Combine(_sessionDir, "report.csv"), CsvReport.Build(report));
        var m = report.Metrics;
        var sb = new StringBuilder();
        sb.AppendLine($"Karar: {report.Verdict} | beklenen {m.ExpectedCount}, eşleşen {m.MatchedCount}, eşleşmeyen(Required) {m.UnmatchedRequiredCount}, eşleşmeyen(BestEffort) {m.UnmatchedBestEffortCount}");
        sb.AppendLine($"Eşleşmeyen gözlem {m.UnmatchedObservedCount}, yinelenen {m.DuplicateCount}, sıra ihlali {m.OrderViolationCount}, uygulamada düşen {m.DroppedByAppCount}, tepe kuyruk doluluğu {m.PeakQueueFillRatio:P1}");
        sb.AppendLine($"Callback gecikmesi p50/p95/max: {m.CallbackLatency.P50Ms:F1}/{m.CallbackLatency.P95Ms:F1}/{m.CallbackLatency.MaxMs:F1} ms");
        foreach (var l in report.Limitations) sb.AppendLine("• " + l);
        ReportBox.Text = sb.ToString();
    }
}
