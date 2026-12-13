using ShiftTrace.Core.Evaluation;
using ShiftTrace.Core.Events;
using ShiftTrace.Core.Matching;
using ShiftTrace.Core.Queue;
using ShiftTrace.Core.Session;
using ShiftTrace.Core.Time;
using ShiftTrace.Platform.Windows;

namespace ShiftTrace.EventProbe;

internal static class Program
{
    private static string? Opt(string[] a, string n) { int i = Array.IndexOf(a, n); return i >= 0 && i + 1 < a.Length ? a[i + 1] : null; }
    private static List<string> Opts(string[] a, string n) { var l = new List<string>(); for (int i = 0; i < a.Length - 1; i++) if (a[i] == n) l.Add(a[i + 1]); return l; }
    private static int IntOpt(string[] a, string n, int d) => int.TryParse(Opt(a, n), out var v) ? v : d;

    private static int Main(string[] args)
    {
        Console.WriteLine("ShiftTrace EventProbe | DEVELOPMENT TEST ONLY | yalnızca ShiftTrace Simulator süreçlerini gözlemler; gerçek oyunlarla KULLANMAYIN.");
        if (args.Length == 0) return Usage();
        return args[0] switch { "watch" => Watch(args), "compare" => Compare(args), _ => Usage() };
    }

    private static int Usage()
    {
        Console.Error.WriteLine("""
            Kullanım:
              watch   --manifest <session.json> [--out <dir>] [--queue-capacity N] [--drop-oldest] [--consumer-delay-ms N] [--duration-sec N]
              watch   --pid <PID> [--pid <PID>...] --allow-manual-pid [...]   (elle PID: yalnızca Simulator süreçleri için!)
              compare --session-dir <dir> | --expected <simulator-recording.json> --observed <probe-recording.json>
                      [--out <dir>] [--pre-ms N] [--max-latency-ms N] [--fail-on-mismatch]
            """);
        return 64;
    }

    private static int Watch(string[] a)
    {
        var manifestPath = Opt(a, "--manifest");
        var manualPids = Opts(a, "--pid").Select(int.Parse).ToList();
        if (manifestPath is null && manualPids.Count == 0) return Usage();
        if (manualPids.Count > 0 && !a.Contains("--allow-manual-pid"))
        {
            Console.Error.WriteLine("--pid için --allow-manual-pid gerekir. UYARI: Probe, PID'nin bir Simulator sürecine ait olduğunu DOĞRULAYAMAZ (süreç sorgusu yasak). Oyun/anti-cheat süreçlerine ASLA işaret etmeyin.");
            return 64;
        }
        int capacity = IntOpt(a, "--queue-capacity", 4096), consumerDelay = IntOpt(a, "--consumer-delay-ms", 0), durationSec = IntOpt(a, "--duration-sec", 600);
        var policy = a.Contains("--drop-oldest") ? QueueOverflowPolicy.DropOldest : QueueOverflowPolicy.DropNewest;
        var outDir = Opt(a, "--out") ?? (manifestPath is not null ? Path.GetDirectoryName(Path.GetFullPath(manifestPath))! : Directory.GetCurrentDirectory());
        Directory.CreateDirectory(outDir);
        var ackPath = Path.Combine(outDir, "probe-ack.json");
        string sessionId = "manual-" + DateTime.UtcNow.ToString("yyyyMMddTHHmmss");

        var droppedLock = new object();
        var dropped = new List<ObservedEvent>();
        var queue = new BoundedEventQueue<ObservedEvent>(capacity, policy, e => { lock (droppedLock) if (dropped.Count < 200_000) dropped.Add(e); });
        var processed = new List<ObservedEvent>();
        var latencies = new List<long>();
        var consumer = new Thread(() =>
        {
            while (true)
            {
                if (queue.TryDequeue(out var ev, TimeSpan.FromMilliseconds(50)))
                {
                    latencies.Add(MonotonicClock.NowMicros() - ev!.CallbackMonotonicMicros);
                    processed.Add(ev);
                    if (consumerDelay > 0) Thread.Sleep(consumerDelay);   // yavaş tüketici simülasyonu
                }
                else if (queue.IsDrained) break;
            }
        }) { Name = "ShiftTrace.ProbeConsumer" };

        bool stop = false;
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; stop = true; };
        var started = DateTimeOffset.UtcNow;
        var hooks = new List<HookRegistration>();
        var registered = new HashSet<int>();
        int finishedGraceMs = 0;
        using (var host = new WinEventHookHost(queue))
        {
            host.Start();
            consumer.Start();
            void Register(IEnumerable<int> pids)
            {
                var fresh = pids.Where(registered.Add).ToList();
                if (fresh.Count == 0) return;   // yeni PID yoksa ack'i gereksiz yere yeniden yazma
                foreach (var pid in fresh)
                {
                    var regs = host.RegisterPid(pid).GetAwaiter().GetResult();
                    hooks.AddRange(regs);
                    foreach (var r in regs.Where(r => !r.Success)) Console.Error.WriteLine($"HOOK KAYDI BAŞARISIZ: pid={r.Pid} aralık={r.EventRange} win32={r.Win32Error}");
                    Console.WriteLine($"PID {pid} için hook kaydı: {regs.Count(r => r.Success)}/{regs.Count} başarılı");
                }
                AtomicJson.Write(ackPath, new ProbeAck(sessionId, registered.OrderBy(x => x).ToList(), hooks.ToList(), hooks.Any(h => !h.Success), null, DateTimeOffset.UtcNow));
            }
            if (manualPids.Count > 0) Register(manualPids);
            Console.WriteLine("Gözlem başladı. Durdurmak için Ctrl+C.");
            while (!stop && (DateTimeOffset.UtcNow - started).TotalSeconds < durationSec)
            {
                if (manifestPath is not null && AtomicJson.TryRead<SessionManifest>(manifestPath) is { } m)
                {
                    sessionId = m.SessionId; host.ScenarioRunId = sessionId;
                    Register(m.Pids);
                    if (m.Finished) { finishedGraceMs += 100; if (finishedGraceMs >= 800) break; }   // geç gelen olaylar için kısa bekleme
                }
                Thread.Sleep(100);
            }
        }   // Dispose: UnhookWinEvent + iş parçacığı birleştirme
        queue.Complete();
        consumer.Join();

        var rec = new ProbeRecording(sessionId, started, DateTimeOffset.UtcNow, hooks, processed, dropped, queue.GetStats(), latencies, 0, null,
            new[] { "Hook'lar yalnızca bildirilen PID'ler içindir; sistem genelinde izleme yok.", manualPids.Count > 0 ? "Elle PID modu kullanıldı." : "Manifest modu." });
        File.WriteAllText(Path.Combine(outDir, "probe-recording.json"), ShiftTraceJson.Serialize(rec));
        var st = queue.GetStats();
        Console.WriteLine($"Bitti. işlenen={processed.Count} uygulamada düşen={dropped.Count} kuyruk tepe doluluk={st.PeakFillRatio:P1} → {Path.Combine(outDir, "probe-recording.json")}");
        return hooks.Any(h => !h.Success) ? 3 : 0;
    }

    private static int Compare(string[] a)
    {
        string? simPath = Opt(a, "--expected"), probePath = Opt(a, "--observed"), dir = Opt(a, "--session-dir");
        if (dir is not null) { simPath = Path.Combine(dir, "simulator-recording.json"); probePath = Path.Combine(dir, "probe-recording.json"); }
        if (simPath is null || probePath is null || !File.Exists(simPath) || !File.Exists(probePath)) { Console.Error.WriteLine("Girdi dosyaları bulunamadı."); return 2; }
        var opt = new MatchOptions(IntOpt(a, "--pre-ms", 20), IntOpt(a, "--max-latency-ms", 1500));
        var report = RunEvaluator.EvaluateJson(File.ReadAllText(simPath), File.ReadAllText(probePath), opt);
        var outDir = Opt(a, "--out") ?? dir ?? Directory.GetCurrentDirectory();
        Directory.CreateDirectory(outDir);
        File.WriteAllText(Path.Combine(outDir, "report.json"), ShiftTraceJson.Serialize(report));
        File.WriteAllText(Path.Combine(outDir, "report.csv"), CsvReport.Build(report));
        var m = report.Metrics;
        Console.WriteLine($"Karar: {report.Verdict} | beklenen={m.ExpectedCount} eşleşen={m.MatchedCount} eşleşmeyen(Required)={m.UnmatchedRequiredCount} eşleşmeyen(BestEffort)={m.UnmatchedBestEffortCount} " +
            $"eşleşmeyen gözlem={m.UnmatchedObservedCount} yinelenen={m.DuplicateCount} sıra ihlali={m.OrderViolationCount} uygulamada düşen={m.DroppedByAppCount} " +
            $"callback gecikme p50/p95/max={m.CallbackLatency.P50Ms:F1}/{m.CallbackLatency.P95Ms:F1}/{m.CallbackLatency.MaxMs:F1} ms");
        foreach (var l in report.Limitations) Console.WriteLine("  sınırlama: " + l);
        return a.Contains("--fail-on-mismatch") && report.Verdict == RunVerdict.RequiredEventsMissing ? 4 : 0;
    }
}
