using System.Text;
using ShiftTrace.Core.Events;
using ShiftTrace.Core.Matching;
using ShiftTrace.Core.Queue;
using ShiftTrace.Core.Scenarios;
using ShiftTrace.Core.Session;

namespace ShiftTrace.Core.Evaluation;

public sealed record ActionRecord(int Seq, long MonotonicMicros, string Description, bool Success, string? Outcome, string? Error);

public sealed record SimulatorRecording(
    string SessionId, ScenarioConfig Config, DateTimeOffset StartedUtc, DateTimeOffset EndedUtc,
    IReadOnlyList<ExpectedEvent> Expected, IReadOnlyList<ActionRecord> Actions, IReadOnlyList<string> Failures,
    bool Aborted, bool Skipped, string? SkipReason, string Environment);

public sealed record ProbeRecording(
    string SessionId, DateTimeOffset StartedUtc, DateTimeOffset EndedUtc, IReadOnlyList<HookRegistration> Hooks,
    IReadOnlyList<ObservedEvent> Processed, IReadOnlyList<ObservedEvent> DroppedByApp, QueueStats Queue,
    IReadOnlyList<long> ProcessingLatenciesMicros, long CallbackErrorCount, string? LastCallbackError, IReadOnlyList<string> Notes);

public sealed record LatencyStats(int Count, double P50Ms, double P95Ms, double MaxMs)
{
    public static LatencyStats From(IEnumerable<double> samplesMs)
    {
        var s = samplesMs.OrderBy(x => x).ToArray();
        if (s.Length == 0) return new(0, 0, 0, 0);
        double P(double p) => s[Math.Max(0, (int)Math.Ceiling(p * s.Length) - 1)];   // en yakın sıra
        return new(s.Length, P(0.50), P(0.95), s[^1]);
    }
}

public enum RunVerdict { RequiredEventsMatched, RequiredEventsMissing, NoRequiredExpectations, Skipped }

public sealed record RunMetrics(
    int ExpectedCount, int DeliveredToCallbackCount, int ProcessedCount, int DroppedByAppCount,
    int MatchedCount, int UnmatchedRequiredCount, int UnmatchedBestEffortCount, int UnmatchedObservedCount,
    int DuplicateCount, int OrderViolationCount, int ObservedWithMissingDataCount,
    double PeakQueueFillRatio, LatencyStats CallbackLatency, LatencyStats ProcessingLatency, double DurationMs);

public sealed record RunReport(string SessionId, ScenarioId Scenario, RunVerdict Verdict, RunMetrics Metrics, MatchReport Match, IReadOnlyList<string> Limitations);

public static class RunEvaluator
{
    public static readonly IReadOnlyList<string> StandardLimitations = new[]
    {
        "Eşleştirme sezgiseldir (tür + HWND/PID + zaman penceresi); eşleşme kanıt değildir, eşleşmeme de tek başına Windows'un olayı üretmediğini kanıtlamaz.",
        "Windows'un callback'e hiç teslim etmediği olaylar ile uygulama kuyruğunda düşürülenler AYRI sayılır (DroppedByAppCount). Düşürülen olaylar eşleşmeye dahil edilir ama işlenmiş sayılmaz.",
        "Simülatör ve EventProbe farklı süreçlerdir; monotonik saatin (QPC) süreçler arası karşılaştırılabilir olduğu varsayılmıştır [Deney ile doğrulanmalı].",
        "Hook PID filtresinin sistem kaynaklı olaylardaki (ör. foreground) davranışı bu fazda doğrulanmamıştır; test penceresi dışına çıkan odak gözlemlenmeyebilir.",
        "Simülatör gerçek oyun davranışını taklit etmez; sonuçlar anti-cheat uyumluluğu hakkında bilgi vermez."
    };

    public static RunReport Evaluate(SimulatorRecording sim, ProbeRecording probe, MatchOptions? options = null)
    {
        var delivered = probe.Processed.Concat(probe.DroppedByApp).ToList();
        var droppedIds = probe.DroppedByApp.Select(e => e.EventId).ToHashSet();
        var match = EventMatcher.Match(sim.Expected, delivered, droppedIds, options);
        var metrics = new RunMetrics(
            sim.Expected.Count, delivered.Count, probe.Processed.Count, probe.DroppedByApp.Count,
            match.Matched.Count, match.UnmatchedRequired.Count, match.UnmatchedBestEffort.Count, match.UnmatchedObserved.Count,
            match.Duplicates.Count, match.OrderViolations, delivered.Count(o => o.MissingDataReason != null),
            probe.Queue.PeakFillRatio,
            LatencyStats.From(match.Matched.Select(m => m.LatencyMs)),
            LatencyStats.From(probe.ProcessingLatenciesMicros.Select(x => x / 1000.0)),
            (sim.EndedUtc - sim.StartedUtc).TotalMilliseconds);
        bool anyRequired = sim.Expected.Any(e => e.Requirement == ExpectationRequirement.Required);
        var verdict = sim.Skipped ? RunVerdict.Skipped
            : !anyRequired ? RunVerdict.NoRequiredExpectations
            : match.UnmatchedRequired.Count == 0 ? RunVerdict.RequiredEventsMatched : RunVerdict.RequiredEventsMissing;
        var limitations = StandardLimitations.ToList();
        if (sim.Aborted) limitations.Add("Simülatör çalışması iptal edildi/yarıda kesildi; sonuçlar eksik olabilir.");
        if (probe.CallbackErrorCount > 0) limitations.Add($"Callback içinde {probe.CallbackErrorCount} istisna yakalandı: {probe.LastCallbackError}");
        if (probe.Hooks.Any(h => !h.Success)) limitations.Add("Bazı hook kayıtları BAŞARISIZ oldu; ilgili olaylar gözlemlenemez.");
        return new RunReport(sim.SessionId, sim.Config.Scenario, verdict, metrics, match, limitations);
    }

    public static RunReport EvaluateJson(string simulatorJson, string probeJson, MatchOptions? options = null)
    {
        var sim = ShiftTraceJson.Deserialize<SimulatorRecording>(simulatorJson) ?? throw new InvalidDataException("Simülatör kaydı okunamadı.");
        var probe = ShiftTraceJson.Deserialize<ProbeRecording>(probeJson) ?? throw new InvalidDataException("Probe kaydı okunamadı.");
        return Evaluate(sim, probe, options);
    }
}

public static class CsvReport
{
    public static string Build(RunReport r)
    {
        var sb = new StringBuilder("category,id,kind,hwnd,pid,monotonic_micros,detail\n");
        foreach (var m in r.Match.Matched)
            sb.AppendLine($"matched,{m.Expected.ExpectedId},{m.Expected.Kind},{m.Observed.Hwnd},{m.Observed.Pid},{m.Observed.CallbackMonotonicMicros},latency_ms={m.LatencyMs:F3};dropped_by_app={m.ObservedWasDroppedByApp}");
        foreach (var e in r.Match.UnmatchedRequired) sb.AppendLine($"unmatched_required,{e.ExpectedId},{e.Kind},{e.Hwnd},{e.Pid},{e.IssuedMonotonicMicros},{Esc(e.Description)}");
        foreach (var e in r.Match.UnmatchedBestEffort) sb.AppendLine($"unmatched_best_effort,{e.ExpectedId},{e.Kind},{e.Hwnd},{e.Pid},{e.IssuedMonotonicMicros},{Esc(e.Description)}");
        foreach (var o in r.Match.UnmatchedObserved) sb.AppendLine($"unmatched_observed,{o.EventId},{o.Kind},{o.Hwnd},{o.Pid},{o.CallbackMonotonicMicros},{Esc(o.MissingDataReason ?? "")}");
        foreach (var o in r.Match.Duplicates) sb.AppendLine($"duplicate,{o.EventId},{o.Kind},{o.Hwnd},{o.Pid},{o.CallbackMonotonicMicros},");
        return sb.ToString();
    }
    private static string Esc(string s) => "\"" + s.Replace("\"", "\"\"") + "\"";
}

/// <summary>Simülatörün alt süreçlerinin ana sürece bıraktığı beklenti kaydı (expected-&lt;pid&gt;.json).</summary>
public sealed record ChildResult(int Pid, IReadOnlyList<ExpectedEvent> Expected, IReadOnlyList<ActionRecord> Actions, IReadOnlyList<string> Failures);
