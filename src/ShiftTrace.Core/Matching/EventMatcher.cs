using ShiftTrace.Core.Events;

namespace ShiftTrace.Core.Matching;

public sealed record MatchOptions(int PreToleranceMs = 20, int MaxLatencyMs = 1500, int DuplicateWindowMs = 50);

public sealed record MatchedPair(ExpectedEvent Expected, ObservedEvent Observed, double LatencyMs, bool ObservedWasDroppedByApp);

public sealed record MatchReport(
    IReadOnlyList<MatchedPair> Matched,
    IReadOnlyList<ExpectedEvent> UnmatchedRequired,
    IReadOnlyList<ExpectedEvent> UnmatchedBestEffort,
    IReadOnlyList<ObservedEvent> UnmatchedObserved,
    IReadOnlyList<ObservedEvent> Duplicates,
    int OrderViolations);

/// <summary>
/// Açgözlü, zaman sıralı eşleştirme. Eşleşme KANIT DEĞİL sezgiseldir: tür + HWND (veya PID) + zaman penceresi.
/// Her beklenen olayın tek bir gözlemle eşleşeceği varsayılmaz.
/// </summary>
public static class EventMatcher
{
    public static MatchReport Match(
        IReadOnlyList<ExpectedEvent> expected,
        IReadOnlyList<ObservedEvent> delivered,
        IReadOnlySet<long>? droppedByAppIds = null,
        MatchOptions? options = null)
    {
        var opt = options ?? new MatchOptions();
        var exp = expected.OrderBy(e => e.IssuedMonotonicMicros).ThenBy(e => e.ExpectedId).ToList();
        var obs = delivered.OrderBy(o => o.CallbackMonotonicMicros).ThenBy(o => o.EventId).ToList();
        var used = new bool[obs.Count];
        var matched = new List<MatchedPair>();
        var unmatchedReq = new List<ExpectedEvent>();
        var unmatchedBest = new List<ExpectedEvent>();

        foreach (var e in exp)
        {
            int found = -1;
            for (int i = 0; i < obs.Count; i++)
            {
                if (used[i]) continue;
                long dt = obs[i].CallbackMonotonicMicros - e.IssuedMonotonicMicros;
                if (dt > opt.MaxLatencyMs * 1000L) break;                 // obs zamana göre sıralı: sonrası daha da geç
                if (dt < -opt.PreToleranceMs * 1000L) continue;
                if (!IsCandidate(e, obs[i])) continue;
                found = i; break;
            }
            if (found < 0)
            {
                (e.Requirement == ExpectationRequirement.Required ? unmatchedReq : unmatchedBest).Add(e);
                continue;
            }
            used[found] = true;
            var o = obs[found];
            bool dropped = droppedByAppIds?.Contains(o.EventId) ?? false;
            matched.Add(new MatchedPair(e, o, (o.CallbackMonotonicMicros - e.IssuedMonotonicMicros) / 1000.0, dropped));
        }

        // Yinelenen: eşleşmemiş ama (tür,HWND) aynı ve eşleşmiş gözlemden kısa süre sonra gelen.
        var matchedTimes = matched.GroupBy(m => (m.Observed.Kind, m.Observed.Hwnd))
            .ToDictionary(g => g.Key, g => g.Select(m => m.Observed.CallbackMonotonicMicros).ToList());
        var dups = new List<ObservedEvent>();
        var unmatchedObs = new List<ObservedEvent>();
        for (int i = 0; i < obs.Count; i++)
        {
            if (used[i]) continue;
            var o = obs[i];
            bool isDup = matchedTimes.TryGetValue((o.Kind, o.Hwnd), out var times)
                && times.Any(t => o.CallbackMonotonicMicros - t >= 0 && o.CallbackMonotonicMicros - t <= opt.DuplicateWindowMs * 1000L);
            (isDup ? dups : unmatchedObs).Add(o);
        }

        // Sıra ihlali: aynı HWND için beklenen sıra ile gözlenen callback sırası ters mi?
        int violations = 0;
        foreach (var g in matched.GroupBy(m => m.Observed.Hwnd))
        {
            var ordered = g.OrderBy(m => m.Expected.IssuedMonotonicMicros).ThenBy(m => m.Expected.ExpectedId).ToList();
            for (int i = 1; i < ordered.Count; i++)
                if (ordered[i].Observed.CallbackMonotonicMicros < ordered[i - 1].Observed.CallbackMonotonicMicros) violations++;
        }
        return new MatchReport(matched, unmatchedReq, unmatchedBest, unmatchedObs, dups, violations);
    }

    private static bool IsCandidate(ExpectedEvent e, ObservedEvent o)
    {
        if (o.Kind != e.Kind) return false;
        if (e.Hwnd != 0)
        {
            if (o.Hwnd != e.Hwnd) return false;
            // HWND değerleri yeniden kullanılabilir: PID biliniyorsa ve çelişiyorsa eşleştirme.
            return !(e.Pid != 0 && o.Pid is int p && p != e.Pid);
        }
        // HWND bilinmiyor (ör. konsol penceresi): PID ile eşleştir.
        if (o.Pid is int op) return op == e.Pid;
        return o.HookPid == e.Pid;
    }
}
