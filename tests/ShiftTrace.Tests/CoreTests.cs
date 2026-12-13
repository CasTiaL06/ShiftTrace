using System.Diagnostics;
using ShiftTrace.Core.Evaluation;
using ShiftTrace.Core.Events;
using ShiftTrace.Core.Matching;
using ShiftTrace.Core.Queue;
using ShiftTrace.Core.Scenarios;
using ShiftTrace.Core.Session;
using ShiftTrace.Core.Time;
using Xunit;
using static ShiftTrace.Tests.TestData;

namespace ShiftTrace.Tests;

public class TimeTests
{
    [Fact] public void ElapsedMs_HandlesUInt32Wraparound() => Assert.Equal(11, WindowsEventTime.ElapsedMs(uint.MaxValue - 5, 5));
    [Fact] public void ElapsedMs_BackwardsIsNegative() => Assert.Equal(-10, WindowsEventTime.ElapsedMs(100, 90));
    [Fact] public void IsAfter_WorksAcrossWrap() { Assert.True(WindowsEventTime.IsAfter(3, uint.MaxValue - 2)); Assert.False(WindowsEventTime.IsAfter(uint.MaxValue - 2, 3)); }
    [Fact]
    public void MonotonicClock_NeverGoesBackwards()
    {
        long prev = MonotonicClock.NowMicros();
        for (int i = 0; i < 2000; i++) { long now = MonotonicClock.NowMicros(); Assert.True(now >= prev); prev = now; }
    }
}

public class BoundedEventQueueTests
{
    [Fact]
    public void DropNewest_RejectsAndCounts()
    {
        var q = new BoundedEventQueue<int>(2);
        Assert.True(q.TryEnqueue(1)); Assert.True(q.TryEnqueue(2)); Assert.False(q.TryEnqueue(3));
        var s = q.GetStats();
        Assert.Equal(1, s.DroppedByApp); Assert.Equal(2, s.Enqueued);
        Assert.True(q.TryDequeue(out var a, TimeSpan.Zero)); Assert.Equal(1, a);
        Assert.True(q.TryDequeue(out var b, TimeSpan.Zero)); Assert.Equal(2, b);
    }

    [Fact]
    public void DropOldest_EvictsOldestAndReportsIt()
    {
        var dropped = new List<int>();
        var q = new BoundedEventQueue<int>(2, QueueOverflowPolicy.DropOldest, dropped.Add);
        q.TryEnqueue(1); q.TryEnqueue(2); Assert.True(q.TryEnqueue(3));
        Assert.Equal(1, dropped.Count); Assert.Equal(1, dropped[0]);
        Assert.True(q.TryDequeue(out var a, TimeSpan.Zero)); Assert.Equal(2, a);
        Assert.True(q.TryDequeue(out var b, TimeSpan.Zero)); Assert.Equal(3, b);
    }

    [Fact]
    public void PeakFillRatio_TracksMaximumDepth()
    {
        var q = new BoundedEventQueue<int>(4);
        q.TryEnqueue(1); q.TryEnqueue(2); q.TryEnqueue(3);
        q.TryDequeue(out _, TimeSpan.Zero); q.TryDequeue(out _, TimeSpan.Zero);
        var s = q.GetStats();
        Assert.Equal(3, s.PeakDepth); Assert.Equal(0.75, s.PeakFillRatio, 6);
    }

    [Fact] public void TryDequeue_TimesOutWhenEmpty() => Assert.False(new BoundedEventQueue<int>(1).TryDequeue(out _, TimeSpan.FromMilliseconds(20)));

    [Fact]
    public void Complete_DrainsThenReturnsFalse()
    {
        var q = new BoundedEventQueue<int>(3);
        q.TryEnqueue(7); q.Complete();
        Assert.False(q.IsDrained);
        Assert.True(q.TryDequeue(out var v, TimeSpan.FromSeconds(1))); Assert.Equal(7, v);
        Assert.False(q.TryDequeue(out _, TimeSpan.FromSeconds(1)));
        Assert.True(q.IsDrained);
    }

    [Fact]
    public void EnqueueAfterComplete_IsCountedAsDropped()
    {
        var q = new BoundedEventQueue<int>(3); q.Complete();
        Assert.False(q.TryEnqueue(1)); Assert.Equal(1, q.GetStats().DroppedByApp);
    }

    [Fact]
    public void Complete_WakesBlockedConsumerPromptly()
    {
        var q = new BoundedEventQueue<int>(3);
        var sw = Stopwatch.StartNew();
        var t = Task.Run(() => q.TryDequeue(out _, TimeSpan.FromSeconds(10)));
        Thread.Sleep(50); q.Complete();
        Assert.False(t.Result);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5));
    }

    [Fact]
    public void ConcurrentProducers_ConserveEveryItem()
    {
        var q = new BoundedEventQueue<int>(100);
        long consumed = 0;
        var consumer = Task.Run(() => { while (true) { if (q.TryDequeue(out _, TimeSpan.FromMilliseconds(20))) Interlocked.Increment(ref consumed); else if (q.IsDrained) break; } });
        Task.WaitAll(Enumerable.Range(0, 4).Select(_ => Task.Run(() => { for (int i = 0; i < 5000; i++) q.TryEnqueue(i); })).ToArray());
        q.Complete(); consumer.Wait();
        var s = q.GetStats();
        Assert.Equal(20000, s.Enqueued + s.DroppedByApp);
        Assert.Equal(s.Enqueued, consumed);
        Assert.Equal(s.Enqueued, s.Dequeued);
    }
}

public class EventMatcherTests
{
    [Fact]
    public void ExactMatch_ComputesLatency()
    {
        var r = EventMatcher.Match(new[] { Exp(1, WindowEventKind.Show, 1, 1000) }, new[] { Obs(1, WindowEventKind.Show, 1, 5000) });
        Assert.Equal(1, r.Matched.Count); Assert.Equal(4.0, r.Matched[0].LatencyMs, 3);
        Assert.Empty(r.UnmatchedRequired); Assert.Empty(r.UnmatchedObserved);
    }

    [Fact]
    public void WrongHwnd_IsNotMatched()
    {
        var r = EventMatcher.Match(new[] { Exp(1, WindowEventKind.Show, 1, 1000) }, new[] { Obs(1, WindowEventKind.Show, 2, 2000) });
        Assert.Equal(1, r.UnmatchedRequired.Count); Assert.Equal(1, r.UnmatchedObserved.Count);
    }

    [Fact]
    public void ObservedTooLate_IsNotMatched()
    {
        var r = EventMatcher.Match(new[] { Exp(1, WindowEventKind.Show, 1, 1000) }, new[] { Obs(1, WindowEventKind.Show, 1, 2_000_000) });
        Assert.Equal(1, r.UnmatchedRequired.Count);
    }

    [Fact]
    public void BestEffort_IsReportedSeparately()
    {
        var r = EventMatcher.Match(new[] { Exp(1, WindowEventKind.Foreground, 1, 1000, ExpectationRequirement.BestEffort) }, Array.Empty<ObservedEvent>());
        Assert.Empty(r.UnmatchedRequired); Assert.Equal(1, r.UnmatchedBestEffort.Count);
    }

    [Fact]
    public void ReusedHwndWithDifferentPid_IsNotMatched()
    {
        var r = EventMatcher.Match(new[] { Exp(1, WindowEventKind.Create, 1, 1000, pid: 100) }, new[] { Obs(1, WindowEventKind.Create, 1, 2000, pid: 200) });
        Assert.Equal(0, r.Matched.Count);
    }

    [Fact]
    public void UnknownHwnd_MatchesByPid()
    {
        var r = EventMatcher.Match(new[] { Exp(1, WindowEventKind.Create, 0, 1000, pid: 300) }, new[] { Obs(1, WindowEventKind.Create, 55, 2000, pid: 300) });
        Assert.Equal(1, r.Matched.Count);
    }

    [Fact]
    public void UnknownHwnd_FallsBackToHookPidWhenPidMissing()
    {
        var obs = Obs(1, WindowEventKind.Create, 55, 2000, pid: null, hookPid: 300, missing: "pid unavailable");
        var r = EventMatcher.Match(new[] { Exp(1, WindowEventKind.Create, 0, 1000, pid: 300) }, new[] { obs });
        Assert.Equal(1, r.Matched.Count);
    }

    [Fact]
    public void ExtraEventShortlyAfterMatch_IsDuplicate()
    {
        var r = EventMatcher.Match(new[] { Exp(1, WindowEventKind.Show, 1, 1000) },
            new[] { Obs(1, WindowEventKind.Show, 1, 2000), Obs(2, WindowEventKind.Show, 1, 12_000) });
        Assert.Equal(1, r.Matched.Count); Assert.Equal(1, r.Duplicates.Count); Assert.Empty(r.UnmatchedObserved);
    }

    [Fact]
    public void UnrelatedObservedEvent_StaysUnmatchedAndInformational()
    {
        var r = EventMatcher.Match(new[] { Exp(1, WindowEventKind.Show, 1, 1000) },
            new[] { Obs(1, WindowEventKind.Show, 1, 2000), Obs(2, WindowEventKind.Hide, 1, 3000) });
        Assert.Equal(1, r.UnmatchedObserved.Count); Assert.Empty(r.UnmatchedRequired);
    }

    [Fact]
    public void ObservedEventIsUsedAtMostOnce()
    {
        var r = EventMatcher.Match(new[] { Exp(1, WindowEventKind.Show, 1, 1000), Exp(2, WindowEventKind.Show, 1, 1000) }, new[] { Obs(1, WindowEventKind.Show, 1, 2000) });
        Assert.Equal(1, r.Matched.Count); Assert.Equal(1, r.UnmatchedRequired.Count);
    }

    [Fact]
    public void ReversedDeliveryOrder_CountsOrderViolation()
    {
        var exp = new[] { Exp(1, WindowEventKind.Show, 1, 1000), Exp(2, WindowEventKind.Hide, 1, 2000) };
        var obs = new[] { Obs(1, WindowEventKind.Hide, 1, 3000), Obs(2, WindowEventKind.Show, 1, 4000) };
        var r = EventMatcher.Match(exp, obs);
        Assert.Equal(2, r.Matched.Count); Assert.Equal(1, r.OrderViolations);
    }

    [Fact]
    public void DroppedByApp_IsFlaggedButStillMatched()
    {
        var r = EventMatcher.Match(new[] { Exp(1, WindowEventKind.Show, 1, 1000) }, new[] { Obs(9, WindowEventKind.Show, 1, 2000) }, new HashSet<long> { 9 });
        Assert.Equal(1, r.Matched.Count); Assert.True(r.Matched[0].ObservedWasDroppedByApp);
    }
}

public class RunEvaluatorTests
{
    private static List<ExpectedEvent> ThreeExpected() => new()
    {
        Exp(1, WindowEventKind.Create, 1, 1000), Exp(2, WindowEventKind.Show, 1, 2000), Exp(3, WindowEventKind.Hide, 1, 3000),
    };

    [Fact]
    public void AppDroppedEvent_IsNotCountedAsLostByWindows()
    {
        var processed = new[] { Obs(1, WindowEventKind.Create, 1, 1500), Obs(2, WindowEventKind.Show, 1, 2500) };
        var dropped = new[] { Obs(3, WindowEventKind.Hide, 1, 3500) };
        var rep = RunEvaluator.Evaluate(Sim(ThreeExpected()), Probe(processed, dropped));
        Assert.Equal(0, rep.Metrics.UnmatchedRequiredCount);
        Assert.Equal(1, rep.Metrics.DroppedByAppCount);
        Assert.Equal(3, rep.Metrics.DeliveredToCallbackCount);
        Assert.Equal(2, rep.Metrics.ProcessedCount);
        Assert.Equal(RunVerdict.RequiredEventsMatched, rep.Verdict);
    }

    [Fact]
    public void EventWindowsNeverDelivered_IsUnmatchedRequired()
    {
        var rep = RunEvaluator.Evaluate(Sim(ThreeExpected()), Probe(new[] { Obs(1, WindowEventKind.Create, 1, 1500) }));
        Assert.Equal(2, rep.Metrics.UnmatchedRequiredCount); Assert.Equal(0, rep.Metrics.DroppedByAppCount);
        Assert.Equal(RunVerdict.RequiredEventsMissing, rep.Verdict);
    }

    [Fact] public void SkippedSimulatorRun_IsVerdictSkipped() =>
        Assert.Equal(RunVerdict.Skipped, RunEvaluator.Evaluate(Sim(new List<ExpectedEvent>(), skipped: true), Probe(Array.Empty<ObservedEvent>())).Verdict);

    [Fact] public void NoRequiredExpectations_IsReportedAsSuch() =>
        Assert.Equal(RunVerdict.NoRequiredExpectations, RunEvaluator.Evaluate(Sim(new List<ExpectedEvent> { Exp(1, WindowEventKind.Foreground, 1, 1, ExpectationRequirement.BestEffort) }), Probe(Array.Empty<ObservedEvent>())).Verdict);

    [Fact]
    public void LatencyStats_UseNearestRankPercentiles()
    {
        var s = LatencyStats.From(Enumerable.Range(1, 100).Select(i => (double)i));
        Assert.Equal(50.0, s.P50Ms, 6); Assert.Equal(95.0, s.P95Ms, 6); Assert.Equal(100.0, s.MaxMs, 6); Assert.Equal(100, s.Count);
        Assert.Equal(0, LatencyStats.From(Array.Empty<double>()).Count);
    }

    [Fact]
    public void MissingPidData_IsCountedButEventStillMatches()
    {
        var rep = RunEvaluator.Evaluate(Sim(new List<ExpectedEvent> { Exp(1, WindowEventKind.Destroy, 1, 1000) }),
            Probe(new[] { Obs(1, WindowEventKind.Destroy, 1, 2000, pid: null, missing: "window gone") }));
        Assert.Equal(1, rep.Metrics.MatchedCount); Assert.Equal(1, rep.Metrics.ObservedWithMissingDataCount);
    }

    [Fact]
    public void FailedHooksAndCallbackErrors_AppearInLimitations()
    {
        var rep = RunEvaluator.Evaluate(Sim(new List<ExpectedEvent>()), Probe(Array.Empty<ObservedEvent>(), hooks: new[] { new HookRegistration(1, "x", false, 5) }, cbErrors: 2));
        Assert.True(rep.Limitations.Any(l => l.Contains("BAŞARISIZ")));
        Assert.True(rep.Limitations.Any(l => l.Contains("istisna")));
    }

    [Fact]
    public void JsonReplay_ProducesSameMetrics()
    {
        var sim = Sim(ThreeExpected());
        var probe = Probe(new[] { Obs(1, WindowEventKind.Create, 1, 1500), Obs(2, WindowEventKind.Show, 1, 2500) }, new[] { Obs(3, WindowEventKind.Hide, 1, 3500) });
        var direct = RunEvaluator.Evaluate(sim, probe);
        var replay = RunEvaluator.EvaluateJson(ShiftTraceJson.Serialize(sim), ShiftTraceJson.Serialize(probe));
        Assert.Equal(direct.Metrics.MatchedCount, replay.Metrics.MatchedCount);
        Assert.Equal(direct.Metrics.DroppedByAppCount, replay.Metrics.DroppedByAppCount);
        Assert.Equal(direct.Verdict, replay.Verdict);
    }

    [Fact]
    public void CsvReport_ContainsEveryCategory()
    {
        var rep = RunEvaluator.Evaluate(Sim(new List<ExpectedEvent> { Exp(1, WindowEventKind.Show, 1, 1000), Exp(2, WindowEventKind.Hide, 1, 2000), Exp(3, WindowEventKind.Foreground, 1, 2000, ExpectationRequirement.BestEffort) }),
            Probe(new[] { Obs(1, WindowEventKind.Show, 1, 1500), Obs(2, WindowEventKind.Create, 9, 1600) }));
        var csv = CsvReport.Build(rep);
        Assert.Contains("matched,", csv); Assert.Contains("unmatched_required,", csv); Assert.Contains("unmatched_best_effort,", csv); Assert.Contains("unmatched_observed,", csv);
    }
}

public class ScenarioTests
{
    [Fact]
    public void Catalog_ContainsEveryScenarioExactlyOnce()
    {
        var ids = ScenarioCatalog.All.Select(s => s.Id).ToList();
        Assert.Equal(Enum.GetValues<ScenarioId>().Length, ids.Count); Assert.Equal(ids.Count, ids.Distinct().Count()); Assert.Equal(17, ids.Count);
    }

    [Fact] public void Defaults_AreValid() { foreach (var s in ScenarioCatalog.All) Assert.Empty(s.Defaults.Validate()); }

    [Fact]
    public void Validate_RejectsOutOfRangeValues() =>
        Assert.Equal(4, new ScenarioConfig(ScenarioId.ShowHide, 0, -1, 70_000, 0).Validate().Count);

    [Fact]
    public void ScenarioConfig_JsonRoundTrip()
    {
        var c = new ScenarioConfig(ScenarioId.EventStorm, 5, 10, 0, 3);
        Assert.Equal(c, ShiftTraceJson.Deserialize<ScenarioConfig>(ShiftTraceJson.Serialize(c)));
    }

    [Fact]
    public void ChildAndInteractiveFlags_AreConsistent()
    {
        Assert.True(ScenarioCatalog.Get(ScenarioId.ConsoleOpenClose).UsesChildProcess);
        Assert.True(ScenarioCatalog.Get(ScenarioId.SeparateProcessWindows).UsesChildProcess);
        Assert.True(ScenarioCatalog.Get(ScenarioId.ControlledShutdown).UsesChildProcess);
        Assert.True(ScenarioCatalog.Get(ScenarioId.ManualAltTab).Interactive);
        Assert.False(ScenarioCatalog.Get(ScenarioId.NormalCreate).Interactive);
    }
}

public class SessionTests
{
    private static string TempDir() { var d = Path.Combine(Path.GetTempPath(), "shifttrace-tests-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(d); return d; }

    [Fact]
    public void AtomicJson_WriteThenReadRoundTrips()
    {
        var dir = TempDir();
        try
        {
            var path = Path.Combine(dir, "session.json");
            var m = new SessionManifest("abc", "ShiftTrace.Simulator", new[] { 1, 2 }, false, DateTimeOffset.UnixEpoch);
            AtomicJson.Write(path, m);
            var back = AtomicJson.TryRead<SessionManifest>(path);
            Assert.NotNull(back); Assert.Equal("abc", back!.SessionId); Assert.Equal(2, back.Pids.Count);
            Assert.Empty(Directory.GetFiles(dir, "*.tmp"));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact] public void TryRead_MissingFileIsNull() => Assert.Null(AtomicJson.TryRead<SessionManifest>(Path.Combine(Path.GetTempPath(), "does-not-exist-" + Guid.NewGuid().ToString("N") + ".json")));

    [Fact]
    public void TryRead_CorruptJsonIsNull()
    {
        var dir = TempDir();
        try { var p = Path.Combine(dir, "bad.json"); File.WriteAllText(p, "{ not json"); Assert.Null(AtomicJson.TryRead<SessionManifest>(p)); }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void ExpectedEventLog_AddRangeRenumbersAndIsThreadSafe()
    {
        var log = new ExpectedEventLog("r");
        Task.WaitAll(Enumerable.Range(0, 4).Select(_ => Task.Run(() => { for (int i = 0; i < 500; i++) log.Add(i, DateTimeOffset.UnixEpoch, WindowEventKind.Show, 1, 1, ExpectationRequirement.Required, "x"); })).ToArray());
        log.AddRange(new[] { Exp(1, WindowEventKind.Hide, 1, 1), Exp(1, WindowEventKind.Hide, 1, 2) });
        var ids = log.Snapshot().Select(e => e.ExpectedId).ToList();
        Assert.Equal(2002, ids.Count); Assert.Equal(ids.Count, ids.Distinct().Count());
    }

    [Fact]
    public void ObservedAndExpected_AreDistinctTypesWithDistinctEvidence()
    {
        Assert.False(typeof(ObservedEvent) == typeof(ExpectedEvent));
        Assert.Equal(EvidenceLevel.ObservedFromWindows, Obs(1, WindowEventKind.Show, 1, 1).Evidence);
        Assert.Equal(EvidenceLevel.ExpectedBySimulator, Exp(1, WindowEventKind.Show, 1, 1).Evidence);
    }
}
