using ShiftTrace.Core.Evaluation;
using ShiftTrace.Core.Events;
using ShiftTrace.Core.Queue;
using ShiftTrace.Core.Scenarios;
using ShiftTrace.Core.Session;

namespace ShiftTrace.Tests;

internal static class TestData
{
    public static ObservedEvent Obs(long id, WindowEventKind kind, long hwnd, long micros, int? pid = 100, int hookPid = 100, string? missing = null) =>
        new(id, "run", kind, EventSource.WinEventHook, DateTimeOffset.UnixEpoch, micros, 0, hwnd, pid, 1, hookPid, null, EvidenceLevel.ObservedFromWindows, missing, null);

    public static ExpectedEvent Exp(long id, WindowEventKind kind, long hwnd, long micros, ExpectationRequirement req = ExpectationRequirement.Required, int pid = 100) =>
        new(id, "run", kind, pid, hwnd, req, DateTimeOffset.UnixEpoch, micros, "test");

    public static SimulatorRecording Sim(IReadOnlyList<ExpectedEvent> expected, bool skipped = false, bool aborted = false) =>
        new("s1", new ScenarioConfig(ScenarioId.ShowHide), DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch.AddSeconds(2), expected,
            Array.Empty<ActionRecord>(), Array.Empty<string>(), aborted, skipped, skipped ? "test" : null, "test-os");

    public static ProbeRecording Probe(IReadOnlyList<ObservedEvent> processed, IReadOnlyList<ObservedEvent>? dropped = null, IReadOnlyList<HookRegistration>? hooks = null, long cbErrors = 0) =>
        new("s1", DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch.AddSeconds(2), hooks ?? Array.Empty<HookRegistration>(), processed,
            dropped ?? Array.Empty<ObservedEvent>(), new QueueStats(10, processed.Count, processed.Count, dropped?.Count ?? 0, 3, 0),
            new long[] { 1000, 2000, 3000 }, cbErrors, cbErrors > 0 ? "X: test" : null, Array.Empty<string>());
}
