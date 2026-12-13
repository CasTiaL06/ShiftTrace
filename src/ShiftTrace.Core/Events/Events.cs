namespace ShiftTrace.Core.Events;

public enum WindowEventKind { Foreground, MinimizeStart, MinimizeEnd, Create, Destroy, Show, Hide }
public enum EventSource { WinEventHook, Simulator }
public enum EvidenceLevel { ObservedFromWindows, ExpectedBySimulator, DerivedInference, Unknown }
public enum ExpectationRequirement { Required, BestEffort }

/// <summary>Windows'tan (WinEvent callback) gözlemlenen gerçek olay. Beklenen olaydan AYRI bir türdür.</summary>
public sealed record ObservedEvent(
    long EventId, string? ScenarioRunId, WindowEventKind Kind, EventSource Source,
    DateTimeOffset CallbackUtc, long CallbackMonotonicMicros, uint WindowsEventTimeMs,
    long Hwnd, int? Pid, uint Tid, int HookPid, long? ForegroundHwndAtCallback,
    EvidenceLevel Evidence, string? MissingDataReason, string? Error);

/// <summary>Simülatörün ürettiğini ÖNGÖRDÜĞÜ olay. Gözlem değildir; kanıt seviyesi daima ExpectedBySimulator.</summary>
public sealed record ExpectedEvent(
    long ExpectedId, string ScenarioRunId, WindowEventKind Kind, int Pid, long Hwnd,
    ExpectationRequirement Requirement, DateTimeOffset IssuedUtc, long IssuedMonotonicMicros,
    string Description, EvidenceLevel Evidence = EvidenceLevel.ExpectedBySimulator);
