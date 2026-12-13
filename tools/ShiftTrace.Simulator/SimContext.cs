using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using ShiftTrace.Core.Evaluation;
using ShiftTrace.Core.Events;
using ShiftTrace.Core.Session;
using ShiftTrace.Core.Time;

namespace ShiftTrace.Simulator;

/// <summary>Beklenen olay ve eylem kayıtlarının tek noktası. Beklenti, API çağrısından ÖNCE alınan zaman damgasıyla yazılır.</summary>
internal sealed class SimContext
{
    private int _seq;
    public SimContext(string sessionId) { SessionId = sessionId; Expected = new ExpectedEventLog(sessionId); }

    public string SessionId { get; }
    public int Pid { get; } = Environment.ProcessId;
    public ExpectedEventLog Expected { get; }
    public List<ActionRecord> Actions { get; } = new();
    public List<string> Failures { get; } = new();

    public long Now() => MonotonicClock.NowMicros();

    public void Expect(long issuedMicros, WindowEventKind kind, long hwnd, ExpectationRequirement req, string description)
    {
        var utc = DateTimeOffset.UtcNow.AddTicks(-(Now() - issuedMicros) * 10);
        Expected.Add(issuedMicros, utc, kind, Pid, hwnd, req, description);
    }

    public void Act(string description, bool success = true, string? outcome = null, string? error = null)
    {
        Actions.Add(new ActionRecord(++_seq, Now(), description, success, outcome, error));
        if (!success && error is not null) Failures.Add(description + ": " + error);
    }

    public ChildResult ToChildResult() => new(Pid, Expected.Snapshot(), Actions.ToList(), Failures.ToList());

    /// <summary>Probe'un bu PID için hook kaydını yaptığını bildiren ack dosyasını bekler.</summary>
    public async Task<(bool Ok, string? Reason)> WaitForAckAsync(string ackPath, TimeSpan timeout, CancellationToken ct = default)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            ct.ThrowIfCancellationRequested();
            var ack = AtomicJson.TryRead<ProbeAck>(ackPath);
            if (ack is not null && ack.SessionId == SessionId && ack.RegisteredPids.Contains(Pid))
            {
                var bad = ack.Hooks.Where(h => h.Pid == Pid && !h.Success).ToList();
                return bad.Count == 0 ? (true, null) : (false, "Hook kaydı başarısız: " + string.Join(", ", bad.Select(b => $"{b.EventRange} (win32={b.Win32Error})")));
            }
            await Task.Delay(100, ct);
        }
        return (false, "Zaman aşımı: Probe bu PID'yi kaydetmedi.");
    }
}
