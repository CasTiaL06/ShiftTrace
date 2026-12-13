using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using ShiftTrace.Core.Events;
using ShiftTrace.Core.Queue;
using ShiftTrace.Core.Session;
using ShiftTrace.Core.Time;
using static ShiftTrace.Platform.Windows.NativeMethods;

namespace ShiftTrace.Platform.Windows;

/// <summary>
/// Belirli PID'ler için SetWinEventHook (OUTOFCONTEXT) kaydı yapar. Callback hedef sürece yüklenmez.
/// Özel mesaj döngülü tek bir iş parçacığı kullanılır; kayıt ve kaldırma bu iş parçacığında yapılır.
/// Sistem genelinde (PID 0) izleme BİLEREK desteklenmez.
/// </summary>
public sealed class WinEventHookHost : IDisposable
{
    private sealed class Command
    {
        public required int Pid { get; init; }
        public TaskCompletionSource<IReadOnlyList<HookRegistration>> Done { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    private static readonly (uint Min, uint Max, string Name)[] Ranges =
    {
        (EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_FOREGROUND, "FOREGROUND"),
        (EVENT_SYSTEM_MINIMIZESTART, EVENT_SYSTEM_MINIMIZEEND, "MINIMIZESTART..MINIMIZEEND"),
        (EVENT_OBJECT_CREATE, EVENT_OBJECT_HIDE, "OBJECT_CREATE..HIDE"),
    };

    private readonly BoundedEventQueue<ObservedEvent> _queue;
    private readonly WinEventProc _callback;          // hook ömrü boyunca canlı tutulur
    private GCHandle _callbackHandle;
    private readonly ConcurrentQueue<Command> _commands = new();
    private readonly ConcurrentDictionary<IntPtr, int> _hookToPid = new();
    private readonly List<IntPtr> _hooks = new();     // yalnızca hook iş parçacığında dokunulur
    private readonly ManualResetEventSlim _ready = new(false);
    private Thread? _thread;
    private uint _threadId;
    private int _disposed;
    private long _nextId, _callbackErrors, _filtered;
    private volatile string? _lastCallbackError;

    public WinEventHookHost(BoundedEventQueue<ObservedEvent> queue)
    {
        _queue = queue;
        _callback = OnWinEvent;
        _callbackHandle = GCHandle.Alloc(_callback);
    }

    public string? ScenarioRunId { get; set; }
    public long CallbackErrorCount => Interlocked.Read(ref _callbackErrors);
    public string? LastCallbackError => _lastCallbackError;
    public long FilteredCount => Interlocked.Read(ref _filtered);

    public void Start()
    {
        if (_thread != null) throw new InvalidOperationException("Zaten başlatıldı.");
        _thread = new Thread(ThreadMain) { IsBackground = true, Name = "ShiftTrace.WinEventHook" };
        _thread.Start();
        if (!_ready.Wait(TimeSpan.FromSeconds(5))) throw new InvalidOperationException("Hook iş parçacığı zamanında hazır olmadı.");
    }

    /// <summary>PID için hook kaydı ister. Başarısız kayıtlar sonuç listesinde AÇIKÇA raporlanır.</summary>
    public Task<IReadOnlyList<HookRegistration>> RegisterPid(int pid)
    {
        ObjectDisposedException.ThrowIf(_disposed == 1, this);
        if (_thread is null) throw new InvalidOperationException("Önce Start() çağrılmalı.");
        var cmd = new Command { Pid = pid };
        _commands.Enqueue(cmd);
        if (!PostThreadMessageW(_threadId, WM_APP_COMMAND, UIntPtr.Zero, IntPtr.Zero))
            cmd.Done.TrySetResult(new[] { new HookRegistration(pid, "POST", false, Marshal.GetLastWin32Error()) });
        return cmd.Done.Task;
    }

    private void ThreadMain()
    {
        PeekMessageW(out _, IntPtr.Zero, 0, 0, PM_NOREMOVE);   // iş parçacığı mesaj kuyruğunu oluşturur
        _threadId = GetCurrentThreadId();
        _ready.Set();
        try
        {
            while (true)
            {
                int r = GetMessageW(out MSG msg, IntPtr.Zero, 0, 0);
                if (r <= 0) break;                              // 0 = WM_QUIT, -1 = hata
                if (msg.message == WM_APP_COMMAND) { ProcessCommands(); continue; }
                TranslateMessage(ref msg);
                DispatchMessageW(ref msg);
            }
        }
        finally
        {
            foreach (var h in _hooks) UnhookWinEvent(h);
            _hooks.Clear();
            while (_commands.TryDequeue(out var c)) c.Done.TrySetResult(new[] { new HookRegistration(c.Pid, "SHUTDOWN", false, 0) });
        }
    }

    private void ProcessCommands()
    {
        while (_commands.TryDequeue(out var cmd))
        {
            var results = new List<HookRegistration>();
            foreach (var (min, max, name) in Ranges)
            {
                IntPtr h = SetWinEventHook(min, max, IntPtr.Zero, _callback, (uint)cmd.Pid, 0, WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS);
                int err = h == IntPtr.Zero ? Marshal.GetLastWin32Error() : 0;
                if (h != IntPtr.Zero) { _hooks.Add(h); _hookToPid[h] = cmd.Pid; }
                results.Add(new HookRegistration(cmd.Pid, name, h != IntPtr.Zero, err));
            }
            cmd.Done.TrySetResult(results);
        }
    }

    private static bool TryMap(uint evt, out WindowEventKind kind)
    {
        switch (evt)
        {
            case EVENT_SYSTEM_FOREGROUND: kind = WindowEventKind.Foreground; return true;
            case EVENT_SYSTEM_MINIMIZESTART: kind = WindowEventKind.MinimizeStart; return true;
            case EVENT_SYSTEM_MINIMIZEEND: kind = WindowEventKind.MinimizeEnd; return true;
            case EVENT_OBJECT_CREATE: kind = WindowEventKind.Create; return true;
            case EVENT_OBJECT_DESTROY: kind = WindowEventKind.Destroy; return true;
            case EVENT_OBJECT_SHOW: kind = WindowEventKind.Show; return true;
            case EVENT_OBJECT_HIDE: kind = WindowEventKind.Hide; return true;
            default: kind = default; return false;
        }
    }

    // Callback: hafif iş; istisna native sınırı ASLA aşmaz.
    private void OnWinEvent(IntPtr hook, uint evt, IntPtr hwnd, int idObject, int idChild, uint idEventThread, uint timeMs)
    {
        try
        {
            if (hwnd == IntPtr.Zero || idObject != OBJID_WINDOW || idChild != CHILDID_SELF || !TryMap(evt, out var kind))
            { Interlocked.Increment(ref _filtered); return; }
            long mono = MonotonicClock.NowMicros();
            var utc = DateTimeOffset.UtcNow;
            int? pid = null; string? missing = null;
            uint tid = GetWindowThreadProcessId(hwnd, out uint p);
            if (tid != 0) pid = (int)p; else missing = "GetWindowThreadProcessId başarısız (pencere yok olmuş veya erişilemiyor olabilir); PID uydurulmadı.";
            long? fg = kind == WindowEventKind.Foreground ? GetForegroundWindow().ToInt64() : null;
            int hookPid = _hookToPid.TryGetValue(hook, out var hp) ? hp : -1;
            var ev = new ObservedEvent(Interlocked.Increment(ref _nextId), ScenarioRunId, kind, EventSource.WinEventHook, utc, mono, timeMs,
                hwnd.ToInt64(), pid, idEventThread, hookPid, fg, EvidenceLevel.ObservedFromWindows, missing, null);
            _queue.TryEnqueue(ev);
        }
        catch (Exception ex)
        {
            Interlocked.Increment(ref _callbackErrors);
            _lastCallbackError = ex.GetType().Name + ": " + ex.Message;
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 1) return;
        if (_thread is not null)
        {
            PostThreadMessageW(_threadId, WM_QUIT, UIntPtr.Zero, IntPtr.Zero);
            if (!_thread.Join(TimeSpan.FromSeconds(5))) _lastCallbackError = "Hook iş parçacığı 5 sn içinde sonlanmadı.";
        }
        if (_callbackHandle.IsAllocated) _callbackHandle.Free();
        _ready.Dispose();
    }
}
