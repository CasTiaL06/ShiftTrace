namespace ShiftTrace.Core.Queue;

public enum QueueOverflowPolicy { DropNewest, DropOldest }

public sealed record QueueStats(int Capacity, long Enqueued, long Dequeued, long DroppedByApp, int PeakDepth, int CurrentDepth)
{
    public double PeakFillRatio => Capacity == 0 ? 0 : (double)PeakDepth / Capacity;
}

/// <summary>Callback iş parçacığını asla bloklamayan, sınırlı kuyruk. Düşen öğeler SAYILIR (uygulama kaybı).</summary>
public sealed class BoundedEventQueue<T>
{
    private readonly object _gate = new();
    private readonly Queue<T> _items = new();
    private readonly QueueOverflowPolicy _policy;
    private readonly Action<T>? _onDropped;
    private long _enqueued, _dequeued, _dropped;
    private int _peak;
    private bool _completed;

    public int Capacity { get; }

    public BoundedEventQueue(int capacity, QueueOverflowPolicy policy = QueueOverflowPolicy.DropNewest, Action<T>? onDropped = null)
    {
        if (capacity < 1) throw new ArgumentOutOfRangeException(nameof(capacity));
        Capacity = capacity; _policy = policy; _onDropped = onDropped;
    }

    /// <summary>true: öğe kuyruğa alındı. false: öğe düşürüldü (DropNewest veya kuyruk tamamlanmış).</summary>
    public bool TryEnqueue(T item)
    {
        lock (_gate)
        {
            if (_completed) { _dropped++; _onDropped?.Invoke(item); return false; }
            if (_items.Count >= Capacity)
            {
                if (_policy == QueueOverflowPolicy.DropNewest) { _dropped++; _onDropped?.Invoke(item); return false; }
                var old = _items.Dequeue(); _dropped++; _onDropped?.Invoke(old);
            }
            _items.Enqueue(item); _enqueued++;
            if (_items.Count > _peak) _peak = _items.Count;
            Monitor.Pulse(_gate);
            return true;
        }
    }

    public bool TryDequeue(out T? item, TimeSpan timeout)
    {
        lock (_gate)
        {
            long deadline = Environment.TickCount64 + (long)timeout.TotalMilliseconds;
            while (_items.Count == 0)
            {
                long remaining = deadline - Environment.TickCount64;
                if (_completed || remaining <= 0) { item = default; return false; }
                Monitor.Wait(_gate, (int)Math.Min(remaining, int.MaxValue));
            }
            item = _items.Dequeue(); _dequeued++;
            return true;
        }
    }

    /// <summary>Yeni öğe kabul edilmez; bekleyenler uyandırılır; mevcut öğeler tüketilebilir.</summary>
    public void Complete() { lock (_gate) { _completed = true; Monitor.PulseAll(_gate); } }

    public bool IsDrained { get { lock (_gate) return _completed && _items.Count == 0; } }

    public QueueStats GetStats() { lock (_gate) return new QueueStats(Capacity, _enqueued, _dequeued, _dropped, _peak, _items.Count); }
}
