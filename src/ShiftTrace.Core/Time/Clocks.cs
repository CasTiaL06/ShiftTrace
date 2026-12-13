using System.Diagnostics;

namespace ShiftTrace.Core.Time;

public static class MonotonicClock
{
    /// <summary>Stopwatch (QPC) tabanlı mikrosaniye. Taşmasız tamsayı aritmetiği.</summary>
    public static long NowMicros()
    {
        long t = Stopwatch.GetTimestamp();
        long f = Stopwatch.Frequency;
        return (t / f) * 1_000_000L + (t % f) * 1_000_000L / f;
    }
}

public static class WindowsEventTime
{
    // dwmsEventTime 32 bit milisaniye sayacıdır (~49,7 günde taşar). İki değer arası fark 2^31 ms'den küçükse doğrudur.
    public static int ElapsedMs(uint earlier, uint later) => unchecked((int)(later - earlier));
    public static bool IsAfter(uint candidate, uint reference) => ElapsedMs(reference, candidate) > 0;
}
