using System.Text.Json;
using System.Text.Json.Serialization;
using ShiftTrace.Core.Events;

namespace ShiftTrace.Core.Session;

public sealed record HookRegistration(int Pid, string EventRange, bool Success, int Win32Error);
public sealed record SessionManifest(string SessionId, string Role, IReadOnlyList<int> Pids, bool Finished, DateTimeOffset UpdatedUtc);
public sealed record ProbeAck(string SessionId, IReadOnlyList<int> RegisteredPids, IReadOnlyList<HookRegistration> Hooks, bool Failed, string? Error, DateTimeOffset UpdatedUtc);

public static class ShiftTraceJson
{
    public static JsonSerializerOptions Options { get; } = Create();
    private static JsonSerializerOptions Create()
    {
        var o = new JsonSerializerOptions { WriteIndented = true, PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
        o.Converters.Add(new JsonStringEnumConverter());
        return o;
    }
    public static string Serialize<T>(T value) => JsonSerializer.Serialize(value, Options);
    public static T? Deserialize<T>(string json) => JsonSerializer.Deserialize<T>(json, Options);
}

public static class AtomicJson
{
    /// <summary>Geçici dosyaya yazıp yeniden adlandırır; okuyucu yarım dosya görmez.</summary>
    public static void Write<T>(string path, T value)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        var tmp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        File.WriteAllText(tmp, ShiftTraceJson.Serialize(value));
        File.Move(tmp, path, overwrite: true);
    }

    /// <summary>Dosya yoksa veya okunamıyorsa null. Hata yutulur çünkü yazar/okuyucu yarışı normaldir; çağıran yeniden dener.</summary>
    public static T? TryRead<T>(string path) where T : class
    {
        try { return File.Exists(path) ? ShiftTraceJson.Deserialize<T>(File.ReadAllText(path)) : null; }
        catch (IOException) { return null; }
        catch (JsonException) { return null; }
        catch (UnauthorizedAccessException) { return null; }
    }
}

public sealed class ExpectedEventLog
{
    private readonly object _gate = new();
    private readonly List<ExpectedEvent> _items = new();
    private readonly string _runId;
    private long _next;

    public ExpectedEventLog(string runId) => _runId = runId;

    public ExpectedEvent Add(long issuedMicros, DateTimeOffset issuedUtc, WindowEventKind kind, int pid, long hwnd, ExpectationRequirement req, string description)
    {
        lock (_gate)
        {
            var e = new ExpectedEvent(++_next, _runId, kind, pid, hwnd, req, issuedUtc, issuedMicros, description);
            _items.Add(e);
            return e;
        }
    }

    /// <summary>Alt süreçlerden gelen beklentileri birleştirir; kimlikleri çakışmasın diye yeniden numaralar.</summary>
    public void AddRange(IEnumerable<ExpectedEvent> others)
    {
        lock (_gate) foreach (var o in others) _items.Add(o with { ExpectedId = ++_next, ScenarioRunId = _runId });
    }

    public IReadOnlyList<ExpectedEvent> Snapshot() { lock (_gate) return _items.ToList(); }
}
