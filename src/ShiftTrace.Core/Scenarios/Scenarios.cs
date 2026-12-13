namespace ShiftTrace.Core.Scenarios;

public enum ScenarioId
{
    NormalCreate = 1, CloseWindow, ShowHide, MinimizeRestore, FocusSwitch, RapidSwitching, ShortLivedPopups,
    VariableLifetimes, ConsoleOpenClose, FullscreenLike, BorderlessFullscreen, MultiMonitor, SameProcessMultiWindow,
    SeparateProcessWindows, EventStorm, ControlledShutdown, ManualAltTab
}

public sealed record ScenarioConfig(ScenarioId Scenario, int Repeat = 1, int WindowLifetimeMs = 500, int DelayBetweenEventsMs = 100, int WindowCount = 2)
{
    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();
        if (!Enum.IsDefined(Scenario)) errors.Add("Bilinmeyen senaryo.");
        if (Repeat is < 1 or > 10_000) errors.Add("Tekrar sayısı 1..10000 aralığında olmalı.");
        if (WindowLifetimeMs is < 0 or > 600_000) errors.Add("Pencere yaşam süresi 0..600000 ms aralığında olmalı.");
        if (DelayBetweenEventsMs is < 0 or > 60_000) errors.Add("Olaylar arası gecikme 0..60000 ms aralığında olmalı.");
        if (WindowCount is < 1 or > 200) errors.Add("Pencere sayısı 1..200 aralığında olmalı.");
        return errors;
    }
}

public sealed record ScenarioInfo(ScenarioId Id, string Name, string Description, bool UsesChildProcess, bool Interactive, ScenarioConfig Defaults);

public static class ScenarioCatalog
{
    private static ScenarioInfo I(ScenarioId id, string name, string desc, ScenarioConfig d, bool child = false, bool interactive = false) =>
        new(id, name, desc, child, interactive, d);

    public static IReadOnlyList<ScenarioInfo> All { get; } = new[]
    {
        I(ScenarioId.NormalCreate, "Normal pencere oluşturma", "Test penceresi oluşturur ve gösterir; senaryo sonunda temizler.", new(ScenarioId.NormalCreate, 3, 500, 150, 1)),
        I(ScenarioId.CloseWindow, "Pencere kapatma", "Pencere oluşturur, gösterir ve açıkça kapatır.", new(ScenarioId.CloseWindow, 5, 300, 150, 1)),
        I(ScenarioId.ShowHide, "Gösterme ve gizleme", "Tek pencereyi tekrar tekrar gizler ve gösterir.", new(ScenarioId.ShowHide, 5, 0, 200, 1)),
        I(ScenarioId.MinimizeRestore, "Küçültme ve geri yükleme", "Tek pencereyi küçültür ve geri yükler.", new(ScenarioId.MinimizeRestore, 5, 0, 300, 1)),
        I(ScenarioId.FocusSwitch, "İki pencere arası odak geçişi", "İki test penceresini sırayla etkinleştirmeyi dener. Windows reddederse bu sonuç olarak kaydedilir.", new(ScenarioId.FocusSwitch, 5, 0, 300, 2)),
        I(ScenarioId.RapidSwitching, "Hızlı ve tekrarlanan geçişler", "Kısa gecikmeyle çok sayıda etkinleştirme denemesi.", new(ScenarioId.RapidSwitching, 100, 0, 10, 2)),
        I(ScenarioId.ShortLivedPopups, "Kısa ömürlü açılır pencereler", "Çok kısa süre açık kalan pencereler.", new(ScenarioId.ShortLivedPopups, 30, 50, 30, 1)),
        I(ScenarioId.VariableLifetimes, "Farklı sürelerde açık pencereler", "Birden çok pencere, farklı zamanlarda kapanır.", new(ScenarioId.VariableLifetimes, 1, 200, 50, 6)),
        I(ScenarioId.ConsoleOpenClose, "Konsol penceresi açılış/kapanış", "Alt süreç konsol açar ve kapatır. Sonuç varsayılan terminal ayarına bağlıdır; olaylar BestEffort'tur.", new(ScenarioId.ConsoleOpenClose, 3, 800, 300, 1), child: true),
        I(ScenarioId.FullscreenLike, "Tam ekran benzeri pencere", "Kenarlıklı, büyütülmüş test penceresi (gerçek tam ekran taklidi değildir).", new(ScenarioId.FullscreenLike, 2, 600, 300, 1)),
        I(ScenarioId.BorderlessFullscreen, "Kenarlıksız tam ekran", "Kenarlıksız, büyütülmüş test penceresi (gerçek oyun davranışı değildir).", new(ScenarioId.BorderlessFullscreen, 2, 600, 300, 1)),
        I(ScenarioId.MultiMonitor, "Çoklu monitör", "Her monitöre bir test penceresi yerleştirir. Tek monitörde ATLANIR.", new(ScenarioId.MultiMonitor, 1, 600, 300, 1)),
        I(ScenarioId.SameProcessMultiWindow, "Aynı süreçte çok pencere", "Aynı süreçte N pencere ve dönüşümlü etkinleştirme.", new(ScenarioId.SameProcessMultiWindow, 3, 0, 150, 4)),
        I(ScenarioId.SeparateProcessWindows, "Ayrı süreçlerde pencereler", "N alt süreç, her biri bir test penceresi.", new(ScenarioId.SeparateProcessWindows, 1, 1500, 0, 3), child: true),
        I(ScenarioId.EventStorm, "Yoğun olay üretimi", "Gecikmesiz, çok sayıda pencere oluştur/göster/kapat.", new(ScenarioId.EventStorm, 200, 0, 0, 1)),
        I(ScenarioId.ControlledShutdown, "Test sırasında kontrollü kapanış", "Alt süreç pencereler açıkken kendini kontrollü kapatır.", new(ScenarioId.ControlledShutdown, 1, 800, 0, 4), child: true),
        I(ScenarioId.ManualAltTab, "Manuel Alt-Tab (yalnızca gözlem)", "İki pencere açar; geçişi SİZ yaparsınız. Otomatik girdi üretilmez.", new(ScenarioId.ManualAltTab, 1, 30_000, 0, 2), interactive: true),
    };

    public static ScenarioInfo Get(ScenarioId id) => All.First(s => s.Id == id);
}
