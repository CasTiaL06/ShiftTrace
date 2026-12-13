using System;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using ShiftTrace.Core.Events;
using ShiftTrace.Core.Session;

namespace ShiftTrace.Simulator;

/// <summary>
/// Ana simülatörün başlattığı alt süreç. Yalnızca KENDİ test pencerelerini veya KENDİ konsolunu yönetir.
/// Bitişte expected-&lt;pid&gt;.json yazar; ana süreç bunu birleştirir.
/// </summary>
internal static class ChildMode
{
    private static string? Arg(string[] a, string n) { int i = Array.IndexOf(a, n); return i >= 0 && i + 1 < a.Length ? a[i + 1] : null; }

    public static async Task RunAsync(string[] args)
    {
        int exit;
        try { exit = await RunCoreAsync(args); }
        catch (Exception) { exit = 1; }
        Application.Current.Dispatcher.Invoke(() => Application.Current.Shutdown(exit));
    }

    private static async Task<int> RunCoreAsync(string[] args)
    {
        string mode = Arg(args, "--child") ?? "window";
        string dir = Arg(args, "--session-dir") ?? throw new InvalidOperationException("--session-dir gerekli");
        string sessionId = Arg(args, "--session-id") ?? "unknown";
        int lifetime = int.TryParse(Arg(args, "--lifetime-ms"), out var l) ? l : 800;
        int count = int.TryParse(Arg(args, "--count"), out var c) ? c : 1;
        bool shutdownWhileOpen = args.Contains("--shutdown-while-open");
        var ctx = new SimContext(sessionId);
        string resultPath = Path.Combine(dir, $"expected-{ctx.Pid}.json");

        if (args.Contains("--require-ack"))
        {
            var (ok, reason) = await ctx.WaitForAckAsync(Path.Combine(dir, "probe-ack.json"), TimeSpan.FromSeconds(30));
            if (!ok) { ctx.Act("Probe onayı", false, null, reason); AtomicJson.Write(resultPath, ctx.ToChildResult()); return 3; }
        }

        if (mode == "console")
        {
            long t0 = ctx.Now();
            bool ok = NativeConsole.AllocConsole();
            // Konsol penceresini kimin barındırdığı varsayılan terminal ayarına bağlıdır: olaylar yalnızca BestEffort.
            ctx.Expect(t0, WindowEventKind.Create, 0, ExpectationRequirement.BestEffort, "Konsol penceresi oluşturuldu (terminal ayarına bağlı)");
            ctx.Expect(t0, WindowEventKind.Show, 0, ExpectationRequirement.BestEffort, "Konsol penceresi gösterildi");
            ctx.Act("AllocConsole", ok, ok ? null : "başarısız");
            await Task.Delay(lifetime);
            long t1 = ctx.Now();
            bool freed = NativeConsole.FreeConsole();
            ctx.Expect(t1, WindowEventKind.Hide, 0, ExpectationRequirement.BestEffort, "Konsol penceresi gizlendi/kapandı");
            ctx.Expect(t1, WindowEventKind.Destroy, 0, ExpectationRequirement.BestEffort, "Konsol penceresi yok edildi");
            ctx.Act("FreeConsole", freed, freed ? null : "başarısız");
            AtomicJson.Write(resultPath, ctx.ToChildResult());
            return 0;
        }

        var windows = new System.Collections.Generic.List<TestWindow>();
        for (int i = 0; i < count; i++)
        {
            long t0 = ctx.Now();
            var w = new TestWindow($"alt süreç {ctx.Pid} #{i + 1}", 120 + i * 40, 120 + i * 40);
            long h = w.EnsureHwnd();
            ctx.Expect(t0, WindowEventKind.Create, h, ExpectationRequirement.Required, "Alt süreç penceresi oluşturuldu");
            long t1 = ctx.Now();
            w.Show();
            ctx.Expect(t1, WindowEventKind.Show, h, ExpectationRequirement.Required, "Alt süreç penceresi gösterildi");
            ctx.Expect(t1, WindowEventKind.Foreground, h, ExpectationRequirement.BestEffort, "Odak (Windows reddedebilir)");
            ctx.Act($"Pencere #{i + 1} gösterildi", true);
            windows.Add(w);
            await Task.Delay(50);
        }
        await Task.Delay(lifetime);

        if (shutdownWhileOpen)
        {
            // Pencereler AÇIKKEN kontrollü kapanış: yok olma olayları BestEffort beklenir. Kayıt, süreç sonlanmadan ÖNCE yazılır.
            long t = ctx.Now();
            foreach (var w in windows) ctx.Expect(t, WindowEventKind.Destroy, w.Hwnd, ExpectationRequirement.BestEffort, "Kontrollü kapanışta pencere yok edilir");
            ctx.Act("Pencereler açıkken Application.Shutdown", true);
            AtomicJson.Write(resultPath, ctx.ToChildResult());
            return 0;
        }

        foreach (var w in windows)
        {
            long t = ctx.Now(); long h = w.Hwnd;
            w.Close();
            ctx.Expect(t, WindowEventKind.Hide, h, ExpectationRequirement.BestEffort, "Kapanışta gizlenme");
            ctx.Expect(t, WindowEventKind.Destroy, h, ExpectationRequirement.Required, "Alt süreç penceresi kapatıldı");
            ctx.Act("Pencere kapatıldı", true);
        }
        AtomicJson.Write(resultPath, ctx.ToChildResult());
        return 0;
    }
}
