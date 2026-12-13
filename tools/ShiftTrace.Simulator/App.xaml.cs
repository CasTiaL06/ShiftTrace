using System.Linq;
using System.Windows;

namespace ShiftTrace.Simulator;

public partial class App : Application
{
    private void OnStartup(object sender, StartupEventArgs e)
    {
        if (e.Args.Contains("--child")) { _ = ChildMode.RunAsync(e.Args); return; }
        var w = new MainWindow();
        w.Closed += (_, _) => Shutdown();
        w.Show();
    }
}
