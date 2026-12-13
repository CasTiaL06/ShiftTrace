using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;

namespace ShiftTrace.Simulator;

/// <summary>Simülatörün kendi oluşturduğu, açıkça işaretli test penceresi.</summary>
internal sealed class TestWindow : Window
{
    public TestWindow(string title, double left, double top)
    {
        Title = "ShiftTrace TEST - " + title;
        Width = 300; Height = 130; Left = left; Top = top;
        WindowStartupLocation = WindowStartupLocation.Manual;
        Content = new TextBlock { Text = "DEVELOPMENT TEST ONLY\n" + title, Margin = new Thickness(10), TextWrapping = TextWrapping.Wrap };
    }

    public long Hwnd => new WindowInteropHelper(this).Handle.ToInt64();
    public long EnsureHwnd() => new WindowInteropHelper(this).EnsureHandle().ToInt64();

    public void MakeBorderlessMaximized()
    {
        WindowStyle = WindowStyle.None;
        ResizeMode = ResizeMode.NoResize;
        WindowState = WindowState.Maximized;
    }
}
