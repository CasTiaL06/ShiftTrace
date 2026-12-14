using ShiftTrace.Core.Events;
using ShiftTrace.Core.Queue;
using ShiftTrace.Platform.Windows;
using Xunit;

namespace ShiftTrace.Tests.WindowsIntegration;

/// <summary>Windows masaüstü oturumu yoksa atlanır (Skip); atlanan test BAŞARILI sayılmaz.</summary>
public sealed class WindowsDesktopFactAttribute : FactAttribute
{
    public WindowsDesktopFactAttribute()
    {
        if (!OperatingSystem.IsWindows()) Skip = "Windows gerekli.";
        else if (!Environment.UserInteractive) Skip = "Etkileşimli masaüstü oturumu gerekli.";
    }
}

[Trait("Category", "WindowsDesktop")]
public class HookHostIntegrationTests
{
    private static BoundedEventQueue<ObservedEvent> Q() => new(16);

    [WindowsDesktopFact]
    public void StartAndDispose_IsClean_AndDisposeIsIdempotent()
    {
        var host = new WinEventHookHost(Q());
        host.Start(); host.Dispose(); host.Dispose();
        Assert.Equal(0, host.CallbackErrorCount);
    }

    [WindowsDesktopFact]
    public async Task RegisterOwnPid_ReportsThreeRegistrations()
    {
        using var host = new WinEventHookHost(Q());
        host.Start();
        var regs = await host.RegisterPid(Environment.ProcessId);
        Assert.Equal(3, regs.Count);
        Assert.All(regs, r => Assert.True(r.Success, $"Başarısız kayıt: {r.EventRange}:{r.Win32Error}"));
    }

    [WindowsDesktopFact]
    public async Task RegisterAfterDispose_Throws()
    {
        var host = new WinEventHookHost(Q());
        host.Start(); host.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => host.RegisterPid(Environment.ProcessId));
    }
}
