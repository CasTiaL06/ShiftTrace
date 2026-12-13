using System.Runtime.InteropServices;

namespace ShiftTrace.Simulator;

/// <summary>Yalnızca simülatörün KENDİ alt sürecinin kendi konsolunu açıp kapatması içindir.</summary>
internal static class NativeConsole
{
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool AllocConsole();

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool FreeConsole();
}
