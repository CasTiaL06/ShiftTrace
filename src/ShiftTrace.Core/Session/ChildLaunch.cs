namespace ShiftTrace.Core.Session;

/// <summary>
/// Simülatör alt süreç komut satırı. UseAppHost=false (DLL tabanlı) dağıtımda çalışan süreç "dotnet"tir;
/// bu durumda uygulama dll'i ilk argüman olmalıdır (aksi halde alt süreç "dotnet --child ..." çalıştırır ve başarısız olur).
/// </summary>
public static class ChildLaunch
{
    public static bool IsDotnetHost(string hostPath)
    {
        var name = hostPath.Replace('\\', '/');
        name = name[(name.LastIndexOf('/') + 1)..];
        int dot = name.LastIndexOf('.');
        if (dot > 0) name = name[..dot];
        return string.Equals(name, "dotnet", StringComparison.OrdinalIgnoreCase);
    }

    public static IReadOnlyList<string> BuildArguments(string hostPath, string? entryAssemblyPath, IEnumerable<string> childArgs)
    {
        var list = new List<string>();
        if (IsDotnetHost(hostPath))
        {
            if (string.IsNullOrWhiteSpace(entryAssemblyPath)) throw new InvalidOperationException("DLL tabanlı çalışmada giriş assembly yolu gerekli.");
            list.Add(entryAssemblyPath);
        }
        list.AddRange(childArgs);
        return list;
    }
}
