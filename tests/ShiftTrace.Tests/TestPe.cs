using System.Text;

namespace ShiftTrace.Tests;

internal sealed record TSec(string Name, byte[] Data, uint Chars);

/// <summary>Testler için elle üretilen PE32+ dosyaları. Gerçek bir Windows apphost'u DEĞİLDİR; yalnızca yapıyı taklit eder.</summary>
internal static class TestPe
{
    public const uint Code = 0x60000020, RData = 0x40000040, Data = 0xC0000040, Reloc = 0x42000040, Rsrc = 0x40000040;

    public static byte[] Build(IReadOnlyList<TSec> secs, ushort subsystem = 3, uint checksum = 0, int importSection = -1, int importSize = 0, byte[]? overlay = null)
    {
        const int hdr = 0x400, oh = 0x58, sh0 = oh + 0xF0;
        var raw = new List<(int Ptr, int Size)>();
        int ptr = hdr;
        foreach (var s in secs) { int sz = (s.Data.Length + 0x1FF) & ~0x1FF; raw.Add((ptr, sz)); ptr += sz; }
        var b = new byte[ptr + (overlay?.Length ?? 0)];
        void U16(int o, int v) => BitConverter.GetBytes((ushort)v).CopyTo(b, o);
        void U32(int o, long v) => BitConverter.GetBytes((uint)v).CopyTo(b, o);
        void U64(int o, long v) => BitConverter.GetBytes(v).CopyTo(b, o);
        b[0] = (byte)'M'; b[1] = (byte)'Z'; U32(0x3C, 0x40); b[0x40] = (byte)'P'; b[0x41] = (byte)'E';
        U16(0x44, 0x8664); U16(0x46, secs.Count); U16(0x54, 0xF0); U16(0x56, 0x0022);
        U16(oh, 0x20B); b[oh + 2] = 1;
        U32(oh + 16, 0x1000); U64(oh + 24, 0x140000000L); U32(oh + 32, 0x1000); U32(oh + 36, 0x200);
        U16(oh + 40, 6); U16(oh + 48, 6);
        U32(oh + 56, 0x1000L * (secs.Count + 1)); U32(oh + 60, hdr); U32(oh + 64, checksum); U16(oh + 68, subsystem); U16(oh + 70, 0x8160);
        U64(oh + 72, 0x100000); U64(oh + 80, 0x1000); U64(oh + 88, 0x100000); U64(oh + 96, 0x1000); U32(oh + 108, 16);
        for (int i = 0; i < secs.Count; i++)
        {
            int sh = sh0 + i * 40, va = 0x1000 * (i + 1); var s = secs[i];
            Encoding.ASCII.GetBytes(s.Name).CopyTo(b, sh);
            U32(sh + 8, s.Data.Length); U32(sh + 12, va); U32(sh + 16, raw[i].Size); U32(sh + 20, raw[i].Ptr); U32(sh + 36, s.Chars);
            s.Data.CopyTo(b, raw[i].Ptr);
            if (s.Name == ".rsrc") { U32(oh + 112 + 2 * 8, va); U32(oh + 112 + 2 * 8 + 4, s.Data.Length); }
            if (s.Name == ".pdata") { U32(oh + 112 + 3 * 8, va); U32(oh + 112 + 3 * 8 + 4, s.Data.Length); }
            if (s.Name == ".reloc") { U32(oh + 112 + 5 * 8, va); U32(oh + 112 + 5 * 8 + 4, s.Data.Length); }
            if (i == importSection) { U32(oh + 112 + 1 * 8, va); U32(oh + 112 + 1 * 8 + 4, importSize); }
        }
        overlay?.CopyTo(b, ptr);
        return b;
    }
}

/// <summary>Gerçek apphost'un YAPISINI taklit eden şablon/üretilmiş-aday çifti (gömülü tamponlar resmî yerleşime göre: 1025 B ve 512 B).</summary>
internal static class SyntheticApphost
{
    public const string AppPlaceholder = "c3ab8ff13720e8ad9047dd39466b3c8974e592c2fa383d4a3960714caef0c4f2";
    public const string SearchPlaceholder = "19ff3e9c3602ae8e841925bb461a0adb064a1f1903667a5e0d87e8f608f425ac";
    public const int AppOffset = 0x400, SearchOffset = 0x100;     // .data içinde

    public static byte[] Pattern(int n, byte seed) { var b = new byte[n]; for (int i = 0; i < n; i++) b[i] = (byte)(seed + i * 7); return b; }

    public static byte[] ImportBlock(int baseRva, string dll, string[] funcs)
    {
        var b = new byte[0x120 + 0x40 * Math.Max(1, funcs.Length)];
        void U32(int o, long v) => BitConverter.GetBytes((uint)v).CopyTo(b, o);
        void U64(int o, long v) => BitConverter.GetBytes(v).CopyTo(b, o);
        U32(0, baseRva + 0x40); U32(12, baseRva + 0x100); U32(16, baseRva + 0x40);
        Encoding.ASCII.GetBytes(dll).CopyTo(b, 0x100);
        for (int i = 0; i < funcs.Length; i++) { int hn = 0x120 + i * 0x40; U64(0x40 + i * 8, baseRva + hn); Encoding.ASCII.GetBytes(funcs[i]).CopyTo(b, hn + 2); }
        return b;
    }

    public static List<TSec> Sections(string[] funcs, byte seed = 0x11, string dll = "KERNEL32.dll")
    {
        var data = new byte[0x900];
        Encoding.ASCII.GetBytes(SearchPlaceholder).CopyTo(data, SearchOffset + 2);
        Encoding.ASCII.GetBytes(AppPlaceholder).CopyTo(data, AppOffset);
        return new()
        {
            new(".text", Pattern(0x600, seed), TestPe.Code),
            new(".rdata", ImportBlock(0x2000, dll, funcs), TestPe.RData),
            new(".data", data, TestPe.Data),
            new(".pdata", Pattern(0x40, (byte)(seed + 1)), TestPe.RData),
            new(".reloc", Pattern(0x20, (byte)(seed + 2)), TestPe.Reloc),
        };
    }

    public static byte[] Template(string[] funcs, string dll = "KERNEL32.dll") => TestPe.Build(Sections(funcs, 0x11, dll), 3, 0, importSection: 1, importSize: 0x28);

    /// <summary>SDK'nın publish'te yaptığı değişiklikler: ad bağlama (64 B yer tutucu → ad + sıfır), GUI alt sistemi, .rsrc ekleme, sağlama toplamı.</summary>
    public static byte[] Published(string[] funcs, string? boundName, bool gui = true, bool rsrc = true, byte seed = 0x11, string dll = "KERNEL32.dll",
        Action<List<TSec>>? tweak = null, byte[]? overlay = null, ushort? subsystem = null)
    {
        var secs = Sections(funcs, seed, dll);
        if (boundName is not null) { Array.Clear(secs[2].Data, AppOffset, 64); Encoding.ASCII.GetBytes(boundName).CopyTo(secs[2].Data, AppOffset); }
        if (rsrc) secs.Insert(4, new TSec(".rsrc", Pattern(0x80, 0x55), TestPe.Rsrc));
        tweak?.Invoke(secs);
        return TestPe.Build(secs, subsystem ?? (gui ? (ushort)2 : (ushort)3), 0xABCDE, importSection: 1, importSize: 0x28, overlay: overlay);
    }
}
