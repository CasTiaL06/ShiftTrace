using System.Reflection.PortableExecutable;
using System.Text;

namespace ShiftTrace.SecurityAudit;

public sealed record NativeImport(string Dll, string Function);

/// <summary>Yerel (CLI başlığı olmayan) PE dosyalarının içe aktarma tablosunu okur.</summary>
public static class PeImports
{
    public static List<NativeImport> Read(string path)
    {
        var bytes = File.ReadAllBytes(path);
        using var pe = new PEReader(new MemoryStream(bytes));
        var headers = pe.PEHeaders;
        var dir = headers.PEHeader?.ImportTableDirectory ?? default;
        var result = new List<NativeImport>();
        if (dir.Size == 0) return result;
        bool pe32Plus = headers.PEHeader!.Magic == PEMagic.PE32Plus;
        int Rva2Off(int rva)
        {
            foreach (var s in headers.SectionHeaders)
                if (rva >= s.VirtualAddress && rva < s.VirtualAddress + Math.Max(s.VirtualSize, s.SizeOfRawData))
                    return rva - s.VirtualAddress + s.PointerToRawData;
            throw new InvalidDataException("RVA hiçbir bölümde değil.");
        }
        string Str(int off) { int e = off; while (bytes[e] != 0) e++; return Encoding.ASCII.GetString(bytes, off, e - off); }

        int d = Rva2Off(dir.RelativeVirtualAddress);
        for (; ; d += 20)
        {
            int origFirstThunk = BitConverter.ToInt32(bytes, d), nameRva = BitConverter.ToInt32(bytes, d + 12), firstThunk = BitConverter.ToInt32(bytes, d + 16);
            if (origFirstThunk == 0 && nameRva == 0 && firstThunk == 0) break;
            string dll = Str(Rva2Off(nameRva));
            int t = Rva2Off(origFirstThunk != 0 ? origFirstThunk : firstThunk);
            for (; ; t += pe32Plus ? 8 : 4)
            {
                long entry = pe32Plus ? BitConverter.ToInt64(bytes, t) : BitConverter.ToUInt32(bytes, t);
                if (entry == 0) break;
                bool ordinal = pe32Plus ? (entry < 0) : (entry & 0x80000000L) != 0;
                if (ordinal) { result.Add(new NativeImport(dll, "#ordinal" + (entry & 0xFFFF))); continue; }
                result.Add(new NativeImport(dll, Str(Rva2Off((int)(entry & 0x7FFFFFFF)) + 2)));
            }
        }
        return result;
    }

    public static bool IsNativePe(string path)
    {
        try { using var fs = File.OpenRead(path); using var pe = new PEReader(fs); return pe.PEHeaders.PEHeader != null && !pe.HasMetadata; }
        catch (BadImageFormatException) { return false; }
    }

    public static bool LooksLikeDotNetApphost(string path) =>
        Encoding.ASCII.GetString(File.ReadAllBytes(path)).Contains("c3ab8ff13720e8ad9047dd39466b3c8974e592c2fa383d4a3960714caef0c4f2", StringComparison.Ordinal);
}
