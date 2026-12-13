using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;

namespace ShiftTrace.SecurityAudit;

public sealed record PInvokeEntry(string Module, string Name);
public sealed record MemberRefEntry(string Type, string Member);

/// <summary>Yönetilen assembly üst verisi (ImplMap = P/Invoke, MemberRef = çağrılan üyeler) denetimi.</summary>
public static class MetadataScanner
{
    public static bool IsManaged(string path)
    {
        using var fs = File.OpenRead(path);
        using var pe = new PEReader(fs);
        return pe.HasMetadata;
    }

    public static (List<PInvokeEntry> PInvokes, List<MemberRefEntry> Members) Read(string path)
    {
        using var fs = File.OpenRead(path);
        using var pe = new PEReader(fs);
        var md = pe.GetMetadataReader();
        var pinv = new List<PInvokeEntry>();
        foreach (var h in md.MethodDefinitions)
        {
            var imp = md.GetMethodDefinition(h).GetImport();
            if (imp.Name.IsNil) continue;
            string module = md.GetString(md.GetModuleReference(imp.Module).Name);
            pinv.Add(new PInvokeEntry(module, md.GetString(imp.Name)));
        }
        var members = new List<MemberRefEntry>();
        foreach (var h in md.MemberReferences)
        {
            var mr = md.GetMemberReference(h);
            if (mr.Parent.Kind != HandleKind.TypeReference) continue;
            var tr = md.GetTypeReference((TypeReferenceHandle)mr.Parent);
            string type = (tr.Namespace.IsNil ? "" : md.GetString(tr.Namespace) + ".") + md.GetString(tr.Name);
            members.Add(new MemberRefEntry(type, md.GetString(mr.Name)));
        }
        return (pinv, members);
    }

    /// <summary>"Ad.Alanı.Tür::Üye" veya "Tür::*" biçimindeki yasaklı üye kalıplarıyla eşleştirir.</summary>
    public static bool MatchesForbiddenMember(MemberRefEntry m, string pattern)
    {
        var parts = pattern.Split("::");
        if (parts.Length != 2) return false;
        bool typeOk = m.Type == parts[0] || m.Type.EndsWith("." + parts[0], StringComparison.Ordinal);
        return typeOk && (parts[1] == "*" || parts[1] == m.Member);
    }
}
