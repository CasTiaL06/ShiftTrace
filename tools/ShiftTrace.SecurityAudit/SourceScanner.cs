using System.Text;
using System.Text.RegularExpressions;

namespace ShiftTrace.SecurityAudit;

/// <summary>
/// Yorumları ve dize sabitlerini ayıklayıp yasaklı API adlarını arar; böylece yalnızca belgede/yorumda geçen ad
/// gerçek kullanım sayılmaz. İstisna: DllImport EntryPoint değerleri (dize içinde olsa da gerçek P/Invoke'tur).
/// Statik tarama çalışma zamanı güvenliğini veya anti-cheat uyumluluğunu KANITLAMAZ.
/// </summary>
public static class SourceScanner
{
    public sealed record Hit(string Token, int Line, string Kind);

    public static string StripCommentsAndStrings(string src, bool keepStrings = false)
    {
        var sb = new StringBuilder(src.Length);
        int i = 0, n = src.Length;
        while (i < n)
        {
            char c = src[i];
            if (c == '/' && i + 1 < n && src[i + 1] == '/') { while (i < n && src[i] != '\n') i++; continue; }
            if (c == '/' && i + 1 < n && src[i + 1] == '*')
            {
                i += 2;
                while (i + 1 < n && !(src[i] == '*' && src[i + 1] == '/')) { if (src[i] == '\n') sb.Append('\n'); i++; }
                i += 2; continue;
            }
            // Ham dize """...""" (3+ tırnak)
            if (c == '"' && i + 2 < n && src[i + 1] == '"' && src[i + 2] == '"')
            {
                int q = 0; while (i + q < n && src[i + q] == '"') q++;
                i += q;
                while (i < n)
                {
                    int r = 0; while (i + r < n && src[i + r] == '"') r++;
                    if (r >= q) { i += r; break; }
                    if (src[i] == '\n') sb.Append('\n');
                    if (keepStrings) sb.Append(src[i]);
                    i++;
                }
                continue;
            }
            bool verbatim = (c == '@' && i + 1 < n && src[i + 1] == '"') || (c == '$' && i + 2 < n && src[i + 1] == '@' && src[i + 2] == '"') || (c == '@' && i + 2 < n && src[i + 1] == '$' && src[i + 2] == '"');
            bool interp = c == '$' && i + 1 < n && src[i + 1] == '"';
            if (verbatim || interp || c == '"')
            {
                while (i < n && src[i] != '"') i++;
                i++;
                if (keepStrings) sb.Append('"');
                while (i < n)
                {
                    if (verbatim && src[i] == '"' && i + 1 < n && src[i + 1] == '"') { if (keepStrings) sb.Append("\"\""); i += 2; continue; }
                    if (!verbatim && src[i] == '\\') { if (keepStrings) sb.Append(src[i]); i++; if (i < n) { if (keepStrings) sb.Append(src[i]); i++; } continue; }
                    if (src[i] == '"') { i++; break; }
                    if (src[i] == '\n') sb.Append('\n');
                    if (keepStrings) sb.Append(src[i]);
                    i++;
                }
                sb.Append(keepStrings ? "\"" : "\"\"");
                continue;
            }
            if (c == '\'')
            {
                sb.Append("''"); i++;
                while (i < n && src[i] != '\'') { if (src[i] == '\\') i++; i++; }
                i++; continue;
            }
            sb.Append(c); i++;
        }
        return sb.ToString();
    }

    private static Regex TokenRegex(string token) =>
        new(@"(?<![A-Za-z0-9_])" + Regex.Escape(token).Replace(@"\.", @"\s*\.\s*") + @"(?![A-Za-z0-9_])", RegexOptions.CultureInvariant);

    public static List<Hit> Scan(string source, IEnumerable<string> forbiddenTokens)
    {
        var hits = new List<Hit>();
        var code = StripCommentsAndStrings(source);
        foreach (var token in forbiddenTokens)
            foreach (Match m in TokenRegex(token).Matches(code))
                hits.Add(new Hit(token, 1 + code.Take(m.Index).Count(ch => ch == '\n'), "code"));

        // DllImport/LibraryImport EntryPoint dizeleri
        var withStrings = StripCommentsAndStrings(source, keepStrings: true);
        foreach (Match m in Regex.Matches(withStrings, @"(?:DllImport|LibraryImport)\s*\((?<args>[^)]*)\)"))
        {
            var em = Regex.Match(m.Groups["args"].Value, "EntryPoint\\s*=\\s*\"(?<n>[^\"]+)\"");
            if (!em.Success) continue;
            var name = em.Groups["n"].Value;
            foreach (var token in forbiddenTokens)
                if (string.Equals(token, name, StringComparison.Ordinal) || string.Equals(token + "W", name) || string.Equals(token + "A", name))
                    hits.Add(new Hit(token, 1 + withStrings.Take(m.Index).Count(ch => ch == '\n'), "entrypoint"));
        }
        return hits;
    }
}
