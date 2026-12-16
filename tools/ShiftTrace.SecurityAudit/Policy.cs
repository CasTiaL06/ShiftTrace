using System.Text.Json;

namespace ShiftTrace.SecurityAudit;

public sealed record AllowEntry(string Project, string Api, string Reason);
public sealed record DependencyEntry(string Id, string Version, string License, bool TestOnly, string Justification);
public sealed record AuditPolicy(
    List<string> ForbiddenSourceTokens,
    List<string> ForbiddenManagedMembers,
    List<string> ForbiddenImports,
    List<AllowEntry> Allow,
    List<string> ApphostTolerated,
    List<string> AllowedNativeFiles,
    List<string> AllowedAssemblyPrefixes,
    List<string> AllowedLicenses,
    List<DependencyEntry> Dependencies,
    List<string> ForbiddenFileExtensions)
{
    /// <summary>İsteğe bağlı pin: bilinen şablon SHA-256 değerleri. RequirePinnedApphostTemplate=true ise yalnızca bunlar kabul edilir.</summary>
    public List<TrustedTemplate> TrustedApphostTemplates { get; init; } = new();
    public bool RequirePinnedApphostTemplate { get; init; }

    public static AuditPolicy Load(string path) =>
        JsonSerializer.Deserialize<AuditPolicy>(File.ReadAllText(path), new JsonSerializerOptions { PropertyNameCaseInsensitive = true })
        ?? throw new InvalidDataException("Politika okunamadı: " + path);

    /// <summary>İzin kaydı proje bazlıdır: yalnızca o proje klasörü ve yalnızca o API için geçerlidir.</summary>
    public bool IsAllowed(string projectKey, string api) =>
        Allow.Any(a => string.Equals(a.Project, projectKey, StringComparison.OrdinalIgnoreCase) && string.Equals(a.Api, api, StringComparison.Ordinal));
}

public sealed record TrustedTemplate(string Sha256, string Description);

public enum Severity { Info, Failure }
public sealed record Finding(string Check, Severity Severity, string Location, string Message);
public sealed record CheckResult(string Name, bool Executed, string? NotExecutedReason, List<Finding> Findings);
