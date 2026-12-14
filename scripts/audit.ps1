# Güvenlik denetimi. Başarı yalnızca TÜM denetimler yürütülüp temiz çıkarsa üretilir (0 = PASS, 1 = FAIL, 2 = INCOMPLETE).
param([string[]]$BinDirs = @(), [string]$Configuration = 'Release')
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$out = Join-Path $root 'artifacts/audit'; New-Item -ItemType Directory -Force $out | Out-Null
$args2 = @('audit', '--root', $root, '--policy', "$root/security/audit-policy.json", '--out', $out)
foreach ($b in $BinDirs) { $args2 += @('--bin', $b) }
dotnet run --project "$root/tools/ShiftTrace.SecurityAudit" -c $Configuration --no-launch-profile -- @args2
$code = $LASTEXITCODE

# Doğrudan + geçişli bağımlılık listesi ve güvenlik açığı kontrolü (ağ gerekir; yürütülemezse INCOMPLETE)
dotnet list "$root/ShiftTrace.sln" package --include-transitive 2>&1 | Tee-Object (Join-Path $out 'dependencies-transitive.txt') | Out-Null
if ($LASTEXITCODE) { [Console]::Error.WriteLine('dotnet list package çalışmadı: bağımlılık denetimi TAMAMLANAMADI.'); exit 2 }
$vuln = dotnet list "$root/ShiftTrace.sln" package --include-transitive --vulnerable 2>&1 | Tee-Object (Join-Path $out 'vulnerable.txt')
if ($LASTEXITCODE) { [Console]::Error.WriteLine('Güvenlik açığı sorgusu çalışmadı: denetim TAMAMLANAMADI.'); exit 2 }
if ($vuln -match 'has the following vulnerable packages') { [Console]::Error.WriteLine('Açığı olan paket bulundu.'); exit 1 }
exit $code
