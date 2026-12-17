# Güvenlik denetimi. Başarı yalnızca TÜM denetimler yürütülüp temiz çıkarsa üretilir (0 = PASS, 1 = FAIL, 2 = INCOMPLETE).
# -ExpectNoNative: DLL tabanlı (UseAppHost=false) paket beklenir; .exe/yerel dosya ve self-contained model FAIL olur (apphost şablonu aranmaz).
param([string[]]$BinDirs = @(), [string]$Configuration = 'Release', [switch]$ExpectNoNative)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$out = Join-Path $root 'artifacts/audit'; New-Item -ItemType Directory -Force $out | Out-Null
[string[]]$args2 = @('audit', '--root', $root, '--policy', "$root/security/audit-policy.json", '--out', $out)
foreach ($b in $BinDirs) { $args2 += @('--bin', $b) }

if ($ExpectNoNative) { $args2 += '--expect-no-native' }
else {
  # Yayınlanan .exe dosyaları SDK'nın apphost ŞABLONLARIYLA yapısal olarak karşılaştırılır (ad/yan dll tek başına yetmez).
  # Şablon bulunamazsa yerel .exe dosyaları doğrulanamaz ve denetim BAŞARISIZ olur; sessizce atlanmaz.
  $templates = New-Object System.Collections.Generic.List[string]
  $roots = @()
  $dotnetCmd = Get-Command dotnet -ErrorAction SilentlyContinue
  if ($dotnetCmd) { $roots += (Split-Path $dotnetCmd.Source -Parent) }
  if ($env:DOTNET_ROOT) { $roots += $env:DOTNET_ROOT }
  foreach ($r in ($roots | Select-Object -Unique)) {
    foreach ($pat in @('packs/Microsoft.NETCore.App.Host.win-x64/*/runtimes/win-x64/native/apphost.exe', 'sdk/*/AppHostTemplate/apphost.exe')) {
      Get-ChildItem -Path (Join-Path $r $pat) -ErrorAction SilentlyContinue | ForEach-Object { $templates.Add($_.FullName) }
    }
  }
  $nugetRoot = if ($env:NUGET_PACKAGES) { $env:NUGET_PACKAGES } else { Join-Path $HOME '.nuget/packages' }
  Get-ChildItem -Path (Join-Path $nugetRoot 'microsoft.netcore.app.host.win-x64/*/runtimes/win-x64/native/apphost.exe') -ErrorAction SilentlyContinue | ForEach-Object { $templates.Add($_.FullName) }
  foreach ($t in ($templates | Select-Object -Unique)) { $args2 += @('--apphost-template', $t) }
  Write-Host "apphost şablon adayı sayısı: $(($templates | Select-Object -Unique).Count)"
}
[string[]]$runArgs = @('run', '--project', (Join-Path $root 'tools/ShiftTrace.SecurityAudit'), '-c', $Configuration, '--no-launch-profile', '--') + $args2
Write-Host "dotnet $($runArgs -join ' ')"
& dotnet @runArgs
$code = $LASTEXITCODE

# Doğrudan + geçişli bağımlılık listesi ve güvenlik açığı kontrolü (ağ gerekir; yürütülemezse INCOMPLETE)
dotnet list "$root/ShiftTrace.sln" package --include-transitive 2>&1 | Tee-Object (Join-Path $out 'dependencies-transitive.txt') | Out-Null
if ($LASTEXITCODE) { [Console]::Error.WriteLine('dotnet list package çalışmadı: bağımlılık denetimi TAMAMLANAMADI.'); exit 2 }
$vuln = dotnet list "$root/ShiftTrace.sln" package --include-transitive --vulnerable 2>&1 | Tee-Object (Join-Path $out 'vulnerable.txt')
if ($LASTEXITCODE) { [Console]::Error.WriteLine('Güvenlik açığı sorgusu çalışmadı: denetim TAMAMLANAMADI.'); exit 2 }
if ($vuln -match 'has the following vulnerable packages') { [Console]::Error.WriteLine('Açığı olan paket bulundu.'); exit 1 }
exit $code
