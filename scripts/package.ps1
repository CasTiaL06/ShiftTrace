# DEVELOPMENT TEST ONLY paketleri üretir (framework-dependent, win-x64). Nihai ShiftTrace Setup/Portable DEĞİLDİR.
param([string]$Configuration = 'Release', [switch]$NoAppHost)  # -NoAppHost: yerel .exe üretmez (DLL tabanlı test dağıtımı); yalnızca doğrulama başarısız olursa yedek yol
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$art = Join-Path $root 'artifacts/packages'
Remove-Item $art -Recurse -Force -ErrorAction SilentlyContinue
foreach ($tool in 'ShiftTrace.Simulator', 'ShiftTrace.EventProbe') {
  $dir = Join-Path $art "$tool-portable-DEVELOPMENT-TEST-ONLY"
  $extra = if ($NoAppHost) { @('-p:UseAppHost=false') } else { @() }
  dotnet publish "$root/tools/$tool" -c $Configuration -r win-x64 --self-contained false -o $dir @extra
  if ($LASTEXITCODE) { exit $LASTEXITCODE }
  Set-Content (Join-Path $dir 'DEVELOPMENT-TEST-ONLY.txt') "DEVELOPMENT TEST ONLY`nBu araç yalnızca izole bir Windows ortamında (Steam/anti-cheat YOK) kullanılmak içindir.`nGerçek oyunlarla kullanmayın. Anti-cheat uyumluluğu hakkında HİÇBİR iddia taşımaz.`n(-NoAppHost paketinde .exe yoktur: dotnet ShiftTrace.<Araç>.dll ile çalıştırın.)"
  Compress-Archive -Path "$dir/*" -DestinationPath "$dir.zip" -Force
}
dotnet run --project "$root/tools/ShiftTrace.SecurityAudit" -c $Configuration -- hash --dir $art --out (Join-Path $art 'SHA256SUMS.txt')
exit $LASTEXITCODE
