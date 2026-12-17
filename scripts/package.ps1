# DEVELOPMENT TEST ONLY paketleri üretir: VARSAYILAN = DLL tabanlı, framework-dependent (UseAppHost=false), win-x64.
# Nihai ShiftTrace Setup/Portable DEĞİLDİR. -WithAppHost yalnızca ileride nihai dağıtımın yeniden değerlendirilmesi içindir.
# NOT (FAZ 01A.3.1): native komutlara argüman geçirirken HER ZAMAN açık [string[]] dizisi kullanın. Tek elemanlı bir "if" ifadesinin
# sonucu diziye değil string'e dönüşür ve "@degisken" ile splat edildiğinde karakterler ayrı argüman olur (MSB1001: Switch: -).
param([string]$Configuration = 'Release', [switch]$NoAppHost, [switch]$WithAppHost)
$ErrorActionPreference = 'Stop'
$useAppHost = $WithAppHost.IsPresent -and -not $NoAppHost.IsPresent
$root = Split-Path $PSScriptRoot -Parent
$art = Join-Path $root 'artifacts/packages'
Remove-Item $art -Recurse -Force -ErrorAction SilentlyContinue
foreach ($tool in 'ShiftTrace.Simulator', 'ShiftTrace.EventProbe') {
  $dir = Join-Path $art "$tool-portable-DEVELOPMENT-TEST-ONLY"
  [string[]]$publishArgs = @('publish', (Join-Path $root "tools/$tool"), '-c', $Configuration, '-r', 'win-x64', '--self-contained', 'false', '-o', $dir)
  if (-not $useAppHost) { $publishArgs += '-p:UseAppHost=false' }
  Write-Host "dotnet $($publishArgs -join ' ')"
  & dotnet @publishArgs
  if ($LASTEXITCODE) { [Console]::Error.WriteLine("dotnet publish başarısız (çıkış kodu $LASTEXITCODE): dotnet $($publishArgs -join ' ')"); exit $LASTEXITCODE }
  if (-not $useAppHost) {
    # Hızlı yerel kontrol (asıl denetim: audit.ps1 -ExpectNoNative): DLL tabanlı pakette .exe ve eksik runtimeconfig olmamalı.
    $exes = Get-ChildItem $dir -Filter *.exe -Recurse -ErrorAction SilentlyContinue
    if ($exes) { [Console]::Error.WriteLine("DLL tabanlı pakette .exe bulundu: $($exes.FullName -join ', ')"); exit 1 }
    if (-not (Test-Path (Join-Path $dir "$tool.runtimeconfig.json"))) { [Console]::Error.WriteLine("$tool.runtimeconfig.json yok"); exit 1 }
  }
  $run = if ($useAppHost) { "$tool.exe" } else { "dotnet $tool.dll" }
  $note = @(
    'DEVELOPMENT TEST ONLY',
    'Bu araç yalnızca izole bir Windows ortamında (Steam/anti-cheat YOK) kullanılmak içindir.',
    'Gerçek oyunlarla kullanmayın. Anti-cheat uyumluluğu hakkında HİÇBİR iddia taşımaz.',
    "Çalıştırma: $run   (.NET 10 Desktop Runtime gerekir; framework-dependent paket)."
  )
  Set-Content -Path (Join-Path $dir 'DEVELOPMENT-TEST-ONLY.txt') -Value $note -Encoding UTF8
  Compress-Archive -Path "$dir/*" -DestinationPath "$dir.zip" -Force
}
[string[]]$hashArgs = @('run', '--project', (Join-Path $root 'tools/ShiftTrace.SecurityAudit'), '-c', $Configuration, '--', 'hash', '--dir', $art, '--out', (Join-Path $art 'SHA256SUMS.txt'))
Write-Host "dotnet $($hashArgs -join ' ')"
& dotnet @hashArgs
exit $LASTEXITCODE
