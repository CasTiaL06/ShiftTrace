# Birim testleri (platform bağımsız). -Integration: Windows masaüstü gerektiren testler (YALNIZCA izole ortamda, elle).
param([switch]$Integration, [string]$Configuration = 'Release')
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$out = Join-Path $root 'artifacts/test-results'
dotnet test "$root/tests/ShiftTrace.Tests" -c $Configuration --logger "trx;LogFileName=unit.trx" --results-directory $out
if ($LASTEXITCODE) { exit $LASTEXITCODE }
if ($Integration) {
  Write-Warning 'Entegrasyon testleri gerçek Windows masaüstü oturumu gerektirir. Yalnızca izole ortamda çalıştırın (docs/ISOLATED-TESTING.md).'
  dotnet test "$root/tests/ShiftTrace.Tests.WindowsIntegration" -c $Configuration --logger "trx;LogFileName=integration.trx" --results-directory $out
  exit $LASTEXITCODE
}
