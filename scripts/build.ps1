param([string]$Configuration = 'Release')
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
dotnet restore "$root/ShiftTrace.sln"; if ($LASTEXITCODE) { exit $LASTEXITCODE }
dotnet build "$root/ShiftTrace.sln" -c $Configuration --no-restore; exit $LASTEXITCODE
