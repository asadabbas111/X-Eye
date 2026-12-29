param(
    [Parameter(Mandatory=$true)][string]$Backup,
    [Parameter(Mandatory=$true)][string]$Destination
)
$ErrorActionPreference = 'Stop'
$project = Split-Path -Parent $PSScriptRoot
$workspace = $project
$source = (Resolve-Path -LiteralPath $Backup).Path
$target = [IO.Path]::GetFullPath($Destination)
$env:PYTHONPATH = $project
$runtime = Join-Path $project '.venv/Scripts/python.exe'
& $runtime -B -m deploy.local_backup restore $source $target
if ($LASTEXITCODE -ne 0) { throw 'Restore verification failed.' }
