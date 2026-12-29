param([Parameter(Mandatory=$true)][string]$Destination)
$ErrorActionPreference = 'Stop'
$project = Split-Path -Parent $PSScriptRoot
$workspace = $project
$target = [IO.Path]::GetFullPath($Destination)
$launcher = Join-Path $project 'Start-XEye.ps1'
$runtime = Join-Path $project '.venv/Scripts/python.exe'
$env:PYTHONPATH = $project
$prior = $false
try {
    $prior = (Invoke-RestMethod 'http://127.0.0.1:8000/api/health' -TimeoutSec 3).version -eq '7.0.0'
} catch {}
try {
    & $launcher -Stop
    & $runtime -B -m deploy.local_backup backup (Join-Path $project '.xeye-local') $target
    if ($LASTEXITCODE -ne 0) { throw 'Backup verification failed.' }
} finally {
    if ($prior) { & $launcher }
}
