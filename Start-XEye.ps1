param(
    [switch]$Stop,
    [switch]$Restart,
    [string]$LocalHome,
    [ValidateRange(1, 65535)][int]$Port = 8000,
    [switch]$EmptyWorkspace
)

$ErrorActionPreference = 'Stop'
$workspace = $PSScriptRoot
$release = $PSScriptRoot
$runtime = Join-Path $release '.venv\Scripts\python.exe'
$env:PYTHONPATH = $release
if (!(Test-Path -LiteralPath $runtime)) {
    throw 'Run .\Setup-XEye.ps1 first to install the local Python environment.'
}
$localHome = if ($LocalHome) { [IO.Path]::GetFullPath($LocalHome) } else { Join-Path $release '.xeye-local' }
$address = "http://127.0.0.1:$Port"
if (!$env:XEYE_ALLOWED_ORIGINS) { $env:XEYE_ALLOWED_ORIGINS = "$address,http://localhost:$Port" }
New-Item -ItemType Directory -Path $localHome -Force | Out-Null
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:XEYE_LOCAL_HOME = $localHome
$env:XEYE_DATA_DIR = Join-Path $localHome 'data'
$vaultWritePath = Join-Path $localHome 'vault-write-dir'
if (Test-Path -LiteralPath $vaultWritePath) {
    $env:XEYE_VAULT_WRITE_DIR = (Get-Content -LiteralPath $vaultWritePath -Raw).Trim()
    if (![IO.Path]::IsPathFullyQualified($env:XEYE_VAULT_WRITE_DIR)) {
        throw 'The vault write directory must be an absolute path.'
    }
}
$env:XEYE_PUBLIC_DIR = Join-Path $localHome 'public'
$existingTrainingInputs = Join-Path $release 'training-inputs'
if (!$env:XEYE_TRAINING_INPUTS -and (Test-Path -LiteralPath $existingTrainingInputs -PathType Container)) {
    $env:XEYE_TRAINING_INPUTS = $existingTrainingInputs
}
if (!$env:XEYE_TESSDATA -and (Test-Path (Join-Path $localHome 'tessdata'))) {
    $env:XEYE_TESSDATA = Join-Path $localHome 'tessdata'
}
$env:XEYE_DEFAULT_TIMEZONE = 'UTC'
$env:XEYE_RESEARCH_LIVE = '0'
$env:OPENBLAS_NUM_THREADS = '1'
$env:OMP_NUM_THREADS = '1'
$env:MKL_NUM_THREADS = '1'
$env:XEYE_AI_THREADS = '1'
$env:XEYE_LOCAL_SEED_CASES = '0'
$env:XEYE_REQUIRE_ENCRYPTION = '1'
Remove-Item Env:XEYE_GRAPH_DSN -ErrorAction SilentlyContinue
$wslSettings = Join-Path $localHome 'wsl-parser.json'
if (Test-Path -LiteralPath $wslSettings) {
    $wslParser = Get-Content -LiteralPath $wslSettings -Raw | ConvertFrom-Json
    $env:XEYE_WSL_DISTRO = $wslParser.distribution
    $env:XEYE_WSL_PYTHON = $wslParser.python
    $env:XEYE_WSL_TSK_ROOT = $wslParser.tools
    $env:XEYE_WSL_PROJECT = $wslParser.project
    if ($wslParser.maxUpload) { $env:XEYE_MAX_UPLOAD = $wslParser.maxUpload.ToString() }
    if ($wslParser.maxRequestBytes) { $env:XEYE_MAX_REQUEST_BYTES = $wslParser.maxRequestBytes.ToString() }
    if ($wslParser.parseTimeout) { $env:XEYE_PARSE_TIMEOUT = $wslParser.parseTimeout.ToString() }
}
Set-Location -LiteralPath $release
$manifestPath = Join-Path $localHome 'processes.json'
if (Test-Path -LiteralPath $manifestPath) {
    $prior = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    foreach ($entry in $prior) {
        $running = Get-Process -Id $entry.pid -ErrorAction SilentlyContinue
        $startTime = if ($running) { $running.StartTime }
        if ($startTime -and $startTime.ToUniversalTime().Ticks.ToString() -eq $entry.started) {
            if ($Stop -or $Restart) {
                Stop-Process -InputObject $running
                $running.WaitForExit(10000) | Out-Null
            } else {
                $ready = Invoke-RestMethod "$address/api/health" -TimeoutSec 3
                if ($ready.version -ne '7.0.0') { throw "Unexpected X-Eye version on port $Port." }
                Write-Output "X-Eye is ready at $address"
Write-Output "Local credentials: $(Join-Path $localHome 'access.json'). Keep this file private."
                return
            }
        }
    }
}
if ($Stop) { return }
$listener = Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue
if ($listener) { throw "Port $Port is already occupied." }
if ($env:XEYE_WSL_PYTHON -and $env:XEYE_WSL_PROJECT) {
    $linuxRelease = & wsl.exe --distribution $env:XEYE_WSL_DISTRO --exec /usr/bin/wslpath -a -u $release
    if ($LASTEXITCODE -ne 0) { throw 'Unable to resolve the project directory in WSL.' }
    & wsl.exe --distribution $env:XEYE_WSL_DISTRO --exec /usr/bin/mkdir -p -- $env:XEYE_WSL_PROJECT
    if ($LASTEXITCODE -ne 0) { throw 'Unable to prepare the WSL parser directory.' }
    & wsl.exe --distribution $env:XEYE_WSL_DISTRO --cd $linuxRelease --exec /usr/bin/cp -R -- xeye $env:XEYE_WSL_PROJECT
    if ($LASTEXITCODE -ne 0) { throw 'Unable to synchronize the WSL parser code.' }
}
$env:XEYE_VAULT_KEY_FILE = Join-Path $localHome 'vault-key'
if (Test-Path -LiteralPath (Join-Path $localHome 'vault-encryption-required')) {
    $env:XEYE_REQUIRE_ENCRYPTION = '1'
}
if (!(Test-Path -LiteralPath $env:XEYE_VAULT_KEY_FILE)) {
    & $runtime -B -c "import os, pathlib, secrets; p = pathlib.Path(os.environ['XEYE_VAULT_KEY_FILE']); p.open('x', encoding='ascii').write(secrets.token_hex(32))"
    if ($LASTEXITCODE -ne 0) { throw 'Vault key creation failed.' }
}
& $runtime -B (Join-Path $release 'deploy\bootstrap_local.py') | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Local workspace initialization failed.' }
Remove-Item Env:XEYE_BOOTSTRAP_PASSWORD -ErrorAction SilentlyContinue
$services = @(
    @{name='web'; arguments=@('-B','-m','uvicorn','xeye.api:app','--host','127.0.0.1','--port',$Port.ToString())},
    @{name='evidence'; arguments=@('-B','-m','xeye','worker')},
    @{name='ai'; arguments=@('-B','-m','xeye_ai','worker')},
    @{name='graph'; arguments=@('-B','-m','xeye_graph','worker')},
    @{name='index'; arguments=@('-B','-m','xeye_research','index','--watch')}
)
$processes = @()
foreach ($service in $services) {
    $started = Start-Process -FilePath $runtime -ArgumentList $service.arguments -WorkingDirectory $release -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $localHome ($service.name + '.stdout.log')) -RedirectStandardError (Join-Path $localHome ($service.name + '.stderr.log'))
    $processes += @{name=$service.name; pid=$started.Id; started=$started.StartTime.ToUniversalTime().Ticks.ToString()}
    ConvertTo-Json -InputObject @($processes) | Set-Content -LiteralPath $manifestPath
    if ($service.name -in @('web', 'ai')) { Start-Sleep -Seconds 3 }
}
$healthy = $false
for ($attempt = 0; $attempt -lt 30; $attempt++) {
    try {
        $result = Invoke-RestMethod "$address/api/health" -TimeoutSec 2
        if ($result.version -eq '7.0.0') { $healthy = $true; break }
    } catch {}
    Start-Sleep -Seconds 1
}
if (-not $healthy) { throw "The web service did not become ready. Read logs in $localHome." }
foreach ($entry in $processes) {
    if (-not (Get-Process -Id $entry.pid -ErrorAction SilentlyContinue)) {
        throw "X-Eye service $($entry.name) exited during startup. Read logs in $localHome."
    }
}
Write-Output "X-Eye is ready at $address"
Write-Output "Local credentials: $(Join-Path $localHome 'access.json'). Keep this file private."

