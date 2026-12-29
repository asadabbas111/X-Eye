param([string]$Python = 'py', [switch]$Dev)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$launcherArgs = if ($Python -eq 'py') { @('-3.12') } else { @() }
& $Python @launcherArgs -c "import sys; assert sys.version_info[:2] == (3,12), 'Use Python 3.12'"
if ($LASTEXITCODE -ne 0) { throw 'Install Python 3.12 and retry, or pass -Python with its executable path.' }
if (!(Test-Path -LiteralPath '.venv\Scripts\python.exe')) {
    & $Python @launcherArgs -m venv .venv
    if ($LASTEXITCODE -ne 0) { throw 'Virtual environment creation failed.' }
}
$runtime = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
& $runtime -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) { throw 'pip update failed.' }
& $runtime -m pip install -c constraints-windows-py312.txt -r requirements-runtime.txt
if ($LASTEXITCODE -ne 0) { throw 'Dependency installation failed. Read the pip error above.' }
if ($Dev) {
    & $runtime -m pip install -c constraints-windows-py312.txt -r requirements-dev.txt
    if ($LASTEXITCODE -ne 0) { throw 'Test dependency installation failed.' }
}
& $runtime -m xeye_ai verify-models
if ($LASTEXITCODE -ne 0) { throw 'Model integrity validation failed.' }
Write-Output 'Setup complete. Run .\Start-XEye.ps1 and open http://127.0.0.1:8000/ .'
Write-Output 'For .dd disk-image analysis use the Linux/Docker setup in INSTALL_GUIDE.txt.'
