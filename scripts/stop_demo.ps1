param([switch]$Lab)
$ErrorActionPreference = 'Stop'
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$ProjectPython = Join-Path $ProjectRoot '.venv-dashboard\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $ProjectPython)) { throw 'Project Python environment missing; no process was stopped.' }
$env:PYTHONIOENCODING = 'utf-8'
if ($Lab) { & $ProjectPython (Join-Path $PSScriptRoot 'launcher.py') stop --lab }
else { & $ProjectPython (Join-Path $PSScriptRoot 'launcher.py') stop }
exit $LASTEXITCODE
