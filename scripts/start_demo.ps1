param()
$ErrorActionPreference = 'Stop'
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$ProjectPython = Join-Path $ProjectRoot '.venv-dashboard\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $ProjectPython)) { throw 'Create .venv-dashboard and install requirements-dashboard.lock.txt first.' }
$env:PYTHONIOENCODING = 'utf-8'
& $ProjectPython (Join-Path $PSScriptRoot 'launcher.py') start
exit $LASTEXITCODE
