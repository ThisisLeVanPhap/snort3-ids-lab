param()
$ErrorActionPreference = 'Stop'
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$ProjectPython = Join-Path $ProjectRoot '.venv-dashboard\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $ProjectPython)) { $ProjectPython = (Get-Command python -ErrorAction Stop).Source }
$env:PYTHONIOENCODING = 'utf-8'
& $ProjectPython (Join-Path $PSScriptRoot 'launcher.py') preflight
exit $LASTEXITCODE
