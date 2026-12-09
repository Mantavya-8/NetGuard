$ErrorActionPreference = "Stop"
$project = Split-Path -Parent $MyInvocation.MyCommand.Path
$venvPython = Join-Path $project ".venv/Scripts/python.exe"
$python = if (Test-Path -LiteralPath $venvPython -PathType Leaf) { $venvPython } else { "python" }
Set-Location $project
& $python -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) { throw "NetGuard dependency installation failed." }
& $python run_server.py
exit $LASTEXITCODE
