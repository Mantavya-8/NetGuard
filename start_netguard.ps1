$ErrorActionPreference = "Stop"
$project = Split-Path -Parent $MyInvocation.MyCommand.Path
$venvPython = Join-Path $project ".venv/Scripts/python.exe"
$python = if (Test-Path -LiteralPath $venvPython -PathType Leaf) { $venvPython } else { "python" }
Set-Location $project
& $python check_environment.py
if ($LASTEXITCODE -ne 0) { throw "Review requirements.txt and install the declared versions in the project environment." }
& $python run_server.py
exit $LASTEXITCODE
