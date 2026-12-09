$ErrorActionPreference = "Stop"
$project = Split-Path -Parent $MyInvocation.MyCommand.Path
$venvPython = Join-Path $project ".venv/Scripts/python.exe"
$python = if (Test-Path -LiteralPath $venvPython -PathType Leaf) { $venvPython } else { "python" }
$destination = Join-Path $project ("instance/backups/scanner-" + (Get-Date -Format "yyyyMMdd-HHmmss") + ".sqlite")
New-Item -ItemType Directory -Force (Split-Path $destination) | Out-Null
Set-Location $project
& $python -c "import sqlite3,sys; source=sqlite3.connect('instance/scanner.db'); target=sqlite3.connect(sys.argv[1]); source.backup(target); target.close(); source.close()" $destination
if ($LASTEXITCODE -ne 0) { throw "NetGuard database backup failed." }
Write-Output "Backup written to $destination"
