$ErrorActionPreference = "Stop"
$project = Split-Path -Parent $MyInvocation.MyCommand.Path
$python = "C:/Users/2612n/AppData/Local/Programs/Python/Python315/python.exe"
$destination = Join-Path $project ("instance/backups/scanner-" + (Get-Date -Format "yyyyMMdd-HHmmss") + ".sqlite")
New-Item -ItemType Directory -Force (Split-Path $destination) | Out-Null
Set-Location $project
& $python -c "import sqlite3,sys; source=sqlite3.connect('instance/scanner.db'); target=sqlite3.connect(sys.argv[1]); source.backup(target); target.close(); source.close()" $destination
Write-Output "Backup written to $destination"
