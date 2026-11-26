$ErrorActionPreference = "Stop"
$project = Split-Path -Parent $MyInvocation.MyCommand.Path
$python = "C:/Users/2612n/AppData/Local/Programs/Python/Python315/python.exe"
Set-Location $project
& $python -m pip install -r requirements.txt
& $python run_server.py
