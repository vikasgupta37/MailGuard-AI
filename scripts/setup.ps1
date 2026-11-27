[CmdletBinding()]
param([string]$Python)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot)
if (!(Test-Path .venv/Scripts/python.exe)) {
    if ($Python) { & $Python -m venv .venv }
    else { py -3.13 -m venv .venv }
    if ($LASTEXITCODE) { throw 'Provide Python 3.12 or 3.13 using -Python.' }
}
& ./.venv/Scripts/python.exe -m pip install -r requirements.txt
if ($LASTEXITCODE) { throw 'Python package installation failed.' }
npm.cmd ci --prefix frontend
if ($LASTEXITCODE) { throw 'Frontend installation failed.' }
if (!(Test-Path .env)) { Copy-Item .env.example .env }
& ./.venv/Scripts/python.exe scripts/verify_environment.py
