Set-Location (Split-Path $PSScriptRoot)
$env:MAILGUARD_MODE='offline'
$testDirectory = Join-Path '.local' ('pytest-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force .local | Out-Null
& ./.venv/Scripts/python.exe -m pytest backend/tests -q -p no:cacheprovider --basetemp $testDirectory --junitxml=evaluation/results/tests.xml
if ($LASTEXITCODE) { exit $LASTEXITCODE }
& ./.venv/Scripts/python.exe scripts/evaluate.py
if ($LASTEXITCODE) { exit $LASTEXITCODE }
npm.cmd run build --prefix frontend
exit $LASTEXITCODE
