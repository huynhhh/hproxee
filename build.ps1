# Builds the release version into .\dist, next to the WinDivert driver it needs.
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$cargo = (Get-Command cargo -ErrorAction SilentlyContinue).Source
if (-not $cargo) { $cargo = "$HOME\.cargo\bin\cargo.exe" }
# Compiled code records source paths for error messages: keep this PC's user name out of them.
$paths = "['--remap-path-prefix=$HOME=home', '--remap-path-prefix=$PSScriptRoot=hproxee']"
& $cargo build --release --config "target.x86_64-pc-windows-msvc.rustflags=$paths"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
New-Item -ItemType Directory -Force dist | Out-Null
Copy-Item target\release\hproxee.exe, target\release\hproxee-cli.exe dist -Force
# Windows keeps the driver file locked while it is loaded, so copy only when it changed.
foreach ($f in 'WinDivert.dll', 'WinDivert64.sys') {
    $same = (Test-Path "dist\$f") -and (Get-FileHash "dist\$f").Hash -eq (Get-FileHash "vendor\windivert\$f").Hash
    if (-not $same) { Copy-Item "vendor\windivert\$f" dist -Force }
}
Copy-Item vendor\windivert\LICENSE dist\WinDivert-LICENSE.txt -Force
& "$PSScriptRoot\installer\licenses.ps1" -OutFile "$PSScriptRoot\dist\THIRD-PARTY-LICENSES.txt" -Cargo $cargo
Get-ChildItem dist | Select-Object Name, Length
