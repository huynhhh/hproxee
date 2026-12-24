<#
Builds both installers into .\release:
  hproxee-<version>-x64.msi    full edition (driver, needs administrator), for your own website
  hproxee-<version>-store.msix Microsoft Store edition (no driver, no administrator)

For the Store, copy the three values from Partner Center > your app > Product identity:
  .\installer\build-installers.ps1 -Identity 12345You.hproxee -Publisher 'CN=ABCD-...' -PublisherName 'Your name'
To sign the MSI and its programs with a certificate installed on this PC, add -CertThumbprint.
#>
param(
    [string]$Identity, [string]$Publisher, [string]$PublisherName = 'hproxee',
    [string]$DisplayName = 'hproxee', [string]$CertThumbprint,
    [switch]$MsiOnly
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
Set-Location $root
if ([bool]$Identity -ne [bool]$Publisher) { throw 'Give both -Identity and -Publisher.' }
$cargo = (Get-Command cargo -ErrorAction SilentlyContinue).Source
if (-not $cargo) { $cargo = "$HOME\.cargo\bin\cargo.exe" }
$version = [regex]::Match((Get-Content Cargo.toml -Raw), '(?m)^version = "([\d.]+)"').Groups[1].Value
if ($version -notmatch '^[1-9]\d*\.\d+\.\d+$') { throw 'The Store needs a version like 1.0.0 that does not start with 0.' }
$sdk = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\10.*\x64\makeappx.exe" | Sort-Object FullName | Select-Object -Last 1
if (-not $sdk) { throw 'The Windows SDK is not installed.' }
$sdk = $sdk.DirectoryName
function Invoke-Tool { # Windows PowerShell does not stop when a program fails.
    $exe, $rest = $args
    & $exe @rest | Out-Host
    if ($LASTEXITCODE) { throw "$(Split-Path $exe -Leaf) failed with code $LASTEXITCODE" }
}
function Add-Signature($files) {
    if ($CertThumbprint) {
        Invoke-Tool "$sdk\signtool.exe" sign /sha1 $CertThumbprint /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 @files
    }
}
$work = "$root\target\installer"
Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force "$work\msix\Assets", "$root\release" | Out-Null

# ---- MSI ----
$wix = "$root\target\wix314"
if (-not (Test-Path "$wix\light.exe")) {
    $zip = "$root\target\wix314.zip"
    [Net.ServicePointManager]::SecurityProtocol = 'Tls12'
    $ProgressPreference = 'SilentlyContinue'
    Invoke-WebRequest -UseBasicParsing https://github.com/wixtoolset/wix3/releases/download/wix3141rtm/wix314-binaries.zip -OutFile $zip
    if ((Get-FileHash $zip).Hash -ne '6AC824E1642D6F7277D0ED7EA09411A508F6116BA6FAE0AA5F2C7DAA2FF43D31') { throw 'The WiX download is damaged.' }
    Expand-Archive $zip $wix -Force
}
Invoke-Tool powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$root\build.ps1"
Add-Signature "$root\dist\hproxee.exe", "$root\dist\hproxee-cli.exe", "$root\dist\WinDivert.dll"
$msi = "$root\release\hproxee-$version-x64.msi"
Invoke-Tool "$wix\candle.exe" -nologo -arch x64 "-dVersion=$version" "-dManufacturer=$PublisherName" "-dRoot=$root" -ext WixUtilExtension -ext WixUIExtension -out "$work\hproxee.wixobj" "$PSScriptRoot\hproxee.wxs"
Invoke-Tool "$wix\light.exe" -nologo -spdb '-cultures:en-us' -ext WixUtilExtension -ext WixUIExtension -out $msi "$work\hproxee.wixobj"
Add-Signature $msi
if ($MsiOnly) { Get-Item $msi; return }

# ---- MSIX ----
$paths = "['--remap-path-prefix=$HOME=home', '--remap-path-prefix=$root=hproxee']" # as in build.ps1
Invoke-Tool $cargo build --release --bin hproxee --features store --target-dir "$root\target\store" --config "target.x86_64-pc-windows-msvc.rustflags=$paths"
$test = if ($Identity) { '' } else { '-TEST'; $Identity = 'hproxee.test'; $Publisher = 'CN=hproxee-test' }
Copy-Item "$root\target\store\release\hproxee.exe", "$root\dist\THIRD-PARTY-LICENSES.txt" "$work\msix"
Copy-Item "$root\assets\msix\*" "$work\msix\Assets"
$xml = Get-Content "$PSScriptRoot\AppxManifest.xml" -Raw -Encoding UTF8
$values = @{ IDENTITY = $Identity; PUBLISHER = $Publisher; PUBLISHERNAME = $PublisherName; DISPLAYNAME = $DisplayName; VERSION = $version }
foreach ($k in $values.Keys) { $xml = $xml.Replace("{$k}", [Security.SecurityElement]::Escape($values[$k])) }
[IO.File]::WriteAllText("$work\msix\AppxManifest.xml", $xml)
Invoke-Tool "$sdk\makepri.exe" createconfig /cf "$work\pri.xml" /dq en-US /o
# By default the 200% icons go into a separate resource package, which we do not ship.
$pri = [xml](Get-Content "$work\pri.xml")
$split = $pri.resources.SelectSingleNode('packaging')
if ($split) { [void]$pri.resources.RemoveChild($split) }
$pri.Save("$work\pri.xml")
Invoke-Tool "$sdk\makepri.exe" new /pr "$work\msix" /cf "$work\pri.xml" /mn "$work\msix\AppxManifest.xml" /of "$work\msix\resources.pri" /o
$msix = "$root\release\hproxee-$version-store$test.msix"
Invoke-Tool "$sdk\makeappx.exe" pack /d "$work\msix" /p $msix /o

Write-Host "`nDone:"
Get-ChildItem $msi, $msix | ForEach-Object { '{0}  {1:n1} MB' -f $_.FullName, ($_.Length / 1MB) }
if ($test) { Write-Host 'The MSIX is only for testing: the Store accepts it after you rebuild with -Identity and -Publisher.' -ForegroundColor Yellow }
if (-not $CertThumbprint) { Write-Host 'The MSI is not signed: Windows SmartScreen will warn people who download it.' -ForegroundColor Yellow }
