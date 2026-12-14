$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if (!(Get-Command dotnet -ErrorAction SilentlyContinue) -or !(dotnet --list-sdks | Where-Object { $_ -match '^10\.' })) {
    throw 'Das .NET 10 SDK fehlt. Installation: winget install --id Microsoft.DotNet.SDK.10 --exact'
}

$version = '15.6.2'
$build = Join-Path $PSScriptRoot '.build'
$refs = Join-Path $build "technitium-$version"
$archive = Join-Path $build "DnsServerPortable-$version.tar.gz"
$publish = Join-Path $build 'publish'
$zip = Join-Path $build 'DynamicIPv6App.zip'
$artifacts = Join-Path $PSScriptRoot 'artifacts'
[void](New-Item -ItemType Directory -Force -Path $refs)
if (!(Test-Path -LiteralPath $archive)) {
    $url = "https://download.technitium.com/dns/archive/$version/DnsServerPortable.tar.gz"
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile "$archive.download"
    Move-Item -LiteralPath "$archive.download" -Destination $archive
}
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne '51f2d4ebaf156a85035e820afde5e1d428f1920a37d7f0c65203fb1766917e08') {
    throw "Falsche SHA256-Pruefsumme. Archiv entfernen und erneut bauen: $archive"
}
if (!(Test-Path -LiteralPath (Join-Path $refs 'DnsServerCore.ApplicationCommon.dll'))) {
    tar -xf $archive -C $refs
    if ($LASTEXITCODE -ne 0) { throw 'Entpacken des Technitium-Archivs fehlgeschlagen.' }
}

if (Test-Path -LiteralPath $publish) {
    Remove-Item -LiteralPath $publish -Recurse -Force
}
dotnet publish (Join-Path $PSScriptRoot 'DynamicIPv6App\DynamicIPv6App.csproj') -c Release -o $publish
if ($LASTEXITCODE -ne 0) { throw 'Publish fehlgeschlagen.' }
$files = @(
    (Join-Path $publish 'DynamicIPv6App.dll')
    (Join-Path $publish 'DynamicIPv6App.deps.json')
    (Join-Path $PSScriptRoot 'LICENSE')
)
Compress-Archive -LiteralPath $files -DestinationPath $zip -Force

dotnet run --project (Join-Path $PSScriptRoot 'tests\Integration.csproj') -c Release -- $zip
if ($LASTEXITCODE -ne 0) { throw 'Integrationstests fehlgeschlagen; ZIP nicht freigegeben.' }
[void](New-Item -ItemType Directory -Force -Path $artifacts)
Copy-Item -LiteralPath $zip -Destination $artifacts -Force
Write-Output "Installationspaket: $(Join-Path $artifacts 'DynamicIPv6App.zip')"
