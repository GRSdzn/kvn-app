[CmdletBinding()]
param(
    [switch]$Launch,
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9_-]*$')]
    [string]$OutputFolder = 'app-vpn'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$work = Join-Path $root '.local'
$archive = Join-Path $work 'xray.zip'
$core = Join-Path $work 'xray'
$output = Join-Path $work $OutputFolder
$release = 'v26.11.9'
$expected = '1262522266337B824F07BEB8E1375786B437683B3890105469088F8E17E0A69D'
$env:DOTNET_CLI_HOME = Join-Path $root '.dotnet-local'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
New-Item -ItemType Directory -Force $work | Out-Null
if (!(Test-Path -LiteralPath $archive)) {
    $download = "$archive.download"
    try {
        Invoke-WebRequest -Uri "https://github.com/XTLS/Xray-core/releases/download/$release/Xray-windows-64.zip" -OutFile $download -TimeoutSec 120
        if ((Get-FileHash -LiteralPath $download -Algorithm SHA256).Hash -ne $expected) {
            throw 'SHA-256 архива Xray не совпадает с опубликованным.'
        }
        Move-Item -LiteralPath $download -Destination $archive
    }
    finally {
        if (Test-Path -LiteralPath $download) { Remove-Item -LiteralPath $download }
    }
}
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $expected) {
    throw 'Локальный архив Xray имеет неожиданную контрольную сумму.'
}

Expand-Archive -LiteralPath $archive -DestinationPath $core -Force
dotnet publish (Join-Path $root 'src/Kvn.Windows/Kvn.Windows.csproj') -c Release --no-self-contained -o $output
if ($LASTEXITCODE -ne 0) { throw 'Сборка KVN завершилась ошибкой.' }
$runtime = Join-Path $output 'xray'
New-Item -ItemType Directory -Force $runtime | Out-Null
foreach ($name in @('xray.exe', 'wintun.dll', 'geosite.dat', 'geoip.dat', 'LICENSE', 'LICENSE-Wintun')) {
    Copy-Item -LiteralPath (Join-Path $core $name) -Destination $runtime -Force
}
$app = Join-Path $output 'Kvn.Windows.exe'
Write-Output $app
if ($Launch) { Start-Process -FilePath $app }
