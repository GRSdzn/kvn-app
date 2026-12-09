[CmdletBinding()]
param(
    [string]$Tag
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
[xml]$project = Get-Content -Raw -LiteralPath (Join-Path $root 'src/Kvn.Windows/Kvn.Windows.csproj')
$version = [string]$project.Project.PropertyGroup.Version
if ($version -notmatch '^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$') { throw 'Укажите стабильную версию в Kvn.Windows.csproj.' }
if ($Tag -and $Tag -ne "v$version") { throw "Тег $Tag не совпадает с версией проекта v$version." }

$folder = 'release-' + $version.Replace('.', '_') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
$app = & (Join-Path $PSScriptRoot 'prepare-windows.ps1') -OutputFolder $folder | Select-Object -Last 1
$files = Split-Path -LiteralPath $app
$pdb = Join-Path $files 'Kvn.Windows.pdb'
if (Test-Path -LiteralPath $pdb) { Remove-Item -LiteralPath $pdb }

$directory = Join-Path $root ('.local/releases/v' + $version)
New-Item -ItemType Directory -Force -Path $directory | Out-Null
$archive = Join-Path $directory 'KVN-win-x64.zip'
$temporary = $archive + '.' + [Guid]::NewGuid().ToString('N')
Add-Type -AssemblyName System.IO.Compression.FileSystem
try {
    [IO.Compression.ZipFile]::CreateFromDirectory($files, $temporary, [IO.Compression.CompressionLevel]::Optimal, $false)
    Move-Item -LiteralPath $temporary -Destination $archive -Force
} finally {
    if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary }
}
$digest = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
"$digest  KVN-win-x64.zip" | Set-Content -LiteralPath ($archive + '.sha256') -Encoding ascii
Write-Output $archive
