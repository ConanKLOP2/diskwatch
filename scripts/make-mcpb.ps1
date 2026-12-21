# Builds diskwatch-<version>.mcpb: the bundle Claude Desktop installs with a double click (D130).
# A .mcpb file is a zip with manifest.json at its root and the program under server/. Nothing is
# downloaded and no Node tooling is needed. The bundle carries ITS OWN copy of diskwatch.exe: the
# updater of the window does not touch it, so build a new bundle after every release.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\make-mcpb.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\make-mcpb.ps1 -Exe C:\x\diskwatch.exe -Out C:\x\out
#
# The manifest declares no privacy flag, so the bundle runs with the safe defaults (file names
# reduced to the extension, process names shown). Without administrator rights the server sees the
# disks only; for processes and files turn on the MCP bridge in the window (README).
param(
    [string]$Exe = '',
    [string]$Out = ''
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
if ($Exe -eq '') { $Exe = Join-Path $repo 'target\release\diskwatch.exe' }
if ($Out -eq '') { $Out = Join-Path $repo 'dist' }
if (-not (Test-Path -LiteralPath $Exe -PathType Leaf)) { throw "not found: $Exe (build it with: cargo build --release -p diskwatch)" }

$cargo = Get-Content -LiteralPath (Join-Path $repo 'Cargo.toml') -Raw
if ($cargo -notmatch '(?ms)\[workspace\.package\].*?^version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"') { throw 'no version in Cargo.toml' }
$version = $Matches[1]

$manifest = [ordered]@{
    manifest_version = '0.3'
    name             = 'diskwatch'
    display_name     = 'diskwatch'
    version          = $version
    description      = 'Which processes and files keep each Windows disk busy, read-only, on this computer only.'
    author           = [ordered]@{ name = 'diskwatch'; url = 'https://github.com/ConanKLOP2/diskwatch' }
    repository       = [ordered]@{ type = 'git'; url = 'https://github.com/ConanKLOP2/diskwatch' }
    server           = [ordered]@{
        type        = 'binary'
        entry_point = 'server/diskwatch.exe'
        mcp_config  = [ordered]@{
            command = '${__dirname}/server/diskwatch.exe'
            args    = @('mcp')
            env     = [ordered]@{}
        }
    }
    tools_generated   = $true
    prompts_generated = $true
    compatibility     = [ordered]@{ platforms = @('win32') }
}
$json = $manifest | ConvertTo-Json -Depth 8

New-Item -ItemType Directory -Force -Path $Out | Out-Null
$bundle = Join-Path $Out "diskwatch-$version.mcpb"
if (Test-Path -LiteralPath $bundle) { Remove-Item -LiteralPath $bundle -Force }

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::Open($bundle, [System.IO.Compression.ZipArchiveMode]::Create)
try {
    # forward slashes in the entry names, as the zip format wants (Compress-Archive of Windows
    # PowerShell 5.1 writes backslashes)
    $entry = $zip.CreateEntry('manifest.json', [System.IO.Compression.CompressionLevel]::Optimal)
    $writer = New-Object System.IO.StreamWriter($entry.Open(), (New-Object System.Text.UTF8Encoding($false)))
    try { $writer.Write($json) } finally { $writer.Dispose() }
    [void][System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, (Resolve-Path -LiteralPath $Exe).Path, 'server/diskwatch.exe', [System.IO.Compression.CompressionLevel]::Optimal)
} finally {
    $zip.Dispose()
}
"{0}  ({1:N1} MB)" -f $bundle, ((Get-Item -LiteralPath $bundle).Length / 1MB)
