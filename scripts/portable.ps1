# Package an already built pair of desktop and service binaries.
param([switch]$PortableOnly)

function Get-Sha256([string]$Path) {
    $stream = [System.IO.File]::OpenRead($Path)
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            return ([System.BitConverter]::ToString($sha.ComputeHash($stream))).Replace("-", "")
        } finally {
            $sha.Dispose()
        }
    } finally {
        $stream.Dispose()
    }
}

$ErrorActionPreference = "Stop"
Push-Location (Join-Path $PSScriptRoot "..")
try {
    $version = (Get-Content -Raw desktop/src-tauri/tauri.conf.json | ConvertFrom-Json).version
    $compiler = Get-ChildItem "desktop/src-tauri/target/.tauri/NSIS-*/makensis.exe" -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1 -ExpandProperty FullName
    if (!$compiler) {
        $compiler = (Get-Command makensis.exe -CommandType Application -ErrorAction SilentlyContinue).Source
    }
    if (!$compiler) { throw "Install NSIS on PATH or run the regular pack.ps1 once to cache it." }
    $dist = New-Item -Path dist -ItemType Directory -Force
    & $compiler /V2 "/DVERSION=$version" scripts\portable.nsi
    if ($LASTEXITCODE) { throw "Failed to package the portable app." }

    $portable = Get-Item -LiteralPath "dist\Local AI Bridge_${version}_x64-portable.exe"
    $names = @($portable.Name)
    if (-not $PortableOnly) {
        $names += "Local AI Bridge_${version}_x64-setup.exe"
    }
    $files = Get-ChildItem -LiteralPath $dist.FullName -File |
        Where-Object { $_.Name -in $names }
    $files | ForEach-Object {
        "$(Get-Sha256 $_.FullName)  $($_.Name)"
    } | Set-Content -LiteralPath (Join-Path $dist.FullName "SHA256SUMS.txt") -Encoding ascii
    [PSCustomObject]@{
        Algorithm = "SHA256"
        Hash = Get-Sha256 $portable.FullName
        Path = $portable.FullName
    }
} finally {
    Pop-Location
}
