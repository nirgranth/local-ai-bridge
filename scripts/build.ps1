param(
    [switch]$SkipTests,
    [switch]$PortableOnly,
    [switch]$BackendOnly
)

$ErrorActionPreference = "Stop"
Push-Location (Join-Path $PSScriptRoot "..")
try {
    if (-not [Environment]::Is64BitProcess -or $env:OS -ne "Windows_NT") {
        throw "Build Local AI Bridge on x64 Windows using 64-bit PowerShell."
    }

    # Ensure TEMP/TMP live under %LOCALAPPDATA%\Temp so workspace/root checks succeed
    # when PowerShell runs with a redirected AppData temp directory.
    $tempPath = [System.IO.Path]::GetFullPath([System.IO.Path]::GetTempPath())
    $tempParts = $tempPath.TrimEnd('\').Split('\') | ForEach-Object { $_.ToLowerInvariant() }
    $appDataIdx = [Array]::IndexOf($tempParts, "appdata")
    if ($appDataIdx -ge 0 -and (
        $tempParts.Length -lt ($appDataIdx + 3) -or
        $tempParts[$appDataIdx + 1] -ne "local" -or
        $tempParts[$appDataIdx + 2] -ne "temp"
    )) {
        $localBase = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $env:USERPROFILE "AppData\Local" }
        $safeTemp = Join-Path $localBase "Temp"
        New-Item -Path $safeTemp -ItemType Directory -Force | Out-Null
        $env:TEMP = $safeTemp
        $env:TMP = $safeTemp
    }

    foreach ($tool in @("uv")) {
        if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
            throw "Required tool '$tool' is missing. See docs/INSTALLATION.md."
        }
    }
    if (-not $BackendOnly -and -not (Get-Command npm.cmd -ErrorAction SilentlyContinue)) {
        throw "Required tool 'npm.cmd' (Node.js) is missing. See docs/RELEASE.md."
    }

    uv python find 3.14 | Out-Null
    if ($LASTEXITCODE) {
        uv python install 3.14
        if ($LASTEXITCODE) { throw "Failed to install Python 3.14 via uv." }
    }

    uv sync --locked
    if ($LASTEXITCODE) { throw "Failed to sync Python workspace dependencies." }

    if (-not $BackendOnly) {
        npm.cmd ci --prefix desktop
        if ($LASTEXITCODE) { throw "Failed to install desktop npm dependencies." }
    }

    if (-not $SkipTests) {
        uv run --locked ruff check backend scripts
        if ($LASTEXITCODE) { throw "ruff check failed." }
        uv run --locked ruff format --check backend scripts
        if ($LASTEXITCODE) { throw "ruff format --check failed." }
        uv run --locked pytest -v --tb=short -W error
        if ($LASTEXITCODE) { throw "pytest failed." }

        if (-not $BackendOnly) {
            npm.cmd run --prefix desktop build
            if ($LASTEXITCODE) { throw "Desktop TypeScript/Vite build failed." }

            if (-not $env:LAB_TEST_CHROMIUM) {
                $browser = @(
                    "C:\Program Files\Google\Chrome\Application\chrome.exe",
                    "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
                ) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
                if ($browser) { $env:LAB_TEST_CHROMIUM = $browser }
            }
            npm.cmd test --prefix desktop
            if ($LASTEXITCODE) { throw "Desktop Playwright tests failed." }
        }
    }

    $packArgs = @{}
    if ($BackendOnly) { $packArgs["BackendOnly"] = $true }
    if ($PortableOnly) { $packArgs["PortableOnly"] = $true }
    & (Join-Path $PSScriptRoot "pack.ps1") @packArgs
    if ($LASTEXITCODE) { throw "Packaging failed." }

    if (-not $BackendOnly -and (Test-Path -LiteralPath "dist\SHA256SUMS.txt")) {
        Write-Host ""
        Write-Host "Build complete. Artifacts in dist\:"
        Get-Content -LiteralPath "dist\SHA256SUMS.txt"
    }
} finally {
    Pop-Location
}
