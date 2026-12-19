param([switch]$BackendOnly, [switch]$PortableOnly)

$ErrorActionPreference = "Stop"

# Rust records source paths in panic messages. Replace this PC's folders with neutral names.
# rustc applies the last matching prefix, so the list runs from general to specific.
function Get-PathRemapFlags([string]$Root) {
    $cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE ".cargo" }
    $rustupHome = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { Join-Path $env:USERPROFILE ".rustup" }
    "--remap-path-prefix=$($env:USERPROFILE)=/home"
    "--remap-path-prefix=$rustupHome=/rustup"
    "--remap-path-prefix=$cargoHome=/cargo"
    "--remap-path-prefix=$Root=/local-ai-bridge"
}

# Cargo reads only the first of these sources, so extend whichever one is already in use.
function Get-ExistingRustFlags {
    if ($env:CARGO_ENCODED_RUSTFLAGS) { return $env:CARGO_ENCODED_RUSTFLAGS.Split([char]0x1f) }
    foreach ($flags in @($env:RUSTFLAGS, $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS, $env:CARGO_BUILD_RUSTFLAGS)) {
        if ($flags) { return -split $flags }
    }
}

Push-Location (Join-Path $PSScriptRoot "..")
$previousRustFlags = $env:CARGO_ENCODED_RUSTFLAGS
try {
    if (-not [Environment]::Is64BitProcess -or $env:OS -ne "Windows_NT") {
        throw "Build Local AI Bridge on x64 Windows using 64-bit PowerShell."
    }

    # Keep the packaging environment isolated from running dev services.
    $previousEnvironment = $env:UV_PROJECT_ENVIRONMENT
    $env:UV_PROJECT_ENVIRONMENT = "$PWD\desktop\src-tauri\build\venv"
    try {
        uv sync --locked --no-dev --group package
        if ($LASTEXITCODE) { throw "Failed to sync Python dependencies." }
        $python = "$env:UV_PROJECT_ENVIRONMENT\Scripts\python.exe"
    } finally {
        $env:UV_PROJECT_ENVIRONMENT = $previousEnvironment
    }

    if (-not $BackendOnly) {
        & $python scripts\check_private_paths.py --check-tools
        if ($LASTEXITCODE) { throw "Install 7-Zip before packaging." }
    }

    $root = "$PWD"
    $env:CARGO_ENCODED_RUSTFLAGS = @(Get-ExistingRustFlags) + @(Get-PathRemapFlags $root) -join [char]0x1f

    $output = "desktop\src-tauri\build"
    $options = @(
        "--name", "lab-service", "--onedir", "--noconfirm", "--noupx",
        "--distpath", $output, "--workpath", "$output\work", "--specpath", $output,
        "--copy-metadata", "local-ai-bridge", "--copy-metadata", "mcp",
        "--add-data", "$PWD\backend\src\local_ai_bridge\schema.sql:local_ai_bridge",
        "--collect-data", "certifi",
        "--hidden-import", "uvicorn.lifespan.on", "--hidden-import", "uvicorn.lifespan.off",
        "--hidden-import", "uvicorn.protocols.http.h11_impl",
        "--hidden-import", "win32crypt", "--hidden-import", "pywintypes",
        "--hidden-import", "win32timezone",
        "--log-level", "WARN", "scripts\pack_backend.py"
    )
    & $python -m PyInstaller @options
    if ($LASTEXITCODE) { throw "Failed to freeze service." }
    # The service reads only its version. This file records the checkout path.
    Remove-Item "$output\lab-service\_internal\local_ai_bridge-*.dist-info\direct_url.json"
    & $python scripts\pack_smoke.py "$output\lab-service\lab-service.exe"
    if ($LASTEXITCODE) { throw "Packaged service failed smoke tests." }
    cargo test --release --locked --manifest-path desktop/src-tauri/Cargo.toml -- --include-ignored
    if ($LASTEXITCODE) { throw "Service lifecycle tests failed." }
    $packaged = @("$root\$output\lab-service")
    if ($BackendOnly) {
        & $python scripts\check_private_paths.py @packaged
        if ($LASTEXITCODE) { throw "Packaged service contains private paths." }
        return
    }

    Set-Location desktop
    if (-not (Test-Path -LiteralPath node_modules\.bin\tauri.cmd)) {
        npm.cmd ci
        if ($LASTEXITCODE) { throw "Failed to install desktop dependencies." }
    }
    if ($PortableOnly) {
        npm.cmd run tauri -- build --ci --no-bundle -- --locked
        if ($LASTEXITCODE) { throw "Failed to build desktop." }
    } else {
        npm.cmd run tauri -- build --ci --config src-tauri/installer.json -- --locked
        if ($LASTEXITCODE) { throw "Failed to build installer." }
        $setup = Get-ChildItem src-tauri\target\release\bundle\nsis\*-setup.exe |
            Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if (!$setup) { throw "Installer not found." }
        $artifacts = New-Item -Path ..\dist -ItemType Directory -Force
        Copy-Item -LiteralPath $setup.FullName -Destination $artifacts.FullName
    }
    $portableArgs = @{}
    if ($PortableOnly) { $portableArgs["PortableOnly"] = $true }
    & (Join-Path $PSScriptRoot "portable.ps1") @portableArgs

    $packaged += "$root\desktop\src-tauri\target\release\local-ai-bridge.exe"
    # The desktop executable holds the frontend compressed, so check the files it was built from.
    $packaged += "$root\desktop\dist"
    $version = (Get-Content -Raw src-tauri\tauri.conf.json | ConvertFrom-Json).version
    $packaged += "$root\dist\Local AI Bridge_${version}_x64-portable.exe"
    if (-not $PortableOnly) { $packaged += "$root\dist\Local AI Bridge_${version}_x64-setup.exe" }
    & $python "$root\scripts\check_private_paths.py" @packaged
    if ($LASTEXITCODE) { throw "Packaged files contain private paths." }
} finally {
    $env:CARGO_ENCODED_RUSTFLAGS = $previousRustFlags
    Pop-Location
}
