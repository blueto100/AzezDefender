# AzezDefender Zero-Admin Windows Installer
# Usage:
#   irm https://defender.azezify.com/install.ps1 | iex
#   irm https://github.com/blueto100/AzezDefender/releases/latest/download/install.ps1 | iex

$ErrorActionPreference = "Stop"

$Repo = "blueto100/AzezDefender"
$ZipName = "AzezDefender-x86_64-pc-windows-msvc.zip"
$BaseUrl = "https://github.com/$Repo/releases/latest/download"
$InstallRoot = Join-Path $env:LOCALAPPDATA "AzezDefender"
$BinDir = Join-Path $InstallRoot "bin"
$TempDir = Join-Path $env:TEMP ("azez-install-" + [guid]::NewGuid().ToString("N").Substring(0, 8))

Write-Host "[azz] Installing AzezDefender (zero-Admin, user-scoped)..." -ForegroundColor Cyan

New-Item -ItemType Directory -Force -Path $TempDir | Out-Null
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null

try {
    $ZipPath = Join-Path $TempDir $ZipName
    $SumsPath = Join-Path $TempDir "SHA256SUMS.txt"

    Write-Host "[azz] Downloading $ZipName and SHA256SUMS.txt..."
    Invoke-WebRequest -Uri "$BaseUrl/$ZipName" -OutFile $ZipPath -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath -UseBasicParsing

    # Cryptographically verify SHA-256 BEFORE extracting anything
    $ExpectedLine = Get-Content $SumsPath | Where-Object { $_ -match [regex]::Escape($ZipName) } | Select-Object -First 1
    if (-not $ExpectedLine) {
        throw "SHA256SUMS.txt does not contain an entry for $ZipName. Aborting installation."
    }
    $ExpectedHash = ($ExpectedLine.Trim() -split "\s+")[0].ToUpperInvariant()
    $ActualHash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToUpperInvariant()

    if ($ActualHash -ne $ExpectedHash) {
        throw "SHA-256 checksum mismatch! Expected $ExpectedHash, got $ActualHash. Aborting."
    }
    Write-Host "[azz] SHA-256 verified: $ActualHash" -ForegroundColor Green

    $ExtractDir = Join-Path $TempDir "extracted"
    Expand-Archive -Path $ZipPath -DestinationPath $ExtractDir -Force

    foreach ($file in @("azz.exe", "azez-ui.exe", "azez_shellext.dll", "AppxManifest.xml", "logo.png")) {
        $src = Join-Path $ExtractDir $file
        if (Test-Path $src) {
            $dst = Join-Path $BinDir $file
            Copy-Item -Path $src -Destination $dst -Force
            # Remove Mark-of-the-Web ONLY after SHA-256 verification succeeded
            Unblock-File -Path $dst -ErrorAction SilentlyContinue
        }
    }

    # Ensure both `azz.exe` and `azez.exe` are available
    $AzzExe = Join-Path $BinDir "azz.exe"
    $AzezExe = Join-Path $BinDir "azez.exe"
    if (Test-Path $AzzExe) {
        Copy-Item -Path $AzzExe -Destination $AzezExe -Force
        Unblock-File -Path $AzezExe -ErrorAction SilentlyContinue
    }

    # Copy built-in profiles if present
    $ProfilesSrc = Join-Path $ExtractDir "profiles"
    if (Test-Path $ProfilesSrc) {
        $ProfilesDst = Join-Path $InstallRoot "profiles"
        New-Item -ItemType Directory -Force -Path $ProfilesDst | Out-Null
        Copy-Item -Path (Join-Path $ProfilesSrc "*.toml") -Destination $ProfilesDst -Force
    }

    # Idempotently add BinDir to HKCU\Environment\Path (zero Admin UAC)
    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $UserPath) { $UserPath = "" }
    $Segments = $UserPath -split ";" | Where-Object { $_ -ne "" }
    $NormalizedBin = $BinDir.TrimEnd("\")
    $Exists = $Segments | Where-Object { $_.TrimEnd("\") -ieq $NormalizedBin }

    if (-not $Exists) {
        $NewUserPath = if ($UserPath.Trim() -eq "") { $NormalizedBin } else { "$UserPath;$NormalizedBin" }
        [Environment]::SetEnvironmentVariable("Path", $NewUserPath, "User")
        Write-Host "[azz] Added $NormalizedBin to user PATH." -ForegroundColor Green
    }

    # Update current PowerShell session PATH immediately
    if (($env:PATH -split ";") -notcontains $NormalizedBin) {
        $env:PATH = "$NormalizedBin;$env:PATH"
    }

    # Register Windows Explorer right-click menu & Start Menu silently
    if (Test-Path $AzzExe) {
        & $AzzExe init --quiet
    }

    Write-Host ""
    Write-Host "[azz] Installed successfully to $BinDir" -ForegroundColor Green
    Write-Host "      Try: azz --version --verbose"
    Write-Host "      Try: azz ui"
    Write-Host "      Try: azz test"
}
finally {
    if (Test-Path $TempDir) {
        Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
