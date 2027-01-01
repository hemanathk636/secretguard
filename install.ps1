# SecretGuard 1-Line Universal Installer for Windows PowerShell
# Usage: irm https://raw.githubusercontent.com/hemanathk636/secretguard/main/install.ps1 | iex
#
# Trust Model:
#   - Never silently falls back to an unpinned tag (e.g. v1.0.0) or `cargo install`.
#   - SHA-256 checksums verify download integrity only; cryptographic authenticity
#     (GitHub OIDC SLSA provenance via `gh` AND offline Minisign over SHA256SUMS
#     using a pinned public key) is MANDATORY before extraction.

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$Repo = "hemanathk636/secretguard"
$PinnedMinisignPubkey = "RWR9nJa5GRNW+h85gEWR3JAF0aIYjrHLdirLg71W1gQkUIzylgYdEF3Z"
$InstallDir = if ($env:SECRETGUARD_INSTALL_DIR) { $env:SECRETGUARD_INSTALL_DIR } else { Join-Path $HOME ".secretguard\bin" }
$ExePath = Join-Path $InstallDir "secretguard.exe"
$ReleaseApiUrl = if ($env:SECRETGUARD_RELEASE_API_URL) { $env:SECRETGUARD_RELEASE_API_URL } else { "https://api.github.com/repos/$Repo/releases/latest" }
$ReleaseBaseUrl = if ($env:SECRETGUARD_RELEASE_BASE_URL) { $env:SECRETGUARD_RELEASE_BASE_URL } else { "https://github.com/$Repo/releases/download" }
$ExpectedWorkflow = "$Repo/.github/workflows/release.yml"
$ArchiveName = "secretguard-x86_64-pc-windows-msvc.zip"

Write-Host "🛡️  Installing SecretGuard for Windows..." -ForegroundColor Cyan

# Reject unsupported Windows ARM64 early before constructing a release download URL
$OsArch = try { [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString() } catch { $env:PROCESSOR_ARCHITECTURE }
if ($OsArch -match '^(?i)(Arm64|ARM64)$' -or $env:PROCESSOR_ARCHITECTURE -eq 'ARM64') {
    Write-Error "UNSUPPORTED PLATFORM: Windows ARM64 is not currently published as a prebuilt release binary. Build from source with Cargo or see README prerequisites."
    exit 1
}

# 1. Resolve and validate release tag (fail closed; no silent v1.0.0 fallback)
$Tag = $env:SECRETGUARD_VERSION
if ([string]::IsNullOrWhiteSpace($Tag)) {
    try {
        $Release = Invoke-RestMethod -Uri $ReleaseApiUrl -TimeoutSec 10
        $Tag = $Release.tag_name
    } catch {
        Write-Error "SECURITY ERROR: Failed to resolve latest release tag from GitHub API ($($_.Exception.Message)). Silent version fallback is prohibited. Set `$env:SECRETGUARD_VERSION explicitly or retry."
        exit 1
    }
}

if ([string]::IsNullOrWhiteSpace($Tag) -or ($Tag -cnotmatch '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?\z')) {
    Write-Error "SECURITY ERROR: Missing or invalid release tag format '$Tag'. Aborting."
    exit 1
}

$ZipUrl = "$ReleaseBaseUrl/$Tag/$ArchiveName"
$ShaUrl = "$ZipUrl.sha256"
$SumsUrl = "$ReleaseBaseUrl/$Tag/SHA256SUMS"
$MinisigUrl = "$SumsUrl.minisig"

$WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("sg_install_" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
$TempZip = Join-Path $WorkDir $ArchiveName
$TempSha = Join-Path $WorkDir "$ArchiveName.sha256"
$TempSums = Join-Path $WorkDir "SHA256SUMS"
$TempMinisig = Join-Path $WorkDir "SHA256SUMS.minisig"
$TempExtract = Join-Path $WorkDir "extract"

try {
    Write-Host "📦 Downloading SecretGuard ($Tag)..." -ForegroundColor Gray
    Invoke-WebRequest -Uri $ZipUrl -OutFile $TempZip -UseBasicParsing
    Invoke-WebRequest -Uri $ShaUrl -OutFile $TempSha -UseBasicParsing

    # 2. Strict SHA-256 download integrity verification (NOT proof of authenticity)
    Write-Host "🔒 Verifying SHA-256 download integrity checksum..." -ForegroundColor Gray
    $ShaLines = @(Get-Content -Path $TempSha | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($ShaLines.Count -ne 1 -or ($ShaLines[0].Trim() -notmatch '^([0-9a-fA-F]{64})\s+\*?secretguard-x86_64-pc-windows-msvc\.zip$')) {
        throw "SECURITY INTEGRITY ERROR: Malformed or mismatched .sha256 sidecar for $ArchiveName."
    }
    $ExpectedHash = $Matches[1].ToLower()
    $ActualHash = (Get-FileHash -Path $TempZip -Algorithm SHA256).Hash.ToLower()
    if ($ExpectedHash -ne $ActualHash) {
        throw "SECURITY INTEGRITY ERROR: SHA-256 checksum mismatch! Expected: $ExpectedHash, Computed: $ActualHash"
    }
    Write-Host "✅ Checksum verified: $ActualHash" -ForegroundColor DarkGray

    # 3. Mandatory Dual-Layer Authenticity Verification (Minisign + GitHub OIDC SLSA Provenance)
    #    Both layers are required; missing key config, env overrides, or missing tools fail closed (no downgrade).
    if (-not [string]::IsNullOrWhiteSpace($env:SECRETGUARD_MINISIGN_PUBKEY)) {
        throw "SECURITY ERROR: SECRETGUARD_MINISIGN_PUBKEY environment override is prohibited; installers enforce the pinned production trust root only."
    }
    if ([string]::IsNullOrWhiteSpace($PinnedMinisignPubkey)) {
        throw "SECURITY ERROR: Production Minisign public key is not configured in install.ps1 (`$PinnedMinisignPubkey is empty). Refusing single-layer verification and env overrides; failing closed."
    }
    if (-not (Get-Command minisign -ErrorAction SilentlyContinue)) {
        throw "SECURITY ERROR: 'minisign' CLI is required for mandatory offline signature verification. Failing closed."
    }
    if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
        throw "SECURITY ERROR: GitHub CLI ('gh') is required for mandatory OIDC SLSA provenance verification. Failing closed."
    }

    Write-Host "🔏 Verifying offline Minisign signature on SHA256SUMS against pinned public key..." -ForegroundColor Gray
    Invoke-WebRequest -Uri $SumsUrl -OutFile $TempSums -UseBasicParsing
    Invoke-WebRequest -Uri $MinisigUrl -OutFile $TempMinisig -UseBasicParsing

    & minisign -Vm $TempSums -x $TempMinisig -P $PinnedMinisignPubkey
    if ($LASTEXITCODE -ne 0) {
        throw "SECURITY ERROR: Minisign signature verification failed! Untrusted release. Aborting."
    }

    $MatchedSumLine = @(Get-Content -Path $TempSums | Where-Object { $_ -match '^([0-9a-fA-F]{64})  secretguard-x86_64-pc-windows-msvc\.zip$' })
    if ($MatchedSumLine.Count -ne 1) {
        throw "SECURITY ERROR: Archive entry missing or duplicated in signed SHA256SUMS. Aborting."
    }
    $SignedHash = ($MatchedSumLine[0] -split '\s+')[0].ToLower()
    if ($SignedHash -ne $ActualHash) {
        throw "SECURITY ERROR: Archive hash ($ActualHash) does not match signed SHA256SUMS ($SignedHash). Aborting."
    }
    Write-Host "✅ Minisign cryptographic signature and SHA256SUMS binding verified." -ForegroundColor DarkGray

    Write-Host "🔍 Verifying GitHub build provenance attestation (repo=$Repo, tag=$Tag)..." -ForegroundColor Gray
    & gh attestation verify $TempZip `
        --repo $Repo `
        --signer-workflow $ExpectedWorkflow `
        --source-ref "refs/tags/$Tag" `
        --deny-self-hosted-runners
    if ($LASTEXITCODE -ne 0) {
        throw "SECURITY ERROR: GitHub build provenance attestation verification failed! Untrusted or tampered release. Aborting."
    }
    Write-Host "✅ GitHub build provenance attestation verified." -ForegroundColor DarkGray

    # 4. Extract and install only after both integrity and dual-layer authenticity succeed
    if (-not (Test-Path $InstallDir)) {
        New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    }
    Expand-Archive -Path $TempZip -DestinationPath $TempExtract -Force
    $ExtractedBin = Get-ChildItem -Path $TempExtract -Filter "secretguard.exe" -File | Select-Object -First 1
    if (-not $ExtractedBin) {
        throw "Binary secretguard.exe not found at archive root in verified archive."
    }
    Copy-Item -Path $ExtractedBin.FullName -Destination $ExePath -Force
} catch {
    Write-Error $_.Exception.Message
    exit 1
} finally {
    if (Test-Path $WorkDir) {
        Remove-Item -Path $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if (-not $env:SECRETGUARD_SKIP_PATH_UPDATE) {
    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if ($UserPath -notlike "*$InstallDir*") {
        Write-Host "🔧 Adding $InstallDir to User PATH..." -ForegroundColor Gray
        [Environment]::SetEnvironmentVariable("Path", "$UserPath;$InstallDir", "User")
        $env:PATH = "$env:PATH;$InstallDir"
    }
}

Write-Host "✅ SecretGuard ($Tag) installed successfully!" -ForegroundColor Green
Write-Host "📁 Location: $ExePath" -ForegroundColor DarkGray
