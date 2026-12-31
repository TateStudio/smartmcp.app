# SmartMCP Bridge 1-command installer for Windows PowerShell (5.1 and 7+).
# Usage:
#   irm https://smartmcp.app/install.ps1 | iex
# Optional environment variables:
#   $env:SMARTMCP_BRIDGE_VERSION  Pin a release tag (e.g. v1.0.0); default: latest
#   $env:SMARTMCP_INSTALL_DIR     Target install directory; default: %LOCALAPPDATA%\SmartMCP\bin

& {
  Set-StrictMode -Version Latest
  $ErrorActionPreference = "Stop"

  try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  } catch {
    Write-Verbose "Using platform default TLS negotiation."
  }

  $Repo = "TateStudio/smartmcp.app"
  $BinaryName = "smartmcp-bridge.exe"
  $ArchiveName = "smartmcp-bridge-windows-x64.zip"

  if (-not [Environment]::Is64BitOperatingSystem) {
    throw "[SmartMCP] Unsupported 32-bit Windows architecture. SmartMCP Bridge requires 64-bit Windows (x64)."
  }

  $Arch = if ($env:PROCESSOR_ARCHITECTURE) { $env:PROCESSOR_ARCHITECTURE.ToUpperInvariant() } else { "AMD64" }
  if ($Arch -ne "AMD64" -and $Arch -ne "X64" -and $Arch -ne "ARM64") {
    throw "[SmartMCP] Unsupported Windows architecture '$Arch'. Supported: x64 (AMD64) and ARM64."
  }

  $RawVersion = if ($env:SMARTMCP_BRIDGE_VERSION) { $env:SMARTMCP_BRIDGE_VERSION.Trim() } else { "latest" }
  if ([string]::IsNullOrWhiteSpace($RawVersion) -or $RawVersion -eq "latest") {
    $BaseUrl = "https://github.com/$Repo/releases/latest/download"
    $DisplayVersion = "latest"
  } else {
    if ($RawVersion -notmatch '^[vV]?\d+\.\d+\.\d+([.-][0-9A-Za-z._-]+)?$' -or $RawVersion.Contains("..")) {
      throw "[SmartMCP] Invalid SMARTMCP_BRIDGE_VERSION '$RawVersion'. Expected semantic version such as v1.0.0."
    }
    $Tag = if ($RawVersion.StartsWith("v") -or $RawVersion.StartsWith("V")) { "v" + $RawVersion.Substring(1) } else { "v$RawVersion" }
    $BaseUrl = "https://github.com/$Repo/releases/download/$Tag"
    $DisplayVersion = $Tag
  }

  $InstallDir = if ($env:SMARTMCP_INSTALL_DIR -and -not [string]::IsNullOrWhiteSpace($env:SMARTMCP_INSTALL_DIR)) {
    $env:SMARTMCP_INSTALL_DIR.Trim()
  } else {
    if (-not $env:LOCALAPPDATA) {
      throw "[SmartMCP] LOCALAPPDATA is not set; specify SMARTMCP_INSTALL_DIR explicitly."
    }
    Join-Path $env:LOCALAPPDATA "SmartMCP\bin"
  }

  $TempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("smartmcp-bridge-" + [Guid]::NewGuid().ToString("N"))
  $StagedBin = $null
  New-Item -ItemType Directory -Force -Path $TempRoot | Out-Null

  try {
    $ArchivePath = Join-Path $TempRoot $ArchiveName
    $SumsPath = Join-Path $TempRoot "SHA256SUMS.txt"
    $ExtractDir = Join-Path $TempRoot "extract"

    Write-Host "[SmartMCP] Downloading $ArchiveName ($DisplayVersion)..."
    Invoke-WebRequest -Uri "$BaseUrl/$ArchiveName" -OutFile $ArchivePath -UseBasicParsing -TimeoutSec 120

    Write-Host "[SmartMCP] Downloading SHA256SUMS.txt for integrity verification..."
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath -UseBasicParsing -TimeoutSec 60

    $ExpectedHash = $null
    $EscapedArchive = [Regex]::Escape($ArchiveName)
    foreach ($Line in (Get-Content -Path $SumsPath)) {
      if ($Line -match "^\s*([0-9a-fA-F]{64})\s+\*?$EscapedArchive\s*$") {
        $ExpectedHash = $Matches[1].ToLowerInvariant()
        break
      }
    }

    if (-not $ExpectedHash) {
      throw "[SmartMCP] Refusing to extract: no valid SHA-256 entry for '$ArchiveName' in SHA256SUMS.txt."
    }

    $ActualHash = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualHash -ne $ExpectedHash) {
      throw "[SmartMCP] SHA-256 checksum mismatch for $ArchiveName (expected $ExpectedHash, got $ActualHash)."
    }
    Write-Host "[SmartMCP] SHA-256 verified ($ActualHash)."

    New-Item -ItemType Directory -Force -Path $ExtractDir | Out-Null
    Expand-Archive -Path $ArchivePath -DestinationPath $ExtractDir -Force

    $ExtractedBin = Join-Path $ExtractDir $BinaryName
    if (-not (Test-Path -LiteralPath $ExtractedBin -PathType Leaf)) {
      throw "[SmartMCP] Downloaded archive did not contain expected binary '$BinaryName'."
    }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $TargetBin = Join-Path $InstallDir $BinaryName
    $StagedBin = Join-Path $InstallDir (".smartmcp-bridge-" + [Guid]::NewGuid().ToString("N") + ".tmp")
    Copy-Item -LiteralPath $ExtractedBin -Destination $StagedBin -Force
    Move-Item -LiteralPath $StagedBin -Destination $TargetBin -Force
    $StagedBin = $null

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $Segments = @()
    if ($UserPath) {
      $Segments = @($UserPath -split ";" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    }
    $NormalizedTarget = $InstallDir.TrimEnd("\")
    $AlreadyOnUserPath = $false
    foreach ($Seg in $Segments) {
      if ($Seg.TrimEnd("\").Equals($NormalizedTarget, [StringComparison]::OrdinalIgnoreCase)) {
        $AlreadyOnUserPath = $true
        break
      }
    }
    if (-not $AlreadyOnUserPath) {
      $NextPath = (($Segments + $InstallDir) -join ";")
      [Environment]::SetEnvironmentVariable("Path", $NextPath, "User")
      Write-Host "[SmartMCP] Added $InstallDir to user PATH."
    }

    $SessionSegments = @($env:Path -split ";" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $AlreadyOnSessionPath = $false
    foreach ($Seg in $SessionSegments) {
      if ($Seg.TrimEnd("\").Equals($NormalizedTarget, [StringComparison]::OrdinalIgnoreCase)) {
        $AlreadyOnSessionPath = $true
        break
      }
    }
    if (-not $AlreadyOnSessionPath) {
      $env:Path = "$InstallDir;$env:Path"
    }

    $InstalledVersion = try {
      (& $TargetBin --version 2>$null | Select-Object -First 1)
    } catch {
      $BinaryName
    }
    if ([string]::IsNullOrWhiteSpace($InstalledVersion)) {
      $InstalledVersion = $BinaryName
    }
    Write-Host "[SmartMCP] Installed $InstalledVersion -> $TargetBin"
    Write-Host ""
    Write-Host "Next steps:"
    Write-Host "  1. Sign in to SmartMCP Cloud:"
    Write-Host "       smartmcp-bridge login"
    Write-Host "  2. Connect a loopback-only OAuth provider (for example Canva):"
    Write-Host "       smartmcp-bridge connect-oauth --server-id <server-uuid>"
    Write-Host "  3. Bridge any local stdio MCP server (npx, uvx, Python, Node):"
    Write-Host "       smartmcp-bridge proxy --server-id <server-uuid> -- <command> [args...]"
  } finally {
    if ($StagedBin -and (Test-Path -LiteralPath $StagedBin)) {
      Remove-Item -LiteralPath $StagedBin -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $TempRoot) {
      Remove-Item -LiteralPath $TempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
  }
}
