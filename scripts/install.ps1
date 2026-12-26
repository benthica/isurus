<#
.SYNOPSIS
  Isurus one-command installer for Windows (x86_64 and arm64).
.PARAMETER Version
  Release version to install (e.g. 3.2.0, v3.2.0, or latest). Default: latest.
.PARAMETER Prefix
  Installation prefix directory; binary goes to <Prefix>\bin\isurus.exe.
.PARAMETER DryRun
  Print the resolved architecture, URLs, and install plan without downloading.
#>

[CmdletBinding()]
param(
    [string]$Version = $(if ($env:ISURUS_VERSION) { $env:ISURUS_VERSION } else { "latest" }),
    [string]$Prefix = $(if ($env:ISURUS_PREFIX) { $env:ISURUS_PREFIX } else { Join-Path $env:LOCALAPPDATA "Isurus" }),
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$Repo = "benthica/isurus"

function Normalize-Version([string]$Raw) {
    if ([string]::IsNullOrWhiteSpace($Raw)) {
        throw "Version cannot be empty."
    }
    if ($Raw -eq "latest") { return "latest" }
    if ($Raw.StartsWith("v")) { return $Raw }
    return "v$Raw"
}

function Detect-Arch {
    $raw = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
    switch ($raw) {
        "x64"   { return "x86_64" }
        "amd64" { return "x86_64" }
        "arm64" { return "arm64" }
        default { throw "Unsupported Windows CPU architecture: $raw" }
    }
}

function Update-UserPath([string]$BinDir) {
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if ($null -eq $userPath) { $userPath = "" }
    $entries = $userPath.Split(";", [System.StringSplitOptions]::RemoveEmptyEntries) | ForEach-Object { $_.TrimEnd("\") }
    $normalized = $BinDir.TrimEnd("\")
    if ($entries -contains $normalized) {
        Write-Host "isurus-install: $BinDir is already on User PATH."
        return
    }
    $newPath = if ([string]::IsNullOrEmpty($userPath)) { $BinDir } else { "$userPath;$BinDir" }
    [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
    $env:Path = "$env:Path;$BinDir"
    Write-Host "isurus-install: added $BinDir to User PATH. Restart your terminal if needed."
}

$NormVersion = Normalize-Version $Version
$Arch = Detect-Arch
$Asset = "isurus-windows-$Arch.zip"
$BaseUrl = if ($NormVersion -eq "latest") {
    "https://github.com/$Repo/releases/latest/download"
} else {
    "https://github.com/$Repo/releases/download/$NormVersion"
}
$AssetUrl = "$BaseUrl/$Asset"
$SumsUrl = "$BaseUrl/SHA256SUMS"
$BinDir = Join-Path $Prefix "bin"
$DestBin = Join-Path $BinDir "isurus.exe"

if ($DryRun) {
    Write-Host "isurus-install: detected os: windows"
    Write-Host "isurus-install: detected arch: $Arch"
    Write-Host "isurus-install: version: $NormVersion"
    Write-Host "isurus-install: prefix: $Prefix"
    Write-Host "isurus-install: destination: $DestBin"
    Write-Host "isurus-install: asset: $Asset"
    Write-Host "isurus-install: asset url: $AssetUrl"
    Write-Host "isurus-install: checksum url: $SumsUrl"
    exit 0
}

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("isurus-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TempDir -Force | Out-Null

try {
    $ArchivePath = Join-Path $TempDir $Asset
    $SumsPath = Join-Path $TempDir "SHA256SUMS"

    Write-Host "isurus-install: downloading $AssetUrl"
    Invoke-WebRequest -Uri $AssetUrl -OutFile $ArchivePath -UseBasicParsing

    Write-Host "isurus-install: downloading $SumsUrl"
    Invoke-WebRequest -Uri $SumsUrl -OutFile $SumsPath -UseBasicParsing

    $Expected = $null
    foreach ($line in (Get-Content -Path $SumsPath)) {
        $parts = $line -split "\s+"
        if ($parts.Length -ge 2) {
            $name = $parts[1].TrimStart("*")
            if ($name -eq $Asset) {
                $Expected = $parts[0].ToLowerInvariant()
                break
            }
        }
    }
    if (-not $Expected) {
        throw "No SHA-256 entry found for $Asset in SHA256SUMS."
    }

    $Actual = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Actual -ne $Expected) {
        throw "SHA-256 mismatch for ${Asset}: expected $Expected, got $Actual"
    }
    Write-Host "isurus-install: SHA-256 verified for $Asset"

    $ExtractDir = Join-Path $TempDir "extract"
    Expand-Archive -Path $ArchivePath -DestinationPath $ExtractDir -Force

    $Exe = Get-ChildItem -Path $ExtractDir -Filter "isurus.exe" -Recurse | Select-Object -First 1
    if (-not $Exe) {
        throw "Extracted archive did not contain isurus.exe."
    }

    New-Item -ItemType Directory -Path $BinDir -Force | Out-Null
    Copy-Item -Path $Exe.FullName -Destination $DestBin -Force
    Write-Host "isurus-install: installed $DestBin"

    Update-UserPath -BinDir $BinDir
}
finally {
    if (Test-Path $TempDir) {
        Remove-Item -Path $TempDir -Recurse -Force
    }
}
