<#
.SYNOPSIS
    Validates a local Portable release ZIP, verifies its internal extract_dir, computes its
    SHA-256 digest, and updates (or dry-runs via -WhatIf) the corresponding Scoop manifest.
.EXAMPLE
    .\scripts\Update-ScoopManifest.ps1 -Package buildreap -Version 1.1.0 -ZipPath ..\buildreap\release_publish_v110\BuildReap-v1.1.0-win-x64-Portable.zip -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[a-z0-9][a-z0-9\-]*$')]
    [string]$Package,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+([\-+][0-9A-Za-z\.\-]+)?$')]
    [string]$Version,

    [Parameter(Mandatory = $true)]
    [string]$ZipPath,

    [string]$BucketDir = (Join-Path (Split-Path -Parent $PSScriptRoot) "bucket")
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Add-Type -AssemblyName System.IO.Compression.FileSystem

$manifestPath = Join-Path $BucketDir "$Package.json"
if (-not (Test-Path -LiteralPath $manifestPath)) {
    throw "Manifest not found: $manifestPath"
}
if (-not (Test-Path -LiteralPath $ZipPath)) {
    throw "Release ZIP not found: $ZipPath"
}

$resolvedZip = (Resolve-Path -LiteralPath $ZipPath).Path
$rawJson = [IO.File]::ReadAllText($manifestPath, [Text.UTF8Encoding]::new($false))
$manifest = $rawJson | ConvertFrom-Json

if (-not $manifest.architecture -or -not $manifest.architecture.'64bit') {
    throw "Manifest $manifestPath must use architecture.64bit layout."
}
if (-not $manifest.autoupdate -or -not $manifest.autoupdate.architecture -or -not $manifest.autoupdate.architecture.'64bit') {
    throw "Manifest $manifestPath must define autoupdate.architecture.64bit templates."
}

$urlTemplate = [string]$manifest.autoupdate.architecture.'64bit'.url
$extractTemplate = [string]$manifest.autoupdate.architecture.'64bit'.extract_dir
$newUrl = $urlTemplate.Replace('$version', $Version)
$newExtractDir = $extractTemplate.Replace('$version', $Version)

# Inspect ZIP entries to confirm extract_dir exists inside the archive
$zip = [System.IO.Compression.ZipFile]::OpenRead($resolvedZip)
try {
    $expectedPrefix = ($newExtractDir.TrimEnd('/', '\') + "/")
    $matchedEntries = @($zip.Entries | Where-Object { $_.FullName.Replace('\', '/').StartsWith($expectedPrefix, [StringComparison]::OrdinalIgnoreCase) })
    if ($matchedEntries.Count -eq 0) {
        $topDirs = @($zip.Entries | ForEach-Object { ($_.FullName.Replace('\', '/').Split('/'))[0] } | Select-Object -Unique) -join ", "
        throw "ZIP '$resolvedZip' does not contain expected extract_dir '$newExtractDir'. Found top-level entries: $topDirs"
    }
    Write-Output "Verified extract_dir '$newExtractDir' inside ZIP ($($matchedEntries.Count) entries)."
}
finally {
    $zip.Dispose()
}

$actualSha = (Get-FileHash -LiteralPath $resolvedZip -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualSha -notmatch '^[0-9a-f]{64}$') {
    throw "Computed SHA-256 is malformed: $actualSha"
}

$manifest.version = $Version
$manifest.architecture.'64bit'.url = $newUrl
$manifest.architecture.'64bit'.hash = $actualSha
$manifest.architecture.'64bit'.extract_dir = $newExtractDir

$outJson = ($manifest | ConvertTo-Json -Depth 10) + "`n"

if ($PSCmdlet.ShouldProcess($manifestPath, "Update $Package to v$Version (SHA-256 $actualSha)")) {
    [IO.File]::WriteAllText($manifestPath, $outJson, [Text.UTF8Encoding]::new($false))
    Write-Output "Updated $manifestPath -> v$Version ($actualSha)"
}
else {
    Write-Output "[WhatIf] Would update $manifestPath -> v$Version"
    Write-Output "  url        : $newUrl"
    Write-Output "  hash       : $actualSha"
    Write-Output "  extract_dir: $newExtractDir"
}
