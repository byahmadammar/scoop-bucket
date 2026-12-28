<#
.SYNOPSIS
    Validates a local Portable or stateless CLI release ZIP, verifies its internal extract_dir
    (or flat ZIP root) and file-only bin/shortcuts targets (blocking Zip-Slip, NTFS ADS, Windows
    reserved device names, trailing dots/spaces, Unix symlinks, off-origin URLs, and path traversal),
    computes its SHA-256 digest, and atomically updates (or dry-runs via -WhatIf) the corresponding
    Scoop manifest with deterministic 4-space LF JSON formatting across PowerShell 5.1 and 7+.
.EXAMPLE
    .\scripts\Update-ScoopManifest.ps1 -Package buildreap -Version 1.1.0 -ZipPath ..\buildreap\release_publish_v110\BuildReap-v1.1.0-win-x64-Portable.zip -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[a-z0-9][a-z0-9_\-]*$')]
    [string]$Package,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+([\-+][0-9A-Za-z\.\-]+)?$')]
    [string]$Version,

    [Parameter(Mandatory = $true)]
    [string]$ZipPath,

    [string]$BucketDir = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$scriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
Import-Module (Join-Path $scriptRoot "ScoopBucketCommon.psm1") -Force

if ([string]::IsNullOrWhiteSpace($BucketDir)) {
    $BucketDir = Join-Path (Split-Path -Parent $scriptRoot) "bucket"
}
$BucketDir = (Resolve-Path -LiteralPath $BucketDir).Path

$manifestPath = Join-Path $BucketDir "$Package.json"
if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
    throw "Manifest not found: $manifestPath"
}
if (-not (Test-Path -LiteralPath $ZipPath -PathType Leaf)) {
    throw "Release ZIP file not found (or path is a directory): $ZipPath"
}

$resolvedManifest = (Resolve-Path -LiteralPath $manifestPath).Path
$resolvedZip = (Resolve-Path -LiteralPath $ZipPath).Path
$rawJson = [IO.File]::ReadAllText($resolvedManifest, [Text.UTF8Encoding]::new($false))

$manifest = ConvertFrom-ScoopJsonPreserveStrings -JsonText $rawJson -SourceLabel $resolvedManifest

Assert-ValidSchema -SchemaUrl ([string](Get-ObjProp -Obj $manifest -Name '$schema'))
$homepage = [string](Get-ObjProp -Obj $manifest -Name 'homepage')
Assert-ValidHomepage -Homepage $homepage
Assert-ValidCheckver -Checkver (Get-ObjProp -Obj $manifest -Name 'checkver') -Homepage $homepage

$archObj = Get-ObjProp -Obj $manifest -Name 'architecture'
$a64 = Get-ObjProp -Obj $archObj -Name '64bit'
if ($null -eq $a64 -or -not ($a64 -is [PSCustomObject])) {
    throw "Manifest $resolvedManifest must use architecture.64bit layout."
}

$auObj = Get-ObjProp -Obj $manifest -Name 'autoupdate'
$auArch = Get-ObjProp -Obj $auObj -Name 'architecture'
$au64 = Get-ObjProp -Obj $auArch -Name '64bit'
if ($null -eq $au64 -or -not ($au64 -is [PSCustomObject])) {
    throw "Manifest $resolvedManifest must define autoupdate.architecture.64bit templates."
}

$urlTemplate = Get-ObjProp -Obj $au64 -Name 'url'
if (-not ($urlTemplate -is [string]) -or [string]::IsNullOrWhiteSpace($urlTemplate)) {
    throw "Manifest $resolvedManifest missing autoupdate.architecture.64bit.url template."
}

$newUrl = $urlTemplate.Replace('$version', $Version)
$expectedUrlPrefix = "$homepage/releases/download/v$Version/"
Assert-SafeReleaseUrl -Url $newUrl -ExpectedPrefix $expectedUrlPrefix -Label "Expanded release URL" -AllowedFilePattern '^[A-Za-z0-9][A-Za-z0-9._\-]*\.zip$'

$hasExtractDir = Test-ObjHasProp -Obj $a64 -Name 'extract_dir'
$hasAuExtractDir = Test-ObjHasProp -Obj $au64 -Name 'extract_dir'
if ($hasExtractDir -ne $hasAuExtractDir) {
    throw "Manifest $resolvedManifest must define extract_dir in both architecture.64bit and autoupdate.architecture.64bit, or omit both."
}

$newExtractDir = ""
if ($hasAuExtractDir) {
    $extractTemplate = Get-ObjProp -Obj $au64 -Name 'extract_dir'
    if (-not ($extractTemplate -is [string]) -or [string]::IsNullOrWhiteSpace($extractTemplate)) {
        throw "Manifest $resolvedManifest has invalid autoupdate.architecture.64bit.extract_dir template."
    }
    $newExtractDir = $extractTemplate.Replace('$version', $Version)
    Assert-SafeRelativePath -PathValue $newExtractDir -FieldName 'expanded extract_dir'
}

$auHash = Get-ObjProp -Obj $au64 -Name 'hash'
if ($null -eq $auHash -or -not ($auHash -is [PSCustomObject])) {
    throw "Manifest $resolvedManifest missing required autoupdate.architecture.64bit.hash object."
}
$auHashUrl = Get-ObjProp -Obj $auHash -Name 'url'
if (-not ($auHashUrl -is [string]) -or [string]::IsNullOrWhiteSpace($auHashUrl)) {
    throw "Manifest $resolvedManifest missing required autoupdate.architecture.64bit.hash.url template."
}
$expandedSidecar = $auHashUrl.Replace('$url', $newUrl).Replace('$version', $Version)
Assert-SafeReleaseUrl -Url $expandedSidecar -ExpectedPrefix $expectedUrlPrefix -Label "Expanded SHA-256 sidecar URL" -AllowedFilePattern '^[A-Za-z0-9][A-Za-z0-9._\-]*\.(sha256|sha256sum|txt)$'
if (-not ($auHashUrl.Contains('$url') -or $auHashUrl.Contains('$version'))) {
    throw "Manifest $resolvedManifest autoupdate.architecture.64bit.hash.url must parameterize `$url or `$version: '$auHashUrl'"
}

$binTargets = Get-ValidatedBinAndShortcutTargets -Manifest $manifest

$actualSha = (Get-FileHash -LiteralPath $resolvedZip -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualSha -cnotmatch '^[0-9a-f]{64}$') {
    throw "Computed SHA-256 is malformed: $actualSha"
}

$matchedCount = Test-ZipMatchesManifest -ZipPath $resolvedZip -ExpectedHash $actualSha -ExpectedExtractDir $newExtractDir -ExpectedRelativeTargets $binTargets -Label "$Package release ZIP"
$layoutDesc = if ($hasExtractDir) { "extract_dir '$newExtractDir'" } else { "flat ZIP root" }
Write-Output "Verified $layoutDesc and bin/shortcuts files inside ZIP ($matchedCount files)."

$manifest.version = $Version
$manifest.architecture.'64bit'.url = $newUrl
$manifest.architecture.'64bit'.hash = $actualSha
if ($hasExtractDir) {
    $manifest.architecture.'64bit'.extract_dir = $newExtractDir
}

$outJson = (Format-ScoopJson -Value $manifest -Depth 0) + "`n"

if ($PSCmdlet.ShouldProcess($resolvedManifest, "Update $Package to v$Version (SHA-256 $actualSha)")) {
    $tmpOut = "$resolvedManifest.tmp.$([guid]::NewGuid().ToString('N'))"
    try {
        [IO.File]::WriteAllText($tmpOut, $outJson, [Text.UTF8Encoding]::new($false))
        if (Test-Path -LiteralPath $resolvedManifest) {
            [IO.File]::Replace($tmpOut, $resolvedManifest, [NullString]::Value)
        }
        else {
            [IO.File]::Move($tmpOut, $resolvedManifest)
        }
    }
    finally {
        if (Test-Path -LiteralPath $tmpOut) {
            Remove-Item -LiteralPath $tmpOut -Force -ErrorAction SilentlyContinue
        }
    }
    Write-Output "Updated $resolvedManifest -> v$Version ($actualSha)"
}
else {
    Write-Output "[WhatIf] Would update $resolvedManifest -> v$Version"
    Write-Output "  url        : $newUrl"
    Write-Output "  hash       : $actualSha"
    if ($hasExtractDir) {
        Write-Output "  extract_dir: $newExtractDir"
    }
}
