<#
.SYNOPSIS
    Validates a local Portable release ZIP, verifies its internal extract_dir and bin/shortcuts
    targets, computes its SHA-256 digest, and updates (or dry-runs via -WhatIf) the corresponding
    Scoop manifest with deterministic 4-space LF JSON formatting across PowerShell 5.1 and 7+.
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

    [string]$BucketDir = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($BucketDir)) {
    $scriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
    $BucketDir = Join-Path (Split-Path -Parent $scriptRoot) "bucket"
}
$BucketDir = (Resolve-Path -LiteralPath $BucketDir).Path

Add-Type -AssemblyName System.IO.Compression.FileSystem

$manifestPath = Join-Path $BucketDir "$Package.json"
if (-not (Test-Path -LiteralPath $manifestPath)) {
    throw "Manifest not found: $manifestPath"
}
if (-not (Test-Path -LiteralPath $ZipPath)) {
    throw "Release ZIP not found: $ZipPath"
}

$resolvedManifest = (Resolve-Path -LiteralPath $manifestPath).Path
$resolvedZip = (Resolve-Path -LiteralPath $ZipPath).Path
$rawJson = [IO.File]::ReadAllText($resolvedManifest, [Text.UTF8Encoding]::new($false))
$manifest = $rawJson | ConvertFrom-Json

if (-not $manifest.architecture -or -not $manifest.architecture.'64bit') {
    throw "Manifest $resolvedManifest must use architecture.64bit layout."
}
if (-not $manifest.autoupdate -or -not $manifest.autoupdate.architecture -or -not $manifest.autoupdate.architecture.'64bit') {
    throw "Manifest $resolvedManifest must define autoupdate.architecture.64bit templates."
}

function Get-ExpectedBinTargets {
    param($ManifestObj)
    $targets = New-Object System.Collections.Generic.List[string]
    foreach ($field in @('bin', 'shortcuts')) {
        if (-not ($ManifestObj.PSObject.Properties.Name -contains $field) -or -not $ManifestObj.$field) { continue }
        $val = $ManifestObj.$field
        if ($val -is [string]) {
            $targets.Add($val)
        }
        elseif ($val -is [System.Array]) {
            foreach ($entry in $val) {
                if ($entry -is [string]) {
                    $targets.Add($entry)
                }
                elseif ($entry -is [System.Array] -and $entry.Count -ge 1 -and $entry[0] -is [string]) {
                    $targets.Add($entry[0])
                }
            }
        }
    }
    return @($targets | Select-Object -Unique)
}

function ConvertTo-JsonStringLiteral {
    param([string]$Value)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    foreach ($ch in $Value.ToCharArray()) {
        switch ($ch) {
            '"'  { [void]$sb.Append('\"') }
            '\'  { [void]$sb.Append('\\') }
            "`b" { [void]$sb.Append('\b') }
            "`f" { [void]$sb.Append('\f') }
            "`n" { [void]$sb.Append('\n') }
            "`r" { [void]$sb.Append('\r') }
            "`t" { [void]$sb.Append('\t') }
            default {
                $code = [int][char]$ch
                if ($code -lt 0x20) {
                    [void]$sb.Append(('\u{0:x4}' -f $code))
                }
                else {
                    [void]$sb.Append($ch)
                }
            }
        }
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Format-ScoopJson {
    param(
        $Value,
        [int]$Depth = 0
    )
    $indent = ' ' * ($Depth * 4)
    $childIndent = ' ' * (($Depth + 1) * 4)

    if ($null -eq $Value) { return 'null' }
    if ($Value -is [bool]) { return $(if ($Value) { 'true' } else { 'false' }) }
    if ($Value -is [string]) { return (ConvertTo-JsonStringLiteral -Value $Value) }
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [double] -or $Value -is [decimal]) {
        return [Convert]::ToString($Value, [Globalization.CultureInfo]::InvariantCulture)
    }
    if ($Value -is [System.Array]) {
        if ($Value.Count -eq 0) { return '[]' }
        $items = New-Object System.Collections.Generic.List[string]
        foreach ($el in $Value) {
            $items.Add($childIndent + (Format-ScoopJson -Value $el -Depth ($Depth + 1)))
        }
        return "[`n" + ($items -join ",`n") + "`n$indent]"
    }
    if ($Value -is [PSCustomObject]) {
        $props = @($Value.PSObject.Properties)
        if ($props.Count -eq 0) { return '{}' }
        $pairs = New-Object System.Collections.Generic.List[string]
        foreach ($p in $props) {
            $k = ConvertTo-JsonStringLiteral -Value $p.Name
            $v = Format-ScoopJson -Value $p.Value -Depth ($Depth + 1)
            $pairs.Add("${childIndent}${k}: ${v}")
        }
        return "{`n" + ($pairs -join ",`n") + "`n$indent}"
    }
    return (ConvertTo-JsonStringLiteral -Value ([string]$Value))
}

$urlTemplate = [string]$manifest.autoupdate.architecture.'64bit'.url
$extractTemplate = [string]$manifest.autoupdate.architecture.'64bit'.extract_dir
$newUrl = $urlTemplate.Replace('$version', $Version)
$newExtractDir = $extractTemplate.Replace('$version', $Version)
$binTargets = Get-ExpectedBinTargets -ManifestObj $manifest

# Inspect ZIP entries for Zip-Slip safety, extract_dir, and bin/shortcuts targets
$zip = [System.IO.Compression.ZipFile]::OpenRead($resolvedZip)
try {
    $expectedPrefix = ($newExtractDir.TrimEnd('/', '\') + "/")
    $normalizedEntries = New-Object System.Collections.Generic.List[string]
    foreach ($entry in $zip.Entries) {
        $norm = $entry.FullName.Replace('\', '/')
        if ($norm.StartsWith('/') -or $norm -match '^[A-Za-z]:' -or ($norm.Split('/') -contains '..')) {
            throw "Unsafe Zip-Slip path entry detected in '$resolvedZip': '$($entry.FullName)'"
        }
        $normalizedEntries.Add($norm)
    }
    $matchedEntries = @($normalizedEntries | Where-Object { $_.StartsWith($expectedPrefix, [StringComparison]::OrdinalIgnoreCase) })
    if ($matchedEntries.Count -eq 0) {
        $topDirs = @($normalizedEntries | ForEach-Object { ($_.Split('/'))[0] } | Select-Object -Unique) -join ", "
        throw "ZIP '$resolvedZip' does not contain expected extract_dir '$newExtractDir'. Found top-level entries: $topDirs"
    }
    foreach ($rel in $binTargets) {
        $needle = $expectedPrefix + $rel.Replace('\', '/').TrimStart('/')
        if (-not ($normalizedEntries | Where-Object { $_.Equals($needle, [StringComparison]::OrdinalIgnoreCase) })) {
            throw "ZIP '$resolvedZip' does not contain expected bin/shortcut target '$needle'."
        }
    }
    Write-Output "Verified extract_dir '$newExtractDir' and bin/shortcuts inside ZIP ($($matchedEntries.Count) entries)."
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

$outJson = (Format-ScoopJson -Value $manifest -Depth 0) + "`n"

if ($PSCmdlet.ShouldProcess($resolvedManifest, "Update $Package to v$Version (SHA-256 $actualSha)")) {
    [IO.File]::WriteAllText($resolvedManifest, $outJson, [Text.UTF8Encoding]::new($false))
    Write-Output "Updated $resolvedManifest -> v$Version ($actualSha)"
}
else {
    Write-Output "[WhatIf] Would update $resolvedManifest -> v$Version"
    Write-Output "  url        : $newUrl"
    Write-Output "  hash       : $actualSha"
    Write-Output "  extract_dir: $newExtractDir"
}
