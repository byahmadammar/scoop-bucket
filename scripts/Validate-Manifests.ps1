<#
.SYNOPSIS
    Validates all Scoop manifests in bucket/*.json for JSON syntax, UTF-8 (no BOM), LF line endings,
    required schema keys, pinned 64-char SHA-256 hashes, HTTPS GitHub URLs, and optional live/local ZIP verification.
#>
[CmdletBinding()]
param(
    [string]$BucketDir = "",
    [switch]$VerifyRemoteUrls,
    [hashtable]$LocalZipMap = @{}
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($BucketDir)) {
    $scriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
    $BucketDir = Join-Path (Split-Path -Parent $scriptRoot) "bucket"
}
$BucketDir = (Resolve-Path -LiteralPath $BucketDir).Path

Add-Type -AssemblyName System.IO.Compression.FileSystem

$manifests = @(Get-ChildItem -LiteralPath $BucketDir -Filter "*.json" | Sort-Object Name)
if ($manifests.Count -eq 0) {
    throw "No Scoop manifests found in $BucketDir"
}

$failures = New-Object System.Collections.Generic.List[string]

function Get-ExpectedBinTargets {
    param($Manifest)
    $targets = New-Object System.Collections.Generic.List[string]
    foreach ($field in @('bin', 'shortcuts')) {
        if (-not ($Manifest.PSObject.Properties.Name -contains $field) -or -not $Manifest.$field) { continue }
        $val = $Manifest.$field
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

function Test-ZipMatchesManifest {
    param(
        [string]$ZipPath,
        [string]$ExpectedHash,
        [string]$ExpectedExtractDir,
        [string[]]$ExpectedRelativeTargets = @(),
        [string]$Label
    )
    if (-not (Test-Path -LiteralPath $ZipPath)) {
        throw "[$Label] ZIP file not found: $ZipPath"
    }
    $resolvedZip = (Resolve-Path -LiteralPath $ZipPath).Path
    $actualHash = (Get-FileHash -LiteralPath $resolvedZip -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $ExpectedHash.ToLowerInvariant()) {
        throw "[$Label] SHA-256 mismatch: expected $ExpectedHash, actual $actualHash"
    }
    $zip = [System.IO.Compression.ZipFile]::OpenRead($resolvedZip)
    try {
        $prefix = $ExpectedExtractDir.TrimEnd('/', '\') + "/"
        $normalizedEntries = New-Object System.Collections.Generic.List[string]
        foreach ($entry in $zip.Entries) {
            $norm = $entry.FullName.Replace('\', '/')
            if ($norm.StartsWith('/') -or $norm -match '^[A-Za-z]:' -or ($norm.Split('/') -contains '..')) {
                throw "[$Label] Unsafe Zip-Slip path entry detected: '$($entry.FullName)'"
            }
            $normalizedEntries.Add($norm)
        }
        $hits = @($normalizedEntries | Where-Object { $_.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) })
        if ($hits.Count -eq 0) {
            throw "[$Label] extract_dir '$ExpectedExtractDir' not found inside ZIP"
        }
        foreach ($rel in $ExpectedRelativeTargets) {
            $needle = $prefix + $rel.Replace('\', '/').TrimStart('/')
            if (-not ($normalizedEntries | Where-Object { $_.Equals($needle, [StringComparison]::OrdinalIgnoreCase) })) {
                throw "[$Label] expected bin/shortcut target '$needle' not found inside ZIP"
            }
        }
        return $hits.Count
    }
    finally {
        $zip.Dispose()
    }
}

foreach ($file in $manifests) {
    $pkg = [IO.Path]::GetFileNameWithoutExtension($file.Name)
    Write-Output "=== Validating $pkg ($($file.Name)) ==="
    try {
        $bytes = [IO.File]::ReadAllBytes($file.FullName)
        if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
            throw "Manifest must be UTF-8 without BOM"
        }
        $raw = [Text.Encoding]::UTF8.GetString($bytes)
        if ($raw.IndexOf("`r", [StringComparison]::Ordinal) -ge 0) {
            throw "Manifest must use LF line endings (found CR)"
        }
        $m = $raw | ConvertFrom-Json

        foreach ($req in @('$schema', 'version', 'description', 'homepage', 'license', 'notes', 'architecture', 'bin', 'persist', 'checkver', 'autoupdate')) {
            if (-not ($m.PSObject.Properties.Name -contains $req) -or -not $m.$req) {
                throw "Missing required field '$req'"
            }
        }
        if ($m.'$schema' -notmatch '^https://raw\.githubusercontent\.com/ScoopInstaller/Scoop/master/schema\.json$') {
            throw "Unexpected `$schema URL: $($m.'$schema')"
        }
        if ($m.homepage -notmatch '^https://github\.com/byahmadammar/[a-z0-9\-]+$') {
            throw "Unexpected homepage URL: $($m.homepage)"
        }
        if ($m.version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+([\-+][0-9A-Za-z\.\-]+)?$') {
            throw "Invalid semver version: $($m.version)"
        }
        if (-not ($m.architecture.PSObject.Properties.Name -contains '64bit')) {
            throw "Missing architecture.64bit"
        }
        $a64 = $m.architecture.'64bit'
        foreach ($sub in @('url', 'hash', 'extract_dir')) {
            if (-not ($a64.PSObject.Properties.Name -contains $sub) -or -not $a64.$sub) {
                throw "Missing architecture.64bit.$sub"
            }
        }
        $expectedUrlPrefix = "$($m.homepage)/releases/download/v$($m.version)/"
        if (-not ([string]$a64.url).StartsWith($expectedUrlPrefix, [StringComparison]::Ordinal)) {
            throw "Release URL '$($a64.url)' must start with '$expectedUrlPrefix'"
        }
        if ($a64.hash -notmatch '^[0-9a-f]{64}$') {
            throw "Hash must be 64 lowercase hex characters: '$($a64.hash)'"
        }
        if ($a64.extract_dir.IndexOf($m.version, [StringComparison]::Ordinal) -lt 0) {
            throw "extract_dir '$($a64.extract_dir)' does not contain version '$($m.version)'"
        }
        if (-not ($m.autoupdate.PSObject.Properties.Name -contains 'architecture') -or
            -not ($m.autoupdate.architecture.PSObject.Properties.Name -contains '64bit')) {
            throw "Missing autoupdate.architecture.64bit"
        }
        $au64 = $m.autoupdate.architecture.'64bit'
        if ($au64.url.Replace('$version', $m.version) -ne $a64.url) {
            throw "autoupdate url template does not expand to architecture.64bit.url"
        }
        if ($au64.extract_dir.Replace('$version', $m.version) -ne $a64.extract_dir) {
            throw "autoupdate extract_dir template does not expand to architecture.64bit.extract_dir"
        }

        $binTargets = Get-ExpectedBinTargets -Manifest $m
        Write-Output "  [OK] Schema, UTF-8/LF, URL origin, autoupdate templates & SHA-256 format valid (v$($m.version))"

        if ($LocalZipMap.ContainsKey($pkg)) {
            $localZip = $LocalZipMap[$pkg]
            $count = Test-ZipMatchesManifest -ZipPath $localZip -ExpectedHash $a64.hash -ExpectedExtractDir $a64.extract_dir -ExpectedRelativeTargets $binTargets -Label "$pkg local ZIP"
            Write-Output "  [OK] Local ZIP verified: SHA-256 exact match + extract_dir '$($a64.extract_dir)' + bin/shortcuts ($count entries)"
        }

        if ($VerifyRemoteUrls) {
            if ($au64.PSObject.Properties.Name -contains 'hash' -and $au64.hash.url) {
                $sidecarUrl = ([string]$au64.hash.url).Replace('$url', $a64.url).Replace('$version', $m.version)
                if (-not $sidecarUrl.StartsWith($expectedUrlPrefix, [StringComparison]::Ordinal)) {
                    throw "Unexpected SHA-256 sidecar URL (must start with '$expectedUrlPrefix'): $sidecarUrl"
                }
                $sidecarRaw = & curl.exe -fLsS --proto '=https' --tlsv1.2 --retry 2 -- "$sidecarUrl"
                if ($LASTEXITCODE -ne 0) {
                    throw "HTTP download failed for SHA-256 sidecar: $sidecarUrl"
                }
                $sidecarText = (@($sidecarRaw) -join "`n").ToLowerInvariant()
                $expectedHashLower = $a64.hash.ToLowerInvariant()
                if ($sidecarText -notmatch "(?<![0-9a-f])$expectedHashLower(?![0-9a-f])") {
                    throw "Remote SHA-256 sidecar '$sidecarUrl' does not contain pinned hash '$($a64.hash)'"
                }
                Write-Output "  [OK] Remote .sha256 sidecar verified: HTTP 200 + exact digest match"
            }

            $tmpZip = Join-Path ([IO.Path]::GetTempPath()) "scoop_validate_${pkg}_$($m.version)_$([guid]::NewGuid().ToString('N')).zip"
            try {
                Write-Output "  Downloading $($a64.url)..."
                & curl.exe -fLsS --proto '=https' --tlsv1.2 --retry 2 -o $tmpZip -- "$($a64.url)"
                if ($LASTEXITCODE -ne 0) {
                    throw "HTTP download failed (curl exit $LASTEXITCODE) for $($a64.url)"
                }
                $count = Test-ZipMatchesManifest -ZipPath $tmpZip -ExpectedHash $a64.hash -ExpectedExtractDir $a64.extract_dir -ExpectedRelativeTargets $binTargets -Label "$pkg remote ZIP"
                Write-Output "  [OK] Live remote ZIP verified: HTTP 200 + SHA-256 exact match + extract_dir '$($a64.extract_dir)' + bin/shortcuts ($count entries)"
            }
            finally {
                if (Test-Path -LiteralPath $tmpZip) { Remove-Item -LiteralPath $tmpZip -Force }
            }
        }
    }
    catch {
        $msg = "FAIL [$pkg]: $($_.Exception.Message)"
        Write-Output "  $msg"
        $failures.Add($msg)
    }
}

if ($failures.Count -gt 0) {
    throw ("Manifest validation failed:`n" + ($failures -join "`n"))
}

Write-Output "ALL $($manifests.Count) SCOOP MANIFESTS PASSED VALIDATION."
