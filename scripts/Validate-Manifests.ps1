<#
.SYNOPSIS
    Validates all Scoop manifests in bucket/*.json for JSON syntax, required schema keys,
    pinned 64-char SHA-256 hashes, HTTPS GitHub URLs, and optional live/local ZIP verification.
#>
[CmdletBinding()]
param(
    [string]$BucketDir = (Join-Path (Split-Path -Parent $PSScriptRoot) "bucket"),
    [switch]$VerifyRemoteUrls,
    [hashtable]$LocalZipMap = @{}
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Add-Type -AssemblyName System.IO.Compression.FileSystem

$manifests = @(Get-ChildItem -LiteralPath $BucketDir -Filter "*.json" | Sort-Object Name)
if ($manifests.Count -eq 0) {
    throw "No Scoop manifests found in $BucketDir"
}

$failures = New-Object System.Collections.Generic.List[string]

function Test-ZipMatchesManifest {
    param(
        [string]$ZipPath,
        [string]$ExpectedHash,
        [string]$ExpectedExtractDir,
        [string]$Label
    )
    $actualHash = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $ExpectedHash.ToLowerInvariant()) {
        throw "[$Label] SHA-256 mismatch: expected $ExpectedHash, actual $actualHash"
    }
    $zip = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        $prefix = $ExpectedExtractDir.TrimEnd('/', '\') + "/"
        $hits = @($zip.Entries | Where-Object { $_.FullName.Replace('\', '/').StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) })
        if ($hits.Count -eq 0) {
            throw "[$Label] extract_dir '$ExpectedExtractDir' not found inside ZIP"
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
        $raw = [IO.File]::ReadAllText($file.FullName, [Text.UTF8Encoding]::new($false))
        $m = $raw | ConvertFrom-Json

        foreach ($req in @('$schema', 'version', 'description', 'homepage', 'license', 'notes', 'architecture', 'bin', 'persist', 'checkver', 'autoupdate')) {
            if (-not ($m.PSObject.Properties.Name -contains $req) -or -not $m.$req) {
                throw "Missing required field '$req'"
            }
        }
        if ($m.'$schema' -notmatch '^https://raw\.githubusercontent\.com/ScoopInstaller/Scoop/master/schema\.json$') {
            throw "Unexpected `$schema URL: $($m.'$schema')"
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
        if ($a64.url -notmatch '^https://github\.com/byahmadammar/[a-z0-9\-]+/releases/download/v') {
            throw "Unexpected release URL format: $($a64.url)"
        }
        if ($a64.url.IndexOf("v$($m.version)", [StringComparison]::Ordinal) -lt 0) {
            throw "Release URL '$($a64.url)' does not contain version 'v$($m.version)'"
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

        Write-Output "  [OK] Schema, URL, autoupdate templates & SHA-256 format valid (v$($m.version))"

        if ($LocalZipMap.ContainsKey($pkg)) {
            $localZip = $LocalZipMap[$pkg]
            $count = Test-ZipMatchesManifest -ZipPath $localZip -ExpectedHash $a64.hash -ExpectedExtractDir $a64.extract_dir -Label "$pkg local ZIP"
            Write-Output "  [OK] Local ZIP verified: SHA-256 exact match + extract_dir '$($a64.extract_dir)' ($count entries)"
        }

        if ($VerifyRemoteUrls) {
            $tmpZip = Join-Path ([IO.Path]::GetTempPath()) "scoop_validate_${pkg}_$($m.version).zip"
            try {
                Write-Output "  Downloading $($a64.url)..."
                & curl.exe -fLsS --retry 2 "$($a64.url)" -o $tmpZip
                if ($LASTEXITCODE -ne 0) {
                    throw "HTTP download failed (curl exit $LASTEXITCODE) for $($a64.url)"
                }
                $count = Test-ZipMatchesManifest -ZipPath $tmpZip -ExpectedHash $a64.hash -ExpectedExtractDir $a64.extract_dir -Label "$pkg remote ZIP"
                Write-Output "  [OK] Live remote ZIP verified: HTTP 200 + SHA-256 exact match + extract_dir '$($a64.extract_dir)' ($count entries)"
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
