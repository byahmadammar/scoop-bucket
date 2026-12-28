<#
.SYNOPSIS
    Validates all Scoop manifests in bucket/*.json for JSON syntax (case-insensitive duplicate key
    rejection), UTF-8 (no BOM), LF line endings, strict Scoop schema keys & path safety (supporting
    both stateful persistent packages and stateless flat/extracted CLIs), pinned 64-char SHA-256
    hashes, validated checkver, required autoupdate hash sidecars, traversal-free HTTPS GitHub
    Release URLs, and optional live/local ZIP verification (Zip-Slip, NTFS ADS, Windows reserved
    device names, trailing dots/spaces, Unix symlinks, extract_dir/root, and file-only bin/shortcuts).
#>
[CmdletBinding()]
param(
    [string]$BucketDir = "",
    [switch]$VerifyRemoteUrls,
    [hashtable]$LocalZipMap = @{}
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$scriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
Import-Module (Join-Path $scriptRoot "ScoopBucketCommon.psm1") -Force

if ([string]::IsNullOrWhiteSpace($BucketDir)) {
    $BucketDir = Join-Path (Split-Path -Parent $scriptRoot) "bucket"
}
$BucketDir = (Resolve-Path -LiteralPath $BucketDir).Path

$manifests = @(Get-ChildItem -LiteralPath $BucketDir -Filter "*.json" | Sort-Object Name)
if ($manifests.Count -eq 0) {
    throw "No Scoop manifests found in $BucketDir"
}

$curlBin = $null
if ($VerifyRemoteUrls) {
    $curlBin = Resolve-CurlBinary
}

$failures = New-Object System.Collections.Generic.List[string]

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
        $m = ConvertFrom-ScoopJsonPreserveStrings -JsonText $raw -SourceLabel $file.Name

        foreach ($req in @('$schema', 'version', 'description', 'homepage', 'license', 'notes', 'architecture', 'bin', 'checkver', 'autoupdate')) {
            $val = Get-ObjProp -Obj $m -Name $req
            if ($null -eq $val -or ($val -is [string] -and [string]::IsNullOrWhiteSpace($val)) -or ($val -is [System.Array] -and $val.Count -eq 0)) {
                throw "Missing required field '$req'"
            }
        }

        Assert-ValidSchema -SchemaUrl ([string](Get-ObjProp -Obj $m -Name '$schema'))
        $homepage = [string](Get-ObjProp -Obj $m -Name 'homepage')
        Assert-ValidHomepage -Homepage $homepage

        $version = [string](Get-ObjProp -Obj $m -Name 'version')
        if ($version -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+([\-+][0-9A-Za-z\.\-]+)?$') {
            throw "Invalid semver version: $version"
        }

        Assert-ValidCheckver -Checkver (Get-ObjProp -Obj $m -Name 'checkver') -Homepage $homepage

        $archObj = Get-ObjProp -Obj $m -Name 'architecture'
        $a64 = Get-ObjProp -Obj $archObj -Name '64bit'
        if ($null -eq $a64 -or -not ($a64 -is [PSCustomObject])) {
            throw "Missing or invalid architecture.64bit object"
        }
        foreach ($sub in @('url', 'hash')) {
            $subVal = Get-ObjProp -Obj $a64 -Name $sub
            if (-not ($subVal -is [string]) -or [string]::IsNullOrWhiteSpace($subVal)) {
                throw "Missing or non-string architecture.64bit.$sub"
            }
        }

        $expectedUrlPrefix = "$homepage/releases/download/v$version/"
        Assert-SafeReleaseUrl -Url $a64.url -ExpectedPrefix $expectedUrlPrefix -Label "Release URL" -AllowedFilePattern '^[A-Za-z0-9][A-Za-z0-9._\-]*\.zip$'

        if ($a64.hash -cnotmatch '^[0-9a-f]{64}$') {
            throw "Hash must be 64 lowercase hex characters: '$($a64.hash)'"
        }

        $hasExtractDir = Test-ObjHasProp -Obj $a64 -Name 'extract_dir'
        $extractDir = ""
        if ($hasExtractDir) {
            $extractDirVal = Get-ObjProp -Obj $a64 -Name 'extract_dir'
            if (-not ($extractDirVal -is [string]) -or [string]::IsNullOrWhiteSpace($extractDirVal)) {
                throw "Invalid or non-string architecture.64bit.extract_dir"
            }
            Assert-SafeRelativePath -PathValue $extractDirVal -FieldName 'architecture.64bit.extract_dir'
            $extractDir = $extractDirVal
        }

        $auObj = Get-ObjProp -Obj $m -Name 'autoupdate'
        $auArch = Get-ObjProp -Obj $auObj -Name 'architecture'
        $au64 = Get-ObjProp -Obj $auArch -Name '64bit'
        if ($null -eq $au64 -or -not ($au64 -is [PSCustomObject])) {
            throw "Missing or invalid autoupdate.architecture.64bit object"
        }
        $auUrl = Get-ObjProp -Obj $au64 -Name 'url'
        if (-not ($auUrl -is [string]) -or [string]::IsNullOrWhiteSpace($auUrl)) {
            throw "Missing or non-string autoupdate.architecture.64bit.url"
        }
        if ($auUrl.Replace('$version', $version) -cne $a64.url) {
            throw "autoupdate url template does not expand to architecture.64bit.url"
        }

        $hasAuExtractDir = Test-ObjHasProp -Obj $au64 -Name 'extract_dir'
        if ($hasExtractDir -ne $hasAuExtractDir) {
            throw "architecture.64bit.extract_dir and autoupdate.architecture.64bit.extract_dir must either both be defined or both be omitted"
        }
        if ($hasAuExtractDir) {
            $auExtractDir = Get-ObjProp -Obj $au64 -Name 'extract_dir'
            if (-not ($auExtractDir -is [string]) -or [string]::IsNullOrWhiteSpace($auExtractDir)) {
                throw "Missing or non-string autoupdate.architecture.64bit.extract_dir"
            }
            if ($auExtractDir.Replace('$version', $version) -cne $extractDir) {
                throw "autoupdate extract_dir template does not expand to architecture.64bit.extract_dir"
            }
        }

        # REQUIRE and validate autoupdate.architecture.64bit.hash.url offline (including on PRs!)
        $auHash = Get-ObjProp -Obj $au64 -Name 'hash'
        if ($null -eq $auHash -or -not ($auHash -is [PSCustomObject])) {
            throw "Missing or invalid autoupdate.architecture.64bit.hash object"
        }
        $auHashUrl = Get-ObjProp -Obj $auHash -Name 'url'
        if (-not ($auHashUrl -is [string]) -or [string]::IsNullOrWhiteSpace($auHashUrl)) {
            throw "Missing or non-string autoupdate.architecture.64bit.hash.url"
        }
        $sidecarUrl = $auHashUrl.Replace('$url', $a64.url).Replace('$version', $version)
        Assert-SafeReleaseUrl -Url $sidecarUrl -ExpectedPrefix $expectedUrlPrefix -Label "SHA-256 sidecar URL" -AllowedFilePattern '^[A-Za-z0-9][A-Za-z0-9._\-]*\.(sha256|sha256sum|txt)$'
        if (-not ($auHashUrl.Contains('$url') -or $auHashUrl.Contains('$version'))) {
            throw "SHA-256 sidecar URL template autoupdate.architecture.64bit.hash.url must parameterize `$url or `$version: '$auHashUrl'"
        }

        $binTargets = Get-ValidatedBinAndShortcutTargets -Manifest $m
        $layoutDesc = if ($hasExtractDir) { "extract_dir '$extractDir'" } else { "flat ZIP root" }
        Write-Output "  [OK] Schema, UTF-8/LF, URL origin, checkver, path safety, autoupdate sidecar & SHA-256 format valid (v$version, $layoutDesc)"

        if ($LocalZipMap.ContainsKey($pkg)) {
            $localZip = $LocalZipMap[$pkg]
            $count = Test-ZipMatchesManifest -ZipPath $localZip -ExpectedHash $a64.hash -ExpectedExtractDir $extractDir -ExpectedRelativeTargets $binTargets -Label "$pkg local ZIP"
            Write-Output "  [OK] Local ZIP verified: SHA-256 exact match + $layoutDesc + bin/shortcuts ($count files)"
        }

        if ($VerifyRemoteUrls) {
            $prevEap = $ErrorActionPreference
            $sidecarRaw = $null
            $sidecarExit = 0
            try {
                $ErrorActionPreference = "Continue"
                $sidecarRaw = & $curlBin -fLsS --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 60 --retry 2 -- "$sidecarUrl"
                $sidecarExit = $LASTEXITCODE
            }
            finally {
                $ErrorActionPreference = $prevEap
            }
            if ($sidecarExit -ne 0) {
                throw "HTTP download failed for SHA-256 sidecar: $sidecarUrl"
            }
            $expectedHashLower = $a64.hash.ToLowerInvariant()
            $expectedArchiveName = [IO.Path]::GetFileName($a64.url)
            $sidecarMatched = $false
            foreach ($line in @($sidecarRaw)) {
                $trimmed = ([string]$line).Trim()
                if ([string]::IsNullOrEmpty($trimmed)) { continue }
                if ($trimmed -match "^(?i)($expectedHashLower)(?:\s+\*?(.+))?$") {
                    $listedFile = $Matches[2]
                    if ([string]::IsNullOrWhiteSpace($listedFile) -or
                        [IO.Path]::GetFileName($listedFile.Trim()).Equals($expectedArchiveName, [StringComparison]::OrdinalIgnoreCase)) {
                        $sidecarMatched = $true
                        break
                    }
                }
            }
            if (-not $sidecarMatched) {
                throw "Remote SHA-256 sidecar '$sidecarUrl' does not contain pinned hash '$($a64.hash)' for '$expectedArchiveName'"
            }
            Write-Output "  [OK] Remote .sha256 sidecar verified: HTTP 200 + exact digest & filename match"

            $tmpZip = Join-Path ([IO.Path]::GetTempPath()) "scoop_validate_${pkg}_${version}_$([guid]::NewGuid().ToString('N')).zip"
            try {
                Write-Output "  Downloading $($a64.url)..."
                $prevZipEap = $ErrorActionPreference
                $zipExit = 0
                try {
                    $ErrorActionPreference = "Continue"
                    & $curlBin -fLsS --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 180 --retry 2 -o $tmpZip -- "$($a64.url)"
                    $zipExit = $LASTEXITCODE
                }
                finally {
                    $ErrorActionPreference = $prevZipEap
                }
                if ($zipExit -ne 0) {
                    throw "HTTP download failed (curl exit $zipExit) for $($a64.url)"
                }
                $count = Test-ZipMatchesManifest -ZipPath $tmpZip -ExpectedHash $a64.hash -ExpectedExtractDir $extractDir -ExpectedRelativeTargets $binTargets -Label "$pkg remote ZIP"
                Write-Output "  [OK] Live remote ZIP verified: HTTP 200 + SHA-256 exact match + $layoutDesc + bin/shortcuts ($count files)"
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
