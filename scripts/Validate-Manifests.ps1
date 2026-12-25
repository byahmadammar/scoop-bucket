<#
.SYNOPSIS
    Validates all Scoop manifests in bucket/*.json for JSON syntax (no duplicate keys), UTF-8 (no BOM),
    LF line endings, strict Scoop schema keys & path safety, pinned 64-char SHA-256 hashes,
    traversal-free HTTPS GitHub Release URLs (including autoupdate hash sidecars), and optional
    live/local ZIP verification (Zip-Slip, NTFS ADS, extract_dir, and file-only bin/shortcuts).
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

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$manifests = @(Get-ChildItem -LiteralPath $BucketDir -Filter "*.json" | Sort-Object Name)
if ($manifests.Count -eq 0) {
    throw "No Scoop manifests found in $BucketDir"
}

$failures = New-Object System.Collections.Generic.List[string]

function Test-ObjHasProp {
    param($Obj, [string]$Name)
    if ($null -eq $Obj) { return $false }
    if ($Obj -is [string] -or $Obj -is [ValueType] -or $Obj -is [System.Array]) { return $false }
    return ($Obj.PSObject.Properties.Name -contains $Name)
}

function Get-ObjProp {
    param($Obj, [string]$Name)
    if (-not (Test-ObjHasProp -Obj $Obj -Name $Name)) { return $null }
    $val = $Obj.PSObject.Properties[$Name].Value
    if ($val -is [System.Array]) { return ,$val }
    return $val
}

function Assert-JsonNoDuplicateKeys {
    param([string]$RawJson)
    $containers = New-Object System.Collections.Generic.Stack[string]
    $keySets = New-Object System.Collections.Generic.Stack[object]
    $expectKey = $false
    $len = $RawJson.Length
    $i = 0

    while ($i -lt $len) {
        $ch = $RawJson[$i]
        if ($ch -eq ' ' -or $ch -eq "`t" -or $ch -eq "`n" -or $ch -eq "`r") {
            $i++
            continue
        }
        if ($ch -eq '"') {
            $i++
            $sb = New-Object System.Text.StringBuilder
            $closed = $false
            while ($i -lt $len) {
                $c = $RawJson[$i]
                if ($c -eq '"') {
                    $i++
                    $closed = $true
                    break
                }
                if ($c -eq '\') {
                    $i++
                    if ($i -ge $len) { throw "Unterminated escape sequence in JSON string" }
                    $esc = $RawJson[$i]
                    switch ($esc) {
                        '"'  { [void]$sb.Append('"'); $i++ }
                        '\'  { [void]$sb.Append('\'); $i++ }
                        '/'  { [void]$sb.Append('/'); $i++ }
                        'b'  { [void]$sb.Append("`b"); $i++ }
                        'f'  { [void]$sb.Append("`f"); $i++ }
                        'n'  { [void]$sb.Append("`n"); $i++ }
                        'r'  { [void]$sb.Append("`r"); $i++ }
                        't'  { [void]$sb.Append("`t"); $i++ }
                        'u'  {
                            if ($i + 4 -ge $len) { throw "Invalid \u escape in JSON string" }
                            $hex = $RawJson.Substring($i + 1, 4)
                            [void]$sb.Append([char][Convert]::ToInt32($hex, 16))
                            $i += 5
                        }
                        default { [void]$sb.Append($esc); $i++ }
                    }
                }
                else {
                    [void]$sb.Append($c)
                    $i++
                }
            }
            if (-not $closed) { throw "Unterminated JSON string literal" }
            if ($containers.Count -gt 0 -and $containers.Peek() -eq 'obj' -and $expectKey) {
                $key = $sb.ToString()
                $set = $keySets.Peek()
                if (-not $set.Add($key)) {
                    throw "Duplicate JSON key '$key' detected"
                }
                $expectKey = $false
            }
            continue
        }
        switch ($ch) {
            '{' {
                $containers.Push('obj')
                $keySets.Push((New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)))
                $expectKey = $true
            }
            '}' {
                if ($containers.Count -gt 0 -and $containers.Peek() -eq 'obj') {
                    [void]$containers.Pop()
                    [void]$keySets.Pop()
                }
                $expectKey = $false
            }
            '[' {
                $containers.Push('arr')
                $expectKey = $false
            }
            ']' {
                if ($containers.Count -gt 0 -and $containers.Peek() -eq 'arr') {
                    [void]$containers.Pop()
                }
                $expectKey = $false
            }
            ':' {
                $expectKey = $false
            }
            ',' {
                if ($containers.Count -gt 0 -and $containers.Peek() -eq 'obj') {
                    $expectKey = $true
                }
            }
        }
        $i++
    }
}

function Assert-SafeRelativePath {
    param(
        [string]$PathValue,
        [string]$FieldName
    )
    if ([string]::IsNullOrWhiteSpace($PathValue)) {
        throw "Field '$FieldName' must be a non-empty relative path"
    }
    if ($PathValue -match '[\x00-\x1F]') {
        throw "Field '$FieldName' contains control characters: '$PathValue'"
    }
    if ($PathValue.Contains(':')) {
        throw "Field '$FieldName' must not contain drive letters or NTFS stream colons: '$PathValue'"
    }
    $norm = $PathValue.Replace('\', '/')
    if ($norm.StartsWith('/') -or $norm.EndsWith('/')) {
        throw "Field '$FieldName' must not start or end with a path separator: '$PathValue'"
    }
    $segments = $norm.Split('/')
    foreach ($seg in $segments) {
        if ([string]::IsNullOrWhiteSpace($seg) -or $seg -eq '.' -or $seg -eq '..') {
            throw "Field '$FieldName' contains unsafe path segment '$seg' in '$PathValue'"
        }
    }
}

function Assert-SafeReleaseUrl {
    param(
        [string]$Url,
        [string]$ExpectedPrefix,
        [string]$Label,
        [string]$AllowedFilePattern
    )
    if ([string]::IsNullOrWhiteSpace($Url)) {
        throw "$Label must be a non-empty HTTPS URL"
    }
    if (-not $Url.StartsWith($ExpectedPrefix, [StringComparison]::Ordinal)) {
        throw "$Label '$Url' must start with '$ExpectedPrefix'"
    }
    $suffix = $Url.Substring($ExpectedPrefix.Length)
    if ([string]::IsNullOrWhiteSpace($suffix) -or $suffix -notmatch $AllowedFilePattern) {
        throw "$Label '$Url' has unsafe or disallowed release asset path segment '$suffix'"
    }
    $parsed = $null
    if (-not [Uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$parsed)) {
        throw "$Label is not a valid absolute URI: '$Url'"
    }
    if ($parsed.Scheme -cne 'https' -or $parsed.Host -cne 'github.com' -or
        -not [string]::IsNullOrEmpty($parsed.UserInfo) -or
        -not [string]::IsNullOrEmpty($parsed.Query) -or
        -not [string]::IsNullOrEmpty($parsed.Fragment) -or
        $parsed.AbsoluteUri -cne $Url) {
        throw "$Label failed canonical HTTPS GitHub URI verification: '$Url'"
    }
}

function Get-ValidatedBinAndShortcutTargets {
    param($Manifest)
    $targets = New-Object System.Collections.Generic.List[string]

    # Validate bin (required): string OR array of (string | [target, alias?, ...])
    $binVal = Get-ObjProp -Obj $Manifest -Name 'bin'
    $binCount = 0
    if ($binVal -is [string]) {
        Assert-SafeRelativePath -PathValue $binVal -FieldName 'bin'
        $targets.Add($binVal)
        $binCount++
    }
    elseif ($binVal -is [System.Array] -and $binVal.Count -gt 0) {
        foreach ($entry in $binVal) {
            if ($entry -is [string]) {
                Assert-SafeRelativePath -PathValue $entry -FieldName 'bin'
                $targets.Add($entry)
                $binCount++
            }
            elseif ($entry -is [System.Array] -and $entry.Count -ge 1 -and $entry.Count -le 3) {
                foreach ($item in $entry) {
                    if (-not ($item -is [string]) -or [string]::IsNullOrWhiteSpace($item)) {
                        throw "Manifest 'bin' tuple entries must be non-empty strings"
                    }
                }
                Assert-SafeRelativePath -PathValue $entry[0] -FieldName 'bin[0]'
                $targets.Add($entry[0])
                $binCount++
            }
            else {
                throw "Manifest 'bin' contains an invalid entry (expected string or 1..3-element string tuple)"
            }
        }
    }
    else {
        throw "Manifest 'bin' must be a non-empty string or non-empty array"
    }
    if ($binCount -eq 0) {
        throw "Manifest 'bin' produced zero valid targets"
    }

    # Validate shortcuts (optional): array of [target, name, args?, icon?] (Scoop schema minItems=2, maxItems=4)
    if (Test-ObjHasProp -Obj $Manifest -Name 'shortcuts') {
        $scVal = Get-ObjProp -Obj $Manifest -Name 'shortcuts'
        if (-not ($scVal -is [System.Array]) -or $scVal.Count -eq 0) {
            throw "Manifest 'shortcuts' must be a non-empty array of [target, name] tuples"
        }
        foreach ($entry in $scVal) {
            if (-not ($entry -is [System.Array]) -or $entry.Count -lt 2 -or $entry.Count -gt 4) {
                throw "Manifest 'shortcuts' entry must be a 2..4-element string array [target, name, ...]"
            }
            foreach ($item in $entry) {
                if (-not ($item -is [string]) -or [string]::IsNullOrWhiteSpace($item)) {
                    throw "Manifest 'shortcuts' tuple entries must be non-empty strings"
                }
            }
            Assert-SafeRelativePath -PathValue $entry[0] -FieldName 'shortcuts[0]'
            $targets.Add($entry[0])
        }
    }

    # Validate persist (required): string OR array of (string | [src, dst]) with safe relative paths
    $persistVal = Get-ObjProp -Obj $Manifest -Name 'persist'
    if ($persistVal -is [string]) {
        Assert-SafeRelativePath -PathValue $persistVal -FieldName 'persist'
    }
    elseif ($persistVal -is [System.Array] -and $persistVal.Count -gt 0) {
        foreach ($entry in $persistVal) {
            if ($entry -is [string]) {
                Assert-SafeRelativePath -PathValue $entry -FieldName 'persist'
            }
            elseif ($entry -is [System.Array] -and $entry.Count -eq 2) {
                foreach ($item in $entry) {
                    if (-not ($item -is [string])) {
                        throw "Manifest 'persist' tuple entries must be strings"
                    }
                    Assert-SafeRelativePath -PathValue $item -FieldName 'persist'
                }
            }
            else {
                throw "Manifest 'persist' contains an invalid entry"
            }
        }
    }
    else {
        throw "Manifest 'persist' must be a non-empty string or non-empty array"
    }

    $uniqueTargets = @($targets | Select-Object -Unique)
    return ,$uniqueTargets
}

function Test-ZipMatchesManifest {
    param(
        [string]$ZipPath,
        [string]$ExpectedHash,
        [string]$ExpectedExtractDir,
        [string[]]$ExpectedRelativeTargets = @(),
        [string]$Label
    )
    if (-not (Test-Path -LiteralPath $ZipPath -PathType Leaf)) {
        throw "[$Label] ZIP file not found: $ZipPath"
    }
    if (-not $ExpectedRelativeTargets -or $ExpectedRelativeTargets.Count -eq 0) {
        throw "[$Label] Expected bin/shortcut targets list must not be empty"
    }
    $resolvedZip = (Resolve-Path -LiteralPath $ZipPath).Path
    $actualHash = (Get-FileHash -LiteralPath $resolvedZip -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $ExpectedHash.ToLowerInvariant()) {
        throw "[$Label] SHA-256 mismatch: expected $ExpectedHash, actual $actualHash"
    }
    $zip = [System.IO.Compression.ZipFile]::OpenRead($resolvedZip)
    try {
        $prefix = $ExpectedExtractDir.Replace('\', '/').TrimEnd('/') + "/"
        $fileEntries = New-Object System.Collections.Generic.List[string]
        foreach ($entry in $zip.Entries) {
            $rawName = $entry.FullName
            if ($rawName -match '[\x00-\x1F]') {
                throw "[$Label] Unsafe control character in ZIP entry: '$rawName'"
            }
            if ($rawName.Contains(':')) {
                throw "[$Label] Unsafe drive prefix or NTFS Alternate Data Stream in ZIP entry: '$rawName'"
            }
            $norm = $rawName.Replace('\', '/')
            if ($norm.StartsWith('/') -or ($norm.Split('/') -contains '..')) {
                throw "[$Label] Unsafe Zip-Slip path entry detected: '$rawName'"
            }
            # Only non-directory entries count as executable/file targets
            $isDir = $norm.EndsWith('/') -or [string]::IsNullOrEmpty($entry.Name)
            if (-not $isDir) {
                $fileEntries.Add($norm)
            }
        }
        $hits = @($fileEntries | Where-Object { $_.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) })
        if ($hits.Count -eq 0) {
            throw "[$Label] extract_dir '$ExpectedExtractDir' contains zero files inside ZIP"
        }
        foreach ($rel in $ExpectedRelativeTargets) {
            $needle = $prefix + $rel.Replace('\', '/').TrimStart('/')
            $matched = @($fileEntries | Where-Object { $_.Equals($needle, [StringComparison]::OrdinalIgnoreCase) })
            if ($matched.Count -eq 0) {
                throw "[$Label] expected bin/shortcut file target '$needle' not found inside ZIP"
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
        Assert-JsonNoDuplicateKeys -RawJson $raw
        $m = $raw | ConvertFrom-Json

        foreach ($req in @('$schema', 'version', 'description', 'homepage', 'license', 'notes', 'architecture', 'bin', 'persist', 'checkver', 'autoupdate')) {
            $val = Get-ObjProp -Obj $m -Name $req
            if ($null -eq $val -or ($val -is [string] -and [string]::IsNullOrWhiteSpace($val)) -or ($val -is [System.Array] -and $val.Count -eq 0)) {
                throw "Missing required field '$req'"
            }
        }
        if ([string]$m.'$schema' -notmatch '^https://raw\.githubusercontent\.com/ScoopInstaller/Scoop/master/schema\.json$') {
            throw "Unexpected `$schema URL: $($m.'$schema')"
        }
        if ([string]$m.homepage -notmatch '^https://github\.com/byahmadammar/[a-z0-9\-]+$') {
            throw "Unexpected homepage URL: $($m.homepage)"
        }
        if ([string]$m.version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+([\-+][0-9A-Za-z\.\-]+)?$') {
            throw "Invalid semver version: $($m.version)"
        }

        $archObj = Get-ObjProp -Obj $m -Name 'architecture'
        $a64 = Get-ObjProp -Obj $archObj -Name '64bit'
        if ($null -eq $a64 -or -not ($a64 -is [PSCustomObject])) {
            throw "Missing or invalid architecture.64bit object"
        }
        foreach ($sub in @('url', 'hash', 'extract_dir')) {
            $subVal = Get-ObjProp -Obj $a64 -Name $sub
            if (-not ($subVal -is [string]) -or [string]::IsNullOrWhiteSpace($subVal)) {
                throw "Missing or non-string architecture.64bit.$sub"
            }
        }

        $expectedUrlPrefix = "$($m.homepage)/releases/download/v$($m.version)/"
        Assert-SafeReleaseUrl -Url $a64.url -ExpectedPrefix $expectedUrlPrefix -Label "Release URL" -AllowedFilePattern '^[A-Za-z0-9][A-Za-z0-9._\-]*\.zip$'

        if ($a64.hash -cnotmatch '^[0-9a-f]{64}$') {
            throw "Hash must be 64 lowercase hex characters: '$($a64.hash)'"
        }
        Assert-SafeRelativePath -PathValue $a64.extract_dir -FieldName 'architecture.64bit.extract_dir'
        if ($a64.extract_dir.IndexOf($m.version, [StringComparison]::Ordinal) -lt 0) {
            throw "extract_dir '$($a64.extract_dir)' does not contain version '$($m.version)'"
        }

        $auObj = Get-ObjProp -Obj $m -Name 'autoupdate'
        $auArch = Get-ObjProp -Obj $auObj -Name 'architecture'
        $au64 = Get-ObjProp -Obj $auArch -Name '64bit'
        if ($null -eq $au64 -or -not ($au64 -is [PSCustomObject])) {
            throw "Missing or invalid autoupdate.architecture.64bit object"
        }
        $auUrl = Get-ObjProp -Obj $au64 -Name 'url'
        $auExtractDir = Get-ObjProp -Obj $au64 -Name 'extract_dir'
        if (-not ($auUrl -is [string]) -or [string]::IsNullOrWhiteSpace($auUrl)) {
            throw "Missing or non-string autoupdate.architecture.64bit.url"
        }
        if (-not ($auExtractDir -is [string]) -or [string]::IsNullOrWhiteSpace($auExtractDir)) {
            throw "Missing or non-string autoupdate.architecture.64bit.extract_dir"
        }
        if ($auUrl.Replace('$version', $m.version) -cne $a64.url) {
            throw "autoupdate url template does not expand to architecture.64bit.url"
        }
        if ($auExtractDir.Replace('$version', $m.version) -cne $a64.extract_dir) {
            throw "autoupdate extract_dir template does not expand to architecture.64bit.extract_dir"
        }

        # ALWAYS validate autoupdate.architecture.64bit.hash.url offline (including on PRs!)
        $sidecarUrl = $null
        $auHash = Get-ObjProp -Obj $au64 -Name 'hash'
        if ($null -ne $auHash) {
            if (-not ($auHash -is [PSCustomObject])) {
                throw "autoupdate.architecture.64bit.hash must be an object"
            }
            $auHashUrl = Get-ObjProp -Obj $auHash -Name 'url'
            if ($null -ne $auHashUrl) {
                if (-not ($auHashUrl -is [string]) -or [string]::IsNullOrWhiteSpace($auHashUrl)) {
                    throw "autoupdate.architecture.64bit.hash.url must be a non-empty string"
                }
                $sidecarUrl = $auHashUrl.Replace('$url', $a64.url).Replace('$version', $m.version)
                Assert-SafeReleaseUrl -Url $sidecarUrl -ExpectedPrefix $expectedUrlPrefix -Label "SHA-256 sidecar URL" -AllowedFilePattern '^[A-Za-z0-9][A-Za-z0-9._\-]*\.(sha256|sha256sum|txt)$'
            }
        }

        $binTargets = Get-ValidatedBinAndShortcutTargets -Manifest $m
        Write-Output "  [OK] Schema, UTF-8/LF, URL origin, path safety, autoupdate templates & SHA-256 format valid (v$($m.version))"

        if ($LocalZipMap.ContainsKey($pkg)) {
            $localZip = $LocalZipMap[$pkg]
            $count = Test-ZipMatchesManifest -ZipPath $localZip -ExpectedHash $a64.hash -ExpectedExtractDir $a64.extract_dir -ExpectedRelativeTargets $binTargets -Label "$pkg local ZIP"
            Write-Output "  [OK] Local ZIP verified: SHA-256 exact match + extract_dir '$($a64.extract_dir)' + bin/shortcuts ($count files)"
        }

        if ($VerifyRemoteUrls) {
            if (-not [string]::IsNullOrEmpty($sidecarUrl)) {
                $sidecarRaw = & curl.exe -fLsS --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 60 --retry 2 -- "$sidecarUrl"
                if ($LASTEXITCODE -ne 0) {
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
            }

            $tmpZip = Join-Path ([IO.Path]::GetTempPath()) "scoop_validate_${pkg}_$($m.version)_$([guid]::NewGuid().ToString('N')).zip"
            try {
                Write-Output "  Downloading $($a64.url)..."
                & curl.exe -fLsS --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 180 --retry 2 -o $tmpZip -- "$($a64.url)"
                if ($LASTEXITCODE -ne 0) {
                    throw "HTTP download failed (curl exit $LASTEXITCODE) for $($a64.url)"
                }
                $count = Test-ZipMatchesManifest -ZipPath $tmpZip -ExpectedHash $a64.hash -ExpectedExtractDir $a64.extract_dir -ExpectedRelativeTargets $binTargets -Label "$pkg remote ZIP"
                Write-Output "  [OK] Live remote ZIP verified: HTTP 200 + SHA-256 exact match + extract_dir '$($a64.extract_dir)' + bin/shortcuts ($count files)"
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
