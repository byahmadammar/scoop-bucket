<#
.SYNOPSIS
    Validates a local Portable release ZIP, verifies its internal extract_dir and file-only
    bin/shortcuts targets (blocking Zip-Slip, NTFS ADS, off-origin URLs, and path traversal),
    computes its SHA-256 digest, and atomically updates (or dry-runs via -WhatIf) the
    corresponding Scoop manifest with deterministic 4-space LF JSON formatting across PowerShell 5.1 and 7+.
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

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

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
    param([string]$JsonText)
    $containers = New-Object System.Collections.Generic.Stack[string]
    $keySets = New-Object System.Collections.Generic.Stack[object]
    $expectKey = $false
    $len = $JsonText.Length
    $i = 0

    while ($i -lt $len) {
        $ch = $JsonText[$i]
        if ($ch -eq ' ' -or $ch -eq "`t" -or $ch -eq "`n" -or $ch -eq "`r") { $i++; continue }
        if ($ch -eq '"') {
            $i++
            $sb = New-Object System.Text.StringBuilder
            $closed = $false
            while ($i -lt $len) {
                $c = $JsonText[$i]
                if ($c -eq '"') { $i++; $closed = $true; break }
                if ($c -eq '\') {
                    $i++
                    if ($i -ge $len) { throw "Unterminated escape sequence in JSON string" }
                    $esc = $JsonText[$i]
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
                            [void]$sb.Append([char][Convert]::ToInt32($JsonText.Substring($i + 1, 4), 16))
                            $i += 5
                        }
                        default { [void]$sb.Append($esc); $i++ }
                    }
                }
                else { [void]$sb.Append($c); $i++ }
            }
            if (-not $closed) { throw "Unterminated JSON string literal" }
            if ($containers.Count -gt 0 -and $containers.Peek() -eq 'obj' -and $expectKey) {
                $key = $sb.ToString()
                if (-not $keySets.Peek().Add($key)) {
                    throw "Duplicate JSON key '$key' detected in $resolvedManifest"
                }
                $expectKey = $false
            }
            continue
        }
        switch ($ch) {
            '{' { $containers.Push('obj'); $keySets.Push((New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal))); $expectKey = $true }
            '}' { if ($containers.Count -gt 0 -and $containers.Peek() -eq 'obj') { [void]$containers.Pop(); [void]$keySets.Pop() }; $expectKey = $false }
            '[' { $containers.Push('arr'); $expectKey = $false }
            ']' { if ($containers.Count -gt 0 -and $containers.Peek() -eq 'arr') { [void]$containers.Pop() }; $expectKey = $false }
            ':' { $expectKey = $false }
            ',' { if ($containers.Count -gt 0 -and $containers.Peek() -eq 'obj') { $expectKey = $true } }
        }
        $i++
    }
}

function ConvertFrom-JsonElementPreserveStrings {
    param([System.Text.Json.JsonElement]$Element)
    switch ($Element.ValueKind) {
        ([System.Text.Json.JsonValueKind]::Object) {
            $ht = [ordered]@{}
            foreach ($prop in $Element.EnumerateObject()) {
                $ht[$prop.Name] = ConvertFrom-JsonElementPreserveStrings -Element $prop.Value
            }
            return [PSCustomObject]$ht
        }
        ([System.Text.Json.JsonValueKind]::Array) {
            $list = New-Object System.Collections.Generic.List[object]
            foreach ($item in $Element.EnumerateArray()) {
                $list.Add((ConvertFrom-JsonElementPreserveStrings -Element $item))
            }
            return ,($list.ToArray())
        }
        ([System.Text.Json.JsonValueKind]::String) { return $Element.GetString() }
        ([System.Text.Json.JsonValueKind]::Number) {
            $l = [long]0
            if ($Element.TryGetInt64([ref]$l)) { return $l }
            $d = [decimal]0
            if ($Element.TryGetDecimal([ref]$d)) { return $d }
            return $Element.GetDouble()
        }
        ([System.Text.Json.JsonValueKind]::True) { return $true }
        ([System.Text.Json.JsonValueKind]::False) { return $false }
        ([System.Text.Json.JsonValueKind]::Null) { return $null }
        default { return $Element.GetRawText() }
    }
}

function ConvertFrom-ScoopJsonPreserveStrings {
    param([string]$JsonText)
    Assert-JsonNoDuplicateKeys -JsonText $JsonText
    if ($PSVersionTable.PSVersion.Major -ge 7) {
        # System.Text.Json never coerces ISO-8601 strings into [DateTime] (preventing locale corruption)
        $doc = [System.Text.Json.JsonDocument]::Parse($JsonText)
        try {
            return ConvertFrom-JsonElementPreserveStrings -Element $doc.RootElement
        }
        finally {
            $doc.Dispose()
        }
    }
    return ($JsonText | ConvertFrom-Json)
}

function Assert-SafeRelativePath {
    param([string]$PathValue, [string]$FieldName)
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
    foreach ($seg in $norm.Split('/')) {
        if ([string]::IsNullOrWhiteSpace($seg) -or $seg -eq '.' -or $seg -eq '..') {
            throw "Field '$FieldName' contains unsafe path segment '$seg' in '$PathValue'"
        }
    }
}

function Assert-SafeReleaseUrl {
    param([string]$Url, [string]$ExpectedPrefix, [string]$Label, [string]$AllowedFilePattern)
    if ([string]::IsNullOrWhiteSpace($Url) -or -not $Url.StartsWith($ExpectedPrefix, [StringComparison]::Ordinal)) {
        throw "$Label '$Url' must start with '$ExpectedPrefix'"
    }
    $suffix = $Url.Substring($ExpectedPrefix.Length)
    if ([string]::IsNullOrWhiteSpace($suffix) -or $suffix -notmatch $AllowedFilePattern) {
        throw "$Label '$Url' has unsafe or disallowed release asset path segment '$suffix'"
    }
    $parsed = $null
    if (-not [Uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$parsed) -or
        $parsed.Scheme -cne 'https' -or $parsed.Host -cne 'github.com' -or
        -not [string]::IsNullOrEmpty($parsed.UserInfo) -or
        -not [string]::IsNullOrEmpty($parsed.Query) -or
        -not [string]::IsNullOrEmpty($parsed.Fragment) -or
        $parsed.AbsoluteUri -cne $Url) {
        throw "$Label failed canonical HTTPS GitHub URI verification: '$Url'"
    }
}

function Get-ExpectedBinTargets {
    param($ManifestObj)
    $targets = New-Object System.Collections.Generic.List[string]
    $binVal = Get-ObjProp -Obj $ManifestObj -Name 'bin'
    if ($binVal -is [string]) {
        Assert-SafeRelativePath -PathValue $binVal -FieldName 'bin'
        $targets.Add($binVal)
    }
    elseif ($binVal -is [System.Array] -and $binVal.Count -gt 0) {
        foreach ($entry in $binVal) {
            if ($entry -is [string]) {
                Assert-SafeRelativePath -PathValue $entry -FieldName 'bin'
                $targets.Add($entry)
            }
            elseif ($entry -is [System.Array] -and $entry.Count -ge 1 -and $entry.Count -le 3 -and $entry[0] -is [string]) {
                Assert-SafeRelativePath -PathValue $entry[0] -FieldName 'bin[0]'
                $targets.Add($entry[0])
            }
            else {
                throw "Manifest 'bin' contains an invalid entry"
            }
        }
    }
    else {
        throw "Manifest 'bin' must be a non-empty string or array"
    }

    if (Test-ObjHasProp -Obj $ManifestObj -Name 'shortcuts') {
        $scVal = Get-ObjProp -Obj $ManifestObj -Name 'shortcuts'
        if (-not ($scVal -is [System.Array]) -or $scVal.Count -eq 0) {
            throw "Manifest 'shortcuts' must be a non-empty array"
        }
        foreach ($entry in $scVal) {
            if (-not ($entry -is [System.Array]) -or $entry.Count -lt 2 -or $entry.Count -gt 4 -or -not ($entry[0] -is [string])) {
                throw "Manifest 'shortcuts' entry must be a 2..4-element string array [target, name, ...]"
            }
            Assert-SafeRelativePath -PathValue $entry[0] -FieldName 'shortcuts[0]'
            $targets.Add($entry[0])
        }
    }

    if ($targets.Count -eq 0) {
        throw "Manifest produced zero bin/shortcut targets"
    }
    $unique = @($targets | Select-Object -Unique)
    return ,$unique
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
    if ($Value -is [DateTime] -or $Value -is [DateTimeOffset]) {
        return (ConvertTo-JsonStringLiteral -Value $Value.ToString('o', [Globalization.CultureInfo]::InvariantCulture))
    }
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

$manifest = ConvertFrom-ScoopJsonPreserveStrings -JsonText $rawJson

$homepage = Get-ObjProp -Obj $manifest -Name 'homepage'
if (-not ($homepage -is [string]) -or $homepage -notmatch '^https://github\.com/byahmadammar/[a-z0-9\-]+$') {
    throw "Manifest $resolvedManifest has invalid homepage: '$homepage'"
}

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
$extractTemplate = Get-ObjProp -Obj $au64 -Name 'extract_dir'
if (-not ($urlTemplate -is [string]) -or [string]::IsNullOrWhiteSpace($urlTemplate)) {
    throw "Manifest $resolvedManifest missing autoupdate.architecture.64bit.url template."
}
if (-not ($extractTemplate -is [string]) -or [string]::IsNullOrWhiteSpace($extractTemplate)) {
    throw "Manifest $resolvedManifest missing autoupdate.architecture.64bit.extract_dir template."
}

$newUrl = $urlTemplate.Replace('$version', $Version)
$newExtractDir = $extractTemplate.Replace('$version', $Version)
$expectedUrlPrefix = "$homepage/releases/download/v$Version/"

Assert-SafeReleaseUrl -Url $newUrl -ExpectedPrefix $expectedUrlPrefix -Label "Expanded release URL" -AllowedFilePattern '^[A-Za-z0-9][A-Za-z0-9._\-]*\.zip$'
Assert-SafeRelativePath -PathValue $newExtractDir -FieldName 'expanded extract_dir'
if ($newExtractDir.IndexOf($Version, [StringComparison]::Ordinal) -lt 0) {
    throw "Expanded extract_dir '$newExtractDir' does not contain version '$Version'."
}

$auHash = Get-ObjProp -Obj $au64 -Name 'hash'
if ($null -ne $auHash) {
    $auHashUrl = Get-ObjProp -Obj $auHash -Name 'url'
    if ($null -ne $auHashUrl) {
        $expandedSidecar = ([string]$auHashUrl).Replace('$url', $newUrl).Replace('$version', $Version)
        Assert-SafeReleaseUrl -Url $expandedSidecar -ExpectedPrefix $expectedUrlPrefix -Label "Expanded SHA-256 sidecar URL" -AllowedFilePattern '^[A-Za-z0-9][A-Za-z0-9._\-]*\.(sha256|sha256sum|txt)$'
    }
}

$binTargets = Get-ExpectedBinTargets -ManifestObj $manifest

# Inspect ZIP entries for Zip-Slip, NTFS ADS, extract_dir, and file-only bin/shortcuts targets
$zip = [System.IO.Compression.ZipFile]::OpenRead($resolvedZip)
try {
    $expectedPrefix = ($newExtractDir.Replace('\', '/').TrimEnd('/') + "/")
    $fileEntries = New-Object System.Collections.Generic.List[string]
    foreach ($entry in $zip.Entries) {
        $rawName = $entry.FullName
        if ($rawName -match '[\x00-\x1F]') {
            throw "Unsafe control character in ZIP entry '$rawName' inside '$resolvedZip'"
        }
        if ($rawName.Contains(':')) {
            throw "Unsafe drive prefix or NTFS Alternate Data Stream detected in '$resolvedZip': '$rawName'"
        }
        $norm = $rawName.Replace('\', '/')
        if ($norm.StartsWith('/') -or ($norm.Split('/') -contains '..')) {
            throw "Unsafe Zip-Slip path entry detected in '$resolvedZip': '$rawName'"
        }
        $isDir = $norm.EndsWith('/') -or [string]::IsNullOrEmpty($entry.Name)
        if (-not $isDir) {
            $fileEntries.Add($norm)
        }
    }
    $matchedEntries = @($fileEntries | Where-Object { $_.StartsWith($expectedPrefix, [StringComparison]::OrdinalIgnoreCase) })
    if ($matchedEntries.Count -eq 0) {
        $topDirs = @($fileEntries | ForEach-Object { ($_.Split('/'))[0] } | Select-Object -Unique) -join ", "
        throw "ZIP '$resolvedZip' contains zero files under expected extract_dir '$newExtractDir'. Found top-level entries: $topDirs"
    }
    foreach ($rel in $binTargets) {
        $needle = $expectedPrefix + $rel.Replace('\', '/').TrimStart('/')
        $matched = @($fileEntries | Where-Object { $_.Equals($needle, [StringComparison]::OrdinalIgnoreCase) })
        if ($matched.Count -eq 0) {
            throw "ZIP '$resolvedZip' does not contain expected bin/shortcut file target '$needle'."
        }
    }
    Write-Output "Verified extract_dir '$newExtractDir' and bin/shortcuts files inside ZIP ($($matchedEntries.Count) files)."
}
finally {
    $zip.Dispose()
}

$actualSha = (Get-FileHash -LiteralPath $resolvedZip -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualSha -cnotmatch '^[0-9a-f]{64}$') {
    throw "Computed SHA-256 is malformed: $actualSha"
}

$manifest.version = $Version
$manifest.architecture.'64bit'.url = $newUrl
$manifest.architecture.'64bit'.hash = $actualSha
$manifest.architecture.'64bit'.extract_dir = $newExtractDir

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
    Write-Output "  extract_dir: $newExtractDir"
}
