<#
.SYNOPSIS
    Shared security, JSON parsing/formatting, URL origin, relative path, Scoop schema,
    and ZIP archive validation helpers for byahmadammar/scoop-bucket.
    Strictly compatible with both Windows PowerShell 5.1 and PowerShell 7+ (pwsh).
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

function Test-ObjHasProp {
    param($Obj, [string]$Name)
    if ($null -eq $Obj) { return $false }
    if ($Obj -is [string] -or $Obj -is [ValueType] -or $Obj -is [System.Array]) { return $false }
    return ($null -ne $Obj.PSObject.Properties[$Name])
}

function Get-ObjProp {
    param($Obj, [string]$Name)
    if (-not (Test-ObjHasProp -Obj $Obj -Name $Name)) { return $null }
    $val = $Obj.PSObject.Properties[$Name].Value
    if ($val -is [System.Array]) { return ,$val }
    return $val
}

function Assert-JsonNoDuplicateKeys {
    param(
        [string]$RawJson,
        [string]$SourceLabel = ""
    )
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
                            if ($hex -notmatch '^[0-9A-Fa-f]{4}$') {
                                throw "Invalid \u hex escape '$hex' in JSON string"
                            }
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
                    $suffix = if ([string]::IsNullOrWhiteSpace($SourceLabel)) { "" } else { " in $SourceLabel" }
                    throw "Duplicate JSON key '$key' detected (case-insensitive PowerShell property collision)$suffix"
                }
                $expectKey = $false
            }
            continue
        }
        switch ($ch) {
            '{' {
                $containers.Push('obj')
                $keySets.Push((New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)))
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
    param(
        [string]$JsonText,
        [string]$SourceLabel = ""
    )
    Assert-JsonNoDuplicateKeys -RawJson $JsonText -SourceLabel $SourceLabel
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

function Test-WindowsReservedDeviceName {
    param([string]$Segment)
    if ([string]::IsNullOrEmpty($Segment)) { return $false }
    $dotIdx = $Segment.IndexOf('.')
    $stem = if ($dotIdx -ge 0) { $Segment.Substring(0, $dotIdx) } else { $Segment }
    $stem = $stem.TrimEnd(' ')
    return ($stem -match '^(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$')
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
    foreach ($seg in $norm.Split('/')) {
        if ([string]::IsNullOrWhiteSpace($seg) -or $seg -eq '.' -or $seg -eq '..') {
            throw "Field '$FieldName' contains unsafe path segment '$seg' in '$PathValue'"
        }
        if ($seg.EndsWith('.') -or $seg.EndsWith(' ')) {
            throw "Field '$FieldName' contains trailing dot or space in path segment '$seg' in '$PathValue'"
        }
        if (Test-WindowsReservedDeviceName -Segment $seg) {
            throw "Field '$FieldName' contains Windows reserved device name '$seg' in '$PathValue'"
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
    if ([string]::IsNullOrWhiteSpace($suffix) -or $suffix -cnotmatch $AllowedFilePattern) {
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

function Assert-ValidSchema {
    param([string]$SchemaUrl)
    if ([string]::IsNullOrWhiteSpace($SchemaUrl) -or
        $SchemaUrl -cnotmatch '^https://raw\.githubusercontent\.com/ScoopInstaller/Scoop/master/schema\.json$') {
        throw "Unexpected `$schema URL: '$SchemaUrl'"
    }
}

function Assert-ValidHomepage {
    param([string]$Homepage)
    if ([string]::IsNullOrWhiteSpace($Homepage) -or
        $Homepage -cnotmatch '^https://github\.com/byahmadammar/[a-z0-9][a-z0-9_\-]*$') {
        throw "Unexpected homepage URL: '$Homepage'"
    }
}

function Assert-ValidCheckver {
    param(
        $Checkver,
        [string]$Homepage = ""
    )
    if ($null -eq $Checkver) {
        throw "Missing required field 'checkver'"
    }
    if ($Checkver -is [string]) {
        if ($Checkver -cne 'github') {
            throw "Invalid checkver string '$Checkver' (expected 'github' or validated HTTPS GitHub checkver object)"
        }
        return
    }
    if ($Checkver -is [PSCustomObject]) {
        $hasGh = Test-ObjHasProp -Obj $Checkver -Name 'github'
        $hasUrl = Test-ObjHasProp -Obj $Checkver -Name 'url'
        if (-not $hasGh -and -not $hasUrl) {
            throw "Invalid checkver object: must define an HTTPS GitHub 'github' or 'url' property"
        }
        if ($hasGh) {
            $ghVal = Get-ObjProp -Obj $Checkver -Name 'github'
            if (-not ($ghVal -is [string]) -or
                $ghVal -cnotmatch '^https://github\.com/byahmadammar/[a-z0-9][a-z0-9_\-]*$') {
                throw "Invalid checkver.github URL: '$ghVal' (must match https://github.com/byahmadammar/<repo>)"
            }
            if (-not [string]::IsNullOrEmpty($Homepage) -and $ghVal -cne $Homepage) {
                throw "checkver.github '$ghVal' must match manifest homepage '$Homepage'"
            }
        }
        if ($hasUrl) {
            $urlVal = Get-ObjProp -Obj $Checkver -Name 'url'
            if (-not ($urlVal -is [string]) -or [string]::IsNullOrWhiteSpace($urlVal)) {
                throw "Invalid checkver.url: must be a non-empty HTTPS GitHub URL"
            }
            $parsed = $null
            if (-not [Uri]::TryCreate($urlVal, [UriKind]::Absolute, [ref]$parsed) -or
                $parsed.Scheme -cne 'https' -or
                -not [string]::IsNullOrEmpty($parsed.UserInfo) -or
                -not [string]::IsNullOrEmpty($parsed.Fragment) -or
                $parsed.AbsoluteUri -cne $urlVal -or
                ($urlVal.Replace('\', '/').Split('/') -contains '..')) {
                throw "Invalid checkver.url '$urlVal' (must be a canonical traversal-free HTTPS URI)"
            }
            $validGhRepo = ($parsed.Host -ceq 'github.com' -and $parsed.AbsolutePath -cmatch '^/byahmadammar/[a-z0-9][a-z0-9_\-]*(/|$)')
            $validGhApi  = ($parsed.Host -ceq 'api.github.com' -and $parsed.AbsolutePath -cmatch '^/repos/byahmadammar/[a-z0-9][a-z0-9_\-]*(/|$)')
            if (-not ($validGhRepo -or $validGhApi)) {
                throw "Disallowed checkver.url origin or repository path: '$urlVal' (must target byahmadammar on github.com or api.github.com)"
            }
        }
        return
    }
    throw "Invalid checkver field type (expected 'github' or HTTPS GitHub object)"
}

function Get-ValidatedBinAndShortcutTargets {
    param($Manifest)
    $targets = New-Object System.Collections.Generic.List[string]

    # Validate bin (required): string OR array of (string | [target, alias?, args?])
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
                if ($entry.Count -ge 2) {
                    Assert-SafeRelativePath -PathValue $entry[1] -FieldName 'bin[1]'
                }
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
            if ($entry.Count -ge 4) {
                Assert-SafeRelativePath -PathValue $entry[3] -FieldName 'shortcuts[3]'
            }
            $targets.Add($entry[0])
        }
    }

    # Validate persist (optional for stateless CLIs; strictly validated whenever present)
    if (Test-ObjHasProp -Obj $Manifest -Name 'persist') {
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
            throw "Manifest 'persist', when present, must be a non-empty string or non-empty array"
        }
    }

    [string[]]$uniqueTargets = @($targets | Select-Object -Unique)
    return ,$uniqueTargets
}

function Test-ZipMatchesManifest {
    param(
        [string]$ZipPath,
        [string]$ExpectedHash,
        [string]$ExpectedExtractDir = "",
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
        $hasExtractDir = -not [string]::IsNullOrWhiteSpace($ExpectedExtractDir)
        $prefix = if ($hasExtractDir) { $ExpectedExtractDir.Replace('\', '/').TrimEnd('/') + "/" } else { "" }
        $fileEntries = New-Object System.Collections.Generic.List[string]
        foreach ($entry in $zip.Entries) {
            $rawName = $entry.FullName
            if ([string]::IsNullOrEmpty($rawName)) {
                throw "[$Label] Empty ZIP entry path detected"
            }
            if ($rawName -match '[\x00-\x1F]') {
                throw "[$Label] Unsafe control character in ZIP entry: '$rawName'"
            }
            if ($rawName.Contains(':')) {
                throw "[$Label] Unsafe drive prefix or NTFS Alternate Data Stream in ZIP entry: '$rawName'"
            }
            # Reject Unix symlink mode bits (POSIX S_IFMT 0xF000 == S_IFLNK 0xA000 in upper 16 bits of ExternalAttributes)
            $unixModeType = (($entry.ExternalAttributes -shr 16) -band 0xF000)
            if ($unixModeType -eq 0xA000) {
                throw "[$Label] Unsafe Unix symlink entry (ExternalAttributes mode 0xA000) in ZIP: '$rawName'"
            }
            $norm = $rawName.Replace('\', '/')
            if ($norm.StartsWith('/')) {
                throw "[$Label] Unsafe Zip-Slip path entry detected: '$rawName'"
            }
            $isDir = $norm.EndsWith('/') -or [string]::IsNullOrEmpty($entry.Name)
            $segmentSource = if ($norm.EndsWith('/')) { $norm.Substring(0, $norm.Length - 1) } else { $norm }
            if ([string]::IsNullOrEmpty($segmentSource)) {
                throw "[$Label] Unsafe empty ZIP directory entry detected: '$rawName'"
            }
            foreach ($seg in $segmentSource.Split('/')) {
                if ($seg -eq '' -or $seg -eq '.' -or $seg -eq '..') {
                    throw "[$Label] Unsafe Zip-Slip path entry detected: '$rawName'"
                }
                if ($seg.EndsWith('.') -or $seg.EndsWith(' ')) {
                    throw "[$Label] Unsafe trailing dot or space in ZIP path segment '$seg': '$rawName'"
                }
                if (Test-WindowsReservedDeviceName -Segment $seg) {
                    throw "[$Label] Unsafe Windows reserved device name '$seg' in ZIP entry: '$rawName'"
                }
            }
            # Only non-directory entries count as executable/file targets
            if (-not $isDir) {
                $fileEntries.Add($norm)
            }
        }

        if ($hasExtractDir) {
            $hits = @($fileEntries | Where-Object { $_.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) })
            if ($hits.Count -eq 0) {
                $topDirs = @($fileEntries | ForEach-Object { ($_.Split('/'))[0] } | Select-Object -Unique) -join ", "
                throw "[$Label] extract_dir '$ExpectedExtractDir' contains zero files inside ZIP (top-level entries: $topDirs)"
            }
        }
        else {
            $hits = @($fileEntries)
            if ($hits.Count -eq 0) {
                throw "[$Label] ZIP archive contains zero files"
            }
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

function Resolve-CurlBinary {
    $winCurl = Get-Command -Name 'curl.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $winCurl) { return $winCurl.Source }
    $unixCurl = Get-Command -Name 'curl' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $unixCurl) { return $unixCurl.Source }
    throw "Required 'curl' application executable not found on PATH"
}

Export-ModuleMember -Function @(
    'Test-ObjHasProp',
    'Get-ObjProp',
    'Assert-JsonNoDuplicateKeys',
    'ConvertFrom-ScoopJsonPreserveStrings',
    'ConvertTo-JsonStringLiteral',
    'Format-ScoopJson',
    'Test-WindowsReservedDeviceName',
    'Assert-SafeRelativePath',
    'Assert-SafeReleaseUrl',
    'Assert-ValidSchema',
    'Assert-ValidHomepage',
    'Assert-ValidCheckver',
    'Get-ValidatedBinAndShortcutTargets',
    'Test-ZipMatchesManifest',
    'Resolve-CurlBinary'
)
