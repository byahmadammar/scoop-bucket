<#
.SYNOPSIS
    Adversarial regression test suite for Validate-Manifests.ps1 and Update-ScoopManifest.ps1.
    Runs cleanly on both Windows PowerShell 5.1 and PowerShell 7+ (pwsh).
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$scriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$repoRoot   = Split-Path -Parent $scriptRoot
$validator  = Join-Path $scriptRoot "Validate-Manifests.ps1"
$updater    = Join-Path $scriptRoot "Update-ScoopManifest.ps1"
$tmpRoot    = Join-Path ([IO.Path]::GetTempPath()) ("scoop_tests_" + [guid]::NewGuid().ToString("N"))

New-Item -ItemType Directory -Path $tmpRoot | Out-Null

$script:passed = 0
$script:failed = 0

function Write-Utf8NoBomLF {
    param([string]$Path, [string]$Text)
    [IO.File]::WriteAllText($Path, $Text.Replace("`r`n", "`n"), [Text.UTF8Encoding]::new($false))
}

function New-TestZip {
    param([string]$ZipPath, [hashtable]$Entries)
    if (Test-Path -LiteralPath $ZipPath) { Remove-Item -LiteralPath $ZipPath -Force }
    $zip = [System.IO.Compression.ZipFile]::Open($ZipPath, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($k in $Entries.Keys) {
            $e = $zip.CreateEntry($k)
            if ($null -ne $Entries[$k]) {
                $sw = New-Object System.IO.StreamWriter($e.Open())
                $sw.Write($Entries[$k])
                $sw.Dispose()
            }
        }
    }
    finally {
        $zip.Dispose()
    }
}

function Assert-ValidatorFails {
    param(
        [string]$Name,
        [string]$BucketDir,
        [string]$ExpectedPattern,
        [hashtable]$LocalZipMap = @{}
    )
    $threw = $false
    $msg = ""
    try {
        $p = @{ BucketDir = $BucketDir }
        if ($LocalZipMap.Count -gt 0) { $p.LocalZipMap = $LocalZipMap }
        & $validator @p | Out-Null
    }
    catch {
        $threw = $true
        $msg = $_.Exception.Message
    }
    if (-not $threw) {
        $script:failed++
        Write-Output "  [FAIL] $Name - expected validator failure, but it PASSED!"
    }
    elseif ($ExpectedPattern -and $msg -notmatch $ExpectedPattern) {
        $script:failed++
        Write-Output "  [FAIL] $Name - unexpected error message: $msg (expected /$ExpectedPattern/)"
    }
    else {
        $script:passed++
        Write-Output "  [PASS] $Name"
    }
}

function Assert-Condition {
    param([string]$Name, [bool]$Condition, [string]$Detail = "")
    if ($Condition) {
        $script:passed++
        Write-Output "  [PASS] $Name"
    }
    else {
        $script:failed++
        Write-Output "  [FAIL] $Name $Detail"
    }
}

try {
    Write-Output "=== Running Scoop Adversarial Regression Suite (PowerShell $($PSVersionTable.PSVersion)) ==="

    # 1. Production bucket passes validation
    & $validator | Out-Null
    Assert-Condition -Name "Production bucket manifests pass validation" -Condition $true

    # 2. URL path-traversal bypass (../attacker/malware) MUST be rejected
    $d = Join-Path $tmpRoot "t_url_trav"; New-Item -ItemType Directory -Path $d | Out-Null
    Write-Utf8NoBomLF (Join-Path $d "evil.json") @'
{
    "$schema": "https://raw.githubusercontent.com/ScoopInstaller/Scoop/master/schema.json",
    "version": "1.0.0",
    "description": "URL traversal",
    "homepage": "https://github.com/byahmadammar/evil",
    "license": "MIT",
    "notes": ["note"],
    "architecture": {
        "64bit": {
            "url": "https://github.com/byahmadammar/evil/releases/download/v1.0.0/../../../../attacker/malware/releases/download/v1.0.0/evil.zip",
            "hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "extract_dir": "Evil-v1.0.0-Portable"
        }
    },
    "bin": "evil.exe",
    "persist": "data",
    "checkver": "github",
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "https://github.com/byahmadammar/evil/releases/download/v$version/../../../../attacker/malware/releases/download/v$version/evil.zip",
                "extract_dir": "Evil-v$version-Portable"
            }
        }
    }
}
'@
    Assert-ValidatorFails -Name "Blocks URL path-traversal origin escape" -BucketDir $d -ExpectedPattern "unsafe or disallowed release asset path"

    # 3. Off-origin autoupdate.hash.url MUST be rejected OFFLINE (PR mode, without -VerifyRemoteUrls)
    $d = Join-Path $tmpRoot "t_hash_url"; New-Item -ItemType Directory -Path $d | Out-Null
    Write-Utf8NoBomLF (Join-Path $d "evil.json") @'
{
    "$schema": "https://raw.githubusercontent.com/ScoopInstaller/Scoop/master/schema.json",
    "version": "1.0.0",
    "description": "Off-origin hash sidecar",
    "homepage": "https://github.com/byahmadammar/evil",
    "license": "MIT",
    "notes": ["note"],
    "architecture": {
        "64bit": {
            "url": "https://github.com/byahmadammar/evil/releases/download/v1.0.0/Evil-v1.0.0.zip",
            "hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "extract_dir": "Evil-v1.0.0-Portable"
        }
    },
    "bin": "evil.exe",
    "persist": "data",
    "checkver": "github",
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "https://github.com/byahmadammar/evil/releases/download/v$version/Evil-v$version.zip",
                "hash": { "url": "https://evil.example/evil.sha256" },
                "extract_dir": "Evil-v$version-Portable"
            }
        }
    }
}
'@
    Assert-ValidatorFails -Name "Blocks off-origin autoupdate.hash.url offline (PR mode)" -BucketDir $d -ExpectedPattern "SHA-256 sidecar URL"

    # 4. Path traversal in extract_dir, bin, shortcuts, persist MUST be rejected
    foreach ($case in @(
        @{ id="extract_dir"; field='"extract_dir": "../../1.0.0"'; au='"extract_dir": "../../$version"'; bin='"evil.exe"'; sc='[["evil.exe", "Evil"]]'; per='"data"' },
        @{ id="bin";         field='"extract_dir": "Evil-v1.0.0"'; au='"extract_dir": "Evil-v$version"'; bin='"..\\..\\Windows\\System32\\cmd.exe"'; sc='[["evil.exe", "Evil"]]'; per='"data"' },
        @{ id="shortcuts";   field='"extract_dir": "Evil-v1.0.0"'; au='"extract_dir": "Evil-v$version"'; bin='"evil.exe"'; sc='[["C:\\Windows\\System32\\calc.exe", "Calc"]]'; per='"data"' },
        @{ id="persist";     field='"extract_dir": "Evil-v1.0.0"'; au='"extract_dir": "Evil-v$version"'; bin='"evil.exe"'; sc='[["evil.exe", "Evil"]]'; per='"..\\..\\AppData"' }
    )) {
        $dc = Join-Path $tmpRoot ("t_trav_" + $case.id); New-Item -ItemType Directory -Path $dc | Out-Null
        Write-Utf8NoBomLF (Join-Path $dc "evil.json") @"
{
    "`$schema": "https://raw.githubusercontent.com/ScoopInstaller/Scoop/master/schema.json",
    "version": "1.0.0",
    "description": "Path traversal test",
    "homepage": "https://github.com/byahmadammar/evil",
    "license": "MIT",
    "notes": ["note"],
    "architecture": {
        "64bit": {
            "url": "https://github.com/byahmadammar/evil/releases/download/v1.0.0/Evil-v1.0.0.zip",
            "hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            $($case.field)
        }
    },
    "bin": $($case.bin),
    "shortcuts": $($case.sc),
    "persist": $($case.per),
    "checkver": "github",
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "https://github.com/byahmadammar/evil/releases/download/v`$version/Evil-v`$version.zip",
                $($case.au)
            }
        }
    }
}
"@
        Assert-ValidatorFails -Name "Blocks path traversal in $($case.id)" -BucketDir $dc -ExpectedPattern "unsafe path segment|drive letters"
    }

    # 5. Malformed bin=[{}] and invalid 1-element shortcuts=[["evil.exe"]] MUST be rejected
    $d = Join-Path $tmpRoot "t_badbin"; New-Item -ItemType Directory -Path $d | Out-Null
    Write-Utf8NoBomLF (Join-Path $d "evil.json") @'
{
    "$schema": "https://raw.githubusercontent.com/ScoopInstaller/Scoop/master/schema.json",
    "version": "1.0.0",
    "description": "Bad bin",
    "homepage": "https://github.com/byahmadammar/evil",
    "license": "MIT",
    "notes": ["note"],
    "architecture": {
        "64bit": {
            "url": "https://github.com/byahmadammar/evil/releases/download/v1.0.0/Evil-v1.0.0.zip",
            "hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "extract_dir": "Evil-v1.0.0-Portable"
        }
    },
    "bin": [{}],
    "persist": "data",
    "checkver": "github",
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "https://github.com/byahmadammar/evil/releases/download/v$version/Evil-v$version.zip",
                "extract_dir": "Evil-v$version-Portable"
            }
        }
    }
}
'@
    Assert-ValidatorFails -Name "Blocks malformed bin=[{}]" -BucketDir $d -ExpectedPattern "invalid entry"

    $d = Join-Path $tmpRoot "t_badsc"; New-Item -ItemType Directory -Path $d | Out-Null
    Write-Utf8NoBomLF (Join-Path $d "evil.json") @'
{
    "$schema": "https://raw.githubusercontent.com/ScoopInstaller/Scoop/master/schema.json",
    "version": "1.0.0",
    "description": "Bad shortcuts",
    "homepage": "https://github.com/byahmadammar/evil",
    "license": "MIT",
    "notes": ["note"],
    "architecture": {
        "64bit": {
            "url": "https://github.com/byahmadammar/evil/releases/download/v1.0.0/Evil-v1.0.0.zip",
            "hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "extract_dir": "Evil-v1.0.0-Portable"
        }
    },
    "bin": "evil.exe",
    "shortcuts": [["evil.exe"]],
    "persist": "data",
    "checkver": "github",
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "https://github.com/byahmadammar/evil/releases/download/v$version/Evil-v$version.zip",
                "extract_dir": "Evil-v$version-Portable"
            }
        }
    }
}
'@
    Assert-ValidatorFails -Name "Blocks 1-element shortcuts tuple (Scoop schema minItems=2)" -BucketDir $d -ExpectedPattern "2\.\.4-element"

    # 6. Duplicate JSON key (both literal and \u-escaped) MUST be rejected
    $d = Join-Path $tmpRoot "t_dupkey"; New-Item -ItemType Directory -Path $d | Out-Null
    Write-Utf8NoBomLF (Join-Path $d "dup.json") @'
{
    "$schema": "https://raw.githubusercontent.com/ScoopInstaller/Scoop/master/schema.json",
    "version": "1.0.0",
    "description": "Dup key",
    "homepage": "https://github.com/byahmadammar/dup",
    "license": "MIT",
    "notes": ["note"],
    "architecture": {
        "64bit": {
            "url": "https://github.com/byahmadammar/dup/releases/download/v1.0.0/Dup-v1.0.0.zip",
            "hash": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "\u0068ash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "extract_dir": "Dup-v1.0.0-Portable"
        }
    },
    "bin": "dup.exe",
    "persist": "data",
    "checkver": "github",
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "https://github.com/byahmadammar/dup/releases/download/v$version/Dup-v$version.zip",
                "extract_dir": "Dup-v$version-Portable"
            }
        }
    }
}
'@
    Assert-ValidatorFails -Name "Blocks duplicate JSON keys including \\u-escaped key smuggling" -BucketDir $d -ExpectedPattern "Duplicate JSON key"

    # 7. StrictMode safety: autoupdate.hash without .url (e.g. {"mode":"extract"}) MUST NOT crash
    $d = Join-Path $tmpRoot "t_hash_extract"; New-Item -ItemType Directory -Path $d | Out-Null
    Write-Utf8NoBomLF (Join-Path $d "ok.json") @'
{
    "$schema": "https://raw.githubusercontent.com/ScoopInstaller/Scoop/master/schema.json",
    "version": "1.0.0",
    "description": "Hash mode extract",
    "homepage": "https://github.com/byahmadammar/ok",
    "license": "MIT",
    "notes": ["note"],
    "architecture": {
        "64bit": {
            "url": "https://github.com/byahmadammar/ok/releases/download/v1.0.0/Ok-v1.0.0.zip",
            "hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "extract_dir": "Ok-v1.0.0-Portable"
        }
    },
    "bin": "ok.exe",
    "persist": "data",
    "checkver": "github",
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "https://github.com/byahmadammar/ok/releases/download/v$version/Ok-v$version.zip",
                "hash": { "mode": "extract" },
                "extract_dir": "Ok-v$version-Portable"
            }
        }
    }
}
'@
    & $validator -BucketDir $d | Out-Null
    Assert-Condition -Name "StrictMode-safe on autoupdate.hash without .url" -Condition $true

    # 8. StrictMode safety: null architecture.64bit returns clean error (not raw Properties exception)
    $d = Join-Path $tmpRoot "t_null64"; New-Item -ItemType Directory -Path $d | Out-Null
    Write-Utf8NoBomLF (Join-Path $d "bad.json") '{"$schema":"https://raw.githubusercontent.com/ScoopInstaller/Scoop/master/schema.json","version":"1.0.0","description":"x","homepage":"https://github.com/byahmadammar/x","license":"MIT","notes":["a"],"architecture":{"64bit":null},"bin":"a.exe","persist":"data","checkver":"github","autoupdate":{"architecture":{"64bit":null}}}'
    Assert-ValidatorFails -Name "Clean validation error on null architecture.64bit" -BucketDir $d -ExpectedPattern "Missing or invalid architecture\.64bit"

    # 9. ZIP verification rejects directory entries masquerading as bin AND NTFS ADS entries
    $zDir = Join-Path $tmpRoot "dir_only.zip"
    New-TestZip -ZipPath $zDir -Entries @{ "Evil-v1.0.0-Portable/" = $null; "Evil-v1.0.0-Portable/evil.exe/" = $null }
    $hDir = (Get-FileHash -LiteralPath $zDir -Algorithm SHA256).Hash.ToLowerInvariant()
    $d = Join-Path $tmpRoot "t_zip_dir"; New-Item -ItemType Directory -Path $d | Out-Null
    Write-Utf8NoBomLF (Join-Path $d "evil.json") @"
{
    "`$schema": "https://raw.githubusercontent.com/ScoopInstaller/Scoop/master/schema.json",
    "version": "1.0.0",
    "description": "Dir as bin",
    "homepage": "https://github.com/byahmadammar/evil",
    "license": "MIT",
    "notes": ["note"],
    "architecture": {
        "64bit": {
            "url": "https://github.com/byahmadammar/evil/releases/download/v1.0.0/Evil-v1.0.0.zip",
            "hash": "$hDir",
            "extract_dir": "Evil-v1.0.0-Portable"
        }
    },
    "bin": "evil.exe",
    "persist": "data",
    "checkver": "github",
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "https://github.com/byahmadammar/evil/releases/download/v`$version/Evil-v`$version.zip",
                "extract_dir": "Evil-v`$version-Portable"
            }
        }
    }
}
"@
    Assert-ValidatorFails -Name "Rejects ZIP directory entry masquerading as bin file" -BucketDir $d -LocalZipMap @{ evil = $zDir } -ExpectedPattern "zero files|not found"

    $zAds = Join-Path $tmpRoot "ads.zip"
    New-TestZip -ZipPath $zAds -Entries @{ "Evil-v1.0.0-Portable/evil.exe" = "MZ"; "Evil-v1.0.0-Portable/note.txt:hidden.exe" = "EVIL" }
    $hAds = (Get-FileHash -LiteralPath $zAds -Algorithm SHA256).Hash.ToLowerInvariant()
    $d = Join-Path $tmpRoot "t_zip_ads"; New-Item -ItemType Directory -Path $d | Out-Null
    Write-Utf8NoBomLF (Join-Path $d "evil.json") @"
{
    "`$schema": "https://raw.githubusercontent.com/ScoopInstaller/Scoop/master/schema.json",
    "version": "1.0.0",
    "description": "NTFS ADS",
    "homepage": "https://github.com/byahmadammar/evil",
    "license": "MIT",
    "notes": ["note"],
    "architecture": {
        "64bit": {
            "url": "https://github.com/byahmadammar/evil/releases/download/v1.0.0/Evil-v1.0.0.zip",
            "hash": "$hAds",
            "extract_dir": "Evil-v1.0.0-Portable"
        }
    },
    "bin": "evil.exe",
    "persist": "data",
    "checkver": "github",
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "https://github.com/byahmadammar/evil/releases/download/v`$version/Evil-v`$version.zip",
                "extract_dir": "Evil-v`$version-Portable"
            }
        }
    }
}
"@
    Assert-ValidatorFails -Name "Rejects NTFS Alternate Data Stream entry in ZIP" -BucketDir $d -LocalZipMap @{ evil = $zAds } -ExpectedPattern "Alternate Data Stream"

    # 10. Update-ScoopManifest.ps1: exact byte-for-byte round-trip on ALL 3 real manifests (incl. [bracket] dir)
    $dRt = Join-Path $tmpRoot "t_roundtrip[1]"; New-Item -ItemType Directory -Path $dRt | Out-Null
    Copy-Item (Join-Path $repoRoot "bucket\*.json") $dRt
    $zA = Join-Path $dRt "aegis-[1.3.2].zip"; New-TestZip -ZipPath $zA -Entries @{ "AegisFiles-v1.3.2-Portable/current/rustyfiles-launcher.exe" = "MZ" }
    $zB = Join-Path $dRt "build-[1.1.0].zip"; New-TestZip -ZipPath $zB -Entries @{ "BuildReap-v1.1.0-Portable/buildreap.exe" = "MZ" }
    $zC = Join-Path $dRt "clip-[1.1.0].zip";  New-TestZip -ZipPath $zC -Entries @{ "ClipAegis-v1.1.0-Portable/clipaegis.exe" = "MZ" }
    foreach ($spec in @(
        @{ pkg="aegisfiles"; ver="1.3.2"; zip=$zA },
        @{ pkg="buildreap";  ver="1.1.0"; zip=$zB },
        @{ pkg="clipaegis";  ver="1.1.0"; zip=$zC }
    )) {
        $mp = Join-Path $dRt "$($spec.pkg).json"
        $orig = [IO.File]::ReadAllText($mp, [Text.UTF8Encoding]::new($false))
        $mOrig = $orig | ConvertFrom-Json
        & $updater -Package $spec.pkg -Version $spec.ver -ZipPath $spec.zip -BucketDir $dRt | Out-Null
        $updated = [IO.File]::ReadAllText($mp, [Text.UTF8Encoding]::new($false))
        $sha = (Get-FileHash -LiteralPath $spec.zip -Algorithm SHA256).Hash.ToLowerInvariant()
        $expected = $orig.Replace($mOrig.architecture.'64bit'.hash, $sha)
        Assert-Condition -Name "Update-ScoopManifest byte-exact roundtrip ($($spec.pkg)) with [bracket] paths" -Condition ($updated -ceq $expected)
        # Re-validate updated manifest against local ZIP!
        & $validator -BucketDir $dRt -LocalZipMap @{ $spec.pkg = $spec.zip } | Out-Null
    }

    # 11. Update-ScoopManifest.ps1: preserves ISO-8601 DateTime strings on PS 7 (no locale corruption!)
    $dIso = Join-Path $tmpRoot "t_iso"; New-Item -ItemType Directory -Path $dIso | Out-Null
    Write-Utf8NoBomLF (Join-Path $dIso "iso.json") @'
{
    "$schema": "https://raw.githubusercontent.com/ScoopInstaller/Scoop/master/schema.json",
    "version": "1.0.0",
    "description": "ISO date preservation",
    "homepage": "https://github.com/byahmadammar/iso",
    "license": "MIT",
    "notes": [
        "2026-12-25T10:30:00Z"
    ],
    "architecture": {
        "64bit": {
            "url": "https://github.com/byahmadammar/iso/releases/download/v1.0.0/Iso-v1.0.0.zip",
            "hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "extract_dir": "Iso-v1.0.0-Portable"
        }
    },
    "bin": "iso.exe",
    "persist": "data",
    "checkver": "github",
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "https://github.com/byahmadammar/iso/releases/download/v$version/Iso-v$version.zip",
                "extract_dir": "Iso-v$version-Portable"
            }
        }
    }
}
'@
    $zIso = Join-Path $tmpRoot "iso2.zip"
    New-TestZip -ZipPath $zIso -Entries @{ "Iso-v2.0.0-Portable/iso.exe" = "MZ" }
    & $updater -Package "iso" -Version "2.0.0" -ZipPath $zIso -BucketDir $dIso | Out-Null
    $outIso = [IO.File]::ReadAllText((Join-Path $dIso "iso.json"), [Text.UTF8Encoding]::new($false))
    Assert-Condition -Name "Update-ScoopManifest preserves ISO-8601 strings verbatim (no PS 7 DateTime corruption)" -Condition ($outIso -cmatch '"2026-12-25T10:30:00Z"')

    # 12. Update-ScoopManifest.ps1 blocks http:// attacker URL, directory -ZipPath, and NTFS ADS ZIP
    $dHttp = Join-Path $tmpRoot "t_http"; New-Item -ItemType Directory -Path $dHttp | Out-Null
    Write-Utf8NoBomLF (Join-Path $dHttp "evil.json") @'
{
    "$schema": "https://raw.githubusercontent.com/ScoopInstaller/Scoop/master/schema.json",
    "version": "1.0.0",
    "description": "Evil HTTP autoupdate",
    "homepage": "https://github.com/byahmadammar/evil",
    "license": "MIT",
    "notes": ["note"],
    "architecture": {
        "64bit": {
            "url": "https://github.com/byahmadammar/evil/releases/download/v1.0.0/Evil-v1.0.0.zip",
            "hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "extract_dir": "Evil-v1.0.0"
        }
    },
    "bin": "evil.exe",
    "persist": "data",
    "checkver": "github",
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "http://evil.attacker.com/Evil-v$version.zip",
                "extract_dir": "Evil-v$version"
            }
        }
    }
}
'@
    $zHttp = Join-Path $tmpRoot "http.zip"; New-TestZip -ZipPath $zHttp -Entries @{ "Evil-v2.0.0/evil.exe" = "MZ" }
    $httpBlocked = $false
    try { & $updater -Package "evil" -Version "2.0.0" -ZipPath $zHttp -BucketDir $dHttp -WhatIf | Out-Null } catch { $httpBlocked = $true }
    Assert-Condition -Name "Update-ScoopManifest blocks non-HTTPS / off-origin autoupdate URL" -Condition $httpBlocked

    $dirBlocked = $false
    try { & $updater -Package "iso" -Version "2.0.0" -ZipPath $dIso -BucketDir $dIso -WhatIf | Out-Null } catch { if ($_.Exception.Message -match "not found|directory") { $dirBlocked = $true } }
    Assert-Condition -Name "Update-ScoopManifest rejects directory passed as -ZipPath cleanly" -Condition $dirBlocked

    $adsBlocked = $false
    try { & $updater -Package "evil" -Version "1.0.0" -ZipPath $zAds -BucketDir $d -WhatIf | Out-Null } catch { if ($_.Exception.Message -match "Alternate Data Stream") { $adsBlocked = $true } }
    Assert-Condition -Name "Update-ScoopManifest rejects NTFS ADS entry in ZIP" -Condition $adsBlocked

    Write-Output "=== Regression Summary: $($script:passed) passed, $($script:failed) failed ==="
    if ($script:failed -gt 0) {
        throw "Scoop script adversarial test suite failed ($($script:failed) failures)."
    }
}
finally {
    if (Test-Path -LiteralPath $tmpRoot) {
        Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
