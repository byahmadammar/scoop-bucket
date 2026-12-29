<#
.SYNOPSIS
    Adversarial regression test suite for ScoopBucketCommon.psm1, Validate-Manifests.ps1,
    Update-ScoopManifest.ps1, and Check-UpstreamDrift.ps1.
    Runs cleanly on both Windows PowerShell 5.1 and PowerShell 7+ (pwsh).
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$scriptRoot   = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$repoRoot     = Split-Path -Parent $scriptRoot
$validator    = Join-Path $scriptRoot "Validate-Manifests.ps1"
$updater      = Join-Path $scriptRoot "Update-ScoopManifest.ps1"
$driftChecker = Join-Path $scriptRoot "Check-UpstreamDrift.ps1"
$junctionTest = Join-Path $scriptRoot "Test-ScoopJunctionLayout.ps1"
$tmpRoot      = Join-Path ([IO.Path]::GetTempPath()) ("scoop_tests_" + [guid]::NewGuid().ToString("N"))

New-Item -ItemType Directory -Path $tmpRoot | Out-Null

$script:passed = 0
$script:failed = 0

function Write-Utf8NoBomLF {
    param([string]$Path, [string]$Text)
    [IO.File]::WriteAllText($Path, $Text.Replace("`r`n", "`n"), [Text.UTF8Encoding]::new($false))
}

function New-TestZip {
    param(
        [string]$ZipPath,
        [hashtable]$Entries,
        [hashtable]$ExternalAttributesMap = @{}
    )
    if (Test-Path -LiteralPath $ZipPath) { Remove-Item -LiteralPath $ZipPath -Force }
    $zip = [System.IO.Compression.ZipFile]::Open($ZipPath, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($k in $Entries.Keys) {
            $e = $zip.CreateEntry($k)
            if ($ExternalAttributesMap.ContainsKey($k)) {
                $e.ExternalAttributes = [int]$ExternalAttributesMap[$k]
            }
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
                "hash": { "url": "$url.sha256" },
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
                "hash": { "url": "`$url.sha256" },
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
                "hash": { "url": "$url.sha256" },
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
                "hash": { "url": "$url.sha256" },
                "extract_dir": "Evil-v$version-Portable"
            }
        }
    }
}
'@
    Assert-ValidatorFails -Name "Blocks 1-element shortcuts tuple (Scoop schema minItems=2)" -BucketDir $d -ExpectedPattern "2\.\.4-element"

    # 6. Exact and \u-escaped duplicate JSON keys MUST be rejected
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
                "hash": { "url": "$url.sha256" },
                "extract_dir": "Dup-v$version-Portable"
            }
        }
    }
}
'@
    Assert-ValidatorFails -Name "Blocks duplicate JSON keys including \\u-escaped key smuggling" -BucketDir $d -ExpectedPattern "Duplicate JSON key"

    # 7. MEDIUM-2: Case-colliding duplicate JSON keys ("hash" and "Hash") MUST be rejected via OrdinalIgnoreCase
    $dCaseDup = Join-Path $tmpRoot "t_casedup"; New-Item -ItemType Directory -Path $dCaseDup | Out-Null
    Write-Utf8NoBomLF (Join-Path $dCaseDup "casedup.json") @'
{
    "$schema": "https://raw.githubusercontent.com/ScoopInstaller/Scoop/master/schema.json",
    "version": "1.0.0",
    "description": "Case-colliding duplicate key",
    "homepage": "https://github.com/byahmadammar/casedup",
    "license": "MIT",
    "notes": ["note"],
    "architecture": {
        "64bit": {
            "url": "https://github.com/byahmadammar/casedup/releases/download/v1.0.0/CaseDup-v1.0.0.zip",
            "hash": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "Hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "extract_dir": "CaseDup-v1.0.0-Portable"
        }
    },
    "bin": "casedup.exe",
    "persist": "data",
    "checkver": "github",
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "https://github.com/byahmadammar/casedup/releases/download/v$version/CaseDup-v$version.zip",
                "hash": { "url": "$url.sha256" },
                "extract_dir": "CaseDup-v$version-Portable"
            }
        }
    }
}
'@
    Assert-ValidatorFails -Name "Blocks case-colliding duplicate JSON keys ('hash' and 'Hash')" -BucketDir $dCaseDup -ExpectedPattern "Duplicate JSON key 'Hash'"
    $zCase = Join-Path $tmpRoot "casedup.zip"; New-TestZip -ZipPath $zCase -Entries @{ "CaseDup-v1.0.0-Portable/casedup.exe" = "MZ" }
    $updaterCaseBlocked = $false
    try { & $updater -Package "casedup" -Version "1.0.0" -ZipPath $zCase -BucketDir $dCaseDup -WhatIf | Out-Null } catch { if ($_.Exception.Message -match "Duplicate JSON key 'Hash'") { $updaterCaseBlocked = $true } }
    Assert-Condition -Name "Update-ScoopManifest blocks case-colliding duplicate JSON keys ('hash' and 'Hash')" -Condition $updaterCaseBlocked

    # 8. MEDIUM-1: Stateless CLI manifest (no persist, no extract_dir, flat ZIP root) + Stateful manifest tests
    $dStateless = Join-Path $tmpRoot "t_stateless"; New-Item -ItemType Directory -Path $dStateless | Out-Null
    $zStatelessV1 = Join-Path $tmpRoot "agentscrub-v0.1.0.zip"
    New-TestZip -ZipPath $zStatelessV1 -Entries @{
        "agentscrub.exe" = "MZ-CLI"
        "README.md"      = "# AgentScrub"
    }
    $hStatelessV1 = (Get-FileHash -LiteralPath $zStatelessV1 -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Utf8NoBomLF (Join-Path $dStateless "agentscrub.json") @"
{
    "`$schema": "https://raw.githubusercontent.com/ScoopInstaller/Scoop/master/schema.json",
    "version": "0.1.0",
    "description": "Stateless CLI without persist or extract_dir",
    "homepage": "https://github.com/byahmadammar/agentscrub",
    "license": "MIT",
    "notes": [
        "Run 'agentscrub --help' or 'agentscrub mcp'."
    ],
    "architecture": {
        "64bit": {
            "url": "https://github.com/byahmadammar/agentscrub/releases/download/v0.1.0/agentscrub-v0.1.0-win-x64.zip",
            "hash": "$hStatelessV1"
        }
    },
    "bin": "agentscrub.exe",
    "checkver": "github",
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "https://github.com/byahmadammar/agentscrub/releases/download/v`$version/agentscrub-v`$version-win-x64.zip",
                "hash": {
                    "url": "`$url.sha256"
                }
            }
        }
    }
}
"@
    & $validator -BucketDir $dStateless -LocalZipMap @{ agentscrub = $zStatelessV1 } | Out-Null
    Assert-Condition -Name "Stateless CLI manifest (no persist, no extract_dir) passes validation at flat ZIP root" -Condition $true

    # Update-ScoopManifest on stateless flat CLI ZIP updates cleanly without adding extract_dir or persist
    $zStatelessV2 = Join-Path $tmpRoot "agentscrub-v0.2.0.zip"
    New-TestZip -ZipPath $zStatelessV2 -Entries @{ "agentscrub.exe" = "MZ-CLI-V2" }
    & $updater -Package "agentscrub" -Version "0.2.0" -ZipPath $zStatelessV2 -BucketDir $dStateless | Out-Null
    $updatedStatelessRaw = [IO.File]::ReadAllText((Join-Path $dStateless "agentscrub.json"), [Text.UTF8Encoding]::new($false))
    & $validator -BucketDir $dStateless -LocalZipMap @{ agentscrub = $zStatelessV2 } | Out-Null
    Assert-Condition -Name "Update-ScoopManifest updates stateless flat CLI manifest without injecting extract_dir or persist" -Condition (($updatedStatelessRaw -notmatch '"extract_dir"') -and ($updatedStatelessRaw -notmatch '"persist"') -and ($updatedStatelessRaw -cmatch '"version": "0\.2\.0"'))

    # Flat stateless manifest rejects ZIP where binary is buried inside a subdirectory
    $zNested = Join-Path $tmpRoot "agentscrub-nested.zip"
    New-TestZip -ZipPath $zNested -Entries @{ "nested-folder/agentscrub.exe" = "MZ-NESTED" }
    $hNested = (Get-FileHash -LiteralPath $zNested -Algorithm SHA256).Hash.ToLowerInvariant()
    $dFlatMismatch = Join-Path $tmpRoot "t_flat_mismatch"; New-Item -ItemType Directory -Path $dFlatMismatch | Out-Null
    Write-Utf8NoBomLF (Join-Path $dFlatMismatch "agentscrub.json") ($updatedStatelessRaw.Replace(((Get-FileHash -LiteralPath $zStatelessV2 -Algorithm SHA256).Hash.ToLowerInvariant()), $hNested))
    Assert-ValidatorFails -Name "Stateless flat manifest rejects ZIP when bin is buried in subfolder instead of ZIP root" -BucketDir $dFlatMismatch -LocalZipMap @{ agentscrub = $zNested } -ExpectedPattern "expected bin/shortcut file target 'agentscrub\.exe' not found"

    # Asymmetric extract_dir (present in architecture.64bit, omitted in autoupdate) MUST fail
    $dAsym = Join-Path $tmpRoot "t_asym_extract"; New-Item -ItemType Directory -Path $dAsym | Out-Null
    Write-Utf8NoBomLF (Join-Path $dAsym "asym.json") @'
{
    "$schema": "https://raw.githubusercontent.com/ScoopInstaller/Scoop/master/schema.json",
    "version": "1.0.0",
    "description": "Asymmetric extract_dir",
    "homepage": "https://github.com/byahmadammar/asym",
    "license": "MIT",
    "notes": ["note"],
    "architecture": {
        "64bit": {
            "url": "https://github.com/byahmadammar/asym/releases/download/v1.0.0/asym-v1.0.0.zip",
            "hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "extract_dir": "asym-v1.0.0"
        }
    },
    "bin": "asym.exe",
    "checkver": "github",
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "https://github.com/byahmadammar/asym/releases/download/v$version/asym-v$version.zip",
                "hash": { "url": "$url.sha256" }
            }
        }
    }
}
'@
    Assert-ValidatorFails -Name "Rejects asymmetric extract_dir between architecture.64bit and autoupdate" -BucketDir $dAsym -ExpectedPattern "both be defined or both be omitted"

    # Empty persist="" when key IS present MUST still fail
    $dEmptyPersist = Join-Path $tmpRoot "t_empty_persist"; New-Item -ItemType Directory -Path $dEmptyPersist | Out-Null
    Write-Utf8NoBomLF (Join-Path $dEmptyPersist "badpersist.json") @'
{
    "$schema": "https://raw.githubusercontent.com/ScoopInstaller/Scoop/master/schema.json",
    "version": "1.0.0",
    "description": "Empty persist",
    "homepage": "https://github.com/byahmadammar/badpersist",
    "license": "MIT",
    "notes": ["note"],
    "architecture": {
        "64bit": {
            "url": "https://github.com/byahmadammar/badpersist/releases/download/v1.0.0/badpersist-v1.0.0.zip",
            "hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        }
    },
    "bin": "badpersist.exe",
    "persist": "",
    "checkver": "github",
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "https://github.com/byahmadammar/badpersist/releases/download/v$version/badpersist-v$version.zip",
                "hash": { "url": "$url.sha256" }
            }
        }
    }
}
'@
    Assert-ValidatorFails -Name "Rejects empty string persist when persist key is present" -BucketDir $dEmptyPersist -ExpectedPattern "non-empty relative path"

    # Stateful manifest with underscore repo name, multi-target bin/shortcuts, validated checkver object, and [src, dst] persist tuple passes
    $dStatefulObj = Join-Path $tmpRoot "t_stateful_obj"; New-Item -ItemType Directory -Path $dStatefulObj | Out-Null
    $zStatefulObj = Join-Path $tmpRoot "my_tool_v1.zip"
    New-TestZip -ZipPath $zStatefulObj -Entries @{
        "my_tool-v1.0.0/my_tool.exe"            = "MZ"
        "my_tool-v1.0.0/bin/my_tool_helper.exe" = "MZ2"
        "my_tool-v1.0.0/gui/my_tool_gui.exe"    = "MZ3"
        "my_tool-v1.0.0/data/.gitkeep"          = ""
        "my_tool-v1.0.0/.portable"              = ""
    }
    $hStatefulObj = (Get-FileHash -LiteralPath $zStatefulObj -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Utf8NoBomLF (Join-Path $dStatefulObj "my_tool.json") @"
{
    "`$schema": "https://raw.githubusercontent.com/ScoopInstaller/Scoop/master/schema.json",
    "version": "1.0.0",
    "description": "Stateful package with underscore repo name and HTTPS GitHub checkver object",
    "homepage": "https://github.com/byahmadammar/my_tool",
    "license": "MIT",
    "notes": ["note"],
    "architecture": {
        "64bit": {
            "url": "https://github.com/byahmadammar/my_tool/releases/download/v1.0.0/my_tool-v1.0.0.zip",
            "hash": "$hStatefulObj",
            "extract_dir": "my_tool-v1.0.0"
        }
    },
    "bin": [
        "my_tool.exe",
        ["bin\\my_tool_helper.exe", "my_tool_helper"]
    ],
    "shortcuts": [
        ["gui\\my_tool_gui.exe", "My Tool"]
    ],
    "persist": [
        "data",
        ["conf", "user-conf"]
    ],
    "checkver": {
        "url": "https://api.github.com/repos/byahmadammar/my_tool/releases/latest",
        "jsonpath": "`$.tag_name"
    },
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "https://github.com/byahmadammar/my_tool/releases/download/v`$version/my_tool-v`$version.zip",
                "hash": { "url": "`$url.sha256" },
                "extract_dir": "my_tool-v`$version"
            }
        }
    }
}
"@
    & $validator -BucketDir $dStatefulObj -LocalZipMap @{ my_tool = $zStatefulObj } | Out-Null
    Assert-Condition -Name "Accepts underscore repo name, multi-target bin/shortcuts, HTTPS GitHub checkver object, .gitkeep/.portable, and persist tuples" -Condition $true

    # 9. MEDIUM-3: Stricter checkver, required autoupdate.hash.url, and case-sensitive -cnotmatch checks
    foreach ($cvCase in @(
        @{ id="upper_github"; cv='"GITHUB"'; pat="Invalid checkver string" },
        @{ id="http_url";     cv='{"url": "http://github.com/byahmadammar/evil/releases"}'; pat="Invalid checkver\.url" },
        @{ id="off_origin";   cv='{"url": "https://evil.example/releases"}'; pat="Disallowed checkver\.url origin" },
        @{ id="other_owner";  cv='{"github": "https://github.com/attacker/evil"}'; pat="Invalid checkver\.github URL" },
        @{ id="empty_obj";    cv='{}'; pat="Invalid checkver object" }
    )) {
        $dCv = Join-Path $tmpRoot ("t_cv_" + $cvCase.id); New-Item -ItemType Directory -Path $dCv | Out-Null
        Write-Utf8NoBomLF (Join-Path $dCv "evil.json") @"
{
    "`$schema": "https://raw.githubusercontent.com/ScoopInstaller/Scoop/master/schema.json",
    "version": "1.0.0",
    "description": "Bad checkver",
    "homepage": "https://github.com/byahmadammar/evil",
    "license": "MIT",
    "notes": ["note"],
    "architecture": {
        "64bit": {
            "url": "https://github.com/byahmadammar/evil/releases/download/v1.0.0/Evil-v1.0.0.zip",
            "hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        }
    },
    "bin": "evil.exe",
    "checkver": $($cvCase.cv),
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "https://github.com/byahmadammar/evil/releases/download/v`$version/Evil-v`$version.zip",
                "hash": { "url": "`$url.sha256" }
            }
        }
    }
}
"@
        Assert-ValidatorFails -Name "Rejects invalid checkver ($($cvCase.id))" -BucketDir $dCv -ExpectedPattern $cvCase.pat
    }

    # Required autoupdate.architecture.64bit.hash.url (both omitted hash and {"mode":"extract"} without .url fail cleanly without StrictMode crash)
    $dNoHash = Join-Path $tmpRoot "t_no_au_hash"; New-Item -ItemType Directory -Path $dNoHash | Out-Null
    Write-Utf8NoBomLF (Join-Path $dNoHash "nohash.json") @'
{
    "$schema": "https://raw.githubusercontent.com/ScoopInstaller/Scoop/master/schema.json",
    "version": "1.0.0",
    "description": "Missing autoupdate hash",
    "homepage": "https://github.com/byahmadammar/nohash",
    "license": "MIT",
    "notes": ["note"],
    "architecture": {
        "64bit": {
            "url": "https://github.com/byahmadammar/nohash/releases/download/v1.0.0/NoHash-v1.0.0.zip",
            "hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        }
    },
    "bin": "nohash.exe",
    "checkver": "github",
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "https://github.com/byahmadammar/nohash/releases/download/v$version/NoHash-v$version.zip"
            }
        }
    }
}
'@
    Assert-ValidatorFails -Name "Requires autoupdate.architecture.64bit.hash object" -BucketDir $dNoHash -ExpectedPattern "Missing or invalid autoupdate\.architecture\.64bit\.hash"

    $dModeExtract = Join-Path $tmpRoot "t_hash_extract"; New-Item -ItemType Directory -Path $dModeExtract | Out-Null
    Write-Utf8NoBomLF (Join-Path $dModeExtract "ok.json") @'
{
    "$schema": "https://raw.githubusercontent.com/ScoopInstaller/Scoop/master/schema.json",
    "version": "1.0.0",
    "description": "Hash mode extract without url",
    "homepage": "https://github.com/byahmadammar/ok",
    "license": "MIT",
    "notes": ["note"],
    "architecture": {
        "64bit": {
            "url": "https://github.com/byahmadammar/ok/releases/download/v1.0.0/Ok-v1.0.0.zip",
            "hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        }
    },
    "bin": "ok.exe",
    "checkver": "github",
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "https://github.com/byahmadammar/ok/releases/download/v$version/Ok-v$version.zip",
                "hash": { "mode": "extract" }
            }
        }
    }
}
'@
    Assert-ValidatorFails -Name "StrictMode-safe rejection when autoupdate.hash omits .url" -BucketDir $dModeExtract -ExpectedPattern "Missing or non-string autoupdate\.architecture\.64bit\.hash\.url"

    # Case-sensitive -cnotmatch on homepage and $schema
    $dBadCaseHp = Join-Path $tmpRoot "t_badcase_hp"; New-Item -ItemType Directory -Path $dBadCaseHp | Out-Null
    Write-Utf8NoBomLF (Join-Path $dBadCaseHp "evil.json") @'
{
    "$schema": "https://raw.githubusercontent.com/ScoopInstaller/Scoop/master/schema.json",
    "version": "1.0.0",
    "description": "Uppercase homepage",
    "homepage": "https://GITHUB.COM/byahmadammar/evil",
    "license": "MIT",
    "notes": ["note"],
    "architecture": {
        "64bit": {
            "url": "https://GITHUB.COM/byahmadammar/evil/releases/download/v1.0.0/Evil-v1.0.0.zip",
            "hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        }
    },
    "bin": "evil.exe",
    "checkver": "github",
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "https://GITHUB.COM/byahmadammar/evil/releases/download/v$version/Evil-v$version.zip",
                "hash": { "url": "$url.sha256" }
            }
        }
    }
}
'@
    Assert-ValidatorFails -Name "Rejects wrong-case homepage via case-sensitive -cnotmatch" -BucketDir $dBadCaseHp -ExpectedPattern "Unexpected homepage URL"

    $dBadCaseSc = Join-Path $tmpRoot "t_badcase_schema"; New-Item -ItemType Directory -Path $dBadCaseSc | Out-Null
    Write-Utf8NoBomLF (Join-Path $dBadCaseSc "evil.json") @'
{
    "$schema": "https://raw.githubusercontent.com/scoopinstaller/scoop/master/schema.json",
    "version": "1.0.0",
    "description": "Lowercase schema repo",
    "homepage": "https://github.com/byahmadammar/evil",
    "license": "MIT",
    "notes": ["note"],
    "architecture": {
        "64bit": {
            "url": "https://github.com/byahmadammar/evil/releases/download/v1.0.0/Evil-v1.0.0.zip",
            "hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        }
    },
    "bin": "evil.exe",
    "checkver": "github",
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "https://github.com/byahmadammar/evil/releases/download/v$version/Evil-v$version.zip",
                "hash": { "url": "$url.sha256" }
            }
        }
    }
}
'@
    Assert-ValidatorFails -Name "Rejects wrong-case `$schema URL via case-sensitive -cnotmatch" -BucketDir $dBadCaseSc -ExpectedPattern "Unexpected \`$schema URL"

    # 10. StrictMode safety: null architecture.64bit returns clean error (not raw Properties exception)
    $d = Join-Path $tmpRoot "t_null64"; New-Item -ItemType Directory -Path $d | Out-Null
    Write-Utf8NoBomLF (Join-Path $d "bad.json") '{"$schema":"https://raw.githubusercontent.com/ScoopInstaller/Scoop/master/schema.json","version":"1.0.0","description":"x","homepage":"https://github.com/byahmadammar/x","license":"MIT","notes":["a"],"architecture":{"64bit":null},"bin":"a.exe","persist":"data","checkver":"github","autoupdate":{"architecture":{"64bit":null}}}'
    Assert-ValidatorFails -Name "Clean validation error on null architecture.64bit" -BucketDir $d -ExpectedPattern "Missing or invalid architecture\.64bit"

    # 11. ZIP verification rejects directory entries, NTFS ADS, Windows reserved device names, trailing dots/spaces, and Unix symlinks (0xA000)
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
                "hash": { "url": "`$url.sha256" },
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
    $dAds = Join-Path $tmpRoot "t_zip_ads"; New-Item -ItemType Directory -Path $dAds | Out-Null
    Write-Utf8NoBomLF (Join-Path $dAds "evil.json") @"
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
                "hash": { "url": "`$url.sha256" },
                "extract_dir": "Evil-v`$version-Portable"
            }
        }
    }
}
"@
    Assert-ValidatorFails -Name "Rejects NTFS Alternate Data Stream entry in ZIP" -BucketDir $dAds -LocalZipMap @{ evil = $zAds } -ExpectedPattern "Alternate Data Stream"

    # Windows reserved device names inside ZIP (CON, NUL, AUX, PRN, COM1-9, LPT1-9)
    foreach ($resEntry in @("Evil-v1.0.0-Portable/CON", "Evil-v1.0.0-Portable/NUL.txt", "Evil-v1.0.0-Portable/COM1/cfg.ini", "Evil-v1.0.0-Portable/lpt9.exe")) {
        $safeId = ($resEntry -replace '[^A-Za-z0-9]', '_')
        $zRes = Join-Path $tmpRoot "res_$safeId.zip"
        New-TestZip -ZipPath $zRes -Entries @{ "Evil-v1.0.0-Portable/evil.exe" = "MZ"; $resEntry = "DEV" }
        $hRes = (Get-FileHash -LiteralPath $zRes -Algorithm SHA256).Hash.ToLowerInvariant()
        $dRes = Join-Path $tmpRoot "t_res_$safeId"; New-Item -ItemType Directory -Path $dRes | Out-Null
        Write-Utf8NoBomLF (Join-Path $dRes "evil.json") @"
{
    "`$schema": "https://raw.githubusercontent.com/ScoopInstaller/Scoop/master/schema.json",
    "version": "1.0.0",
    "description": "Reserved Windows device name in ZIP",
    "homepage": "https://github.com/byahmadammar/evil",
    "license": "MIT",
    "notes": ["note"],
    "architecture": {
        "64bit": {
            "url": "https://github.com/byahmadammar/evil/releases/download/v1.0.0/Evil-v1.0.0.zip",
            "hash": "$hRes",
            "extract_dir": "Evil-v1.0.0-Portable"
        }
    },
    "bin": "evil.exe",
    "checkver": "github",
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "https://github.com/byahmadammar/evil/releases/download/v`$version/Evil-v`$version.zip",
                "hash": { "url": "`$url.sha256" },
                "extract_dir": "Evil-v`$version-Portable"
            }
        }
    }
}
"@
        Assert-ValidatorFails -Name "Rejects Windows reserved device name in ZIP ($resEntry)" -BucketDir $dRes -LocalZipMap @{ evil = $zRes } -ExpectedPattern "Windows reserved device name"
    }

    # Trailing dots and trailing spaces in ZIP path segments
    foreach ($trailEntry in @("Evil-v1.0.0-Portable/payload.exe.", "Evil-v1.0.0-Portable/payload.exe ", "Evil-v1.0.0-Portable/sub./payload.txt")) {
        $safeId = ($trailEntry -replace '[^A-Za-z0-9]', '_') + "_" + [guid]::NewGuid().ToString("N").Substring(0, 6)
        $zTrail = Join-Path $tmpRoot "trail_$safeId.zip"
        New-TestZip -ZipPath $zTrail -Entries @{ "Evil-v1.0.0-Portable/evil.exe" = "MZ"; $trailEntry = "TRAIL" }
        $hTrail = (Get-FileHash -LiteralPath $zTrail -Algorithm SHA256).Hash.ToLowerInvariant()
        $dTrail = Join-Path $tmpRoot "t_trail_$safeId"; New-Item -ItemType Directory -Path $dTrail | Out-Null
        Write-Utf8NoBomLF (Join-Path $dTrail "evil.json") @"
{
    "`$schema": "https://raw.githubusercontent.com/ScoopInstaller/Scoop/master/schema.json",
    "version": "1.0.0",
    "description": "Trailing dot/space in ZIP",
    "homepage": "https://github.com/byahmadammar/evil",
    "license": "MIT",
    "notes": ["note"],
    "architecture": {
        "64bit": {
            "url": "https://github.com/byahmadammar/evil/releases/download/v1.0.0/Evil-v1.0.0.zip",
            "hash": "$hTrail",
            "extract_dir": "Evil-v1.0.0-Portable"
        }
    },
    "bin": "evil.exe",
    "checkver": "github",
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "https://github.com/byahmadammar/evil/releases/download/v`$version/Evil-v`$version.zip",
                "hash": { "url": "`$url.sha256" },
                "extract_dir": "Evil-v`$version-Portable"
            }
        }
    }
}
"@
        Assert-ValidatorFails -Name "Rejects trailing dot or space in ZIP path segment ('$trailEntry')" -BucketDir $dTrail -LocalZipMap @{ evil = $zTrail } -ExpectedPattern "trailing dot or space"
    }

    # Unix symlink mode bits (ExternalAttributes 0xA000 / S_IFLNK) in ZIP
    $zSymlink = Join-Path $tmpRoot "symlink.zip"
    $symlinkAttr = (0xA1FF -shl 16)
    New-TestZip -ZipPath $zSymlink -Entries @{
        "Evil-v1.0.0-Portable/evil.exe" = "MZ"
        "Evil-v1.0.0-Portable/escape_link" = "/etc/passwd"
    } -ExternalAttributesMap @{
        "Evil-v1.0.0-Portable/escape_link" = $symlinkAttr
    }
    $hSymlink = (Get-FileHash -LiteralPath $zSymlink -Algorithm SHA256).Hash.ToLowerInvariant()
    $dSymlink = Join-Path $tmpRoot "t_zip_symlink"; New-Item -ItemType Directory -Path $dSymlink | Out-Null
    Write-Utf8NoBomLF (Join-Path $dSymlink "evil.json") @"
{
    "`$schema": "https://raw.githubusercontent.com/ScoopInstaller/Scoop/master/schema.json",
    "version": "1.0.0",
    "description": "Unix symlink in ZIP",
    "homepage": "https://github.com/byahmadammar/evil",
    "license": "MIT",
    "notes": ["note"],
    "architecture": {
        "64bit": {
            "url": "https://github.com/byahmadammar/evil/releases/download/v1.0.0/Evil-v1.0.0.zip",
            "hash": "$hSymlink",
            "extract_dir": "Evil-v1.0.0-Portable"
        }
    },
    "bin": "evil.exe",
    "checkver": "github",
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "https://github.com/byahmadammar/evil/releases/download/v`$version/Evil-v`$version.zip",
                "hash": { "url": "`$url.sha256" },
                "extract_dir": "Evil-v`$version-Portable"
            }
        }
    }
}
"@
    Assert-ValidatorFails -Name "Rejects Unix symlink mode bits (ExternalAttributes 0xA000) in ZIP" -BucketDir $dSymlink -LocalZipMap @{ evil = $zSymlink } -ExpectedPattern "Unix symlink entry.*0xA000"

    $updaterSymlinkBlocked = $false
    try { & $updater -Package "evil" -Version "1.0.0" -ZipPath $zSymlink -BucketDir $dSymlink -WhatIf | Out-Null } catch { if ($_.Exception.Message -match "0xA000") { $updaterSymlinkBlocked = $true } }
    Assert-Condition -Name "Update-ScoopManifest rejects Unix symlink mode bits (0xA000) in ZIP" -Condition $updaterSymlinkBlocked

    # 12. Update-ScoopManifest.ps1: exact byte-for-byte round-trip on ALL real manifests (incl. [bracket] dir)
    Import-Module (Join-Path $scriptRoot "ScoopBucketCommon.psm1") -Force
    $dRt = Join-Path $tmpRoot "t_roundtrip[1]"; New-Item -ItemType Directory -Path $dRt | Out-Null
    $prodBucketDir = Join-Path $repoRoot "bucket"
    $prodManifests = @(Get-ChildItem -LiteralPath $prodBucketDir -Filter "*.json" | Sort-Object Name)
    Assert-Condition -Name "Production bucket contains all 8 expected manifests" -Condition ($prodManifests.Count -ge 8)
    foreach ($mf in $prodManifests) {
        Copy-Item -LiteralPath $mf.FullName -Destination (Join-Path $dRt $mf.Name)
    }
    foreach ($mf in $prodManifests) {
        $pkg = [IO.Path]::GetFileNameWithoutExtension($mf.Name)
        $mp = Join-Path $dRt $mf.Name
        $orig = [IO.File]::ReadAllText($mp, [Text.UTF8Encoding]::new($false))
        $mOrig = ConvertFrom-ScoopJsonPreserveStrings -JsonText $orig -SourceLabel $mf.Name
        $ver = [string](Get-ObjProp -Obj $mOrig -Name 'version')
        $a64Orig = Get-ObjProp -Obj (Get-ObjProp -Obj $mOrig -Name 'architecture') -Name '64bit'
        $extractDir = if (Test-ObjHasProp -Obj $a64Orig -Name 'extract_dir') { [string](Get-ObjProp -Obj $a64Orig -Name 'extract_dir') } else { "" }
        $prefix = if ([string]::IsNullOrWhiteSpace($extractDir)) { "" } else { $extractDir.Replace('\', '/').TrimEnd('/') + "/" }
        $targets = Get-ValidatedBinAndShortcutTargets -Manifest $mOrig
        $entries = @{}
        foreach ($rel in $targets) {
            $entries[($prefix + $rel.Replace('\', '/').TrimStart('/'))] = "MZ"
        }
        $zPkg = Join-Path $dRt ("$pkg-[$ver].zip")
        New-TestZip -ZipPath $zPkg -Entries $entries
        & $updater -Package $pkg -Version $ver -ZipPath $zPkg -BucketDir $dRt | Out-Null
        $updated = [IO.File]::ReadAllText($mp, [Text.UTF8Encoding]::new($false))
        $sha = (Get-FileHash -LiteralPath $zPkg -Algorithm SHA256).Hash.ToLowerInvariant()
        $expected = $orig.Replace([string](Get-ObjProp -Obj $a64Orig -Name 'hash'), $sha)
        Assert-Condition -Name "Update-ScoopManifest byte-exact roundtrip ($pkg v$ver) with [bracket] paths" -Condition ($updated -ceq $expected)
        # Re-validate updated manifest against local ZIP!
        & $validator -BucketDir $dRt -LocalZipMap @{ $pkg = $zPkg } | Out-Null
    }

    # 13. Update-ScoopManifest.ps1: preserves ISO-8601 DateTime strings on PS 7 (no locale corruption!)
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
                "hash": { "url": "$url.sha256" },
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

    # 14. Update-ScoopManifest.ps1 blocks http:// attacker URL, directory -ZipPath, and NTFS ADS ZIP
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
                "hash": { "url": "$url.sha256" },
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
    try { & $updater -Package "evil" -Version "1.0.0" -ZipPath $zAds -BucketDir $dAds -WhatIf | Out-Null } catch { if ($_.Exception.Message -match "Alternate Data Stream") { $adsBlocked = $true } }
    Assert-Condition -Name "Update-ScoopManifest rejects NTFS ADS entry in ZIP" -Condition $adsBlocked

    # 15. HIGH-2: Check-UpstreamDrift.ps1 passes on parity and fails clearly on version drift / HTTP 404
    & $driftChecker -BucketDir $dStatefulObj -MockReleasesMap @{
        my_tool = @{ status = 200; tag_name = "v1.0.0"; html_url = "https://github.com/byahmadammar/my_tool/releases/tag/v1.0.0"; error = "" }
    } | Out-Null
    Assert-Condition -Name "Check-UpstreamDrift passes when bucket version matches upstream latest tag_name" -Condition $true

    $driftDetected = $false
    try {
        & $driftChecker -BucketDir $dStatefulObj -MockReleasesMap @{
            my_tool = @{ status = 200; tag_name = "v1.2.0"; html_url = "https://github.com/byahmadammar/my_tool/releases/tag/v1.2.0"; error = "" }
        } | Out-Null
    }
    catch {
        if ($_.Exception.Message -match "Version drift.*v1\.0\.0.*v1\.2\.0") { $driftDetected = $true }
    }
    Assert-Condition -Name "Check-UpstreamDrift fails clearly when upstream latest release outpaces bucket" -Condition $driftDetected

    $missingRelDetected = $false
    try {
        & $driftChecker -BucketDir $dStatefulObj -MockReleasesMap @{
            my_tool = @{ status = 404; tag_name = ""; html_url = ""; error = "No published GitHub Release found (HTTP 404)" }
        } | Out-Null
    }
    catch {
        if ($_.Exception.Message -match "404") { $missingRelDetected = $true }
    }
    Assert-Condition -Name "Check-UpstreamDrift fails clearly when upstream repository has HTTP 404 (zero releases)" -Condition $missingRelDetected

    # StrictMode regression: Invoke-WebRequest network failure (HttpRequestException without .Response) + ::error newline sanitization
    $netFailClean = $false
    $ghaOutput = @()
    $prevGha = $env:GITHUB_ACTIONS
    try {
        $env:GITHUB_ACTIONS = "true"
        $ghaOutput = @(& $driftChecker -BucketDir $dStatefulObj -ApiBaseUrl "https://127.0.0.1:1" -DisableGhCli)
    }
    catch {
        $errMsg = $_.Exception.Message
        if ($errMsg -match "GitHub API query failed" -and $errMsg -notmatch "property 'Response' cannot be found") {
            $netFailClean = $true
        }
    }
    finally {
        $env:GITHUB_ACTIONS = $prevGha
    }
    Assert-Condition -Name "Check-UpstreamDrift handles non-Response HttpRequestException cleanly under StrictMode" -Condition $netFailClean

    $multiLineSanitized = $false
    $prevGha2 = $env:GITHUB_ACTIONS
    try {
        $env:GITHUB_ACTIONS = "true"
        $capturedLines = New-Object System.Collections.Generic.List[string]
        try {
            & $driftChecker -BucketDir $dStatefulObj -MockReleasesMap @{
                my_tool = @{ status = 500; tag_name = ""; html_url = ""; error = "line1`r`n::set-output::injected" }
            } | ForEach-Object { $capturedLines.Add([string]$_) }
        }
        catch {
            # Expected throw after emitting ::error line
        }
        $errAnnotations = @($capturedLines | Where-Object { $_.StartsWith("::error ") })
        if ($errAnnotations.Count -eq 1 -and $errAnnotations[0] -cmatch '%0D%0A::set-output::injected' -and $errAnnotations[0] -notmatch "[\r\n]") {
            $multiLineSanitized = $true
        }
    }
    finally {
        $env:GITHUB_ACTIONS = $prevGha2
    }
    Assert-Condition -Name "Check-UpstreamDrift escapes CR/LF in GitHub Actions ::error workflow annotations" -Condition $multiLineSanitized

    # 16. Test-ScoopJunctionLayout.ps1 executes cleanly (simulating mklink /J on Windows_NT, skipping cleanly on Unix)
    & $junctionTest | Out-Null
    Assert-Condition -Name "Test-ScoopJunctionLayout executes cleanly" -Condition $true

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
