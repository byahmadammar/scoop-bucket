<#
.SYNOPSIS
    Simulates Scoop's Windows NTFS directory junction layout (cmd /c mklink /J) across all
    manifests in bucket/*.json:
      - apps\<pkg>\<version>\ (extracted files & bin/shortcuts targets)
      - apps\<pkg>\current    -> NTFS junction to apps\<pkg>\<version>
      - apps\<pkg>\<version>\<persist> -> NTFS junction to persist\<pkg>\<persist> (when persist is defined)
    Verifies ReparsePoint attributes, bin/shortcut file resolution through current\, and persisted
    data survival across simulated 'scoop update' junction re-linking.
    Strictly compatible with Windows PowerShell 5.1 and PowerShell 7+.
#>
[CmdletBinding()]
param(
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

if ($env:OS -ne 'Windows_NT') {
    Write-Output "[SKIP] Scoop NTFS directory junction simulation (cmd /c mklink /J) requires Windows_NT."
    return
}

$manifests = @(Get-ChildItem -LiteralPath $BucketDir -Filter "*.json" | Sort-Object Name)
if ($manifests.Count -eq 0) {
    throw "No Scoop manifests found in $BucketDir"
}

$tmpScoop = Join-Path ([IO.Path]::GetTempPath()) ("scoop_junction_test_" + [guid]::NewGuid().ToString("N"))
$createdJunctions = New-Object System.Collections.Generic.List[string]

function New-NtfsJunction {
    param(
        [string]$LinkPath,
        [string]$TargetPath
    )
    $parentDir = Split-Path -Parent $LinkPath
    if (-not (Test-Path -LiteralPath $parentDir)) {
        New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
    }
    if (-not (Test-Path -LiteralPath $TargetPath)) {
        New-Item -ItemType Directory -Path $TargetPath -Force | Out-Null
    }
    $prevEap = $ErrorActionPreference
    $out = $null
    $exitCode = 0
    try {
        $ErrorActionPreference = "Continue"
        $out = & cmd.exe /d /c "mklink /J `"$LinkPath`" `"$TargetPath`"" 2>&1
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap
    }
    if ($exitCode -ne 0) {
        $errText = ($out | ForEach-Object { [string]$_ }) -join ' '
        throw "mklink /J failed ($exitCode) for '$LinkPath' -> '$TargetPath': $errText"
    }
    $createdJunctions.Add($LinkPath)
    $item = Get-Item -LiteralPath $LinkPath -Force
    if (([int]$item.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -eq 0) {
        throw "Expected NTFS ReparsePoint attribute on junction '$LinkPath'"
    }
}

function Remove-NtfsJunction {
    param([string]$LinkPath)
    $prevEap = $ErrorActionPreference
    try {
        if (Test-Path -LiteralPath $LinkPath) {
            $item = Get-Item -LiteralPath $LinkPath -Force -ErrorAction SilentlyContinue
            if ($null -ne $item -and (([int]$item.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0)) {
                $ErrorActionPreference = "Continue"
                & cmd.exe /d /c "rmdir `"$LinkPath`"" 2>&1 | Out-Null
            }
        }
    }
    catch {
        # Best-effort junction unlink during cleanup; never abort remaining cleanup iterations
    }
    finally {
        $ErrorActionPreference = $prevEap
    }
}

function Get-PersistMappings {
    param($Manifest)
    $mappings = New-Object System.Collections.Generic.List[object]
    if (-not (Test-ObjHasProp -Obj $Manifest -Name 'persist')) {
        return ,($mappings.ToArray())
    }
    $persistVal = Get-ObjProp -Obj $Manifest -Name 'persist'
    if ($persistVal -is [string]) {
        $mappings.Add([PSCustomObject]@{ Source = $persistVal; Target = $persistVal })
    }
    elseif ($persistVal -is [System.Array]) {
        foreach ($entry in $persistVal) {
            if ($entry -is [string]) {
                $mappings.Add([PSCustomObject]@{ Source = $entry; Target = $entry })
            }
            elseif ($entry -is [System.Array] -and $entry.Count -eq 2) {
                $mappings.Add([PSCustomObject]@{ Source = [string]$entry[0]; Target = [string]$entry[1] })
            }
        }
    }
    return ,($mappings.ToArray())
}

try {
    New-Item -ItemType Directory -Path $tmpScoop -Force | Out-Null
    Write-Output "=== Running Scoop NTFS Directory Junction Smoke Test (PowerShell $($PSVersionTable.PSVersion)) ==="

    foreach ($file in $manifests) {
        $pkg = [IO.Path]::GetFileNameWithoutExtension($file.Name)
        $raw = [IO.File]::ReadAllText($file.FullName, [Text.UTF8Encoding]::new($false))
        $m = ConvertFrom-ScoopJsonPreserveStrings -JsonText $raw -SourceLabel $file.Name
        $ver = [string](Get-ObjProp -Obj $m -Name 'version')
        $targets = Get-ValidatedBinAndShortcutTargets -Manifest $m
        $persistMaps = Get-PersistMappings -Manifest $m

        $appDir = Join-Path (Join-Path $tmpScoop "apps") $pkg
        $verDir = Join-Path $appDir $ver
        $persistRoot = Join-Path (Join-Path $tmpScoop "persist") $pkg
        New-Item -ItemType Directory -Path $verDir -Force | Out-Null

        foreach ($rel in $targets) {
            $winRel = $rel.Replace('/', '\')
            $fullBin = Join-Path $verDir $winRel
            $binParent = Split-Path -Parent $fullBin
            if (-not (Test-Path -LiteralPath $binParent)) {
                New-Item -ItemType Directory -Path $binParent -Force | Out-Null
            }
            [IO.File]::WriteAllText($fullBin, "MZ-SMOKE", [Text.UTF8Encoding]::new($false))
        }

        foreach ($pm in $persistMaps) {
            $srcLink = Join-Path $verDir ($pm.Source.Replace('/', '\'))
            $dstDir  = Join-Path $persistRoot ($pm.Target.Replace('/', '\'))
            if (Test-Path -LiteralPath $srcLink) {
                Remove-Item -LiteralPath $srcLink -Recurse -Force
            }
            New-NtfsJunction -LinkPath $srcLink -TargetPath $dstDir
        }

        $currentLink = Join-Path $appDir "current"
        New-NtfsJunction -LinkPath $currentLink -TargetPath $verDir

        foreach ($rel in $targets) {
            $resolvedViaCurrent = Join-Path $currentLink ($rel.Replace('/', '\'))
            if (-not (Test-Path -LiteralPath $resolvedViaCurrent -PathType Leaf)) {
                throw "[$pkg] bin/shortcut target '$rel' failed to resolve through Scoop 'current' NTFS junction: $resolvedViaCurrent"
            }
        }

        if ($persistMaps.Count -gt 0) {
            $firstMap = $persistMaps[0]
            $probeViaCurrent = Join-Path (Join-Path $currentLink ($firstMap.Source.Replace('/', '\'))) "scoop_persist_probe.json"
            [IO.File]::WriteAllText($probeViaCurrent, '{"persisted":true}', [Text.UTF8Encoding]::new($false))

            # Simulate 'scoop update' re-linking current\ and persist\ junctions to a newer version directory
            $upgradeVerDir = Join-Path $appDir "$ver-upgrade-sim"
            New-Item -ItemType Directory -Path $upgradeVerDir -Force | Out-Null
            Remove-NtfsJunction -LinkPath $currentLink
            foreach ($pm in $persistMaps) {
                $upSrcLink = Join-Path $upgradeVerDir ($pm.Source.Replace('/', '\'))
                $dstDir    = Join-Path $persistRoot ($pm.Target.Replace('/', '\'))
                New-NtfsJunction -LinkPath $upSrcLink -TargetPath $dstDir
            }
            New-NtfsJunction -LinkPath $currentLink -TargetPath $upgradeVerDir

            if (-not (Test-Path -LiteralPath $probeViaCurrent -PathType Leaf)) {
                throw "[$pkg] Persisted data inside '$($firstMap.Source)' was lost across simulated Scoop junction upgrade!"
            }
            Write-Output "  [OK] $pkg (v$ver): current\ & persist ('$($firstMap.Source)') NTFS junctions + upgrade persistence verified"
        }
        else {
            Write-Output "  [OK] $pkg (v$ver): stateless CLI current\ NTFS junction & bin resolution verified"
        }
    }

    Write-Output "ALL $($manifests.Count) MANIFESTS PASSED SCOOP NTFS JUNCTION LAYOUT VERIFICATION."
}
finally {
    for ($idx = $createdJunctions.Count - 1; $idx -ge 0; $idx--) {
        Remove-NtfsJunction -LinkPath $createdJunctions[$idx]
    }
    if (Test-Path -LiteralPath $tmpScoop) {
        Remove-Item -LiteralPath $tmpScoop -Recurse -Force -ErrorAction SilentlyContinue
    }
}
