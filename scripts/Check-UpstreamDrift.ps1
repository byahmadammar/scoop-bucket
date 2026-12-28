<#
.SYNOPSIS
    Compares every Scoop manifest version in bucket/*.json against its upstream repository's
    latest published GitHub Release (https://api.github.com/repos/byahmadammar/<repo>/releases/latest)
    and fails clearly on version drift or missing upstream releases.
    Strictly compatible with Windows PowerShell 5.1 and PowerShell 7+ (pwsh).
#>
[CmdletBinding()]
param(
    [string]$BucketDir = "",
    [hashtable]$MockReleasesMap = @{},
    [string]$ApiBaseUrl = "https://api.github.com",
    [switch]$DisableGhCli
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$scriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
Import-Module (Join-Path $scriptRoot "ScoopBucketCommon.psm1") -Force

if ([string]::IsNullOrWhiteSpace($BucketDir)) {
    $BucketDir = Join-Path (Split-Path -Parent $scriptRoot) "bucket"
}
$BucketDir = (Resolve-Path -LiteralPath $BucketDir).Path
$ApiBaseUrl = $ApiBaseUrl.TrimEnd('/')

$manifests = @(Get-ChildItem -LiteralPath $BucketDir -Filter "*.json" | Sort-Object Name)
if ($manifests.Count -eq 0) {
    throw "No Scoop manifests found in $BucketDir"
}

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}
catch {
    # PowerShell 7+ on Linux/macOS delegates TLS negotiation to system OpenSSL
}

$ghCmd = if ($DisableGhCli) {
    $null
}
else {
    Get-Command -Name @('gh.exe', 'gh') -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
}

function Format-GitHubActionsError {
    param(
        [string]$File,
        [string]$Message
    )
    $safeFile = $File.Replace('%', '%25').Replace("`r", '%0D').Replace("`n", '%0A').Replace(':', '%3A').Replace(',', '%2C')
    $safeMsg  = $Message.Replace('%', '%25').Replace("`r", '%0D').Replace("`n", '%0A')
    return "::error file=${safeFile}::${safeMsg}"
}

function Get-UpstreamLatestRelease {
    param([string]$Repo)

    if ($MockReleasesMap.ContainsKey($Repo)) {
        $mock = $MockReleasesMap[$Repo]
        return [PSCustomObject]@{
            Status   = [int]$mock.status
            TagName  = [string]$mock.tag_name
            HtmlUrl  = [string]$mock.html_url
            ErrorMsg = [string]$mock.error
        }
    }

    $apiUrl = "$ApiBaseUrl/repos/byahmadammar/$Repo/releases/latest"

    if ($null -ne $ghCmd -and $ApiBaseUrl -ceq 'https://api.github.com') {
        $prevEap = $ErrorActionPreference
        $ghOut = $null
        $ghExit = 0
        try {
            # Prevent Windows PowerShell 5.1 NativeCommandError on stderr under ErrorActionPreference=Stop
            $ErrorActionPreference = "Continue"
            $ghOut = & $ghCmd.Source api $apiUrl 2>&1
            $ghExit = $LASTEXITCODE
        }
        finally {
            $ErrorActionPreference = $prevEap
        }
        $ghText = ($ghOut | ForEach-Object { [string]$_ }) -join "`n"
        if ($ghExit -eq 0) {
            $parsed = $ghText | ConvertFrom-Json
            return [PSCustomObject]@{
                Status   = 200
                TagName  = [string]$parsed.tag_name
                HtmlUrl  = [string]$parsed.html_url
                ErrorMsg = ""
            }
        }
        if ($ghText -match 'HTTP 404|"status"\s*:\s*"404"|\bNot Found\b') {
            return [PSCustomObject]@{
                Status   = 404
                TagName  = ""
                HtmlUrl  = ""
                ErrorMsg = "No published GitHub Release found at $apiUrl (HTTP 404)"
            }
        }
    }

    $headers = @{
        'Accept'               = 'application/vnd.github+json'
        'User-Agent'           = 'byahmadammar-scoop-bucket-drift-check'
        'X-GitHub-Api-Version' = '2022-11-28'
    }
    $token = if (-not [string]::IsNullOrWhiteSpace($env:GITHUB_TOKEN)) {
        $env:GITHUB_TOKEN
    }
    elseif (-not [string]::IsNullOrWhiteSpace($env:GH_TOKEN)) {
        $env:GH_TOKEN
    }
    else {
        ""
    }
    if (-not [string]::IsNullOrWhiteSpace($token) -and $ApiBaseUrl -ceq 'https://api.github.com') {
        $headers['Authorization'] = "Bearer $token"
    }

    try {
        $resp = Invoke-WebRequest -Uri $apiUrl -Headers $headers -Method Get -UseBasicParsing -TimeoutSec 30
        $parsed = ([string]$resp.Content) | ConvertFrom-Json
        return [PSCustomObject]@{
            Status   = [int]$resp.StatusCode
            TagName  = [string]$parsed.tag_name
            HtmlUrl  = [string]$parsed.html_url
            ErrorMsg = ""
        }
    }
    catch {
        $statusCode = 0
        $ex = $_.Exception
        # StrictMode-safe status inspection across PS 5.1 WebException (.Response.StatusCode)
        # and PS 7+ HttpRequestException / HttpResponseException (which may lack .Response)
        if ((Test-ObjHasProp -Obj $ex -Name 'Response') -and $null -ne $ex.Response) {
            try {
                if ((Test-ObjHasProp -Obj $ex.Response -Name 'StatusCode') -and $null -ne $ex.Response.StatusCode) {
                    $statusCode = [int]$ex.Response.StatusCode
                }
            }
            catch {
                $statusCode = 0
            }
        }
        elseif ((Test-ObjHasProp -Obj $ex -Name 'StatusCode') -and $null -ne $ex.StatusCode) {
            try {
                $statusCode = [int]$ex.StatusCode
            }
            catch {
                $statusCode = 0
            }
        }

        if ($statusCode -eq 404 -or $ex.Message -match '\b404\b') {
            return [PSCustomObject]@{
                Status   = 404
                TagName  = ""
                HtmlUrl  = ""
                ErrorMsg = "No published GitHub Release found at $apiUrl (HTTP 404)"
            }
        }
        return [PSCustomObject]@{
            Status   = $statusCode
            TagName  = ""
            HtmlUrl  = ""
            ErrorMsg = "GitHub API query failed for ${apiUrl}: $($ex.Message)"
        }
    }
}

$drifts = New-Object System.Collections.Generic.List[string]
$summaryRows = New-Object System.Collections.Generic.List[string]

Write-Output "=== Checking Upstream GitHub Release Parity ($($manifests.Count) manifests) ==="

foreach ($file in $manifests) {
    $pkg = [IO.Path]::GetFileNameWithoutExtension($file.Name)
    $raw = [IO.File]::ReadAllText($file.FullName, [Text.UTF8Encoding]::new($false))
    $m = ConvertFrom-ScoopJsonPreserveStrings -JsonText $raw -SourceLabel $file.Name

    $homepage = [string](Get-ObjProp -Obj $m -Name 'homepage')
    Assert-ValidHomepage -Homepage $homepage
    if ($homepage -cnotmatch '^https://github\.com/byahmadammar/(?<repo>[a-z0-9][a-z0-9_\-]*)$') {
        throw "Could not extract repository name from homepage '$homepage' in $($file.Name)"
    }
    $repo = $Matches['repo']
    $bucketVer = [string](Get-ObjProp -Obj $m -Name 'version')

    $rel = Get-UpstreamLatestRelease -Repo $repo
    if ($rel.Status -ne 200) {
        $msg = "[$pkg] Upstream release check failed for byahmadammar/$repo (bucket v$bucketVer): $($rel.ErrorMsg)"
        Write-Output "  [ERROR] $msg"
        if ($env:GITHUB_ACTIONS -eq 'true') {
            Write-Output (Format-GitHubActionsError -File "bucket/$($file.Name)" -Message $msg)
        }
        $drifts.Add($msg)
        $summaryRows.Add("| ``$pkg`` | ``$bucketVer`` | _unavailable (HTTP $($rel.Status))_ | **ERROR** |")
        continue
    }

    $tagName = $rel.TagName.Trim()
    if ([string]::IsNullOrWhiteSpace($tagName)) {
        $msg = "[$pkg] Upstream latest release for byahmadammar/$repo returned an empty tag_name"
        Write-Output "  [ERROR] $msg"
        if ($env:GITHUB_ACTIONS -eq 'true') {
            Write-Output (Format-GitHubActionsError -File "bucket/$($file.Name)" -Message $msg)
        }
        $drifts.Add($msg)
        $summaryRows.Add("| ``$pkg`` | ``$bucketVer`` | _empty_ | **ERROR** |")
        continue
    }

    $upstreamVer = $tagName -creplace '^v', ''
    if ($bucketVer -cne $upstreamVer) {
        $urlSuffix = if ([string]::IsNullOrWhiteSpace($rel.HtmlUrl)) { "" } else { " ($($rel.HtmlUrl))" }
        $msg = "[$pkg] Version drift: bucket/$($file.Name) pins v$bucketVer, but upstream byahmadammar/$repo latest release is $tagName (v$upstreamVer)$urlSuffix"
        Write-Output "  [DRIFT] $msg"
        if ($env:GITHUB_ACTIONS -eq 'true') {
            Write-Output (Format-GitHubActionsError -File "bucket/$($file.Name)" -Message $msg)
        }
        $drifts.Add($msg)
        $summaryRows.Add("| ``$pkg`` | ``$bucketVer`` | ``$tagName`` | **DRIFT** |")
    }
    else {
        Write-Output "  [OK] ${pkg}: bucket v$bucketVer matches upstream byahmadammar/$repo latest release ($tagName)"
        $summaryRows.Add("| ``$pkg`` | ``$bucketVer`` | ``$tagName`` | OK |")
    }
}

if (-not [string]::IsNullOrWhiteSpace($env:GITHUB_STEP_SUMMARY)) {
    $md = @(
        "### Upstream GitHub Release Drift Report"
        ""
        "| Package | Bucket Version | Upstream Latest Release | Status |"
        "| :--- | :---: | :---: | :---: |"
    ) + $summaryRows + @("")
    [IO.File]::AppendAllText($env:GITHUB_STEP_SUMMARY, (($md -join "`n") + "`n"), [Text.UTF8Encoding]::new($false))
}

if ($drifts.Count -gt 0) {
    throw ("Upstream release drift detected ($($drifts.Count) issue(s)):`n" + ($drifts -join "`n"))
}

Write-Output "ALL $($manifests.Count) SCOOP MANIFESTS MATCH UPSTREAM LATEST GITHUB RELEASES."
