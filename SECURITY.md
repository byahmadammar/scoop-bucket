# Security Policy — Scoop Bucket (`byahmadammar/scoop-bucket`)

This repository distributes official [Scoop](https://scoop.sh/) manifests for portable Rust tools (`aegisfiles`, `buildreap`, `clipaegis`). Because package manifests directly govern what binaries end users download and execute, every manifest update is guarded by strict offline and online integrity checks.

## Supported Scope

| Asset | Security Support |
| --- | --- |
| `bucket/*.json` (`main`) | Supported |
| `scripts/Validate-Manifests.ps1`, `scripts/Update-ScoopManifest.ps1` | Supported |

## Supply-Chain & Manifest Security Invariants

1. **Canonical HTTPS GitHub Origin Enforcement:**
   - Every manifest `url` and `autoupdate` `.sha256` sidecar URL is restricted to `https://github.com/byahmadammar/<repo>/releases/download/v<version>/<asset>` with zero query strings, fragments, userinfo, or path traversal.
   - Live verification (`Validate-Manifests.ps1 -VerifyRemoteUrls`) enforces `--proto '=https' --proto-redir '=https' --tlsv1.2`.
2. **Pinned SHA-256 & Sidecar Parity:**
   - Every package pins a lowercase 64-hex `SHA-256` digest verified against both the published `.sha256` sidecar and the actual downloaded ZIP archive.
3. **Archive & Parser Defenses:**
   - Rejects UTF-8 BOM, CRLF line endings, duplicate JSON keys, Zip-Slip (`../` or absolute paths), control characters, drive letters, and NTFS Alternate Data Streams (`:`).
   - Verifies that `extract_dir` and every declared `bin` / `shortcuts` entry maps to an existing non-directory file inside the ZIP archive.
   - Preserves ISO-8601 strings on PowerShell 7+ (`System.Text.Json`) and writes manifest updates atomically with `-WhatIf` dry-run support.
4. **Least-Privilege CI:**
   - `.github/workflows/validate-manifests.yml` runs under `permissions: contents: read`, SHA-pinned actions with `persist-credentials: false`, and verifies both PowerShell 7+ and Windows PowerShell 5.1.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for manifest tampering, URL/hash validation bypasses, Zip-Slip bypasses, or script injection bugs.

Report vulnerabilities privately via **GitHub Security Advisories**:
<https://github.com/byahmadammar/scoop-bucket/security/advisories/new>

For vulnerabilities inside a packaged application itself, please report privately on the respective upstream repository (`aegisfiles`, `buildreap`, or `clipaegis`).

We aim to acknowledge reports within **48 hours** and ship fixes with adversarial regression tests in `scripts/Test-ScoopScripts.ps1`.

## Local Release & Manifest Verification

Validate all bucket manifests and adversarial script tests locally (offline):
```powershell
.\scripts\Validate-Manifests.ps1
.\scripts\Test-ScoopScripts.ps1
```

Verify live GitHub Release ZIPs, `.sha256` sidecars, `SHA-256` parity, and internal `extract_dir` / `bin` targets:
```powershell
.\scripts\Validate-Manifests.ps1 -VerifyRemoteUrls
```
