# Official Scoop Bucket — `@byahmadammar`

[![Validate Scoop Manifests](https://github.com/byahmadammar/scoop-bucket/actions/workflows/validate-manifests.yml/badge.svg)](https://github.com/byahmadammar/scoop-bucket/actions/workflows/validate-manifests.yml)
[![Check Upstream Release Drift](https://github.com/byahmadammar/scoop-bucket/actions/workflows/check-upstream-drift.yml/badge.svg)](https://github.com/byahmadammar/scoop-bucket/actions/workflows/check-upstream-drift.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-334155?style=flat-square&labelColor=0F1623)](https://opensource.org/licenses/MIT)

Official [Scoop](https://scoop.sh/) bucket for portable, zero-telemetry Windows developer and systems tools written in Rust by [Ahmed Ammar (`@byahmadammar`)](https://github.com/byahmadammar).

Every manifest downloads directly from official GitHub Release HTTPS assets, verifies the release archive against its pinned `SHA-256` digest before extraction, and persists portable `data\` state cleanly across upgrades for stateful applications.

## Quick Install (2 Lines)

Add the bucket once and install all three flagship tools:

```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install clipaegis buildreap aegisfiles
```

Or install individually:

```powershell
# Zero-cloud DPAPI + AES-256-GCM clipboard vault, 65-rule Secret Firewall, offline WinRT OCR & 0-leak MCP
scoop install clipaegis

# Safe developer artifact & AI model bloat reclaimer (74 rules, Biggest Wins, HTML report, GUI/TUI/CLI/MCP)
scoop install buildreap

# Crash-hardened, zero-footprint Portable Windows 11 file manager (GPUI + D3D11, built on rustyfiles)
scoop install aegisfiles
```

## Available Packages

Authoritative pinned `version`, release `url`, and 64-character `SHA-256` archive digests live directly in each `bucket/*.json` manifest (preventing documentation drift across releases):

| Package | License | Binary / Shim | Authoritative Manifest | Summary |
| --- | :---: | --- | :---: | --- |
| [**`clipaegis`**](https://github.com/byahmadammar/clipaegis) | MIT | `clipaegis.exe` (+ `ClipAegis` Start Menu) | [`bucket/clipaegis.json`](bucket/clipaegis.json) | Zero-cloud `DPAPI + AES-256-GCM` clipboard vault, 65-rule Secret Firewall with live Secret Blocked alert & Password-Manager Exclusion Manager, Smart Paste (`Ctrl+Shift+R`), offline WinRT OCR, `<10 ms` armed Panic Wipe, `Alt+V` Quick-Paste HUD, EN/AR RTL GPU GUI, and 0-leak `clipaegis mcp`. |
| [**`buildreap`**](https://github.com/byahmadammar/buildreap) | MIT | `buildreap.exe` (+ `BuildReap` Start Menu) | [`bucket/buildreap.json`](bucket/buildreap.json) | Portable Rust dev-artifact & AI model cache reclaimer with 74 verified rules, Biggest Wins summary, standalone `--html` report, NTFS hardlink accounting, `SHA-256` dry-run plans, TOCTOU locks, junction immunity, EN/AR GPU GUI, TUI, CLI, and `buildreap mcp`. |
| [**`aegisfiles`**](https://github.com/byahmadammar/aegisfiles) | MIT | `aegisfiles` (`current\rustyfiles-launcher.exe` + `AegisFiles` Start Menu) | [`bucket/aegisfiles.json`](bucket/aegisfiles.json) | Crash-hardened, zero-footprint Portable Windows 11 file manager built on MIT-licensed [`gelenmedya/rustyfiles`](https://github.com/gelenmedya/rustyfiles) (GPUI + D3D11) with `~1 ms` Everything IPC + Smart Arabic/RTL search, transactional crash recovery, handle-bound Copy Undo, streaming `SHA-256` verifier, zero-write `--ce-doctor`, and read-only `aegisfiles --ce-mcp`. |

### Planned Portfolio Expansion (Upcoming Releases)

The bucket schema and validator (`scripts/ScoopBucketCommon.psm1`) natively support both stateful portable tools (`persist: "data"`) and stateless flat/extracted CLI binaries, ready for the 5 upcoming `@byahmadammar` Rust tools once their initial tagged GitHub Releases and `.sha256` assets are published:

- [**`agentscrub`**](https://github.com/byahmadammar/agentscrub) — Deterministic CLI log compressor, ANSI virtual-terminal stripper, secret redactor, and MCP server
- [**`projmedic`**](https://github.com/byahmadammar/projmedic) — Local developer workspace and project health diagnostics CLI
- [**`persistwatch`**](https://github.com/byahmadammar/persistwatch) — Windows startup, registry, scheduled-task, and persistence monitor
- [**`netledger`**](https://github.com/byahmadammar/netledger) — Local Windows network connection and process attribution ledger
- [**`installdiff`**](https://github.com/byahmadammar/installdiff) — Before/after Windows filesystem, registry, service, and scheduled-task snapshot differ

## Upgrading & Integrity Verification

```powershell
scoop update
scoop update clipaegis buildreap aegisfiles
```

Every manifest in `bucket/*.json` is validated automatically by [`.github/workflows/validate-manifests.yml`](.github/workflows/validate-manifests.yml) and monitored for upstream release parity by [`.github/workflows/check-upstream-drift.yml`](.github/workflows/check-upstream-drift.yml) (both running under read-only `permissions: contents: read` with 40-character SHA-pinned actions and `persist-credentials: false`), enforcing:

- Standardized Scoop `architecture.64bit` schema (`$schema`, `notes`, validated `checkver`, required `autoupdate.architecture.64bit.hash.url`, and optional `persist` / `extract_dir` for stateful vs. stateless CLI packages)
- Pinned 64-character lowercase `SHA-256` archive hashes in [`bucket/*.json`](bucket/) verified against both the live GitHub Release `.sha256` sidecar and the downloaded `.zip` archive (including on same-repository pull requests)
- Hardened ZIP entry validation blocking Zip-Slip (`../`), NTFS Alternate Data Streams (`:`), Windows reserved device names (`CON`, `NUL`, `AUX`, `PRN`, `COM1`–`COM9`, `LPT1`–`LPT9`), trailing dots/spaces, and Unix symlink mode bits (`0xA000`)
- Verified `extract_dir` (or flat ZIP root) folder structure, Scoop NTFS directory junction (`cmd /c mklink /J`) layout compatibility, and isolated `persist: "data"` directories so vaults, `excluded_processes.json`, `keep_list.json`, and `Recovery\` journals survive `scoop update` untouched

## Maintainer Helper Scripts

Validate all manifests locally against schema rules, run the adversarial test suite, and verify live GitHub Release URLs + upstream version parity:

```powershell
.\scripts\Validate-Manifests.ps1
.\scripts\Test-ScoopScripts.ps1
.\scripts\Validate-Manifests.ps1 -VerifyRemoteUrls
.\scripts\Check-UpstreamDrift.ps1
```

Update a manifest from a freshly sealed local release ZIP (verifies internal `extract_dir` / `bin` targets and computes `SHA-256`; supports `-WhatIf`):

```powershell
.\scripts\Update-ScoopManifest.ps1 -Package buildreap -Version 1.1.0 -ZipPath .\BuildReap-v1.1.0-win-x64-Portable.zip -WhatIf
```

---

## التثبيت السريع بالعربية

<div dir="rtl" align="right">

يوفر هذا المستودع حزم [Scoop](https://scoop.sh/) (مدير حزم سطر الأوامر لنظام Windows) الرسمية لأدوات سطح المكتب المحمولة المكتوبة بلغة **Rust** (`ClipAegis`، و`BuildReap`، و`AegisFiles`) مع تحقق تلقائي من بصمة `SHA-256` الموثقة داخل ملفات <code dir="ltr">bucket/*.json</code> وحفظ دائم لبيانات المستخدم داخل مجلد <code dir="ltr">data\</code> عند التحديث.

- **إضافة المستودع وتثبيت الأدوات الثلاث بأمرين فقط:**

</div>

```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install clipaegis buildreap aegisfiles
```

<div dir="rtl" align="right">

- **تحديث جميع الأدوات لاحقًا مع الحفاظ على الإعدادات والمحفظة وسجلات التعافي داخل <code dir="ltr">data\</code>:**

</div>

```powershell
scoop update
scoop update clipaegis buildreap aegisfiles
```

## License

Manifests and helper scripts in this repository are released under the [MIT License](https://opensource.org/licenses/MIT). See each package's upstream repository for binary and source license notices.
