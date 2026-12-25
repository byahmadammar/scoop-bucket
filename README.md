# Official Scoop Bucket — `@byahmadammar`

[![Validate Scoop Manifests](https://github.com/byahmadammar/scoop-bucket/actions/workflows/validate-manifests.yml/badge.svg)](https://github.com/byahmadammar/scoop-bucket/actions/workflows/validate-manifests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-334155?style=flat-square&labelColor=0F1623)](https://opensource.org/licenses/MIT)

Official [Scoop](https://scoop.sh/) bucket for portable, zero-telemetry Windows developer and systems tools written in Rust by [Ahmed Ammar (`@byahmadammar`)](https://github.com/byahmadammar).

Every manifest downloads directly from official GitHub Release HTTPS assets, verifies the release archive against its pinned `SHA-256` digest before extraction, and persists portable `data\` state cleanly across upgrades.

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

| Package | Version | License | Binary / Shim | Pinned ZIP `SHA-256` | Summary |
| --- | :---: | :---: | --- | --- | --- |
| [**`clipaegis`**](https://github.com/byahmadammar/clipaegis) | `1.1.0` | MIT | `clipaegis.exe` (+ `ClipAegis` Start Menu) | `743bf4fe...1e47b61d` | Zero-cloud `DPAPI + AES-256-GCM` clipboard vault, 65-rule Secret Firewall with live Secret Blocked alert & Password-Manager Exclusion Manager, Smart Paste (`Ctrl+Shift+R`), offline WinRT OCR, `<10 ms` armed Panic Wipe, `Alt+V` Quick-Paste HUD, EN/AR RTL GPU GUI, and 0-leak `clipaegis mcp`. |
| [**`buildreap`**](https://github.com/byahmadammar/buildreap) | `1.1.0` | MIT | `buildreap.exe` (+ `BuildReap` Start Menu) | `79cd3f2e...74ef83bc` | Portable Rust dev-artifact & AI model cache reclaimer with 74 verified rules, Biggest Wins summary, standalone `--html` report, NTFS hardlink accounting, `SHA-256` dry-run plans, TOCTOU locks, junction immunity, EN/AR GPU GUI, TUI, CLI, and `buildreap mcp`. |
| [**`aegisfiles`**](https://github.com/byahmadammar/aegisfiles) | `1.3.2` | MIT | `aegisfiles` (`current\rustyfiles-launcher.exe` + `AegisFiles` Start Menu) | `b61be409...d6be3ba7` | Crash-hardened, zero-footprint Portable Windows 11 file manager built on MIT-licensed [`gelenmedya/rustyfiles`](https://github.com/gelenmedya/rustyfiles) (GPUI + D3D11) with `~1 ms` Everything IPC + Smart Arabic/RTL search, transactional crash recovery, handle-bound Copy Undo, streaming `SHA-256` verifier, zero-write `--ce-doctor`, and read-only `aegisfiles --ce-mcp`. |

## Upgrading & Integrity Verification

```powershell
scoop update
scoop update clipaegis buildreap aegisfiles
```

Every manifest in `bucket/*.json` is validated automatically by [`.github/workflows/validate-manifests.yml`](.github/workflows/validate-manifests.yml) (read-only `permissions: contents: read`, running on pushes, PRs, and a weekly Monday schedule) and enforces:

- Standardized Scoop `architecture.64bit` schema (`$schema`, `notes`, `persist: "data"`, `checkver`, `autoupdate`)
- Pinned 64-character lowercase `SHA-256` archive hashes (`743bf4fefe4117ca74092d7678adc30936db0e56d46f77036a9ebc341e47b61d` for `clipaegis v1.1.0`, `79cd3f2e51f46b3c528813375700cea206b290c7540034ee6e50bf0c74ef83bc` for `buildreap v1.1.0`, `b61be40940ed05b89d94a5e8148a1161bf1c2632f4abdc7bd3801754d6be3ba7` for `aegisfiles v1.3.2`)
- Verified `extract_dir` folder structure inside every release ZIP
- Isolated `persist: "data"` directories so vaults, `excluded_processes.json`, `keep_list.json`, and `Recovery\` journals survive `scoop update` untouched

## Maintainer Helper Scripts

Validate all manifests locally against schema rules (and optionally verify live GitHub Release URLs):

```powershell
.\scripts\Validate-Manifests.ps1
.\scripts\Validate-Manifests.ps1 -VerifyRemoteUrls
```

Update a manifest from a freshly sealed local release ZIP (verifies internal `extract_dir` and computes `SHA-256`; supports `-WhatIf`):

```powershell
.\scripts\Update-ScoopManifest.ps1 -Package buildreap -Version 1.1.0 -ZipPath .\BuildReap-v1.1.0-win-x64-Portable.zip -WhatIf
```

---

## التثبيت السريع بالعربية

<div dir="rtl" align="right">

يوفر هذا المستودع حزم [Scoop](https://scoop.sh/) (مدير حزم سطر الأوامر لنظام Windows) الرسمية لأدوات سطح المكتب المحمولة المكتوبة بلغة **Rust** (`ClipAegis`، و`BuildReap`، و`AegisFiles`) مع تحقق تلقائي من بصمة `SHA-256` وحفظ دائم لبيانات المستخدم داخل مجلد <code dir="ltr">data\</code> عند التحديث.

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
