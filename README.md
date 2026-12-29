# Official Scoop Bucket — `@byahmadammar`

[![Validate Scoop Manifests](https://github.com/byahmadammar/scoop-bucket/actions/workflows/validate-manifests.yml/badge.svg)](https://github.com/byahmadammar/scoop-bucket/actions/workflows/validate-manifests.yml)
[![Check Upstream Release Drift](https://github.com/byahmadammar/scoop-bucket/actions/workflows/check-upstream-drift.yml/badge.svg)](https://github.com/byahmadammar/scoop-bucket/actions/workflows/check-upstream-drift.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-334155?style=flat-square&labelColor=0F1623)](https://opensource.org/licenses/MIT)

Official [Scoop](https://scoop.sh/) bucket for all **8** portable, zero-telemetry Windows developer, security, and systems tools written in Rust by [Ahmed Ammar (`@byahmadammar`)](https://github.com/byahmadammar) ([ahmedtechno.info](https://ahmedtechno.info/)).

Every manifest downloads directly from official GitHub Release HTTPS assets, verifies the release archive against its pinned 64-character `SHA-256` digest before extraction, and persists portable `data\` state cleanly across upgrades for stateful desktop applications.

## Quick Install (PowerShell 5.1 & 7+ Safe)

Add the bucket once, then install all 8 tools (or just the tools you need):

```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install aegisfiles clipaegis buildreap projmedic persistwatch netledger installdiff agentscrub
```

Or install individually:

```powershell
# Flagship Portable Desktop & MCP Suite (stateful persist: "data")
scoop install aegisfiles
scoop install clipaegis
scoop install buildreap

# Offline Post-Production, Security Auditing & Coding-Agent CLI/TUI/GUI Suite
scoop install projmedic
scoop install persistwatch
scoop install netledger
scoop install installdiff
scoop install agentscrub
```

## Available Packages (All 8 Tools)

Pinned `version`, release `url`, `extract_dir`, and 64-character `SHA-256` digests live authoritatively in each `bucket/*.json` manifest and are automatically verified against live GitHub Releases in CI:

| Package | Version | License | Binary / Shim | Links & Manifest | Summary |
| --- | :---: | :---: | --- | --- | --- |
| **`aegisfiles`** | `1.3.3` | MIT | `aegisfiles` (`current\rustyfiles-launcher.exe` + `AegisFiles` Start Menu) | [GitHub](https://github.com/byahmadammar/aegisfiles) · [Site](https://ahmedtechno.info/aegisfiles/) · [`manifest`](bucket/aegisfiles.json) | Crash-hardened, zero-footprint Portable Windows 11 file manager (GPUI + Direct3D 11) with built-in **Aegis Native & Graphite** themes (9-surface WCAG AA+/AAA), `~1 ms` Everything IPC + Smart Arabic/RTL search, transactional crash recovery, streaming `SHA-256` verifier, native Scoop `data\` junction support in `--ce-doctor`, and strictly read-only `aegisfiles --ce-mcp`. |
| **`clipaegis`** | `1.2.0` | MIT | `clipaegis.exe` (+ `ClipAegis` Start Menu) | [GitHub](https://github.com/byahmadammar/clipaegis) · [Site](https://ahmedtechno.info/clipaegis/) · [`manifest`](bucket/clipaegis.json) | Zero-cloud `DPAPI + AES-256-GCM` clipboard vault with **Aegis Native Fluent Light/Dark** UI, 65-rule Secret Firewall, BiDi/C1/Zeroize hardening, Password-Manager Exclusion Manager, Smart Paste (`Ctrl+Shift+R`), offline WinRT OCR, `<10 ms` armed Panic Wipe, `Alt+V` Quick-Paste HUD, EN/AR RTL GPU GUI, and 0-leak `clipaegis mcp`. |
| **`buildreap`** | `1.2.0` | MIT | `buildreap.exe` (+ `BuildReap` Start Menu) | [GitHub](https://github.com/byahmadammar/buildreap) · [Site](https://ahmedtechno.info/buildreap/) · [`manifest`](bucket/buildreap.json) | Portable Rust dev-artifact & AI model cache reclaimer with **77 verified rules**, **Aegis Native** Light/Dark GPU GUI (EN/AR), calm Graphite `ratatui` TUI, Zero-JS strict-CSP HTML reports, Ollama manifest & BiDi/C1 hardening, NTFS hardlink accounting, `SHA-256` dry-run plans, TOCTOU locks, junction immunity, and Scoop-compatible `buildreap mcp`. |
| **`projmedic`** | `1.1.0` | MIT OR Apache-2.0 | `projmedic.exe`, `projmedic-gui.exe` (+ `ProjMedic` Start Menu) | [GitHub](https://github.com/byahmadammar/projmedic) · [Site](https://ahmedtechno.info/projmedic/) · [`manifest`](bucket/projmedic.json) | Fast, zero-unsafe offline Adobe Premiere Pro (`.prproj`) inspector, smart media relinker, cache analyzer, Zero-JS HTML/Markdown/JSON reporter, and safe non-destructive repair toolkit with CLI and **Aegis Native** Fluent Light/Dark `egui` GUI (English LTR & Arabic RTL). |
| **`persistwatch`** | `1.1.0` | MIT | `persistwatch.exe` | [GitHub](https://github.com/byahmadammar/persistwatch) · [Site](https://ahmedtechno.info/persistwatch/) · [`manifest`](bucket/persistwatch.json) | Strictly read-only Windows persistence & autostart security auditor across 7 vectors (Run keys, Startup folders, Scheduled Tasks, Services, Winlogon, IFEO, Browser Extensions) with embedded & Catalog Authenticode verification, MITRE ATT&CK risk hints, baseline drift diffing, **Aegis Native** Graphite TUI, and Zero-JS HTML/JSON reports. |
| **`netledger`** | `0.2.0` | MIT | `netledger.exe` | [GitHub](https://github.com/byahmadammar/netledger) · [Site](https://ahmedtechno.info/netledger/) · [`manifest`](bucket/netledger.json) | Local-first, strictly read-only Windows outbound connection logger using IP Helper APIs (zero kernel drivers), embedded & Catalog Authenticode verification, SQLite WAL per-process baseline learning, anomaly alerts, CSV/JSON/NDJSON export, and **Aegis Native** Graphite `ratatui` TUI. |
| **`installdiff`** | `1.1.0` | MIT | `installdiff.exe` | [GitHub](https://github.com/byahmadammar/installdiff) · [Site](https://ahmedtechno.info/installdiff/) · [`manifest`](bucket/installdiff.json) | Before/after Windows installer auditor that snapshots Uninstall entries, services, scheduled tasks, startup hooks, registry subtrees, `PATH`, `hosts`, and filesystem paths, renders **Aegis Native** terminal/Markdown/JSON/Zero-JS HTML diff reports, and exports lossless undo `.reg` rollback scripts. |
| **`agentscrub`** | `0.2.0` | MIT | `agentscrub.exe` | [GitHub](https://github.com/byahmadammar/agentscrub) · [Site](https://ahmedtechno.info/agentscrub/) · [`manifest`](bucket/agentscrub.json) | Fast, zero-unsafe Rust CLI and optional MCP stdio server (`agentscrub mcp`) that strips ANSI/BiDi noise, compresses repetitive coding-agent build/test logs by `5x-30x` to save LLM tokens, and redacts API keys, JWTs, cloud credentials, and PEM/PGP private keys. |

## Upgrading & Integrity Verification

```powershell
scoop update
scoop update aegisfiles clipaegis buildreap projmedic persistwatch netledger installdiff agentscrub
```

Every manifest in `bucket/*.json` is validated automatically by [`.github/workflows/validate-manifests.yml`](.github/workflows/validate-manifests.yml) and monitored for upstream release parity by [`.github/workflows/check-upstream-drift.yml`](.github/workflows/check-upstream-drift.yml) (both running under read-only `permissions: contents: read` with 40-character SHA-pinned actions and `persist-credentials: false`), enforcing:

- Standardized Scoop `architecture.64bit` schema (`$schema`, `notes`, validated `checkver`, required `autoupdate.architecture.64bit.hash.url`, and optional `persist` / `extract_dir` for stateful vs. stateless packages)
- Pinned 64-character lowercase `SHA-256` archive hashes in [`bucket/*.json`](bucket/) verified against both the live GitHub Release `.sha256` sidecar and the downloaded `.zip` archive (including on same-repository pull requests)
- Hardened ZIP entry validation blocking Zip-Slip (`../`), NTFS Alternate Data Streams (`:`), Windows reserved device names (`CON`, `NUL`, `AUX`, `PRN`, `COM1`–`COM9`, `LPT1`–`LPT9`), trailing dots/spaces, and Unix symlink mode bits (`0xA000`)
- Verified `extract_dir` (or flat ZIP root) folder structure, Scoop NTFS directory junction (`cmd /c mklink /J`) layout compatibility, and isolated `persist: "data"` directories so vaults, `config.json`, `excluded_processes.json`, `keep_list.json`, `plans\`, and `Recovery\` journals survive `scoop update` untouched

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
.\scripts\Update-ScoopManifest.ps1 -Package buildreap -Version 1.2.0 -ZipPath .\BuildReap-v1.2.0-win-x64-Portable.zip -WhatIf
```

---

## التثبيت السريع بالعربية

<div dir="rtl" align="right">

يوفر هذا المستودع حزم [Scoop](https://scoop.sh/) (مدير حزم سطر الأوامر لنظام Windows) الرسمية لجميع أدوات سطح المكتب وسطر الأوامر الثماني المكتوبة بلغة **Rust** من تطوير [أحمد عمار](https://ahmedtechno.info/) (`AegisFiles`، و`ClipAegis`، و`BuildReap`، و`ProjMedic`، و`PersistWatch`، و`NetLedger`، و`InstallDiff`، و`AgentScrub`) مع تحقق تلقائي من بصمة `SHA-256` الموثقة داخل ملفات <code dir="ltr">bucket/*.json</code> وحفظ دائم لبيانات التطبيقات المحمولة داخل مجلد <code dir="ltr">data\</code> عند التحديث.

- **إضافة المستودع وتثبيت جميع الأدوات الثماني بأمرين فقط (متوافق مع PowerShell 5.1 و 7+):**

</div>

```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install aegisfiles clipaegis buildreap projmedic persistwatch netledger installdiff agentscrub
```

<div dir="rtl" align="right">

- **تحديث جميع الأدوات لاحقًا مع الحفاظ على الإعدادات والمحفظة وخطط التنظيف وسجلات التعافي داخل <code dir="ltr">data\</code>:**

</div>

```powershell
scoop update
scoop update aegisfiles clipaegis buildreap projmedic persistwatch netledger installdiff agentscrub
```

## License

Manifests and helper scripts in this repository are released under the [MIT License](https://opensource.org/licenses/MIT). See each package's upstream repository for binary and source license notices (`MIT` for 7 packages; `MIT OR Apache-2.0` for `projmedic`).
