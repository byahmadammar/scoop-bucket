# Official Scoop Bucket — `@byahmadammar`

Official [Scoop](https://scoop.sh/) bucket for portable, zero-telemetry Windows developer and systems tools written in Rust by [Ahmed Ammar (`@byahmadammar`)](https://github.com/byahmadammar).

Every manifest downloads directly from official GitHub Release HTTPS assets, verifies the release archive against its pinned `SHA-256` digest before extraction, and persists portable `data\` state cleanly across upgrades.

## Quick Install

Add the bucket once:

```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
```

Install tools:

```powershell
# Reclaim stale Rust/JS/Python/.NET/C++ build artifacts & local AI model caches safely
scoop install buildreap

# Crash-hardened, zero-footprint Portable Windows 11 file manager (GPUI + Direct3D 11)
scoop install aegisfiles
```

## Available Packages

| Package | Version | License | Binary / Shim | Description |
| --- | :---: | :---: | --- | --- |
| [**`buildreap`**](https://github.com/byahmadammar/buildreap) | `1.0.0` | MIT | `buildreap.exe` (+ `BuildReap` Start Menu shortcut) | Portable Rust dev-bloat & local AI model cache reclaimer with NTFS hardlink deduplication, `SHA-256` dry-run plans, TOCTOU file-ID locks, junction immunity, native `egui` GPU GUI (EN / العربية RTL), `ratatui` TUI, CLI, and `stdio` MCP server (`buildreap mcp`). |
| [**`aegisfiles`**](https://github.com/byahmadammar/aegisfiles) | `1.3.1` | MIT | `aegisfiles` (`current\rustyfiles-launcher.exe` + `AegisFiles` Start Menu shortcut) | Fast, crash-hardened, zero-footprint Portable Windows 11 file manager built on `rustyfiles` (Direct3D 11 + GPUI) with `~1 ms` Everything IPC + Smart Arabic/RTL search, transactional crash recovery, handle-bound Recycle-Bin-only Copy Undo, and streaming `SHA-256` verifier. |

## Upgrading & Integrity Verification

```powershell
scoop update
scoop update buildreap aegisfiles
```

All manifests enforce:
- Pinned `SHA-256` archive verification (`d997927a...` for `BuildReap v1.0.0`, `aa891caf...` for `AegisFiles v1.3.1`)
- Isolated `persist: "data"` portable directories so user settings, `keep_list.json`, and crash-recovery journals survive updates intact
- Zero telemetry, zero background services, and zero Registry / `%APPDATA%` installer side effects

## License

Manifests in this repository are released under the [MIT License](https://opensource.org/licenses/MIT). See each package's upstream repository for binary and source license notices.
