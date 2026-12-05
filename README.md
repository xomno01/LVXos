# LVX//OS v3.0 — Native Rust GPU White-Hat SecOps Workstation

A standalone, zero-browser-overhead **White-Hat Security Operations Desktop OS** written from scratch in **100% Rust** (`eframe` / `egui` + `tokio` + `rustls` + `sysinfo`). Compiles into a single ~10 MB native executable with GPU-rendered multi-window management, 4 virtual workspaces, custom vector iconography, and real defensive security tooling.

---

## Core Architecture & Features

### Desktop Environment
- **Waybar Telemetry Strip**: Live `CPU%`, `RAM`, `Process Count`, and `Network RX` readouts alongside Local + UTC clocks.
- **4 Virtual Workspaces**: `1:RECON`, `2:BINARY`, `3:CRYPTO`, `4:OPS` with 1-click **Tile**, **Cascade**, and **Show Desktop**.
- **Command Palette (`Ctrl+K`)**: Instant fuzzy app launcher and direct actions (`audit <url>`, `scan <host>`, `dns <domain>`, `cidr <ip/24>`).
- **4 Color Themes**: `Obsidian Teal` (default), `Amber CRT`, `Carbon Crimson`, and `Arctic Light`.
- **Keyboard Shortcuts**: `Ctrl+K` (Command Palette), `Alt+1..9` (Launch / Focus Apps), `Esc` (Close Palette).
- **Built-in SSRF Guard**: Blocks RFC 1918, loopback, link-local / cloud metadata (`169.254.169.254`), CGNAT, and IPv4-mapped IPv6 targets across web audits and port scans unless explicitly opted in for local lab testing.

### 9 Native White-Hat SecOps Applications

| Key | App | Capabilities |
| --- | --- | --- |
| `Alt+1` | **LVX-Term** | Native PowerShell runner (`CREATE_NO_WINDOW`) + built-in Rust SecOps commands (`sysinfo`, `cidr`, `hash`, `jwt`, `audit`, `dns`, `scan`, `open`) |
| `Alt+2` | **SysGuard** | Real-time CPU/RAM sparklines, per-core bars, searchable process table (**Inspect PE** / **Kill**), and live `netstat -ano` socket mapping |
| `Alt+3` | **PortHawk** | High-concurrency async `tokio` TCP scanner with banner grabbing, port presets, SSRF guard, and direct Web Audit handoff |
| `Alt+4` | **NetAudit** | HTTP Security Headers & Cookie audit (`A+`–`F`), `rustls` + `x509-parser` TLS inspection, RFC 9116 `security.txt`, Nginx/Express/Cloudflare remediations, DoH DNS + SPF/DMARC check, and HTTP Repeater / CORS reflection probe |
| `Alt+5` | **BinSight** | Pure-Rust PE32/PE32+ & ELF64 analyzer: ASLR, High-Entropy VA, DEP/NX, CFG, NoSEH, Force Integrity, per-section Shannon entropy, `RWX`/packed alerts, ASCII + UTF-16LE strings, and paginated Hex/ASCII viewer |
| `Alt+6` | **SecretHunter** | Recursive local source scanner detecting AWS keys, PEM private keys, GitHub/Stripe/Telegram tokens, DB URIs, and hardcoded JWTs with automatic middle-character masking |
| `Alt+7` | **CipherVault** | Streaming file/text hashes (`MD5`, `SHA-1`, `SHA-256`, `SHA-512`, `HMAC-SHA256`), `AES-256-GCM` & `ChaCha20-Poly1305` (`PBKDF2 100k`), `Ed25519` keygen/sign/verify, offline JWT linter + HS256 verifier, Multi-Codec, IPv4 CIDR calculator, and CSPRNG password generator |
| `Alt+8` | **FileOps** | Native filesystem navigator with text preview, streaming SHA-256 digest, and direct BinSight / SecretHunter integration |
| `Alt+9` | **ReportForge** | FIRST.org **CVSS v3.1** Base Score calculator, persistent findings register (`lvxos_findings.json`), and native `.md` / `.json` report export |

---

## Build & Run

### Prerequisites
- Rust toolchain (`rustc` + `cargo`, 2021 edition, `x86_64-pc-windows-msvc` on Windows with Visual Studio C++ Build Tools).

### Compile & Launch
```powershell
# Run unit & integration tests
cargo test

# Build optimized standalone binary
cargo build --release

# Run headless hardware/crypto/PE self-check
.\target\release\lvxos.exe --self-check

# Launch GPU Desktop OS
.\target\release\lvxos.exe
```

---

## Authorized Defensive Scope Disclaimer
LVX//OS is built strictly for **authorized white-hat security assessments, defensive hardening, binary verification, and educational labs**. Only scan or audit targets you own or have explicit written authorization to test.
