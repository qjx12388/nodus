# Nodus

Zero-knowledge encrypted SSH, SFTP, Mosh, Telnet, and Serial workspace written in Rust for macOS, Linux, Windows, iOS/iPadOS, and Android, paired with the `nodus` CLI and self-hosted `nodusd` E2EE team sync server.

License: `Apache-2.0 OR MIT` · Bundle ID: `dev.nodus.app`

**English** | [简体中文](README.zh-CN.md) | [日本語](README.ja.md) | [Español](README.es.md) | [العربية](README.ar.md)

## Screenshots

<table>
  <tr>
    <td align="center" valign="top">
      <img src="docs/screenshots/desktop-hosts.png" alt="Nodus Desktop Hosts and Vault Workspace" width="480" /><br />
      <sub><b>Desktop Hosts &amp; Vault Workspace</b> — Sidebar badges, Quick Connect (⌘K), and slide-over Host Editor</sub>
    </td>
    <td align="center" valign="top">
      <img src="docs/screenshots/desktop-terminal.png" alt="Nodus Desktop Split-Pane Terminal and Snippets Drawer" width="480" /><br />
      <sub><b>Split-Pane Terminal</b> — Multi-pane SSH, Broadcast Mode, inline autocomplete, and Snippets Drawer</sub>
    </td>
  </tr>
  <tr>
    <td align="center" valign="top">
      <img src="docs/screenshots/desktop-sftp.png" alt="Nodus Desktop Dual-Pane SFTP Browser and Transfer Manager" width="480" /><br />
      <sub><b>Dual-Pane SFTP Browser</b> — Local/remote navigation, action rail, and live Transfer Manager</sub>
    </td>
    <td align="center" valign="top">
      <img src="docs/screenshots/mobile-app.png" alt="Nodus Mobile SSH Terminal with Touch Accessory Bar" width="220" /><br />
      <sub><b>Mobile Terminal (iOS &amp; Android)</b> — Quick snippets, latency pill, and ergonomic Touch Accessory Bar</sub>
    </td>
  </tr>
</table>

## Key Features

- **Zero-Knowledge Vault & Security**: Argon2id KDF, per-record XChaCha20-Poly1305 AEAD, SQLite WAL encrypted vault, Master Recovery Key, biometric KEK wrapping (Apple `SecAccessControl`, Android Keystore AES-GCM, DPAPI/libsecret), groups with recursive tag inheritance, and encrypted `.nodusvault` backup/restore.
- **Protocols & High-Performance Terminal**: Pure-Rust SSH (`russh`), dual-pane SFTP browser & recursive transfer queue, Mosh UDP SSP roaming, Telnet NVT, Serial (`9600–921600`, `8N1`), local/remote/SOCKS5 port forwarding, Agent Forwarding, `ProxyJump` multi-hop tunneling, up to 16 split panes, Broadcast Mode, 25+ color schemes, OSC `7501` shell integration, asciicast v2 recording/replay, and demand-driven 60 FPS cached rendering.
- **Termius-Style Desktop, Mobile & CLI**: Native GPUI desktop app (`nodus-desktop`) with Quick Connect (`⌘K`), slide-over Host Editor, and `{{name:default}}` Snippets Drawer; Universal SwiftUI iOS/iPadOS and Jetpack Compose Material 3 Android apps (`UniFFI 0.33`) with Face ID / `BiometricPrompt`, touch accessory bar, dirty-gated terminal polling, background `NodusSessionService`, and USB OTG serial; scriptable `nodus` CLI with JSON output.
- **Team Sync, Cloud Inventory & Redacted AI**: Self-hosted `nodusd` (Axum + SQLite/PostgreSQL) with TOTP 2FA, OIDC PKCE & SAML 2.0 JIT SSO, zero-knowledge delta sync with non-destructive conflict copies, Viewer/Operator/Admin/Owner RBAC with key epoch rotation, SHA-256 hash-chained audit logs, WebSocket E2EE Live Share relay, AWS SigV4 (EC2/Lightsail) & DigitalOcean host discovery, mandatory pre-flight secret redactor, offline ranked autocomplete, and AI assistant (OpenAI, Anthropic, Ollama, Nodus proxy).

## Workspace Overview

| Area | Components | Role |
| :--- | :--- | :--- |
| **Core & Vault** | `nodus-core`, `nodus-crypto`, `nodus-vault`, `nodus-platform` | Domain models, Argon2id/XChaCha20-Poly1305 crypto, encrypted SQLite vault, OS keychain integration |
| **Protocols & Terminal** | `nodus-ssh`, `nodus-sftp`, `nodus-mosh`, `nodus-telnet`, `nodus-serial`, `nodus-terminal` | Transports, forwarding, `ProxyJump`, VT100/xterm emulator, OSC `7501`, asciicast v2 |
| **Sync, Cloud & AI** | `nodus-sync`, `nodus-server` (`nodusd`), `nodus-cloud`, `nodus-ai`, `nodus-mobile-ffi`, `nodus-cli` | E2EE sync, team RBAC & audit server, AWS/DO discovery, secret redactor, UniFFI bindings, CLI |
| **Applications** | `apps/desktop` (`nodus-desktop`), `apps/ios` (`Nodus.xcodeproj`), `apps/android` (`dev.nodus.app`) | Native GPUI desktop, SwiftUI iOS/iPadOS, and Jetpack Compose Android clients |
| **Infra & Packaging** | `deploy/`, `packaging/` | `Dockerfile`, Postgres + Caddy `docker-compose.yml`, macOS/Linux/Windows/mobile build scripts |

## Quick Start

### Workspace Tests & Lint

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

### Desktop & CLI

```bash
cargo run -p nodus-desktop
cargo run -p nodus-cli --bin nodus -- --help
./packaging/macos/bundle.sh          # macOS .app bundle
./packaging/linux/build-appimage.sh  # Linux AppDir / AppImage
```

### Self-Hosted Server (`nodusd`)

```bash
cp deploy/.env.example deploy/.env
docker compose -f deploy/docker-compose.yml up -d --build
```

### iOS & Android

```bash
./packaging/mobile/build-ios.sh
xcodebuild test -project apps/ios/Nodus.xcodeproj -scheme NodusApp \
  -destination 'platform=iOS Simulator,name=iPhone 18 Pro' CODE_SIGN_ALLOWED=NO

./packaging/mobile/build-android.sh
# Produces apps/android/app/build/outputs/apk/debug/app-debug.apk
```
