# Nodus

Zero-knowledge encrypted SSH, SFTP, Mosh, Telnet, and Serial workspace written in Rust, targeting macOS, Linux, Windows, iOS/iPadOS, and Android, plus the self-hosted `nodusd` E2EE team sync server and `nodus` CLI.

License: `Apache-2.0 OR MIT` | Bundle ID: `dev.nodus.app`

## Feature Set

- **Vault & Cryptography (`nodus-core`, `nodus-crypto`, `nodus-vault`)**: Argon2id KDF, XChaCha20-Poly1305 per-record AEAD, SQLite-backed encrypted vault, Master Recovery Key generation/restore, biometric KEK wrapping (`SecAccessControl` on Apple, Android Keystore AES-GCM, DPAPI/libsecret), folders/groups with recursive tag inheritance, identities, certificates, and encrypted `.nodusvault` backup/restore.
- **Protocols & Terminal Engine (`nodus-ssh`, `nodus-sftp`, `nodus-mosh`, `nodus-telnet`, `nodus-serial`, `nodus-terminal`)**: pure-Rust SSH (`russh`), SFTP browser + recursive transfers, Mosh UDP SSP client/roaming, Telnet NVT, Serial (`9600–921600`, RTS/CTS, `8N1`), local/remote/SOCKS5 dynamic port forwarding, Agent Forwarding, `ProxyJump` multi-hop tunneling, split-pane layout (up to 16 panes), 25+ color schemes, OSC `7501` shell integration, asciicast v2 recording/replay, and snippet variable `{{name:default}}` prompts.
- **Desktop & CLI (`apps/desktop`, `crates/nodus-cli`)**: GPU-accelerated GPUI native desktop app (`nodus-desktop`) and headless scriptable CLI (`nodus`) with JSON output, host import/export, SFTP `cp`, tunnel daemon flags, sync, team RBAC, audit logs, cloud sync, and AI commands.
- **Team Sync, SSO, Live Share & Audit (`crates/nodus-server`, `crates/nodus-sync`)**: self-hosted `nodusd` Axum server supporting SQLite and PostgreSQL, 2FA TOTP, OIDC PKCE & SAML 2.0 JIT SSO, zero-knowledge delta E2EE sync with non-destructive conflict copies, Viewer/Operator/Admin/Owner RBAC with key epoch rotation, SHA-256 hash-chained audit logs, WebSocket E2EE Live Share relay, and quota-metered AI proxy.
- **Cloud Inventory & Redacted AI (`crates/nodus-cloud`, `crates/nodus-ai`)**: pure-Rust AWS SigV4 (EC2 & Lightsail) and DigitalOcean host discovery preserving local label/identity overrides, pre-flight secret redactor, offline ranked autocomplete, and streaming/blocking AI assistant (OpenAI, Anthropic, Ollama, Nodus proxy).
- **Native Mobile (`crates/nodus-mobile-ffi`, `apps/ios`, `apps/android`)**: UniFFI 0.33 bindings powering a Universal SwiftUI iOS/iPadOS app (`Nodus.xcodeproj`) with Face ID unlock and a Jetpack Compose Material 3 Android app (`dev.nodus.app`) with `BiometricPrompt`, background `NodusSessionService`, and USB OTG serial support.

## Workspace Layout

```text
crates/
  nodus-core        Domain models, RBAC roles, themes, snippets, split layout
  nodus-crypto      Argon2id, XChaCha20-Poly1305, HKDF, recovery keys
  nodus-vault       Encrypted SQLite vault, backups, conflict copies
  nodus-ssh         russh client, ProxyJump, TCP/SOCKS5 port forwarding
  nodus-sftp        SFTP directory tree, upload/download/chmod/rename
  nodus-mosh        UDP SSP state sync, prediction & roaming
  nodus-telnet      Telnet NVT option negotiation
  nodus-serial      Desktop serial transport & presets
  nodus-terminal    VT100/xterm emulator, OSC 7501, asciicast v2 recorder
  nodus-platform    macOS Keychain, Windows DPAPI, Linux Secret Service
  nodus-sync        Pull-before-push sync engine, Live Share cipher/session
  nodus-server      nodusd self-hosted Axum + SQLite/Postgres backend
  nodus-cloud       AWS SigV4 EC2/Lightsail & DigitalOcean sync
  nodus-ai          Mandatory secret redactor, offline autocomplete, LLM clients
  nodus-mobile-ffi  UniFFI 0.33 mobile library (`NodusMobileCore`)
  nodus-cli         Headless CLI (`nodus`)
apps/
  desktop           Native GPUI desktop app (`nodus-desktop`)
  ios               SwiftUI iOS/iPadOS project (`apps/ios/Nodus.xcodeproj`)
  android           Jetpack Compose Android Gradle project (`apps/android`)
deploy/             Dockerfile, docker-compose (Postgres + Caddy), .env.example
packaging/          macOS .app, Linux AppImage, Windows WiX, mobile build scripts
```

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
  -destination 'platform=iOS Simulator,name=iPhone 18 Pro' CODE_SIGNING_ALLOWED=NO

./packaging/mobile/build-android.sh
# Produces apps/android/app/build/outputs/apk/debug/app-debug.apk
```
