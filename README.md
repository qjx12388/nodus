# Nodus

**Nodus** is a pure-Rust, zero-knowledge encrypted SSH/Mosh/SFTP/Telnet/Serial client, workspace multiplexer, CLI companion, and self-hosted team sync server designed for full feature parity across macOS, Linux, Windows, iOS, and Android.

- **Desktop App (`apps/desktop`)**: Native GPU-accelerated UI (`gpui` + `gpui-component` + `alacritty_terminal`)
- **Mobile Apps (`apps/ios`, `apps/android`)**: Native SwiftUI & Jetpack Compose apps powered by shared Rust core (`nodus-mobile-ffi` via UniFFI)
- **CLI (`crates/nodus-cli`)**: `nodus` terminal & automation CLI
- **Server (`crates/nodus-server`)**: `nodusd` self-hosted E2EE sync, Team RBAC, SSO, Audit Log, and Live Session Sharing relay

## License

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT).
