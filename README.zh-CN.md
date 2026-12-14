# Nodus

基于 Rust 构建的零知识加密 SSH、SFTP、Mosh、Telnet 与串口工作区，覆盖 macOS、Linux、Windows、iOS/iPadOS 与 Android，并配套 `nodus` CLI 与可自托管的 `nodusd` 端到端加密（E2EE）团队同步服务端。

许可证：`Apache-2.0 OR MIT` · Bundle ID：`dev.nodus.app`

[English](README.md) | **简体中文** | [日本語](README.ja.md) | [Español](README.es.md) | [العربية](README.ar.md)

## 界面预览

<table>
  <tr>
    <td align="center" valign="top">
      <img src="docs/screenshots/desktop-hosts.png" alt="Nodus 桌面端主机与密钥库工作区" width="480" /><br />
      <sub><b>桌面端主机与密钥库</b> — 侧边栏计数徽章、Quick Connect (⌘K) 与滑出式主机编辑器</sub>
    </td>
    <td align="center" valign="top">
      <img src="docs/screenshots/desktop-terminal.png" alt="Nodus 桌面端分屏终端与代码片段抽屉" width="480" /><br />
      <sub><b>分屏终端工作区</b> — 多窗格 SSH、广播模式、行内自动补全与代码片段抽屉</sub>
    </td>
  </tr>
  <tr>
    <td align="center" valign="top">
      <img src="docs/screenshots/desktop-sftp.png" alt="Nodus 桌面端双栏 SFTP 文件浏览器与传输管理器" width="480" /><br />
      <sub><b>双栏 SFTP 文件浏览器</b> — 本地/远程双栏浏览、快捷操作栏与实时传输队列</sub>
    </td>
    <td align="center" valign="top">
      <img src="docs/screenshots/mobile-app.png" alt="Nodus 移动端 SSH 终端与触控扩展键盘" width="220" /><br />
      <sub><b>移动端终端（iOS / Android）</b> — 快捷片段、延迟指示器与触控辅助按键栏</sub>
    </td>
  </tr>
</table>

## 核心特性

- **零知识密钥库与安全体系**：Argon2id 密钥派生、单条记录 XChaCha20-Poly1305 AEAD 加密、SQLite WAL 加密库、主恢复密钥（Master Recovery Key）、生物识别 KEK 封装（Apple `SecAccessControl`、Android Keystore AES-GCM、DPAPI/libsecret）、支持递归标签继承的分组文件夹，以及 `.nodusvault` 加密备份与恢复。
- **多协议支持与高性能终端引擎**：纯 Rust SSH（`russh`）、双栏 SFTP 浏览与递归传输队列、Mosh UDP SSP 漫游、Telnet NVT、串口（`9600–921600`、`8N1`）、本地/远程/SOCKS5 动态端口转发、Agent Forwarding、`ProxyJump` 多跳隧道、最多 16 个分屏窗格、广播模式（Broadcast Mode）、25+ 配色方案、OSC `7501` Shell 集成、asciicast v2 录制回放，以及按需驱动的 60 FPS 缓存渲染。
- **Termius 风格桌面端、移动端与 CLI**：原生 GPUI 桌面应用（`nodus-desktop`），提供快速连接（`⌘K`）、滑出式主机编辑器与支持 `{{name:default}}` 变量的片段抽屉；基于 `UniFFI 0.33` 的通用 SwiftUI iOS/iPadOS 与 Jetpack Compose Material 3 Android 客户端，支持 Face ID / `BiometricPrompt`、触控辅助按键栏、脏标记门控终端轮询、后台 `NodusSessionService` 保活与 USB OTG 串口；支持 JSON 输出的可编程 `nodus` CLI。
- **团队同步、云资源发现与脱敏 AI 助手**：可自托管的 `nodusd` 服务端（Axum + SQLite/PostgreSQL），支持 TOTP 双因素认证、OIDC PKCE 与 SAML 2.0 JIT 单点登录、零知识增量同步与无损冲突副本、带密钥纪元轮换的 Viewer/Operator/Admin/Owner RBAC 权限控制、SHA-256 哈希链审计日志、WebSocket E2EE Live Share 实时协作中继、AWS SigV4（EC2/Lightsail）与 DigitalOcean 云主机自动发现、强制请求前敏感信息脱敏器、离线排序自动补全，以及 AI 助手（OpenAI、Anthropic、Ollama、Nodus 代理）。

## 工作区结构概览

| 模块分区 | 包含组件 | 职责说明 |
| :--- | :--- | :--- |
| **核心与加密库** | `nodus-core`, `nodus-crypto`, `nodus-vault`, `nodus-platform` | 领域模型、Argon2id/XChaCha20-Poly1305 加密原语、加密 SQLite 密钥库、系统钥匙串集成 |
| **协议与终端引擎** | `nodus-ssh`, `nodus-sftp`, `nodus-mosh`, `nodus-telnet`, `nodus-serial`, `nodus-terminal` | 各协议传输、端口转发、`ProxyJump`、VT100/xterm 仿真器、OSC `7501`、asciicast v2 |
| **同步、云发现、AI 与 CLI** | `nodus-sync`, `nodus-server` (`nodusd`), `nodus-cloud`, `nodus-ai`, `nodus-mobile-ffi`, `nodus-cli` | E2EE 增量同步、团队 RBAC 与审计服务端、AWS/DO 发现、敏感信息脱敏、UniFFI 绑定、CLI |
| **多端应用** | `apps/desktop` (`nodus-desktop`), `apps/ios` (`Nodus.xcodeproj`), `apps/android` (`dev.nodus.app`) | 原生 GPUI 桌面应用、SwiftUI iOS/iPadOS 应用与 Jetpack Compose Android 应用 |
| **部署与打包** | `deploy/`, `packaging/` | `Dockerfile`、Postgres + Caddy `docker-compose.yml`、macOS/Linux/Windows/移动端构建脚本 |

## 快速开始

### 工作区测试与代码检查

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

### 桌面端与 CLI

```bash
cargo run -p nodus-desktop
cargo run -p nodus-cli --bin nodus -- --help
./packaging/macos/bundle.sh          # macOS .app 应用包
./packaging/linux/build-appimage.sh  # Linux AppDir / AppImage
```

### 自托管服务端 (`nodusd`)

```bash
cp deploy/.env.example deploy/.env
docker compose -f deploy/docker-compose.yml up -d --build
```

### iOS 与 Android

```bash
./packaging/mobile/build-ios.sh
xcodebuild test -project apps/ios/Nodus.xcodeproj -scheme NodusApp \
  -destination 'platform=iOS Simulator,name=iPhone 18 Pro' CODE_SIGN_ALLOWED=NO

./packaging/mobile/build-android.sh
# 构建产物位于 apps/android/app/build/outputs/apk/debug/app-debug.apk
```
