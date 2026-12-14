# Nodus

Rust で開発されたゼロ知識暗号化対応の SSH・SFTP・Mosh・Telnet・シリアル統合ワークスペース。macOS、Linux、Windows、iOS/iPadOS、Android に対応し、`nodus` CLI およびセルフホスト型 E2EE チーム同期サーバー `nodusd` を備えています。

ライセンス: `Apache-2.0 OR MIT` · Bundle ID: `dev.nodus.app`

[English](README.md) | [简体中文](README.zh-CN.md) | **日本語** | [Español](README.es.md) | [العربية](README.ar.md)

## スクリーンショット

<table>
  <tr>
    <td align="center" valign="top">
      <img src="docs/screenshots/desktop-hosts.png" alt="Nodus デスクトップのホスト一覧とボールト画面" width="480" /><br />
      <sub><b>デスクトップ ホスト＆ボールト管理</b> — サイドバーバッジ、Quick Connect (⌘K)、スライドオーバー式ホスト編集</sub>
    </td>
    <td align="center" valign="top">
      <img src="docs/screenshots/desktop-terminal.png" alt="Nodus デスクトップの分割ペインターミナルとスニペットドロワー" width="480" /><br />
      <sub><b>分割ペインターミナル</b> — マルチペイン SSH、ブロードキャストモード、インライン補完、スニペットドロワー</sub>
    </td>
  </tr>
  <tr>
    <td align="center" valign="top">
      <img src="docs/screenshots/desktop-sftp.png" alt="Nodus デスクトップのデュアルペイン SFTP ブラウザと転送マネージャー" width="480" /><br />
      <sub><b>デュアルペイン SFTP ブラウザ</b> — ローカル／リモート操作、アクションレール、転送マネージャー</sub>
    </td>
    <td align="center" valign="top">
      <img src="docs/screenshots/mobile-app.png" alt="Nodus モバイルの SSH ターミナルとタッチ拡張バー" width="220" /><br />
      <sub><b>モバイルターミナル（iOS / Android）</b> — クイックスニペット、遅延バッジ、タッチアクセサリーバー</sub>
    </td>
  </tr>
</table>

## 主な機能

- **ゼロ知識ボールトと暗号化基盤**: Argon2id KDF、レコード単位の XChaCha20-Poly1305 AEAD、SQLite WAL 暗号化ボールト、マスターリカバリキー、生体認証 KEK ラッピング（Apple `SecAccessControl`、Android Keystore AES-GCM、DPAPI/libsecret）、再帰的タグ継承付きフォルダ／グループ、暗号化済み `.nodusvault` バックアップ＆リストア。
- **プロトコル対応と高速ターミナルエンジン**: Pure-Rust SSH（`russh`）、デュアルペイン SFTP ブラウザ＆再帰転送キュー、Mosh UDP SSP ローミング、Telnet NVT、シリアル通信（`9600–921600`、`8N1`）、ローカル／リモート／SOCKS5 動的ポートフォワーディング、Agent Forwarding、`ProxyJump` 多段トンネル、最大 16 分割ペイン、ブロードキャストモード、25 以上のカラースキーム、OSC `7501` シェル連携、asciicast v2 録画・再生、オンデマンド 60 FPS キャッシュ描画。
- **Termius スタイルのデスクトップ・モバイル・CLI**: Quick Connect（`⌘K`）、スライドオーバー式ホストエディタ、`{{name:default}}` 変数対応スニペットドロワーを備えたネイティブ GPUI デスクトップアプリ（`nodus-desktop`）。`UniFFI 0.33` ベースの Universal SwiftUI iOS/iPadOS および Jetpack Compose Material 3 Android アプリ（Face ID / `BiometricPrompt`、タッチ拡張バー、差分検知ポーリング、バックグラウンド `NodusSessionService`、USB OTG シリアル対応）。JSON 出力対応の `nodus` CLI。
- **チーム同期・クラウド検出・秘匿化 AI**: セルフホスト可能な `nodusd`（Axum + SQLite/PostgreSQL）により、TOTP 2FA、OIDC PKCE & SAML 2.0 JIT SSO、非破壊競合コピー付きゼロ知識デルタ同期、鍵エポックローテーション付き Viewer/Operator/Admin/Owner RBAC、SHA-256 ハッシュ連鎖監査ログ、WebSocket E2EE Live Share リレーを提供。さらに AWS SigV4（EC2/Lightsail）＆ DigitalOcean 自動検出、送信前シークレット自動マスク機構、オフラインランキング補完、AI アシスタント（OpenAI、Anthropic、Ollama、Nodus プロキシ）を搭載。

## ワークスペース構成

| 領域 | コンポーネント | 役割 |
| :--- | :--- | :--- |
| **コア＆ボールト** | `nodus-core`, `nodus-crypto`, `nodus-vault`, `nodus-platform` | ドメインモデル、Argon2id/XChaCha20-Poly1305 暗号、暗号化 SQLite、OS キーチェーン連携 |
| **プロトコル＆ターミナル** | `nodus-ssh`, `nodus-sftp`, `nodus-mosh`, `nodus-telnet`, `nodus-serial`, `nodus-terminal` | 各種トランスポート、転送機能、`ProxyJump`、VT100/xterm エミュレータ、OSC `7501`、asciicast v2 |
| **同期・クラウド・AI・CLI** | `nodus-sync`, `nodus-server` (`nodusd`), `nodus-cloud`, `nodus-ai`, `nodus-mobile-ffi`, `nodus-cli` | E2EE 同期、チーム RBAC・監査サーバー、AWS/DO 検出、秘匿化フィルター、UniFFI バインディング、CLI |
| **クライアントアプリ** | `apps/desktop` (`nodus-desktop`), `apps/ios` (`Nodus.xcodeproj`), `apps/android` (`dev.nodus.app`) | ネイティブ GPUI デスクトップ、SwiftUI iOS/iPadOS、Jetpack Compose Android アプリ |
| **デプロイ＆パッケージ** | `deploy/`, `packaging/` | `Dockerfile`、Postgres + Caddy `docker-compose.yml`、macOS/Linux/Windows/モバイルビルドスクリプト |

## クイックスタート

### ワークスペースのテストと Lint

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

### デスクトップと CLI

```bash
cargo run -p nodus-desktop
cargo run -p nodus-cli --bin nodus -- --help
./packaging/macos/bundle.sh          # macOS .app バンドル
./packaging/linux/build-appimage.sh  # Linux AppDir / AppImage
```

### セルフホストサーバー (`nodusd`)

```bash
cp deploy/.env.example deploy/.env
docker compose -f deploy/docker-compose.yml up -d --build
```

### iOS と Android

```bash
./packaging/mobile/build-ios.sh
xcodebuild test -project apps/ios/Nodus.xcodeproj -scheme NodusApp \
  -destination 'platform=iOS Simulator,name=iPhone 18 Pro' CODE_SIGN_ALLOWED=NO

./packaging/mobile/build-android.sh
# apps/android/app/build/outputs/apk/debug/app-debug.apk を生成します
```
