# Nodus

Espacio de trabajo SSH, SFTP, Mosh, Telnet y Serial con cifrado de conocimiento cero escrito en Rust para macOS, Linux, Windows, iOS/iPadOS y Android, junto con la CLI `nodus` y el servidor autoalojado `nodusd` de sincronización E2EE para equipos.

Licencia: `Apache-2.0 OR MIT` · Bundle ID: `dev.nodus.app`

[English](README.md) | [简体中文](README.zh-CN.md) | [日本語](README.ja.md) | **Español** | [العربية](README.ar.md)

## Capturas de pantalla

<table>
  <tr>
    <td align="center" valign="top">
      <img src="docs/screenshots/desktop-hosts.png" alt="Espacio de trabajo de hosts y bóveda en Nodus Desktop" width="480" /><br />
      <sub><b>Hosts y Bóveda en Escritorio</b> — Insignias laterales, Quick Connect (⌘K) y editor deslizable de hosts</sub>
    </td>
    <td align="center" valign="top">
      <img src="docs/screenshots/desktop-terminal.png" alt="Terminal dividida y cajón de snippets en Nodus Desktop" width="480" /><br />
      <sub><b>Terminal con Paneles Divididos</b> — Múltiples paneles SSH, Modo Broadcast, autocompletado y cajón de Snippets</sub>
    </td>
  </tr>
  <tr>
    <td align="center" valign="top">
      <img src="docs/screenshots/desktop-sftp.png" alt="Explorador SFTP de doble panel y gestor de transferencias en Nodus Desktop" width="480" /><br />
      <sub><b>Explorador SFTP de Doble Panel</b> — Navegación local/remota, barra de acciones y gestor de transferencias</sub>
    </td>
    <td align="center" valign="top">
      <img src="docs/screenshots/mobile-app.png" alt="Terminal SSH móvil de Nodus con barra de accesorios táctiles" width="220" /><br />
      <sub><b>Terminal Móvil (iOS y Android)</b> — Snippets rápidos, indicador de latencia y barra táctil de accesorios</sub>
    </td>
  </tr>
</table>

## Características principales

- **Bóveda de conocimiento cero y seguridad**: derivación de claves Argon2id, AEAD XChaCha20-Poly1305 por registro, bóveda cifrada en SQLite WAL, clave maestra de recuperación, envoltura biométrica de KEK (`SecAccessControl` en Apple, Android Keystore AES-GCM, DPAPI/libsecret), carpetas con herencia recursiva de etiquetas y respaldo/restauración cifrada `.nodusvault`.
- **Protocolos y motor de terminal de alto rendimiento**: SSH en Rust puro (`russh`), navegador SFTP de doble panel con cola de transferencias recursivas, itinerancia UDP SSP con Mosh, Telnet NVT, Serial (`9600–921600`, `8N1`), reenvío de puertos local/remoto/SOCKS5, Agent Forwarding, túneles multisalto `ProxyJump`, hasta 16 paneles divididos, Modo Broadcast, más de 25 temas de color, integración de shell OSC `7501`, grabación/reproducción asciicast v2 y renderizado bajo demanda a 60 FPS con caché.
- **Escritorio, móvil y CLI al estilo Termius**: aplicación de escritorio nativa con GPUI (`nodus-desktop`) que incluye Quick Connect (`⌘K`), editor de hosts deslizable y cajón de snippets con variables `{{name:default}}`; apps móviles nativas mediante `UniFFI 0.33` en SwiftUI (iOS/iPadOS) y Jetpack Compose Material 3 (Android) con Face ID / `BiometricPrompt`, barra táctil de accesorios, sondeo eficiente por dirty-flag, servicio en segundo plano `NodusSessionService` y soporte serial USB OTG; CLI `nodus` automatizable con salida JSON.
- **Sincronización en equipo, inventario cloud e IA redactada**: servidor autoalojado `nodusd` (Axum + SQLite/PostgreSQL) con 2FA TOTP, SSO JIT mediante OIDC PKCE y SAML 2.0, sincronización delta de conocimiento cero con copias de conflicto no destructivas, RBAC (Viewer/Operator/Admin/Owner) con rotación de épocas de clave, registros de auditoría encadenados por SHA-256, retransmisión Live Share E2EE por WebSocket, descubrimiento de hosts en AWS SigV4 (EC2/Lightsail) y DigitalOcean, redactor obligatorio de secretos previo al envío, autocompletado offline con ranking y asistente de IA (OpenAI, Anthropic, Ollama y proxy Nodus).

## Estructura del workspace

| Área | Componentes | Función |
| :--- | :--- | :--- |
| **Núcleo y bóveda** | `nodus-core`, `nodus-crypto`, `nodus-vault`, `nodus-platform` | Modelos de dominio, criptografía Argon2id/XChaCha20-Poly1305, bóveda SQLite cifrada e integración con llaveros del SO |
| **Protocolos y terminal** | `nodus-ssh`, `nodus-sftp`, `nodus-mosh`, `nodus-telnet`, `nodus-serial`, `nodus-terminal` | Transportes, reenvío de puertos, `ProxyJump`, emulador VT100/xterm, OSC `7501` y asciicast v2 |
| **Sincronización, cloud, IA y CLI** | `nodus-sync`, `nodus-server` (`nodusd`), `nodus-cloud`, `nodus-ai`, `nodus-mobile-ffi`, `nodus-cli` | Sincronización E2EE, servidor RBAC/auditoría, descubrimiento AWS/DO, redactor de secretos, bindings UniFFI y CLI |
| **Aplicaciones** | `apps/desktop` (`nodus-desktop`), `apps/ios` (`Nodus.xcodeproj`), `apps/android` (`dev.nodus.app`) | Clientes nativos en GPUI (escritorio), SwiftUI (iOS/iPadOS) y Jetpack Compose (Android) |
| **Infraestructura y empaquetado** | `deploy/`, `packaging/` | `Dockerfile`, `docker-compose.yml` (Postgres + Caddy) y scripts para macOS, Linux, Windows y móvil |

## Inicio rápido

### Pruebas y linting del workspace

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

### Escritorio y CLI

```bash
cargo run -p nodus-desktop
cargo run -p nodus-cli --bin nodus -- --help
./packaging/macos/bundle.sh          # Paquete .app para macOS
./packaging/linux/build-appimage.sh  # AppDir / AppImage para Linux
```

### Servidor autoalojado (`nodusd`)

```bash
cp deploy/.env.example deploy/.env
docker compose -f deploy/docker-compose.yml up -d --build
```

### iOS y Android

```bash
./packaging/mobile/build-ios.sh
xcodebuild test -project apps/ios/Nodus.xcodeproj -scheme NodusApp \
  -destination 'platform=iOS Simulator,name=iPhone 18 Pro' CODE_SIGN_ALLOWED=NO

./packaging/mobile/build-android.sh
# Genera apps/android/app/build/outputs/apk/debug/app-debug.apk
```
