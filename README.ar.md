<div dir="rtl">

# Nodus

مساحة عمل مشفّرة بمعرفة صفرية لبروتوكولات SSH وSFTP وMosh وTelnet وSerial مكتوبة بلغة Rust، وتستهدف أنظمة macOS وLinux وWindows وiOS/iPadOS وAndroid، مع أداة سطر الأوامر `nodus` والخادم المستضاف ذاتيًا `nodusd` للمزامنة الجماعية المشفرة طرفيًا (E2EE).

الترخيص: `Apache-2.0 OR MIT` · معرّف الحزمة: `dev.nodus.app`

[English](README.md) | [简体中文](README.zh-CN.md) | [日本語](README.ja.md) | [Español](README.es.md) | **العربية**

## لقطات شاشة للتطبيق

<table>
  <tr>
    <td align="center" valign="top">
      <img src="docs/screenshots/desktop-hosts.png" alt="واجهة المضيفين والخزنة في Nodus لسطح المكتب" width="480" /><br />
      <sub><b>إدارة المضيفين والخزنة (سطح المكتب)</b> — شارات الشريط الجانبي، Quick Connect (⌘K)، ومحرر المضيف المنزلق</sub>
    </td>
    <td align="center" valign="top">
      <img src="docs/screenshots/desktop-terminal.png" alt="واجهة الطرفية المقسّمة ودرج المقتطفات في Nodus لسطح المكتب" width="480" /><br />
      <sub><b>الطرفية المقسّمة</b> — جلسات SSH متعددة الأجزاء، وضع البث المتزامن، الإكمال التلقائي المضمن، ودرج Snippets</sub>
    </td>
  </tr>
  <tr>
    <td align="center" valign="top">
      <img src="docs/screenshots/desktop-sftp.png" alt="متصفح ملفات SFTP مزدوج الأجزاء ومدير النقل في Nodus" width="480" /><br />
      <sub><b>متصفح SFTP مزدوج الأجزاء</b> — تصفح محلي وبعيد، شريط إجراءات مركزي، ومدير النقل المباشر</sub>
    </td>
    <td align="center" valign="top">
      <img src="docs/screenshots/mobile-app.png" alt="طرفية SSH للهواتف في تطبيق Nodus مع شريط مفاتيح اللمس" width="220" /><br />
      <sub><b>طرفية الجوال (iOS وAndroid)</b> — مقتطفات سريعة، مؤشر زمن الاستجابة، وشريط مفاتيح اللمس</sub>
    </td>
  </tr>
</table>

## المزايا الرئيسية

- **خزنة المعرفة الصفرية والأمان**: اشتقاق المفاتيح عبر Argon2id، تشفير AEAD بنمط XChaCha20-Poly1305 لكل سجل، خزنة SQLite WAL مشفرة، مفتاح الاسترداد الرئيسي، تغليف KEK بالقياسات الحيوية (`SecAccessControl` على أجهزة Apple وAndroid Keystore AES-GCM وDPAPI/libsecret)، مجلدات مع وراثة متكررة للوسوم، ونسخ احتياطي واستعادة مشفرة بصيغة `.nodusvault`.
- **البروتوكولات ومحرك الطرفية عالي الأداء**: عميل SSH مكتوب بالكامل بلغة Rust (`russh`)، متصفح SFTP مزدوج الأجزاء مع طابور نقل متكرر، تجوال Mosh UDP SSP، بروتوكول Telnet NVT، الاتصال التسلسلي Serial (`9600–921600` و`8N1`)، إعادة توجيه المنافذ المحلي والبعيد وSOCKS5، تمرير الوكيل Agent Forwarding، أنفاق `ProxyJump` متعددة القفزات، تقسيم حتى 16 جزءًا، وضع البث، أكثر من 25 سمة لونية، تكامل الصدفة OSC `7501`، تسجيل وإعادة تشغيل asciicast v2، وتصيير مخبّأ عند الطلب بسرعة 60 إطارًا في الثانية.
- **تجربة Termius على سطح المكتب والجوال وCLI**: تطبيق سطح مكتب أصلي بواجهة GPUI (`nodus-desktop`) يضم الاتصال السريع (`⌘K`) ومحرر المضيف المنزلق ودرج المقتطفات `{{name:default}}`؛ وتطبيقات جوال أصلية عبر `UniFFI 0.33` بواجهتي SwiftUI (iOS/iPadOS) وJetpack Compose Material 3 (Android) مع فتح القفل عبر Face ID و`BiometricPrompt` وشريط مفاتيح اللمس والاستطلاع المقيد بالتغيير وخدمة الجلسات الخلفية `NodusSessionService` ودعم USB OTG التسلسلي؛ بالإضافة إلى أداة `nodus` CLI القابلة للأتمتة مع مخرجات JSON.
- **مزامنة الفريق وجرد السحابة والذكاء الاصطناعي المنقّح**: خادم `nodusd` المستضاف ذاتيًا (Axum + SQLite/PostgreSQL) مع مصادقة ثنائية TOTP وتسجيل موحد OIDC PKCE وSAML 2.0 JIT، ومزامنة دلتا بمعرفة صفرية مع حفظ نسخ التعارض دون حذف، وصلاحيات RBAC (Viewer/Operator/Admin/Owner) مع تدوير حقب المفاتيح، وسجلات تدقيق متسلسلة عبر SHA-256، وبث مشاركة مباشرة مشفر طرفيًا عبر WebSocket، واكتشاف خوادم AWS SigV4 (EC2/Lightsail) وDigitalOcean، ومنقّح أسرار إلزامي قبل الإرسال، وإكمال تلقائي مرتّب دون اتصال، ومساعد ذكاء اصطناعي (OpenAI وAnthropic وOllama ووكيل Nodus).

## هيكل مساحة العمل

| المجال | المكونات | الدور |
| :--- | :--- | :--- |
| **النواة والخزنة** | `nodus-core`, `nodus-crypto`, `nodus-vault`, `nodus-platform` | نماذج النطاق، تشفير Argon2id/XChaCha20-Poly1305، خزنة SQLite المشفرة، وتكامل مفاتيح النظام |
| **البروتوكولات والطرفية** | `nodus-ssh`, `nodus-sftp`, `nodus-mosh`, `nodus-telnet`, `nodus-serial`, `nodus-terminal` | طبقات النقل، إعادة توجيه المنافذ، `ProxyJump`، محاكي VT100/xterm، وOSC `7501` وasciicast v2 |
| **المزامنة والسحابة والذكاء والـ CLI** | `nodus-sync`, `nodus-server` (`nodusd`), `nodus-cloud`, `nodus-ai`, `nodus-mobile-ffi`, `nodus-cli` | المزامنة المشفرة E2EE، خادم RBAC والتدقيق، اكتشاف AWS/DO، تنقيح الأسرار، روابط UniFFI، وأداة CLI |
| **التطبيقات** | `apps/desktop` (`nodus-desktop`), `apps/ios` (`Nodus.xcodeproj`), `apps/android` (`dev.nodus.app`) | تطبيقات GPUI لسطح المكتب وSwiftUI لأنظمة Apple وJetpack Compose لنظام Android |
| **البنية التحتية والتحزيم** | `deploy/`, `packaging/` | ملف `Dockerfile`، و`docker-compose.yml` (Postgres + Caddy)، ونصوص البناء لأنظمة macOS وLinux وWindows والجوال |

## البدء السريع

### اختبارات مساحة العمل وفحص الشيفرة

</div>

<div dir="ltr">

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

</div>

<div dir="rtl">

### تطبيق سطح المكتب وأداة CLI

</div>

<div dir="ltr">

```bash
cargo run -p nodus-desktop
cargo run -p nodus-cli --bin nodus -- --help
./packaging/macos/bundle.sh          # macOS .app bundle
./packaging/linux/build-appimage.sh  # Linux AppDir / AppImage
```

</div>

<div dir="rtl">

### الخادم المستضاف ذاتيًا (`nodusd`)

</div>

<div dir="ltr">

```bash
cp deploy/.env.example deploy/.env
docker compose -f deploy/docker-compose.yml up -d --build
```

</div>

<div dir="rtl">

### أنظمة iOS وAndroid

</div>

<div dir="ltr">

```bash
./packaging/mobile/build-ios.sh
xcodebuild test -project apps/ios/Nodus.xcodeproj -scheme NodusApp \
  -destination 'platform=iOS Simulator,name=iPhone 18 Pro' CODE_SIGN_ALLOWED=NO

./packaging/mobile/build-android.sh
# Produces apps/android/app/build/outputs/apk/debug/app-debug.apk
```

</div>
