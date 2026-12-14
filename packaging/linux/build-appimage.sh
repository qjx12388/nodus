#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

cargo build --release --locked -p nodus-desktop -p nodus-cli

APPDIR="$ROOT/target/AppDir"
rm -rf "$APPDIR"
mkdir -p \
    "$APPDIR/usr/bin" \
    "$APPDIR/usr/share/applications" \
    "$APPDIR/usr/share/icons/hicolor/scalable/apps"

cp "$ROOT/target/release/nodus-desktop" "$APPDIR/usr/bin/nodus-desktop"
cp "$ROOT/target/release/nodus" "$APPDIR/usr/bin/nodus"
cp "$ROOT/packaging/linux/nodus.desktop" "$APPDIR/nodus.desktop"
cp "$ROOT/packaging/linux/nodus.desktop" "$APPDIR/usr/share/applications/nodus.desktop"
cp "$ROOT/apps/desktop/assets/icons/nodus.svg" "$APPDIR/nodus.svg"
cp "$ROOT/apps/desktop/assets/icons/nodus.svg" "$APPDIR/.DirIcon"
cp "$ROOT/apps/desktop/assets/icons/nodus.svg" "$APPDIR/usr/share/icons/hicolor/scalable/apps/nodus.svg"

cat > "$APPDIR/AppRun" <<'APPRUN'
#!/usr/bin/env bash
HERE="$(dirname "$(readlink -f "$0")")"
export PATH="$HERE/usr/bin:$PATH"
exec "$HERE/usr/bin/nodus-desktop" "$@"
APPRUN
chmod +x "$APPDIR/AppRun"

if command -v appimagetool >/dev/null 2>&1; then
    OUT_PATH="${APPIMAGE_OUT:-$ROOT/target/Nodus-$(uname -m).AppImage}"
    mkdir -p "$(dirname "$OUT_PATH")"
    APPIMAGE_EXTRACT_AND_RUN=1 ARCH="${ARCH:-$(uname -m)}" appimagetool "$APPDIR" "$OUT_PATH"
    echo "Built AppImage at $OUT_PATH"
else
    echo "Prepared AppDir at $APPDIR (install appimagetool to produce .AppImage)"
fi
