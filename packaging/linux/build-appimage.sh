#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

cargo build --release -p nodus-desktop -p nodus-cli

APPDIR="$ROOT/target/AppDir"
rm -rf "$APPDIR"
mkdir -p "$APPDIR/usr/bin" "$APPDIR/usr/share/applications"

cp "$ROOT/target/release/nodus-desktop" "$APPDIR/usr/bin/nodus-desktop"
cp "$ROOT/target/release/nodus" "$APPDIR/usr/bin/nodus"
cp "$ROOT/packaging/linux/nodus.desktop" "$APPDIR/nodus.desktop"
cp "$ROOT/packaging/linux/nodus.desktop" "$APPDIR/usr/share/applications/nodus.desktop"

cat > "$APPDIR/AppRun" <<'APPRUN'
#!/usr/bin/env bash
HERE="$(dirname "$(readlink -f "$0")")"
export PATH="$HERE/usr/bin:$PATH"
exec "$HERE/usr/bin/nodus-desktop" "$@"
APPRUN
chmod +x "$APPDIR/AppRun"

if command -v appimagetool >/dev/null 2>&1; then
    ARCH="${ARCH:-$(uname -m)}" appimagetool "$APPDIR" "$ROOT/target/Nodus-$(uname -m).AppImage"
    echo "Built AppImage in $ROOT/target/"
else
    echo "Prepared AppDir at $APPDIR (install appimagetool to produce .AppImage)"
fi
