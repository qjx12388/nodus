#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

rustup target add aarch64-apple-ios aarch64-apple-ios-sim
cargo build --locked -p nodus-mobile-ffi --lib --release --target aarch64-apple-ios-sim
cargo build --locked -p nodus-mobile-ffi --lib --release --target aarch64-apple-ios

cargo run --locked -p nodus-mobile-ffi --features bindgen-cli --bin uniffi-bindgen -- \
    generate \
    --library target/aarch64-apple-ios-sim/release/libnodus_mobile_ffi.a \
    --language swift \
    --out-dir apps/ios/Generated

mkdir -p apps/ios/Generated/Headers apps/ios/Frameworks
cp apps/ios/Generated/nodus_mobile_ffiFFI.h apps/ios/Generated/Headers/nodus_mobile_ffiFFI.h
cp apps/ios/Generated/nodus_mobile_ffiFFI.modulemap apps/ios/Generated/Headers/module.modulemap

rm -rf apps/ios/Frameworks/NodusCore.xcframework
xcodebuild -create-xcframework \
    -library target/aarch64-apple-ios-sim/release/libnodus_mobile_ffi.a \
    -headers apps/ios/Generated/Headers \
    -library target/aarch64-apple-ios/release/libnodus_mobile_ffi.a \
    -headers apps/ios/Generated/Headers \
    -output apps/ios/Frameworks/NodusCore.xcframework

echo "Built apps/ios/Frameworks/NodusCore.xcframework"
