#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

ANDROID_HOME="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$ANDROID_HOME/ndk/27.1.12297006}"
HOST_TAG="$(uname -s | tr '[:upper:]' '[:lower:]')-x86_64"
NDK_BIN="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$HOST_TAG/bin"
if [[ ! -d "$NDK_BIN" ]]; then
    NDK_BIN="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
fi

rustup target add aarch64-linux-android x86_64-linux-android

build_abi() {
    local target="$1"
    local abi="$2"
    local clang_prefix="$3"
    local upper_target
    upper_target="$(echo "$target" | tr '[:lower:]-' '[:upper:]_')"
    local lower_target
    lower_target="$(echo "$target" | tr '-' '_')"

    env \
        ANDROID_ABI="$abi" \
        ANDROID_PLATFORM="android-26" \
        "CC_${lower_target}=$NDK_BIN/${clang_prefix}26-clang" \
        "CXX_${lower_target}=$NDK_BIN/${clang_prefix}26-clang++" \
        "AR_${lower_target}=$NDK_BIN/llvm-ar" \
        "RANLIB_${lower_target}=$NDK_BIN/llvm-ranlib" \
        "CMAKE_TOOLCHAIN_FILE_${lower_target}=$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake" \
        "CARGO_TARGET_${upper_target}_LINKER=$NDK_BIN/${clang_prefix}26-clang" \
        cargo build --locked -p nodus-mobile-ffi --lib --release --target "$target"
}

build_abi aarch64-linux-android arm64-v8a aarch64-linux-android
build_abi x86_64-linux-android x86_64 x86_64-linux-android

mkdir -p apps/android/app/src/main/jniLibs/arm64-v8a apps/android/app/src/main/jniLibs/x86_64
cp target/aarch64-linux-android/release/libnodus_mobile_ffi.so apps/android/app/src/main/jniLibs/arm64-v8a/libnodus_mobile_ffi.so
cp target/x86_64-linux-android/release/libnodus_mobile_ffi.so apps/android/app/src/main/jniLibs/x86_64/libnodus_mobile_ffi.so

cargo run --locked -p nodus-mobile-ffi --features bindgen-cli --bin uniffi-bindgen -- \
    generate \
    --library target/aarch64-linux-android/release/libnodus_mobile_ffi.so \
    --language kotlin \
    --out-dir apps/android/app/src/main/java

printf "sdk.dir=%s\n" "$ANDROID_HOME" > apps/android/local.properties

GRADLE_BIN="${GRADLE_BIN:-gradle}"
BUILD_TYPE="${BUILD_TYPE:-debug}"
if [[ "$BUILD_TYPE" == "release" ]]; then
    (cd apps/android && "$GRADLE_BIN" assembleRelease --no-daemon)
    echo "Built apps/android/app/build/outputs/apk/release/app-release.apk"
else
    (cd apps/android && "$GRADLE_BIN" assembleDebug --no-daemon)
    echo "Built apps/android/app/build/outputs/apk/debug/app-debug.apk"
fi
