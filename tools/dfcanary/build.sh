#!/usr/bin/env bash
# dfcanary derleme: NDK varsa static aarch64 (cihaz), yoksa host smoke-test.
set -euo pipefail
cd "$(dirname "$0")"

if [ -n "${ANDROID_NDK_HOME:-}" ] && [ -d "${ANDROID_NDK_HOME}/toolchains/llvm/prebuilt" ]; then
  HOST_TAG=$(ls "${ANDROID_NDK_HOME}/toolchains/llvm/prebuilt" | head -1)
  CC="${ANDROID_NDK_HOME}/toolchains/llvm/prebuilt/${HOST_TAG}/bin/aarch64-linux-android21-clang"
  echo "NDK bulundu: $CC"
  "$CC" -O2 -Wall -Wextra -static -o dfcanary dfcanary.c
  echo "Çıktı: $(pwd)/dfcanary (arm64, static)"
else
  echo "UYARI: ANDROID_NDK_HOME yok — host derlemesi (yalnızca mantık smoke-testi; cihaza itilemez)."
  cc -O2 -Wall -Wextra -o dfcanary dfcanary.c
  echo "Çıktı: $(pwd)/dfcanary (host, $(uname -m))"
fi
