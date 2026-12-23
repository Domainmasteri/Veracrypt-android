#!/usr/bin/env bash
# Linux, JDK 17, kotlinc and a C++17 compiler. No Android SDK required.
set -euo pipefail
cd "$(dirname "$0")/.."
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
: "${JAVA_HOME:?Set JAVA_HOME to the JDK directory}"
"${CXX:-c++}" -std=c++17 -DNDEBUG -O2 -shared -fPIC \
    -Icore-native/fuzz/host-include -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/linux" \
    core-native/src/main/cpp/{veracrypt_jni,filesystem_validation,secure_memory}.cpp \
    -o "$out/libveracrypt-native.so"
kotlinc core-api/src/main/java/io/veracrypt/android/coreapi/*.kt \
    core-native/src/main/java/io/veracrypt/android/corenative/{NativeBridge,ContainerSession}.kt \
    app/src/main/java/io/veracrypt/android/PreviewData.kt tools/check_gallery.kt \
    -d "$out/gallery.jar"
kotlin -J-Djava.awt.headless=true -J-Djava.library.path="$out" -classpath "$out/gallery.jar" \
    Check_galleryKt < core-native/src/androidTest/assets/gallery_test.vc
