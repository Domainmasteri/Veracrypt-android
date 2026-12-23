#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -f $HOME/.config/sorola/build-env.sh ]]; then
  source "$HOME/.config/sorola/build-env.sh"
fi
mode=${1:-debug}
for prefix in SOROCRYPT VERACRYPT; do
  if [[ $mode == release && $prefix == VERACRYPT ]]; then continue; fi
  for key in SIGNING_PROPERTIES KEYSTORE_PATH KEYSTORE_PASSWORD KEY_ALIAS KEY_PASSWORD KEYSTORE_BASE64; do
    unset "${prefix}_${key}"
  done
done
sha256sum -c scripts/fixtures.sha256
case "$mode" in
  debug)
    ./gradlew --no-daemon :app:assembleDebug :core-api:test :app:testDebugUnitTest \
      :app:lintDebug :core-native:lintDebug :provider-saf:lintDebug
    ;;
  release)
    verifier="${ANDROID_HOME:?Set ANDROID_HOME}/build-tools/35.0.0/apksigner"
    [[ -x $verifier ]] || { echo 'Missing Android Build Tools 35.0.0' >&2; exit 1; }
    apk=app/build/outputs/apk/release/app-release.apk
    ./gradlew --no-daemon --no-configuration-cache :app:assembleRelease
    "$verifier" verify --verbose "$apk"
    sha256sum "$apk" | tee "$apk.sha256"
    ;;
  *) echo "Usage: $0 [debug|release]" >&2; exit 2 ;;
esac
