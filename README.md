# VeraCrypt Android

Experimental, read-only Android client for a deliberately limited subset of
VeraCrypt containers. This is an independent project and is not an official
VeraCrypt distribution.

## Supported scope

- Header decryption: AES-256-XTS with PBKDF2-HMAC-SHA-512 (500,000 iterations)
- Filesystems: FAT32 and exFAT, read-only
- Access: list and grid views, folder search, image, text and PDF preview, read-only SAF `DocumentsProvider`, and read-only
  streaming to an external viewer
- Android: minSdk 26, target/compileSdk 35

Container creation, in-container writes, NTFS access, keyfiles, custom PIM,
hidden volumes, cipher cascades, and root/FUSE mounting are not supported.
See [SUPPORTED_FEATURES.md](SUPPORTED_FEATURES.md) for the authoritative matrix
and security limitations.

## Modules

| Module | Responsibility |
|---|---|
| `:app` | Read-only container selection and file browser |
| `:core-api` | Shared models and contracts |
| `:core-native` | Native header, crypto and read-only filesystem engine |
| `:provider-saf` | Read-only SAF provider |

## Trying the read-only prototype

1. Build/install the debug APK on a test device.
2. Copy the public [gallery fixture](core-native/src/androidTest/assets/gallery_test.vc)
   to the device. Open it with the password `test` and enter `NESTED`.
3. Type `png` in the folder search. Tap `Blue.PNG` and move to `Red.png` with
   the next button. These are deliberately tiny solid-colour images. Close the
   preview, clear the filter and tap `Wrong.jpg` to see the error state.
4. Switch to the grid using the icon next to search. Tap the eye to opt into
   thumbnails. Swipe horizontally between images, pinch or double-tap to zoom
   and drag to pan. Swiping between pages resumes after zooming out.
5. On the main screen set **Auto-lock** to 30 seconds. After that period without
   interaction, the session denies new reads. The default is five minutes.
   Select **Lock** in the browser to close immediately.

## Reader controls in 0.2.0

- Text is displayed as plain UTF-8 or BOM-marked UTF-16. PDF pages use a
  separate isolated service. Tap the arrows or swipe to change pages.
- Tap the open icon in a preview or long-press a file for the system chooser.
  Opening a container from another app requires a readable content URI.
- **Copy to a mounted folder** is a separate Android document-provider transfer.
  Pick a folder or files, then select an already mounted writable destination
  exposed by another app. Review the destination before confirming. The reader
  cannot verify that the other provider encrypts anything. A regular destination
  creates ordinary plaintext copies. This operation never mounts a volume or
  adds files to the volume opened by this reader.
- Stopping the explorer clears the preview and disables thumbnails. External
  viewing and background time count towards auto-lock. Choose **Off** only
  if you intend to lock manually.

A tap on a JPEG, PNG or WebP opens the in-app preview. Long-press a file
to request an external viewer, or a folder to export it. Confirm only if the
recipient may keep a plaintext copy. Locking cannot erase copies already made.
The interface follows the device language and includes Finnish and English.

Use synthetic data for demos. The fixture tests this reader and does not
establish compatibility with containers produced by the official desktop app.

## Local build

Requirements:

- JDK 17
- Android SDK API 35
- Android NDK 27+

```bash
./gradlew :app:assembleDebug
./gradlew :core-api:test :app:testDebugUnitTest
./gradlew :core-native:connectedAndroidTest :app:connectedDebugAndroidTest
./gradlew :core-native:assembleDebug -PveracryptSanitizers=true
```

### Gallery smoke test on Linux

With a C++17 compiler, JDK 17 (`JAVA_HOME` set) and Kotlin CLI 2.0.21, run
`bash tools/check_gallery.sh` from the repository root. This builds the
production JNI reader against the host headers and opens the synthetic
fixture through the Kotlin session API. It checks the folder, image bytes,
colours, malformed file and session close. It uses Java ImageIO for the pixel
checks. The Android decoder and activity lifecycle have separate instrumented
tests in `ImagePreviewInstrumentedTest` and `ReadOnlyProviderInstrumentedTest`.

## Server builds

GitHub Actions workflows have been removed. Run these commands from the repository root in a trusted user session with JDK 17 and Android SDK 35. The optional shared environment file is ~/.config/sorola/build-env.sh. Both commands check the committed fixture digests.

```bash
bash scripts/build-server.sh debug
bash scripts/build-server.sh release
```

Debug runs unit tests and lint. Release builds and verifies the signed APK and writes its SHA-256 digest alongside the APK. Neither command uploads artifacts. Run instrumented tests, host sanitizer tests and security reviews separately.

## Release signing

Use JDK 17, Android SDK 35, Build Tools 35.0.0 and the native build
prerequisites above. The app applies [release-signing.gradle](gradle/release-signing.gradle).
Use a trusted login environment with VERACRYPT_SIGNING_PROPERTIES exported
as an absolute path to the external keystore.properties file. Check availability
without displaying the path or its contents.

```bash
test -n "$VERACRYPT_SIGNING_PROPERTIES" && test -r "$VERACRYPT_SIGNING_PROPERTIES"
./gradlew :app:checkReleaseSigningInputs --no-configuration-cache --no-daemon
./gradlew :app:assembleRelease --no-configuration-cache --no-daemon &&
  "$ANDROID_HOME/build-tools/35.0.0/apksigner" verify --verbose app/build/outputs/apk/release/app-release.apk
```

Java Properties must contain storeFile, storePassword, keyAlias and keyPassword.
An absolute storeFile is used directly. A relative one starts at the properties
file's directory. Keep both files outside the checkout. Use only a dedicated
release key. Standard Android debug aliases and debug.keystore are rejected.
Do not enable shell tracing, Gradle debug logs or build scans with credentials.
The input check validates presence and readability. Signing tests the actual
credentials. [apksigner verify](https://developer.android.com/tools/apksigner)
checks APK signature validity. Also confirm the expected signer independently
before distribution.

Only when VERACRYPT_SIGNING_PROPERTIES is unset does the CI alternative apply.
It requires VERACRYPT_KEYSTORE_PATH, VERACRYPT_KEYSTORE_PASSWORD,
VERACRYPT_KEY_ALIAS and VERACRYPT_KEY_PASSWORD together. Legacy relative CI
paths use the app module directory. Debug builds need none of these settings. Run untrusted
branches in a clean environment without access to signing credentials.

## Security status

This code has not completed an independent cryptographic or native-code audit.
VeraCrypt's XTS data encryption does not authenticate file contents. Opening a
file in an external viewer discloses its plaintext to that application. Do not
use this build as the only means of accessing irreplaceable data.
See [SECURITY.md](SECURITY.md) for the full threat model and reporting guidance.

## Credits and licensing

The VeraCrypt format and cryptographic design belong to the VeraCrypt project.
Review all upstream and dependency licenses before redistribution.
