# VeraCrypt Android

Experimental, read-only Android client for a deliberately limited subset of
VeraCrypt containers. This is an independent project and is not an official
VeraCrypt distribution.

## Supported scope

- Header decryption: AES-256-XTS with PBKDF2-HMAC-SHA-512 (500,000 iterations)
- Filesystems: FAT32 and exFAT, read-only
- Access: in-app browser with folder search and image preview, read-only SAF `DocumentsProvider`, and read-only
  streaming to an external viewer
- Android: minSdk 26, target/compileSdk 35

Container creation, all filesystem writes, NTFS access, keyfiles, custom PIM,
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
4. Leaving the app closes the preview. The container stays open for browsing
   and SAF access. Select **Lock** in the browser or **Lock container** on the
   main screen when finished.

A tap on a JPEG, PNG or WebP opens the in-app preview. Long-press an image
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

## Release signing

Release signing is configured exclusively through environment variables. No
signing secret is read from `local.properties` or another properties file.

```bash
export VERACRYPT_KEYSTORE_PATH=/absolute/path/to/keystore.jks
export VERACRYPT_KEYSTORE_PASSWORD='...'
export VERACRYPT_KEY_ALIAS='...'
export VERACRYPT_KEY_PASSWORD='...'
./gradlew :app:assembleRelease
```

## Security status

This code has not completed an independent cryptographic or native-code audit.
VeraCrypt's XTS data encryption does not authenticate file contents. Opening a
file in an external viewer discloses its plaintext to that application. Do not
use this build as the only means of accessing irreplaceable data.
See [SECURITY.md](SECURITY.md) for the full threat model and reporting guidance.

## Credits and licensing

The VeraCrypt format and cryptographic design belong to the VeraCrypt project.
Review all upstream and dependency licenses before redistribution.
