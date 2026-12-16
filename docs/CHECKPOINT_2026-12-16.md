# December 16, 2026 continuation and demo review handoff

Baseline: `a8568344cc9a5b343098a4eea546ec0d95673481` (September checkpoint).
Development branch: `fix/session-scoped-access`. Main is intentionally
unchanged pending review and Android runtime verification.

## Review summary

The September checkpoint identified stale SAF and external-viewer grants
as the next priority. This branch scopes root/document IDs and external
viewer URIs to a random per-session namespace; legacy path-only IDs fail
closed. The namespace is not an authorization secret and Android URI
permissions still apply. The viewer URI encodes the file as a path segment,
not a query argument. Tree ancestry checks require both IDs to belong to the
same currently captured session.

Additional work:

- Explicit Browse and Lock controls, session-specific unmount, SAF root
  change notifications, and protection against late unlock results and
  restored explorer/export state from another mount.
- Password field opts out of autofill and IME personalized learning. This
  is best-effort platform guidance, not a guarantee against a malicious IME.
- Reliable-pipe and export chunks are cleared after use. Export rejects
  short reads, limits recursion, checks session liveness and attempts to
  remove newly created incomplete output files. Previously exported plaintext
  and data retained by another app cannot be erased by locking.
- New Kotlin/JUnit and instrumentation test source for path boundaries,
  mount replacement, stale/mixed SAF tree IDs, legacy viewer links, and
  explicit locking. The tests use public synthetic fixtures only.
- Corrected the workflow's invalid job-level runner context. Production
  signing now requires manual dispatch on main and successful preceding
  security/build/instrumented jobs, with signing secrets scoped to the
  necessary steps. This does not substitute for the independent review gate.

## Verified in this continuation

- The pure Kotlin MountPaths helper was compiled with kotlinc-jvm 1.9.0
  and tested on OpenJDK 21.0.12. All harness checks passed. The local Git
  blob ID matched the fetched repository file exactly:
  `a45970788f898da13bcf5a1b48124426c0167476`.
- Reproduce this narrow host test without an Android SDK:

  ```bash
  kotlinc core-api/src/main/java/io/veracrypt/android/coreapi/MountPaths.kt \
    tools/check_mount_paths.kt -include-runtime -d /tmp/vc-mount-check.jar
  java -jar /tmp/vc-mount-check.jar
  ```

- GitHub accepted the commits and branch updates. The previous workflow
  run had no jobs. After the runner-context fix, GitHub recognized the
  workflow as Android CI and created the expected jobs.
- Latest checked source commit:
  `f39d130db16b480d5c947bb25d02a55378370231`.
  [CI run 49690450856](https://github.com/Domainmasteri/Veracrypt-android/actions/runs/49690450856)
  failed: build, security and instrumented jobs all had zero recorded steps.
  A previous job-log request returned 404/BlobNotFound. The root cause of
  this remaining runner-side failure is not established.
- No local Android SDK, adb/emulator or access to the repository via git
  network transport was available in this environment. No full Android
  build, JUnit task, native test or device instrumentation is claimed here.

## Demo checklist for a maintainer

1. Inspect the draft change set and resolve the GitHub Actions runner issue.
2. Run `./gradlew :app:assembleDebug :core-api:test :app:testDebugUnitTest`
   and the lint/native sanitizer commands in README and the audit handoff.
3. Run `./gradlew :core-native:connectedAndroidTest :app:connectedDebugAndroidTest`
   on both arm64-v8a and x86_64. Capture reports and exact commit/ABI.
4. Install the debug APK on a clean test device. Copy a public synthetic
   `fat32_test.vc` from core-native/src/androidTest/assets, unlock with test,
   browse the nested Unicode file, preview it only in a trusted viewer, lock
   and reopen. Verify old links fail and new links read correctly. Repeat
   for exFAT.
5. Present this as an independent experimental read-only prototype, not an
   official VeraCrypt release or an audited production security product.

## Remaining release gates

- Actual Android runtime tests on both ABIs and a separately installed
  external viewer client, including persisted/tree grants and provider
  process death/restart. The in-app instrumentation is not independent
  external-client evidence.
- Official VeraCrypt-created FAT32/exFAT interoperability corpus with
  recorded versions/digests, real large-file coverage, native/crypto audit
  and closure of P0/P1 findings.
- Verify required CI branch protection (main reported protected=false in
  the connector read), and establish project/upstream/dependency licensing
  before redistribution. No license or branch-policy changes were made.
- The September roadmap's production release and mutation gates remain
  locked. No container writing, creation, NTFS, custom PIM, keyfile or
  hidden-volume support is being claimed or enabled.

The project can be shown to VeraCrypt maintainers for technical feedback
before these gates are closed, with the limitations made explicit.
