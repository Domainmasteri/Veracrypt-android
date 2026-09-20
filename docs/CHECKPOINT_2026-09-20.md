# September 20 continuation

Baseline: `af0c161` plus existing uncommitted August 29 provider/roadmap changes.
The August evidence remains in `ROADMAP_ACCEPTANCE_EVIDENCE.md`; that file is
owned by another account and was preserved. This document supersedes its local
verification status without closing the external release gates.

## Findings corrected

- exFAT discarded `ValidDataLength` after parsing and exposed undefined backing
  bytes. The production reader now retains the initialized prefix and returns
  zeroes after it. The host regression failed before the reader fix and passes
  after it, including an encrypted fixture with nonzero backing bytes.
- FAT32/exFAT sector errors after partial progress and premature chain ends
  could return success/EOF. Both readers now return failure; both providers
  reject short chunks before the advertised end of a file.
- Checksum-aware directory fuzzing found signed overflow in exFAT checksum
  rotation. Unsigned arithmetic fixes it. Host and Android sanitizer builds
  now use `-fno-sanitize-recover=all`, so findings fail the process.
- Both providers accept only `r`, reject already-cancelled requests before
  allocation, and return `FileNotFoundException` for expired sessions and
  directory-as-file opens. SAF releases cancellation listeners after streaming.
  Viewer thread names no longer contain filenames. Existing mutation rejection
  changes were preserved.
- CI now runs lint and host sanitizer regressions on pushes/PRs, in addition
  to nightly fuzzing. This is configuration, not evidence that GitHub ran or
  requires these jobs.

## Verification

- Host CTest 2/2 passed with ASan/UBSan and LSan outside the sandbox. The new
  test executes production crypto KATs and encrypted FAT32/exFAT readers but
  bypasses JNI and header opening. It is not Android ABI or official VeraCrypt
  interoperability evidence.
- After the checksum correction, all three fuzzers completed 50,000 runs with
  no sanitizer diagnostic. Only sandboxed fuzz runs disable LSan.
- The generator reproduced all three original SHA-256 hashes and generated
  the new uninitialized-tail fixture documented in `FIXTURE_PROVENANCE.md`.
- Final clean-copy Android sanitizer build passed after the checksum fix for
  both `arm64-v8a` and `x86_64`: 37 tasks (8 executed), 28s.
- Final app/native/provider lint, debug APK, app/native instrumentation APKs,
  and JVM tests passed after the native corrections and new Android fixture
  test: 257 tasks (42 executed, 1 cached, 214 up-to-date), 1m4s.

Verification copy: `/tmp/veracrypt-checkpoint-mAzcRe`; Gradle cache:
`/tmp/veracrypt-gradle`; host build: `/tmp/veracrypt-fuzz-september`.
Existing native outputs in the source tree contain directories owned by
`nobody`; copying without `.git`, `.gradle`, `.cxx`, and `build` preserved them.

## Remaining evidence gaps

- No `/dev/kvm`; `adb devices -l` is empty. Instrumentation compiled but did
  not run on either ABI.
- The test named `externalViewerClientGetsMetadataAndReadOnlyPlaintext` uses
  the target app's resolver, not an independently installed external app.
- Activity recreation has test source; provider process death/restart does not
  yet have a dedicated test. Above-4-GiB coverage remains parser metadata only.
- Official VeraCrypt filesystem interop, independent audit/P0/P1 closure and
  required branch protection are still unverified. Phases 9–11 stay locked.
- Next local review: URI/document IDs refer to paths in the active mount.
  Check that an old grant cannot expose the same path in a replacement mount.

## Stop request

The user requested a checkpoint, Git push, and stop as usage limits approached.
This checkpoint and the implementation/test changes are being committed on
`main` and pushed to `origin`. Existing August provider/roadmap changes and the
acceptance evidence are included. The two pre-existing `.orig` backup files
remain local and untracked. No external audit message or branch-policy change
was made. Remote CI results are not yet verified.

Resume with the cross-mount URI/document-grant review above. Reuse the clean
temporary build copy if it still exists, syncing current source without build
outputs. Keep the independent audit and device/official-corpus gates open.
