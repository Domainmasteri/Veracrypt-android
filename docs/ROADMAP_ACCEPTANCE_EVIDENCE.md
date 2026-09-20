# Roadmap acceptance evidence

Audited: 2026-08-29 UTC
Baseline: `af0c161` plus the changes in this audit

This matrix applies the acceptance criteria in `veracrypt_roadmap.md` literally.
Compiled tests are not treated as runtime evidence, generated containers are not
treated as official VeraCrypt interoperability evidence, and external controls
are not inferred from repository files.

| Phase | Verdict | Direct evidence | Open gate |
|---|---|---|---|
| 1 | Accepted | `SUPPORTED_FEATURES.md`, README and `SECURITY.md` consistently describe AES/PBKDF2-SHA-512 FAT32/exFAT read-only support. The app opens the source PFD in `r` mode. Public Kotlin/JNI APIs contain open/list/read/close only; mutation, create, FUSE and NTFS APIs are absent. Both providers reject write modes and mutation calls. | None for phase 1. The app's `DocumentsContract.createDocument` use is an explicit plaintext export destination, not container mutation. |
| 2 | Accepted | Signing reads only the four documented `VERACRYPT_*` variables. Debug without signing variables, signed release plus `apksigner`, all-variables-missing failure, and single-alias-missing failure are recorded in `jatkotoimenpiteet.md`. CI actions use full commit SHAs and fixture hashes are immutable. | None for phase 2. |
| 3 | Partial | Native sessions use opaque handles and duplicated descriptors. Kotlin serializes work per `ContainerSession`; close is idempotent. Instrumentation covers two simultaneous sessions, duplicate close, descriptor lifetime, cancellation and unmount, and the test APKs compile. | Runtime device/emulator evidence for simultaneous sessions and unmount-during-stream is missing. |
| 4 | Partial | SHA-512/HMAC/PBKDF2/AES/XTS self-tests, RAII wiping, checked arithmetic, geometry validation and distinct wrong-password/corrupt/I/O result paths exist. The ASan/UBSan Android native build compiles both configured ABIs. | No official VeraCrypt corpus or runtime result on both ABIs. A non-AES encrypted header cannot be distinguished from a wrong password without implementing that cipher, so the unsupported-algorithm criterion remains open. |
| 5 | Partial | FAT32 validation includes BPB bounds, LFN validation, visited-set cycle rejection, nested traversal and cross-cluster reads. The host regression passed and `bpb_fuzzer`, `fat_fuzzer`, and `directory_fuzzer` each completed 50,000 ASan/UBSan runs on 2026-08-29 without a finding. | The filesystem fixture is generator-produced. Runtime interoperability with a FAT32 container created by official VeraCrypt is missing. |
| 6 | Partial | exFAT validates main/backup boot checksums, bitmap/upcase metadata, entry sets, fragmented FAT chains, `NoFatChain` handling and 64-bit sizes. Host regression and the same 150,000 total fuzz executions passed. | Official VeraCrypt exFAT interoperability and device-level verification of real metadata/read behavior above 4 GiB are missing. |
| 7 | Partial | Providers perform authoritative lookup, reject directories and write modes, support cancellation and stream invalidation on unmount, and bound document IDs. Backup is disabled, sensitive activities use `FLAG_SECURE`, and external plaintext preview has a warning. Instrumentation covers unknown IDs, directory-as-file, external read-only access, cancellation, unmount and Activity recreate. | Instrumentation runtime execution is missing; compilation alone does not satisfy the acceptance criterion. |
| 8 | Partial | Workflow YAML parses successfully. CI contains SHA-pinned build, instrumented, signed-release, dependency/license/secret/SBOM and nightly sanitizer/fuzz jobs. Manifest/backup/UI hardening and the independent-audit handoff are present. | Independent crypto/native audit, closure of its P0/P1 findings, verified required CI/branch protection, official interoperability, and device runtime gates remain external/open. |

## Verification run on 2026-08-29

- Android native ASan/UBSan build: `:core-native:assembleDebug -PveracryptSanitizers=true` — successful, 37 actionable tasks, both `arm64-v8a` and `x86_64` CMake targets built.
- Host ASan/UBSan harness with Clang 21: build successful; CTest 1/1 passed.
- Fuzzing: BPB 50,000, FAT 50,000, directory 50,000 runs; no sanitizer finding.
- Workflow files parsed with PyYAML; `git diff --check` passed before edits.
- Read-only search found no public container write/create/FUSE/NTFS API or `#if 0` mutation block. NTFS remains an internal detection branch that returns unsupported. Plaintext export creates documents only in a user-selected external destination.

## Decision

Phases 9–11 remain locked. No repository-only change can close the remaining official interoperability, device-runtime, independent-audit or branch-policy gates.
