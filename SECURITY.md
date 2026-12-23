# Security model

## Current boundary

This repository implements an experimental, read-only reader for a narrow
VeraCrypt profile: AES-256-XTS, PBKDF2-HMAC-SHA-512 with 500,000 iterations,
and FAT32 or exFAT. Creation, mutation, NTFS, keyfiles, custom PIM, hidden
volumes and root/FUSE mounting are not security-reviewed capabilities and are
not exposed by the Android API or UI.

## Protected assets

- Container passwords and derived/header master keys
- Decrypted filesystem metadata and file contents
- The integrity and availability of the original container
- Release signing material

Passwords are passed as mutable UTF-8 byte arrays and cleared by the caller.
Native derived keys and session keys are wiped on every failure and close path.
The native layer owns a duplicated read-only descriptor per opaque session.

## Trust assumptions

- Android, the app sandbox, kernel, device firmware and selected document
  provider are trusted.
- A rooted, debug-compromised or physically compromised unlocked device is
  outside the confidentiality boundary.
- An external viewer is trusted by the user only after the plaintext warning.
- The build server and signing account must be trusted.

## Important limitations

- XTS encrypts sectors but does not authenticate them. A modified container can
  produce modified plaintext; parser bounds checks reduce memory-safety risk but
  do not create cryptographic integrity.
- Decrypted bytes necessarily exist in process and pipe buffers. Android may
  schedule or snapshot process memory outside this app's control.
- Local image preview trusts Android image and metadata decoders. It uses no
  app-managed disk cache and grants no external URI. Encoded byte arrays are
  cleared after use. Closing the preview, stopping the activity or losing the
  session dismisses the image and discards late results. Bitmap and graphics
  memory are managed by Android and cannot be guaranteed to be erased.
- Closing a preview or backgrounding the activity clears thumbnails. An open
  session remains accessible to authorized clients until the inactivity deadline
  or manual lock. The timer checks elapsed time including sleep. A suspended
  process can run cleanup late, so the session checks the deadline on access
  and before delivering queued reads. No guarantee of instantaneous memory
  erasure, revocation of data already read or deletion of external copies.
- PDF rendering is behind a non-exported isolated service. It receives a
  read-only proxy descriptor for one file and returns bounded pixels via pipe.
  The main process validates dimensions before allocation. Text may exist
  in immutable strings until garbage collection.
- External folder transfers use Android document providers selected by the
  user. Both providers receive plaintext. The app cannot verify destination
  encryption or atomic publication. It preflights paths, rejects name clashes
  and tries to delete an incomplete new file on error. Earlier files and
  directories can remain. No permission is persisted by the transfer.
- External preview transfers plaintext to another application, which may retain
  or upload it. Grants are read-only and scoped to the selected content URI.
- A process restart expires the in-memory mount. The provider fails closed and
  requires the user to reopen the container.
- No independent cryptography/native-code audit has been completed. Production
  release is blocked until that review and all P0/P1 findings are closed.

## Parser and provider controls

- Header, sector and filesystem arithmetic uses checked bounds before I/O.
- FAT32/exFAT cluster chains have cycle and maximum-length guards.
- FAT32 LFN and exFAT entry-set checksums and UTF-16 are validated.
- exFAT boot regions, allocation bitmap metadata and upcase checksum are
  validated before data is exposed.
- Document IDs and viewer URI path segments include a fresh random namespace
  for each opened session. Old IDs fail closed after replacement, unmount or
  process restart; no path-only legacy identifiers are accepted. Viewer URI
  grants identify an individual file in that namespace rather than a query
  parameter. The namespace is not an authorization secret: Android provider
  permissions and URI grants remain mandatory. Document paths are normalized
  and resolved from the same captured session for every request.
- Unmount cancels reliable-pipe streams before closing and wiping the session.
  The main screen provides an explicit lock action. Cancellation is scoped to
  the session being locked; it must not affect a replacement mount.
- Stream/export buffers are cleared after writing. Folder exports stop on
  session expiry or interruption, reject incomplete reads, and attempt to
  remove newly created incomplete output files. This is best-effort cleanup,
  not secure erasure; destination providers may retain plaintext.
- Release native logging is disabled; passwords, keys and private paths must
  never be logged in any build.

## Release and reporting

Release signing uses the external file specified by VERACRYPT_SIGNING_PROPERTIES
or the legacy signing variables. GitHub Actions is not used for builds. Run
secret, dependency, license and SBOM checks separately before distribution. Report suspected vulnerabilities privately to the repository owner;
do not include real containers, passwords, keys or decrypted user data.
