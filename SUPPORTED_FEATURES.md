# Supported features

This file is the authoritative capability boundary for the current build.
Anything not explicitly listed as supported must fail closed as unsupported.

## Supported and enabled

| Area | Scope | Mode |
|---|---|---|
| Header | VeraCrypt `VERA` version 5 header | Read-only |
| Cipher | AES-256-XTS | Read-only |
| KDF/PRF | PBKDF2-HMAC-SHA-512, 500,000 iterations | Read-only |
| Filesystem | FAT32 | Read-only, under active hardening |
| Filesystem | exFAT | Read-only, under active hardening |
| Android SAF | Listing and streaming existing files | Read-only |
| Browser | List/grid, opt-in thumbnails, name search, manual and idle lock | Read-only |
| Local preview | JPEG, PNG, WebP, plain text and PDF pages | Read-only |
| External preview | Pipe-based plaintext stream to a selected viewer | Read-only |

The FAT32 and exFAT readers are experimental until the interoperability,
corruption and fuzz test matrices in `veracrypt_roadmap.md` are complete.

## Local preview limits

The browser loads the selected image on demand. Opt-in thumbnails use a separate
serial decoder with a 256-pixel size limit and a 6 MiB memory cache. Files must be at most 16 MiB,
with at most 64 million pixels and no edge longer than 16,384 pixels. The
decoder requests a sampled image up to 2,048 pixels per edge. JPEG orientation
uses EXIF metadata. The file extension must match the detected format. On
failure, the browser shows an error and does not launch another app.

Text previews accept UTF-8 and BOM-marked UTF-16 up to 512 KiB. HTML and XML
are inert text. PDF preview accepts up to 32 MiB and 10,000 pages. It renders
one page at a time with a 1,600-pixel edge limit. Protected or malformed PDFs
may fail. Other file types require an explicit external handoff.

## External copy

The home screen can copy a folder tree or selected files between two Android
document providers. The destination must already be writable. This separate
operation does not change the read-only container API. The preflight allows
up to 10,000 entries and 48 directory levels. A destination supplied by a
different app may be backed by an encrypted mount or plain storage.

## Explicitly unsupported

- Creating or formatting containers
- Writing, importing, deleting, renaming or truncating files inside the mounted volume
- NTFS listing, reading, writing or formatting
- Root or FUSE mounting
- Keyfiles, custom PIM values and hidden volumes
- TrueCrypt headers, non-AES ciphers and cipher cascades
- PRFs other than HMAC-SHA-512
- Recovery from a damaged header or filesystem

Unsupported mutation and mount operations are absent from the public Kotlin/JNI
API. Unsupported readable formats fail closed and never modify the selected
container.

## Security boundary

- File data encrypted with XTS is not authenticated; deliberate modification
  may not be detected.
- The application decrypts data in process memory.
- External preview grants another application access to the plaintext stream.
- Rooted or compromised devices are outside the trust boundary.
- The implementation has not yet completed an independent security audit.
