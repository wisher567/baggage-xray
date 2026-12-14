# Security & Safety Design

`baggage-xray` inspects untrusted binary files (photos, PDFs, archives, and potentially hostile executables) directly inside the user's browser. It is engineered around zero-egress privacy, bounded parsing, and fail-closed verification.

## Threat Mitigations

### 1. Structural Zero-Egress (`connect-src 'none'`)
- Every file is inspected strictly in local browser memory (`Uint8Array` / `ArrayBuffer`).
- The production bundle (`vite.config.ts`) injects a strict Content Security Policy (`default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; font-src 'self'; connect-src 'none'; worker-src 'none'; frame-src 'none'; object-src 'none'; base-uri 'self'; form-action 'none'`), instructing the browser to block outbound `fetch`, `XMLHttpRequest`, `WebSocket`, and form-submission channels.
- For static deployments that support custom HTTP response headers, operators should mirror this CSP at the HTTP header layer and add `frame-ancestors 'none'`, `X-Frame-Options: DENY`, and `X-Content-Type-Options: nosniff`.

### 2. Bounded Zero-Inflation Binary Parsing
- **Pre-allocation size cap:** Files of `0` bytes or `> 50 MiB` (`MAX_SCAN_BYTES`) are rejected before buffer allocation.
- **Bounds-checked reads:** `BoundedReader` validates integer offsets, non-negative bounds, and `Uint8Array.byteOffset` slices on every 8/16/32-bit read.
- **Loop & complexity guards:**
  - TIFF/EXIF parsing tracks visited IFD offsets (`visitedIfds`), restricts `ExifIFD`/`GPSIFD` pointer recursion to `IFD0`, and scans embedded JPEG thumbnails in strict $O(N)$ time.
  - ZIP inspection reads Central Directory and Local File Header records without inflating compressed streams (immune to Zip-Bomb decompression amplification) and caps entry traversal at `10,000` records.
  - PNG chunk traversal enforces `<= 0x7FFFFFFF` chunk lengths and a `10,000`-chunk cap.

### 3. Fail-Closed Sanitization & Polyglot Defense
- **Quarantine of executables & Bidi disguises:** Native executables (`MZ`/`PE`, `ELF`, `Mach-O`) and filenames containing Unicode Bidirectional Override (`RTLO`) characters are quarantined unconditionally and can never be downloaded as "cleaned" documents.
- **Structural integrity enforcement:** Truncated JPEG/PNG/PDF/ZIP streams, missing `EOI`/`IEND`/`%%EOF`/`EOCD` terminators, fake trailing EOCD records, Local File Header vs. Central Directory filename/size mismatches, unindexed archive gaps, compressed PDF `/ObjStm` streams, and multi-format polyglots emit non-confiscatable `integrity` or `spoofing` findings.
- **Mandatory re-scan gate:** `sanitizeBytes` re-runs `scanBytes` on every sanitized buffer and fails closed (`status: 'verification-failed'`) if `detectedFormat` changes, `threatLevel !== 'clear'`, or any residual warning, critical, or confiscatable finding remains.

### 4. XSS, Unicode Spoofing & Download Filename Containment
- Zero `dangerouslySetInnerHTML`, `innerHTML`, `eval`, or dynamic code execution exists in the codebase.
- Extracted metadata, filenames, chunk types, and archive receipt labels pass through `scrubDisplayText`, stripping ASCII/C1 control characters, zero-width format characters, and Unicode Bidi overrides (`\u061C`, `\u200E-\u200F`, `\u202A-\u202E`, `\u2066-\u2069`).
- Clean downloads enforce safe MIME types and `sanitizeDownloadFilename`, stripping path traversal segments, enforcing a `clean-` prefix, and matching the verified binary magic extension.

## Reporting a Vulnerability
Please open a private security advisory on GitHub rather than a public issue if you discover a parser DoS, verification bypass, or UI spoofing vulnerability.
