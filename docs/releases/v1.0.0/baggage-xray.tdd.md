# TDD Evidence Report — `baggage-xray` v1.0.0

## 1. Source Plan & User Journeys
- **Source Plan:** Approved 6-slice vertical TDD architecture & plan (`Gate 1`).
- **Core User Journeys:**
  1. As a privacy-conscious user, I can drop any file (or load one of 5 synthetic contraband demo suitcases in 1 click) onto the airport conveyor belt and inspect hidden EXIF GPS coordinates, camera serial numbers, embedded thumbnails, PNG text chunks, PDF `/Info` + XMP + obfuscated `/JavaScript` triggers, ZIP `.env` / Zip-Slip paths, and trailing smuggled bytes 100% locally (`connect-src 'none'`).
  2. As a user inspecting suspicious downloads, I am alerted immediately when a binary executable (`MZ`/`PE`, `ELF`, `Mach-O`) or Unicode RTLO filename masquerades under a benign document extension (`.pdf`, `.jpg`) and blocked from mistakenly trusting it.
  3. As a user preparing a file for public sharing, I can click **Confiscate Contraband** to losslessly strip removable metadata & trailing bytes, see a mandatory re-scan verify `0` residual threats, and download the cleaned file.

## 2. RED → GREEN Verification Log
- **RED Gate (Engine):** `npm test` executed prior to creating production modules (`src/engine/*.ts`); all 10 suites failed as expected due to missing implementations.
- **GREEN Gate (Engine):** Implemented `BoundedReader`, `magic-detector`, 6 format inspectors (`tiff-exif`, `jpeg`, `png`, `pdf`, `zip`, `pe-executable`, `generic-fallback`), `demo-baggage`, `scan`, and `sanitize`; fixed overlapping GPS offset in `jpeg.test.ts` fixture; verified 10/10 engine suites (25 tests) passing.
- **RED Gate (UI & A11y):** Added `useReducedMotion.test.ts`, `App.test.tsx`, and `App.a11y.test.tsx`; confirmed 3 UI suites failing prior to building React components.
- **GREEN & Refactor Gate (Full Suite + Coverage + Build):**
  - Fixed real WCAG 2.5.3 `label-content-name-mismatch` flagged by `axe-core` on `Prev Finding` / `Next Finding` buttons in `HexInspector.tsx`.
  - Added `FileReader` fallback (including `onabort` rejection guard) to `readFileBytes()` for environments without `File.prototype.arrayBuffer`.
  - Replaced control-character regex with deterministic char-code loop `stripControlChars()` to satisfy ESLint `no-control-regex` without rule suppression.
- **ECC Specialist Review & Hardening Gate (`security-reviewer`, `typescript-reviewer`, `react-reviewer`, `silent-failure-hunter`):**
  - Hardened fail-closed verification across JPEG (truncated segments, stray non-`0xFF` inter-marker bytes, missing `FF D9` EOI), PNG (missing `IEND`, `>10,000` chunk cap, scrubbed chunk labels), PDF (unterminated `/Info` literal & hex strings, XMP attribute redaction, missing `%%EOF`, embedded ZIP EOCD polyglots), and ZIP (fake trailing EOCD hijack defense, Local File Header vs. Central Directory filename/size parity, unindexed gap detection, scrubbed receipt filenames).
  - Hardened `tiff-exif.ts` against deep `ExifIFD` recursion and quadratic thumbnail scans ($O(N)$ bound, proper `SHORT` pointer width).
  - Eliminated async file-intake & 360 ms belt-transition race conditions in `App.tsx`, enforced non-throwing `SanitizeResult` union contracts & `assertNever` exhaustiveness, and upgraded WCAG 2.2 accessibility (roving focus WAI-ARIA tabs with `ArrowLeft`/`ArrowRight`/`Home`/`End`, keyboard-focusable SVG compartments, focusable scrollable hex dump with `<mark>` highlights, and polite live-region announcements).

## 3. Test Specification Matrix

| # | Guarantee Verified | Test Suite | Type | Result |
|---|---|---|---|---|
| 1 | Rejects 0-byte and `>50 MiB` files; bounds-checked `DataView` respects `byteOffset`; scrubs control & RTLO bidi chars; computes IEEE CRC-32 & Shannon entropy | `src/engine/binary-reader.test.ts` | Unit | PASS (7/7) |
| 2 | Detects magic headers and flags `MZ`-as-`.pdf`, `ZIP`-as-`.jpg`, and RTLO extension spoofing | `src/engine/magic-detector.test.ts` | Unit | PASS (4/4) |
| 3 | Extracts `II` & `MM` EXIF GPS decimal degrees, serials, thumbnail, `COM`, APP1 XMP, APP2, and post-`EOI` bytes; breaks cyclic IFD loops | `src/engine/inspectors/jpeg.test.ts` | Unit | PASS (4/4) |
| 4 | Validates PNG chunk CRCs, extracts `tEXt`/`iTXt`/`eXIf`/`tIME`, flags post-`IEND` payloads, survives `0xFFFFFFFF` truncated lengths | `src/engine/inspectors/png.test.ts` | Unit | PASS (3/3) |
| 5 | Extracts PDF `/Info` leaks, XMP streams, `#xx`-escaped `/J#61vaScript` triggers, polyglot prefixes, and post-`%%EOF` bytes | `src/engine/inspectors/pdf.test.ts` | Unit | PASS (2/2) |
| 6 | Zero-inflation ZIP Central Directory scan flagging `.env`, `.DS_Store`, `../../` Zip-Slip, nested `.exe`, and post-EOCD bytes | `src/engine/inspectors/zip.test.ts` | Unit | PASS (2/2) |
| 7 | Parses Windows `MZ`/`PE` sections, high-entropy packed sections, and suspicious capability strings | `src/engine/inspectors/pe-executable.test.ts` | Unit | PASS (2/2) |
| 8 | Dispatches formats (`ELF`, `Mach-O`, `GIF`, `WebP`, fallback) and handles `File` stream intake | `src/engine/scan.test.ts` | Integration | PASS (3/3) |
| 9 | Deterministically synthesizes all 5 built-in demo contraband suitcases and verifies detection | `src/engine/demo-baggage.test.ts` | Integration | PASS (1/1) |
| 10 | Losslessly strips JPEG/PNG/ZIP contraband, redacts PDF `/Info` (literal & hex)/XMP/`/JavaScript` in-place preserving `xref`, re-scans clean, fails closed on corrupted/truncated/polyglot inputs, and quarantines disguised executables | `src/engine/sanitize.test.ts` | Integration | PASS (6/6) |
| 11 | Tracks `prefers-reduced-motion` media query and cleans up listeners | `src/hooks/useReducedMotion.test.ts` | Unit | PASS (1/1) |
| 12 | End-to-end UI flows: demo scan, roving-focus WAI-ARIA filter tabs, mouse & keyboard SVG compartment activation, hex stepping, confiscation, download, verification-failed alert, quarantine, drag-drop, >50 MiB & read-stream errors, error boundary reset | `src/App.test.tsx` | Integration | PASS (5/5) |
| 13 | Automated `axe-core` WCAG 2.2 accessibility audit across idle, contraband-detected, and sanitized states | `src/App.a11y.test.tsx` | A11y | PASS (1/1) |

## 4. Coverage & Build Summary
- **Command:** `npm run typecheck && npm run lint && npm run test:coverage && npm run build`
- **Result:** `13 passed (13)`, `41 passed (41)`
- **Coverage (v8):** `96.79%` Statements | `80.13%` Branches | `99.19%` Functions | `96.79%` Lines
- **Production Bundle:** `dist/index.html` (strict CSP `connect-src 'none'; worker-src 'none'; frame-src 'none'`), `dist/assets/*.css` (`3.41 kB` gzip), `dist/assets/*.js` (`97.21 kB` gzip).
