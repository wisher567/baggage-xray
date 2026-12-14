# `baggage-xray` Developer Guide

## Commands
- `npm run typecheck` — Strict TypeScript verification (`tsc -b --noEmit`) across app and build configs
- `npm run lint` — ESLint (`typescript-eslint` + `eslint-plugin-react-hooks`)
- `npm test` — Vitest unit, integration, and `axe-core` WCAG 2.2 accessibility suite
- `npm run test:coverage` — Vitest v8 coverage verification (`>=85%` lines/statements/functions, `>=80%` branches)
- `npm run build` — Production static bundle with build-injected strict Content Security Policy

## Architecture
- `src/engine/binary-reader.ts`: Bounds-checked `BoundedReader` (`DataView` wrapper respecting `byteOffset`), 50 MiB intake guard (`validateIntakeSize`), IEEE 802.3 CRC-32, Shannon entropy, control/RTLO Bidi scrubber (`scrubDisplayText`), and safe download filename generator (`sanitizeDownloadFilename`).
- `src/engine/magic-detector.ts`: Magic-byte format identification (`JPEG`, `PNG`, `PDF`, `ZIP`, `GIF`, `WebP`, `PE`, `ELF`, `Mach-O`) and extension / Unicode RTLO spoofing assessment.
- `src/engine/inspectors/*`: Zero-dependency binary inspectors (`tiff-exif.ts`, `jpeg.ts`, `png.ts`, `pdf.ts`, `zip.ts`, `pe-executable.ts`, `generic-fallback.ts`) producing dual-energy `XRayCompartment` blocks and forensic `Finding` items.
- `src/engine/scan.ts` & `src/engine/sanitize.ts`: Orchestrates full inspection (`scanBytes` / `scanFile`), multi-format polyglot checks, surgical lossless metadata removal / in-place PDF redaction (`sanitizeBytes`), and mandatory fail-closed post-sanitization verification re-scan.
- `src/engine/demo-baggage.ts`: Deterministically synthesizes 5 in-memory contraband demo suitcases with zero external asset fetches.
- `src/components/*` & `src/App.tsx`: Airport Smiths/Rapiscan dual-energy CRT X-ray console (`ConveyorStage`, `DemoBaggageRack`, `ConfiscationPanel`, `XRayViewport`, `FindingsPanel`, `HexInspector`, `ConsoleErrorBoundary`).

## Invariants
- **Zero network egress:** Production HTML injects `connect-src 'none'; worker-src 'none'; frame-src 'none'; object-src 'none'; form-action 'none'`. Never introduce `fetch`, `WebSocket`, analytics beacons, or remote fonts/assets.
- **Bounds-checked & zero-inflation binary parsing:** Never decompress untrusted ZIP/PDF streams in-browser; always read through `BoundedReader`, cap loop iterations, and pass untrusted binary strings through `scrubDisplayText` before rendering.
- **Fail-closed sanitization:** `sanitizeBytes` never throws and never marks an executable, RTLO disguise, truncated/corrupted container, or polyglot file as `'clean'`. Every cleaned buffer must pass a full `scanBytes` verification re-scan with `0` residual warnings/criticals/confiscatable items and matching `detectedFormat`.
