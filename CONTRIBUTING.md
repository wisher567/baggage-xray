# Contributing to `baggage-xray`

Contributions are welcome — especially new binary format inspectors, adversarial parser/polyglot test fixtures, and accessibility refinements!

## Development Workflow

```bash
npm install
npm run typecheck
npm run lint
npm run test:coverage
npm run build
```

## Adding or Extending a Format Inspector

1. Add any new `DetectedFormat` or `FindingEvidence` variant in `src/engine/types.ts` and update exhaustive `switch` branches guarded by `assertNever`.
2. Add magic-byte detection and allowed extensions in `src/engine/magic-detector.ts`.
3. Implement the inspector in `src/engine/inspectors/<format>.ts`:
   - Read bytes exclusively through `BoundedReader` (never raw unchecked `DataView` offsets).
   - Bound all entry/chunk loops, avoid stream decompression of untrusted archives, and scrub all extracted strings via `scrubDisplayText`.
   - Emit non-confiscatable `integrity` warnings on truncated headers, missing EOF/EOI/IEND/EOCD terminators, or structural mismatches so `sanitizeBytes` fails closed.
4. Wire the inspector into `src/engine/scan.ts` (and `src/engine/sanitize.ts` if lossless metadata surgery is supported).
5. Add unit, adversarial, and sanitization round-trip tests under `src/engine/`.
