# 🧳 BAGGAGE X-RAY

> **An Airport Dual-Energy X-Ray Luggage Scanner for Any File.**  
> Drop any `.jpg`, `.png`, `.pdf`, `.zip`, or `.exe` onto the conveyor belt — inspect hidden EXIF GPS coordinates, magic-byte extension disguises, camera serial numbers, obfuscated PDF `/JavaScript`, leaked `.env` secrets, and smuggled post-EOF bytes **100% locally in your browser**, then click **Confiscate Contraband** to roll out a clean file.

![100% Local](https://img.shields.io/badge/Privacy-100%25_Local_RAM-10B981?style=flat-square)
![CSP connect-src none](https://img.shields.io/badge/CSP-connect--src_'none'-22D3EE?style=flat-square)
![Zero Backend](https://img.shields.io/badge/Backend-Zero_(Static_Web)-F59E0B?style=flat-square)
![License MIT](https://img.shields.io/badge/License-MIT-3B82F6?style=flat-square)

---

## ✨ Why Baggage X-Ray?

Before you share a photo, contract PDF, or `.zip` archive online, hidden binary compartments often travel along silently inside the file:

- 📍 **Exact home/office GPS coordinates** & camera body serial numbers inside JPEG `APP1` EXIF IFDs
- 🖼️ **Uncropped original preview thumbnails** embedded inside EXIF blocks (leaking faces or badges you thought you cropped out)
- 🎭 **Trojan executables disguised as documents** (e.g., a Windows `MZ` / `PE` `.exe` renamed to `urgent-invoice.pdf` or using Unicode RTLO override characters)
- 📜 **Obfuscated PDF auto-run triggers** (`/OpenAction`, `/J#61vaScript`, `/Launch`), `/Author` & `/Producer` strings, and uncompressed XMP `<x:xmpmeta>` packets
- 🔑 **Hidden dotfiles & Zip-Slip paths** (`.env`, `__MACOSX/.DS_Store`, `../../`) packed inside `.zip` archives
- 🕵️ **Smuggled trailing steganography payloads** appended past JPEG `FF D9` (`EOI`), PNG `IEND`, PDF `%%EOF`, or ZIP `EOCD`

**Baggage X-Ray** turns dry binary forensics into an authentic **Smiths/Rapiscan dual-energy airport X-ray terminal**:

| X-Ray Color | Material Class | What It Represents Inside Your File |
| :--- | :--- | :--- |
| 🟠 **Amber / Orange** | **Organic Stream** | Compressed pixel data (`SOS`, `IDAT`), document body streams, archive payloads |
| 🔵 **Cyan** | **Inorganic Structure** | Magic-byte signatures, chunk headers, Huffman/Quantization tables, Central Directory |
| 🔷 **Cobalt Blue** | **Dense Metallic** | Compiled native machine code (`MZ`/`PE`, `ELF`, `Mach-O`) & high-entropy blocks |
| 🔴 **Crimson Pulse** | **Contraband Anomaly** | GPS coordinates, magic-byte spoofing, active `/JavaScript`, `.env` leaks, post-EOF bytes |

---

## 🚀 Try 5 Built-In Synthetic Contraband Suitcases (Zero Upload Needed)

Don't have a suspicious file handy? Click any of the **5 deterministic binary suitcases** built directly in memory:

1. **`TAG // CDG-01` — Leaky Tourist Photo (`paris-vacation.jpg`)**: Embedded Eiffel Tower GPS (`48.8583° N, 2.2944° E`), Leica body serial number, embedded EXIF JPEG thumbnail, `COM` comment, and post-`EOI` smuggled text.
2. **`TAG // SFO-02` — Stealth Launch Screenshot (`product-launch.png`)**: Valid CRC-32 PNG leaking internal author/hostname in `tEXt`/`iTXt`, `tIME` stamp, and post-`IEND` dead-drop bytes.
3. **`TAG // ZRH-03` — Weaponized M&A PDF (`confidential-contract.pdf`)**: Hex-escaped `/J#61vaScript` + `/OpenAction` trigger, `/Author` & XMP metadata stream, and post-`%%EOF` ledger payload.
4. **`TAG // SIN-04` — Leaked Repo Archive (`project-backup.zip`)**: Archive leaking `.env` credentials, `__MACOSX/.DS_Store`, `../../` Zip-Slip path traversal, and post-EOCD bytes.
5. **`TAG // FRA-05` — Disguised Trojan Invoice (`urgent-invoice.pdf`)**: Real Windows `MZ` / `PE` executable masquerading as a `.pdf` — triggers `HOSTILE` quarantine lock.

---

## ✂️ Lossless "Confiscate Contraband" Binary Surgery

Unlike naive image cleaners that re-encode your photos through `<canvas>` (degrading visual quality), **Baggage X-Ray performs surgical byte-level removal** and runs a **mandatory fail-closed verification re-scan** before unlocking download:

- **JPEG**: Strips `APP1..APP15` (EXIF/GPS/thumbnails/XMP), `COM` comments, and post-`FF D9` trailing bytes while keeping `SOS` entropy-coded pixels **byte-for-byte identical**.
- **PNG**: Strips ancillary metadata chunks (`tEXt`, `iTXt`, `zTXt`, `eXIf`, `tIME`) and post-`IEND` bytes while keeping `IDAT` compressed pixels **byte-for-byte identical**.
- **PDF**: Performs **byte-length-preserving** in-place redaction of `/Info` strings, `<x:xmpmeta>` streams, and active triggers (`/JavaScript`, `/OpenAction`, `/Launch`, including `#xx` hex escapes) so `xref` byte offsets remain 100% valid, plus trims post-`%%EOF` bytes.
- **ZIP**: Excises hidden dotfiles (`.env`, `.DS_Store`, `__MACOSX/`) and `../` traversal entries without decompressing safe entries (immune to Zip Bombs), recalculating Central Directory & EOCD offsets.
- **Disguised Executables**: Fails closed into **Quarantine** — never misleadingly marks a disguised `.exe` as a "cleaned PDF".

---

## 🔒 Zero-Trust Privacy & Security Architecture

- **`connect-src 'none'` Content Security Policy**: Baked directly into the production HTML bundle — the browser structurally blocks all `fetch`, `XHR`, `WebSocket`, or beacon calls.
- **Zero third-party binary parser dependencies**: Pure bounds-checked `DataView` / `Uint8Array` readers (`BoundedReader`) with cyclic TIFF IFD loop detection, zero ZIP stream inflation, and strict `50 MiB` pre-allocation intake guards.
- **Untrusted binary text containment**: Control characters and Unicode Bidirectional Override (`RTLO`) spoofing characters are scrubbed at the parser boundary and rendered strictly as React text nodes.

---

## 🛠️ Quick Start

```bash
git clone https://github.com/wisher567/baggage-xray.git
cd baggage-xray
npm install
npm run dev
```

### Verification Suite

```bash
npm run typecheck      # Strict TypeScript (noUncheckedIndexedAccess, exactOptionalPropertyTypes)
npm run lint           # ESLint (zero explicit any)
npm run test:coverage  # Vitest unit, integration & axe-core WCAG 2.2 accessibility suite (>=85% coverage)
npm run build          # Production static bundle with strict CSP injection
```

---

## 📄 License

MIT — see [LICENSE](./LICENSE).
