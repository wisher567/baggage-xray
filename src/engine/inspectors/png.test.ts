import { describe, expect, it } from 'vitest';
import { computeCrc32 } from '../binary-reader.ts';
import { inspectPng } from './png.ts';

function makePngChunk(type: string, data: Uint8Array, corruptCrc = false): Uint8Array {
  const typeBytes = new TextEncoder().encode(type);
  const out = new Uint8Array(12 + data.length);
  const view = new DataView(out.buffer);
  view.setUint32(0, data.length, false);
  out.set(typeBytes, 4);
  out.set(data, 8);

  const crcInput = new Uint8Array(4 + data.length);
  crcInput.set(typeBytes, 0);
  crcInput.set(data, 4);
  const crc = computeCrc32(crcInput) ^ (corruptCrc ? 0xffffffff : 0);
  view.setUint32(8 + data.length, crc >>> 0, false);
  return out;
}

describe('inspectPng forensic detector', () => {
  it('detects tEXt, iTXt, eXIf, tIME metadata chunks, invalid CRCs, and trailing bytes after IEND', () => {
    const sig = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    const ihdr = makePngChunk('IHDR', new Uint8Array(13));
    const text = makePngChunk('tEXt', new TextEncoder().encode('Author\0alice@internal.corp'));
    const badIdat = makePngChunk('IDAT', new Uint8Array([0x78, 0x9c, 0x63, 0x00]), true);
    const iend = makePngChunk('IEND', new Uint8Array(0));
    const trailing = new TextEncoder().encode('SECRET_APPENDED_PAYLOAD');

    const total = sig.length + ihdr.length + text.length + badIdat.length + iend.length + trailing.length;
    const png = new Uint8Array(total);
    let off = 0;
    for (const part of [sig, ihdr, text, badIdat, iend, trailing]) {
      png.set(part, off);
      off += part.length;
    }

    const result = inspectPng(png);

    const metaFinding = result.findings.find((f) => f.category === 'metadata');
    expect(metaFinding).toBeDefined();
    expect(metaFinding?.detail).toContain('alice@internal.corp');

    const crcFinding = result.findings.find((f) => f.category === 'integrity');
    expect(crcFinding).toBeDefined();

    const trailingFinding = result.findings.find((f) => f.category === 'trailing-data');
    expect(trailingFinding).toBeDefined();
    expect(trailingFinding?.range.byteLength).toBe(trailing.length);
  });

  it('handles truncated 0xFFFFFFFF chunk lengths safely without throwing or OOM', () => {
    const malformed = new Uint8Array([
      0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
      0xff, 0xff, 0xff, 0xff, 0x74, 0x45, 0x58, 0x74,
    ]);
    const result = inspectPng(malformed);
    expect(result.findings.some((f) => f.category === 'integrity')).toBe(true);
  });

  it('handles non-PNG headers, ancillary eXIf chunks, and tIME chunks cleanly', () => {
    expect(inspectPng(new Uint8Array([1, 2, 3, 4])).compartments).toHaveLength(0);

    const sig = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    const ihdr = makePngChunk('IHDR', new Uint8Array(13));
    const exif = makePngChunk('eXIf', new Uint8Array([0, 1, 2, 3]));
    const shortTime = makePngChunk('tIME', new Uint8Array([1, 2]));
    const iend = makePngChunk('IEND', new Uint8Array(0));

    const png = new Uint8Array(
      sig.length + ihdr.length + exif.length + shortTime.length + iend.length,
    );
    let off = 0;
    for (const p of [sig, ihdr, exif, shortTime, iend]) {
      png.set(p, off);
      off += p.length;
    }

    const res = inspectPng(png);
    expect(res.findings.some((f) => f.title.includes('eXIf'))).toBe(true);
    expect(res.findings.some((f) => f.title.includes('tIME'))).toBe(true);

    // Valid TIFF IFD0 Software tag embedded inside PNG eXIf chunk
    const validTiff = new Uint8Array(32);
    const tv = new DataView(validTiff.buffer);
    validTiff.set(new TextEncoder().encode('II'), 0);
    tv.setUint16(2, 0x002a, true);
    tv.setUint32(4, 8, true);
    tv.setUint16(8, 1, true); // 1 entry
    tv.setUint16(10, 0x0131, true); // Software
    tv.setUint16(12, 2, true); // ASCII
    tv.setUint32(14, 4, true); // 4 bytes inline
    validTiff.set(new TextEncoder().encode('GIMP'), 18);
    const realExifChunk = makePngChunk('eXIf', validTiff);
    const pngWithRealExif = new Uint8Array(
      sig.length + ihdr.length + realExifChunk.length + iend.length,
    );
    let cursor = 0;
    for (const part of [sig, ihdr, realExifChunk, iend]) {
      pngWithRealExif.set(part, cursor);
      cursor += part.length;
    }
    const exifRes = inspectPng(pngWithRealExif);
    expect(exifRes.findings.some((f) => f.detail.includes('GIMP'))).toBe(true);

    // Truncated PNG missing IEND raises an integrity warning
    const noIendPng = new Uint8Array(sig.length + ihdr.length);
    noIendPng.set(sig, 0);
    noIendPng.set(ihdr, sig.length);
    expect(
      inspectPng(noIendPng).findings.some((f) => f.category === 'integrity'),
    ).toBe(true);
  });
});
