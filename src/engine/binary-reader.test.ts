import { describe, expect, it } from 'vitest';
import {
  BoundedReader,
  MAX_SCAN_BYTES,
  computeCrc32,
  computeShannonEntropy,
  formatByteSize,
  formatHexOffset,
  hasBidiOverrideChars,
  readFileBytes,
  sanitizeDownloadFilename,
  scrubDisplayText,
  validateIntakeSize,
} from './binary-reader.ts';

describe('binary-reader utilities & security boundaries', () => {
  it('rejects 0-byte and oversized (>50 MiB) files at intake boundary', () => {
    expect(validateIntakeSize(0)).toEqual({
      ok: false,
      error: { code: 'EMPTY_FILE' },
    });

    expect(validateIntakeSize(MAX_SCAN_BYTES + 1)).toEqual({
      ok: false,
      error: {
        code: 'FILE_TOO_LARGE',
        maxBytes: MAX_SCAN_BYTES,
        actualBytes: MAX_SCAN_BYTES + 1,
      },
    });

    expect(validateIntakeSize(1024)).toEqual({ ok: true });
  });

  it('respects Uint8Array byteOffset and returns undefined on out-of-bounds reads', () => {
    const backing = new Uint8Array([0xaa, 0xbb, 0x12, 0x34, 0x56, 0x78, 0xff]);
    const view = backing.subarray(2, 6); // [0x12, 0x34, 0x56, 0x78]
    const reader = new BoundedReader(view);

    expect(reader.length).toBe(4);
    expect(reader.readU8(0)).toBe(0x12);
    expect(reader.readU8(4)).toBeUndefined();
    expect(reader.readU8(-1)).toBeUndefined();
    expect(reader.readU16BE(0)).toBe(0x1234);
    expect(reader.readU16LE(0)).toBe(0x3412);
    expect(reader.readU16BE(3)).toBeUndefined();
    expect(reader.readU32BE(0)).toBe(0x12345678);
    expect(reader.readU32LE(0)).toBe(0x78563412);
    expect(reader.readU32BE(1)).toBeUndefined();
    expect(reader.slice(1, 3)).toEqual(new Uint8Array([0x34, 0x56]));
    expect(reader.slice(2, 10)).toBeUndefined();
  });

  it('formats hex offsets, hex previews, and byte sizes deterministically', () => {
    expect(formatHexOffset(0)).toBe('0x00000000');
    expect(formatHexOffset(42)).toBe('0x0000002A');
    expect(formatByteSize(512)).toBe('512 B');
    expect(formatByteSize(2048)).toBe('2.0 KB');
    expect(formatByteSize(3 * 1024 * 1024)).toBe('3.00 MB');

    const reader = new BoundedReader(new Uint8Array([0x4d, 0x5a, 0x90, 0x00, 0x41]));
    expect(reader.hexPreview(0, 4)).toBe('4D 5A 90 00');
    expect(reader.asciiPreview(0, 5)).toBe('MZ..A');
  });

  it('scrubs ASCII control chars and Unicode Bidi RTLO override spoofing characters', () => {
    const rtloFilename = 'invoice_\u202Efdp.exe';
    expect(hasBidiOverrideChars(rtloFilename)).toBe(true);
    expect(scrubDisplayText('Hello\x00\x07\u202EWorld\x7F!')).toBe('HelloWorld!');
    expect(scrubDisplayText('A'.repeat(200), 12)).toBe('AAAAAAAAAAAA...');
  });

  it('sanitizes download filenames against path traversal and unsafe characters', () => {
    expect(sanitizeDownloadFilename('../../etc/passwd\x00.jpg', '.jpg')).toBe(
      'clean-etc-passwd.jpg',
    );
    expect(sanitizeDownloadFilename('invoice\u202Efdp.zip', '.zip')).toBe(
      'clean-invoicefdp.zip',
    );
  });

  it('computes IEEE 802.3 CRC-32 and Shannon entropy accurately', () => {
    const checkBytes = new TextEncoder().encode('123456789');
    expect(computeCrc32(checkBytes)).toBe(0xcbf43926);

    const zeroes = new Uint8Array(64);
    expect(computeShannonEntropy(zeroes)).toBe(0);

    const uniform = new Uint8Array(256);
    for (let i = 0; i < 256; i++) {
      uniform[i] = i;
    }
    expect(computeShannonEntropy(uniform)).toBeCloseTo(8.0, 5);
  });

  it('reads File bytes via native arrayBuffer() and falls back cleanly to FileReader', async () => {
    const nativeMock = {
      arrayBuffer: async () => new Uint8Array([9, 8, 7]).buffer,
    } as unknown as File;
    expect(await readFileBytes(nativeMock)).toEqual(new Uint8Array([9, 8, 7]));

    const fallbackFile = new File([new Uint8Array([4, 5, 6])], 'test.bin');
    Object.defineProperty(fallbackFile, 'arrayBuffer', { value: undefined });
    expect(await readFileBytes(fallbackFile)).toEqual(new Uint8Array([4, 5, 6]));

    // Aborted FileReader rejects cleanly instead of hanging indefinitely
    const origFileReader = globalThis.FileReader;
    class AbortingFileReader {
      public onabort: (() => void) | null = null;
      public onload: (() => void) | null = null;
      public onerror: (() => void) | null = null;
      public readAsArrayBuffer(): void {
        this.onabort?.();
      }
    }
    globalThis.FileReader = AbortingFileReader as unknown as typeof FileReader;
    try {
      await expect(readFileBytes(fallbackFile)).rejects.toThrow(/aborted/i);
    } finally {
      globalThis.FileReader = origFileReader;
    }
  });
});
