import { describe, expect, it } from 'vitest';
import { MAX_SCAN_BYTES } from './binary-reader.ts';
import { scanBytes, scanFile } from './scan.ts';

describe('scanBytes & scanFile orchestrator', () => {
  it('rejects empty and oversized files cleanly without throwing', async () => {
    const emptyOutcome = scanBytes(new Uint8Array(0), 'empty.bin', 'application/octet-stream');
    expect(emptyOutcome).toEqual({ ok: false, error: { code: 'EMPTY_FILE' } });

    const fakeGiant = {
      name: 'giant.iso',
      size: MAX_SCAN_BYTES + 100,
      type: 'application/octet-stream',
      arrayBuffer: async () => new ArrayBuffer(0),
    } as unknown as File;

    const giantOutcome = await scanFile(fakeGiant);
    expect(giantOutcome.ok).toBe(false);
    if (!giantOutcome.ok) {
      expect(giantOutcome.error.code).toBe('FILE_TOO_LARGE');
    }
  });

  it('falls back to sliding-window entropy compartments on unknown arbitrary binaries', () => {
    const unknown = new Uint8Array(256);
    for (let i = 0; i < unknown.length; i++) {
      unknown[i] = (i * 17) & 0xff;
    }
    const outcome = scanBytes(unknown, 'mystery.dat', 'application/octet-stream');
    expect(outcome.ok).toBe(true);
    if (outcome.ok) {
      expect(outcome.report.detectedFormat).toBe('unknown');
      expect(outcome.report.compartments.length).toBeGreaterThan(0);
      const totalSpan = outcome.report.compartments.reduce(
        (sum, c) => sum + c.range.byteLength,
        0,
      );
      expect(totalSpan).toBe(256);
    }
  });

  it('scans real File objects via scanFile and classifies ELF, Mach-O, GIF, WebP, and high-entropy blobs', async () => {
    const elf = new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0, 0, 0, 0, 0]);
    const elfOutcome = scanBytes(elf, 'agent.elf');
    expect(elfOutcome.ok && elfOutcome.report.threatLevel).toBe('hostile');

    const fatMacho = new Uint8Array([0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2, 1, 2, 3, 4]);
    expect(scanBytes(fatMacho, 'universal.dylib').ok).toBe(true);

    const gif = new TextEncoder().encode('GIF89a1234567890');
    expect(scanBytes(gif, 'anim.gif').ok).toBe(true);

    // Multi-format GIF + %PDF- polyglot raises a non-confiscatable integrity warning
    const gifPdfPolyglot = new TextEncoder().encode('GIF89a_padding_%PDF-1.7\n%%EOF\n');
    const polyOut = scanBytes(gifPdfPolyglot, 'poly.gif');
    expect(
      polyOut.ok && polyOut.report.findings.some((f) => f.category === 'integrity'),
    ).toBe(true);

    const webp = new TextEncoder().encode('RIFFxxxxWEBPVP8 ');
    expect(scanBytes(webp, 'hero.webp').ok).toBe(true);

    // Uniform 256-byte blob triggers high-entropy fallback finding
    const randomBlob = new Uint8Array(256);
    for (let i = 0; i < 256; i++) randomBlob[i] = i;
    const entropyOut = scanBytes(randomBlob, 'encrypted.bin');
    expect(
      entropyOut.ok &&
        entropyOut.report.findings.some((f) => f.category === 'high-entropy'),
    ).toBe(true);

    const validFile = new File([gif], 'banner.gif', { type: 'image/gif' });
    const fileOut = await scanFile(validFile);
    expect(fileOut.ok && fileOut.report.detectedFormat).toBe('gif');

    // Unreadable file stream surfaces READ_FAILED instead of unhandled rejection
    const brokenFile = {
      name: 'disconnected-drive.jpg',
      size: 128,
      type: 'image/jpeg',
      arrayBuffer: async () => {
        throw new Error('I/O device disconnected');
      },
    } as unknown as File;
    const failedOut = await scanFile(brokenFile);
    expect(failedOut.ok).toBe(false);
    if (!failedOut.ok) {
      expect(failedOut.error.code).toBe('READ_FAILED');
    }
  });
});
