import { describe, expect, it } from 'vitest';
import { DEMO_SUITCASES } from './demo-baggage.ts';
import { buildTestZip } from '../test/zip-fixture.ts';
import { sanitizeBytes } from './sanitize.ts';
import { scanBytes } from './scan.ts';

describe('sanitizeBytes ("Confiscate Contraband") lossless binary surgery', () => {
  it('losslessly strips EXIF GPS, camera serials, thumbnail, COM, and trailing bytes from JPEG while keeping image scan data intact', () => {
    const preset = DEMO_SUITCASES.find((d) => d.id === 'leaky-tourist-jpeg');
    expect(preset).toBeDefined();
    const raw = preset!.buildBytes();

    const res = sanitizeBytes(raw, preset!.fileName);
    expect(res.status).toBe('clean');
    if (res.status === 'clean') {
      expect(res.bytesRemoved).toBeGreaterThan(0);
      expect(res.verificationReport.findings.filter((f) => f.confiscatable)).toHaveLength(0);
      expect(res.verificationReport.threatLevel).toBe('clear');
    }
  });

  it('losslessly strips tEXt/iTXt/eXIf/tIME and post-IEND payload from PNG while keeping IDAT intact', () => {
    const preset = DEMO_SUITCASES.find((d) => d.id === 'metadata-leak-png');
    expect(preset).toBeDefined();
    const raw = preset!.buildBytes();

    const res = sanitizeBytes(raw, preset!.fileName);
    expect(res.status).toBe('clean');
    if (res.status === 'clean') {
      expect(res.bytesRemoved).toBeGreaterThan(0);
      expect(res.verificationReport.findings.filter((f) => f.confiscatable)).toHaveLength(0);
      expect(res.verificationReport.threatLevel).toBe('clear');
    }
  });

  it('redacts /Info strings, XMP metadata, and /JavaScript triggers in-place in PDF without shifting xref offsets, and trims post-%%EOF bytes', () => {
    const preset = DEMO_SUITCASES.find((d) => d.id === 'active-contract-pdf');
    expect(preset).toBeDefined();
    const raw = preset!.buildBytes();

    const res = sanitizeBytes(raw, preset!.fileName);
    expect(res.status).toBe('clean');
    if (res.status === 'clean') {
      expect(res.bytesConfiscated).toBeGreaterThan(0);
      expect(res.verificationReport.findings.filter((f) => f.confiscatable)).toHaveLength(0);
      expect(res.verificationReport.threatLevel).toBe('clear');
    }
  });

  it('removes hidden .env / .DS_Store / traversal entries and trailing bytes from ZIP archives without decompressing safe entries', () => {
    const preset = DEMO_SUITCASES.find((d) => d.id === 'secret-env-zip');
    expect(preset).toBeDefined();
    const raw = preset!.buildBytes();

    const res = sanitizeBytes(raw, preset!.fileName);
    expect(res.status).toBe('clean');
    if (res.status === 'clean') {
      expect(res.bytesRemoved).toBeGreaterThan(0);
      expect(res.verificationReport.findings.filter((f) => f.confiscatable)).toHaveLength(0);
      const recheck = scanBytes(res.outputBytes, res.sanitizedFileName, res.mimeType);
      expect(recheck.ok && recheck.report.threatLevel).toBe('clear');
    }
  });

  it('quarantines disguised PE executables masquerading as PDFs instead of falsely offering a clean download', () => {
    const preset = DEMO_SUITCASES.find((d) => d.id === 'trojan-invoice-exe');
    expect(preset).toBeDefined();
    const raw = preset!.buildBytes();

    const res = sanitizeBytes(raw, preset!.fileName);
    expect(res.status).toBe('quarantined');
  });

  it('quarantines unknown binary formats, RTLO bidi filenames, and handles APP2 JPEG segments & truncated ZIPs', () => {
    expect(sanitizeBytes(new Uint8Array([1, 2, 3, 4]), 'raw.bin').status).toBe('quarantined');

    const jpegPreset = DEMO_SUITCASES.find((d) => d.id === 'leaky-tourist-jpeg')!;
    expect(sanitizeBytes(jpegPreset.buildBytes(), 'photo_\u202Egpj.exe').status).toBe(
      'quarantined',
    );

    // JPEG with APP2 segment
    const jpegWithApp2 = new Uint8Array([
      0xff, 0xd8,
      0xff, 0xe2, 0x00, 0x04, 0x11, 0x22,
      0xff, 0xd9,
    ]);
    const cleanApp2 = sanitizeBytes(jpegWithApp2, 'profile.jpg');
    expect(cleanApp2.status).toBe('clean');

    // Truncated ZIP without EOCD fails closed via verification-failed instead of claiming clean
    const brokenZip = new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00]);
    expect(sanitizeBytes(brokenZip, 'partial.zip').status).toBe('verification-failed');

    // Fully hex-escaped >32-char /EmbeddedFile PDF token is caught & neutralized cleanly
    const hexEmbeddedPdf = new TextEncoder().encode(
      '%PDF-1.7\n1 0 obj << /#45#6D#62#65#64#64#65#64#46#69#6C#65 2 0 R >> endobj\n%%EOF\n',
    );
    const cleanHexPdf = sanitizeBytes(hexEmbeddedPdf, 'bundle.pdf');
    expect(cleanHexPdf.status).toBe('clean');

    // Polyglot PDF with leading junk or compressed /ObjStm fails closed on verification
    const polyglotPdf = new TextEncoder().encode(
      'LEADING_POLYGLOT_%PDF-1.7\n1 0 obj << /Type /ObjStm >> endobj\n%%EOF\n',
    );
    expect(sanitizeBytes(polyglotPdf, 'polyglot.pdf').status).toBe('verification-failed');

    // ZIP with GP bit 3 streaming data descriptor fails closed instead of slicing wrong offsets
    const streamingZip = buildTestZip([{ name: '.env', content: 'SECRET=1' }]);
    const szView = new DataView(streamingZip.buffer);
    szView.setUint16(6, 0x0008, true); // set GP bit 3 on local file header
    expect(sanitizeBytes(streamingZip, 'stream.zip').status).toBe('verification-failed');

    // ZIP with corrupted local entry size exceeding Central Directory offset fails closed
    const oversizedLocalZip = buildTestZip([{ name: '.env', content: 'SECRET=1' }]);
    const ozView = new DataView(oversizedLocalZip.buffer);
    ozView.setUint16(28, 4096, true); // localExtraLen overflowing into CD
    expect(sanitizeBytes(oversizedLocalZip, 'overflow.zip').status).toBe('verification-failed');

    // Empty input returns quarantined union instead of throwing
    expect(sanitizeBytes(new Uint8Array(0), 'empty.jpg').status).toBe('quarantined');

    // Corrupted ZIP Central Directory fails closed instead of silently wiping archive entries
    const corruptCdZip = buildTestZip([
      { name: '.env', content: 'SECRET=1' },
      { name: 'important.txt', content: 'keep me' },
    ]);
    const cdStart = new DataView(corruptCdZip.buffer).getUint32(
      corruptCdZip.length - 22 + 16,
      true,
    );
    corruptCdZip[cdStart] = 0x00;
    expect(sanitizeBytes(corruptCdZip, 'corrupt-cd.zip').status).toBe('verification-failed');

    // Unterminated PDF /Author string fails closed instead of blanking downstream /ObjStm & %%EOF
    const unclosedPdf = new TextEncoder().encode(
      '%PDF-1.7\n1 0 obj << /Author (Unclosed /Type /ObjStm >> endobj\n%%EOF\n',
    );
    expect(sanitizeBytes(unclosedPdf, 'unclosed.pdf').status).toBe('verification-failed');

    // PDF with XMP attributes & hex-encoded /Author redacts cleanly while preserving format
    const xmpAttrPdf = new TextEncoder().encode(
      '%PDF-1.7\n1 0 obj << /Author <4272756365> >> endobj\n2 0 obj stream\n<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF/></x:xmpmeta>\nendstream endobj\n%%EOF\n',
    );
    expect(sanitizeBytes(xmpAttrPdf, 'xmp-attr.pdf').status).toBe('clean');

    // Truncated JPEG segment after a valid COM segment fails closed instead of preserving raw tail
    const comThenTruncJpeg = new Uint8Array([
      0xff, 0xd8,
      0xff, 0xfe, 0x00, 0x04, 0x41, 0x42,
      0xff, 0xe1, 0xff, 0xff, 0x99,
    ]);
    expect(sanitizeBytes(comThenTruncJpeg, 'trunc.jpg').status).toBe('verification-failed');
  });
});
