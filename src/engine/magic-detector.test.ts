import { describe, expect, it } from 'vitest';
import { assessFormatAndSpoofing, detectMagicFormat } from './magic-detector.ts';

describe('magic-detector & extension/RTLO spoofing assessment', () => {
  it('identifies true binary formats strictly from magic byte headers', () => {
    expect(detectMagicFormat(new Uint8Array([0xff, 0xd8, 0xff, 0xe0]))).toBe('jpeg');
    expect(
      detectMagicFormat(new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])),
    ).toBe('png');
    expect(detectMagicFormat(new TextEncoder().encode('hello %PDF-1.7\n'))).toBe('pdf');
    expect(detectMagicFormat(new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00]))).toBe('zip');
    expect(detectMagicFormat(new Uint8Array([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00]))).toBe('pe');
    expect(detectMagicFormat(new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01]))).toBe('elf');
    expect(detectMagicFormat(new Uint8Array([0xcf, 0xfa, 0xed, 0xfe, 0x07, 0x00]))).toBe('macho');
    expect(detectMagicFormat(new Uint8Array([0x01, 0x02, 0x03, 0x04]))).toBe('unknown');
  });

  it('verifies matching file extensions cleanly', () => {
    const assessment = assessFormatAndSpoofing(
      'vacation.JPG',
      new Uint8Array([0xff, 0xd8, 0xff, 0xe1, 0x00, 0x10]),
    );
    expect(assessment.detectedFormat).toBe('jpeg');
    expect(assessment.spoofAssessment.status).toBe('verified');
    expect(assessment.spoofFinding).toBeUndefined();
  });

  it('flags critical spoofing when a Windows PE executable masquerades as a .pdf', () => {
    const peBytes = new Uint8Array([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00]);
    const assessment = assessFormatAndSpoofing('urgent-invoice.pdf', peBytes);

    expect(assessment.detectedFormat).toBe('pe');
    expect(assessment.spoofAssessment.status).toBe('spoofed');
    expect(assessment.spoofFinding).toBeDefined();
    expect(assessment.spoofFinding?.severity).toBe('critical');
    expect(assessment.spoofFinding?.category).toBe('spoofing');
    expect(assessment.spoofFinding?.confiscatable).toBe(false);
  });

  it('flags critical spoofing when a ZIP archive masquerades as an image or uses RTLO override', () => {
    const zipBytes = new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00]);
    const assessment = assessFormatAndSpoofing('receipt.jpg', zipBytes);
    expect(assessment.spoofAssessment.status).toBe('spoofed');
    expect(assessment.spoofFinding?.severity).toBe('critical');

    const rtloPdf = assessFormatAndSpoofing(
      'report_\u202Efdp.exe',
      new TextEncoder().encode('%PDF-1.7\n'),
    );
    expect(rtloPdf.spoofAssessment.status).toBe('spoofed');
    expect(rtloPdf.spoofFinding?.evidence.kind).toBe('spoof');
    if (rtloPdf.spoofFinding?.evidence.kind === 'spoof') {
      expect(rtloPdf.spoofFinding.evidence.hasBidiOverride).toBe(true);
    }

    // >260-char filename still detects spoofed extension without truncation bypass
    const longSpoofName = `${'a'.repeat(280)}.jpg`;
    const longSpoof = assessFormatAndSpoofing(longSpoofName, zipBytes);
    expect(longSpoof.spoofAssessment.status).toBe('spoofed');
  });
});
