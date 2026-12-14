import { describe, expect, it } from 'vitest';
import { inspectPdf } from './pdf.ts';

describe('inspectPdf forensic detector', () => {
  it('detects /Info author leaks, XMP streams, #xx-escaped /JavaScript triggers, and post-%%EOF trailing bytes', () => {
    const pdfText = [
      '%PDF-1.7',
      '1 0 obj << /Type /Catalog /OpenAction 2 0 R >> endobj',
      '2 0 obj << /S /J#61vaScript /JS (app.alert("pwned")) >> endobj',
      '3 0 obj << /Author (Bruce Wayne) /Producer (InternalCorp Build 42) >> endobj',
      '4 0 obj << /Type /Metadata >> stream',
      '<x:xmpmeta><rdf:Description dc:creator="batman@wayne.ent"/></x:xmpmeta>',
      'endstream endobj',
      '%%EOF',
      'HIDDEN_AFTER_EOF_PAYLOAD',
    ].join('\n');

    const bytes = new TextEncoder().encode(pdfText);
    const result = inspectPdf(bytes);

    expect(
      result.findings.some(
        (f) => f.category === 'metadata' && f.detail.includes('Bruce Wayne'),
      ),
    ).toBe(true);
    expect(
      result.findings.some(
        (f) => f.category === 'metadata' && f.title.toLowerCase().includes('xmp'),
      ),
    ).toBe(true);
    expect(
      result.findings.some(
        (f) =>
          f.category === 'active-content' &&
          f.severity === 'critical' &&
          f.detail.includes('/JavaScript'),
      ),
    ).toBe(true);
    expect(result.findings.some((f) => f.category === 'trailing-data')).toBe(true);
  });

  it('flags leading polyglot prefixes before %PDF-, handles escaped parentheses in /Info, and ignores non-PDF buffers', () => {
    expect(inspectPdf(new TextEncoder().encode('NOT_A_PDF')).compartments).toHaveLength(0);

    const polyglot = new TextEncoder().encode(
      'MZ_PREFIX_%PDF-1.4\n1 0 obj << /Author (Jane \\(Sec\\) Doe) /Creator <4163726F626174> /AuthorExtra (SkipMe) >> endobj\n%%EOF\r\n',
    );
    const res = inspectPdf(polyglot);
    expect(res.findings.some((f) => f.title.includes('Polyglot Prefix'))).toBe(true);
    expect(res.findings.some((f) => f.detail.includes('Jane'))).toBe(true);
    expect(res.findings.some((f) => f.detail.includes('Acrobat'))).toBe(true);

    // Flags missing %%EOF, unterminated /Info string literals, unclosed hex strings, unclosed XMP packets, and PDF+ZIP polyglots
    const malformedPdf = new TextEncoder().encode(
      '%PDF-1.7\n1 0 obj << /Author (UnclosedString /Title <4142 >>\n<x:xmpmeta attr="1">',
    );
    const malRes = inspectPdf(malformedPdf);
    expect(malRes.findings.filter((f) => f.category === 'integrity').length).toBeGreaterThanOrEqual(3);

    const pdfHead = new TextEncoder().encode('%PDF-1.7\n%%EOF\n');
    const zipEocd = new Uint8Array(22);
    new DataView(zipEocd.buffer).setUint32(0, 0x06054b50, true);
    const pdfZip = new Uint8Array(pdfHead.length + zipEocd.length);
    pdfZip.set(pdfHead, 0);
    pdfZip.set(zipEocd, pdfHead.length);
    expect(
      inspectPdf(pdfZip).findings.some((f) => f.title.includes('Polyglot Archive')),
    ).toBe(true);
  });
});
