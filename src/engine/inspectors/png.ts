import {
  BoundedReader,
  computeCrc32,
  computeShannonEntropy,
  makeRange,
  scrubDisplayText,
} from '../binary-reader.ts';
import type { Finding, FormatInspectionOutput, XRayCompartment } from '../types.ts';
import { parseTiffExifSegment } from './tiff-exif.ts';

export const PNG_META_CHUNKS: ReadonlySet<string> = new Set([
  'tEXt',
  'iTXt',
  'zTXt',
  'eXIf',
  'tIME',
]);

export function inspectPng(bytes: Uint8Array): FormatInspectionOutput {
  const reader = new BoundedReader(bytes);
  const totalLen = Math.max(1, reader.length);
  const compartments: XRayCompartment[] = [];
  const findings: Finding[] = [];

  if (
    reader.readU32BE(0) !== 0x89504e47 ||
    reader.readU32BE(4) !== 0x0d0a1a0a
  ) {
    return { compartments, findings };
  }

  const pushCompartment = (
    id: string,
    label: string,
    material: XRayCompartment['material'],
    start: number,
    end: number,
    summary: string,
    findingIds: readonly string[],
    confiscatable: boolean,
  ): void => {
    const sub = reader.slice(start, end) ?? new Uint8Array(0);
    const range = makeRange(start, end);
    compartments.push({
      id,
      label,
      material,
      range,
      ratioStart: range.startOffset / totalLen,
      ratioLength: range.byteLength / totalLen,
      entropy: computeShannonEntropy(sub),
      hexPreview: reader.hexPreview(start, 16),
      asciiPreview: reader.asciiPreview(start, 32),
      summary,
      findingIds,
      confiscatable,
    });
  };

  pushCompartment(
    'comp-png-sig',
    'PNG Signature',
    'inorganic',
    0,
    8,
    '8-byte PNG file signature (89 50 4E 47 0D 0A 1A 0A).',
    [],
    false,
  );

  let cursor = 8;
  let chunkCount = 0;
  let iendEnd: number | undefined;
  let hitTruncatedChunk = false;
  let idatGroupStart: number | undefined;
  let idatGroupEnd = 0;
  const idatFindingIds: string[] = [];

  const flushIdatGroup = (): void => {
    if (idatGroupStart !== undefined) {
      pushCompartment(
        `comp-png-idat-${idatGroupStart}`,
        'Compressed Pixel Stream (IDAT)',
        idatFindingIds.length > 0 ? 'contraband' : 'organic',
        idatGroupStart,
        idatGroupEnd,
        `Deflate-compressed PNG image data (${idatGroupEnd - idatGroupStart} B).`,
        [...idatFindingIds],
        false,
      );
      idatGroupStart = undefined;
      idatFindingIds.length = 0;
    }
  };

  while (cursor + 8 <= reader.length && chunkCount < 10_000) {
    chunkCount++;
    const dataLen = reader.readU32BE(cursor);
    const chunkType = reader.readLatin1(cursor + 4, cursor + 8);

    if (
      dataLen === undefined ||
      dataLen > 0x7fffffff ||
      cursor + 12 + dataLen > reader.length
    ) {
      flushIdatGroup();
      hitTruncatedChunk = true;
      const range = makeRange(cursor, reader.length);
      const fId = `finding-png-trunc-${cursor}`;
      findings.push({
        id: fId,
        severity: 'warning',
        category: 'integrity',
        title: `Truncated or Malformed PNG Chunk (${scrubDisplayText(chunkType, 8) || '????'})`,
        detail: `Chunk at offset ${cursor} declares length ${dataLen ?? 'EOF'} exceeding remaining file bounds.`,
        range,
        hexPreview: reader.hexPreview(cursor, 16),
        compartmentId: `comp-png-trunc-${cursor}`,
        confiscatable: false,
        evidence: {
          kind: 'png-chunk',
          chunkType: scrubDisplayText(chunkType, 8),
          crcValid: false,
          expectedCrcHex: 'TRUNCATED',
          actualCrcHex: 'TRUNCATED',
          sanitizedText: '',
        },
      });
      pushCompartment(
        `comp-png-trunc-${cursor}`,
        'Malformed Chunk Tail',
        'contraband',
        cursor,
        reader.length,
        'Truncated PNG chunk boundary.',
        [fId],
        false,
      );
      break;
    }

    const chunkStart = cursor;
    const dataStart = cursor + 8;
    const dataEnd = dataStart + dataLen;
    const chunkEnd = dataEnd + 4;
    const compId = `comp-png-${chunkType}-${chunkStart}`;

    const crcBytes = reader.slice(cursor + 4, dataEnd) ?? new Uint8Array(0);
    const computedCrc = computeCrc32(crcBytes);
    const storedCrc = reader.readU32BE(dataEnd) ?? 0;
    const crcValid = computedCrc === storedCrc;
    const expectedCrcHex = `0x${computedCrc.toString(16).toUpperCase().padStart(8, '0')}`;
    const actualCrcHex = `0x${storedCrc.toString(16).toUpperCase().padStart(8, '0')}`;

    const chunkFindings: string[] = [];

    if (!crcValid) {
      const crcId = `finding-png-crc-${chunkStart}`;
      chunkFindings.push(crcId);
      findings.push({
        id: crcId,
        severity: 'warning',
        category: 'integrity',
        title: `PNG ${scrubDisplayText(chunkType, 8)} Chunk CRC-32 Mismatch`,
        detail: `Stored CRC ${actualCrcHex} does not match calculated ${expectedCrcHex} (tampered or corrupted chunk).`,
        range: makeRange(chunkStart, chunkEnd),
        hexPreview: reader.hexPreview(chunkStart, 16),
        compartmentId: chunkType === 'IDAT' ? `comp-png-idat-${idatGroupStart ?? chunkStart}` : compId,
        confiscatable: PNG_META_CHUNKS.has(chunkType),
        evidence: {
          kind: 'png-chunk',
          chunkType: scrubDisplayText(chunkType, 8),
          crcValid: false,
          expectedCrcHex,
          actualCrcHex,
          sanitizedText: '',
        },
      });
    }

    if (chunkType === 'IDAT') {
      if (idatGroupStart === undefined) {
        idatGroupStart = chunkStart;
      }
      idatGroupEnd = chunkEnd;
      idatFindingIds.push(...chunkFindings);
      cursor = chunkEnd;
      continue;
    }

    flushIdatGroup();

    if (PNG_META_CHUNKS.has(chunkType)) {
      if (chunkType === 'eXIf') {
        const exifSub = parseTiffExifSegment(reader, dataStart, dataEnd, compId);
        if (exifSub.length > 0) {
          findings.push(...exifSub);
          chunkFindings.push(...exifSub.map((f) => f.id));
        } else {
          const fId = `finding-png-exif-${chunkStart}`;
          chunkFindings.push(fId);
          findings.push({
            id: fId,
            severity: 'warning',
            category: 'metadata',
            title: 'PNG Embedded eXIf Chunk',
            detail: `Ancillary eXIf metadata chunk (${dataLen} B).`,
            range: makeRange(chunkStart, chunkEnd),
            hexPreview: reader.hexPreview(chunkStart, 16),
            compartmentId: compId,
            confiscatable: true,
            evidence: {
              kind: 'png-chunk',
              chunkType,
              crcValid,
              expectedCrcHex,
              actualCrcHex,
              sanitizedText: 'eXIf binary block',
            },
          });
        }
      } else if (chunkType === 'tIME') {
        const yr = reader.readU16BE(dataStart) ?? 0;
        const mo = reader.readU8(dataStart + 2) ?? 0;
        const dy = reader.readU8(dataStart + 3) ?? 0;
        const hr = reader.readU8(dataStart + 4) ?? 0;
        const mn = reader.readU8(dataStart + 5) ?? 0;
        const sc = reader.readU8(dataStart + 6) ?? 0;
        const stamp =
          dataLen >= 7
            ? `${yr}-${String(mo).padStart(2, '0')}-${String(dy).padStart(2, '0')} ${String(hr).padStart(2, '0')}:${String(mn).padStart(2, '0')}:${String(sc).padStart(2, '0')} UTC`
            : 'tIME stamp';
        const fId = `finding-png-time-${chunkStart}`;
        chunkFindings.push(fId);
        findings.push({
          id: fId,
          severity: 'info',
          category: 'metadata',
          title: 'PNG Modification Timestamp (tIME)',
          detail: `Hidden modification timestamp: ${stamp}.`,
          range: makeRange(chunkStart, chunkEnd),
          hexPreview: reader.hexPreview(chunkStart, 16),
          compartmentId: compId,
          confiscatable: true,
          evidence: {
            kind: 'png-chunk',
            chunkType,
            crcValid,
            expectedCrcHex,
            actualCrcHex,
            sanitizedText: stamp,
          },
        });
      } else {
        const rawText = reader
          .readUtf8(dataStart, Math.min(dataEnd, dataStart + 512))
          .replace(/\0+/g, ': ');
        const sanitizedText = scrubDisplayText(rawText, 140);
        const fId = `finding-png-meta-${chunkStart}`;
        chunkFindings.push(fId);
        findings.push({
          id: fId,
          severity: 'warning',
          category: 'metadata',
          title: `Hidden PNG ${chunkType} Metadata Chunk`,
          detail: `${chunkType} chunk (${dataLen} B): "${sanitizedText || '(compressed text)'}"`,
          range: makeRange(chunkStart, chunkEnd),
          hexPreview: reader.hexPreview(chunkStart, 16),
          compartmentId: compId,
          confiscatable: true,
          evidence: {
            kind: 'png-chunk',
            chunkType,
            crcValid,
            expectedCrcHex,
            actualCrcHex,
            sanitizedText,
          },
        });
      }

      pushCompartment(
        compId,
        `${chunkType} Metadata Chunk`,
        'contraband',
        chunkStart,
        chunkEnd,
        `Removable ancillary ${chunkType} chunk (${chunkEnd - chunkStart} B).`,
        chunkFindings,
        true,
      );
    } else {
      const safeType = scrubDisplayText(chunkType, 8) || '????';
      pushCompartment(
        compId,
        `${safeType} Chunk`,
        chunkFindings.length > 0 ? 'contraband' : 'inorganic',
        chunkStart,
        chunkEnd,
        `PNG ${safeType} structural chunk (${chunkEnd - chunkStart} B).`,
        chunkFindings,
        false,
      );
    }

    cursor = chunkEnd;
    if (chunkType === 'IEND') {
      iendEnd = chunkEnd;
      break;
    }
  }

  flushIdatGroup();

  if (iendEnd === undefined && !hitTruncatedChunk) {
    const tailStart = Math.min(cursor, Math.max(0, reader.length - 1));
    const fId = `finding-png-missing-iend-${tailStart}`;
    const compId = `comp-png-missing-iend-${tailStart}`;
    findings.push({
      id: fId,
      severity: 'warning',
      category: 'integrity',
      title:
        chunkCount >= 10_000
          ? 'PNG Chunk Count Limit Exceeded (>10,000 Chunks)'
          : 'Truncated PNG Stream (Missing IEND Chunk)',
      detail:
        chunkCount >= 10_000
          ? 'PNG contains more than 10,000 chunks before reaching IEND; full inspection cannot proceed safely.'
          : 'PNG stream ended without a valid IEND terminator chunk.',
      range: makeRange(tailStart, reader.length),
      hexPreview: reader.hexPreview(tailStart, 16),
      compartmentId: compId,
      confiscatable: false,
      evidence: {
        kind: 'png-chunk',
        chunkType: 'IEND',
        crcValid: false,
        expectedCrcHex: 'MISSING',
        actualCrcHex: 'MISSING',
        sanitizedText: '',
      },
    });
    pushCompartment(
      compId,
      'Missing IEND Tail',
      'contraband',
      tailStart,
      reader.length,
      'Incomplete PNG stream missing IEND terminator.',
      [fId],
      false,
    );
  }

  if (iendEnd !== undefined && iendEnd < reader.length) {
    const trailStart = iendEnd;
    const trailEnd = reader.length;
    const compId = `comp-png-trailing-${trailStart}`;
    const fId = `finding-png-trailing-${trailStart}`;
    const preview = scrubDisplayText(
      reader.readUtf8(trailStart, Math.min(trailEnd, trailStart + 120)),
      100,
    );
    const sub = reader.slice(trailStart, trailEnd) ?? new Uint8Array(0);
    findings.push({
      id: fId,
      severity: 'critical',
      category: 'trailing-data',
      title: 'Trailing Smuggled Payload After PNG IEND',
      detail: `${trailEnd - trailStart} hidden bytes appended after PNG IEND chunk${preview ? ` — preview: "${preview}"` : ''}.`,
      range: makeRange(trailStart, trailEnd),
      hexPreview: reader.hexPreview(trailStart, 16),
      compartmentId: compId,
      confiscatable: true,
      evidence: {
        kind: 'raw-bytes',
        entropy: computeShannonEntropy(sub),
        asciiPreview: reader.asciiPreview(trailStart, 32),
      },
    });
    pushCompartment(
      compId,
      'Smuggled Post-IEND Payload',
      'contraband',
      trailStart,
      trailEnd,
      `Appended data past PNG IEND (${trailEnd - trailStart} B).`,
      [fId],
      true,
    );
  }

  return { compartments, findings };
}
