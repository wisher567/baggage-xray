import {
  BoundedReader,
  computeShannonEntropy,
  makeRange,
  scrubDisplayText,
} from '../binary-reader.ts';
import type { Finding, FormatInspectionOutput, XRayCompartment } from '../types.ts';
import { parseTiffExifSegment } from './tiff-exif.ts';

export function inspectJpeg(bytes: Uint8Array): FormatInspectionOutput {
  const reader = new BoundedReader(bytes);
  const totalLen = Math.max(1, reader.length);
  const compartments: XRayCompartment[] = [];
  const findings: Finding[] = [];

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

  if (reader.readU8(0) !== 0xff || reader.readU8(1) !== 0xd8) {
    return { compartments, findings };
  }

  pushCompartment(
    'comp-jpeg-soi',
    'SOI Header',
    'inorganic',
    0,
    2,
    'JPEG Start-of-Image marker (FF D8).',
    [],
    false,
  );

  let cursor = 2;
  let outerEoiEnd: number | undefined;
  let hasStructuralIntegrityFault = false;

  while (cursor + 1 < reader.length) {
    if (reader.readU8(cursor) !== 0xff) {
      const strayStart = cursor;
      while (cursor < reader.length && reader.readU8(cursor) !== 0xff) {
        cursor++;
      }
      hasStructuralIntegrityFault = true;
      const fId = `finding-jpeg-stray-${strayStart}`;
      const compId = `comp-jpeg-stray-${strayStart}`;
      const sub = reader.slice(strayStart, cursor) ?? new Uint8Array(0);
      findings.push({
        id: fId,
        severity: 'warning',
        category: 'integrity',
        title: 'Unexpected Non-Marker Bytes Inside JPEG Stream',
        detail: `${cursor - strayStart} non-0xFF byte(s) encountered between JPEG segments at offset ${strayStart}.`,
        range: makeRange(strayStart, cursor),
        hexPreview: reader.hexPreview(strayStart, 16),
        compartmentId: compId,
        confiscatable: false,
        evidence: {
          kind: 'raw-bytes',
          entropy: computeShannonEntropy(sub),
          asciiPreview: reader.asciiPreview(strayStart, 32),
        },
      });
      pushCompartment(
        compId,
        'Malformed Inter-Segment Data',
        'contraband',
        strayStart,
        cursor,
        'Unexpected non-marker bytes outside JPEG SOS stream.',
        [fId],
        false,
      );
      continue;
    }

    const segStart = cursor;
    // Skip fill 0xFF bytes
    while (cursor + 1 < reader.length && reader.readU8(cursor + 1) === 0xff) {
      cursor++;
    }
    const marker = reader.readU8(cursor + 1);
    if (marker === undefined) break;

    if (marker === 0xd9) {
      // Outer EOI reached
      outerEoiEnd = cursor + 2;
      pushCompartment(
        `comp-jpeg-eoi-${segStart}`,
        'EOI Marker',
        'inorganic',
        segStart,
        outerEoiEnd,
        'JPEG End-of-Image marker (FF D9).',
        [],
        false,
      );
      break;
    }

    // Standalone markers without length
    if (marker === 0x00 || (marker >= 0xd0 && marker <= 0xd8) || marker === 0x01) {
      cursor += 2;
      continue;
    }

    const segLen = reader.readU16BE(cursor + 2);
    if (segLen === undefined || segLen < 2 || cursor + 2 + segLen > reader.length) {
      hasStructuralIntegrityFault = true;
      const fId = `finding-jpeg-trunc-${segStart}`;
      const compId = `comp-jpeg-trunc-${segStart}`;
      const sub = reader.slice(segStart, reader.length) ?? new Uint8Array(0);
      findings.push({
        id: fId,
        severity: 'warning',
        category: 'integrity',
        title: `Truncated or Malformed JPEG Segment (0xFF${marker.toString(16).toUpperCase()})`,
        detail: `JPEG marker at offset ${segStart} declares invalid or out-of-bounds length (${segLen ?? 'EOF'}).`,
        range: makeRange(segStart, reader.length),
        hexPreview: reader.hexPreview(segStart, 16),
        compartmentId: compId,
        confiscatable: false,
        evidence: {
          kind: 'raw-bytes',
          entropy: computeShannonEntropy(sub),
          asciiPreview: reader.asciiPreview(segStart, 32),
        },
      });
      pushCompartment(
        compId,
        'Truncated JPEG Segment',
        'contraband',
        segStart,
        reader.length,
        'Malformed or truncated JPEG marker boundary.',
        [fId],
        false,
      );
      break;
    }

    const segEnd = cursor + 2 + segLen;
    const compId = `comp-jpeg-seg-${segStart}`;

    if (marker === 0xe1) {
      // APP1 (EXIF or XMP)
      const headerStr = reader.readLatin1(cursor + 4, Math.min(segEnd, cursor + 10));
      if (headerStr === 'Exif\0\0') {
        const exifFindings = parseTiffExifSegment(reader, cursor + 10, segEnd, compId);
        if (exifFindings.length > 0) {
          findings.push(...exifFindings);
          pushCompartment(
            compId,
            'APP1 EXIF & GPS Block',
            'contraband',
            segStart,
            segEnd,
            `APP1 EXIF metadata segment (${segEnd - segStart} B).`,
            exifFindings.map((f) => f.id),
            true,
          );
        } else {
          const fId = `finding-jpeg-exif-raw-${segStart}`;
          findings.push({
            id: fId,
            severity: 'warning',
            category: 'metadata',
            title: 'Embedded JPEG APP1 EXIF Metadata Segment',
            detail: `Auxiliary APP1 EXIF segment (${segEnd - segStart} B) removable without re-encoding image pixels.`,
            range: makeRange(segStart, segEnd),
            hexPreview: reader.hexPreview(segStart, 16),
            compartmentId: compId,
            confiscatable: true,
            evidence: {
              kind: 'exif-tag',
              ifd: 'IFD0',
              tagName: 'APP1/EXIF',
              sanitizedValue: `EXIF block (${segEnd - segStart} B)`,
            },
          });
          pushCompartment(
            compId,
            'APP1 EXIF Block',
            'contraband',
            segStart,
            segEnd,
            `APP1 EXIF metadata segment (${segEnd - segStart} B).`,
            [fId],
            true,
          );
        }
      } else {
        const xmpText = scrubDisplayText(reader.readUtf8(cursor + 4, segEnd), 120);
        const fId = `finding-jpeg-app1-${segStart}`;
        findings.push({
          id: fId,
          severity: 'warning',
          category: 'metadata',
          title: 'APP1 XMP / Extended Metadata Block',
          detail: `Embedded APP1 metadata (${segEnd - segStart} B): "${xmpText}"`,
          range: makeRange(segStart, segEnd),
          hexPreview: reader.hexPreview(segStart, 16),
          compartmentId: compId,
          confiscatable: true,
          evidence: {
            kind: 'exif-tag',
            ifd: 'IFD0',
            tagName: 'APP1/XMP',
            sanitizedValue: xmpText,
          },
        });
        pushCompartment(
          compId,
          'APP1 XMP Packet',
          'contraband',
          segStart,
          segEnd,
          'APP1 XMP metadata packet.',
          [fId],
          true,
        );
      }
    } else if (marker === 0xfe) {
      // COM comment marker
      const comment = scrubDisplayText(reader.readUtf8(cursor + 4, segEnd), 120);
      const fId = `finding-jpeg-com-${segStart}`;
      findings.push({
        id: fId,
        severity: 'warning',
        category: 'metadata',
        title: 'Hidden JPEG COM Comment',
        detail: `Embedded comment string: "${comment || '(binary comment)'}"`,
        range: makeRange(segStart, segEnd),
        hexPreview: reader.hexPreview(segStart, 16),
        compartmentId: compId,
        confiscatable: true,
        evidence: {
          kind: 'exif-tag',
          ifd: 'COM',
          tagName: 'Comment',
          sanitizedValue: comment,
        },
      });
      pushCompartment(
        compId,
        'COM Comment Block',
        'contraband',
        segStart,
        segEnd,
        `JPEG COM comment (${segEnd - segStart} B).`,
        [fId],
        true,
      );
    } else if (marker >= 0xe2 && marker <= 0xef) {
      const appNum = marker - 0xe0;
      const fId = `finding-jpeg-app${appNum}-${segStart}`;
      findings.push({
        id: fId,
        severity: 'info',
        category: 'metadata',
        title: `APP${appNum} Vendor Metadata Segment`,
        detail: `Auxiliary APP${appNum} segment (${segEnd - segStart} B) removable without touching pixels.`,
        range: makeRange(segStart, segEnd),
        hexPreview: reader.hexPreview(segStart, 16),
        compartmentId: compId,
        confiscatable: true,
        evidence: {
          kind: 'exif-tag',
          ifd: 'IFD0',
          tagName: `APP${appNum}`,
          sanitizedValue: `APP${appNum} (${segEnd - segStart} B)`,
        },
      });
      pushCompartment(
        compId,
        `APP${appNum} Segment`,
        'contraband',
        segStart,
        segEnd,
        `APP${appNum} vendor metadata.`,
        [fId],
        true,
      );
    } else if (marker === 0xda) {
      // SOS (Start of Scan): walk entropy-coded pixel data until unstuffed marker (not FF 00, not FF D0..D7)
      let scanCursor = segEnd;
      let foundNextMarker = false;
      while (scanCursor + 1 < reader.length) {
        if (reader.readU8(scanCursor) === 0xff) {
          const next = reader.readU8(scanCursor + 1);
          if (next === undefined) break;
          if (next === 0x00 || (next >= 0xd0 && next <= 0xd7) || next === 0xff) {
            scanCursor += next === 0xff ? 1 : 2;
            continue;
          }
          // Reached real post-scan marker (normally FF D9 EOI or progressive next SOS)
          foundNextMarker = true;
          break;
        }
        scanCursor++;
      }
      if (!foundNextMarker) {
        scanCursor = reader.length;
      }
      pushCompartment(
        compId,
        'Compressed Pixel Payload (SOS)',
        'organic',
        segStart,
        scanCursor,
        `Entropy-coded JPEG image scan stream (${scanCursor - segStart} B).`,
        [],
        false,
      );
      cursor = scanCursor;
      continue;
    } else {
      const label =
        marker === 0xe0
          ? 'APP0 JFIF Header'
          : marker === 0xdb
            ? 'DQT Quantization'
            : marker === 0xc4
              ? 'DHT Huffman Table'
              : marker >= 0xc0 && marker <= 0xc3
                ? 'SOF Frame Header'
                : `Marker 0xFF${marker.toString(16).toUpperCase()}`;
      pushCompartment(
        compId,
        label,
        'inorganic',
        segStart,
        segEnd,
        `${label} (${segEnd - segStart} B).`,
        [],
        false,
      );
    }

    cursor = segEnd;
  }

  if (outerEoiEnd === undefined && !hasStructuralIntegrityFault) {
    const fId = 'finding-jpeg-missing-eoi';
    const tailStart = Math.min(cursor, Math.max(0, reader.length - 1));
    const sub = reader.slice(tailStart, reader.length) ?? new Uint8Array(0);
    findings.push({
      id: fId,
      severity: 'warning',
      category: 'integrity',
      title: 'Truncated JPEG Stream (Missing FF D9 EOI)',
      detail: 'JPEG stream ended before reaching a valid FF D9 End-of-Image marker.',
      range: makeRange(tailStart, reader.length),
      hexPreview: reader.hexPreview(tailStart, 16),
      compartmentId: compartments[compartments.length - 1]?.id ?? 'comp-jpeg-soi',
      confiscatable: false,
      evidence: {
        kind: 'raw-bytes',
        entropy: computeShannonEntropy(sub),
        asciiPreview: reader.asciiPreview(tailStart, 32),
      },
    });
  }

  if (outerEoiEnd !== undefined && outerEoiEnd < reader.length) {
    const trailStart = outerEoiEnd;
    const trailEnd = reader.length;
    const compId = `comp-jpeg-trailing-${trailStart}`;
    const fId = `finding-jpeg-trailing-${trailStart}`;
    const preview = scrubDisplayText(reader.readUtf8(trailStart, Math.min(trailEnd, trailStart + 120)), 100);
    const sub = reader.slice(trailStart, trailEnd) ?? new Uint8Array(0);
    findings.push({
      id: fId,
      severity: 'critical',
      category: 'trailing-data',
      title: 'Trailing Smuggled Payload After JPEG EOI (FF D9)',
      detail: `${trailEnd - trailStart} undocumented bytes appended past image end${preview ? ` — preview: "${preview}"` : ''}.`,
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
      'Smuggled Post-EOI Payload',
      'contraband',
      trailStart,
      trailEnd,
      `Appended hidden bytes after FF D9 (${trailEnd - trailStart} B).`,
      [fId],
      true,
    );
  }

  return { compartments, findings };
}
