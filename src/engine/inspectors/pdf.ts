import {
  BoundedReader,
  computeShannonEntropy,
  makeRange,
  scrubDisplayText,
} from '../binary-reader.ts';
import type { Finding, FormatInspectionOutput, XRayCompartment } from '../types.ts';
import { findZipEocdOffset } from './zip.ts';

export const PDF_INFO_KEYS = [
  '/Author',
  '/Creator',
  '/Producer',
  '/Title',
  '/Subject',
  '/Keywords',
] as const;

export const PDF_ACTIVE_OPERATORS: ReadonlySet<string> = new Set([
  '/JavaScript',
  '/JS',
  '/OpenAction',
  '/AA',
  '/Launch',
  '/EmbeddedFile',
  '/RichMedia',
]);

export const PDF_NAME_TOKEN_SOURCE = '\\/[A-Za-z0-9_#]{2,128}';

export function createPdfNameTokenRegex(): RegExp {
  return new RegExp(PDF_NAME_TOKEN_SOURCE, 'g');
}

function decodePdfHexString(rawHex: string): string {
  const compact = rawHex.replace(/\s+/g, '');
  const padded = compact.length % 2 === 1 ? `${compact}0` : compact;
  let out = '';
  for (let i = 0; i < padded.length; i += 2) {
    const code = parseInt(padded.slice(i, i + 2), 16);
    if (!Number.isNaN(code) && code > 0) {
      out += String.fromCharCode(code);
    }
  }
  return out;
}

export function decodePdfNameToken(rawName: string): string {
  return rawName.replace(/#([0-9A-Fa-f]{2})/g, (_m, hex: string) =>
    String.fromCharCode(parseInt(hex, 16)),
  );
}

export function inspectPdf(bytes: Uint8Array): FormatInspectionOutput {
  const reader = new BoundedReader(bytes);
  const totalLen = Math.max(1, reader.length);
  const compartments: XRayCompartment[] = [];
  const findings: Finding[] = [];

  const text = reader.readLatin1(0, reader.length);
  const headerIdx = text.indexOf('%PDF-');
  if (headerIdx < 0) {
    return { compartments, findings };
  }

  if (headerIdx > 0) {
    const fId = 'finding-pdf-polyglot-prefix';
    findings.push({
      id: fId,
      severity: 'warning',
      category: 'integrity',
      title: 'Leading Polyglot Prefix Before %PDF- Header',
      detail: `${headerIdx} unexpected bytes precede the %PDF- header at offset ${headerIdx}.`,
      range: makeRange(0, headerIdx),
      hexPreview: reader.hexPreview(0, 16),
      compartmentId: 'comp-pdf-prefix',
      confiscatable: false,
      evidence: {
        kind: 'raw-bytes',
        entropy: computeShannonEntropy(reader.slice(0, headerIdx) ?? new Uint8Array(0)),
        asciiPreview: reader.asciiPreview(0, 32),
      },
    });
  }

  const bodyCompId = 'comp-pdf-body';
  const bodyFindingIds: string[] = [];

  // Locate final %%EOF (must appear after %PDF- header)
  const lastEofIdx = text.lastIndexOf('%%EOF');
  let bodyEnd = reader.length;
  if (lastEofIdx > headerIdx) {
    let cursor = lastEofIdx + 5;
    if (text[cursor] === '\r') cursor++;
    if (text[cursor] === '\n') cursor++;
    bodyEnd = cursor;
  } else {
    const fId = 'finding-pdf-missing-eof';
    bodyFindingIds.push(fId);
    const tailStart = Math.max(0, reader.length - Math.min(16, reader.length));
    findings.push({
      id: fId,
      severity: 'warning',
      category: 'integrity',
      title: 'Malformed or Missing PDF %%EOF Marker',
      detail: 'PDF stream lacks a valid terminating %%EOF marker after the %PDF- header.',
      range: makeRange(tailStart, reader.length),
      hexPreview: reader.hexPreview(tailStart, 16),
      compartmentId: bodyCompId,
      confiscatable: false,
      evidence: {
        kind: 'raw-bytes',
        entropy: computeShannonEntropy(reader.slice(tailStart, reader.length) ?? new Uint8Array(0)),
        asciiPreview: reader.asciiPreview(tailStart, 32),
      },
    });
  }

  // Detect PDF + ZIP polyglot archives carrying an embedded ZIP EOCD record
  const embeddedZipEocd = findZipEocdOffset(reader);
  if (embeddedZipEocd !== undefined) {
    const fId = `finding-pdf-zip-polyglot-${embeddedZipEocd}`;
    bodyFindingIds.push(fId);
    const endOff = Math.min(reader.length, embeddedZipEocd + 22);
    findings.push({
      id: fId,
      severity: 'warning',
      category: 'integrity',
      title: 'PDF / ZIP Polyglot Archive Structure Detected',
      detail: `Embedded ZIP End-of-Central-Directory signature detected inside PDF at offset ${embeddedZipEocd}.`,
      range: makeRange(embeddedZipEocd, endOff),
      hexPreview: reader.hexPreview(embeddedZipEocd, 16),
      compartmentId: bodyCompId,
      confiscatable: false,
      evidence: {
        kind: 'raw-bytes',
        entropy: computeShannonEntropy(reader.slice(embeddedZipEocd, endOff) ?? new Uint8Array(0)),
        asciiPreview: reader.asciiPreview(embeddedZipEocd, 22),
      },
    });
  }

  // 1. Scan /Info dictionary string keys: /Author (value) or /Author <hex>
  for (const key of PDF_INFO_KEYS) {
    let searchFrom = 0;
    while (searchFrom < bodyEnd) {
      const idx = text.indexOf(key, searchFrom);
      if (idx < 0 || idx >= bodyEnd) break;
      searchFrom = idx + key.length;

      // Ensure delimiter after key name
      const nextChar = text[searchFrom] ?? '';
      if (/[A-Za-z0-9_]/.test(nextChar)) continue;

      let valCursor = searchFrom;
      while (valCursor < bodyEnd && /\s/.test(text[valCursor] ?? '')) {
        valCursor++;
      }

      if (text[valCursor] === '(') {
        const innerStart = valCursor + 1;
        let innerEnd = innerStart;
        let depth = 1;
        while (innerEnd < bodyEnd && depth > 0) {
          const ch = text[innerEnd];
          if (ch === '\\') {
            innerEnd = Math.min(bodyEnd, innerEnd + 2);
            continue;
          }
          if (ch === '(') depth++;
          else if (ch === ')') depth--;
          if (depth > 0) innerEnd++;
        }
        if (depth !== 0) {
          const fId = `finding-pdf-unclosed-info-${idx}`;
          bodyFindingIds.push(fId);
          findings.push({
            id: fId,
            severity: 'warning',
            category: 'integrity',
            title: `Unterminated PDF ${key} String Literal`,
            detail: `Dictionary entry ${key} opens a literal string at offset ${valCursor} without a closing parenthesis.`,
            range: makeRange(idx, bodyEnd),
            hexPreview: reader.hexPreview(idx, 16),
            compartmentId: bodyCompId,
            confiscatable: false,
            evidence: {
              kind: 'pdf-metadata',
              field: key,
              sanitizedValue: 'UNTERMINATED_STRING',
            },
          });
        } else {
          const rawVal = text.slice(innerStart, innerEnd);
          const sanitizedValue = scrubDisplayText(rawVal, 120);
          if (sanitizedValue.length > 0 && !/^ +$/.test(rawVal)) {
            const fId = `finding-pdf-info-${idx}`;
            bodyFindingIds.push(fId);
            findings.push({
              id: fId,
              severity: 'warning',
              category: 'metadata',
              title: `PDF ${key} Metadata Leak`,
              detail: `Document dictionary ${key}: "${sanitizedValue}"`,
              range: makeRange(idx, Math.min(bodyEnd, innerEnd + 1)),
              hexPreview: reader.hexPreview(idx, 16),
              compartmentId: bodyCompId,
              confiscatable: true,
              evidence: {
                kind: 'pdf-metadata',
                field: key,
                sanitizedValue,
              },
            });
          }
        }
      } else if (text[valCursor] === '<' && text[valCursor + 1] !== '<') {
        const closeHex = text.indexOf('>', valCursor + 1);
        if (closeHex < 0 || closeHex >= bodyEnd) {
          const fId = `finding-pdf-unclosed-hex-${idx}`;
          bodyFindingIds.push(fId);
          findings.push({
            id: fId,
            severity: 'warning',
            category: 'integrity',
            title: `Unterminated PDF ${key} Hex String`,
            detail: `Dictionary entry ${key} opens a hex string at offset ${valCursor} without a closing '>'.`,
            range: makeRange(idx, bodyEnd),
            hexPreview: reader.hexPreview(idx, 16),
            compartmentId: bodyCompId,
            confiscatable: false,
            evidence: {
              kind: 'pdf-metadata',
              field: key,
              sanitizedValue: 'UNTERMINATED_HEX',
            },
          });
        } else {
          const rawHex = text.slice(valCursor + 1, closeHex);
          if (!/^[\s0]*$/.test(rawHex) && /^[0-9A-Fa-f\s]+$/.test(rawHex)) {
            const decoded = scrubDisplayText(decodePdfHexString(rawHex), 120) || scrubDisplayText(rawHex, 120);
            const fId = `finding-pdf-info-hex-${idx}`;
            bodyFindingIds.push(fId);
            findings.push({
              id: fId,
              severity: 'warning',
              category: 'metadata',
              title: `PDF ${key} Hex-Encoded Metadata Leak`,
              detail: `Document dictionary ${key} (hex): "${decoded}"`,
              range: makeRange(idx, closeHex + 1),
              hexPreview: reader.hexPreview(idx, 16),
              compartmentId: bodyCompId,
              confiscatable: true,
              evidence: {
                kind: 'pdf-metadata',
                field: key,
                sanitizedValue: decoded,
              },
            });
          }
        }
      }
    }
  }

  // 2. Scan XMP <x:xmpmeta ... </x:xmpmeta> packets
  let xmpSearch = 0;
  while (xmpSearch < bodyEnd) {
    const startTag = text.indexOf('<x:xmpmeta', xmpSearch);
    if (startTag < 0 || startTag >= bodyEnd) break;
    const openEnd = text.indexOf('>', startTag);
    const endTag = text.indexOf('</x:xmpmeta>', startTag);
    if (openEnd < 0 || endTag < 0 || openEnd >= endTag || endTag >= bodyEnd) {
      const fId = `finding-pdf-unclosed-xmp-${startTag}`;
      bodyFindingIds.push(fId);
      findings.push({
        id: fId,
        severity: 'warning',
        category: 'integrity',
        title: 'Malformed or Unterminated PDF XMP Packet',
        detail: `XMP <x:xmpmeta> block at offset ${startTag} lacks a valid closing tag before %%EOF.`,
        range: makeRange(startTag, Math.min(bodyEnd, startTag + 64)),
        hexPreview: reader.hexPreview(startTag, 16),
        compartmentId: bodyCompId,
        confiscatable: false,
        evidence: {
          kind: 'pdf-metadata',
          field: 'XMP',
          sanitizedValue: 'UNTERMINATED_XMP',
        },
      });
      xmpSearch = startTag + 10;
      continue;
    }
    const packetEnd = endTag + '</x:xmpmeta>'.length;
    xmpSearch = packetEnd;

    const innerContent = text.slice(openEnd + 1, endTag);
    const attrContent = text.slice(startTag + '<x:xmpmeta'.length, openEnd);
    if (!/^\s*$/.test(innerContent) || !/^\s*$/.test(attrContent)) {
      const rawXmp = text.slice(startTag, packetEnd);
      const sanitizedValue = scrubDisplayText(rawXmp.replace(/<[^>]+>/g, ' '), 120);
      const fId = `finding-pdf-xmp-${startTag}`;
      bodyFindingIds.push(fId);
      findings.push({
        id: fId,
        severity: 'warning',
        category: 'metadata',
        title: 'Embedded PDF XMP XML Metadata Stream',
        detail: `Uncompressed XMP metadata packet (${packetEnd - startTag} B)${sanitizedValue ? `: "${sanitizedValue}"` : ''}.`,
        range: makeRange(startTag, packetEnd),
        hexPreview: reader.hexPreview(startTag, 16),
        compartmentId: bodyCompId,
        confiscatable: true,
        evidence: {
          kind: 'pdf-metadata',
          field: 'XMP',
          sanitizedValue: sanitizedValue || 'XMP stream',
        },
      });
    }
  }

  // 3. Scan PDF /Name tokens with #xx hex escape normalization (up to 128 chars) for active content & compressed /ObjStm
  const nameTokenRegex = createPdfNameTokenRegex();
  let match: RegExpExecArray | null;
  while ((match = nameTokenRegex.exec(text)) !== null) {
    if (match.index >= bodyEnd) break;
    const rawToken = match[0];
    const normalized = decodePdfNameToken(rawToken);
    if (PDF_ACTIVE_OPERATORS.has(normalized)) {
      const tokenEnd = match.index + rawToken.length;
      const fId = `finding-pdf-active-${match.index}`;
      bodyFindingIds.push(fId);
      findings.push({
        id: fId,
        severity: 'critical',
        category: 'active-content',
        title: `Active PDF Trigger Detected (${normalized})`,
        detail:
          rawToken !== normalized
            ? `Obfuscated token "${rawToken}" decodes to active PDF operator "${normalized}" capable of executing scripts or actions on open.`
            : `Active PDF operator "${normalized}" capable of executing scripts or automatic actions when opened.`,
        range: makeRange(match.index, tokenEnd),
        hexPreview: reader.hexPreview(match.index, 16),
        compartmentId: bodyCompId,
        confiscatable: true,
        evidence: {
          kind: 'pdf-active-trigger',
          rawToken,
          normalizedOperator: normalized,
        },
      });
    } else if (normalized === '/ObjStm') {
      const tokenEnd = match.index + rawToken.length;
      const fId = `finding-pdf-objstm-${match.index}`;
      bodyFindingIds.push(fId);
      findings.push({
        id: fId,
        severity: 'warning',
        category: 'integrity',
        title: 'Compressed PDF Object Stream (/ObjStm)',
        detail:
          'Compressed object stream present; internal dictionary operators cannot be verified or redacted without stream inflation.',
        range: makeRange(match.index, tokenEnd),
        hexPreview: reader.hexPreview(match.index, 16),
        compartmentId: bodyCompId,
        confiscatable: false,
        evidence: {
          kind: 'pdf-active-trigger',
          rawToken,
          normalizedOperator: normalized,
        },
      });
    }
  }

  const headerEnd = Math.min(bodyEnd, headerIdx + 16);
  compartments.push({
    id: 'comp-pdf-header',
    label: 'PDF Header',
    material: headerIdx > 0 ? 'contraband' : 'inorganic',
    range: makeRange(0, headerEnd),
    ratioStart: 0,
    ratioLength: headerEnd / totalLen,
    entropy: computeShannonEntropy(reader.slice(0, headerEnd) ?? new Uint8Array(0)),
    hexPreview: reader.hexPreview(0, 16),
    asciiPreview: reader.asciiPreview(0, 32),
    summary: 'PDF version signature header.',
    findingIds: headerIdx > 0 ? ['finding-pdf-polyglot-prefix'] : [],
    confiscatable: false,
  });

  if (bodyEnd > headerEnd) {
    const bodySlice = reader.slice(headerEnd, bodyEnd) ?? new Uint8Array(0);
    compartments.push({
      id: bodyCompId,
      label: bodyFindingIds.length > 0 ? 'PDF Objects & Contraband Triggers' : 'PDF Document Stream',
      material: bodyFindingIds.length > 0 ? 'contraband' : 'organic',
      range: makeRange(headerEnd, bodyEnd),
      ratioStart: headerEnd / totalLen,
      ratioLength: (bodyEnd - headerEnd) / totalLen,
      entropy: computeShannonEntropy(bodySlice),
      hexPreview: reader.hexPreview(headerEnd, 16),
      asciiPreview: reader.asciiPreview(headerEnd, 32),
      summary: `PDF object graph & streams (${bodyEnd - headerEnd} B).`,
      findingIds: bodyFindingIds,
      confiscatable: bodyFindingIds.some((id) =>
        findings.some((f) => f.id === id && f.confiscatable),
      ),
    });
  }

  if (bodyEnd < reader.length) {
    const trailStart = bodyEnd;
    const trailEnd = reader.length;
    const compId = `comp-pdf-trailing-${trailStart}`;
    const fId = `finding-pdf-trailing-${trailStart}`;
    const preview = scrubDisplayText(
      reader.readUtf8(trailStart, Math.min(trailEnd, trailStart + 120)),
      100,
    );
    const sub = reader.slice(trailStart, trailEnd) ?? new Uint8Array(0);
    findings.push({
      id: fId,
      severity: 'critical',
      category: 'trailing-data',
      title: 'Trailing Smuggled Payload After PDF %%EOF',
      detail: `${trailEnd - trailStart} undocumented bytes appended after final %%EOF marker${preview ? ` — preview: "${preview}"` : ''}.`,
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
    compartments.push({
      id: compId,
      label: 'Smuggled Post-%%EOF Payload',
      material: 'contraband',
      range: makeRange(trailStart, trailEnd),
      ratioStart: trailStart / totalLen,
      ratioLength: (trailEnd - trailStart) / totalLen,
      entropy: computeShannonEntropy(sub),
      hexPreview: reader.hexPreview(trailStart, 16),
      asciiPreview: reader.asciiPreview(trailStart, 32),
      summary: `Appended data past %%EOF (${trailEnd - trailStart} B).`,
      findingIds: [fId],
      confiscatable: true,
    });
  }

  return { compartments, findings };
}
