import {
  BoundedReader,
  hasBidiOverrideChars,
  makeRange,
  sanitizeDownloadFilename,
  scrubDisplayText,
  validateIntakeSize,
} from './binary-reader.ts';
import {
  PDF_ACTIVE_OPERATORS,
  PDF_INFO_KEYS,
  createPdfNameTokenRegex,
  decodePdfNameToken,
} from './inspectors/pdf.ts';
import { PNG_META_CHUNKS } from './inspectors/png.ts';
import { classifyZipEntryRisks, findZipEocdOffset } from './inspectors/zip.ts';
import { detectMagicFormat } from './magic-detector.ts';
import { scanBytes } from './scan.ts';
import {
  assertNever,
  type ConfiscatedItem,
  type DetectedFormat,
  type SanitizeResult,
} from './types.ts';

type SanitizableFormat = Extract<DetectedFormat, 'jpeg' | 'png' | 'pdf' | 'zip'>;

function formatToExtAndMime(format: SanitizableFormat): {
  readonly ext: string;
  readonly mime: string;
} {
  switch (format) {
    case 'jpeg':
      return { ext: '.jpg', mime: 'image/jpeg' };
    case 'png':
      return { ext: '.png', mime: 'image/png' };
    case 'pdf':
      return { ext: '.pdf', mime: 'application/pdf' };
    case 'zip':
      return { ext: '.zip', mime: 'application/zip' };
    default:
      return assertNever(format);
  }
}

interface InternalCleanOutput {
  readonly outputBytes: Uint8Array;
  readonly confiscatedItems: readonly ConfiscatedItem[];
  readonly bytesRedactedInPlace: number;
}

function concatChunks(chunks: readonly Uint8Array[]): Uint8Array {
  const total = chunks.reduce((sum, c) => sum + c.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

function cleanJpegBytes(bytes: Uint8Array): InternalCleanOutput {
  const reader = new BoundedReader(bytes);
  const kept: Uint8Array[] = [bytes.subarray(0, 2)]; // SOI FF D8
  const confiscated: ConfiscatedItem[] = [];

  let cursor = 2;
  let outerEoiEnd: number | undefined;

  while (cursor + 1 < reader.length) {
    if (reader.readU8(cursor) !== 0xff) {
      // Malformed non-0xFF inter-marker bytes: abort lossless surgery so re-scan fails closed
      return { outputBytes: bytes.slice(), confiscatedItems: [], bytesRedactedInPlace: 0 };
    }

    const segStart = cursor;
    while (cursor + 1 < reader.length && reader.readU8(cursor + 1) === 0xff) {
      cursor++;
    }
    const marker = reader.readU8(cursor + 1);
    if (marker === undefined) break;

    if (marker === 0xd9) {
      outerEoiEnd = cursor + 2;
      kept.push(bytes.subarray(segStart, outerEoiEnd));
      break;
    }

    if (marker === 0x00 || (marker >= 0xd0 && marker <= 0xd8) || marker === 0x01) {
      kept.push(bytes.subarray(segStart, cursor + 2));
      cursor += 2;
      continue;
    }

    const segLen = reader.readU16BE(cursor + 2);
    if (segLen === undefined || segLen < 2 || cursor + 2 + segLen > reader.length) {
      // Truncated segment: return original buffer so mandatory verification fails closed
      return { outputBytes: bytes.slice(), confiscatedItems: [], bytesRedactedInPlace: 0 };
    }

    const segEnd = cursor + 2 + segLen;

    if ((marker >= 0xe1 && marker <= 0xef) || marker === 0xfe) {
      const label =
        marker === 0xe1
          ? 'APP1 EXIF / GPS / Thumbnail Block'
          : marker === 0xfe
            ? 'JPEG COM Comment'
            : `APP${marker - 0xe0} Vendor Metadata`;
      confiscated.push({
        label,
        action: 'removed',
        range: makeRange(segStart, segEnd),
        bytesAffected: segEnd - segStart,
      });
      cursor = segEnd;
      continue;
    }

    if (marker === 0xda) {
      // SOS + verbatim entropy-coded pixel data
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
          foundNextMarker = true;
          break;
        }
        scanCursor++;
      }
      if (!foundNextMarker) {
        scanCursor = reader.length;
      }
      kept.push(bytes.subarray(segStart, scanCursor));
      cursor = scanCursor;
      continue;
    }

    kept.push(bytes.subarray(segStart, segEnd));
    cursor = segEnd;
  }

  if (outerEoiEnd !== undefined && outerEoiEnd < reader.length) {
    confiscated.push({
      label: 'Trailing Post-EOI Smuggled Bytes',
      action: 'trimmed-trailing',
      range: makeRange(outerEoiEnd, reader.length),
      bytesAffected: reader.length - outerEoiEnd,
    });
  }

  return {
    outputBytes: concatChunks(kept),
    confiscatedItems: confiscated,
    bytesRedactedInPlace: 0,
  };
}

function cleanPngBytes(bytes: Uint8Array): InternalCleanOutput {
  const reader = new BoundedReader(bytes);
  const kept: Uint8Array[] = [bytes.subarray(0, 8)];
  const confiscated: ConfiscatedItem[] = [];

  let cursor = 8;
  let chunkCount = 0;
  let iendEnd: number | undefined;

  while (cursor + 8 <= reader.length && chunkCount < 10_000) {
    chunkCount++;
    const dataLen = reader.readU32BE(cursor);
    const chunkType = reader.readLatin1(cursor + 4, cursor + 8);
    if (
      dataLen === undefined ||
      dataLen > 0x7fffffff ||
      cursor + 12 + dataLen > reader.length
    ) {
      return { outputBytes: bytes.slice(), confiscatedItems: [], bytesRedactedInPlace: 0 };
    }

    const chunkEnd = cursor + 12 + dataLen;
    if (PNG_META_CHUNKS.has(chunkType)) {
      confiscated.push({
        label: `PNG ${chunkType} Metadata Chunk`,
        action: 'removed',
        range: makeRange(cursor, chunkEnd),
        bytesAffected: chunkEnd - cursor,
      });
    } else {
      kept.push(bytes.subarray(cursor, chunkEnd));
    }

    cursor = chunkEnd;
    if (chunkType === 'IEND') {
      iendEnd = chunkEnd;
      break;
    }
  }

  if (iendEnd === undefined) {
    return { outputBytes: bytes.slice(), confiscatedItems: [], bytesRedactedInPlace: 0 };
  }

  if (iendEnd < reader.length) {
    confiscated.push({
      label: 'Trailing Post-IEND Smuggled Bytes',
      action: 'trimmed-trailing',
      range: makeRange(iendEnd, reader.length),
      bytesAffected: reader.length - iendEnd,
    });
  }

  return {
    outputBytes: concatChunks(kept),
    confiscatedItems: confiscated,
    bytesRedactedInPlace: 0,
  };
}

function cleanPdfBytes(bytes: Uint8Array): InternalCleanOutput {
  const reader = new BoundedReader(bytes);
  const fullText = reader.readLatin1(0, reader.length);
  const confiscated: ConfiscatedItem[] = [];

  // 1. Trim only after final %%EOF (+ optional CR/LF) when %%EOF appears after %PDF-, preserving all prior xref offsets
  const headerIdx = fullText.indexOf('%PDF-');
  const lastEofIdx = fullText.lastIndexOf('%%EOF');
  if (headerIdx < 0 || lastEofIdx <= headerIdx) {
    return { outputBytes: bytes.slice(), confiscatedItems: [], bytesRedactedInPlace: 0 };
  }

  let cursor = lastEofIdx + 5;
  if (fullText[cursor] === '\r') cursor++;
  if (fullText[cursor] === '\n') cursor++;
  const bodyEnd = cursor;

  if (bodyEnd < reader.length) {
    confiscated.push({
      label: 'Trailing Post-%%EOF Smuggled Payload',
      action: 'trimmed-trailing',
      range: makeRange(bodyEnd, reader.length),
      bytesAffected: reader.length - bodyEnd,
    });
  }

  const out = new Uint8Array(bodyEnd);
  out.set(bytes.subarray(0, bodyEnd));
  const bodyText = fullText.slice(0, bodyEnd);
  let redactedBytes = 0;

  const fillSpaces = (start: number, end: number): void => {
    for (let i = start; i < end; i++) {
      out[i] = 0x20;
    }
    redactedBytes += Math.max(0, end - start);
  };

  // 2. In-place blank /Info literal values (preserving byte length so xref stays valid)
  for (const key of PDF_INFO_KEYS) {
    let searchFrom = 0;
    while (searchFrom < bodyEnd) {
      const idx = bodyText.indexOf(key, searchFrom);
      if (idx < 0) break;
      searchFrom = idx + key.length;
      if (/[A-Za-z0-9_]/.test(bodyText[searchFrom] ?? '')) continue;

      let valCursor = searchFrom;
      while (valCursor < bodyEnd && /\s/.test(bodyText[valCursor] ?? '')) {
        valCursor++;
      }

      if (bodyText[valCursor] === '(') {
        const innerStart = valCursor + 1;
        let innerEnd = innerStart;
        let depth = 1;
        while (innerEnd < bodyEnd && depth > 0) {
          const ch = bodyText[innerEnd];
          if (ch === '\\') {
            innerEnd = Math.min(bodyEnd, innerEnd + 2);
            continue;
          }
          if (ch === '(') depth++;
          else if (ch === ')') depth--;
          if (depth > 0) innerEnd++;
        }
        if (depth === 0 && innerEnd > innerStart) {
          fillSpaces(innerStart, innerEnd);
          confiscated.push({
            label: `PDF ${key} Value Redacted In-Place`,
            action: 'redacted-in-place',
            range: makeRange(innerStart, innerEnd),
            bytesAffected: innerEnd - innerStart,
          });
        }
      } else if (bodyText[valCursor] === '<' && bodyText[valCursor + 1] !== '<') {
        const closeHex = bodyText.indexOf('>', valCursor + 1);
        if (closeHex > valCursor + 1 && closeHex < bodyEnd) {
          const rawHex = bodyText.slice(valCursor + 1, closeHex);
          if (/^[0-9A-Fa-f\s]+$/.test(rawHex) && !/^[\s0]*$/.test(rawHex)) {
            fillSpaces(valCursor + 1, closeHex);
            confiscated.push({
              label: `PDF ${key} Hex Value Redacted In-Place`,
              action: 'redacted-in-place',
              range: makeRange(valCursor + 1, closeHex),
              bytesAffected: closeHex - (valCursor + 1),
            });
          }
        }
      }
    }
  }

  // 3. In-place blank XMP <x:xmpmeta ...>...</x:xmpmeta> attributes & XML payloads
  let xmpCursor = 0;
  while (xmpCursor < bodyEnd) {
    const startTag = bodyText.indexOf('<x:xmpmeta', xmpCursor);
    if (startTag < 0) break;
    const openEnd = bodyText.indexOf('>', startTag);
    const closeStart = bodyText.indexOf('</x:xmpmeta>', startTag);
    if (openEnd < 0 || closeStart < 0 || openEnd >= closeStart || closeStart >= bodyEnd) {
      xmpCursor = startTag + 10;
      continue;
    }

    const attrStart = startTag + '<x:xmpmeta'.length;
    if (openEnd > attrStart) {
      fillSpaces(attrStart, openEnd);
    }
    if (closeStart > openEnd + 1) {
      fillSpaces(openEnd + 1, closeStart);
    }
    confiscated.push({
      label: 'PDF XMP Metadata Stream Redacted In-Place',
      action: 'redacted-in-place',
      range: makeRange(attrStart, closeStart),
      bytesAffected: Math.max(0, openEnd - attrStart) + Math.max(0, closeStart - (openEnd + 1)),
    });
    xmpCursor = closeStart + '</x:xmpmeta>'.length;
  }

  // 4. In-place neutralize active PDF operators (including #xx hex-escaped names up to 128 chars) with equal-length inert Name
  const nameTokenRegex = createPdfNameTokenRegex();
  let match: RegExpExecArray | null;
  while ((match = nameTokenRegex.exec(bodyText)) !== null) {
    const rawToken = match[0];
    const normalized = decodePdfNameToken(rawToken);
    if (PDF_ACTIVE_OPERATORS.has(normalized)) {
      const tokenStart = match.index;
      const tokenEnd = tokenStart + rawToken.length;
      for (let i = tokenStart + 1; i < tokenEnd; i++) {
        out[i] = 0x58;
      }
      redactedBytes += rawToken.length - 1;
      confiscated.push({
        label: `Neutralized Active PDF Trigger (${normalized})`,
        action: 'redacted-in-place',
        range: makeRange(tokenStart, tokenEnd),
        bytesAffected: rawToken.length,
      });
    }
  }

  return {
    outputBytes: out,
    confiscatedItems: confiscated,
    bytesRedactedInPlace: redactedBytes,
  };
}

function cleanZipBytes(bytes: Uint8Array): InternalCleanOutput {
  const reader = new BoundedReader(bytes);
  const confiscated: ConfiscatedItem[] = [];
  const eocdOffset = findZipEocdOffset(reader);
  if (eocdOffset === undefined) {
    return { outputBytes: bytes.slice(), confiscatedItems: [], bytesRedactedInPlace: 0 };
  }

  const rawTotalEntries = reader.readU16LE(eocdOffset + 10) ?? 0;
  const cdSize = reader.readU32LE(eocdOffset + 12) ?? 0;
  const cdOffset = reader.readU32LE(eocdOffset + 16) ?? 0;
  const commentLen = reader.readU16LE(eocdOffset + 20) ?? 0;
  const eocdEnd = Math.min(reader.length, eocdOffset + 22 + commentLen);

  if (
    rawTotalEntries > 10_000 ||
    rawTotalEntries === 0xffff ||
    cdSize === 0xffffffff ||
    cdOffset === 0xffffffff ||
    cdOffset > eocdOffset ||
    cdOffset + cdSize !== eocdOffset
  ) {
    return { outputBytes: bytes.slice(), confiscatedItems: [], bytesRedactedInPlace: 0 };
  }

  const keptLocals: Uint8Array[] = [];
  const keptCds: Uint8Array[] = [];
  const localSpans: Array<readonly [number, number]> = [];
  let newLocalOffset = 0;
  let cdCursor = cdOffset;

  for (let i = 0; i < rawTotalEntries; i++) {
    if (cdCursor + 46 > eocdOffset || reader.readU32LE(cdCursor) !== 0x02014b50) {
      return { outputBytes: bytes.slice(), confiscatedItems: [], bytesRedactedInPlace: 0 };
    }

    const cdFlags = reader.readU16LE(cdCursor + 8) ?? 0;
    const compSize = reader.readU32LE(cdCursor + 20) ?? 0;
    const nameLen = reader.readU16LE(cdCursor + 28) ?? 0;
    const extraLen = reader.readU16LE(cdCursor + 30) ?? 0;
    const fileCommentLen = reader.readU16LE(cdCursor + 32) ?? 0;
    const localHeaderOff = reader.readU32LE(cdCursor + 42) ?? 0;

    const cdEnd = cdCursor + 46 + nameLen + extraLen + fileCommentLen;
    if (cdEnd > eocdOffset) {
      return { outputBytes: bytes.slice(), confiscatedItems: [], bytesRedactedInPlace: 0 };
    }

    const rawName = reader.readUtf8(cdCursor + 46, cdCursor + 46 + nameLen);
    const safeName = scrubDisplayText(rawName, 140) || `entry-${i + 1}`;
    const risks = classifyZipEntryRisks(rawName);

    // Verify Local File Header integrity, filename parity, & reject streaming data-descriptor entries (GP bit 3)
    const hasValidLocalHeader =
      localHeaderOff + 30 <= cdOffset &&
      reader.readU32LE(localHeaderOff) === 0x04034b50 &&
      (((reader.readU16LE(localHeaderOff + 6) ?? 0) | cdFlags) & 0x0008) === 0 &&
      (reader.readU32LE(localHeaderOff + 18) ?? 0) === compSize;

    if (!hasValidLocalHeader) {
      return {
        outputBytes: bytes.slice(),
        confiscatedItems: [],
        bytesRedactedInPlace: 0,
      };
    }

    const localNameLen = reader.readU16LE(localHeaderOff + 26) ?? 0;
    const localExtraLen = reader.readU16LE(localHeaderOff + 28) ?? 0;
    const localEnd = localHeaderOff + 30 + localNameLen + localExtraLen + compSize;
    if (
      localEnd > cdOffset ||
      localHeaderOff + 30 + localNameLen > cdOffset ||
      reader.readUtf8(localHeaderOff + 30, localHeaderOff + 30 + localNameLen) !== rawName
    ) {
      return {
        outputBytes: bytes.slice(),
        confiscatedItems: [],
        bytesRedactedInPlace: 0,
      };
    }

    localSpans.push([localHeaderOff, localEnd]);

    if (risks.length > 0) {
      confiscated.push({
        label: `Removed Archive Contraband Entry ("${safeName}")`,
        action: 'removed',
        range: makeRange(localHeaderOff, localEnd),
        bytesAffected: Math.max(0, localEnd - localHeaderOff) + (cdEnd - cdCursor),
      });
    } else {
      const localSlice = bytes.subarray(localHeaderOff, localEnd);
      const cdCopy = new Uint8Array(cdEnd - cdCursor);
      cdCopy.set(bytes.subarray(cdCursor, cdEnd));
      new DataView(cdCopy.buffer).setUint32(42, newLocalOffset, true);

      keptLocals.push(localSlice);
      keptCds.push(cdCopy);
      newLocalOffset += localSlice.byteLength;
    }

    cdCursor = cdEnd;
  }

  const sortedSpans = [...localSpans].sort((a, b) => a[0] - b[0]);
  let expectedLocalOff = 0;
  for (const span of sortedSpans) {
    if (span[0] !== expectedLocalOff) {
      return { outputBytes: bytes.slice(), confiscatedItems: [], bytesRedactedInPlace: 0 };
    }
    expectedLocalOff = span[1];
  }
  if (expectedLocalOff !== cdOffset || cdCursor !== eocdOffset) {
    return { outputBytes: bytes.slice(), confiscatedItems: [], bytesRedactedInPlace: 0 };
  }

  if (eocdEnd < reader.length) {
    confiscated.push({
      label: 'Trailing Post-EOCD Smuggled Bytes',
      action: 'trimmed-trailing',
      range: makeRange(eocdEnd, reader.length),
      bytesAffected: reader.length - eocdEnd,
    });
  }

  const newCdSize = keptCds.reduce((s, c) => s + c.byteLength, 0);
  const newEocd = new Uint8Array(22);
  const ev = new DataView(newEocd.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(8, keptCds.length, true);
  ev.setUint16(10, keptCds.length, true);
  ev.setUint32(12, newCdSize, true);
  ev.setUint32(16, newLocalOffset, true);

  return {
    outputBytes: concatChunks([...keptLocals, ...keptCds, newEocd]),
    confiscatedItems: confiscated,
    bytesRedactedInPlace: 0,
  };
}

export function sanitizeBytes(
  bytes: Uint8Array,
  originalFileName: string,
): SanitizeResult {
  const intakeCheck = validateIntakeSize(bytes.byteLength);
  if (!intakeCheck.ok) {
    return {
      status: 'quarantined',
      detectedFormat: 'unknown',
      reason: 'Input buffer failed structural intake size validation (empty or >50 MiB).',
    };
  }

  const detectedFormat = detectMagicFormat(bytes);

  if (
    hasBidiOverrideChars(originalFileName) ||
    detectedFormat === 'pe' ||
    detectedFormat === 'elf' ||
    detectedFormat === 'macho'
  ) {
    return {
      status: 'quarantined',
      detectedFormat,
      reason:
        'Hostile executable or RTLO filename disguise detected. Executable code cannot be sanitized into a safe document and has been quarantined.',
    };
  }

  let cleaned: InternalCleanOutput;
  switch (detectedFormat) {
    case 'jpeg':
      cleaned = cleanJpegBytes(bytes);
      break;
    case 'png':
      cleaned = cleanPngBytes(bytes);
      break;
    case 'pdf':
      cleaned = cleanPdfBytes(bytes);
      break;
    case 'zip':
      cleaned = cleanZipBytes(bytes);
      break;
    case 'gif':
    case 'webp':
    case 'unknown':
      return {
        status: 'quarantined',
        detectedFormat,
        reason: `Format "${detectedFormat}" does not support automated lossless metadata surgery.`,
      };
    default:
      return assertNever(detectedFormat);
  }

  const { ext, mime } = formatToExtAndMime(detectedFormat);
  const sanitizedFileName = sanitizeDownloadFilename(originalFileName, ext);

  // Mandatory fail-closed verification re-scan (never throws)
  const verifyOutcome = scanBytes(cleaned.outputBytes, sanitizedFileName, mime);
  if (!verifyOutcome.ok) {
    return {
      status: 'quarantined',
      detectedFormat,
      reason: 'Sanitized output failed structural intake validation.',
    };
  }

  const residualAnomalies = verifyOutcome.report.findings.filter(
    (f) =>
      f.confiscatable ||
      f.severity === 'critical' ||
      f.severity === 'warning',
  );
  if (
    verifyOutcome.report.detectedFormat !== detectedFormat ||
    residualAnomalies.length > 0 ||
    verifyOutcome.report.threatLevel !== 'clear'
  ) {
    return {
      status: 'verification-failed',
      reason: `Post-sanitization verification detected ${residualAnomalies.length} residual anomaly item(s) or format integrity mismatch. Failing closed.`,
      verificationReport: verifyOutcome.report,
    };
  }

  const bytesRemoved = Math.max(0, bytes.byteLength - cleaned.outputBytes.byteLength);
  return {
    status: 'clean',
    originalFileName,
    sanitizedFileName,
    mimeType: mime,
    originalBytes: bytes.byteLength,
    sanitizedBytes: cleaned.outputBytes.byteLength,
    bytesRemoved,
    bytesRedactedInPlace: cleaned.bytesRedactedInPlace,
    bytesConfiscated: bytesRemoved + cleaned.bytesRedactedInPlace,
    confiscatedItems: cleaned.confiscatedItems,
    outputBytes: cleaned.outputBytes,
    verificationReport: verifyOutcome.report,
  };
}
