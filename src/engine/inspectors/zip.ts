import {
  BoundedReader,
  computeShannonEntropy,
  hasBidiOverrideChars,
  makeRange,
  scrubDisplayText,
  stripUnsafeFormatChars,
} from '../binary-reader.ts';
import type { Finding, FormatInspectionOutput, XRayCompartment } from '../types.ts';

const EXEC_EXT_REGEX = /\.(exe|dll|bat|cmd|ps1|scr|vbs|js|jar|sh|msi|com)$/i;

export function classifyZipEntryRisks(rawName: string): readonly string[] {
  const flags: string[] = [];
  if (hasBidiOverrideChars(rawName)) {
    flags.push('bidi-spoof');
  }
  const cleanedName = stripUnsafeFormatChars(rawName).trim();
  if (
    /(?:^|[/\\])\.\.(?:[/\\]|$)/.test(cleanedName) ||
    cleanedName.startsWith('/') ||
    cleanedName.startsWith('\\') ||
    /^[A-Za-z]:/.test(cleanedName)
  ) {
    flags.push('path-traversal');
  }
  const normalized = cleanedName.replace(/\\/g, '/');
  const segments = normalized.split('/').filter((s) => s.length > 0);
  const base = segments[segments.length - 1] ?? '';

  if (
    normalized.startsWith('__MACOSX/') ||
    base === '.DS_Store' ||
    base === 'Thumbs.db' ||
    base.startsWith('.') ||
    segments.some((s) => s.startsWith('.') && s !== '..')
  ) {
    flags.push('hidden-dotfile');
  }
  if (base.toLowerCase() === '.env' || /\.pem$|\.key$|id_rsa/i.test(base)) {
    flags.push('secret-credential-file');
  }
  if (EXEC_EXT_REGEX.test(base)) {
    flags.push('nested-executable');
  }
  return flags;
}

export function findZipEocdOffset(reader: BoundedReader): number | undefined {
  // Search backwards for PK\x05\x06 within max 65535 comment window, requiring valid CD magic at cdOffset to defeat fake trailing EOCD injection
  const minPos = Math.max(0, reader.length - 65558);
  let fallback: number | undefined;
  for (let pos = reader.length - 22; pos >= minPos; pos--) {
    if (reader.readU32LE(pos) === 0x06054b50) {
      const totalEntries = reader.readU16LE(pos + 10) ?? 0;
      const cdSize = reader.readU32LE(pos + 12) ?? 0;
      const cdOffset = reader.readU32LE(pos + 16) ?? 0;
      const isVerifiedEmpty =
        totalEntries === 0 && cdSize === 0 && cdOffset === 0 && pos === 0;
      const isVerifiedNonEmpty =
        totalEntries > 0 &&
        cdSize >= 46 &&
        cdOffset + cdSize === pos &&
        reader.readU32LE(cdOffset) === 0x02014b50;
      if (isVerifiedEmpty || isVerifiedNonEmpty) {
        return pos;
      }
      if (fallback === undefined) {
        fallback = pos;
      }
    }
  }
  return fallback;
}

export function inspectZip(bytes: Uint8Array): FormatInspectionOutput {
  const reader = new BoundedReader(bytes);
  const totalLen = Math.max(1, reader.length);
  const compartments: XRayCompartment[] = [];
  const findings: Finding[] = [];

  if (
    reader.readU32BE(0) !== 0x504b0304 &&
    reader.readU32BE(0) !== 0x504b0506
  ) {
    return { compartments, findings };
  }

  const eocdOffset = findZipEocdOffset(reader);
  if (eocdOffset === undefined) {
    const fId = 'finding-zip-missing-eocd';
    findings.push({
      id: fId,
      severity: 'warning',
      category: 'integrity',
      title: 'Truncated or Corrupted ZIP Archive (Missing EOCD)',
      detail:
        'ZIP signature present at offset 0x0, but End-of-Central-Directory record is missing or truncated.',
      range: makeRange(0, reader.length),
      hexPreview: reader.hexPreview(0, 16),
      compartmentId: 'comp-zip-truncated',
      confiscatable: false,
      evidence: {
        kind: 'raw-bytes',
        entropy: computeShannonEntropy(bytes),
        asciiPreview: reader.asciiPreview(0, 32),
      },
    });
    compartments.push({
      id: 'comp-zip-truncated',
      label: 'Truncated ZIP Stream',
      material: 'contraband',
      range: makeRange(0, reader.length),
      ratioStart: 0,
      ratioLength: 1,
      entropy: computeShannonEntropy(bytes),
      hexPreview: reader.hexPreview(0, 16),
      asciiPreview: reader.asciiPreview(0, 32),
      summary: 'Truncated ZIP archive missing Central Directory.',
      findingIds: [fId],
      confiscatable: false,
    });
    return { compartments, findings };
  }

  const rawTotalEntries = reader.readU16LE(eocdOffset + 10) ?? 0;
  const totalEntries = Math.min(10_000, rawTotalEntries);
  const cdSize = reader.readU32LE(eocdOffset + 12) ?? 0;
  const cdOffset = reader.readU32LE(eocdOffset + 16) ?? 0;
  const commentLen = reader.readU16LE(eocdOffset + 20) ?? 0;
  const eocdEnd = Math.min(reader.length, eocdOffset + 22 + commentLen);

  let hasStructuralIntegrityFault = false;
  const pushZipIntegrity = (
    id: string,
    title: string,
    detail: string,
    start: number,
    end: number,
  ): void => {
    hasStructuralIntegrityFault = true;
    const safeStart = Math.min(reader.length, Math.max(0, start));
    const safeEnd = Math.min(reader.length, Math.max(safeStart + 1, end));
    const sub = reader.slice(safeStart, safeEnd) ?? new Uint8Array(0);
    findings.push({
      id,
      severity: 'warning',
      category: 'integrity',
      title,
      detail,
      range: makeRange(safeStart, safeEnd),
      hexPreview: reader.hexPreview(safeStart, 16),
      compartmentId: 'comp-zip-cd',
      confiscatable: false,
      evidence: {
        kind: 'raw-bytes',
        entropy: computeShannonEntropy(sub),
        asciiPreview: reader.asciiPreview(safeStart, 32),
      },
    });
  };

  if (
    rawTotalEntries > 10_000 ||
    rawTotalEntries === 0xffff ||
    cdSize === 0xffffffff ||
    cdOffset === 0xffffffff
  ) {
    pushZipIntegrity(
      'finding-zip-entry-cap',
      'ZIP64 or Excessive Entry Count Archive (>10,000 Entries)',
      `Archive declares ${rawTotalEntries} entries or ZIP64 sentinels beyond in-browser zero-inflation verification bounds.`,
      eocdOffset,
      eocdEnd,
    );
  }

  if (cdOffset > eocdOffset || cdOffset + cdSize !== eocdOffset) {
    pushZipIntegrity(
      'finding-zip-cd-bounds',
      'Malformed ZIP Central Directory Bounds',
      `EOCD Central Directory span (offset ${cdOffset}, size ${cdSize}) does not align with EOCD offset ${eocdOffset}.`,
      Math.min(cdOffset, eocdOffset),
      eocdEnd,
    );
  }

  const localSpans: Array<readonly [number, number]> = [];
  let cdCursor = cdOffset;
  let parsedEntries = 0;

  for (let i = 0; i < totalEntries; i++) {
    if (cdCursor + 46 > eocdOffset || reader.readU32LE(cdCursor) !== 0x02014b50) {
      pushZipIntegrity(
        `finding-zip-cd-corrupt-${i}`,
        'Corrupted or Truncated ZIP Central Directory Record',
        `Expected Central Directory signature 0x02014B50 at offset ${cdCursor} (entry #${i + 1} of ${totalEntries}).`,
        Math.min(cdCursor, eocdOffset),
        eocdEnd,
      );
      break;
    }
    const cdFlags = reader.readU16LE(cdCursor + 8) ?? 0;
    const compSize = reader.readU32LE(cdCursor + 20) ?? 0;
    const uncompSize = reader.readU32LE(cdCursor + 24) ?? 0;
    const nameLen = reader.readU16LE(cdCursor + 28) ?? 0;
    const extraLen = reader.readU16LE(cdCursor + 30) ?? 0;
    const fileCommentLen = reader.readU16LE(cdCursor + 32) ?? 0;
    const localHeaderOff = reader.readU32LE(cdCursor + 42) ?? 0;

    const entryRecordEnd = cdCursor + 46 + nameLen + extraLen + fileCommentLen;
    if (entryRecordEnd > eocdOffset) {
      pushZipIntegrity(
        `finding-zip-cd-overflow-${i}`,
        'Truncated ZIP Central Directory Entry',
        `Central Directory entry #${i + 1} overflows EOCD boundary.`,
        cdCursor,
        eocdEnd,
      );
      break;
    }

    const rawName = reader.readUtf8(cdCursor + 46, cdCursor + 46 + nameLen);
    const safeName = scrubDisplayText(rawName, 140);

    const hasLfhHeader =
      localHeaderOff + 30 <= cdOffset &&
      reader.readU32LE(localHeaderOff) === 0x04034b50;
    const lfhFlags = hasLfhHeader ? (reader.readU16LE(localHeaderOff + 6) ?? 0) : 0;
    const lfhCompSize = hasLfhHeader ? (reader.readU32LE(localHeaderOff + 18) ?? 0) : 0;
    const localNameLen = hasLfhHeader ? (reader.readU16LE(localHeaderOff + 26) ?? 0) : nameLen;
    const localExtraLen = hasLfhHeader ? (reader.readU16LE(localHeaderOff + 28) ?? 0) : 0;
    const rawLocalEnd = localHeaderOff + 30 + localNameLen + localExtraLen + compSize;

    const localStart = Math.min(cdOffset, localHeaderOff);
    const localEnd = Math.min(cdOffset, rawLocalEnd);
    const compId = `comp-zip-entry-${i}-${localStart}`;
    const entryFindingIds: string[] = [];

    const lfhRawName =
      hasLfhHeader && localHeaderOff + 30 + localNameLen <= cdOffset
        ? reader.readUtf8(localHeaderOff + 30, localHeaderOff + 30 + localNameLen)
        : rawName;

    if (
      !hasLfhHeader ||
      ((cdFlags | lfhFlags) & 0x0008) !== 0 ||
      lfhCompSize !== compSize ||
      rawLocalEnd > cdOffset
    ) {
      hasStructuralIntegrityFault = true;
      const fIntId = `finding-zip-lfh-integrity-${i}`;
      entryFindingIds.push(fIntId);
      findings.push({
        id: fIntId,
        severity: 'warning',
        category: 'integrity',
        title: `ZIP Local Header Mismatch or Streaming Descriptor ("${safeName || `Entry #${i + 1}`}")`,
        detail:
          'Local File Header is missing, overflows Central Directory, mismatches compressed size, or uses GP bit 3 streaming descriptors.',
        range: makeRange(localStart, Math.max(localStart + 1, localEnd)),
        hexPreview: reader.hexPreview(localStart, 16),
        compartmentId: compId,
        confiscatable: false,
        evidence: {
          kind: 'zip-entry',
          entryName: safeName,
          compressedSize: compSize,
          uncompressedSize: uncompSize,
          flags: ['header-mismatch'],
        },
      });
    } else {
      localSpans.push([localHeaderOff, rawLocalEnd]);
    }

    if (hasLfhHeader && lfhRawName !== rawName) {
      hasStructuralIntegrityFault = true;
      const safeLfh = scrubDisplayText(lfhRawName, 140);
      const fSpoofId = `finding-zip-name-spoof-${i}`;
      entryFindingIds.push(fSpoofId);
      findings.push({
        id: fSpoofId,
        severity: 'critical',
        category: 'spoofing',
        title: 'ZIP Central Directory / Local Header Filename Spoofing',
        detail: `Central Directory lists "${safeName}" while Local File Header hides "${safeLfh}".`,
        range: makeRange(localStart, Math.max(localStart + 1, localEnd)),
        hexPreview: reader.hexPreview(localStart, 16),
        compartmentId: compId,
        confiscatable: false,
        evidence: {
          kind: 'zip-entry',
          entryName: `${safeName} != ${safeLfh}`,
          compressedSize: compSize,
          uncompressedSize: uncompSize,
          flags: ['lfh-cd-filename-mismatch'],
        },
      });
    }

    const mergedRisks = Array.from(
      new Set([...classifyZipEntryRisks(rawName), ...classifyZipEntryRisks(lfhRawName)]),
    );

    if (mergedRisks.length > 0) {
      const isCritical =
        mergedRisks.includes('path-traversal') ||
        mergedRisks.includes('secret-credential-file') ||
        mergedRisks.includes('nested-executable') ||
        mergedRisks.includes('bidi-spoof');
      const category = mergedRisks.includes('nested-executable')
        ? 'executable'
        : 'hidden-entry';
      const fId = `finding-zip-entry-${i}-${localStart}`;
      entryFindingIds.push(fId);

      findings.push({
        id: fId,
        severity: isCritical ? 'critical' : 'warning',
        category,
        title: mergedRisks.includes('path-traversal')
          ? `Zip-Slip Path Traversal Entry ("${safeName}")`
          : mergedRisks.includes('secret-credential-file')
            ? `Leaked Secret / Credential File in Archive ("${safeName}")`
            : mergedRisks.includes('nested-executable')
              ? `Nested Executable Inside Archive ("${safeName}")`
              : `Hidden OS / Dotfile Inside Archive ("${safeName}")`,
        detail: `Archive entry "${safeName}" (${uncompSize} B uncompressed) flagged for: ${mergedRisks.join(', ')}.`,
        range: makeRange(localStart, Math.max(localStart + 1, localEnd)),
        hexPreview: reader.hexPreview(localStart, 16),
        compartmentId: compId,
        confiscatable: true,
        evidence: {
          kind: 'zip-entry',
          entryName: safeName,
          compressedSize: compSize,
          uncompressedSize: uncompSize,
          flags: mergedRisks,
        },
      });
    }

    const sub = reader.slice(localStart, Math.max(localStart, localEnd)) ?? new Uint8Array(0);
    compartments.push({
      id: compId,
      label: safeName || `Entry #${i + 1}`,
      material:
        mergedRisks.length > 0 || entryFindingIds.length > 0
          ? 'contraband'
          : EXEC_EXT_REGEX.test(safeName)
            ? 'metallic'
            : 'organic',
      range: makeRange(localStart, Math.max(localStart, localEnd)),
      ratioStart: localStart / totalLen,
      ratioLength: Math.max(0, localEnd - localStart) / totalLen,
      entropy: computeShannonEntropy(sub),
      hexPreview: reader.hexPreview(localStart, 16),
      asciiPreview: reader.asciiPreview(localStart, 32),
      summary: `ZIP entry "${safeName}" (${compSize} B stored).`,
      findingIds: entryFindingIds,
      confiscatable: mergedRisks.length > 0 && !hasStructuralIntegrityFault,
    });

    parsedEntries++;
    cdCursor = entryRecordEnd;
  }

  if (!hasStructuralIntegrityFault && parsedEntries === totalEntries) {
    const sorted = [...localSpans].sort((a, b) => a[0] - b[0]);
    let expectedOffset = 0;
    let contiguous = true;
    for (const span of sorted) {
      if (span[0] !== expectedOffset) {
        contiguous = false;
        break;
      }
      expectedOffset = span[1];
    }
    if (!contiguous || expectedOffset !== cdOffset || cdCursor !== eocdOffset) {
      pushZipIntegrity(
        'finding-zip-unindexed-gap',
        'Unindexed or Overlapping Data Inside ZIP Stream',
        'Archive contains unreferenced hidden bytes or overlapping local entry spans prior to Central Directory.',
        Math.min(expectedOffset, cdOffset),
        eocdEnd,
      );
    }
  }

  if (cdOffset <= eocdEnd && (cdSize > 0 || eocdEnd > cdOffset)) {
    const cdFindingIds = findings
      .filter((f) => f.compartmentId === 'comp-zip-cd')
      .map((f) => f.id);
    const cdSlice = reader.slice(cdOffset, eocdEnd) ?? new Uint8Array(0);
    compartments.push({
      id: 'comp-zip-cd',
      label: 'ZIP Central Directory & EOCD',
      material: cdFindingIds.length > 0 ? 'contraband' : 'inorganic',
      range: makeRange(cdOffset, eocdEnd),
      ratioStart: cdOffset / totalLen,
      ratioLength: (eocdEnd - cdOffset) / totalLen,
      entropy: computeShannonEntropy(cdSlice),
      hexPreview: reader.hexPreview(cdOffset, 16),
      asciiPreview: reader.asciiPreview(cdOffset, 32),
      summary: `ZIP Central Directory (${totalEntries} entries).`,
      findingIds: cdFindingIds,
      confiscatable: false,
    });
  }

  if (eocdEnd < reader.length) {
    const trailStart = eocdEnd;
    const trailEnd = reader.length;
    const compId = `comp-zip-trailing-${trailStart}`;
    const fId = `finding-zip-trailing-${trailStart}`;
    const preview = scrubDisplayText(
      reader.readUtf8(trailStart, Math.min(trailEnd, trailStart + 120)),
      100,
    );
    const sub = reader.slice(trailStart, trailEnd) ?? new Uint8Array(0);
    findings.push({
      id: fId,
      severity: 'critical',
      category: 'trailing-data',
      title: 'Trailing Smuggled Payload After ZIP EOCD',
      detail: `${trailEnd - trailStart} bytes appended after ZIP End-of-Central-Directory${preview ? ` — preview: "${preview}"` : ''}.`,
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
      label: 'Smuggled Post-EOCD Payload',
      material: 'contraband',
      range: makeRange(trailStart, trailEnd),
      ratioStart: trailStart / totalLen,
      ratioLength: (trailEnd - trailStart) / totalLen,
      entropy: computeShannonEntropy(sub),
      hexPreview: reader.hexPreview(trailStart, 16),
      asciiPreview: reader.asciiPreview(trailStart, 32),
      summary: `Trailing bytes after ZIP EOCD (${trailEnd - trailStart} B).`,
      findingIds: [fId],
      confiscatable: true,
    });
  }

  return { compartments, findings };
}
