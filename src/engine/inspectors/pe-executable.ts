import {
  BoundedReader,
  computeShannonEntropy,
  makeRange,
  scrubDisplayText,
} from '../binary-reader.ts';
import type { Finding, FormatInspectionOutput, XRayCompartment } from '../types.ts';

const SUSPICIOUS_PE_PATTERNS = [
  /powershell(?:\.exe)?/i,
  /cmd\.exe/i,
  /CreateRemoteThread/i,
  /VirtualAlloc(?:Ex)?/i,
  /WriteProcessMemory/i,
  /WinExec/i,
  /https?:\/\/[A-Za-z0-9._/-]{4,60}/i,
];

function extractSuspiciousStrings(text: string): readonly string[] {
  const hits: string[] = [];
  for (const pattern of SUSPICIOUS_PE_PATTERNS) {
    const match = text.match(pattern);
    if (match?.[0]) {
      hits.push(scrubDisplayText(match[0], 64));
    }
  }
  return hits;
}

export function inspectPeExecutable(bytes: Uint8Array): FormatInspectionOutput {
  const reader = new BoundedReader(bytes);
  const totalLen = Math.max(1, reader.length);
  const compartments: XRayCompartment[] = [];
  const findings: Finding[] = [];

  if (reader.readU8(0) !== 0x4d || reader.readU8(1) !== 0x5a) {
    return { compartments, findings };
  }

  const peOffset = reader.readU32LE(0x3c);
  const validPeOffset =
    peOffset !== undefined &&
    peOffset + 24 <= reader.length &&
    reader.readU32BE(peOffset) === 0x50450000
      ? peOffset
      : undefined;

  const headerEnd =
    validPeOffset !== undefined
      ? Math.min(reader.length, validPeOffset + 24)
      : Math.min(reader.length, 64);

  const fHeaderId = 'finding-pe-binary';
  findings.push({
    id: fHeaderId,
    severity: 'critical',
    category: 'executable',
    title: 'Native Windows Portable Executable (MZ / PE)',
    detail:
      validPeOffset !== undefined
        ? `Compiled Windows PE executable header located at offset 0x${validPeOffset.toString(16).toUpperCase()}.`
        : 'DOS MZ executable header detected.',
    range: makeRange(0, headerEnd),
    hexPreview: reader.hexPreview(0, 16),
    compartmentId: 'comp-pe-dos',
    confiscatable: false,
    evidence: {
      kind: 'pe-section',
      sectionName: 'MZ/PE Header',
      rawSize: headerEnd,
      entropy: computeShannonEntropy(reader.slice(0, headerEnd) ?? new Uint8Array(0)),
      suspiciousStrings: [],
    },
  });

  compartments.push({
    id: 'comp-pe-dos',
    label: 'DOS MZ & PE Header',
    material: 'metallic',
    range: makeRange(0, headerEnd),
    ratioStart: 0,
    ratioLength: headerEnd / totalLen,
    entropy: computeShannonEntropy(reader.slice(0, headerEnd) ?? new Uint8Array(0)),
    hexPreview: reader.hexPreview(0, 16),
    asciiPreview: reader.asciiPreview(0, 32),
    summary: 'Executable MZ stub and COFF header.',
    findingIds: [fHeaderId],
    confiscatable: false,
  });

  if (validPeOffset !== undefined) {
    const numSections = Math.min(32, reader.readU16LE(validPeOffset + 6) ?? 0);
    const optHeaderSize = reader.readU16LE(validPeOffset + 20) ?? 0;
    const sectionTableStart = validPeOffset + 24 + optHeaderSize;

    for (let i = 0; i < numSections; i++) {
      const secOff = sectionTableStart + i * 40;
      if (secOff + 40 > reader.length) break;

      const rawName = scrubDisplayText(reader.readLatin1(secOff, secOff + 8), 8) || `.sec${i}`;
      const rawSize = reader.readU32LE(secOff + 16) ?? 0;
      const rawPtr = reader.readU32LE(secOff + 20) ?? 0;

      const dataStart = Math.min(reader.length, rawPtr);
      const dataEnd = Math.min(reader.length, dataStart + rawSize);
      const secBytes = reader.slice(dataStart, dataEnd) ?? new Uint8Array(0);
      const entropy = computeShannonEntropy(secBytes);
      const latinText = reader.readLatin1(dataStart, Math.min(dataEnd, dataStart + 65536));
      const suspiciousStrings = extractSuspiciousStrings(latinText);

      const compId = `comp-pe-sec-${i}`;
      const secFindingIds: string[] = [];

      if (suspiciousStrings.length > 0 || entropy > 7.2) {
        const fId = `finding-pe-sec-${i}`;
        secFindingIds.push(fId);
        findings.push({
          id: fId,
          severity: suspiciousStrings.length > 0 ? 'critical' : 'warning',
          category: suspiciousStrings.length > 0 ? 'executable' : 'high-entropy',
          title:
            suspiciousStrings.length > 0
              ? `Suspicious Runtime Indicators in PE Section "${rawName}"`
              : `High-Entropy Packed PE Section "${rawName}" (${entropy.toFixed(2)} bits/B)`,
          detail:
            suspiciousStrings.length > 0
              ? `Section "${rawName}" contains high-risk capability strings: ${suspiciousStrings.join(', ')}.`
              : `Section "${rawName}" shows packed/encrypted entropy (${entropy.toFixed(2)} / 8.00).`,
          range: makeRange(dataStart, Math.max(dataStart + 1, dataEnd)),
          hexPreview: reader.hexPreview(dataStart, 16),
          compartmentId: compId,
          confiscatable: false,
          evidence: {
            kind: 'pe-section',
            sectionName: rawName,
            rawSize: dataEnd - dataStart,
            entropy,
            suspiciousStrings,
          },
        });
      }

      compartments.push({
        id: compId,
        label: `PE Section ${rawName}`,
        material: suspiciousStrings.length > 0 ? 'contraband' : 'metallic',
        range: makeRange(dataStart, Math.max(dataStart, dataEnd)),
        ratioStart: dataStart / totalLen,
        ratioLength: Math.max(0, dataEnd - dataStart) / totalLen,
        entropy,
        hexPreview: reader.hexPreview(dataStart, 16),
        asciiPreview: reader.asciiPreview(dataStart, 32),
        summary: `PE section ${rawName} (${dataEnd - dataStart} B, entropy ${entropy.toFixed(2)}).`,
        findingIds: secFindingIds,
        confiscatable: false,
      });
    }
  }

  return { compartments, findings };
}
