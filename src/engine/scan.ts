import {
  BoundedReader,
  computeShannonEntropy,
  makeRange,
  readFileBytes,
  scrubDisplayText,
  validateIntakeSize,
} from './binary-reader.ts';
import { inspectGenericFallback } from './inspectors/generic-fallback.ts';
import { inspectJpeg } from './inspectors/jpeg.ts';
import { inspectPdf } from './inspectors/pdf.ts';
import { inspectPeExecutable } from './inspectors/pe-executable.ts';
import { inspectPng } from './inspectors/png.ts';
import { inspectZip } from './inspectors/zip.ts';
import { assessFormatAndSpoofing } from './magic-detector.ts';
import {
  assertNever,
  type DetectedFormat,
  type Finding,
  type FormatInspectionOutput,
  type MaterialBreakdown,
  type SanitizationCapability,
  type ScanOutcome,
  type ThreatLevel,
  type XRayCompartment,
} from './types.ts';

const SANITIZABLE_FORMATS = new Set<DetectedFormat>(['jpeg', 'png', 'pdf', 'zip']);

const SEVERITY_PRIORITY: Readonly<Record<Finding['severity'], number>> = {
  critical: 0,
  warning: 1,
  info: 2,
};

export function sortFindingsByPriority(findings: readonly Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    const sevDiff = SEVERITY_PRIORITY[a.severity] - SEVERITY_PRIORITY[b.severity];
    return sevDiff !== 0 ? sevDiff : a.range.startOffset - b.range.startOffset;
  });
}

function runFormatInspector(
  format: DetectedFormat,
  bytes: Uint8Array,
): FormatInspectionOutput {
  switch (format) {
    case 'jpeg':
      return inspectJpeg(bytes);
    case 'png':
      return inspectPng(bytes);
    case 'pdf':
      return inspectPdf(bytes);
    case 'zip':
      return inspectZip(bytes);
    case 'pe':
      return inspectPeExecutable(bytes);
    case 'elf':
    case 'macho': {
      const base = inspectGenericFallback(bytes);
      const execFinding: Finding = {
        id: `finding-native-${format}`,
        severity: 'critical',
        category: 'executable',
        title: `Native ${format.toUpperCase()} Executable Binary`,
        detail: `File contains compiled ${format.toUpperCase()} machine code instructions.`,
        range: {
          startOffset: 0,
          endOffset: Math.min(64, bytes.byteLength),
          byteLength: Math.min(64, bytes.byteLength),
        },
        hexPreview: base.compartments[0]?.hexPreview ?? '',
        compartmentId: base.compartments[0]?.id ?? 'comp-generic-0',
        confiscatable: false,
        evidence: {
          kind: 'raw-bytes',
          entropy: computeShannonEntropy(bytes.subarray(0, Math.min(256, bytes.byteLength))),
          asciiPreview: base.compartments[0]?.asciiPreview ?? '',
        },
      };
      return {
        compartments: base.compartments.map((c, idx) =>
          idx === 0 ? { ...c, material: 'metallic' as const, findingIds: [execFinding.id, ...c.findingIds] } : c,
        ),
        findings: [execFinding, ...base.findings],
      };
    }
    case 'gif':
    case 'webp':
    case 'unknown':
      return inspectGenericFallback(bytes);
    default:
      return assertNever(format);
  }
}

function computeMaterialBreakdown(
  compartments: readonly XRayCompartment[],
): MaterialBreakdown {
  let organic = 0;
  let inorganic = 0;
  let metallic = 0;
  let contraband = 0;

  for (const comp of compartments) {
    const len = Math.max(1, comp.range.byteLength);
    switch (comp.material) {
      case 'organic':
        organic += len;
        break;
      case 'inorganic':
        inorganic += len;
        break;
      case 'metallic':
        metallic += len;
        break;
      case 'contraband':
        contraband += len;
        break;
      default:
        assertNever(comp.material);
    }
  }

  const total = Math.max(1, organic + inorganic + metallic + contraband);
  return {
    organicRatio: organic / total,
    inorganicRatio: inorganic / total,
    metallicRatio: metallic / total,
    contrabandRatio: contraband / total,
  };
}

function evaluateThreat(
  detectedFormat: DetectedFormat,
  rawFileHadBidi: boolean,
  findings: readonly Finding[],
): { readonly threatLevel: ThreatLevel; readonly threatScore: number } {
  const isNativeExecutable =
    detectedFormat === 'pe' || detectedFormat === 'elf' || detectedFormat === 'macho';

  if (isNativeExecutable || rawFileHadBidi) {
    return { threatLevel: 'hostile', threatScore: 98 };
  }

  let score = 0;
  let hasCritical = false;
  let hasWarningOrConfiscatable = false;

  for (const f of findings) {
    if (f.severity === 'critical') {
      hasCritical = true;
      score += 35;
    } else if (f.severity === 'warning') {
      hasWarningOrConfiscatable = true;
      score += 18;
    } else if (f.confiscatable) {
      hasWarningOrConfiscatable = true;
      score += 10;
    }
  }

  const clampedScore = Math.min(95, score);
  if (hasCritical) {
    return { threatLevel: 'contraband', threatScore: Math.max(65, clampedScore) };
  }
  if (hasWarningOrConfiscatable) {
    return { threatLevel: 'advisory', threatScore: Math.max(25, clampedScore) };
  }
  return { threatLevel: 'clear', threatScore: 0 };
}

function evaluateSanitizationCapability(
  detectedFormat: DetectedFormat,
  rawFileHadBidi: boolean,
  findings: readonly Finding[],
): SanitizationCapability {
  if (
    rawFileHadBidi ||
    detectedFormat === 'pe' ||
    detectedFormat === 'elf' ||
    detectedFormat === 'macho'
  ) {
    return {
      supported: false,
      reason:
        'Executable binaries and Unicode RTLO disguises are quarantined and cannot be sanitized into safe documents.',
    };
  }

  const confiscatable = findings.filter((f) => f.confiscatable);
  if (!SANITIZABLE_FORMATS.has(detectedFormat)) {
    return {
      supported: false,
      reason: 'Automated lossless metadata surgery is supported for JPEG, PNG, PDF, and ZIP files.',
    };
  }

  if (confiscatable.length === 0) {
    return {
      supported: false,
      reason: 'Zero removable contraband detected — file is already clean for boarding.',
    };
  }

  const estimatedBytes = confiscatable.reduce((acc, f) => acc + f.range.byteLength, 0);
  return {
    supported: true,
    mode: detectedFormat === 'pdf' ? 'in-place-redact' : 'lossless-strip',
    confiscatableFindingCount: confiscatable.length,
    estimatedConfiscatableBytes: estimatedBytes,
  };
}

function generateScanId(byteLength: number): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return `xray-${crypto.randomUUID().slice(0, 8)}`;
  }
  return `xray-${byteLength.toString(16)}`;
}

export function scanBytes(
  bytes: Uint8Array,
  rawFileName: string,
  declaredMimeType = 'application/octet-stream',
): ScanOutcome {
  const startedAt = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const sizeValidation = validateIntakeSize(bytes.byteLength);
  if (!sizeValidation.ok) {
    return sizeValidation;
  }

  const magic = assessFormatAndSpoofing(rawFileName, bytes);
  const inspected = runFormatInspector(magic.detectedFormat, bytes);
  const baseCompartments =
    inspected.compartments.length > 0
      ? inspected.compartments
      : inspectGenericFallback(bytes).compartments;

  const spoofFinding = magic.spoofFinding;
  const extraFindings: Finding[] = [];
  if (spoofFinding !== undefined) {
    extraFindings.push(spoofFinding);
  }

  // Detect secondary %PDF- polyglot signature inside non-PDF image/archive headers (first 1024 B)
  if (
    magic.detectedFormat !== 'pdf' &&
    magic.detectedFormat !== 'pe' &&
    magic.detectedFormat !== 'elf' &&
    magic.detectedFormat !== 'macho' &&
    magic.detectedFormat !== 'unknown'
  ) {
    const headReader = new BoundedReader(bytes);
    const headWindow = headReader.readLatin1(0, Math.min(1024, headReader.length));
    const pdfIdx = headWindow.indexOf('%PDF-');
    if (pdfIdx >= 0) {
      extraFindings.push({
        id: `finding-polyglot-pdf-${pdfIdx}`,
        severity: 'warning',
        category: 'integrity',
        title: `Multi-Format Polyglot Header (${magic.detectedFormat.toUpperCase()} + %PDF-)`,
        detail: `Primary format is ${magic.detectedFormat.toUpperCase()}, but an embedded %PDF- header appears at offset ${pdfIdx}.`,
        range: makeRange(pdfIdx, Math.min(bytes.byteLength, pdfIdx + 8)),
        hexPreview: headReader.hexPreview(pdfIdx, 16),
        compartmentId: baseCompartments[0]?.id ?? 'comp-header',
        confiscatable: false,
        evidence: {
          kind: 'raw-bytes',
          entropy: computeShannonEntropy(bytes.subarray(pdfIdx, Math.min(bytes.byteLength, pdfIdx + 32))),
          asciiPreview: headReader.asciiPreview(pdfIdx, 16),
        },
      });
    }
  }

  const findings: Finding[] = [...extraFindings, ...inspected.findings];

  const compartments: XRayCompartment[] =
    extraFindings.length > 0
      ? baseCompartments.map((comp, idx) =>
          idx === 0
            ? {
                ...comp,
                material: 'contraband' as const,
                findingIds: [...extraFindings.map((f) => f.id), ...comp.findingIds],
              }
            : comp,
        )
      : [...baseCompartments];

  const { threatLevel, threatScore } = evaluateThreat(
    magic.detectedFormat,
    magic.rawFileHadBidi,
    findings,
  );

  const sanitizationCapability = evaluateSanitizationCapability(
    magic.detectedFormat,
    magic.rawFileHadBidi,
    findings,
  );

  const endedAt = typeof performance !== 'undefined' ? performance.now() : Date.now();

  return {
    ok: true,
    report: {
      scanId: generateScanId(bytes.byteLength),
      fileName: scrubDisplayText(rawFileName, 140) || 'unnamed.bin',
      rawFileHadBidi: magic.rawFileHadBidi,
      claimedExtension: magic.claimedExtension,
      declaredMimeType: scrubDisplayText(declaredMimeType, 80) || 'application/octet-stream',
      fileSizeBytes: bytes.byteLength,
      overallEntropy: computeShannonEntropy(bytes),
      detectedFormat: magic.detectedFormat,
      spoofAssessment: magic.spoofAssessment,
      threatLevel,
      threatScore,
      compartments,
      findings,
      materialBreakdown: computeMaterialBreakdown(compartments),
      sanitizationCapability,
      scanDurationMs: Math.max(0.1, Number((endedAt - startedAt).toFixed(2))),
    },
  };
}

export async function scanFile(file: File): Promise<ScanOutcome> {
  const precheck = validateIntakeSize(file.size);
  if (!precheck.ok) {
    return precheck;
  }
  try {
    const bytes = await readFileBytes(file);
    return scanBytes(bytes, file.name, file.type);
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : 'Unable to read file buffer.';
    return {
      ok: false,
      error: {
        code: 'READ_FAILED',
        message: scrubDisplayText(message, 120) || 'Unable to read file buffer.',
      },
    };
  }
}
