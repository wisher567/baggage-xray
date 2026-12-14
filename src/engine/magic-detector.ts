import {
  BoundedReader,
  hasBidiOverrideChars,
  makeRange,
  stripUnsafeFormatChars,
} from './binary-reader.ts';
import type { DetectedFormat, Finding, SpoofAssessment } from './types.ts';

const EXTENSION_FORMAT_MAP: Readonly<Record<string, readonly DetectedFormat[]>> = {
  '.jpg': ['jpeg'],
  '.jpeg': ['jpeg'],
  '.jfif': ['jpeg'],
  '.png': ['png'],
  '.pdf': ['pdf'],
  '.zip': ['zip'],
  '.docx': ['zip'],
  '.xlsx': ['zip'],
  '.pptx': ['zip'],
  '.jar': ['zip'],
  '.apk': ['zip'],
  '.gif': ['gif'],
  '.webp': ['webp'],
  '.exe': ['pe'],
  '.dll': ['pe'],
  '.scr': ['pe'],
  '.elf': ['elf'],
  '.so': ['elf'],
  '.dylib': ['macho'],
};

export function extractClaimedExtension(fileName: string): string {
  // Strip unsafe/invisible chars BEFORE extracting terminal extension (never truncate tail!)
  const clean = stripUnsafeFormatChars(fileName).trim();
  const match = clean.toLowerCase().match(/(\.[a-z0-9]{1,10})$/);
  return match?.[1] ?? '';
}

export function detectMagicFormat(bytes: Uint8Array): DetectedFormat {
  const reader = new BoundedReader(bytes);

  // JPEG: FF D8 FF
  if (
    reader.readU8(0) === 0xff &&
    reader.readU8(1) === 0xd8 &&
    reader.readU8(2) === 0xff
  ) {
    return 'jpeg';
  }

  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    reader.readU32BE(0) === 0x89504e47 &&
    reader.readU32BE(4) === 0x0d0a1a0a
  ) {
    return 'png';
  }

  // ZIP: PK\x03\x04 or empty archive PK\x05\x06
  const sig32 = reader.readU32BE(0);
  if (sig32 === 0x504b0304 || sig32 === 0x504b0506) {
    return 'zip';
  }

  // GIF: GIF87a or GIF89a
  const head6 = reader.readLatin1(0, Math.min(6, reader.length));
  if (head6 === 'GIF87a' || head6 === 'GIF89a') {
    return 'gif';
  }

  // WebP: RIFF....WEBP
  if (
    reader.readLatin1(0, Math.min(4, reader.length)) === 'RIFF' &&
    reader.readLatin1(8, Math.min(12, reader.length)) === 'WEBP'
  ) {
    return 'webp';
  }

  // Windows PE / DOS MZ: 4D 5A
  if (reader.readU8(0) === 0x4d && reader.readU8(1) === 0x5a) {
    return 'pe';
  }

  // Linux/Unix ELF: 7F 45 4C 46
  if (sig32 === 0x7f454c46) {
    return 'elf';
  }

  // macOS Mach-O (32/64-bit little/big endian + Fat binary check)
  if (
    sig32 === 0xfeedface ||
    sig32 === 0xcefaedfe ||
    sig32 === 0xfeedfacf ||
    sig32 === 0xcffaedfe
  ) {
    return 'macho';
  }
  if (sig32 === 0xcafebabe) {
    const archCount = reader.readU32BE(4) ?? 999;
    if (archCount >= 1 && archCount <= 20) {
      return 'macho';
    }
  }

  // PDF: %PDF- anywhere within the first 1024 bytes (per PDF spec)
  const pdfWindow = reader.readLatin1(0, Math.min(1024, reader.length));
  if (pdfWindow.includes('%PDF-')) {
    return 'pdf';
  }

  return 'unknown';
}

export interface MagicAssessmentResult {
  readonly detectedFormat: DetectedFormat;
  readonly claimedExtension: string;
  readonly rawFileHadBidi: boolean;
  readonly spoofAssessment: SpoofAssessment;
  readonly spoofFinding: Finding | undefined;
}

export function assessFormatAndSpoofing(
  rawFileName: string,
  bytes: Uint8Array,
): MagicAssessmentResult {
  const reader = new BoundedReader(bytes);
  const rawFileHadBidi = hasBidiOverrideChars(rawFileName);
  const claimedExtension = extractClaimedExtension(rawFileName);
  const detectedFormat = detectMagicFormat(bytes);
  const magicByteLen = Math.min(8, bytes.byteLength);
  const magicHex = reader.hexPreview(0, magicByteLen);

  if (rawFileHadBidi) {
    const reason =
      'Filename embeds Unicode Bidirectional Override (RTLO) characters commonly used to disguise executable extensions.';
    const spoofAssessment: SpoofAssessment = {
      status: 'spoofed',
      claimedExtension,
      detectedFormat,
      magicHex,
      reason,
    };
    return {
      detectedFormat,
      claimedExtension,
      rawFileHadBidi,
      spoofAssessment,
      spoofFinding: {
        id: 'finding-rtlo-spoof',
        severity: 'critical',
        category: 'spoofing',
        title: 'Unicode RTLO Extension Disguise Detected',
        detail: reason,
        range: makeRange(0, magicByteLen),
        hexPreview: magicHex,
        compartmentId: 'comp-header',
        confiscatable: false,
        evidence: {
          kind: 'spoof',
          claimedExtension,
          detectedFormat,
          magicHex,
          hasBidiOverride: true,
        },
      },
    };
  }

  const allowedFormats =
    claimedExtension.length > 0 ? EXTENSION_FORMAT_MAP[claimedExtension] : undefined;

  if (
    allowedFormats !== undefined &&
    detectedFormat !== 'unknown' &&
    !allowedFormats.includes(detectedFormat)
  ) {
    const reason = `File claims extension "${claimedExtension}" but magic header [${magicHex}] identifies actual binary format "${detectedFormat.toUpperCase()}".`;
    const isExecutableDisguise =
      detectedFormat === 'pe' || detectedFormat === 'elf' || detectedFormat === 'macho';

    return {
      detectedFormat,
      claimedExtension,
      rawFileHadBidi,
      spoofAssessment: {
        status: 'spoofed',
        claimedExtension,
        detectedFormat,
        magicHex,
        reason,
      },
      spoofFinding: {
        id: 'finding-magic-spoof',
        severity: 'critical',
        category: 'spoofing',
        title: isExecutableDisguise
          ? `Disguised Executable (${detectedFormat.toUpperCase()} inside ${claimedExtension})`
          : `Magic-Byte Extension Mismatch (${detectedFormat.toUpperCase()} disguised as ${claimedExtension})`,
        detail: reason,
        range: makeRange(0, magicByteLen),
        hexPreview: magicHex,
        compartmentId: 'comp-header',
        confiscatable:
          detectedFormat === 'jpeg' ||
          detectedFormat === 'png' ||
          detectedFormat === 'pdf' ||
          detectedFormat === 'zip',
        evidence: {
          kind: 'spoof',
          claimedExtension,
          detectedFormat,
          magicHex,
          hasBidiOverride: false,
        },
      },
    };
  }

  if (detectedFormat === 'unknown') {
    return {
      detectedFormat,
      claimedExtension,
      rawFileHadBidi,
      spoofAssessment: {
        status: 'unclassified',
        claimedExtension,
        detectedFormat: 'unknown',
      },
      spoofFinding: undefined,
    };
  }

  return {
    detectedFormat,
    claimedExtension,
    rawFileHadBidi,
    spoofAssessment: {
      status: 'verified',
      claimedExtension,
      detectedFormat,
    },
    spoofFinding: undefined,
  };
}
