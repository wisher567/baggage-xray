export type XRayMaterial = 'organic' | 'inorganic' | 'metallic' | 'contraband';

export type DetectedFormat =
  | 'jpeg'
  | 'png'
  | 'pdf'
  | 'zip'
  | 'gif'
  | 'webp'
  | 'pe'
  | 'elf'
  | 'macho'
  | 'unknown';

export type ThreatLevel = 'clear' | 'advisory' | 'contraband' | 'hostile';
export type FindingSeverity = 'info' | 'warning' | 'critical';

export type FindingCategory =
  | 'spoofing'
  | 'gps'
  | 'metadata'
  | 'embedded-media'
  | 'trailing-data'
  | 'active-content'
  | 'hidden-entry'
  | 'executable'
  | 'integrity'
  | 'high-entropy';

export interface ByteRange {
  readonly startOffset: number;
  readonly endOffset: number;
  readonly byteLength: number;
}

export type FindingEvidence =
  | {
      readonly kind: 'spoof';
      readonly claimedExtension: string;
      readonly detectedFormat: DetectedFormat;
      readonly magicHex: string;
      readonly hasBidiOverride: boolean;
    }
  | {
      readonly kind: 'gps';
      readonly latitude: number;
      readonly longitude: number;
      readonly latitudeRef: 'N' | 'S';
      readonly longitudeRef: 'E' | 'W';
      readonly coordinatesLabel: string;
    }
  | {
      readonly kind: 'exif-tag';
      readonly ifd: 'IFD0' | 'ExifIFD' | 'GPSIFD' | 'IFD1' | 'COM';
      readonly tagName: string;
      readonly sanitizedValue: string;
    }
  | {
      readonly kind: 'embedded-thumbnail';
      readonly parentSegment: string;
      readonly byteLength: number;
    }
  | {
      readonly kind: 'png-chunk';
      readonly chunkType: string;
      readonly crcValid: boolean;
      readonly expectedCrcHex: string;
      readonly actualCrcHex: string;
      readonly sanitizedText: string;
    }
  | {
      readonly kind: 'pdf-metadata';
      readonly field: string;
      readonly sanitizedValue: string;
    }
  | {
      readonly kind: 'pdf-active-trigger';
      readonly rawToken: string;
      readonly normalizedOperator: string;
    }
  | {
      readonly kind: 'zip-entry';
      readonly entryName: string;
      readonly compressedSize: number;
      readonly uncompressedSize: number;
      readonly flags: readonly string[];
    }
  | {
      readonly kind: 'pe-section';
      readonly sectionName: string;
      readonly rawSize: number;
      readonly entropy: number;
      readonly suspiciousStrings: readonly string[];
    }
  | {
      readonly kind: 'raw-bytes';
      readonly entropy: number;
      readonly asciiPreview: string;
    };

export interface Finding {
  readonly id: string;
  readonly severity: FindingSeverity;
  readonly category: FindingCategory;
  readonly title: string;
  readonly detail: string;
  readonly range: ByteRange;
  readonly hexPreview: string;
  readonly compartmentId: string;
  readonly confiscatable: boolean;
  readonly evidence: FindingEvidence;
}

export interface XRayCompartment {
  readonly id: string;
  readonly label: string;
  readonly material: XRayMaterial;
  readonly range: ByteRange;
  readonly ratioStart: number;
  readonly ratioLength: number;
  readonly entropy: number;
  readonly hexPreview: string;
  readonly asciiPreview: string;
  readonly summary: string;
  readonly findingIds: readonly string[];
  readonly confiscatable: boolean;
}

export interface FormatInspectionOutput {
  readonly compartments: readonly XRayCompartment[];
  readonly findings: readonly Finding[];
}

export function assertNever(value: never): never {
  throw new Error(`Unhandled discriminated union member: ${JSON.stringify(value)}`);
}

export type SpoofAssessment =
  | {
      readonly status: 'verified';
      readonly claimedExtension: string;
      readonly detectedFormat: Exclude<DetectedFormat, 'unknown'>;
    }
  | {
      readonly status: 'spoofed';
      readonly claimedExtension: string;
      readonly detectedFormat: DetectedFormat;
      readonly magicHex: string;
      readonly reason: string;
    }
  | {
      readonly status: 'unclassified';
      readonly claimedExtension: string;
      readonly detectedFormat: 'unknown';
    };

export type SanitizationCapability =
  | {
      readonly supported: true;
      readonly mode: 'lossless-strip' | 'in-place-redact';
      readonly confiscatableFindingCount: number;
      readonly estimatedConfiscatableBytes: number;
    }
  | {
      readonly supported: false;
      readonly reason: string;
    };

export interface MaterialBreakdown {
  readonly organicRatio: number;
  readonly inorganicRatio: number;
  readonly metallicRatio: number;
  readonly contrabandRatio: number;
}

export interface ScanReport {
  readonly scanId: string;
  readonly fileName: string;
  readonly rawFileHadBidi: boolean;
  readonly claimedExtension: string;
  readonly declaredMimeType: string;
  readonly fileSizeBytes: number;
  readonly overallEntropy: number;
  readonly detectedFormat: DetectedFormat;
  readonly spoofAssessment: SpoofAssessment;
  readonly threatLevel: ThreatLevel;
  readonly threatScore: number;
  readonly compartments: readonly XRayCompartment[];
  readonly findings: readonly Finding[];
  readonly materialBreakdown: MaterialBreakdown;
  readonly sanitizationCapability: SanitizationCapability;
  readonly scanDurationMs: number;
}

export type ScanError =
  | { readonly code: 'FILE_TOO_LARGE'; readonly maxBytes: number; readonly actualBytes: number }
  | { readonly code: 'EMPTY_FILE' }
  | { readonly code: 'READ_FAILED'; readonly message: string };

export type ScanOutcome =
  | { readonly ok: true; readonly report: ScanReport }
  | { readonly ok: false; readonly error: ScanError };

export interface ConfiscatedItem {
  readonly label: string;
  readonly action: 'removed' | 'redacted-in-place' | 'trimmed-trailing';
  readonly range: ByteRange;
  readonly bytesAffected: number;
}

export type SanitizeResult =
  | {
      readonly status: 'clean';
      readonly originalFileName: string;
      readonly sanitizedFileName: string;
      readonly mimeType: string;
      readonly originalBytes: number;
      readonly sanitizedBytes: number;
      readonly bytesRemoved: number;
      readonly bytesRedactedInPlace: number;
      readonly bytesConfiscated: number;
      readonly confiscatedItems: readonly ConfiscatedItem[];
      readonly outputBytes: Uint8Array;
      readonly verificationReport: ScanReport;
    }
  | {
      readonly status: 'quarantined';
      readonly detectedFormat: DetectedFormat;
      readonly reason: string;
    }
  | {
      readonly status: 'verification-failed';
      readonly reason: string;
      readonly verificationReport: ScanReport;
    };
