import {
  BoundedReader,
  computeShannonEntropy,
  makeRange,
} from '../binary-reader.ts';
import type { Finding, FormatInspectionOutput, XRayCompartment } from '../types.ts';

export function inspectGenericFallback(bytes: Uint8Array): FormatInspectionOutput {
  const reader = new BoundedReader(bytes);
  const totalLen = Math.max(1, reader.length);
  const compartments: XRayCompartment[] = [];
  const findings: Finding[] = [];

  const segmentCount = Math.min(6, Math.max(1, Math.ceil(reader.length / 256)));
  const chunkSize = Math.ceil(reader.length / segmentCount);

  for (let i = 0; i < segmentCount; i++) {
    const start = i * chunkSize;
    if (start >= reader.length) break;
    const end = Math.min(reader.length, start + chunkSize);
    const sub = reader.slice(start, end) ?? new Uint8Array(0);
    const entropy = computeShannonEntropy(sub);

    let printable = 0;
    for (let k = 0; k < sub.length; k++) {
      const b = sub[k] ?? 0;
      if ((b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d) {
        printable++;
      }
    }
    const printableRatio = sub.length > 0 ? printable / sub.length : 0;

    const material: XRayCompartment['material'] =
      entropy > 7.5
        ? 'metallic'
        : printableRatio > 0.75
          ? 'inorganic'
          : 'organic';

    const compId = `comp-generic-${i}`;
    const findingIds: string[] = [];

    if (entropy > 7.6 && sub.length >= 64) {
      const fId = `finding-entropy-${start}`;
      findingIds.push(fId);
      findings.push({
        id: fId,
        severity: 'info',
        category: 'high-entropy',
        title: `High-Entropy Binary Block (${entropy.toFixed(2)} bits/B)`,
        detail: `Dense encrypted, compressed, or random data block spanning ${end - start} bytes.`,
        range: makeRange(start, end),
        hexPreview: reader.hexPreview(start, 16),
        compartmentId: compId,
        confiscatable: false,
        evidence: {
          kind: 'raw-bytes',
          entropy,
          asciiPreview: reader.asciiPreview(start, 32),
        },
      });
    }

    compartments.push({
      id: compId,
      label: i === 0 ? 'Header & Signature Sector' : `Payload Sector #${i + 1}`,
      material,
      range: makeRange(start, end),
      ratioStart: start / totalLen,
      ratioLength: (end - start) / totalLen,
      entropy,
      hexPreview: reader.hexPreview(start, 16),
      asciiPreview: reader.asciiPreview(start, 32),
      summary: `Raw binary sector (${end - start} B, entropy ${entropy.toFixed(2)}).`,
      findingIds,
      confiscatable: false,
    });
  }

  return { compartments, findings };
}
