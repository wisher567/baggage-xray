import type { ByteRange, ScanError } from './types.ts';

export const MAX_SCAN_BYTES = 50 * 1024 * 1024; // 50 MiB

const BIDI_OVERRIDE_REGEX = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g;
const ZERO_WIDTH_FORMAT_REGEX = /[\u200B-\u200D\uFEFF]/g;

function stripControlChars(input: string): string {
  let out = '';
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) {
      continue;
    }
    out += input[i];
  }
  return out;
}

const CRC32_TABLE: Uint32Array = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export type IntakeSizeError = Extract<
  ScanError,
  { readonly code: 'EMPTY_FILE' | 'FILE_TOO_LARGE' }
>;

export function validateIntakeSize(
  byteLength: number,
): { readonly ok: true } | { readonly ok: false; readonly error: IntakeSizeError } {
  if (!Number.isFinite(byteLength) || byteLength <= 0) {
    return { ok: false, error: { code: 'EMPTY_FILE' } };
  }
  if (byteLength > MAX_SCAN_BYTES) {
    return {
      ok: false,
      error: {
        code: 'FILE_TOO_LARGE',
        maxBytes: MAX_SCAN_BYTES,
        actualBytes: byteLength,
      },
    };
  }
  return { ok: true };
}

export async function readFileBytes(file: File): Promise<Uint8Array> {
  if (typeof file.arrayBuffer === 'function') {
    const buf = await file.arrayBuffer();
    return new Uint8Array(buf);
  }
  return new Promise<Uint8Array>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      if (reader.result instanceof ArrayBuffer) {
        resolve(new Uint8Array(reader.result));
      } else {
        reject(new Error('Unexpected FileReader output format.'));
      }
    };
    reader.onerror = () => {
      reject(reader.error ?? new Error('Unable to read file stream.'));
    };
    reader.onabort = () => {
      reject(new Error('File read operation was aborted.'));
    };
    reader.readAsArrayBuffer(file);
  });
}

export function makeRange(startOffset: number, endOffset: number): ByteRange {
  const safeStart = Math.max(0, Math.trunc(startOffset));
  const safeEnd = Math.max(safeStart, Math.trunc(endOffset));
  return {
    startOffset: safeStart,
    endOffset: safeEnd,
    byteLength: safeEnd - safeStart,
  };
}

export function formatHexOffset(offset: number): string {
  const normalized = Math.max(0, Math.trunc(offset));
  return `0x${normalized.toString(16).toUpperCase().padStart(8, '0')}`;
}

export function formatByteSize(bytes: number): string {
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function hasBidiOverrideChars(text: string): boolean {
  return /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/.test(text);
}

export function stripUnsafeFormatChars(raw: string): string {
  return stripControlChars(
    raw.replace(BIDI_OVERRIDE_REGEX, '').replace(ZERO_WIDTH_FORMAT_REGEX, ''),
  );
}

export function scrubDisplayText(raw: string, maxLen = 160): string {
  const cleaned = stripUnsafeFormatChars(raw).trim();

  if (cleaned.length <= maxLen) {
    return cleaned;
  }
  return `${cleaned.slice(0, maxLen)}...`;
}

export function sanitizeDownloadFilename(rawName: string, targetExtension: string): string {
  const ext = targetExtension.startsWith('.')
    ? targetExtension.toLowerCase()
    : `.${targetExtension.toLowerCase()}`;

  const scrubbed = stripUnsafeFormatChars(rawName);
  const withoutExt = scrubbed.replace(/\.[^./\\]+$/, '');
  const segments = withoutExt
    .split(/[/\\]+/)
    .filter((seg) => seg.length > 0 && seg !== '.' && seg !== '..');

  const joined = segments.join('-') || 'artifact';
  const safeStem = (
    joined
      .replace(/[^A-Za-z0-9._-]+/g, '-')
      .replace(/-+/g, '-')
      .replace(/^[-.]+|[-.]+$/g, '') || 'artifact'
  ).slice(0, 80);

  const prefixed = safeStem.startsWith('clean-') ? safeStem : `clean-${safeStem}`;
  return `${prefixed}${ext}`;
}

export function computeCrc32(bytes: Uint8Array): number {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    const byte = bytes[i] ?? 0;
    const tableVal = CRC32_TABLE[(crc ^ byte) & 0xff] ?? 0;
    crc = tableVal ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export function computeShannonEntropy(bytes: Uint8Array): number {
  if (bytes.length === 0) {
    return 0;
  }
  const counts = new Uint32Array(256);
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i] ?? 0;
    counts[b] = (counts[b] ?? 0) + 1;
  }
  let entropy = 0;
  const total = bytes.length;
  for (let i = 0; i < 256; i++) {
    const count = counts[i] ?? 0;
    if (count > 0) {
      const p = count / total;
      entropy -= p * Math.log2(p);
    }
  }
  return entropy;
}

export class BoundedReader {
  private readonly bytes: Uint8Array;
  private readonly view: DataView;

  public constructor(bytes: Uint8Array) {
    this.bytes = bytes;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }

  public get length(): number {
    return this.bytes.byteLength;
  }

  public readU8(offset: number): number | undefined {
    if (!Number.isInteger(offset) || offset < 0 || offset + 1 > this.length) {
      return undefined;
    }
    return this.view.getUint8(offset);
  }

  public readU16BE(offset: number): number | undefined {
    if (!Number.isInteger(offset) || offset < 0 || offset + 2 > this.length) {
      return undefined;
    }
    return this.view.getUint16(offset, false);
  }

  public readU16LE(offset: number): number | undefined {
    if (!Number.isInteger(offset) || offset < 0 || offset + 2 > this.length) {
      return undefined;
    }
    return this.view.getUint16(offset, true);
  }

  public readU16(offset: number, littleEndian: boolean): number | undefined {
    return littleEndian ? this.readU16LE(offset) : this.readU16BE(offset);
  }

  public readU32BE(offset: number): number | undefined {
    if (!Number.isInteger(offset) || offset < 0 || offset + 4 > this.length) {
      return undefined;
    }
    return this.view.getUint32(offset, false);
  }

  public readU32LE(offset: number): number | undefined {
    if (!Number.isInteger(offset) || offset < 0 || offset + 4 > this.length) {
      return undefined;
    }
    return this.view.getUint32(offset, true);
  }

  public readU32(offset: number, littleEndian: boolean): number | undefined {
    return littleEndian ? this.readU32LE(offset) : this.readU32BE(offset);
  }

  public slice(start: number, end: number): Uint8Array | undefined {
    if (
      !Number.isInteger(start) ||
      !Number.isInteger(end) ||
      start < 0 ||
      end < start ||
      end > this.length
    ) {
      return undefined;
    }
    return this.bytes.subarray(start, end);
  }

  public hexPreview(offset: number, maxBytes = 16): string {
    const safeStart = Math.max(0, Math.min(this.length, Math.trunc(offset)));
    const safeEnd = Math.min(this.length, safeStart + Math.max(0, maxBytes));
    const parts: string[] = [];
    for (let i = safeStart; i < safeEnd; i++) {
      const b = this.bytes[i] ?? 0;
      parts.push(b.toString(16).toUpperCase().padStart(2, '0'));
    }
    return parts.join(' ');
  }

  public asciiPreview(offset: number, maxBytes = 32): string {
    const safeStart = Math.max(0, Math.min(this.length, Math.trunc(offset)));
    const safeEnd = Math.min(this.length, safeStart + Math.max(0, maxBytes));
    let out = '';
    for (let i = safeStart; i < safeEnd; i++) {
      const b = this.bytes[i] ?? 0;
      out += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.';
    }
    return out;
  }

  public readLatin1(start: number, end: number): string {
    const sub = this.slice(start, end);
    if (!sub) {
      return '';
    }
    let out = '';
    for (let i = 0; i < sub.length; i++) {
      out += String.fromCharCode(sub[i] ?? 0);
    }
    return out;
  }

  public readUtf8(start: number, end: number): string {
    const sub = this.slice(start, end);
    if (!sub) {
      return '';
    }
    return new TextDecoder('utf-8', { fatal: false }).decode(sub);
  }
}
