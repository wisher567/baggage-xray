import {
  BoundedReader,
  makeRange,
  scrubDisplayText,
} from '../binary-reader.ts';
import type { Finding } from '../types.ts';

const IFD0_TAGS: Readonly<Record<number, string>> = {
  0x010f: 'Camera Make',
  0x0110: 'Camera Model',
  0x0131: 'Software',
  0x0132: 'Timestamp',
  0x013b: 'Artist / Author',
  0x8298: 'Copyright',
};

const EXIF_TAGS: Readonly<Record<number, string>> = {
  0x9003: 'DateTimeOriginal',
  0xa430: 'CameraOwnerName',
  0xa431: 'BodySerialNumber',
  0xa434: 'LensModel',
  0xa435: 'LensSerialNumber',
};

const TYPE_SIZES: Readonly<Record<number, number>> = {
  1: 1, // BYTE
  2: 1, // ASCII
  3: 2, // SHORT
  4: 4, // LONG
  5: 8, // RATIONAL
  7: 1, // UNDEFINED
};

function readRational(
  reader: BoundedReader,
  offset: number,
  littleEndian: boolean,
): number | undefined {
  const num = reader.readU32(offset, littleEndian);
  const den = reader.readU32(offset + 4, littleEndian);
  if (num === undefined || den === undefined || den === 0) {
    return undefined;
  }
  return num / den;
}

function readDmsDecimal(
  reader: BoundedReader,
  offset: number,
  littleEndian: boolean,
): number | undefined {
  const deg = readRational(reader, offset, littleEndian);
  const min = readRational(reader, offset + 8, littleEndian);
  const sec = readRational(reader, offset + 16, littleEndian);
  if (deg === undefined || min === undefined || sec === undefined) {
    return undefined;
  }
  return deg + min / 60 + sec / 3600;
}

export function parseTiffExifSegment(
  fullReader: BoundedReader,
  tiffStartOffset: number,
  segmentEndOffset: number,
  compartmentId: string,
): Finding[] {
  const findings: Finding[] = [];
  const tiffSlice = fullReader.slice(tiffStartOffset, segmentEndOffset);
  if (!tiffSlice || tiffSlice.length < 8) {
    return findings;
  }

  const tiff = new BoundedReader(tiffSlice);
  const endianTag = tiff.readLatin1(0, 2);
  if (endianTag !== 'II' && endianTag !== 'MM') {
    return findings;
  }
  const littleEndian = endianTag === 'II';
  if (tiff.readU16(2, littleEndian) !== 0x002a) {
    return findings;
  }

  const ifd0Rel = tiff.readU32(4, littleEndian);
  if (ifd0Rel === undefined) {
    return findings;
  }

  const visitedIfds = new Set<number>();

  const readEntryValueOffset = (entryOff: number, type: number, count: number): number | undefined => {
    const unit = TYPE_SIZES[type] ?? 0;
    if (unit === 0) return undefined;
    const byteCount = unit * count;
    if (byteCount <= 4) {
      return entryOff + 8;
    }
    return tiff.readU32(entryOff + 8, littleEndian);
  };

  const parseGpsIfd = (gpsRel: number): void => {
    if (visitedIfds.has(gpsRel) || gpsRel + 2 > tiff.length) return;
    visitedIfds.add(gpsRel);
    const count = Math.min(64, tiff.readU16(gpsRel, littleEndian) ?? 0);

    let latRef: 'N' | 'S' = 'N';
    let lonRef: 'E' | 'W' = 'E';
    let latAbs: number | undefined;
    let lonAbs: number | undefined;
    let gpsValOffset = tiffStartOffset + gpsRel;

    for (let i = 0; i < count; i++) {
      const entryOff = gpsRel + 2 + i * 12;
      const tag = tiff.readU16(entryOff, littleEndian);
      const type = tiff.readU16(entryOff + 2, littleEndian);
      const valCount = tiff.readU32(entryOff + 4, littleEndian);
      if (tag === undefined || type === undefined || valCount === undefined) break;

      const valOff = readEntryValueOffset(entryOff, type, valCount);
      if (valOff === undefined) continue;

      if (tag === 0x0001) {
        const ch = tiff.readLatin1(valOff, Math.min(tiff.length, valOff + 1)).toUpperCase();
        if (ch === 'S') latRef = 'S';
      } else if (tag === 0x0003) {
        const ch = tiff.readLatin1(valOff, Math.min(tiff.length, valOff + 1)).toUpperCase();
        if (ch === 'W') lonRef = 'W';
      } else if (tag === 0x0002 && type === 5 && valCount >= 3) {
        latAbs = readDmsDecimal(tiff, valOff, littleEndian);
        gpsValOffset = tiffStartOffset + valOff;
      } else if (tag === 0x0004 && type === 5 && valCount >= 3) {
        lonAbs = readDmsDecimal(tiff, valOff, littleEndian);
      }
    }

    if (latAbs !== undefined && lonAbs !== undefined) {
      const latitude = latRef === 'S' ? -latAbs : latAbs;
      const longitude = lonRef === 'W' ? -lonAbs : lonAbs;
      const coordinatesLabel = `${latAbs.toFixed(4)}° ${latRef}, ${lonAbs.toFixed(4)}° ${lonRef}`;
      const range = makeRange(
        gpsValOffset,
        Math.min(segmentEndOffset, gpsValOffset + 48),
      );
      findings.push({
        id: `finding-gps-${gpsValOffset}`,
        severity: 'critical',
        category: 'gps',
        title: 'Hidden EXIF GPS Geolocation Coordinates',
        detail: `Exact capture location embedded in GPS IFD: ${coordinatesLabel} (${latitude.toFixed(5)}, ${longitude.toFixed(5)}).`,
        range,
        hexPreview: fullReader.hexPreview(range.startOffset, 16),
        compartmentId,
        confiscatable: true,
        evidence: {
          kind: 'gps',
          latitude,
          longitude,
          latitudeRef: latRef,
          longitudeRef: lonRef,
          coordinatesLabel,
        },
      });
    }
  };

  const parseIfd = (
    ifdRel: number,
    ifdLabel: 'IFD0' | 'ExifIFD' | 'IFD1',
    tagMap: Readonly<Record<number, string>>,
  ): void => {
    if (visitedIfds.has(ifdRel) || ifdRel + 2 > tiff.length) {
      return;
    }
    visitedIfds.add(ifdRel);

    const entryCount = Math.min(128, tiff.readU16(ifdRel, littleEndian) ?? 0);
    let exifSubIfd: number | undefined;
    let gpsSubIfd: number | undefined;

    for (let i = 0; i < entryCount; i++) {
      const entryOff = ifdRel + 2 + i * 12;
      const tag = tiff.readU16(entryOff, littleEndian);
      const type = tiff.readU16(entryOff + 2, littleEndian);
      const count = tiff.readU32(entryOff + 4, littleEndian);
      if (tag === undefined || type === undefined || count === undefined) break;

      if (ifdLabel === 'IFD0' && tag === 0x8769 && (type === 4 || type === 3)) {
        exifSubIfd =
          type === 3
            ? tiff.readU16(entryOff + 8, littleEndian)
            : tiff.readU32(entryOff + 8, littleEndian);
        continue;
      }
      if (ifdLabel === 'IFD0' && tag === 0x8825 && (type === 4 || type === 3)) {
        gpsSubIfd =
          type === 3
            ? tiff.readU16(entryOff + 8, littleEndian)
            : tiff.readU32(entryOff + 8, littleEndian);
        continue;
      }

      const tagName = tagMap[tag];
      if (tagName !== undefined && type === 2 && count > 0 && count <= 1024) {
        const valOff = readEntryValueOffset(entryOff, type, count);
        if (valOff !== undefined && valOff + count <= tiff.length) {
          const rawStr = tiff.readUtf8(valOff, valOff + count);
          const sanitizedValue = scrubDisplayText(rawStr, 120);
          if (sanitizedValue.length > 0) {
            const absStart = tiffStartOffset + valOff;
            const range = makeRange(absStart, absStart + count);
            const isSerialOrOwner =
              tag === 0xa430 || tag === 0xa431 || tag === 0xa435 || tag === 0x013b;
            findings.push({
              id: `finding-exif-${tag.toString(16)}-${absStart}`,
              severity: isSerialOrOwner ? 'warning' : 'info',
              category: 'metadata',
              title: `EXIF ${tagName} Leak`,
              detail: `${ifdLabel} ${tagName}: "${sanitizedValue}"`,
              range,
              hexPreview: fullReader.hexPreview(absStart, 16),
              compartmentId,
              confiscatable: true,
              evidence: {
                kind: 'exif-tag',
                ifd: ifdLabel,
                tagName,
                sanitizedValue,
              },
            });
          }
        }
      }
    }

    if (exifSubIfd !== undefined) {
      parseIfd(exifSubIfd, 'ExifIFD', EXIF_TAGS);
    }
    if (gpsSubIfd !== undefined) {
      parseGpsIfd(gpsSubIfd);
    }

    const nextIfdPtrOff = ifdRel + 2 + entryCount * 12;
    const nextIfd = tiff.readU32(nextIfdPtrOff, littleEndian);
    if (nextIfd !== undefined && nextIfd > 0 && ifdLabel === 'IFD0') {
      parseIfd(nextIfd, 'IFD1', IFD0_TAGS);
    }
  };

  parseIfd(ifd0Rel, 'IFD0', IFD0_TAGS);

  // Detect embedded JPEG thumbnail (FF D8 ... FF D9) inside APP1 TIFF payload in strict O(N) time
  for (let i = 8; i + 3 < tiffSlice.length; i++) {
    if (tiffSlice[i] === 0xff && tiffSlice[i + 1] === 0xd8) {
      let foundEoi = false;
      for (let j = i + 2; j + 1 < tiffSlice.length; j++) {
        if (tiffSlice[j] === 0xff && tiffSlice[j + 1] === 0xd9) {
          const absStart = tiffStartOffset + i;
          const absEnd = tiffStartOffset + j + 2;
          const range = makeRange(absStart, absEnd);
          findings.push({
            id: `finding-exif-thumb-${absStart}`,
            severity: 'warning',
            category: 'embedded-media',
            title: 'Embedded Uncropped EXIF Preview Thumbnail',
            detail: `Hidden ${range.byteLength}-byte JPEG thumbnail inside APP1 EXIF (can leak cropped-out faces, badges, or documents).`,
            range,
            hexPreview: fullReader.hexPreview(absStart, 16),
            compartmentId,
            confiscatable: true,
            evidence: {
              kind: 'embedded-thumbnail',
              parentSegment: 'APP1 EXIF',
              byteLength: range.byteLength,
            },
          });
          i = j + 1;
          foundEoi = true;
          break;
        }
      }
      if (!foundEoi) {
        break;
      }
    }
  }

  return findings;
}
