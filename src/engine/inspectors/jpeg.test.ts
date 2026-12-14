import { describe, expect, it } from 'vitest';
import { inspectJpeg } from './jpeg.ts';

function buildMinimalExifApp1(options?: { circularIfd?: boolean }): Uint8Array {
  // Build APP1 Exif\0\0 + little-endian TIFF ('II', 0x002A, IFD0 @ offset 8)
  const buf = new Uint8Array(244);
  const view = new DataView(buf.buffer);
  const enc = new TextEncoder();

  // APP1 marker FF E1 + length (242)
  buf[0] = 0xff;
  buf[1] = 0xe1;
  view.setUint16(2, 242, false);
  buf.set(enc.encode('Exif\0\0'), 4);

  const tiffBase = 10;
  buf[tiffBase] = 0x49; // 'I'
  buf[tiffBase + 1] = 0x49; // 'I'
  view.setUint16(tiffBase + 2, 0x002a, true);
  view.setUint32(tiffBase + 4, 8, true); // IFD0 offset = 8

  // IFD0 @ tiffBase + 8: 3 entries (Make=0x010F, ExifIFD=0x8769, GPSIFD=0x8825)
  const ifd0 = tiffBase + 8;
  view.setUint16(ifd0, 3, true);

  // Entry 0: Make (0x010F), ASCII (2), count 6, value offset 60
  view.setUint16(ifd0 + 2, 0x010f, true);
  view.setUint16(ifd0 + 4, 2, true);
  view.setUint32(ifd0 + 6, 6, true);
  view.setUint32(ifd0 + 10, 60, true);
  buf.set(enc.encode('Canon\0'), tiffBase + 60);

  // Entry 1: ExifIFDPointer (0x8769), LONG (4), count 1, value = 70
  view.setUint16(ifd0 + 14, 0x8769, true);
  view.setUint16(ifd0 + 16, 4, true);
  view.setUint32(ifd0 + 18, 1, true);
  view.setUint32(ifd0 + 22, 70, true);

  // Entry 2: GPSInfoIFDPointer (0x8825), LONG (4), count 1, value = 100
  view.setUint16(ifd0 + 26, 0x8825, true);
  view.setUint16(ifd0 + 28, 4, true);
  view.setUint32(ifd0 + 30, 1, true);
  view.setUint32(ifd0 + 34, 100, true);

  // nextIFD pointer: either circular back to 8, or IFD1 @ 208 for embedded thumbnail
  view.setUint32(ifd0 + 38, options?.circularIfd ? 8 : 208, true);

  // ExifIFD @ tiffBase + 70: 1 entry BodySerialNumber (0xA431), ASCII, count 9, offset 88
  const exifIfd = tiffBase + 70;
  view.setUint16(exifIfd, 1, true);
  view.setUint16(exifIfd + 2, 0xa431, true);
  view.setUint16(exifIfd + 4, 2, true);
  view.setUint32(exifIfd + 6, 9, true);
  view.setUint32(exifIfd + 10, 88, true);
  view.setUint32(exifIfd + 14, 0, true);
  buf.set(enc.encode('SN998877\0'), tiffBase + 88);

  // GPSIFD @ tiffBase + 100..154: 4 entries (LatRef=1, Lat=2, LonRef=3, Lon=4)
  const gpsIfd = tiffBase + 100;
  view.setUint16(gpsIfd, 4, true);
  view.setUint16(gpsIfd + 2, 0x0001, true);
  view.setUint16(gpsIfd + 4, 2, true);
  view.setUint32(gpsIfd + 6, 2, true);
  buf[gpsIfd + 10] = 0x4e; // 'N'

  view.setUint16(gpsIfd + 14, 0x0002, true);
  view.setUint16(gpsIfd + 16, 5, true);
  view.setUint32(gpsIfd + 18, 3, true);
  view.setUint32(gpsIfd + 22, 156, true);

  view.setUint16(gpsIfd + 26, 0x0003, true);
  view.setUint16(gpsIfd + 28, 2, true);
  view.setUint32(gpsIfd + 30, 2, true);
  buf[gpsIfd + 34] = 0x45; // 'E'

  view.setUint16(gpsIfd + 38, 0x0004, true);
  view.setUint16(gpsIfd + 40, 5, true);
  view.setUint32(gpsIfd + 42, 3, true);
  view.setUint32(gpsIfd + 46, 180, true);
  view.setUint32(gpsIfd + 50, 0, true);

  const latOff = tiffBase + 156;
  view.setUint32(latOff, 48, true);
  view.setUint32(latOff + 4, 1, true);
  view.setUint32(latOff + 8, 51, true);
  view.setUint32(latOff + 12, 1, true);
  view.setUint32(latOff + 16, 30, true);
  view.setUint32(latOff + 20, 1, true);

  const lonOff = tiffBase + 180;
  view.setUint32(lonOff, 2, true);
  view.setUint32(lonOff + 4, 1, true);
  view.setUint32(lonOff + 8, 17, true);
  view.setUint32(lonOff + 12, 1, true);
  view.setUint32(lonOff + 16, 40, true);
  view.setUint32(lonOff + 20, 1, true);

  if (!options?.circularIfd) {
    const ifd1 = tiffBase + 208;
    view.setUint16(ifd1, 0, true);
    view.setUint32(ifd1 + 2, 0, true);
    buf.set([0xff, 0xd8, 0xaa, 0xff, 0xd9], tiffBase + 220);
  }

  return buf;
}

describe('inspectJpeg forensic detector', () => {
  it('extracts EXIF GPS coordinates, camera serials, embedded thumbnail, COM, and post-EOI trailing bytes without getting fooled by inner FF D9', () => {
    const app1 = buildMinimalExifApp1();
    const com = new Uint8Array([0xff, 0xfe, 0x00, 0x08, 0x73, 0x65, 0x63, 0x72, 0x65, 0x74]);
    // SOS header (FF DA, len 8, dummy 6 bytes) + entropy data containing stuffed FF 00 + outer EOI FF D9 + trailing secret
    const sosAndScan = new Uint8Array([
      0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00,
      0x12, 0xff, 0x00, 0x34, 0xff, 0xd0, 0x56,
      0xff, 0xd9,
    ]);
    const trailing = new TextEncoder().encode('HIDDEN_STEGO_DROP');

    const jpeg = new Uint8Array(2 + app1.length + com.length + sosAndScan.length + trailing.length);
    let cursor = 0;
    jpeg.set([0xff, 0xd8], cursor);
    cursor += 2;
    jpeg.set(app1, cursor);
    cursor += app1.length;
    jpeg.set(com, cursor);
    cursor += com.length;
    jpeg.set(sosAndScan, cursor);
    cursor += sosAndScan.length;
    jpeg.set(trailing, cursor);

    const result = inspectJpeg(jpeg);

    const gpsFinding = result.findings.find((f) => f.category === 'gps');
    expect(gpsFinding).toBeDefined();
    expect(gpsFinding?.severity).toBe('critical');
    if (gpsFinding?.evidence.kind === 'gps') {
      expect(gpsFinding.evidence.latitude).toBeCloseTo(48.8583, 3);
      expect(gpsFinding.evidence.longitude).toBeCloseTo(2.2944, 3);
    }

    expect(result.findings.some((f) => f.detail.includes('SN998877'))).toBe(true);
    expect(result.findings.some((f) => f.category === 'embedded-media')).toBe(true);
    expect(result.findings.some((f) => f.detail.includes('secret'))).toBe(true);

    const trailingFinding = result.findings.find((f) => f.category === 'trailing-data');
    expect(trailingFinding).toBeDefined();
    expect(trailingFinding?.range.byteLength).toBe(trailing.length);
  });

  it('breaks cyclic IFD pointers safely without infinite loops', () => {
    const app1 = buildMinimalExifApp1({ circularIfd: true });
    const jpeg = new Uint8Array(2 + app1.length + 2);
    jpeg.set([0xff, 0xd8], 0);
    jpeg.set(app1, 2);
    jpeg.set([0xff, 0xd9], 2 + app1.length);

    const result = inspectJpeg(jpeg);
    expect(result.findings.length).toBeGreaterThan(0);
  });

  it('detects non-Exif APP1 XMP packets, APP2 vendor segments, JFIF/DQT/DHT/SOF markers, and handles non-JPEG bytes', () => {
    expect(inspectJpeg(new Uint8Array([0x00, 0x11])).compartments).toHaveLength(0);

    const enc = new TextEncoder();
    const xmpPayload = enc.encode('http://ns.adobe.com/xap/1.0/\0<x:xmpmeta>creator</x:xmpmeta>');
    const app1Xmp = new Uint8Array(4 + xmpPayload.length);
    app1Xmp[0] = 0xff;
    app1Xmp[1] = 0xe1;
    new DataView(app1Xmp.buffer).setUint16(2, 2 + xmpPayload.length, false);
    app1Xmp.set(xmpPayload, 4);

    const app2 = new Uint8Array([0xff, 0xe2, 0x00, 0x06, 0x49, 0x43, 0x43, 0x00]);
    const markers = new Uint8Array([
      0xff, 0xd8,
      0xff, 0xff, 0xe0, 0x00, 0x04, 0x00, 0x00, // fill 0xFF + APP0
      ...app1Xmp,
      ...app2,
      0xff, 0xdb, 0x00, 0x04, 0x00, 0x10, // DQT
      0xff, 0xc4, 0x00, 0x04, 0x00, 0x00, // DHT
      0xff, 0xc0, 0x00, 0x04, 0x08, 0x00, // SOF0
      0xff, 0xd0, // standalone RST0
      0xff, 0xd9,
    ]);

    const res = inspectJpeg(markers);
    expect(res.findings.some((f) => f.title.includes('XMP'))).toBe(true);
    expect(res.findings.some((f) => f.title.includes('APP2'))).toBe(true);
    expect(res.compartments.some((c) => c.label.includes('DQT'))).toBe(true);
    expect(res.compartments.some((c) => c.label.includes('DHT'))).toBe(true);
    expect(res.compartments.some((c) => c.label.includes('SOF'))).toBe(true);
  });

  it('parses big-endian Motorola (MM) EXIF with Southern/Western GPS coordinates', () => {
    const app1 = new Uint8Array(180);
    const view = new DataView(app1.buffer);
    const enc = new TextEncoder();
    app1[0] = 0xff;
    app1[1] = 0xe1;
    view.setUint16(2, 178, false);
    app1.set(enc.encode('Exif\0\0'), 4);

    const t = 10;
    app1[t] = 0x4d; // 'M'
    app1[t + 1] = 0x4d; // 'M'
    view.setUint16(t + 2, 0x002a, false);
    view.setUint32(t + 4, 8, false);

    // IFD0 @ t+8: 1 entry GPSIFD (0x8825) -> 26
    view.setUint16(t + 8, 1, false);
    view.setUint16(t + 10, 0x8825, false);
    view.setUint16(t + 12, 4, false);
    view.setUint32(t + 14, 1, false);
    view.setUint32(t + 18, 26, false);
    view.setUint32(t + 22, 0, false);

    // GPSIFD @ t+26: 4 entries ('S', Lat @ 84, 'W', Lon @ 108)
    const g = t + 26;
    view.setUint16(g, 4, false);
    view.setUint16(g + 2, 0x0001, false);
    view.setUint16(g + 4, 2, false);
    view.setUint32(g + 6, 2, false);
    app1[g + 10] = 0x53; // 'S'

    view.setUint16(g + 14, 0x0002, false);
    view.setUint16(g + 16, 5, false);
    view.setUint32(g + 18, 3, false);
    view.setUint32(g + 22, 84, false);

    view.setUint16(g + 26, 0x0003, false);
    view.setUint16(g + 28, 2, false);
    view.setUint32(g + 30, 2, false);
    app1[g + 34] = 0x57; // 'W'

    view.setUint16(g + 38, 0x0004, false);
    view.setUint16(g + 40, 5, false);
    view.setUint32(g + 42, 3, false);
    view.setUint32(g + 46, 108, false);
    view.setUint32(g + 50, 0, false);

    for (const base of [t + 84, t + 108]) {
      view.setUint32(base, 33, false);
      view.setUint32(base + 4, 1, false);
      view.setUint32(base + 8, 52, false);
      view.setUint32(base + 12, 1, false);
      view.setUint32(base + 16, 0, false);
      view.setUint32(base + 20, 1, false);
    }

    const jpeg = new Uint8Array(2 + app1.length + 2);
    jpeg.set([0xff, 0xd8], 0);
    jpeg.set(app1, 2);
    jpeg.set([0xff, 0xd9], 2 + app1.length);

    const res = inspectJpeg(jpeg);
    const gps = res.findings.find((f) => f.category === 'gps');
    expect(gps?.evidence.kind === 'gps' && gps.evidence.latitude).toBeLessThan(0);
    expect(gps?.evidence.kind === 'gps' && gps.evidence.longitude).toBeLessThan(0);

    // Flags truncated segments, stray inter-marker bytes, missing EOI, and fallback APP1 Exif blocks
    const truncatedSeg = new Uint8Array([0xff, 0xd8, 0xff, 0xe1, 0xff, 0xff, 0x00]);
    expect(
      inspectJpeg(truncatedSeg).findings.some((f) => f.category === 'integrity'),
    ).toBe(true);

    const strayBytesJpeg = new Uint8Array([0xff, 0xd8, 0x41, 0x42, 0xff, 0xd9]);
    expect(
      inspectJpeg(strayBytesJpeg).findings.some((f) => f.category === 'integrity'),
    ).toBe(true);

    const missingEoiJpeg = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x04, 0x00, 0x00]);
    expect(
      inspectJpeg(missingEoiJpeg).findings.some((f) => f.category === 'integrity'),
    ).toBe(true);

    const unmappedExif = new Uint8Array([
      0xff, 0xd8,
      0xff, 0xe1, 0x00, 0x10, 0x45, 0x78, 0x69, 0x66, 0x00, 0x00,
      0x49, 0x49, 0x2a, 0x00, 0x00, 0x00,
      0xff, 0xd9,
    ]);
    expect(
      inspectJpeg(unmappedExif).findings.some((f) => f.category === 'metadata' && f.confiscatable),
    ).toBe(true);
  });
});
