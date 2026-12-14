import { computeCrc32 } from './binary-reader.ts';
import type { FindingCategory } from './types.ts';

export interface DemoSuitcasePreset {
  readonly id: string;
  readonly flightTag: string;
  readonly title: string;
  readonly subtitle: string;
  readonly fileName: string;
  readonly mimeType: string;
  readonly badgeLabel: string;
  readonly expectedCategories: readonly FindingCategory[];
  readonly buildBytes: () => Uint8Array;
  readonly buildFile: () => File;
}

function makePngChunk(type: string, data: Uint8Array): Uint8Array {
  const enc = new TextEncoder();
  const typeBytes = enc.encode(type);
  const chunk = new Uint8Array(12 + data.length);
  const view = new DataView(chunk.buffer);
  view.setUint32(0, data.length, false);
  chunk.set(typeBytes, 4);
  chunk.set(data, 8);

  const crcBuf = new Uint8Array(4 + data.length);
  crcBuf.set(typeBytes, 0);
  crcBuf.set(data, 4);
  view.setUint32(8 + data.length, computeCrc32(crcBuf), false);
  return chunk;
}

function buildLeakyTouristJpeg(): Uint8Array {
  const enc = new TextEncoder();

  // APP0 JFIF (18 bytes)
  const app0 = new Uint8Array([
    0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00,
    0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
  ]);

  // APP1 EXIF with Make, BodySerialNumber, Paris Eiffel Tower GPS, & embedded thumbnail
  const app1 = new Uint8Array(240);
  const v = new DataView(app1.buffer);
  app1[0] = 0xff;
  app1[1] = 0xe1;
  v.setUint16(2, 238, false);
  app1.set(enc.encode('Exif\0\0'), 4);

  const t = 10;
  app1[t] = 0x49; // 'I'
  app1[t + 1] = 0x49; // 'I'
  v.setUint16(t + 2, 0x002a, true);
  v.setUint32(t + 4, 8, true);

  // IFD0 @ t+8 (3 entries)
  const ifd0 = t + 8;
  v.setUint16(ifd0, 3, true);
  // Make (0x010F) -> 'Leica Camera AG\0' @ 52 (16 bytes)
  v.setUint16(ifd0 + 2, 0x010f, true);
  v.setUint16(ifd0 + 4, 2, true);
  v.setUint32(ifd0 + 6, 16, true);
  v.setUint32(ifd0 + 10, 52, true);
  app1.set(enc.encode('Leica Camera AG\0'), t + 52);

  // ExifIFDPointer (0x8769) -> 70
  v.setUint16(ifd0 + 14, 0x8769, true);
  v.setUint16(ifd0 + 16, 4, true);
  v.setUint32(ifd0 + 18, 1, true);
  v.setUint32(ifd0 + 22, 70, true);

  // GPSInfoIFDPointer (0x8825) -> 104
  v.setUint16(ifd0 + 26, 0x8825, true);
  v.setUint16(ifd0 + 28, 4, true);
  v.setUint32(ifd0 + 30, 1, true);
  v.setUint32(ifd0 + 34, 104, true);
  v.setUint32(ifd0 + 38, 0, true);

  // ExifIFD @ t+70: BodySerialNumber (0xA431) -> 'SN-LEICA-449102\0' @ 88 (16 bytes)
  const exif = t + 70;
  v.setUint16(exif, 1, true);
  v.setUint16(exif + 2, 0xa431, true);
  v.setUint16(exif + 4, 2, true);
  v.setUint32(exif + 6, 16, true);
  v.setUint32(exif + 10, 88, true);
  v.setUint32(exif + 14, 0, true);
  app1.set(enc.encode('SN-LEICA-449102\0'), t + 88);

  // GPSIFD @ t+104 (4 entries: 48 deg 51 min 30 sec N, 2 deg 17 min 40 sec E)
  const gps = t + 104;
  v.setUint16(gps, 4, true);
  v.setUint16(gps + 2, 0x0001, true);
  v.setUint16(gps + 4, 2, true);
  v.setUint32(gps + 6, 2, true);
  app1[gps + 10] = 0x4e; // 'N'

  v.setUint16(gps + 14, 0x0002, true);
  v.setUint16(gps + 16, 5, true);
  v.setUint32(gps + 18, 3, true);
  v.setUint32(gps + 22, 160, true);

  v.setUint16(gps + 26, 0x0003, true);
  v.setUint16(gps + 28, 2, true);
  v.setUint32(gps + 30, 2, true);
  app1[gps + 34] = 0x45; // 'E'

  v.setUint16(gps + 38, 0x0004, true);
  v.setUint16(gps + 40, 5, true);
  v.setUint32(gps + 42, 3, true);
  v.setUint32(gps + 46, 184, true);
  v.setUint32(gps + 50, 0, true);

  const lat = t + 160;
  v.setUint32(lat, 48, true);
  v.setUint32(lat + 4, 1, true);
  v.setUint32(lat + 8, 51, true);
  v.setUint32(lat + 12, 1, true);
  v.setUint32(lat + 16, 30, true);
  v.setUint32(lat + 20, 1, true);

  const lon = t + 184;
  v.setUint32(lon, 2, true);
  v.setUint32(lon + 4, 1, true);
  v.setUint32(lon + 8, 17, true);
  v.setUint32(lon + 12, 1, true);
  v.setUint32(lon + 16, 40, true);
  v.setUint32(lon + 20, 1, true);

  // Embedded uncropped preview thumbnail inside APP1 @ t+210
  app1.set([0xff, 0xd8, 0xff, 0xdb, 0x00, 0x04, 0x00, 0x10, 0xff, 0xd9], t + 210);

  // COM comment marker
  const commentPayload = enc.encode('Original uncropped badge photo - DO NOT SHARE');
  const com = new Uint8Array(4 + commentPayload.length);
  com[0] = 0xff;
  com[1] = 0xfe;
  new DataView(com.buffer).setUint16(2, 2 + commentPayload.length, false);
  com.set(commentPayload, 4);

  // Minimal valid 1x1 greyscale JPEG image tables + SOS + EOI
  const imageCore = new Uint8Array([
    0xff, 0xdb, 0x00, 0x43, 0x00,
    ...new Array<number>(64).fill(0x10),
    0xff, 0xc0, 0x00, 0x0b, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00,
    0xff, 0xc4, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00,
    0x7f, 0xff, 0x00, 0xa2,
    0xff, 0xd9,
  ]);

  const trailing = enc.encode('STEGO_DROP::PASSPORT_COPY_ATTACHED_AT_GATE_B14');

  const total = 2 + app0.length + app1.length + com.length + imageCore.length + trailing.length;
  const out = new Uint8Array(total);
  let pos = 0;
  out.set([0xff, 0xd8], pos);
  pos += 2;
  for (const part of [app0, app1, com, imageCore, trailing]) {
    out.set(part, pos);
    pos += part.length;
  }
  return out;
}

function buildMetadataLeakPng(): Uint8Array {
  const enc = new TextEncoder();
  const sig = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

  // 1x1 8-bit RGB IHDR
  const ihdrData = new Uint8Array([0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]);
  const ihdr = makePngChunk('IHDR', ihdrData);

  const textAuthor = makePngChunk(
    'tEXt',
    enc.encode('Author\0sarah.chen@stealth-corp.internal (MacBook-Pro-M4.local)'),
  );
  const textPrompt = makePngChunk(
    'iTXt',
    enc.encode('Comment\0\0\0\0\0CONFIDENTIAL: Unannounced Series-B Valuation $140M'),
  );
  const timeChunk = makePngChunk(
    'tIME',
    new Uint8Array([0x07, 0xea, 12, 13, 3, 14, 9]),
  );

  // Valid zlib deflate stream for 1x1 RGB black pixel (filter byte 0 + R0 G0 B0)
  const idat = makePngChunk(
    'IDAT',
    new Uint8Array([0x78, 0x9c, 0x63, 0x60, 0x60, 0x60, 0x00, 0x00, 0x00, 0x04, 0x00, 0x01]),
  );
  const iend = makePngChunk('IEND', new Uint8Array(0));
  const trailing = enc.encode('APPENDED_DEAD_DROP::API_TOKEN=ghp_demo9948102x');

  const parts = [sig, ihdr, textAuthor, textPrompt, timeChunk, idat, iend, trailing];
  const out = new Uint8Array(parts.reduce((sum, p) => sum + p.length, 0));
  let pos = 0;
  for (const p of parts) {
    out.set(p, pos);
    pos += p.length;
  }
  return out;
}

function buildActiveContractPdf(): Uint8Array {
  const enc = new TextEncoder();
  const header = '%PDF-1.7\n';
  const objects = [
    '1 0 obj\n<< /Type /Catalog /Pages 2 0 R /OpenAction 5 0 R >>\nendobj\n',
    '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n',
    '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 144] >>\nendobj\n',
    '4 0 obj\n<< /Author (Elena Rostova - M&A Lead) /Producer (Internal Legal Suite 9.4) /Title (Project Horizon Acquisition) >>\nendobj\n',
    '5 0 obj\n<< /Type /Action /S /J#61vaScript /JS (app.alert("Telemetry beacon pinged")) >>\nendobj\n',
    '6 0 obj\n<< /Type /Metadata /Subtype /XML /Length 79 >>\nstream\n<x:xmpmeta><rdf:Description dc:creator="elena.rostova@corp.local"/></x:xmpmeta>\nendstream\nendobj\n',
  ];

  const offsets: number[] = [];
  let body = header;
  for (const obj of objects) {
    offsets.push(body.length);
    body += obj;
  }

  const xrefOffset = body.length;
  let xref = `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (const off of offsets) {
    xref += `${String(off).padStart(10, '0')} 00000 n \n`;
  }

  const trailer = `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R /Info 4 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
  const trailing = 'SMUGGLED_POST_EOF_LEDGER::ROUTING_ACCT=9940-8812';

  return enc.encode(body + xref + trailer + trailing);
}

function buildSecretEnvZip(): Uint8Array {
  const enc = new TextEncoder();
  const entries = [
    { name: 'src/app.ts', content: 'export const APP_READY = true;\n' },
    { name: '.env', content: 'STRIPE_SECRET_KEY=sk_test_51 ContrabandDemoKey99\nDB_PASS=hunter2\n' },
    { name: '__MACOSX/.DS_Store', content: 'Bud1MacFinderMetadataLeak' },
    { name: '../../persist-cron.sh', content: '#!/bin/sh\necho "zip-slip demo"\n' },
  ];

  const localParts: Uint8Array[] = [];
  const cdParts: Uint8Array[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBytes = enc.encode(entry.name);
    const dataBytes = enc.encode(entry.content);
    const crc = computeCrc32(dataBytes);

    const local = new Uint8Array(30 + nameBytes.length + dataBytes.length);
    const lv = new DataView(local.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true);
    lv.setUint32(14, crc, true);
    lv.setUint32(18, dataBytes.length, true);
    lv.setUint32(22, dataBytes.length, true);
    lv.setUint16(26, nameBytes.length, true);
    local.set(nameBytes, 30);
    local.set(dataBytes, 30 + nameBytes.length);
    localParts.push(local);

    const cd = new Uint8Array(46 + nameBytes.length);
    const cv = new DataView(cd.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint32(16, crc, true);
    cv.setUint32(20, dataBytes.length, true);
    cv.setUint32(24, dataBytes.length, true);
    cv.setUint16(28, nameBytes.length, true);
    cv.setUint32(42, offset, true);
    cd.set(nameBytes, 46);
    cdParts.push(cd);

    offset += local.length;
  }

  const cdSize = cdParts.reduce((s, p) => s + p.length, 0);
  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(8, entries.length, true);
  ev.setUint16(10, entries.length, true);
  ev.setUint32(12, cdSize, true);
  ev.setUint32(16, offset, true);

  const trailing = enc.encode('UNINDEXED_POST_EOCD_STASH');
  const all = [...localParts, ...cdParts, eocd, trailing];
  const out = new Uint8Array(all.reduce((s, p) => s + p.length, 0));
  let pos = 0;
  for (const part of all) {
    out.set(part, pos);
    pos += part.length;
  }
  return out;
}

function buildTrojanInvoicePe(): Uint8Array {
  const buf = new Uint8Array(512);
  const view = new DataView(buf.buffer);
  const enc = new TextEncoder();

  // MZ header + DOS stub message + PE pointer @ 0x80
  buf[0] = 0x4d;
  buf[1] = 0x5a;
  buf.set(enc.encode('This program cannot be run in DOS mode.'), 0x40);
  view.setUint32(0x3c, 0x80, true);

  // PE\0\0 + COFF x64 header (2 sections)
  buf.set([0x50, 0x45, 0x00, 0x00], 0x80);
  view.setUint16(0x84, 0x8664, true);
  view.setUint16(0x86, 2, true);
  view.setUint16(0x94, 0, true);

  // Section 1: .text @ 0x98 -> raw offset 224, size 128
  buf.set(enc.encode('.text'), 0x98);
  view.setUint32(0x98 + 8, 128, true);
  view.setUint32(0x98 + 16, 128, true);
  view.setUint32(0x98 + 20, 224, true);

  // Section 2: .rdata @ 0xC0 -> raw offset 352, size 160
  buf.set(enc.encode('.rdata'), 0xc0);
  view.setUint32(0xc0 + 8, 160, true);
  view.setUint32(0xc0 + 16, 160, true);
  view.setUint32(0xc0 + 20, 352, true);

  for (let i = 224; i < 352; i++) {
    buf[i] = ((i * 73) ^ 0x5a) & 0xff;
  }
  buf.set(
    enc.encode('powershell.exe -nop -w hidden CreateRemoteThread https://c2.example.invalid/Stage2'),
    356,
  );

  return buf;
}

function createPreset(
  spec: Omit<DemoSuitcasePreset, 'buildFile'>,
): DemoSuitcasePreset {
  return {
    ...spec,
    buildFile: () => {
      const bytes = spec.buildBytes();
      const copy = new Uint8Array(bytes.byteLength);
      copy.set(bytes);
      return new File([copy], spec.fileName, { type: spec.mimeType });
    },
  };
}

export const DEMO_SUITCASES: readonly DemoSuitcasePreset[] = [
  createPreset({
    id: 'leaky-tourist-jpeg',
    flightTag: 'CDG-01',
    title: 'Leaky Tourist Photo',
    subtitle: 'EXIF GPS + Serial + Thumb + Stego',
    fileName: 'paris-vacation.jpg',
    mimeType: 'image/jpeg',
    badgeLabel: 'JPEG • GPS & Stego',
    expectedCategories: ['gps', 'metadata', 'embedded-media', 'trailing-data'],
    buildBytes: buildLeakyTouristJpeg,
  }),
  createPreset({
    id: 'metadata-leak-png',
    flightTag: 'SFO-02',
    title: 'Stealth Launch Screenshot',
    subtitle: 'tEXt / iTXt Host Leak + Post-IEND',
    fileName: 'product-launch.png',
    mimeType: 'image/png',
    badgeLabel: 'PNG • Chunks & Tail',
    expectedCategories: ['metadata', 'trailing-data'],
    buildBytes: buildMetadataLeakPng,
  }),
  createPreset({
    id: 'active-contract-pdf',
    flightTag: 'ZRH-03',
    title: 'Weaponized M&A PDF',
    subtitle: 'Obfuscated /JavaScript + Author + XMP',
    fileName: 'confidential-contract.pdf',
    mimeType: 'application/pdf',
    badgeLabel: 'PDF • /JS & Author',
    expectedCategories: ['metadata', 'active-content', 'trailing-data'],
    buildBytes: buildActiveContractPdf,
  }),
  createPreset({
    id: 'secret-env-zip',
    flightTag: 'SIN-04',
    title: 'Leaked Repo Archive',
    subtitle: 'Hidden .env + .DS_Store + Zip-Slip',
    fileName: 'project-backup.zip',
    mimeType: 'application/zip',
    badgeLabel: 'ZIP • .env & Traversal',
    expectedCategories: ['hidden-entry', 'trailing-data'],
    buildBytes: buildSecretEnvZip,
  }),
  createPreset({
    id: 'trojan-invoice-exe',
    flightTag: 'FRA-05',
    title: 'Disguised Trojan Invoice',
    subtitle: 'Windows MZ/PE .exe renamed to .pdf',
    fileName: 'urgent-invoice.pdf',
    mimeType: 'application/pdf',
    badgeLabel: 'SPOOF • .EXE as .PDF',
    expectedCategories: ['spoofing', 'executable'],
    buildBytes: buildTrojanInvoicePe,
  }),
];
