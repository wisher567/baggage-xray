import { describe, expect, it } from 'vitest';
import { inspectPeExecutable } from './pe-executable.ts';

describe('inspectPeExecutable forensic detector', () => {
  it('parses MZ + PE section headers and flags suspicious capability strings', () => {
    const buf = new Uint8Array(512);
    const view = new DataView(buf.buffer);
    const enc = new TextEncoder();

    // DOS Header 'MZ' + e_lfanew @ 0x3C pointing to 0x80
    buf[0] = 0x4d;
    buf[1] = 0x5a;
    view.setUint32(0x3c, 0x80, true);

    // PE\0\0 @ 0x80 + COFF header (1 section, optional header size 0)
    buf.set([0x50, 0x45, 0x00, 0x00], 0x80);
    view.setUint16(0x84, 0x8664, true); // x64
    view.setUint16(0x86, 1, true); // NumberOfSections = 1
    view.setUint16(0x94, 0, true); // SizeOfOptionalHeader = 0

    // Section header @ 0x98 (40 bytes): '.text\0\0\0'
    buf.set(enc.encode('.text'), 0x98);
    view.setUint32(0x98 + 8, 128, true); // VirtualSize
    view.setUint32(0x98 + 16, 128, true); // SizeOfRawData
    view.setUint32(0x98 + 20, 256, true); // PointerToRawData

    // Suspicious strings inside section @ 256
    buf.set(enc.encode('powershell.exe -enc CreateRemoteThread http://c2.evil.invalid'), 260);

    const result = inspectPeExecutable(buf);
    expect(result.findings.some((f) => f.category === 'executable')).toBe(true);
    expect(result.compartments.some((c) => c.label.includes('.text'))).toBe(true);
  });

  it('handles non-MZ buffers, bare DOS MZ stubs, and high-entropy packed PE sections', () => {
    expect(inspectPeExecutable(new Uint8Array([0x00, 0x00])).compartments).toHaveLength(0);

    // Bare DOS MZ stub without PE\0\0
    const dosOnly = new Uint8Array(64);
    dosOnly[0] = 0x4d;
    dosOnly[1] = 0x5a;
    expect(inspectPeExecutable(dosOnly).findings[0]?.detail).toContain('DOS MZ');

    // High-entropy packed section (0..255 uniform bytes -> entropy 8.0)
    const packed = new Uint8Array(512);
    const view = new DataView(packed.buffer);
    packed[0] = 0x4d;
    packed[1] = 0x5a;
    view.setUint32(0x3c, 0x40, true);
    packed.set([0x50, 0x45, 0x00, 0x00], 0x40);
    view.setUint16(0x46, 1, true);
    view.setUint16(0x54, 0, true);
    packed.set(new TextEncoder().encode('UPX1'), 0x58);
    view.setUint32(0x58 + 16, 256, true);
    view.setUint32(0x58 + 20, 256, true);
    for (let i = 0; i < 256; i++) {
      packed[256 + i] = i;
    }
    const packedRes = inspectPeExecutable(packed);
    expect(packedRes.findings.some((f) => f.category === 'high-entropy')).toBe(true);
  });
});
