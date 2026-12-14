import { describe, expect, it } from 'vitest';
import { buildTestZip } from '../../test/zip-fixture.ts';
import { inspectZip } from './zip.ts';

describe('inspectZip forensic detector', () => {
  it('flags hidden .env / .DS_Store files, Zip-Slip traversal, nested executables, and post-EOCD trailing bytes without decompressing', () => {
    const zipBytes = buildTestZip(
      [
        { name: 'readme.txt', content: 'hello world' },
        { name: '.env', content: 'AWS_SECRET_KEY=AKIA999' },
        { name: '__MACOSX/.DS_Store', content: 'macjunk' },
        { name: '../../evil.sh', content: 'rm -rf /' },
        { name: 'payload/dropper.exe', content: 'MZ...' },
      ],
      'TRAILING_ZIP_PAYLOAD',
    );

    const result = inspectZip(zipBytes);

    expect(result.findings.some((f) => f.detail.includes('.env'))).toBe(true);
    expect(result.findings.some((f) => f.detail.includes('.DS_Store'))).toBe(true);
    expect(result.findings.some((f) => f.detail.includes('../../evil.sh'))).toBe(true);
    expect(result.findings.some((f) => f.detail.includes('dropper.exe'))).toBe(true);
    expect(result.findings.some((f) => f.category === 'trailing-data')).toBe(true);
  });

  it('handles non-ZIP buffers, clean archives without trailing bytes, and corrupted CD signatures gracefully', () => {
    expect(inspectZip(new Uint8Array([1, 2, 3, 4])).compartments).toHaveLength(0);

    // Truncated ZIP header missing EOCD raises an integrity warning
    const truncatedZip = new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00]);
    expect(
      inspectZip(truncatedZip).findings.some((f) => f.category === 'integrity'),
    ).toBe(true);

    // Windows drive-letter, RTLO bidi override, & zero-width-padded executable inside ZIP are caught
    const sneakyZip = buildTestZip([
      { name: 'C:\\Windows\\System32\\calc.exe\u200B', content: 'MZ' },
      { name: 'docs/report_\u202Efdp.exe', content: 'MZ' },
    ]);
    const sneakyFindings = inspectZip(sneakyZip).findings;
    expect(sneakyFindings.length).toBeGreaterThanOrEqual(2);
    expect(sneakyFindings.some((f) => f.detail.includes('bidi-spoof'))).toBe(true);

    // EOCD fallback when cdSize metadata is non-standard
    const nonStandardEocd = buildTestZip([{ name: 'notes.txt', content: 'hi' }]);
    const nsView = new DataView(nonStandardEocd.buffer);
    nsView.setUint32(nonStandardEocd.length - 22 + 12, 999, true);
    expect(inspectZip(nonStandardEocd).compartments.length).toBeGreaterThan(0);

    const cleanZip = buildTestZip([{ name: 'docs/guide.md', content: '# Clean' }]);
    const cleanRes = inspectZip(cleanZip);
    expect(cleanRes.findings).toHaveLength(0);

    // Corrupt Central Directory magic while keeping EOCD raises an integrity warning (never silent!)
    const corrupted = cleanZip.slice();
    const view = new DataView(corrupted.buffer);
    const eocdOff = corrupted.length - 22;
    const cdOff = view.getUint32(eocdOff + 16, true);
    corrupted[cdOff] = 0x00;
    expect(
      inspectZip(corrupted).findings.some((f) => f.category === 'integrity'),
    ).toBe(true);

    // Defeats EOCD hijack where a fake 22-byte empty EOCD is appended after a real contraband ZIP
    const realContrabandZip = buildTestZip([{ name: '.env', content: 'SECRET=1' }]);
    const fakeTrailingEocd = new Uint8Array(22);
    const fv = new DataView(fakeTrailingEocd.buffer);
    fv.setUint32(0, 0x06054b50, true);
    fv.setUint32(12, 0, true); // cdSize = 0
    fv.setUint32(16, realContrabandZip.length, true); // fakePos + 0 === fakePos
    const hijackedZip = new Uint8Array(realContrabandZip.length + 22);
    hijackedZip.set(realContrabandZip, 0);
    hijackedZip.set(fakeTrailingEocd, realContrabandZip.length);
    const hijackRes = inspectZip(hijackedZip);
    expect(hijackRes.findings.some((f) => f.detail.includes('.env'))).toBe(true);
    expect(hijackRes.findings.some((f) => f.category === 'trailing-data')).toBe(true);

    // Detects Central Directory vs Local File Header filename spoofing
    const spoofedHeaderZip = buildTestZip([{ name: 'safe-note.txt', content: 'MZpayload' }]);
    spoofedHeaderZip.set(new TextEncoder().encode('evil-drop.exe'), 30); // mutate LFH name only
    const spoofHeaderRes = inspectZip(spoofedHeaderZip);
    expect(spoofHeaderRes.findings.some((f) => f.category === 'spoofing')).toBe(true);
    expect(spoofHeaderRes.findings.some((f) => f.category === 'executable')).toBe(true);

    // Detects unindexed hidden gap bytes inserted between local entries and Central Directory
    const baseZip = buildTestZip([{ name: 'doc.txt', content: 'abc' }]);
    const baseView = new DataView(baseZip.buffer);
    const baseEocd = baseZip.length - 22;
    const origCdOff = baseView.getUint32(baseEocd + 16, true);
    const origCdSize = baseView.getUint32(baseEocd + 12, true);
    const gapBytes = new TextEncoder().encode('SMUGGLED_UNINDEXED_GAP');
    const gappedZip = new Uint8Array(baseZip.length + gapBytes.length);
    gappedZip.set(baseZip.subarray(0, origCdOff), 0);
    gappedZip.set(gapBytes, origCdOff);
    gappedZip.set(baseZip.subarray(origCdOff), origCdOff + gapBytes.length);
    new DataView(gappedZip.buffer).setUint32(
      gappedZip.length - 22 + 16,
      origCdOff + gapBytes.length,
      true,
    );
    expect(origCdSize).toBeGreaterThan(0);
    expect(
      inspectZip(gappedZip).findings.some((f) =>
        f.title.includes('Unindexed or Overlapping'),
      ),
    ).toBe(true);
  });
});
