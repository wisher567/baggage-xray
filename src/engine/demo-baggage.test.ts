import { describe, expect, it } from 'vitest';
import { DEMO_SUITCASES } from './demo-baggage.ts';
import { scanBytes } from './scan.ts';

describe('DEMO_SUITCASES synthetic binary luggage rack', () => {
  it('synthesizes 5 deterministic contraband suitcases covering JPEG, PNG, PDF, ZIP, and spoofed PE', () => {
    expect(DEMO_SUITCASES.length).toBe(5);

    for (const preset of DEMO_SUITCASES) {
      const file = preset.buildFile();
      expect(file.name).toBe(preset.fileName);
      const bytes = preset.buildBytes();
      expect(bytes.byteLength).toBeGreaterThan(32);

      const outcome = scanBytes(bytes, preset.fileName, preset.mimeType);
      expect(outcome.ok).toBe(true);
      if (!outcome.ok) continue;

      for (const expectedCat of preset.expectedCategories) {
        expect(
          outcome.report.findings.some((f) => f.category === expectedCat),
          `Expected ${preset.id} to trigger finding category "${expectedCat}"`,
        ).toBe(true);
      }
    }
  });
});
