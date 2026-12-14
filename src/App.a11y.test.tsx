import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import axe from 'axe-core';
import { beforeEach, describe, expect, it } from 'vitest';
import { App } from './App.tsx';

const AXE_OPTIONS: axe.RunOptions = {
  rules: {
    'color-contrast': { enabled: false },
  },
};

describe('App WCAG 2.2 accessibility audit (axe-core)', () => {
  beforeEach(() => {
    Object.defineProperty(window, 'matchMedia', {
      writable: true,
      configurable: true,
      value: (query: string): MediaQueryList => ({
        matches: query.includes('prefers-reduced-motion'),
        media: query,
        onchange: null,
        addListener: () => {},
        removeListener: () => {},
        addEventListener: () => {},
        removeEventListener: () => {},
        dispatchEvent: () => false,
      }),
    });
  });

  it(
    'passes axe accessibility checks across idle, contraband-detected, and sanitized states',
    async () => {
      const user = userEvent.setup();
      const { container } = render(<App />);

      const idleResults = await axe.run(container, AXE_OPTIONS);
      expect(idleResults.violations).toEqual([]);

      await user.click(
        screen.getByRole('button', { name: /Weaponized M&A PDF/i }),
      );
      await screen.findByRole('button', {
        name: /Active PDF Trigger Detected \(\/JavaScript\)/i,
      });

      const inspectedResults = await axe.run(container, AXE_OPTIONS);
      expect(inspectedResults.violations).toEqual([]);

      await user.click(
        screen.getByRole('button', { name: /Confiscate Contraband/i }),
      );
      await screen.findByText(/CLEARED FOR BOARDING/i);

      const cleanResults = await axe.run(container, AXE_OPTIONS);
      expect(cleanResults.violations).toEqual([]);
    },
    20_000,
  );
});
