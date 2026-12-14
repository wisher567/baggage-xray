import { act, renderHook } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { useReducedMotion } from './useReducedMotion.ts';

describe('useReducedMotion hook', () => {
  it('reads prefers-reduced-motion media query and reacts to dynamic changes', () => {
    let currentMatches = false;
    const listeners = new Set<(e: MediaQueryListEvent) => void>();

    Object.defineProperty(window, 'matchMedia', {
      writable: true,
      configurable: true,
      value: (query: string): MediaQueryList => ({
        get matches() {
          return currentMatches;
        },
        media: query,
        onchange: null,
        addListener: () => {},
        removeListener: () => {},
        addEventListener: (_type: string, cb: EventListenerOrEventListenerObject) => {
          if (typeof cb === 'function') {
            listeners.add(cb as (e: MediaQueryListEvent) => void);
          }
        },
        removeEventListener: (_type: string, cb: EventListenerOrEventListenerObject) => {
          if (typeof cb === 'function') {
            listeners.delete(cb as (e: MediaQueryListEvent) => void);
          }
        },
        dispatchEvent: () => false,
      }),
    });

    const { result, unmount } = renderHook(() => useReducedMotion());
    expect(result.current).toBe(false);

    act(() => {
      currentMatches = true;
      for (const listener of listeners) {
        listener({ matches: true } as MediaQueryListEvent);
      }
    });

    expect(result.current).toBe(true);
    unmount();
    expect(listeners.size).toBe(0);
  });
});
