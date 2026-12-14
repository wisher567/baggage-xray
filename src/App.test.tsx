import type { ReactElement } from 'react';
import { fireEvent, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from './App.tsx';
import { ConsoleErrorBoundary } from './components/ConsoleErrorBoundary.tsx';

describe('App end-to-end airport X-ray console flows', () => {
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

  it('scans a demo GPS-leaking JPEG suitcase, navigates findings/tabs, confiscates contraband, and downloads clean file', async () => {
    const user = userEvent.setup();
    const createUrlSpy = vi
      .spyOn(URL, 'createObjectURL')
      .mockReturnValue('blob:clean-jpeg-url');
    const clickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, 'click')
      .mockImplementation(() => {});

    try {
      render(<App />);

      expect(screen.getByText(/100% LOCAL/i)).toBeInTheDocument();

      // Click the Leaky Tourist Photo demo suitcase
      await user.click(
        screen.getByRole('button', { name: /Leaky Tourist Photo/i }),
      );

      expect(
        await screen.findByRole('button', {
          name: /Hidden EXIF GPS Geolocation Coordinates/i,
        }),
      ).toBeInTheDocument();

      // Switch X-ray filter mode tabs using WAI-ARIA keyboard roving focus (ArrowRight x2, Home, End, ArrowLeft) & click
      const dualTab = screen.getByRole('tab', { name: /Dual-Energy/i });
      const organicTab = screen.getByRole('tab', { name: /Organic-Only/i });
      const contrabandLockTab = screen.getByRole('tab', {
        name: /Contraband-Lock/i,
      });

      dualTab.focus();
      await user.keyboard('{Enter}');
      await user.keyboard('{ArrowRight}');
      expect(organicTab).toHaveAttribute('aria-selected', 'true');
      expect(organicTab).toHaveFocus();

      // Second ArrowRight advances from focused Organic-Only directly to Contraband-Lock
      await user.keyboard('{ArrowRight}');
      expect(contrabandLockTab).toHaveAttribute('aria-selected', 'true');
      expect(contrabandLockTab).toHaveFocus();

      await user.keyboard('{Home}');
      expect(dualTab).toHaveAttribute('aria-selected', 'true');
      expect(dualTab).toHaveFocus();

      await user.keyboard('{End}');
      expect(contrabandLockTab).toHaveAttribute('aria-selected', 'true');
      await user.keyboard('{ArrowLeft}');
      expect(organicTab).toHaveAttribute('aria-selected', 'true');
      await user.click(contrabandLockTab);
      expect(contrabandLockTab).toHaveAttribute('aria-selected', 'true');

      // Activate SVG compartments via both mouse click and keyboard Enter
      const soiCompBtn = screen.getByRole('button', {
        name: /SOI Header, inorganic compartment/i,
      });
      soiCompBtn.focus();
      await user.keyboard('{Enter}');
      expect(soiCompBtn).toHaveAttribute('aria-pressed', 'true');
      const app1Text = screen.getAllByText(/APP1 EXIF & GPS Block/i)[0]!;
      fireEvent.click(app1Text.closest('g')!);

      // Step Next / Prev contraband findings
      await user.click(
        screen.getByRole('button', { name: /Next Finding/i }),
      );
      await user.click(
        screen.getByRole('button', { name: /Prev Finding/i }),
      );

      // Select trailing smuggled payload finding and verify Hex Inspector updates
      await user.click(
        screen.getByRole('button', {
          name: /Trailing Smuggled Payload After JPEG EOI/i,
        }),
      );
      const hexPanel = screen.getByRole('region', {
        name: /Binary Hex Evidence/i,
      });
      expect(within(hexPanel).getByText(/STEGO_DROP/i)).toBeInTheDocument();

      // Confiscate contraband and trigger clean download
      await user.click(
        screen.getByRole('button', { name: /Confiscate Contraband/i }),
      );

      expect(
        await screen.findByText(/CLEARED FOR BOARDING/i),
      ).toBeInTheDocument();

      const downloadBtn = screen.getByRole('button', {
        name: /Download Clean Suitcase/i,
      });
      await user.click(downloadBtn);
      await user.click(downloadBtn);
      expect(createUrlSpy).toHaveBeenCalledTimes(2);
      expect(clickSpy).toHaveBeenCalledTimes(2);
    } finally {
      createUrlSpy.mockRestore();
      clickSpy.mockRestore();
    }
  });

  it('quarantines a disguised Windows MZ executable masquerading as a PDF', async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(
      screen.getByRole('button', { name: /Disguised Trojan Invoice/i }),
    );

    expect(
      await screen.findByRole('button', { name: /Disguised Executable/i }),
    ).toBeInTheDocument();
    expect(screen.getByText(/HOSTILE PAYLOAD QUARANTINED/i)).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: /Download Clean Suitcase/i }),
    ).not.toBeInTheDocument();
  });

  it('handles drag-and-drop intake, XSS filenames, and empty file errors safely', async () => {
    const user = userEvent.setup();
    render(<App />);

    const input = screen.getByLabelText(/Select file to X-ray/i);
    const emptyFile = new File([], '<img src=x onerror=alert(1)>.jpg', {
      type: 'image/jpeg',
    });
    await user.upload(input, emptyFile);

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(/0 bytes/i);
    await user.click(screen.getByRole('button', { name: /Dismiss/i }));
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();

    // Drag & drop an unknown raw binary onto the conveyor dropzone
    await user.click(screen.getByRole('button', { name: /Load Suitcase File/i }));
    const dropLabel = screen.getByText(/Select file to X-ray/i);
    const dropzone = dropLabel.closest('.dropzone-box')!;
    const rawFile = new File([new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8])], 'firmware.bin');
    fireEvent.dragOver(dropzone);
    fireEvent.dragLeave(dropzone);
    fireEvent.dragOver(dropzone);
    fireEvent.drop(dropzone, { dataTransfer: { files: [rawFile] } });

    expect(
      await screen.findByText(/0 Contraband Anomalies Detected/i),
    ).toBeInTheDocument();

    // Polyglot PDF with /Author + compressed /ObjStm renders fail-closed verification alert
    const polyglotBytes = new TextEncoder().encode(
      '%PDF-1.7\n1 0 obj << /Author (Alice) /Type /ObjStm >> endobj\n%%EOF\n',
    );
    const polyglotFile = new File([polyglotBytes], 'compressed-stream.pdf', {
      type: 'application/pdf',
    });
    await user.upload(input, polyglotFile);
    expect(
      await screen.findByText(/METADATA PRIVACY LEAKS DETECTED/i),
    ).toBeInTheDocument();
    await user.click(
      screen.getByRole('button', { name: /Confiscate Contraband/i }),
    );
    expect(await screen.findByRole('alert')).toHaveTextContent(
      /residual anomaly/i,
    );
    expect(
      screen.queryByRole('button', { name: /Download Clean Suitcase/i }),
    ).not.toBeInTheDocument();
  });

  it('recovers gracefully via ConsoleErrorBoundary if a child render throws', async () => {
    const user = userEvent.setup();
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    let shouldThrow = true;
    const onResetSpy = vi.fn(() => {
      shouldThrow = false;
    });
    function MaybeExplodingChild(): ReactElement {
      if (shouldThrow) {
        throw new Error('synthetic fault');
      }
      return <p>Scanner Restored</p>;
    }
    try {
      render(
        <ConsoleErrorBoundary onReset={onResetSpy}>
          <MaybeExplodingChild />
        </ConsoleErrorBoundary>,
      );
      expect(
        screen.getByRole('heading', { name: /X-Ray Terminal Fault Recovered/i }),
      ).toBeInTheDocument();
      await user.click(screen.getByRole('button', { name: /Reset Scanner/i }));
      expect(onResetSpy).toHaveBeenCalledTimes(1);
      expect(screen.getByText(/Scanner Restored/i)).toBeInTheDocument();
    } finally {
      errSpy.mockRestore();
    }
  });

  it('runs animated belt transition when reduced-motion is off and rejects >50 MiB files', async () => {
    Object.defineProperty(window, 'matchMedia', {
      writable: true,
      configurable: true,
      value: (query: string): MediaQueryList => ({
        matches: false,
        media: query,
        onchange: null,
        addListener: () => {},
        removeListener: () => {},
        addEventListener: () => {},
        removeEventListener: () => {},
        dispatchEvent: () => false,
      }),
    });

    const user = userEvent.setup();
    render(<App />);

    // Animated scan path
    await user.click(
      screen.getByRole('button', { name: /Stealth Launch Screenshot/i }),
    );
    expect(
      await screen.findByRole('button', {
        name: /Hidden PNG tEXt Metadata Chunk/i,
      }),
    ).toBeInTheDocument();

    // Oversized >50 MiB file rejection via dropzone
    const dropzone = screen
      .getByText(/Select file to X-ray/i)
      .closest('.dropzone-box')!;
    const hugeFakeFile = {
      name: 'huge-dump.bin',
      size: 60 * 1024 * 1024,
      type: 'application/octet-stream',
    } as unknown as File;
    fireEvent.drop(dropzone, { dataTransfer: { files: [hugeFakeFile] } });

    expect(await screen.findByRole('alert')).toHaveTextContent(/exceeds/i);

    // Unreadable dropped file stream resets scanner cleanly and surfaces scrubbed error
    const brokenDropFile = {
      name: 'corrupt-usb.jpg',
      size: 256,
      type: 'image/jpeg',
      arrayBuffer: async () => {
        throw new Error('USB read timeout');
      },
    } as unknown as File;
    fireEvent.drop(dropzone, { dataTransfer: { files: [brokenDropFile] } });
    expect(await screen.findByRole('alert')).toHaveTextContent(/USB read timeout/i);
  });
});
