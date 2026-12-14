import type { ReactElement } from 'react';

export function ConsoleHeader(): ReactElement {
  return (
    <header className="console-header">
      <div className="brand-cluster">
        <div className="brand-emblem" aria-hidden="true">
          <svg width="24" height="24" viewBox="0 0 24 24" fill="none">
            <rect
              x="3"
              y="7"
              width="18"
              height="13"
              rx="2.5"
              stroke="currentColor"
              strokeWidth="1.8"
            />
            <path
              d="M8 7V5a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"
              stroke="currentColor"
              strokeWidth="1.8"
            />
            <line
              x1="12"
              y1="4"
              x2="12"
              y2="21"
              stroke="#F59E0B"
              strokeWidth="1.6"
              strokeDasharray="2 2"
            />
          </svg>
        </div>
        <div>
          <h1 className="brand-title">Baggage X-Ray</h1>
          <p className="brand-subtitle">
            Airport Dual-Energy Binary Scanner &amp; Lossless Metadata Confiscator
          </p>
        </div>
      </div>

      <div className="header-badges">
        <div className="legend-strip" aria-label="Dual-energy X-ray color legend">
          <span className="legend-dot">
            <span className="dot-swatch dot-organic" aria-hidden="true" />
            Organic Stream
          </span>
          <span className="legend-dot">
            <span className="dot-swatch dot-inorganic" aria-hidden="true" />
            Structure / Header
          </span>
          <span className="legend-dot">
            <span className="dot-swatch dot-metallic" aria-hidden="true" />
            Executable / Dense
          </span>
          <span className="legend-dot">
            <span className="dot-swatch dot-contraband" aria-hidden="true" />
            Contraband
          </span>
        </div>

        <div className="privacy-pill">
          <span aria-hidden="true">●</span>
          <span>100% LOCAL • 0 BYTES UPLOADED</span>
        </div>
      </div>
    </header>
  );
}
