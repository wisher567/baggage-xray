import { useRef, useState, type KeyboardEvent, type ReactElement } from 'react';
import { formatByteSize } from '../engine/binary-reader.ts';
import {
  assertNever,
  type ScanReport,
  type XRayCompartment,
  type XRayMaterial,
} from '../engine/types.ts';

export type XRayFilterMode = 'dual' | 'organic' | 'contraband';

export interface XRayViewportProps {
  readonly report: ScanReport;
  readonly activeCompartmentId: string | null;
  readonly onSelectCompartment: (compartment: XRayCompartment) => void;
}

const FILTER_MODES = [
  { id: 'dual', label: 'Dual-Energy' },
  { id: 'organic', label: 'Organic-Only' },
  { id: 'contraband', label: 'Contraband-Lock' },
] as const satisfies ReadonlyArray<{
  readonly id: XRayFilterMode;
  readonly label: string;
}>;

function resolveColors(
  material: XRayMaterial,
  mode: XRayFilterMode,
): { readonly fill: string; readonly stroke: string; readonly opacity: number } {
  switch (mode) {
    case 'organic':
      return material === 'organic'
        ? { fill: '#F59E0B', stroke: '#FBBF24', opacity: 0.42 }
        : { fill: '#1E293B', stroke: '#334155', opacity: 0.25 };
    case 'contraband':
      return material === 'contraband'
        ? { fill: '#EF4444', stroke: '#FCA5A5', opacity: 0.55 }
        : { fill: '#0F172A', stroke: '#1E293B', opacity: 0.22 };
    case 'dual':
      switch (material) {
        case 'organic':
          return { fill: '#F59E0B', stroke: '#FBBF24', opacity: 0.34 };
        case 'inorganic':
          return { fill: '#22D3EE', stroke: '#67E8F9', opacity: 0.3 };
        case 'metallic':
          return { fill: '#3B82F6', stroke: '#93C5FD', opacity: 0.4 };
        case 'contraband':
          return { fill: '#EF4444', stroke: '#FCA5A5', opacity: 0.5 };
        default:
          return assertNever(material);
      }
    default:
      return assertNever(mode);
  }
}

export function XRayViewport({
  report,
  activeCompartmentId,
  onSelectCompartment,
}: XRayViewportProps): ReactElement {
  const [mode, setMode] = useState<XRayFilterMode>('dual');
  const tabRefs = useRef<Partial<Record<XRayFilterMode, HTMLButtonElement | null>>>({});

  const handleTabKeyDown = (
    event: KeyboardEvent<HTMLButtonElement>,
    index: number,
  ): void => {
    let nextIdx: number;
    if (event.key === 'ArrowRight') {
      nextIdx = (index + 1) % FILTER_MODES.length;
    } else if (event.key === 'ArrowLeft') {
      nextIdx = (index - 1 + FILTER_MODES.length) % FILTER_MODES.length;
    } else if (event.key === 'Home') {
      nextIdx = 0;
    } else if (event.key === 'End') {
      nextIdx = FILTER_MODES.length - 1;
    } else {
      return;
    }
    event.preventDefault();
    const nextMode = FILTER_MODES[nextIdx];
    if (nextMode) {
      setMode(nextMode.id);
      tabRefs.current[nextMode.id]?.focus();
    }
  };

  // Compute readable horizontal widths inside suitcase interior [100 .. 920] (total 820 units)
  const interiorWidth = 820;
  const minUnit = Math.min(52, Math.floor(interiorWidth / Math.max(1, report.compartments.length)));
  const rawWidths = report.compartments.map((c) =>
    Math.max(minUnit, Math.round(c.ratioLength * interiorWidth)),
  );
  const rawTotal = Math.max(1, rawWidths.reduce((s, w) => s + w, 0));

  let runningX = 100;
  const laidOut = report.compartments.map((comp, idx) => {
    const scaledW =
      idx === report.compartments.length - 1
        ? Math.max(24, 920 - runningX)
        : Math.max(24, Math.round(((rawWidths[idx] ?? minUnit) / rawTotal) * interiorWidth));
    const x = runningX;
    runningX += scaledW;
    return { comp, x, width: Math.max(20, scaledW - 4) };
  });

  const activeTabId = `xray-mode-tab-${mode}`;

  return (
    <section className="xray-crt-card" aria-label="Dual-Energy X-Ray Radiograph">
      <div className="crt-toolbar">
        <div>
          <h2 className="section-title">
            Dual-Energy Tunnel Radiograph // {report.detectedFormat.toUpperCase()} Shell
          </h2>
          <p className="brand-subtitle tabular-nums">
            {formatByteSize(report.fileSizeBytes)} • Entropy{' '}
            {report.overallEntropy.toFixed(2)} bits/B •{' '}
            {report.compartments.length} Structural Compartments (click any block
            to inspect hex)
          </p>
        </div>

        <div
          className="mode-tablist"
          role="tablist"
          aria-label="X-Ray pseudocolor filter modes"
        >
          {FILTER_MODES.map((m, idx) => (
            <button
              key={m.id}
              ref={(el) => {
                tabRefs.current[m.id] = el;
              }}
              id={`xray-mode-tab-${m.id}`}
              type="button"
              role="tab"
              className="mode-tab"
              aria-selected={mode === m.id}
              aria-controls="xray-radiograph-panel"
              tabIndex={mode === m.id ? 0 : -1}
              onClick={() => setMode(m.id)}
              onKeyDown={(e) => handleTabKeyDown(e, idx)}
            >
              {m.label}
            </button>
          ))}
        </div>
      </div>

      <div
        id="xray-radiograph-panel"
        role="tabpanel"
        aria-labelledby={activeTabId}
        className="crt-screen"
      >
        <span className="sr-only" role="status" aria-live="polite">
          Active X-Ray filter: {mode}
        </span>
        <svg
          className="xray-svg"
          viewBox="0 0 1000 240"
          role="group"
          aria-label={`Dual-energy X-ray scan of ${report.fileName} showing ${report.compartments.length} internal binary compartments`}
        >
          {/* Subtle X-Ray calibration grid */}
          <g aria-hidden="true">
            <line x1="0" y1="60" x2="1000" y2="60" stroke="#0F2942" strokeWidth="1" />
            <line x1="0" y1="120" x2="1000" y2="120" stroke="#0F2942" strokeWidth="1" />
            <line x1="0" y1="180" x2="1000" y2="180" stroke="#0F2942" strokeWidth="1" />

            {/* Suitcase Carry Handle (left) */}
            <path
              d="M 82 90 L 52 90 A 12 12 0 0 0 40 102 L 40 138 A 12 12 0 0 0 52 150 L 82 150"
              fill="none"
              stroke="#22D3EE"
              strokeWidth="6"
              strokeOpacity="0.6"
            />

            {/* Top & Bottom Metallic Clasps */}
            <rect x="230" y="18" width="44" height="10" rx="3" fill="#3B82F6" fillOpacity="0.7" />
            <rect x="740" y="18" width="44" height="10" rx="3" fill="#3B82F6" fillOpacity="0.7" />
            <rect x="230" y="212" width="44" height="10" rx="3" fill="#3B82F6" fillOpacity="0.7" />
            <rect x="740" y="212" width="44" height="10" rx="3" fill="#3B82F6" fillOpacity="0.7" />

            {/* Outer Suitcase Hard Shell */}
            <rect
              x="82"
              y="26"
              width="856"
              height="188"
              rx="22"
              fill="#09131F"
              fillOpacity="0.85"
              stroke="#22D3EE"
              strokeWidth="2.5"
              strokeOpacity="0.65"
            />
          </g>

          {/* Internal Binary Compartments */}
          {laidOut.map(({ comp, x, width }) => {
            const colors = resolveColors(comp.material, mode);
            const isSelected = comp.id === activeCompartmentId;
            const labelShort =
              comp.label.length > Math.max(6, Math.floor(width / 8))
                ? `${comp.label.slice(0, Math.max(4, Math.floor(width / 8) - 1))}…`
                : comp.label;

            return (
              <g
                key={comp.id}
                className="svg-compartment"
                role="button"
                tabIndex={0}
                aria-pressed={isSelected}
                aria-label={`${comp.label}, ${comp.material} compartment, ${formatByteSize(comp.range.byteLength)}, entropy ${comp.entropy.toFixed(2)}`}
                onClick={() => onSelectCompartment(comp)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    onSelectCompartment(comp);
                  }
                }}
              >
                <title aria-hidden="true">
                  {`${comp.label} (${formatByteSize(comp.range.byteLength)}, entropy ${comp.entropy.toFixed(2)})`}
                </title>
                <rect
                  x={x}
                  y={44}
                  width={width}
                  height={152}
                  rx={8}
                  fill={colors.fill}
                  fillOpacity={isSelected ? Math.min(0.75, colors.opacity + 0.2) : colors.opacity}
                  stroke={isSelected ? '#FFFFFF' : colors.stroke}
                  strokeWidth={isSelected ? 2.5 : 1.5}
                />
                {comp.material === 'contraband' && (
                  <rect
                    x={x + 4}
                    y={48}
                    width={Math.max(4, width - 8)}
                    height={144}
                    rx={5}
                    fill="none"
                    stroke="#FCA5A5"
                    strokeWidth="1.2"
                    strokeDasharray="5 4"
                  />
                )}
                {width >= 46 && (
                  <text
                    aria-hidden="true"
                    x={x + width / 2}
                    y={116}
                    textAnchor="middle"
                    fill="#F8FAFC"
                    fontSize="12"
                    fontWeight="700"
                    fontFamily="monospace"
                  >
                    {labelShort}
                  </text>
                )}
                {width >= 58 && (
                  <text
                    aria-hidden="true"
                    x={x + width / 2}
                    y={136}
                    textAnchor="middle"
                    fill="#CBD5E1"
                    fontSize="10.5"
                    fontFamily="monospace"
                  >
                    {formatByteSize(comp.range.byteLength)}
                  </text>
                )}
              </g>
            );
          })}
        </svg>
      </div>
    </section>
  );
}
