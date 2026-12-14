import type { ReactElement } from 'react';
import { formatByteSize, formatHexOffset } from '../engine/binary-reader.ts';
import { sortFindingsByPriority } from '../engine/scan.ts';
import type { Finding } from '../engine/types.ts';

export interface FindingsPanelProps {
  readonly findings: readonly Finding[];
  readonly activeFindingId: string | null;
  readonly onSelectFinding: (finding: Finding) => void;
}

export function FindingsPanel({
  findings,
  activeFindingId,
  onSelectFinding,
}: FindingsPanelProps): ReactElement {
  const sorted = sortFindingsByPriority(findings);

  return (
    <section className="forensic-card" aria-label="Forensic Contraband Findings">
      <div className="section-header-row">
        <h2 className="section-title tabular-nums">
          Forensic Findings ({findings.length})
        </h2>
        <span className="brand-subtitle tabular-nums">
          {findings.filter((f) => f.confiscatable).length} Confiscatable
        </span>
      </div>

      {sorted.length === 0 ? (
        <div className="receipt-card">
          <strong>0 Contraband Anomalies Detected</strong>
          <p className="brand-subtitle">
            Magic bytes match extension and no hidden EXIF GPS, metadata leaks,
            active scripts, or trailing smuggled bytes were found.
          </p>
        </div>
      ) : (
        <div className="findings-list">
          {sorted.map((finding) => {
            const isActive = finding.id === activeFindingId;
            return (
              <button
                key={finding.id}
                type="button"
                className={`finding-item-btn${isActive ? ' is-active' : ''}`}
                aria-pressed={isActive}
                onClick={() => onSelectFinding(finding)}
              >
                <span className="finding-top">
                  <span className={`severity-chip sev-${finding.severity}`}>
                    {finding.severity}
                    {finding.confiscatable ? ' • confiscatable' : ' • structural'}
                  </span>
                  <span className="finding-offset tabular-nums">
                    {formatHexOffset(finding.range.startOffset)} •{' '}
                    {formatByteSize(finding.range.byteLength)}
                  </span>
                </span>
                <span className="finding-title">{finding.title}</span>
                <span className="finding-detail">{finding.detail}</span>
              </button>
            );
          })}
        </div>
      )}
    </section>
  );
}
