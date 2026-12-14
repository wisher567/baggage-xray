import type { ReactElement } from 'react';
import { formatByteSize, formatHexOffset } from '../engine/binary-reader.ts';
import {
  assertNever,
  type SanitizeResult,
  type ScanReport,
  type ThreatLevel,
} from '../engine/types.ts';

export interface ConfiscationPanelProps {
  readonly report: ScanReport;
  readonly sanitizeResult: SanitizeResult | null;
  readonly onConfiscate: () => void;
  readonly onDownloadClean: () => void;
}

function resolveThreatHeadline(level: ThreatLevel): string {
  switch (level) {
    case 'hostile':
      return 'HOSTILE PAYLOAD QUARANTINED — DO NOT EXECUTE';
    case 'contraband':
      return 'CRITICAL CONTRABAND DETECTED INSIDE BAGGAGE';
    case 'advisory':
      return 'METADATA PRIVACY LEAKS DETECTED';
    case 'clear':
      return 'CLEARED FOR BOARDING — 0 THREATS';
    default:
      return assertNever(level);
  }
}

export function ConfiscationPanel({
  report,
  sanitizeResult,
  onConfiscate,
  onDownloadClean,
}: ConfiscationPanelProps): ReactElement {
  const isCleanAfterSurgery = sanitizeResult?.status === 'clean';
  const effectiveLevel = isCleanAfterSurgery ? 'clear' : report.threatLevel;

  const headline = isCleanAfterSurgery
    ? 'CLEARED FOR BOARDING — CONTRABAND CONFISCATED'
    : resolveThreatHeadline(report.threatLevel);

  return (
    <section
      className={`threat-banner level-${effectiveLevel}`}
      aria-label="Threat Verdict and Contraband Confiscation"
    >
      <div className="threat-summary">
        <span className="threat-kicker tabular-nums">
          THREAT LEVEL: {effectiveLevel.toUpperCase()} • FORMAT:{' '}
          {report.detectedFormat.toUpperCase()} • SCAN {report.scanDurationMs} ms
        </span>
        <h2 className="threat-headline">{headline}</h2>
        <p
          className="threat-meta tabular-nums"
          role={isCleanAfterSurgery ? 'status' : undefined}
          aria-live={isCleanAfterSurgery ? 'polite' : undefined}
        >
          {isCleanAfterSurgery ? (
            <>
              Confiscated{' '}
              <strong>{formatByteSize(sanitizeResult.bytesConfiscated)}</strong> (
              {sanitizeResult.bytesRemoved} B stripped,{' '}
              {sanitizeResult.bytesRedactedInPlace} B redacted in-place) •
              Mandatory re-scan verified <strong>0 residual threats</strong>.
            </>
          ) : report.spoofAssessment.status === 'spoofed' ? (
            report.spoofAssessment.reason
          ) : (
            `${report.fileName} (${formatByteSize(report.fileSizeBytes)}) — ${report.findings.length} forensic item(s) flagged.`
          )}
        </p>

        {isCleanAfterSurgery && sanitizeResult.confiscatedItems.length > 0 && (
          <ul className="receipt-items tabular-nums">
            {sanitizeResult.confiscatedItems.map((item, idx) => (
              <li key={`${item.range.startOffset}-${idx}`}>
                <strong>{item.label}</strong> ({item.action} @{' '}
                {formatHexOffset(item.range.startOffset)}, {item.bytesAffected} B)
              </li>
            ))}
          </ul>
        )}

        {sanitizeResult?.status === 'quarantined' && (
          <p className="threat-meta" role="alert">
            {sanitizeResult.reason}
          </p>
        )}

        {sanitizeResult?.status === 'verification-failed' && (
          <p className="threat-meta" role="alert">
            {sanitizeResult.reason}
          </p>
        )}
      </div>

      <div className="header-badges">
        {isCleanAfterSurgery ? (
          <button
            type="button"
            className="btn-success"
            onClick={onDownloadClean}
          >
            Download Clean Suitcase ({sanitizeResult.sanitizedFileName})
          </button>
        ) : report.sanitizationCapability.supported ? (
          <button
            type="button"
            className="btn-danger"
            onClick={onConfiscate}
          >
            Confiscate Contraband (
            {report.sanitizationCapability.confiscatableFindingCount})
          </button>
        ) : null}
      </div>
    </section>
  );
}
