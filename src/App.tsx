import { useEffect, useRef, useState, type ReactElement } from 'react';
import { ConfiscationPanel } from './components/ConfiscationPanel.tsx';
import { ConsoleHeader } from './components/ConsoleHeader.tsx';
import { ConveyorStage } from './components/ConveyorStage.tsx';
import { FindingsPanel } from './components/FindingsPanel.tsx';
import { HexInspector } from './components/HexInspector.tsx';
import { XRayViewport } from './components/XRayViewport.tsx';
import {
  formatByteSize,
  makeRange,
  readFileBytes,
  scrubDisplayText,
  validateIntakeSize,
} from './engine/binary-reader.ts';
import type { DemoSuitcasePreset } from './engine/demo-baggage.ts';
import { sanitizeBytes } from './engine/sanitize.ts';
import { scanBytes, sortFindingsByPriority } from './engine/scan.ts';
import {
  assertNever,
  type ByteRange,
  type Finding,
  type SanitizeResult,
  type ScanError,
  type ScanReport,
  type XRayCompartment,
} from './engine/types.ts';
import { useReducedMotion } from './hooks/useReducedMotion.ts';

function describeScanError(err: ScanError, rawName: string): string {
  const safeName = scrubDisplayText(rawName, 80) || 'file';
  switch (err.code) {
    case 'EMPTY_FILE':
      return `Suitcase "${safeName}" contains 0 bytes (empty file). Drop a non-empty file or load a demo suitcase.`;
    case 'FILE_TOO_LARGE':
      return `Suitcase "${safeName}" (${formatByteSize(err.actualBytes)}) exceeds the ${formatByteSize(err.maxBytes)} local RAM inspection limit.`;
    case 'READ_FAILED':
      return `Could not read "${safeName}": ${err.message}`;
    default:
      return assertNever(err);
  }
}

export function App(): ReactElement {
  const reducedMotion = useReducedMotion();
  const scanTimerRef = useRef<number | null>(null);
  const revokeTimerRef = useRef<number | null>(null);
  const activeObjectUrlRef = useRef<string | null>(null);
  const loadSeqRef = useRef<number>(0);

  const [beltStatus, setBeltStatus] = useState<'idle' | 'scanning' | 'inspected'>('idle');
  const [activePresetId, setActivePresetId] = useState<string | null>(null);
  const [rawBytes, setRawBytes] = useState<Uint8Array | null>(null);
  const [rawFileName, setRawFileName] = useState<string>('');
  const [report, setReport] = useState<ScanReport | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [sanitizeResult, setSanitizeResult] = useState<SanitizeResult | null>(null);

  const [activeFindingId, setActiveFindingId] = useState<string | null>(null);
  const [activeCompartmentId, setActiveCompartmentId] = useState<string | null>(null);
  const [highlightRange, setHighlightRange] = useState<ByteRange>(makeRange(0, 16));
  const [highlightLabel, setHighlightLabel] = useState<string>('Header Sector');

  useEffect(() => {
    return () => {
      loadSeqRef.current += 1;
      if (scanTimerRef.current !== null) {
        window.clearTimeout(scanTimerRef.current);
      }
      if (revokeTimerRef.current !== null) {
        window.clearTimeout(revokeTimerRef.current);
      }
      if (activeObjectUrlRef.current !== null) {
        URL.revokeObjectURL(activeObjectUrlRef.current);
      }
    };
  }, []);

  const cancelPendingScanTimer = (): void => {
    if (scanTimerRef.current !== null) {
      window.clearTimeout(scanTimerRef.current);
      scanTimerRef.current = null;
    }
  };

  const resetInspectionState = (): void => {
    cancelPendingScanTimer();
    setBeltStatus('idle');
    setActivePresetId(null);
    setRawBytes(null);
    setRawFileName('');
    setReport(null);
    setSanitizeResult(null);
    setActiveFindingId(null);
    setActiveCompartmentId(null);
  };

  const commitScanBytes = (
    bytes: Uint8Array,
    originalName: string,
    mimeType: string,
    presetId: string | null,
    seq: number,
  ): void => {
    cancelPendingScanTimer();

    const outcome = scanBytes(bytes, originalName, mimeType);
    if (!outcome.ok) {
      resetInspectionState();
      setErrorMessage(describeScanError(outcome.error, originalName));
      return;
    }

    setErrorMessage(null);
    setSanitizeResult(null);
    setActivePresetId(presetId);
    setRawFileName(originalName);

    const applyInspected = (): void => {
      if (seq !== loadSeqRef.current) return;
      const nextReport = outcome.report;
      setSanitizeResult(null);
      setRawBytes(bytes);
      setReport(nextReport);
      setBeltStatus('inspected');

      const sortedFindings = sortFindingsByPriority(nextReport.findings);
      const primaryFinding = sortedFindings[0];
      if (primaryFinding) {
        setActiveFindingId(primaryFinding.id);
        setActiveCompartmentId(primaryFinding.compartmentId);
        setHighlightRange(primaryFinding.range);
        setHighlightLabel(primaryFinding.title);
      } else {
        const firstComp = nextReport.compartments[0];
        setActiveFindingId(null);
        setActiveCompartmentId(firstComp?.id ?? null);
        setHighlightRange(firstComp?.range ?? makeRange(0, Math.min(16, bytes.byteLength)));
        setHighlightLabel(firstComp?.label ?? 'Header');
      }
    };

    if (reducedMotion) {
      applyInspected();
    } else {
      // Clear stale previous file report/bytes during scanning transition to prevent cross-file confiscation races
      setReport(null);
      setRawBytes(null);
      setActiveFindingId(null);
      setActiveCompartmentId(null);
      setBeltStatus('scanning');
      scanTimerRef.current = window.setTimeout(() => {
        scanTimerRef.current = null;
        applyInspected();
      }, 360);
    }
  };

  const handleSelectFile = async (file: File): Promise<void> => {
    const seq = ++loadSeqRef.current;
    cancelPendingScanTimer();

    const sizeCheck = validateIntakeSize(file.size);
    if (!sizeCheck.ok) {
      resetInspectionState();
      setErrorMessage(describeScanError(sizeCheck.error, file.name));
      return;
    }

    let bytes: Uint8Array;
    try {
      bytes = await readFileBytes(file);
    } catch (err: unknown) {
      if (seq !== loadSeqRef.current) return;
      resetInspectionState();
      const detail =
        err instanceof Error && err.message
          ? scrubDisplayText(err.message, 120) || 'Browser file stream interrupted.'
          : 'Browser file stream interrupted.';
      setErrorMessage(
        describeScanError({ code: 'READ_FAILED', message: detail }, file.name),
      );
      return;
    }

    if (seq !== loadSeqRef.current) return;
    commitScanBytes(bytes, file.name, file.type, null, seq);
  };

  const handleSelectPreset = (preset: DemoSuitcasePreset): void => {
    const seq = ++loadSeqRef.current;
    const bytes = preset.buildBytes();
    commitScanBytes(bytes, preset.fileName, preset.mimeType, preset.id, seq);
  };

  const handleSelectFinding = (finding: Finding): void => {
    setActiveFindingId(finding.id);
    setActiveCompartmentId(finding.compartmentId);
    setHighlightRange(finding.range);
    setHighlightLabel(finding.title);
  };

  const handleSelectCompartment = (compartment: XRayCompartment): void => {
    setActiveCompartmentId(compartment.id);
    const displayed =
      sanitizeResult?.status === 'clean' ? sanitizeResult.verificationReport : report;
    const linkedFindings = sortFindingsByPriority(
      (displayed?.findings ?? []).filter((f) => compartment.findingIds.includes(f.id)),
    );
    const linkedFinding = linkedFindings[0];
    if (linkedFinding) {
      setActiveFindingId(linkedFinding.id);
      setHighlightRange(linkedFinding.range);
      setHighlightLabel(linkedFinding.title);
    } else {
      setActiveFindingId(null);
      setHighlightRange(compartment.range);
      setHighlightLabel(compartment.label);
    }
  };

  const handleConfiscate = (): void => {
    if (!rawBytes || !report || beltStatus !== 'inspected') return;
    try {
      const result = sanitizeBytes(rawBytes, rawFileName);
      setSanitizeResult(result);

      if (result.status === 'clean') {
        const firstComp = result.verificationReport.compartments[0];
        setActiveFindingId(null);
        setActiveCompartmentId(firstComp?.id ?? null);
        setHighlightRange(
          firstComp?.range ?? makeRange(0, Math.min(16, result.outputBytes.byteLength)),
        );
        setHighlightLabel(firstComp?.label ?? 'Verified Clean Header');
      }
    } catch {
      setErrorMessage('Unexpected fault during local contraband confiscation.');
    }
  };

  const handleDownloadClean = (): void => {
    if (sanitizeResult?.status !== 'clean') return;
    if (revokeTimerRef.current !== null) {
      window.clearTimeout(revokeTimerRef.current);
      revokeTimerRef.current = null;
    }
    if (activeObjectUrlRef.current !== null) {
      URL.revokeObjectURL(activeObjectUrlRef.current);
      activeObjectUrlRef.current = null;
    }

    let anchor: HTMLAnchorElement | null = null;
    try {
      const copy = new Uint8Array(sanitizeResult.outputBytes.byteLength);
      copy.set(sanitizeResult.outputBytes);
      const blob = new Blob([copy], { type: sanitizeResult.mimeType });
      const url = URL.createObjectURL(blob);
      activeObjectUrlRef.current = url;
      anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = sanitizeResult.sanitizedFileName;
      document.body.appendChild(anchor);
      anchor.click();
      revokeTimerRef.current = window.setTimeout(() => {
        URL.revokeObjectURL(url);
        if (activeObjectUrlRef.current === url) {
          activeObjectUrlRef.current = null;
        }
        revokeTimerRef.current = null;
      }, 60_000);
    } catch {
      if (activeObjectUrlRef.current !== null) {
        URL.revokeObjectURL(activeObjectUrlRef.current);
        activeObjectUrlRef.current = null;
      }
      setErrorMessage('Browser blocked local clean-file download.');
    } finally {
      if (anchor !== null && anchor.parentNode !== null) {
        anchor.parentNode.removeChild(anchor);
      }
    }
  };

  const displayedReport =
    sanitizeResult?.status === 'clean' ? sanitizeResult.verificationReport : report;
  const displayedBytes =
    sanitizeResult?.status === 'clean' ? sanitizeResult.outputBytes : rawBytes;

  const handleStepFinding = (direction: -1 | 1): void => {
    if (!displayedReport || displayedReport.findings.length === 0) return;
    const list = sortFindingsByPriority(displayedReport.findings);
    const currentIdx = list.findIndex((f) => f.id === activeFindingId);
    const nextIdx =
      currentIdx < 0
        ? 0
        : (currentIdx + direction + list.length) % list.length;
    const target = list[nextIdx];
    if (target) {
      handleSelectFinding(target);
    }
  };

  return (
    <div className="console-shell">
      <ConsoleHeader />

      <main className="console-shell-main">
        <ConveyorStage
          beltStatus={beltStatus}
          activeFileName={displayedReport?.fileName ?? (rawFileName ? scrubDisplayText(rawFileName, 80) : null)}
          threatLevel={displayedReport?.threatLevel ?? null}
          activePresetId={activePresetId}
          onSelectFile={handleSelectFile}
          onSelectPreset={handleSelectPreset}
        />

        {errorMessage !== null && (
          <div className="error-alert" role="alert">
            <span>{errorMessage}</span>
            <button
              type="button"
              className="btn-secondary"
              onClick={() => setErrorMessage(null)}
            >
              Dismiss
            </button>
          </div>
        )}

        {report !== null && displayedReport !== null && displayedBytes !== null && (
          <>
            <ConfiscationPanel
              report={report}
              sanitizeResult={sanitizeResult}
              onConfiscate={handleConfiscate}
              onDownloadClean={handleDownloadClean}
            />

            <XRayViewport
              report={displayedReport}
              activeCompartmentId={activeCompartmentId}
              onSelectCompartment={handleSelectCompartment}
            />

            <div className="forensic-grid">
              <FindingsPanel
                findings={displayedReport.findings}
                activeFindingId={activeFindingId}
                onSelectFinding={handleSelectFinding}
              />

              <HexInspector
                bytes={displayedBytes}
                activeLabel={highlightLabel}
                highlightRange={highlightRange}
                canStepFindings={displayedReport.findings.length > 1}
                onStepFinding={handleStepFinding}
              />
            </div>
          </>
        )}
      </main>
    </div>
  );
}
