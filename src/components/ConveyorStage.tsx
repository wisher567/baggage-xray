import { useRef, useState, type DragEvent, type ReactElement } from 'react';
import type { DemoSuitcasePreset } from '../engine/demo-baggage.ts';
import type { ThreatLevel } from '../engine/types.ts';
import { DemoBaggageRack } from './DemoBaggageRack.tsx';

export interface ConveyorStageProps {
  readonly beltStatus: 'idle' | 'scanning' | 'inspected';
  readonly activeFileName: string | null;
  readonly threatLevel: ThreatLevel | null;
  readonly activePresetId: string | null;
  readonly onSelectFile: (file: File) => void | Promise<void>;
  readonly onSelectPreset: (preset: DemoSuitcasePreset) => void;
}

export function ConveyorStage({
  beltStatus,
  activeFileName,
  threatLevel,
  activePresetId,
  onSelectFile,
  onSelectPreset,
}: ConveyorStageProps): ReactElement {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [isDragging, setIsDragging] = useState(false);

  const handleDrop = (event: DragEvent<HTMLDivElement>): void => {
    event.preventDefault();
    setIsDragging(false);
    const dropped = event.dataTransfer.files[0];
    if (dropped) {
      void onSelectFile(dropped);
    }
  };

  const ledClass =
    beltStatus === 'scanning'
      ? 'led-scanning'
      : threatLevel === 'contraband' || threatLevel === 'hostile'
        ? 'led-alert'
        : threatLevel === 'clear'
          ? 'led-clear'
          : '';

  const tunnelReadout =
    beltStatus === 'scanning'
      ? `SCANNING PARCEL: ${activeFileName ?? ''}...`
      : beltStatus === 'inspected' && activeFileName
        ? `X-RAY LOCKED // ${activeFileName}`
        : 'CONVEYOR IDLE // PLACE ANY FILE ON BELT';

  return (
    <section className="conveyor-panel" aria-label="Airport Conveyor Belt Intake">
      <div className="conveyor-top-row">
        <div
          className={`dropzone-box${isDragging ? ' is-dragging' : ''}`}
          onDragOver={(e) => {
            e.preventDefault();
            setIsDragging(true);
          }}
          onDragLeave={(e) => {
            const next = e.relatedTarget;
            if (!(next instanceof Node) || !e.currentTarget.contains(next)) {
              setIsDragging(false);
            }
          }}
          onDrop={handleDrop}
        >
          <div className="dropzone-header">
            <label htmlFor="xray-file-input" className="dropzone-label">
              Select file to X-ray
            </label>
            <button
              type="button"
              className="btn-primary"
              onClick={() => inputRef.current?.click()}
            >
              Load Suitcase File
            </button>
          </div>
          <p className="dropzone-hint">
            Drag &amp; drop any <code>.jpg</code>, <code>.png</code>,{' '}
            <code>.pdf</code>, <code>.zip</code>, <code>.exe</code>, or binary
            up to 50 MB. Inspected strictly in local RAM.
          </p>
          <input
            ref={inputRef}
            id="xray-file-input"
            className="sr-only"
            type="file"
            onChange={(e) => {
              const picked = e.target.files?.[0];
              if (picked) {
                void onSelectFile(picked);
                e.target.value = '';
              }
            }}
          />
        </div>

        <DemoBaggageRack
          activePresetId={activePresetId}
          onSelectPreset={onSelectPreset}
        />
      </div>

      <div
        className={`belt-track${beltStatus === 'scanning' ? ' is-moving' : ''}`}
      >
        <div className="belt-treads" aria-hidden="true" />
        <div className="xray-tunnel-hood" role="status" aria-live="polite">
          <span className={`hood-led ${ledClass}`} aria-hidden="true" />
          <span>{tunnelReadout}</span>
        </div>
      </div>
    </section>
  );
}
