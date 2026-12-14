import type { ReactElement } from 'react';
import { BoundedReader, formatHexOffset } from '../engine/binary-reader.ts';
import type { ByteRange } from '../engine/types.ts';

export interface HexInspectorProps {
  readonly bytes: Uint8Array;
  readonly activeLabel: string;
  readonly highlightRange: ByteRange;
  readonly canStepFindings: boolean;
  readonly onStepFinding: (direction: -1 | 1) => void;
}

const WINDOW_BYTES = 512; // 32 rows * 16 bytes -> constant O(1) DOM cost

export function HexInspector({
  bytes,
  activeLabel,
  highlightRange,
  canStepFindings,
  onStepFinding,
}: HexInspectorProps): ReactElement {
  const reader = new BoundedReader(bytes);
  const alignedTarget = Math.floor(highlightRange.startOffset / 16) * 16;
  const windowStart = Math.max(0, alignedTarget - 32);
  const windowEnd = Math.min(bytes.byteLength, windowStart + WINDOW_BYTES);

  const rows: Array<{
    readonly rowOffset: number;
    readonly cells: ReadonlyArray<{
      readonly offset: number;
      readonly hex: string;
      readonly ascii: string;
      readonly hit: boolean;
    }>;
  }> = [];

  for (let rowOff = windowStart; rowOff < windowEnd; rowOff += 16) {
    const cells: Array<{
      readonly offset: number;
      readonly hex: string;
      readonly ascii: string;
      readonly hit: boolean;
    }> = [];
    for (let col = 0; col < 16 && rowOff + col < windowEnd; col++) {
      const abs = rowOff + col;
      const b = bytes[abs] ?? 0;
      const hit =
        abs >= highlightRange.startOffset && abs < highlightRange.endOffset;
      cells.push({
        offset: abs,
        hex: b.toString(16).toUpperCase().padStart(2, '0'),
        ascii: b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.',
        hit,
      });
    }
    rows.push({ rowOffset: rowOff, cells });
  }

  const continuousAscii = reader.asciiPreview(
    highlightRange.startOffset,
    Math.min(64, Math.max(16, highlightRange.byteLength)),
  );

  return (
    <section className="forensic-card" aria-label="Binary Hex Evidence">
      <div className="section-header-row">
        <div>
          <h2 className="section-title">Windowed Binary Hex Evidence</h2>
          <p className="brand-subtitle tabular-nums" role="status" aria-live="polite">
            {activeLabel} • {formatHexOffset(highlightRange.startOffset)} →{' '}
            {formatHexOffset(highlightRange.endOffset)} ({highlightRange.byteLength} B)
          </p>
        </div>

        {canStepFindings && (
          <div className="header-badges">
            <button
              type="button"
              className="btn-secondary"
              onClick={() => onStepFinding(-1)}
            >
              <span aria-hidden="true">← </span>Prev Finding
            </button>
            <button
              type="button"
              className="btn-secondary"
              onClick={() => onStepFinding(1)}
            >
              Next Finding<span aria-hidden="true"> →</span>
            </button>
          </div>
        )}
      </div>

      <div className="finding-offset tabular-nums">
        Decoded ASCII Slice: <code>{continuousAscii || '(empty)'}</code>
      </div>

      <div
        className="hex-window"
        tabIndex={0}
        role="region"
        aria-label="Hexadecimal and ASCII byte dump"
      >
        <table className="hex-table tabular-nums">
          <thead>
            <tr>
              <th scope="col">Offset</th>
              <th scope="col">00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F</th>
              <th scope="col">ASCII</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.rowOffset}>
                <td className="hex-addr">{formatHexOffset(row.rowOffset)}</td>
                <td className="hex-bytes-cell">
                  {row.cells.map((cell, idx) => (
                    <span key={cell.offset}>
                      {cell.hit ? (
                        <mark className="hex-byte-hit">{cell.hex}</mark>
                      ) : (
                        <span>{cell.hex}</span>
                      )}
                      {idx < row.cells.length - 1 ? ' ' : ''}
                    </span>
                  ))}
                </td>
                <td className="hex-ascii-cell">
                  {row.cells.map((cell) =>
                    cell.hit ? (
                      <mark key={cell.offset} className="hex-byte-hit">
                        {cell.ascii}
                      </mark>
                    ) : (
                      <span key={cell.offset}>{cell.ascii}</span>
                    ),
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
