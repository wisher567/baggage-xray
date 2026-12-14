import type { ReactElement } from 'react';
import {
  DEMO_SUITCASES,
  type DemoSuitcasePreset,
} from '../engine/demo-baggage.ts';

export interface DemoBaggageRackProps {
  readonly activePresetId: string | null;
  readonly onSelectPreset: (preset: DemoSuitcasePreset) => void;
}

export function DemoBaggageRack({
  activePresetId,
  onSelectPreset,
}: DemoBaggageRackProps): ReactElement {
  return (
    <div className="baggage-rack">
      <div className="rack-heading">
        Test Contraband Carousel — Load Synthetic Demo Luggage (1 Click)
      </div>
      <div className="rack-grid">
        {DEMO_SUITCASES.map((preset) => {
          const isSelected = activePresetId === preset.id;
          return (
            <button
              key={preset.id}
              type="button"
              className="suitcase-tag-btn"
              aria-pressed={isSelected}
              onClick={() => onSelectPreset(preset)}
            >
              <span className="tag-flight-row tabular-nums">
                <span>TAG // {preset.flightTag}</span>
                <span>{preset.badgeLabel}</span>
              </span>
              <span className="tag-title">{preset.title}</span>
              <span className="tag-sub">{preset.subtitle}</span>
            </button>
          );
        })}
      </div>
    </div>
  );
}
