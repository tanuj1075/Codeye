import React from 'react';
import type { BDFData } from '../types';

interface RadialBDFProps {
  bdf: BDFData;
  selectedDim: string;
  onSelectDim: (dim: string) => void;
}

const DIM_ORDER = [
  'file_integrity',
  'persistence',
  'process',
  'network',
  'signature',
  'config',
] as const;

const DIM_META: Record<string, { label: string; startAngle: number; endAngle: number }> = {
  file_integrity: { label: 'File Integrity', startAngle: -85, endAngle: -32 },
  persistence: { label: 'Startup/Persistence', startAngle: -25, endAngle: 28 },
  process: { label: 'Process Behaviour', startAngle: 35, endAngle: 85 },
  network: { label: 'Network Indicators', startAngle: 95, endAngle: 148 },
  signature: { label: 'Digital Signature', startAngle: 155, endAngle: 208 },
  config: { label: 'Configuration Changes', startAngle: 215, endAngle: 268 },
};

function polarToCartesian(cx: number, cy: number, r: number, angleDeg: number) {
  const rad = (angleDeg * Math.PI) / 180;
  return {
    x: cx + r * Math.cos(rad),
    y: cy + r * Math.sin(rad),
  };
}

function describeArc(cx: number, cy: number, r: number, startAngle: number, endAngle: number): string {
  const start = polarToCartesian(cx, cy, r, startAngle);
  const end = polarToCartesian(cx, cy, r, endAngle);
  const largeArc = endAngle - startAngle <= 180 ? '0' : '1';
  return `M ${start.x.toFixed(2)} ${start.y.toFixed(2)} A ${r} ${r} 0 ${largeArc} 1 ${end.x.toFixed(2)} ${end.y.toFixed(2)}`;
}

function scoreStrokeColor(score: number): string {
  if (score >= 82) return '#E57676';
  if (score >= 65) return '#EAB96B';
  if (score >= 30) return '#C5F477';
  return '#79C9A9';
}

export const RadialBDF: React.FC<RadialBDFProps> = ({ bdf, selectedDim, onSelectDim }) => {
  return (
    <div className="flex flex-col gap-gutter-lg">
      <div className="relative w-full max-w-[440px] mx-auto aspect-square flex items-center justify-center">
        <svg viewBox="0 0 420 420" className="w-full h-full" fill="none" aria-label="Behavioural Drift Fingerprint Radial Chart">
          {/* Outer Reference Rings */}
          <circle cx="210" cy="210" r="190" stroke="#29332C" strokeWidth="1" strokeDasharray="3 5" />
          <circle cx="210" cy="210" r="150" stroke="#1E2620" strokeWidth="1" />
          <circle cx="210" cy="210" r="110" stroke="#1E2620" strokeWidth="1" />
          <circle cx="210" cy="210" r="72" stroke="#29332C" strokeWidth="1.5" />

          {/* Baseline Fingerprint Inner Mint Ring */}
          <circle
            cx="210"
            cy="210"
            r="92"
            stroke="#79C9A9"
            strokeWidth="2"
            strokeDasharray="38 14 22 14"
            opacity="0.7"
          />

          {/* Sector Divider Lines */}
          <line x1="210" y1="20" x2="210" y2="72" stroke="#29332C" strokeWidth="1" />
          <line x1="210" y1="348" x2="210" y2="400" stroke="#29332C" strokeWidth="1" />
          <line x1="45" y1="115" x2="148" y2="174" stroke="#29332C" strokeWidth="1" />
          <line x1="272" y1="246" x2="375" y2="305" stroke="#29332C" strokeWidth="1" />
          <line x1="375" y1="115" x2="272" y2="174" stroke="#29332C" strokeWidth="1" />
          <line x1="148" y1="246" x2="45" y2="305" stroke="#29332C" strokeWidth="1" />

          {/* 6 Interactive Dimension Ridge Arcs Computed From Real Scores */}
          {DIM_ORDER.map((dim) => {
            const meta = DIM_META[dim];
            const score = bdf.dimension_scores[dim] ?? 0;
            const color = scoreStrokeColor(score);
            const isSelected = selectedDim === dim;
            // Scale arc sweep proportionally with score (minimum 8 deg so sector remains clickable)
            const fullSpan = meta.endAngle - meta.startAngle;
            const activeSpan = Math.max(8, (score / 100) * fullSpan);
            const radiusOuter = isSelected ? 172 : 162;
            const radiusInner = isSelected ? 152 : 144;

            return (
              <g
                key={dim}
                className="cursor-pointer transition-all duration-state-change"
                onClick={() => onSelectDim(dim)}
                role="button"
                tabIndex={0}
                aria-label={`${meta.label}: ${score}% drift`}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    onSelectDim(dim);
                  }
                }}
              >
                {/* Track arc */}
                <path
                  d={describeArc(210, 210, radiusOuter, meta.startAngle, meta.endAngle)}
                  stroke="#1E2620"
                  strokeWidth={isSelected ? 12 : 9}
                  strokeLinecap="round"
                />
                {/* Active drift arc */}
                {score > 0 && (
                  <path
                    d={describeArc(210, 210, radiusOuter, meta.startAngle, meta.startAngle + activeSpan)}
                    stroke={color}
                    strokeWidth={isSelected ? 12 : 9}
                    strokeLinecap="round"
                    opacity={isSelected ? 1 : 0.85}
                  />
                )}
                {/* Inner fingerprint ridge arc */}
                <path
                  d={describeArc(210, 210, radiusInner, meta.startAngle + 2, meta.startAngle + activeSpan)}
                  stroke={color}
                  strokeWidth={isSelected ? 3.5 : 2.5}
                  strokeDasharray="12 6"
                  strokeLinecap="round"
                  opacity={isSelected ? 0.95 : 0.55}
                />
              </g>
            );
          })}
        </svg>

        {/* Central Drift Score */}
        <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none text-center">
          <span className="font-mono text-mono-sm text-text-secondary uppercase">BDF Score</span>
          <span className="font-headline text-display-lg text-text-primary tabular-nums leading-none mt-1">
            {Math.round(bdf.total_score)}
          </span>
          <span className="font-mono text-mono-sm text-primary mt-1">/ 100</span>
        </div>
      </div>

      {/* 6 Selectable Dimensions Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-gutter-sm">
        {DIM_ORDER.map((dim) => {
          const meta = DIM_META[dim];
          const score = bdf.dimension_scores[dim] ?? 0;
          const weight = bdf.dimension_weights[dim] ?? 0;
          const contrib = bdf.dimension_contributions[dim] ?? 0;
          const isSelected = selectedDim === dim;
          const textColor =
            score >= 82
              ? 'text-critical'
              : score >= 65
              ? 'text-warning'
              : score >= 30
              ? 'text-primary'
              : 'text-secondary';

          return (
            <button
              key={dim}
              type="button"
              onClick={() => onSelectDim(dim)}
              className={`p-gutter-md rounded-sm bg-background border text-left flex items-center justify-between cursor-pointer transition-colors duration-state-change ${
                isSelected ? 'border-primary' : 'border-outline hover:border-text-secondary'
              }`}
            >
              <div>
                <span className="font-label text-label-lg text-text-primary block">{meta.label}</span>
                <span className="block font-mono text-mono-sm text-text-secondary">
                  Weight {weight}% · +{contrib} pts
                </span>
              </div>
              <span className={`font-mono text-mono-md tabular-nums ${textColor}`}>{Math.round(score)}%</span>
            </button>
          );
        })}
      </div>
    </div>
  );
};
