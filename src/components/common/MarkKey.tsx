/**
 * The key to an access point's mark: four shapes and five colours.
 *
 * Both survey maps show it -- the live map in its KEY panel, the report's map
 * in its position note -- and both read the one table in `src/lib/apMarks.ts`
 * that the map layers and the PDF legend read, so a key cannot describe a mark
 * the map does not draw.
 */
import { AP_MARK_COLOURS, AP_SHAPES, MARK_NEUTRAL_HEX, type ApShape } from '../../lib/apMarks';

/** The shape itself, in a 16 by 16 box: filled with a dark edge, or hollow in its colour. */
function MarkShape({ shape, color, hollow }: { shape: ApShape; color: string; hollow: boolean }) {
  const paint = hollow
    ? { fill: 'none', stroke: color, strokeWidth: 1.6 }
    : { fill: color, stroke: '#020617', strokeWidth: 1 };
  return (
    <>
      {shape === 'circle' && <circle cx="8" cy="8" r="5.5" {...paint} />}
      {shape === 'square' && <rect x="3.2" y="3.2" width="9.6" height="9.6" {...paint} />}
      {shape === 'diamond' && <polygon points="8,1.5 14.5,8 8,14.5 1.5,8" {...paint} />}
      {shape === 'triangle' && <polygon points="8,1.8 14.6,13.4 1.4,13.4" {...paint} />}
    </>
  );
}

/** One mark, as the map draws it: filled with a dark edge, or hollow in its colour. */
export function MarkSwatch({ shape, color, hollow = false, size = 12 }: {
  shape: ApShape; color: string; hollow?: boolean; size?: number;
}) {
  return (
    <svg viewBox="0 0 16 16" width={size} height={size} aria-hidden="true" data-shape={shape}>
      <MarkShape shape={shape} color={color} hollow={hollow} />
    </svg>
  );
}

/** The same mark inside a larger drawing, centred on (cx, cy). */
export function MarkGlyph({ shape, color, hollow = false, size = 14, cx, cy }: {
  shape: ApShape; color: string; hollow?: boolean; size?: number; cx: number; cy: number;
}) {
  return (
    <g transform={`translate(${cx - size / 2} ${cy - size / 2}) scale(${size / 16})`} data-shape={shape} data-hollow={hollow ? 'true' : undefined}>
      <MarkShape shape={shape} color={color} hollow={hollow} />
    </g>
  );
}

/**
 * Shape rows, then the colours.
 *
 * The shapes are drawn in the neutral, because a shape says what kind of problem
 * a radio has and not how bad it is; the colours are drawn as circles for the
 * same reason the other way round.
 */
export function MarkKey() {
  return (
    <div data-testid="mark-key" className="space-y-1.5">
      {AP_SHAPES.map(row => (
        <div key={row.shape} className="flex items-start gap-2.5">
          <span className="shrink-0 w-4 flex items-center justify-center pt-0.5">
            <MarkSwatch shape={row.shape} color={MARK_NEUTRAL_HEX} />
          </span>
          <span className="min-w-0 leading-tight">
            <span className="block text-[10px] font-mono text-gray-300">{row.label}</span>
            <span className="block text-[9px] font-mono text-gray-600">{row.meaning}</span>
          </span>
        </div>
      ))}
      <div className="pt-0.5">
        <div className="flex flex-wrap gap-x-2.5 gap-y-1">
          {AP_MARK_COLOURS.map(c => (
            <span key={c.severity} className="flex items-center gap-1" title={c.meaning}>
              <MarkSwatch shape="circle" color={c.hex} size={10} />
              <span className="text-[9px] font-mono text-gray-400">{c.label}</span>
            </span>
          ))}
        </div>
        <span className="block text-[9px] font-mono text-gray-600 mt-0.5 leading-tight">
          colour: severity of the worst finding; grey: none raised, which is not a clearance
        </span>
      </div>
    </div>
  );
}
