/**
 * An access point's mark, drawn with jsPDF's own primitives.
 *
 * The figure on the SURVEY MAP page is a captured bitmap; its key, and anything
 * else in the document that has to show a mark beside words, is drawn here, in
 * vectors, so it stays sharp at any zoom and on any printer. The proportions
 * are the map images' (`src/lib/map/markIcons.ts`): a key whose triangle is a
 * different triangle from the figure's is a key to a different figure.
 */
import type { jsPDF } from 'jspdf';

import type { ApShape } from '../apMarks';

/** 'F' filled, 'S' outlined, 'FD' both: jsPDF's own style letters. */
export type PdfMarkStyle = 'F' | 'S' | 'FD';

/**
 * Draw `shape` centred on (cx, cy) with nominal radius `r`, in millimetres, in
 * whatever fill and draw colours are set.
 */
export function drawPdfMark(doc: jsPDF, shape: ApShape, cx: number, cy: number, r: number, style: PdfMarkStyle): void {
  switch (shape) {
    case 'square': {
      const h = r * 0.86;
      doc.rect(cx - h, cy - h, 2 * h, 2 * h, style);
      return;
    }
    case 'diamond': {
      // The square turned through 45 degrees, as on the map.
      const d = r * 0.86 * Math.SQRT2;
      doc.lines([[d, d], [-d, d], [-d, -d]], cx, cy - d, [1, 1], style, true);
      return;
    }
    case 'triangle': {
      // Equilateral, pointing up, centred on its centroid; side 2.5 r.
      const h = r * 1.25;
      const R = (2 * h) / Math.sqrt(3);
      doc.triangle(cx, cy - R, cx + h, cy + R / 2, cx - h, cy + R / 2, style);
      return;
    }
    default:
      doc.circle(cx, cy, r, style);
  }
}
