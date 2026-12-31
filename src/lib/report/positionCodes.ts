/**
 * LOCKON EWAC — a position's caveats as one-letter codes.
 *
 * Why codes.
 *
 * The report used to print the estimator's notes in full under a heading per
 * access point. On a 35-minute survey of 545 networks that was 494 headings
 * and about 45 pages, nearly all of it four sentences repeated with different
 * numbers in them: "the route was effectively a straight line (33 m of
 * deviation across 286 m of travel)", "placed with its device", "the receiver
 * did not move far enough", "maximum-likelihood fit". Repetition at that
 * volume teaches a reader to skip the section, and the one note that says
 * something different is skipped with the rest.
 *
 * So each kind of caveat is a letter, explained once in the POSITIONS
 * section, and printed beside the coordinate it qualifies. The numbers in the
 * notes stay in the CSV (POSITION_NOTES, beside POSITION_CODES), and a note
 * this module does not recognise is not dropped: it is coded N, which tells the
 * reader there is a note to read there.
 *
 * Pure, so the codes the PDF prints and the codes the CSV writes are one rule.
 */
import { coordinatePair } from '../numbers';
import { isHeardApart, isHeardAtTwoGroups, isMirrorAmbiguous, isMovingWithRig, isUnresolved, locationNotesOf, TWO_GROUPS_NOTE } from '../position';
import { isPlacedWithDevice } from '../devices';

export type PositionCode = 'M' | 'S' | 'R' | 'F' | 'G' | 'D' | 'E' | 'A' | 'N' | 'U';

/** Every code, in the order the legend prints them, with what it means. */
export const POSITION_CODES: { code: PositionCode; label: string; meaning: string }[] = [
  {
    code: 'M', label: 'Mirror-ambiguous',
    meaning: 'The route past it was nearly straight, so a second position on the other side of the route fits the readings equally well. The radius covers both; both coordinates are in the CSV and KMZ. One turn in the route resolves it.',
  },
  {
    code: 'S', label: 'Too little travel',
    meaning: 'The receiver did not move far enough past it, or heard it from only two places, to derive a position. The coordinate is where the readings were taken, or the middle of the two places, not where the radio is; only the radius is a claim.',
  },
  {
    code: 'R', label: 'Moves with the rig',
    meaning: 'Heard strongly from places too far apart for a fixed transmitter: a phone hotspot or an in-vehicle device. It has no position; its findings stand.',
  },
  {
    code: 'F', label: 'Heard too far apart',
    meaning: 'Heard at places farther apart than one fixed access point of up to 1 W could be heard from at the strengths read there, so the readings do not fit one fixed transmitter: a radio carried between the places, two radios with this address, or a long-range or elevated access point would explain them. It has no position; its findings stand.',
  },
  {
    code: 'G', label: 'Two groups',
    meaning: 'Heard strongly at two groups of places, and the readings of each fall off towards a transmitter of its own. One fixed access point could still be heard at both, so it is placed, but the position and radius may be neither radio\'s: two radios with this address, or one carried between the places, would explain the readings. Look at both places.',
  },
  {
    code: 'D', label: 'Placed with its device',
    meaning: 'Its readings were pooled with the other networks the same device broadcasts, which share one position. One that is also marked G was placed from the others\' readings alone.',
  },
  {
    code: 'E', label: 'Lower bound',
    meaning: 'The best estimate sits on the edge of the area searched: the transmitter is probably farther away than the coordinate.',
  },
  {
    code: 'A', label: 'Approximate',
    meaning: 'The solver stopped before converging, or the readings were too degenerate to solve cleanly. Treat the coordinate as approximate.',
  },
  {
    code: 'N', label: 'Other note',
    meaning: 'The estimator wrote a note this legend does not cover. It is in the POSITION_NOTES column of the CSV.',
  },
  {
    code: 'U', label: 'No position',
    meaning: 'Detected, but carrying no usable GPS-tied position. A gap in positioning, not in detection.',
  },
];

/*
  Notes that say nothing about how far to trust the coordinate: the method's
  own description, which every estimate from that method carries, a route that
  was good enough, and a search that widened and then found its peak.

  Trilateration's description was missing, so every fix it converged on was
  coded N, "Other note", for a note that qualifies nothing. The weighted
  centroid's is not here on purpose: it says the position must not be read as
  the transmitter's, which is a caveat.
*/
const BENIGN = [
  /^Maximum-likelihood fit\b/i,
  /^Least-squares fit of modelled ranges\b/i,
  /^The route deviated .* enough to determine/i,
  /lay outside the initial search area, which was expanded/i,
];

/** The code a note stands for, or null when it qualifies nothing. */
function noteCode(note: string): PositionCode | null {
  if (BENIGN.some(re => re.test(note))) return null;
  if (/^Moves with the rig/i.test(note)) return 'R';
  if (/^Heard at places too far apart/i.test(note)) return 'F';
  if (TWO_GROUPS_NOTE.test(note)) return 'G';
  if (/^Placed with its device/i.test(note)) return 'D';
  if (/effectively a straight line|may be mirrored|mirror/i.test(note)) return 'M';
  if (/did not move far enough|scatter of a stationary receiver|no baseline|too few to locate/i.test(note)) return 'S';
  if (/edge of the search area|lower bound on its distance/i.test(note)) return 'E';
  if (/without meeting the convergence|approximate|too degenerate/i.test(note)) return 'A';
  return 'N';
}

/**
 * The caveat codes for one access point, in legend order, each at most once.
 *
 * From the record's own flags first, so a caveat holds even where the
 * estimator wrote no note for it, then from the notes it did write.
 */
export function positionCodes(ap: any): PositionCode[] {
  const codes = new Set<PositionCode>();
  const moving = isMovingWithRig(ap);
  const positioned = !moving && coordinatePair(ap?.latitude, ap?.longitude) !== null;
  if (moving) codes.add(isHeardApart(ap) ? 'F' : 'R');
  else if (!positioned) codes.add('U');
  if (positioned && isMirrorAmbiguous(ap)) codes.add('M');
  if (positioned && isUnresolved(ap)) codes.add('S');
  if (positioned && isHeardAtTwoGroups(ap)) codes.add('G');
  if (isPlacedWithDevice(ap)) codes.add('D');
  for (const note of locationNotesOf(ap)) {
    const code = noteCode(note);
    // A note describes the estimate; with no estimate (R, F, U) only N still says something.
    if (code && (positioned || code === 'N' || code === 'R' || code === 'F')) codes.add(code);
  }
  return POSITION_CODES.map(c => c.code).filter(c => codes.has(c));
}

/** The codes as a table cell prints them: "M D", or "" for an unqualified estimate. */
export function positionCodeCell(ap: any): string {
  return positionCodes(ap).join(' ');
}
