/**
 * The antenna benchmark's 0-100 score, as four parts.
 *
 * The card printed a SCORE with nothing anywhere on screen saying what it was
 * made of; the weights lived in a comment beside the arithmetic. They are a
 * table now, and the card's number and the drawing that explains it are both
 * read from it, so the explanation cannot describe a different formula from
 * the one that produced the number.
 *
 * The arithmetic is unchanged from the inline version: AP count up to 40,
 * average RSSI up to 30, the weakest reading heard up to 20, the share of
 * excellent and good readings up to 10, summed, capped at 100 and rounded.
 */
import type { BenchmarkResult } from '../../lib/benchmarkDB';

const clamp01 = (v: number) => Math.max(0, Math.min(1, v));

export interface BenchmarkScorePart {
  key: 'aps' | 'average' | 'weakest' | 'strong';
  label: string;
  /** Points this part can give at most. The four add up to 100. */
  weight: number;
  /** When it gives none and when it gives all, in words, from the same numbers. */
  rule: string;
  /** How much of the weight a result earns, 0 to 1. */
  fraction: (b: BenchmarkResult) => number;
}

/** Access points heard at which the first part is full. */
export const BENCHMARK_FULL_APS = 50;
/** Average RSSI giving none, then all, of the second part. */
export const BENCHMARK_AVG_RSSI: [number, number] = [-90, -50];
/** Weakest RSSI heard giving none, then all, of the third: hearing fainter is better. */
export const BENCHMARK_WEAKEST_RSSI: [number, number] = [-50, -100];

const [AVG_ZERO, AVG_FULL] = BENCHMARK_AVG_RSSI;
const [WEAK_ZERO, WEAK_FULL] = BENCHMARK_WEAKEST_RSSI;

export const BENCHMARK_SCORE_PARTS: readonly BenchmarkScorePart[] = [
  {
    key: 'aps', label: 'APS HEARD', weight: 40,
    rule: `all at ${BENCHMARK_FULL_APS} APs or more`,
    fraction: b => Math.min(b.total_aps / BENCHMARK_FULL_APS, 1),
  },
  {
    key: 'average', label: 'AVERAGE SIGNAL', weight: 30,
    rule: `none at ${AVG_ZERO} dBm, all at ${AVG_FULL}`,
    fraction: b => (b.avg_rssi ? clamp01((b.avg_rssi - AVG_ZERO) / (AVG_FULL - AVG_ZERO)) : 0),
  },
  {
    key: 'weakest', label: 'WEAKEST HEARD', weight: 20,
    rule: `none at ${WEAK_ZERO} dBm, all at ${WEAK_FULL}`,
    fraction: b => (b.min_rssi ? clamp01((Math.abs(b.min_rssi) - Math.abs(WEAK_ZERO)) / (Math.abs(WEAK_FULL) - Math.abs(WEAK_ZERO))) : 0),
  },
  {
    key: 'strong', label: 'STRONG SHARE', weight: 10,
    rule: 'share excellent or good',
    fraction: b => (b.total_aps > 0 ? (b.band_excellent + b.band_good) / b.total_aps : 0),
  },
];

/** Each part's points for one result, unrounded. */
export function benchmarkScoreParts(b: BenchmarkResult): { part: BenchmarkScorePart; points: number }[] {
  return BENCHMARK_SCORE_PARTS.map(part => ({ part, points: b.total_aps === 0 ? 0 : part.fraction(b) * part.weight }));
}

/** The score the card prints: the parts summed, capped at 100, rounded. Nothing heard is 0. */
export function benchmarkScore(b: BenchmarkResult): number {
  if (b.total_aps === 0) return 0;
  const sum = benchmarkScoreParts(b).reduce((n, p) => n + p.points, 0);
  return Math.round(Math.min(100, sum));
}
