/**
 * Readings of a sweep's per-subnet scope that the live notices and the report
 * must agree on. Pure, so both the event router and the PDF section use it.
 */

/**
 * Whether a sweep of a subnet probed its whole range without the ARP pre-filter.
 *
 * A failed ARP read narrows a QUICK sweep to a fallback sample, which is why it
 * is called "unsurveyed". A DEEP sweep ignores the pre-filter and probes every
 * address, so the same failure left its coverage untouched -- and calling that
 * subnet unsurveyed contradicted the "Probed 254 of 254" beside it. Read from
 * the figures when both are known, or from the engine's `discovery` label.
 */
export function probedWholeRange(inRange: number | null, probed: number | null, discovery: unknown): boolean {
  if (inRange !== null && probed !== null && inRange > 0 && probed === inRange) return true;
  return /^full range/i.test(String(discovery ?? '').trim());
}
