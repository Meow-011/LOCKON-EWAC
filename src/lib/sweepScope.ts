/**
 * Readings of a sweep's per-subnet scope that the live notices and the report
 * must agree on. Pure, so both the event router and the PDF section use it.
 */

/**
 * Whether the engine planned the subnet's whole range without the ARP
 * pre-filter: its `discovery` label says so (DEEP, when ARP found nothing).
 * That is the plan, not what was probed -- see `probedWholeRange`.
 */
export function skippedPrefilter(discovery: unknown): boolean {
  return /^full range/i.test(String(discovery ?? '').trim());
}

/**
 * Whether a sweep of a subnet probed its whole range without the ARP pre-filter.
 *
 * A failed ARP read narrows a QUICK sweep to a fallback sample, which is why it
 * is called "unsurveyed". A DEEP sweep ignores the pre-filter and probes every
 * address, so the same failure left its coverage untouched -- and calling that
 * subnet unsurveyed contradicted the "Probed 254 of 254" beside it.
 *
 * Read from the figures. The `discovery` label describes the plan, so it was
 * only ever a fallback for a range of unrecorded size: read regardless of the
 * figures, a DEEP sweep stopped ten addresses in was printed as "the whole
 * range was probed directly" beside "Probed 10 of 254". A stopped subnet, one
 * whose probed figure is not recorded, and one probed short of its range did
 * not probe the whole range.
 */
export function probedWholeRange(
  inRange: number | null, probed: number | null, discovery: unknown, aborted = false,
): boolean {
  if (aborted || probed === null) return false;
  if (inRange !== null && inRange > 0) return probed >= inRange;
  return skippedPrefilter(discovery);
}
