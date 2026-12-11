/**
 * What a LAN sweep covers: the subnets the operator ticks in the Sweep
 * Configurator, and ranges typed in by hand.
 *
 * A sweep used to cover every adapter's subnet without asking. On a laptop with
 * VMware or WSL that meant the auditor's own virtual networks, and the laptop
 * itself, were swept and reported beside the network being audited. Now the
 * network carrying the default route is ticked, other real adapters are offered
 * unticked, and virtual ones are offered unticked and marked as such.
 */
import { parseCidr } from '../../lib/cidr';
import type { SweepTarget } from '../../types/engine';

/** The widest range one sweep covers: 1,024 addresses, as the engine's MAX_SWEEP_PREFIX. */
export const WIDEST_TYPED_PREFIX = 22;

function intToIp(n: number): string {
  return [24, 16, 8, 0].map(shift => (n >>> shift) & 255).join('.');
}

/**
 * A range typed by the operator, as the network it names (`10.1.2.77/24` is
 * `10.1.2.0/24`), or why it cannot be swept.
 */
export function readTypedRange(text: string): { cidr: string } | { error: string } {
  const value = text.trim();
  if (!value.includes('/')) {
    return { error: 'Give a range with its prefix, such as 10.20.30.0/24.' };
  }
  const parsed = parseCidr(value);
  if (!parsed) return { error: `${value} is not an IPv4 range such as 10.20.30.0/24.` };
  if (parsed.prefix > 30) return { error: 'A /31 or /32 has no host addresses to sweep.' };
  if (parsed.prefix < WIDEST_TYPED_PREFIX) {
    return {
      error: `At most 1,024 addresses per range (a /${WIDEST_TYPED_PREFIX}). `
        + 'Add a wider network as several ranges.',
    };
  }
  return { cidr: `${intToIp(parsed.network)}/${parsed.prefix}` };
}

/**
 * What is ticked before the operator touches anything: the subnet carrying the
 * default route, which is the network this machine is using. Without one, the
 * first real adapter's. Never a virtual adapter's.
 */
export function defaultSelection(targets: readonly SweepTarget[]): string[] {
  const primary = targets.find(t => t.primary && !t.virtual);
  if (primary) return [primary.cidr];
  const real = targets.find(t => !t.virtual);
  return real ? [real.cidr] : [];
}

/** The ticked ranges, in the order the list shows them: the first is swept as primary. */
export function orderedSelection(
  targets: readonly SweepTarget[], typed: readonly string[], chosen: readonly string[],
): string[] {
  const rows = [...targets.map(t => t.cidr), ...typed.filter(c => !targets.some(t => t.cidr === c))];
  return rows.filter(c => chosen.includes(c));
}
