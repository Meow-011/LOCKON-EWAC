/**
 * What a LAN sweep covers: the subnets the operator ticks in the Sweep
 * Configurator, and ranges typed in by hand.
 *
 * A sweep used to cover every adapter's subnet without asking. On a laptop with
 * VMware or WSL that meant the auditor's own virtual networks, and the laptop
 * itself, were swept and reported beside the network being audited. Now every
 * real network with a gateway is ticked, the one carrying the default route
 * first, and virtual ones are offered unticked and marked as such.
 */
import { parseCidr, ipInCidr } from '../../lib/cidr';
import type { SweepTarget, NetContext } from '../../types/engine';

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
 * What is ticked before the operator touches anything: every real network this
 * machine has a gateway on, the one carrying the default route first. Without
 * any, the first real adapter's. Never a virtual adapter's.
 *
 * It was the default route's network alone (v2.0.7), with the others offered
 * unticked. With Wi-Fi and Ethernet both up, or a second radio joined to the
 * network under audit, that swept half of what the operator was on, and nothing
 * on the page said the other half had been left out.
 *
 * `alsoAddresses` ticks the network holding any of them too: the address a
 * CONNECT & AUDIT join was given, whether or not its network has a gateway.
 * An engine that does not say which networks have a gateway (`has_gateway`
 * absent) gets the default route's network, as before.
 */
export function defaultSelection(
  targets: readonly SweepTarget[], alsoAddresses: readonly (string | null | undefined)[] = [],
): string[] {
  const real = targets.filter(t => !t.virtual);
  const gatewaysKnown = targets.some(t => t.has_gateway !== undefined);
  const also = alsoAddresses.filter((a): a is string => !!a);
  let picked = real.filter(t => t.primary || (gatewaysKnown && t.has_gateway)
    || also.some(a => ipInCidr(a, t.cidr)));
  if (picked.length === 0 && real.length > 0) picked = [real[0]];
  picked = [...picked.filter(t => t.primary), ...picked.filter(t => !t.primary)];
  return picked.map(t => t.cidr);
}

/**
 * The SSID a subnet is reached through, from the engine's list of wireless
 * adapters: the one whose own address is in it. Null for a wired network, an
 * adapter not associated, or an engine that does not list them.
 *
 * `via` is the address the sweep leaves from, the configurator row's `address`.
 * With two adapters on one range the first one found was named, which could be
 * the one the sweep does not go through, or a radio beside the wired adapter
 * that carries it. Given `via`, it is that adapter's SSID, or none if it is not
 * a radio.
 */
export function ssidOf(cidr: string, net: NetContext | null | undefined, via?: string | null): string | null {
  const radios = (net?.wireless_adapters ?? [])
    .filter(a => a.connected && a.local_ip && ipInCidr(a.local_ip, cidr));
  const adapter = via && ipInCidr(via, cidr) ? radios.find(a => a.local_ip === via) : radios[0];
  if (adapter) return adapter.ssid ?? null;
  // An engine without the list: its one SSID belongs to the network it describes.
  if (!net?.wireless_adapters && net?.connected && net.same_adapter !== false
      && net.local_ip && ipInCidr(net.local_ip, cidr)) {
    return net.ssid ?? null;
  }
  return null;
}

/**
 * Each subnet's SSID, for a sweep's chips and its session and archive records.
 * `targets` is the configurator's list, which says which adapter each range is
 * swept through.
 */
export function ssidsOf(
  cidrs: readonly string[], net: NetContext | null | undefined,
  targets?: readonly SweepTarget[] | null,
): Record<string, string | null> {
  return Object.fromEntries(cidrs.map(c => [c, ssidOf(c, net, viaOf(c, targets))]));
}

/** The address a sweep of `cidr` leaves from, when the configurator listed it. */
export function viaOf(cidr: string, targets: readonly SweepTarget[] | null | undefined): string | null {
  return (targets ?? []).find(t => t.cidr === cidr)?.address ?? null;
}

/** The ticked ranges, in the order the list shows them: the first is swept as primary. */
export function orderedSelection(
  targets: readonly SweepTarget[], typed: readonly string[], chosen: readonly string[],
): string[] {
  const rows = [...targets.map(t => t.cidr), ...typed.filter(c => !targets.some(t => t.cidr === c))];
  return rows.filter(c => chosen.includes(c));
}

/**
 * This machine's address on `cidr`: from the configurator's list of networks,
 * then the engine's wireless adapters, then the default route's own address.
 * With no subnet, the default route's address, the network in use. Null when
 * none is known, and the engine's default applies.
 */
export function addressOn(
  cidr: string | null, targets: readonly SweepTarget[] | null | undefined, net: NetContext | null | undefined,
): string | null {
  if (!cidr) return net?.local_ip ?? null;
  const target = (targets ?? []).find(t => t.cidr === cidr || ipInCidr(t.address, cidr));
  if (target) return target.address;
  const radio = (net?.wireless_adapters ?? []).find(a => a.local_ip && ipInCidr(a.local_ip, cidr));
  if (radio?.local_ip) return radio.local_ip;
  return net?.local_ip && ipInCidr(net.local_ip, cidr) ? net.local_ip : null;
}
