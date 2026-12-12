/**
 * The KEY CRITICAL FINDINGS box on the executive summary: one line per issue
 * class that reached HIGH or CRITICAL.
 *
 * Why this is its own module.
 *
 * The box was a fixed list of six categories -- encryption, WPS, rogue AP,
 * service CVE, exposed service, default credentials -- written inline in the
 * summary. `service_config`, `snmp` and `segmentation` were never in it, so a
 * LAN audit whose only serious issue was an unauthenticated Redis (95), an
 * anonymous admin share (95), a secret-bearing web file (95), SMBv1 (85) or a
 * default SNMP community (70) printed CRITICAL + HIGH = 1 above a red box with
 * nothing in it. The headline said there was something to act on and the one
 * place that names it said nothing.
 *
 * So the box is driven by the categories present, not by a list: a category
 * with a sentence of its own gets it, and any other category at HIGH or above
 * gets a generic line, so a category added to the rule set later cannot vanish
 * from the summary the way these three did. Pure, so a test can walk every
 * category the rule set produces.
 */
import { SEVERITY_ORDER, type Finding, type Severity } from '../riskEngine';

const BULLET = '•';

const atLeast = (f: Finding, level: Severity) => SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[level];

/** Categories with a sentence of their own, in the order the box prints them. */
const BESPOKE: { category: string; line: (findings: Finding[]) => string | null }[] = [
  {
    category: 'encryption',
    line: fs => {
      const n = fs.filter(f => atLeast(f, 'HIGH')).length;
      return n > 0 ? `${n} access point(s) run encryption rated HIGH or CRITICAL by this rule set.` : null;
    },
  },
  {
    category: 'wps',
    line: fs => {
      const n = fs.filter(f => atLeast(f, 'HIGH')).length;
      // Only WPS 1.0 (or no stated version) reaches HIGH since rule set 9.
      return n > 0 ? `${n} access point(s) advertise WPS 1.0 or no later version and were not locked when heard. WPS 1.0 has no mandated PIN lockout, and a recovered PIN yields the passphrase regardless of its strength.` : null;
    },
  },
  {
    // Every rogue-AP finding, not only HIGH: a SUSPECTED rogue is ranked low on
    // purpose and is still the thing a reader most needs to hear about.
    category: 'rogue_ap',
    line: fs => {
      if (fs.length === 0) return null;
      // All three levels, so the parts add up to the total.
      const confirmed = fs.filter(f => f.confidence === 'CONFIRMED').length;
      const likely = fs.filter(f => f.confidence === 'LIKELY').length;
      const suspected = fs.filter(f => f.confidence === 'SUSPECTED').length;
      return `${fs.length} possible rogue access point(s) flagged (${confirmed} confirmed, ${likely} likely, ${suspected} suspected only - see the rogue-AP section).`;
    },
  },
  {
    category: 'service_cve',
    line: fs => {
      const high = fs.filter(f => atLeast(f, 'HIGH'));
      if (high.length === 0) return null;
      /*
        Two sources, told apart by confidence. A banner version match is LIKELY;
        an advisory inferred from the Windows version a host reported (EternalBlue,
        BlueKeep) or from a distribution build that may carry the fix is
        SUSPECTED. This said "from banner version matching only" over both.
      */
      const banner = high.filter(f => f.confidence !== 'SUSPECTED').length;
      const inferred = high.length - banner;
      // One finding per port since rule set 7, each naming all its CVEs.
      const parts = [
        banner ? `${banner} from a service's banner version` : '',
        inferred ? `${inferred} SUSPECTED only, inferred from the Windows version a host reported or from a distribution build that may already carry the fix` : '',
      ].filter(Boolean);
      return `${high.length} service port(s) with HIGH or CRITICAL CVE matches: ${parts.join('; ')}.`;
    },
  },
  {
    category: 'exposed_service',
    line: fs => {
      const n = fs.filter(f => atLeast(f, 'HIGH')).length;
      return n > 0 ? `${n} exposed service(s) whose reachability is itself the finding.` : null;
    },
  },
  {
    category: 'service_config',
    line: fs => {
      const n = fs.filter(f => atLeast(f, 'HIGH')).length;
      return n > 0
        ? `${n} service configuration finding(s) rated HIGH or CRITICAL by the service inspection, each observed on the service itself rather than inferred from a banner (listed under PRIORITISED FINDINGS).`
        : null;
    },
  },
  {
    category: 'snmp',
    line: fs => {
      const n = fs.filter(f => atLeast(f, 'HIGH')).length;
      return n > 0 ? `${n} host(s) answered SNMP with a well-known community string, disclosing device and network configuration to any caller.` : null;
    },
  },
  {
    // Every one: the check logged in with it, so it is demonstrated access.
    category: 'credentials',
    line: fs => (fs.length > 0
      ? `${fs.length} service(s) accepted a factory default login during the default credential check.`
      : null),
  },
];

const BESPOKE_CATEGORIES = new Set(BESPOKE.map(b => b.category));

export interface KeyFindingProvenance {
  anySimulated: boolean;
  allSimulated: boolean;
  simulatedCount: number;
}

/**
 * The lines of the box, each beginning with a bullet.
 *
 * Every category holding a finding at HIGH or above produces a line. The
 * provenance line, when there is one, comes last.
 */
export function keyFindingLines(findings: Finding[], provenance: KeyFindingProvenance): string[] {
  const byCategory = new Map<string, Finding[]>();
  for (const f of findings) {
    const bucket = byCategory.get(f.category);
    if (bucket) bucket.push(f);
    else byCategory.set(f.category, [f]);
  }

  const lines: string[] = [];
  for (const { category, line } of BESPOKE) {
    const text = line(byCategory.get(category) ?? []);
    if (text) lines.push(`${BULLET} ${text}`);
  }

  // Anything else that reached HIGH, by name, so it cannot drop out of the box.
  const others = [...byCategory.keys()].filter(c => !BESPOKE_CATEGORIES.has(c)).sort();
  for (const category of others) {
    const n = byCategory.get(category)!.filter(f => atLeast(f, 'HIGH')).length;
    if (n === 0) continue;
    const label = category.replace(/_/g, ' ').toUpperCase();
    lines.push(`${BULLET} ${n} finding(s) in ${label} rated HIGH or CRITICAL (listed under PRIORITISED FINDINGS).`);
  }

  if (provenance.anySimulated) {
    lines.push(
      provenance.allSimulated
        ? `${BULLET} PROVENANCE: every finding above is SIMULATED and is not field-verified.`
        : `${BULLET} PROVENANCE: findings from ${provenance.simulatedCount} simulated operation(s) are included above and are not field-verified.`
    );
  }
  return lines;
}
