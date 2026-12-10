/**
 * What the rule set says about each host, as the LAN audit page asks it.
 *
 * One rule set, one answer per host — literally the same call the report makes.
 *
 * `getRiskLevel` used to run its own ladder: severities from a table, then a
 * fallback that scored by port number alone, where any of
 * 445/21/23/3389/5900/**22** open made a host HIGH. `riskEngine` has no rule for
 * port 22 at all, so a host whose only open port was SSH was HIGH on this screen
 * and absent from the report. A factory login the sweep demonstrated is on the
 * host record as `default_creds`, which `toHostInput` reads.
 */
import { useRef } from 'react';
import { assessHost, SEVERITY_ORDER, type Finding } from '../../lib/riskEngine';
import { toHostInput, worstOf } from '../../lib/report/archive';
import { severityClasses } from '../../lib/severityStyle';
import type { DiscoveredHost } from '../../stores/intrusionStore';

export function useHostAssessment() {
  // Assessed once per host object, not once per call site per render: a card,
  // its port badges, the filter and the two headline counts all ask, and the
  // page re-renders on every host event during a sweep. Host records are
  // replaced, never mutated, so object identity is a safe cache key.
  const cache = useRef(new WeakMap<DiscoveredHost, ReturnType<typeof assessHost>>());

  const hostFindings = (host: DiscoveredHost) => {
    let findings = cache.current.get(host);
    if (!findings) {
      findings = assessHost(toHostInput(host, false));
      cache.current.set(host, findings);
    }
    return findings;
  };

  /** The rule set's worst severity for a host, or null when it raises nothing. */
  const hostSeverity = (host: DiscoveredHost) => {
    const findings = hostFindings(host);
    return findings.length ? worstOf(findings).severity : null;
  };

  /**
   * Worst severity the rule set raises about one port of one host, or null when
   * it raises nothing.
   *
   * Findings name their port in the title, which is the only link back from a
   * finding to the row that produced it. Null is distinct from INFO: INFO would
   * claim the port was assessed and found unremarkable, and a port with no rule
   * was not assessed at all.
   */
  const portSeverity = (host: DiscoveredHost, port: number) => {
    const mine = hostFindings(host).filter(f => f.title.includes(`port ${port}`));
    return mine.length ? worstOf(mine).severity : null;
  };

  const riskStyle = (host: DiscoveredHost) => {
    const findings = hostFindings(host);
    if (findings.length === 0) {
      // Nothing the rule set raises. A host with no open ports is a different
      // statement from one whose ports raised nothing, so they read differently.
      return host.open_ports.length === 0
        ? { border: 'border-space-500/20', iconText: 'text-gray-500', bg: 'bg-transparent' }
        : { border: 'border-space-500/30', iconText: 'text-gray-400', bg: 'bg-transparent' };
    }
    const c = severityClasses(worstOf(findings).severity);
    return { border: c.border, iconText: c.text, bg: c.bg };
  };

  return { hostFindings, hostSeverity, portSeverity, riskStyle };
}

export type HostAssessment = ReturnType<typeof useHostAssessment>;

/**
 * A finding's title without the host it is about.
 *
 * The rule set's titles end in "— <hostname> (<ip>)" or "on <hostname> (<ip>)",
 * because in the report they stand alone in a table of every host. Under a card
 * or in the drawer that names the host already, the suffix is noise and pushes
 * what the finding is off the line.
 */
export function findingHeadline(f: Pick<Finding, 'title'>, ip: string): string {
  const at = f.title.lastIndexOf(ip);
  if (at < 0) return f.title;
  const head = f.title.slice(0, at);
  const cut = Math.max(head.lastIndexOf(' — '), head.lastIndexOf(' on '));
  return cut > 0 ? f.title.slice(0, cut) : f.title;
}

/** Worst first, and the higher score first within a severity, as the report orders them. */
export function byConcern(a: Finding, b: Finding): number {
  return (SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]) || (b.risk_score - a.risk_score);
}

/** First match wins, so the specific patterns come before the general ones. */
const DEVICE_ICONS: [RegExp, string][] = [
  [/Apple|macOS|iOS/i, 'Apple'],
  [/Android/i, 'Android'],
  [/Console|Nintendo|Xbox|PlayStation/i, 'Console'],
  [/TV|Media|Chromecast/i, 'TV'],
  [/Camera|NVR|DVR/i, 'Camera'],
  [/Printer/i, 'Printer'],
  [/Windows Server/i, 'Windows'],
  [/Database|MSSQL|Memcached|Cache/i, 'Database'],
  [/Virtual Machine|Hyper-V|VirtualBox|VMware/i, 'VM'],
  [/Docker|Container|Kubernetes/i, 'Docker'],
  [/Hypervisor|ESXi|Proxmox/i, 'Server'],
  [/IPMI|iLO|iDRAC|Server Management/i, 'Server'],
  [/Firewall|pfSense|FortiGate/i, 'Firewall'],
  [/IoT Device|IoT Smart/i, 'IoT'],
  [/Router|Cisco|MikroTik/i, 'Router'],
  [/Smart Speaker|Sonos|Alexa/i, 'Speaker'],
  [/IoT|Smart Device/i, 'IoT'],
  [/Storage|NAS|Synology|QNAP/i, 'NAS'],
  /*
    A randomised MAC says "a phone or tablet" and nothing about whose. It was
    drawn as Android, so every iPhone with private addressing on was too; Apple
    and Android are only named above, when the sweep found the platform itself.
  */
  [/Mobile Phone|Random MAC/i, 'Mobile'],
  [/Windows/i, 'Windows'],
  [/Linux|Unix|Raspberry/i, 'Linux'],
  [/Server/i, 'Server'],
];

/** The icon in `public/icons/devices/` for an OS string; `Unknown` when none matches. */
export function deviceIcon(os: string | null | undefined): string {
  const match = DEVICE_ICONS.find(([re]) => re.test(os || ''));
  return match ? match[1] : 'Unknown';
}
