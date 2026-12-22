/**
 * What each sweep mode does, as the Sweep Configurator explains it.
 *
 * Every number and list here describes the engine, and the port counts end up in
 * the report as the scope of the sweep, so they have to match it. They drifted
 * once already: seventeen DEEP ports were added and the card still said 30 TCP.
 * `tests/components/sweepConfig.test.tsx` reads them back out of
 * `engine/scanner/lan.py` and `lan_probe.py`.
 */
import type { ScanMode } from './SweepConfigModal';

export type Port = readonly [port: number, service: string];

/** `TARGET_PORTS` in engine/scanner/lan_probe.py: what QUICK and STEALTH probe. */
export const BASE_TCP: readonly Port[] = [
  [21, 'FTP'], [22, 'SSH'], [23, 'Telnet'], [80, 'HTTP'], [443, 'HTTPS'],
  [445, 'SMB'], [139, 'NetBIOS'], [3389, 'RDP'], [8080, 'HTTP-Alt'],
];

/** The `target_ports.update` block in `LANScanner.scan_host`: what DEEP adds. */
export const DEEP_EXTRA_TCP: readonly Port[] = [
  [25, 'SMTP'], [53, 'DNS'], [110, 'POP3'], [143, 'IMAP'],
  [3306, 'MySQL'], [5432, 'PostgreSQL'], [5900, 'VNC'],
  [6379, 'Redis'], [8443, 'HTTPS-Alt'], [27017, 'MongoDB'],
  [88, 'Kerberos'], [135, 'MSRPC'], [389, 'LDAP'], [636, 'LDAPS'],
  [1433, 'MSSQL'], [1521, 'Oracle DB'], [2049, 'NFS'], [3000, 'Grafana/Node'], [5000, 'Docker/Flask'],
  [5985, 'WinRM'], [5986, 'WinRM-HTTPS'], [6443, 'Kubernetes API'], [8000, 'HTTP-Dev'],
  [8888, 'Jupyter'], [9090, 'Prometheus'], [9200, 'Elasticsearch'], [9443, 'vSphere'],
  [11211, 'Memcached'],
];

/** The UDP ports DEEP probes on each live host, named as `UDP_SERVICE_MAP` names them. */
export const DEEP_UDP: readonly Port[] = [
  [53, 'DNS'], [123, 'NTP'], [137, 'NetBIOS-NS'], [161, 'SNMP'],
  [500, 'IKE/VPN'], [1900, 'SSDP'], [5353, 'mDNS'],
];

/** The ports whose certificate DEEP reads: the first of these open on a host. */
export const TLS_PORTS: readonly number[] = [443, 8443, 9443, 5986, 6443];

/** The weak cipher families the TLS check offers, one connection each: `WEAK_CIPHER_FAMILIES` in ssl_check.py. */
export const TLS_WEAK_FAMILIES: readonly string[] = ['RC4', '3DES', 'DES', 'EXPORT', 'NULL', 'anonymous'];

/** The deprecated versions it tries, one connection each: `check_deprecated_tls`. */
export const TLS_DEPRECATED_VERSIONS: readonly string[] = ['TLSv1.0', 'TLSv1.1'];

/**
 * The TLS connections the check makes to the port it reads (`deep_ssl_scan`):
 * the certificate, each deprecated version, the negotiated suite, each weak
 * family, and the HSTS request. 11. The card said it "reads the certificate",
 * which is one of them; some of the others offer only weak suites, and an IDS
 * may log the run as a TLS scan.
 */
export const TLS_CONNECTIONS = 1 + TLS_DEPRECATED_VERSIONS.length + 1 + TLS_WEAK_FAMILIES.length + 1;

/** Hosts probed at once: `max_threads`, and the DEEP and STEALTH overrides. */
export const HOST_WORKERS: Record<ScanMode, number> = { QUICK: 50, DEEP: 100, STEALTH: 10 };

/** STEALTH's spacing, in seconds: between ports, between hosts, and each port's timeout. */
export const STEALTH_PORT_GAP = [0.1, 0.5] as const;
export const STEALTH_HOST_GAP = [0.5, 2.0] as const;
export const STEALTH_TIMEOUT = 1.5;

export function tcpPorts(mode: ScanMode): readonly Port[] {
  return mode === 'DEEP' ? [...BASE_TCP, ...DEEP_EXTRA_TCP] : BASE_TCP;
}

export function udpPorts(mode: ScanMode): readonly Port[] {
  return mode === 'DEEP' ? DEEP_UDP : [];
}

/** The count on each mode's card, which the report repeats as the sweep's scope. */
export function portCount(mode: ScanMode): number {
  return tcpPorts(mode).length + udpPorts(mode).length;
}

export function estimatedTime(mode: ScanMode, subnetCount: number): string {
  const many = subnetCount > 2;
  if (mode === 'QUICK') return many ? '~1–2 MIN' : '~30 SEC–1 MIN';
  if (mode === 'DEEP') return many ? '~5–10 MIN' : '~3–5 MIN';
  return many ? '~10–30 MIN' : '~5–15 MIN';
}

const range = ([a, b]: readonly [number, number]) => `${a}–${b} s`;

export interface ModeDetail {
  title: string;
  /** One short line on the card: the right-hand side says the rest. */
  tagline: string;
  /** How the sweep runs, in order. */
  how: string[];
  /** What the hosts on the network see and may log. */
  seen: string[];
  /** When to choose it, and what it is not. */
  use: string;
  /** Shown as warnings beside the explanation. */
  cautions?: string[];
}

export const MODE_DETAIL: Record<ScanMode, ModeDetail> = {
  QUICK: {
    title: 'QUICK SWEEP',
    tagline: 'Fast inventory, 9 TCP ports',
    how: [
      `Probes only the addresses that answered ARP. If none did, only .1, .254 and this machine.`,
      `${HOST_WORKERS.QUICK} hosts at a time, all 9 ports of a host at once.`,
      'Reads banners, HTTP titles and the MAC vendor. No UDP, TLS, SNMP or SMB checks.',
    ],
    seen: [
      'A TCP connection attempt on each of the 9 ports of every live host.',
      'No logins of any kind.',
    ],
    use: 'A first inventory of what is on the network and which common services are open.',
  },
  DEEP: {
    title: 'DEEP SCAN',
    tagline: 'Full assessment, TCP and UDP',
    how: [
      'Probes the addresses that answered ARP. If none did, the whole range.',
      `${HOST_WORKERS.DEEP} hosts at a time, all TCP ports of a host at once.`,
      `On the first open HTTPS port (${TLS_PORTS.join(', ')}), reads the certificate and tests TLS 1.0 and 1.1, ${TLS_WEAK_FAMILIES.length} weak cipher families and HSTS. It does not validate the chain.`,
      'Probes the 7 UDP ports with a service-specific query each.',
      'Asks UDP 161 with one SNMPv3 discovery request, which carries no community string or password. An agent that speaks only SNMP v1/v2c does not answer it, so it is not found.',
      'If SMB (445) is open, reads the Windows version and whether signing is required from what the service volunteers, and asks whether it accepts SMBv1. No credential is sent.',
    ],
    seen: [
      `TCP connection attempts on ${BASE_TCP.length + DEEP_EXTRA_TCP.length} ports and UDP queries on ${DEEP_UDP.length}, per live host.`,
      `About ${TLS_CONNECTIONS} TLS connections to the first open HTTPS port, some offering only weak ciphers, which an IDS may log as a TLS scan.`,
      'No logins of any kind, and no password or SNMP community string is tried.',
    ],
    use: 'A vulnerability assessment: databases, remote access, directory services, APIs and certificates.',
  },
  STEALTH: {
    title: 'STEALTH MODE',
    tagline: 'Slow and spread out, for IDS tests',
    how: [
      'Probes the addresses that answered ARP, as QUICK does.',
      `${HOST_WORKERS.STEALTH} hosts at a time. Each host's ports in random order, one at a time.`,
      `${range(STEALTH_PORT_GAP)} between ports and ${range(STEALTH_HOST_GAP)} between hosts, ${STEALTH_TIMEOUT} s per port.`,
      'No UDP, TLS, SNMP or SMB checks.',
    ],
    seen: [
      'The same connection attempts as QUICK, spread over a much longer time.',
      'Still a pattern an IDS can correlate across a whole subnet: lower-noise, not invisible.',
    ],
    use: 'Checking your own monitoring: compare what your IDS logged against this run.',
    cautions: [
      'About 10× slower than QUICK SWEEP.',
      'May find fewer hosts than QUICK or DEEP.',
      'Discovery is not slowed down: it is the same for every mode (below).',
    ],
  },
};

/** What every mode does before probing, so it is said once. */
export const DISCOVERY =
  'Before probing, every mode sends one UDP datagram to each address in the range to fill '
  + 'the ARP table, then reads it. It also sends one SSDP, NetBIOS and mDNS query and listens '
  + 'for answers.';
