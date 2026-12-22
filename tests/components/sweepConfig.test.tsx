/**
 * The Sweep Configurator: the modes on the left, the selected one explained on
 * the right, and every port and number in that explanation read back out of the
 * engine.
 *
 *     npm run test:components
 *
 * Why this exists. The panel grew with its text and was centred, so with DEEP or
 * STEALTH selected on a short window its title and START SWEEP were pushed off
 * both edges. It was split in two so the explanation has room, and the
 * explanation now names ports, worker counts and timings. Those describe the
 * engine and the counts go into the report as the scope of a sweep, so they are
 * compared against the engine source here: the DEEP count drifted once already.
 */
import { describe, expect, test } from 'vitest';
import { useState } from 'react';
import { existsSync, readFileSync } from 'node:fs';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import { SweepConfigModal, type ScanMode } from '../../src/components/intrusion/SweepConfigModal';
import { defaultSelection, orderedSelection, readTypedRange } from '../../src/components/intrusion/sweepTargets';
import type { SweepTarget } from '../../src/types/engine';
import {
  BASE_TCP, DEEP_EXTRA_TCP, DEEP_UDP, HOST_WORKERS,
  STEALTH_HOST_GAP, STEALTH_PORT_GAP, STEALTH_TIMEOUT, TLS_CONNECTIONS, TLS_DEPRECATED_VERSIONS, TLS_PORTS,
  TLS_WEAK_FAMILIES, estimatedTime, portCount,
} from '../../src/components/intrusion/sweepModes';

const lan = readFileSync('engine/scanner/lan.py', 'utf8');
const probe = readFileSync('engine/scanner/lan_probe.py', 'utf8');

/** `{port: "Name", ...}` pairs out of a Python dict body. */
function pairs(body: string): [number, string][] {
  return [...body.matchAll(/(\d+):\s*"([^"]+)"/g)].map(m => [Number(m[1]), m[2]]);
}

function one(src: string, re: RegExp): string {
  const m = re.exec(src);
  if (!m) throw new Error(`not found in engine source: ${re}`);
  return m[1];
}

describe('the explanation matches the engine', () => {
  test('QUICK and STEALTH probe TARGET_PORTS', () => {
    expect(BASE_TCP).toEqual(pairs(one(probe, /TARGET_PORTS = \{([^}]*)\}/)));
  });

  test('DEEP adds the ports of the target_ports.update block', () => {
    expect(DEEP_EXTRA_TCP).toEqual(pairs(one(lan, /target_ports\.update\(\{([\s\S]*?)\}\)/)));
  });

  test('DEEP probes the UDP ports scan_host loops over, by the names UDP_SERVICE_MAP gives', () => {
    const ports = one(lan, /for uport in \[([^\]]*)\]/).split(',').map(Number);
    const names = new Map(pairs(one(probe, /UDP_SERVICE_MAP = \{([^}]*)\}/)));
    expect(DEEP_UDP).toEqual(ports.map(p => [p, names.get(p)]));
  });

  test('the card counts are 9, 44 and 9', () => {
    // 44: port 3000 (Grafana, Gitea, Node apps) joined DEEP, so its web check is offered.
    expect([portCount('QUICK'), portCount('DEEP'), portCount('STEALTH')]).toEqual([9, 44, 9]);
    expect(DEEP_EXTRA_TCP).toContainEqual([3000, 'Grafana/Node']);
  });

  test('the TLS ports, and no password or community string anywhere in the sweep', () => {
    // One ordered list in the engine (`lan_probe.TLS_PORTS`): the DEEP TLS check
    // inspects the first open one, in this order, and the host-level CVE pass
    // reads the same list.
    expect(TLS_PORTS).toEqual(one(probe, /^TLS_PORTS = \(([^)]*)\)/m).split(',').map(Number));
    expect(lan).toMatch(/for port in TLS_PORTS if port in open_tcp\]/);
    // Removed in v2.0.7. The explanation says no login is tried; this holds
    // the engine to it.
    expect(existsSync('engine/scanner/lan_credentials.py')).toBe(false);
    expect(probe).not.toMatch(/SNMP_COMMUNITIES/);
    expect(lan).not.toMatch(/default_creds|snmp_communities/);
  });

  test('the TLS check: what it tries, and how many connections that is, read from ssl_check.py', () => {
    /*
      The card said DEEP "reads the certificate". The check makes about 11 TLS
      connections to the port (review of v2.1.0, docs-operator finding 5),
      four of them hand-built hellos offering only RC4, 3DES, DES or EXPORT.
    */
    const ssl = readFileSync('engine/scanner/ssl_check.py', 'utf8');
    const names = (body: string) => [...body.matchAll(/\("([^"]+)",/g)].map(m => m[1]);
    expect(TLS_WEAK_FAMILIES).toEqual(names(one(ssl, /^WEAK_CIPHER_FAMILIES = \(([\s\S]*?)^\)/m)));
    expect(TLS_DEPRECATED_VERSIONS).toEqual(names(one(ssl, /for proto_name, proto_ver in \[([^\]]*)\]/)));
    // One connection per family and per version, on top of the negotiated suite's.
    expect(ssl).toMatch(/for family, spec in WEAK_CIPHER_FAMILIES:/);
    // deep_ssl_scan runs each check once: the certificate, the versions, the suites, HSTS.
    const calls = one(ssl, /def deep_ssl_scan\([^)]*\):[\s\S]*?\n((?: {4}report(?:\["\w+"\])? = check_\w+\(ip, port, timeout\)\r?\n)+)/)
      .trim().split('\n').map(l => /check_\w+/.exec(l)![0]);
    expect(calls).toEqual(['check_certificate', 'check_deprecated_tls', 'check_weak_ciphers', 'check_hsts']);
    expect(TLS_CONNECTIONS).toBe(1 + 2 + (1 + 6) + 1);
  });

  test('hosts at a time, and STEALTH spacing', () => {
    expect(HOST_WORKERS.QUICK).toBe(Number(one(lan, /self\.max_threads = (\d+)/)));
    expect(HOST_WORKERS.DEEP).toBe(Number(one(lan, /"DEEP":\s*\n\s*actual_threads = (\d+)/)));
    expect(HOST_WORKERS.STEALTH).toBe(Number(one(lan, /"STEALTH":\s*\n\s*actual_threads = (\d+)/)));
    expect(STEALTH_TIMEOUT).toBe(Number(one(lan, /STEALTH_TIMEOUT = ([\d.]+)/)));
    expect(STEALTH_PORT_GAP).toEqual(one(lan, /random\.uniform\(([\d., ]+)\)\)\s+# Random inter-port/).split(',').map(Number));
    expect(STEALTH_HOST_GAP).toEqual(one(lan, /if scan_mode == "STEALTH":\s*\n\s*time\.sleep\(_rnd\.uniform\(([\d., ]+)\)\)/).split(',').map(Number));
  });
});

const IN_USE: SweepTarget = {
  cidr: '10.0.0.0/24', address: '10.0.0.7', adapter: 'Wireless LAN adapter Wi-Fi',
  virtual: false, primary: true, narrowed_from: null,
};
const VMNET: SweepTarget = {
  cidr: '192.168.150.0/24', address: '192.168.150.1', adapter: 'Ethernet adapter VMware Network Adapter VMnet8',
  virtual: true, primary: false, narrowed_from: null,
};
const WIDE: SweepTarget = {
  cidr: '172.16.0.0/22', address: '172.16.1.9', adapter: 'Ethernet adapter Ethernet 2',
  virtual: false, primary: false, narrowed_from: '172.16.0.0/16',
};

/** The page's part, as IntrusionPage does it: `chosen` stays null until touched. */
function Harness({ initial = 'QUICK' as ScanMode, targets = [IN_USE, VMNET] as SweepTarget[] | null,
                   error = null as string | null, onStart = (_: string[]) => {} }) {
  const [mode, setMode] = useState<ScanMode>(initial);
  const [chosen, setChosen] = useState<string[] | null>(null);
  const [typed, setTyped] = useState<string[]>([]);
  const selected = orderedSelection(targets ?? [], typed, chosen ?? defaultSelection(targets ?? []));
  const current = () => chosen ?? defaultSelection(targets ?? []);
  return (
    <SweepConfigModal
      open targets={targets} targetsError={error} typedRanges={typed} selected={selected}
      onToggleTarget={c => setChosen(current().includes(c) ? current().filter(x => x !== c) : [...current(), c])}
      onAddRange={c => { setTyped([...typed, c]); setChosen([...current(), c]); }}
      onRemoveRange={c => { setTyped(typed.filter(x => x !== c)); setChosen(current().filter(x => x !== c)); }}
      onAutoDetect={() => setChosen(null)}
      scanMode={mode} onScanMode={setMode}
      onClose={() => {}} onStart={() => onStart(selected)}
    />
  );
}

const box = (cidr: string) => screen.getByRole('checkbox', { name: `Sweep ${cidr}` }) as HTMLInputElement;

const explanation = () => within(screen.getByTestId('mode-explanation'));

describe('the configurator', () => {
  test('explains the selected mode, and follows the selection', async () => {
    render(<Harness />);
    expect(explanation().getByRole('heading', { name: 'QUICK SWEEP' })).toBeTruthy();
    expect(explanation().queryByTestId('ports-UDP')).toBeNull();
    expect(screen.getByRole('button', { name: /QUICK SWEEP/ }).getAttribute('aria-pressed')).toBe('true');

    await userEvent.click(screen.getByRole('button', { name: /DEEP SCAN/ }));
    expect(explanation().getByRole('heading', { name: 'DEEP SCAN' })).toBeTruthy();
    expect(explanation().getByText('37 TCP + 7 UDP')).toBeTruthy();
    expect(explanation().getByTestId('ports-TCP').children).toHaveLength(37);
    expect(explanation().getByText(/TCP connection attempts on 37 ports and UDP queries on 7/)).toBeTruthy();
    expect(explanation().getByTestId('ports-UDP').children).toHaveLength(7);
    expect(explanation().getByText(/SNMPv3 discovery request, which carries no community string/)).toBeTruthy();

    await userEvent.click(screen.getByRole('button', { name: /STEALTH MODE/ }));
    expect(explanation().getByRole('heading', { name: 'STEALTH MODE' })).toBeTruthy();
    expect(explanation().getByText(/10× slower/)).toBeTruthy();
    expect(explanation().getByText(/fewer hosts/)).toBeTruthy();
  });

  test('every mode card states the count the engine probes', () => {
    render(<Harness />);
    for (const [name, count] of [[/QUICK SWEEP/, 9], [/DEEP SCAN/, 44], [/STEALTH MODE/, 9]] as const) {
      expect(within(screen.getByRole('button', { name })).getByText(`${count} PORTS`)).toBeTruthy();
    }
  });

  test('DEEP says what its TLS check sends, not only that it reads the certificate', () => {
    render(<Harness initial="DEEP" />);
    expect(explanation().getByText(
      'On the first open HTTPS port (443, 8443, 9443, 5986, 6443), reads the certificate and tests TLS 1.0 and 1.1, 6 weak cipher families and HSTS. It does not validate the chain.',
    )).toBeTruthy();
    expect(explanation().getByText(
      'About 11 TLS connections to the first open HTTPS port, some offering only weak ciphers, which an IDS may log as a TLS scan.',
    )).toBeTruthy();
    expect(explanation().queryByText(/^Reads the certificate/)).toBeNull();
  });

  test('no mode offers a login or community-string check', async () => {
    render(<Harness initial="DEEP" />);
    expect(screen.queryByTestId('default-creds-toggle')).toBeNull();
    expect(explanation().getByText(/no password or SNMP community string is tried/)).toBeTruthy();
    expect(explanation().getByText(/one SNMPv3 discovery request/)).toBeTruthy();
  });

  test('the estimate is written with a tilde, in a face that draws one', () => {
    render(<Harness initial="DEEP" />);
    const time = screen.getByTestId('estimated-time');
    expect(time.textContent).toBe('~3–5 MIN');
    expect(time.className).toMatch(/font-mono/);
    expect(estimatedTime('QUICK', 3)).toBe('~1–2 MIN');
    expect(estimatedTime('STEALTH', 1)).toBe('~5–15 MIN');
  });

  test('the panel is held inside the page, with the header and buttons outside the scroll', () => {
    render(<Harness initial="STEALTH" />);
    const dialog = screen.getByRole('dialog', { name: /sweep configurator/i });
    expect(dialog.className).toMatch(/max-h-full/);
    expect(dialog.className).toMatch(/flex-col/);
    const [header, body, footer] = Array.from(dialog.children);
    expect(header.textContent).toMatch(/SWEEP CONFIGURATOR/);
    expect(body.className).toMatch(/min-h-0/);
    expect(body.className).toMatch(/overflow-y-auto/);
    expect(within(footer as HTMLElement).getByRole('button', { name: 'START SWEEP' })).toBeTruthy();
  });
});

/*
  What the sweep covers. It covered every adapter's subnet without asking, so
  the VMware and Hyper-V networks on the development laptop were swept, and the
  laptop and its VMs reported, beside the Wi-Fi network being audited.
*/
describe('the networks to sweep', () => {
  test('the network in use is ticked; a virtual one is offered unticked and says what it is', async () => {
    let started: string[] = [];
    render(<Harness targets={[IN_USE, VMNET]} onStart={s => { started = s; }} />);
    expect(box('10.0.0.0/24').checked).toBe(true);
    expect(box('192.168.150.0/24').checked).toBe(false);
    const vm = box('192.168.150.0/24').closest('div')!.parentElement!;
    expect(vm.textContent).toMatch(/VIRTUAL/);
    expect(vm.textContent).toMatch(/VMnet8/);
    expect(vm.textContent).toMatch(/not the one being audited/);
    expect(box('10.0.0.0/24').closest('div')!.textContent).toMatch(/IN USE/);

    await userEvent.click(screen.getByRole('button', { name: 'START SWEEP' }));
    expect(started).toEqual(['10.0.0.0/24']);
  });

  test('ticking adds a network, in the order the list shows', async () => {
    let started: string[] = [];
    render(<Harness targets={[IN_USE, VMNET, WIDE]} onStart={s => { started = s; }} />);
    await userEvent.click(box('172.16.0.0/22'));
    await userEvent.click(screen.getByRole('button', { name: 'START SWEEP' }));
    expect(started).toEqual(['10.0.0.0/24', '172.16.0.0/22']);
    expect(screen.getByTestId('estimated-time')).toBeTruthy();
    expect(screen.getByText(/\(2 SUBNETS\)/)).toBeTruthy();
  });

  test('a wide adapter says the sweep covers the 1,024 addresses around this machine', () => {
    render(<Harness targets={[IN_USE, WIDE]} />);
    expect(box('172.16.0.0/22').closest('div')!.textContent).toMatch(/on 172\.16\.0\.0\/16.*1,024 addresses/);
  });

  test('with nothing ticked START is disabled and the footer says why', async () => {
    render(<Harness targets={[IN_USE]} />);
    await userEvent.click(box('10.0.0.0/24'));
    expect((screen.getByRole('button', { name: 'START SWEEP' }) as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText('Tick at least one network to sweep.')).toBeTruthy();
    expect(screen.queryByTestId('estimated-time')).toBeNull();
  });

  test('a typed range is added ticked, as the network it names, and can be removed', async () => {
    let started: string[] = [];
    render(<Harness targets={[IN_USE]} onStart={s => { started = s; }} />);
    await userEvent.type(screen.getByRole('textbox', { name: 'Add a range to sweep' }), '10.50.7.99/24{Enter}');
    expect(box('10.50.7.0/24').checked).toBe(true);
    expect(box('10.50.7.0/24').closest('div')!.parentElement!.textContent).toMatch(/TYPED/);
    await userEvent.click(screen.getByRole('button', { name: 'START SWEEP' }));
    expect(started).toEqual(['10.0.0.0/24', '10.50.7.0/24']);

    await userEvent.click(screen.getByRole('button', { name: 'Remove 10.50.7.0/24' }));
    expect(screen.queryByRole('checkbox', { name: 'Sweep 10.50.7.0/24' })).toBeNull();
  });

  test('a range that cannot be swept is refused with the reason', async () => {
    render(<Harness targets={[IN_USE]} />);
    const input = screen.getByRole('textbox', { name: 'Add a range to sweep' });
    await userEvent.type(input, '10.0.0.0/16{Enter}');
    expect(screen.getByRole('alert').textContent).toMatch(/At most 1,024 addresses per range/);
    await userEvent.clear(input);
    await userEvent.type(input, '10.0.0.300/24{Enter}');
    expect(screen.getByRole('alert').textContent).toMatch(/not an IPv4 range/);
    expect(readTypedRange('10.1.2.3')).toEqual({ error: 'Give a range with its prefix, such as 10.20.30.0/24.' });
    expect(readTypedRange('10.1.2.3/32')).toEqual({ error: 'A /31 or /32 has no host addresses to sweep.' });
    expect(readTypedRange(' 10.1.2.3/23 ')).toEqual({ cidr: '10.1.2.0/23' });
  });

  test('while the list is read, and when it cannot be, the page says so and a range can still be typed', () => {
    const { unmount } = render(<Harness targets={null} />);
    expect(screen.getByTestId('sweep-targets').textContent).toMatch(/Reading this machine's networks/);
    expect((screen.getByRole('button', { name: 'START SWEEP' }) as HTMLButtonElement).disabled).toBe(true);
    unmount();
    render(<Harness targets={[]} error="This machine's networks could not be read: OSError: x." />);
    expect(screen.getByTestId('sweep-targets').textContent).toMatch(/could not be read.*Type a range below/);
    expect(screen.getByRole('textbox', { name: 'Add a range to sweep' })).toBeTruthy();
  });

  test('without a default route, the first real adapter is ticked, never a virtual one', () => {
    expect(defaultSelection([VMNET, { ...WIDE }])).toEqual(['172.16.0.0/22']);
    expect(defaultSelection([VMNET])).toEqual([]);
    expect(defaultSelection([{ ...VMNET, primary: true }, WIDE])).toEqual(['172.16.0.0/22']);
  });
});
