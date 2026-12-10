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
import { readFileSync } from 'node:fs';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import { SweepConfigModal, type ScanMode } from '../../src/components/intrusion/SweepConfigModal';
import {
  BASE_TCP, CRED_HTTP_PORTS, DEEP_EXTRA_TCP, DEEP_UDP, DEFAULT_CRED_PAIRS, HOST_WORKERS,
  SNMP_COMMUNITY_COUNT, STEALTH_HOST_GAP, STEALTH_PORT_GAP, STEALTH_TIMEOUT, TLS_PORTS,
  estimatedTime, portCount,
} from '../../src/components/intrusion/sweepModes';

const lan = readFileSync('engine/scanner/lan.py', 'utf8');
const probe = readFileSync('engine/scanner/lan_probe.py', 'utf8');
const creds = readFileSync('engine/scanner/lan_credentials.py', 'utf8');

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

  test('the card counts are 9, 43 and 9', () => {
    expect([portCount('QUICK'), portCount('DEEP'), portCount('STEALTH')]).toEqual([9, 43, 9]);
  });

  test('the TLS ports, SNMP communities and default credentials', () => {
    expect(TLS_PORTS).toEqual(one(lan, /p\["port"\] in \(([^)]*)\)\]/).split(',').map(Number));
    expect(SNMP_COMMUNITY_COUNT).toBe([...one(probe, /SNMP_COMMUNITIES = \[([^\]]*)\]/).matchAll(/"/g)].length / 2);
    expect(DEFAULT_CRED_PAIRS).toBe([...one(creds, /DEFAULT_CREDS = \[([\s\S]*?)\n {4}\]/).matchAll(/\(/g)].length);
    expect(CRED_HTTP_PORTS).toEqual(one(creds, /for http_port in \[([^\]]*)\]/).split(',').map(Number));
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

function Harness({ initial = 'QUICK' as ScanMode, subnets = [] as string[] }) {
  const [mode, setMode] = useState<ScanMode>(initial);
  const [creds, setCreds] = useState(false);
  return (
    <SweepConfigModal
      open subnets={subnets} activeSubnet="10.0.0.0/24" targetSubnet={null}
      scanMode={mode} onScanMode={setMode}
      checkDefaultCreds={creds} onCheckDefaultCreds={setCreds}
      onClose={() => {}} onStart={() => {}}
    />
  );
}

const explanation = () => within(screen.getByTestId('mode-explanation'));

describe('the configurator', () => {
  test('explains the selected mode, and follows the selection', async () => {
    render(<Harness />);
    expect(explanation().getByRole('heading', { name: 'QUICK SWEEP' })).toBeTruthy();
    expect(explanation().queryByTestId('ports-UDP')).toBeNull();
    expect(screen.getByRole('button', { name: /QUICK SWEEP/ }).getAttribute('aria-pressed')).toBe('true');

    await userEvent.click(screen.getByRole('button', { name: /DEEP SCAN/ }));
    expect(explanation().getByRole('heading', { name: 'DEEP SCAN' })).toBeTruthy();
    expect(explanation().getByText('36 TCP + 7 UDP')).toBeTruthy();
    expect(explanation().getByTestId('ports-TCP').children).toHaveLength(36);
    expect(explanation().getByTestId('ports-UDP').children).toHaveLength(7);
    expect(explanation().getByText(/community strings/)).toBeTruthy();

    await userEvent.click(screen.getByRole('button', { name: /STEALTH MODE/ }));
    expect(explanation().getByRole('heading', { name: 'STEALTH MODE' })).toBeTruthy();
    expect(explanation().getByText(/10× slower/)).toBeTruthy();
    expect(explanation().getByText(/fewer hosts/)).toBeTruthy();
  });

  test('every mode card states the count the engine probes', () => {
    render(<Harness />);
    for (const [name, count] of [[/QUICK SWEEP/, 9], [/DEEP SCAN/, 43], [/STEALTH MODE/, 9]] as const) {
      expect(within(screen.getByRole('button', { name })).getByText(`${count} PORTS`)).toBeTruthy();
    }
  });

  test('the credential warning sits by the checkbox, and the explanation says when it is on', async () => {
    render(<Harness initial="DEEP" />);
    const box = screen.getByTestId('default-creds-toggle');
    expect(box.closest('label')!.textContent).toMatch(/real login attempts/);
    expect(explanation().queryByText(/Credentials are on/)).toBeNull();

    await userEvent.click(box);
    expect(explanation().getByText(/Credentials are on: 8 factory logins/)).toBeTruthy();
  });

  test('the estimate is written with a tilde, in a face that draws one', () => {
    render(<Harness initial="DEEP" subnets={[]} />);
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
