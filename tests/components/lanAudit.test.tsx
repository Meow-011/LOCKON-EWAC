/**
 * The LAN audit page end to end: starting a sweep, the per-host checks that had
 * no test of their own (web exposure, traceroute, the vulnerability scan),
 * SAVE TO ARCHIVE, the node report and the scan history.
 *
 *     npm run test:components
 *
 * Written against the single 2,700-line page before it was split into
 * components, so the split had something to answer to other than "it still
 * compiles". Every assertion is about what the operator sees or what reaches the
 * engine or the archive -- nothing here knows which file renders what.
 */
import { describe, expect, test, beforeEach, vi } from 'vitest';
import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import { MemoryRouter } from 'react-router-dom';
import { IntrusionPage } from '../../src/pages/IntrusionPage';
import { engineIPC } from '../../src/lib/ipc';
import { useIntrusionStore } from '../../src/stores/intrusionStore';
import { useReportStore } from '../../src/stores/reportStore';
import { usePassiveSigintStore } from '../../src/stores/passiveSigintStore';
import { useEngineStore } from '../../src/stores/engineStore';
import { sqlCalls } from './stubs/plugin-sql';
import { whenSql, resetSqlStub } from './stubs/plugin-sql';
import { whenInvoke, invoked } from './stubs/api-core';
import { attachLanAuditRouting } from './routing';

// The results are recorded by the router, as in the application.
attachLanAuditRouting();

function emit(event: string, data: Record<string, unknown>) {
  const listeners = (engineIPC as unknown as {
    listeners: Map<string, ((m: unknown) => void)[]>;
  }).listeners;
  for (const h of [...(listeners.get(event) ?? [])]) h({ event, data, ts: 'test' });
}

const WEB = '10.0.0.80';
const SMB = '10.0.0.45';

function host(ip: string, ports: [number, string][]) {
  return {
    ip, hostname: `host-${ip}`, mac: null, vendor: null, os: 'Linux',
    open_ports: ports.map(([port, service]) => ({ port, service, banner: null })),
    status: 'up' as const,
  };
}

let sent: { cmd: string; args: any }[];
let stored: any[];
/** A write that succeeded: recorded, and in the archive the page reads, as `addReport` does. */
const keep = (r: any) => { stored.push(r); useReportStore.setState(s => ({ reports: [r, ...s.reports] })); };

function renderPage(sessions: Record<string, unknown>[] = []) {
  whenSql({ match: 'journal_mode', rows: [{ journal_mode: 'wal' }] });
  whenSql({ match: 'FROM scan_sessions', rows: sessions });
  whenSql({ match: 'scan_sessions', rows: [] });
  whenSql({ match: 'FROM intrusion_ports', rows: [] });
  whenSql({ match: 'FROM intrusion_hosts', rows: [] });
  whenSql({ match: 'intel_reports', rows: [] });
  (engineIPC as unknown as { send: unknown }).send = async (cmd: string, args?: unknown) => {
    sent.push({ cmd, args });
  };
  return render(<MemoryRouter><IntrusionPage /></MemoryRouter>);
}

async function openHost(ip: string) {
  const address = await screen.findByText(ip);
  let node: HTMLElement | null = address;
  let button: HTMLButtonElement | undefined;
  while (node && !button) {
    button = [...node.querySelectorAll('button')]
      .find(b => /analyze node/i.test(b.textContent ?? '')) as HTMLButtonElement | undefined;
    node = node.parentElement;
  }
  await userEvent.click(button!);
}

/** The drawer's CHECKS, which are in its body now rather than folded away at its foot. */
async function openActions() {
  await screen.findByTestId('host-checks');
}

beforeEach(() => {
  resetSqlStub();
  sent = [];
  stored = [];
  useReportStore.setState({ reports: [], addReport: async (r: any) => { keep(r); } } as any);
  useIntrusionStore.setState({
    hosts: {
      [WEB]: host(WEB, [[80, 'http']]),
      [SMB]: host(SMB, [[445, 'smb']]),
    },
    targetSubnet: '10.0.0.0/24',
    subnets: [],
    // As the engine lists them: the network in use and a VMware one.
    sweepTargets: [
      { cidr: '10.0.0.0/24', address: '10.0.0.7', adapter: 'Wireless LAN adapter Wi-Fi', virtual: false, primary: true, narrowed_from: null },
      { cidr: '192.168.150.0/24', address: '192.168.150.1', adapter: 'Ethernet adapter VMware Network Adapter VMnet8', virtual: true, primary: false, narrowed_from: null },
    ],
    sweepTargetsError: null,
    sweepScopes: {},
    sweepAborted: false,
    currentSessionId: 'S-LAN',
    isActive: false,
    allSubnetsProgress: null,
    disappearedDevices: [],
  });
  usePassiveSigintStore.getState().reset();
});

describe('the host cards', () => {
  test('sit in one grid, not a grid inside a grid', async () => {
    // Two nested grids put the cards three-up inside a third of the page, so
    // each card was a ninth of it and the address was cut to "19".
    renderPage();
    const card = (await screen.findByText(WEB)).closest('.grid')!;
    expect(card).toBeTruthy();
    expect(card.parentElement?.closest('.grid')).toBeNull();
    expect(within(card as HTMLElement).getByText(SMB)).toBeTruthy();
  });
});

describe('starting a sweep', () => {
  test('DEEP offers no password or community-string check, and asks the engine for none', async () => {
    // Removed in v2.0.7: trying logins on a client's devices can lock accounts
    // and goes past an audit. Nothing to tick, and nothing sent.
    renderPage();
    await userEvent.click(screen.getByRole('button', { name: /^START SWEEP$/i }));
    await userEvent.click(screen.getByRole('button', { name: /DEEP SCAN/i }));
    expect(screen.queryByTestId('default-creds-toggle')).toBeNull();
    expect(screen.queryByText(/CHECK DEFAULT CREDENTIALS/)).toBeNull();
    expect(screen.getByTestId('mode-explanation').textContent).toMatch(/no password or SNMP community string is tried/);
    await userEvent.click(within(await screen.findByRole('dialog', { name: 'Sweep configurator' })).getByRole('button', { name: 'START SWEEP' }));

    await waitFor(() => expect(sent.find(s => s.cmd === 'start_intrusion')).toBeTruthy());
    const start = sent.find(s => s.cmd === 'start_intrusion')!;
    expect(start.args.scan_mode).toBe('DEEP');
    expect('check_default_credentials' in start.args).toBe(false);
    expect(start.args.session_id).toMatch(/^SCAN-/);
  });

  test('the archive records that the sweep tried no password', async () => {
    // The method appendix tells these apart from older DEEP sweeps, which tried
    // six SNMP community strings and, when ticked, factory logins.
    renderPage();
    await userEvent.click(screen.getByRole('button', { name: /^START SWEEP$/i }));
    await userEvent.click(screen.getByRole('button', { name: /DEEP SCAN/i }));
    await userEvent.click(within(await screen.findByRole('dialog', { name: 'Sweep configurator' })).getByRole('button', { name: 'START SWEEP' }));
    await waitFor(() => expect(sent.find(s => s.cmd === 'start_intrusion')).toBeTruthy());

    useIntrusionStore.setState({ hosts: { [WEB]: host(WEB, [[80, 'http']]) }, isActive: false });
    await userEvent.click(await screen.findByRole('button', { name: /SAVE TO ARCHIVE/i }));
    await waitFor(() => expect(stored).toHaveLength(1));
    expect(stored[0].rawData.credentialFree).toBe(true);
    expect('defaultCredentialCheck' in stored[0].rawData).toBe(false);
  });

  test('a new sweep drops the previous sweep\'s inspection results', async () => {
    renderPage();
    emit('vuln_scan_completed', {
      target: WEB, findings: [{ vuln: 'Exposed admin panel', severity: 'HIGH', description: 'x', port: 80, cve: 'N/A' }],
    });
    await userEvent.click(screen.getByRole('button', { name: /^START SWEEP$/i }));
    await userEvent.click(within(await screen.findByRole('dialog', { name: 'Sweep configurator' })).getByRole('button', { name: 'START SWEEP' }));
    // The sweep is running; stop it so the host list is back.
    useIntrusionStore.setState({ isActive: false });
    await openHost(WEB);
    expect(screen.queryByText(/Exposed admin panel/)).toBeNull();
  });

  /*
    The reset nulled the reports and the owners but left every panel's state
    where it was. With no owner recorded, every host "owned" the previous
    sweep's SUCCESS: a host nobody had inspected read "Every check ran, and none
    of them raised anything", "NO FINDING FROM THE CHECKS THAT RAN" and SCAN
    COMPLETED, with the old segmentation table and an empty route trace above it.
  */
  test('a new sweep shows no inspection as having run on any host', async () => {
    const TLS = '10.0.0.43';
    useIntrusionStore.setState({
      hosts: { [TLS]: host(TLS, [[443, 'https']]), [SMB]: host(SMB, [[445, 'smb']]) },
    });
    renderPage();
    await openHost(TLS);
    await openActions();
    await userEvent.click(screen.getByRole('button', { name: /TLS \/ CERTIFICATE INSPECTION/i }));
    emit('deep_ssl_scan_completed', { target: TLS, port: 443, cn: 'old.example', findings: [], inconclusive: [] });
    emit('vuln_scan_completed', { target: TLS, findings: [], ports_examined: [443] });
    await userEvent.click(screen.getByRole('button', { name: /^TRACE ROUTE$/i }));
    emit('traceroute_completed', { target: TLS, ok: true, analysis: [] });
    emit('vlan_scan_completed', { subnets_analyzed: 1, vlan_map: [], findings: [] });
    expect(await screen.findByText(/Every check ran/)).toBeTruthy();
    expect(screen.getByText(/NO FINDING FROM THE CHECKS THAT RAN/)).toBeTruthy();

    // A new sweep, of the same network.
    await userEvent.click(screen.getByRole('button', { name: /^START SWEEP$/i }));
    await userEvent.click(within(await screen.findByRole('dialog', { name: 'Sweep configurator' })).getByRole('button', { name: 'START SWEEP' }));
    useIntrusionStore.setState({
      isActive: false,
      hosts: { [TLS]: host(TLS, [[443, 'https']]), [SMB]: host(SMB, [[445, 'smb']]) },
    });

    for (const ip of [TLS, SMB]) {
      // The drawer is still open on the old host; the card is the one in the grid.
      const card = [...document.querySelectorAll('.grid')]
        .flatMap(g => within(g as HTMLElement).queryAllByText(ip))[0];
      let node: HTMLElement | null = card ?? null;
      let analyze: HTMLButtonElement | undefined;
      while (node && !analyze) {
        analyze = [...node.querySelectorAll('button')]
          .find(b => /analyze node/i.test(b.textContent ?? '')) as HTMLButtonElement | undefined;
        node = node.parentElement;
      }
      await userEvent.click(analyze!);
      await waitFor(() => expect(screen.getAllByText(ip).length).toBeGreaterThan(1));
      expect(screen.queryByText(/Every check ran/)).toBeNull();
      expect(screen.queryByText(/NO FINDING FROM THE CHECKS THAT RAN/)).toBeNull();
      expect(screen.queryByText(/SCAN COMPLETED/)).toBeNull();
      expect(screen.queryByText(/ROUTE TRACE/)).toBeNull();
      expect(screen.getByRole('button', { name: /ANALYZE VULNERABILITIES/i })).toBeTruthy();
      expect(screen.getByRole('button', { name: /^TRACE ROUTE$/i })).toBeTruthy();
      if (ip === TLS) {
        expect(screen.getByRole('button', { name: /TLS \/ CERTIFICATE INSPECTION/i })).toBeTruthy();
      }
    }
    expect(screen.getByRole('button', { name: /ANALYSE NETWORK SEGMENTATION/i })).toBeTruthy();
  });
});

describe('a sweep stopped before it finished', () => {
  /*
    HALT ended the sweep exactly as finishing did: the page and the archive
    then described what it had reached as the sweep.
  */
  test('HALT says so, and the archive carries it on every subnet record', async () => {
    useIntrusionStore.setState({
      isActive: true,
      sweepAborted: false,
      sweepScopes: {
        '10.0.0.0/24': {
          subnet: '10.0.0.0/24', addressesInRange: 254, addressesProbed: 40, skippedByArpFilter: 214,
          addressesNeverSwept: 0, arpReadError: null, scanMode: 'QUICK', discovery: 'ARP', caveat: '',
        },
      },
    });
    renderPage();
    await userEvent.click(screen.getByRole('button', { name: /STOP SWEEP/i }));
    expect(sent.map(s => s.cmd)).toContain('stop_intrusion');
    expect(await screen.findByTestId('sweep-stopped')).toBeTruthy();

    await userEvent.click(await screen.findByRole('button', { name: /SAVE TO ARCHIVE/i }));
    await waitFor(() => expect(stored).toHaveLength(1));
    const scopes = stored[0].rawData.sweepScopes;
    expect(scopes).toHaveLength(1);
    expect(scopes[0].aborted).toBe(true);
    expect(scopes[0].addressesInRange).toBe(254);
  });

  /*
    The session row was completed only by the engine's completion, which a sweep
    started before the halted run let go is dropped as another session's.
  */
  test('HALT completes the session row itself, as a stopped sweep', async () => {
    useIntrusionStore.setState({ isActive: true, sweepAborted: false, currentSessionId: 'halted-1',
      sweepScopes: { '10.0.0.0/24': { subnet: '10.0.0.0/24', addressesProbed: 40 }, '10.1.0.0/24': { subnet: '10.1.0.0/24', finished: true } } as any });
    renderPage();
    const hostCount = Object.keys(useIntrusionStore.getState().hosts).length;
    await userEvent.click(screen.getByRole('button', { name: /STOP SWEEP/i }));
    await waitFor(() => {
      const done = sqlCalls.find(c => c.sql.includes('SET completed_at'));
      expect(done?.args).toEqual([hostCount, 'halted-1',
        JSON.stringify({ stopped: true, finished: ['10.1.0.0/24'], unfinished: [] })]);
    });
  });

  test('while additional subnets are swept the bar stays full and says so', async () => {
    useIntrusionStore.setState({
      isActive: true, progress: 100, scannedCount: 10, totalCount: 10,
      allSubnetsProgress: { scanned: 34, total: 264 },
    });
    renderPage();
    expect(screen.getByText('[100%]')).toBeTruthy();
    expect((await screen.findByTestId('additional-subnets')).textContent)
      .toMatch(/ADDITIONAL SUBNETS: 34 OF 264/);
  });

  test('a sweep that ran to its end shows no such notice', async () => {
    useIntrusionStore.setState({ sweepAborted: false });
    renderPage();
    await screen.findByText(WEB);
    expect(screen.queryByTestId('sweep-stopped')).toBeNull();
  });
});

describe('the subnet shown', () => {
  /*
    The page took the first subnet it was told about and never let go: the
    effect set it only while it was still empty. Sweep network A, then B --
    CONNECT & AUDIT, or just a new sweep after moving -- and every one of B's
    hosts was filtered out under A's subnet: NO TARGETS DETECTED, every count 0.
  */
  test('follows the sweep to another network', async () => {
    useIntrusionStore.setState({ subnets: ['10.0.0.0/24'] });
    renderPage();
    expect(await screen.findByText(WEB)).toBeTruthy();

    const B = '192.168.50.20';
    useIntrusionStore.setState({
      subnets: ['192.168.50.0/24'],
      targetSubnet: '192.168.50.0/24',
      hosts: { [B]: host(B, [[80, 'http']]) },
    });
    expect(await screen.findByText(B)).toBeTruthy();
    expect(screen.getByText('1 Nodes')).toBeTruthy();
  });

  test('keeps the subnet the operator picked while it is still one of the sweep\'s', async () => {
    const OTHER = '10.0.1.7';
    useIntrusionStore.setState({
      subnets: ['10.0.0.0/24', '10.0.1.0/24'],
      hosts: { [WEB]: host(WEB, [[80, 'http']]), [OTHER]: host(OTHER, [[22, 'ssh']]) },
    });
    renderPage();
    expect(await screen.findByText(WEB)).toBeTruthy();
    await userEvent.click(screen.getByRole('button', { name: '10.0.1.0/24' }));
    expect(await screen.findByText(OTHER)).toBeTruthy();
    // The list is re-announced with the same members: the choice stands.
    useIntrusionStore.setState({ subnets: ['10.0.0.0/24', '10.0.1.0/24'] });
    await waitFor(() => expect(screen.queryByText(WEB)).toBeNull());
    expect(screen.getByText(OTHER)).toBeTruthy();
  });
});

describe('the web exposure check', () => {
  test('is offered per web port, asks for that port, and reports an incomplete run as incomplete', async () => {
    renderPage();
    await openHost(WEB);
    await openActions();
    await userEvent.click(screen.getByRole('button', { name: /CHECK WEB EXPOSURE — PORT 80/i }));
    // No HTTPS seen on this host, so the missing-redirect check is not asked for.
    expect(sent).toContainEqual({ cmd: 'start_web_exposure', args: { target_ip: WEB, port: 80, https_available: false } });

    emit('web_exposure_started', { target: WEB, port: 80 });
    expect(await screen.findByText(/CHECKING PORT 80/)).toBeTruthy();

    emit('web_exposure_completed', {
      target: WEB, port: 80, complete: false, paths_attempted: 12, paths_answered: 9,
      findings: [{ path: '/.git/HEAD', severity: 'HIGH', evidence: 'ref: refs/heads/main', remediation: 'Block it.' }],
    });
    const panel = screen.getByTestId('web-exposure-80');
    expect(await within(panel).findByText(/1 FINDING\(S\)/)).toBeTruthy();
    expect(within(panel).getByText(/9\/12 PATHS TESTED/)).toBeTruthy();
    expect(within(panel).getByText('/.git/HEAD')).toBeTruthy();
    expect(within(panel).getByText(/Incomplete: absence of a finding/)).toBeTruthy();
    expect(within(panel).getByRole('button', { name: /RE-CHECK WEB EXPOSURE/i })).toBeTruthy();
  });

  test('says where the paths were asked when the server sent the check elsewhere', async () => {
    renderPage();
    await openHost(WEB);
    await openActions();
    emit('web_exposure_started', { target: WEB, port: 80 });
    emit('web_exposure_completed', {
      target: WEB, port: 80, complete: true, paths_attempted: 58, paths_answered: 58, findings: [],
      url: `https://${WEB}:443`, scheme: 'https',
      scheme_note: `Port 80 answered every request 301 to https://${WEB}/, so the paths were checked at https://${WEB}:443.`,
    });
    const panel = screen.getByTestId('web-exposure-80');
    expect(await within(panel).findByText(`ASKED AT https://${WEB}:443`)).toBeTruthy();
    expect(within(panel).getByText(/answered every request 301/)).toBeTruthy();
    expect(within(panel).queryByText(/Incomplete:/)).toBeNull();
  });

  test('a file the port served itself, beside the HTTPS run it followed, names its port', async () => {
    // Port 80 redirected most paths to 443 but served its own .env: both are in
    // the result, and the one on port 80 is not at the URL the panel names.
    renderPage();
    await openHost(WEB);
    await openActions();
    emit('web_exposure_started', { target: WEB, port: 80 });
    const env = { title: 'Environment file', path: '/.env', severity: 'CRITICAL', evidence: '2 variable(s)', remediation: 'Move it.' };
    emit('web_exposure_completed', {
      target: WEB, port: 80, complete: true, paths_total: 58, paths_attempted: 58, paths_answered: 58,
      url: `https://${WEB}:443`, scheme: 'https',
      scheme_note: `Port 80 redirected requests to HTTPS on the same address (34 of 58 request(s) got 301 to https://${WEB}/), so the paths were checked at https://${WEB}:443.`,
      findings: [{ ...env, port: 80 }, { ...env, port: 443 }],
    });
    const panel = screen.getByTestId('web-exposure-80');
    expect(await within(panel).findByText('2 FINDING(S)')).toBeTruthy();
    expect(within(panel).getAllByText('Environment file: /.env')).toHaveLength(2);
    expect(within(panel).getByText('(PORT 80)')).toBeTruthy();
    expect(within(panel).queryByText(/PORT 443\)/)).toBeNull();
  });

  test('is not offered on a host with no web port', async () => {
    renderPage();
    await openHost(SMB);
    await openActions();
    expect(screen.queryByRole('button', { name: /WEB EXPOSURE/i })).toBeNull();
    expect(screen.getByRole('button', { name: /SMB DEEP ENUMERATION/i })).toBeTruthy();
  });

  test('an incomplete run with no finding does not read NOTHING EXPOSED, and counts every path', async () => {
    renderPage();
    await openHost(WEB);
    await openActions();
    emit('web_exposure_started', { target: WEB, port: 80 });
    emit('web_exposure_completed', {
      target: WEB, port: 80, complete: false, findings: [],
      paths_total: 58, paths_attempted: 58, paths_answered: 55, paths_refused: 3,
      caveat: '3 of 58 request(s) got no usable answer (the server refused or failed: HTTP 503); those paths were not tested.',
    });
    const panel = screen.getByTestId('web-exposure-80');
    expect(await within(panel).findByText('NO FINDING (INCOMPLETE)')).toBeTruthy();
    expect(within(panel).queryByText('NOTHING EXPOSED')).toBeNull();
    expect(within(panel).getByText(/55\/58 PATHS TESTED/)).toBeTruthy();
    expect(within(panel).getByText(/refused or failed: HTTP 503/)).toBeTruthy();
  });

  test('STOP names its port, and a second start does not end the run', async () => {
    useIntrusionStore.setState({ hosts: { [WEB]: host(WEB, [[80, 'http'], [8080, 'http']]) } });
    renderPage();
    await openHost(WEB);
    await openActions();
    emit('web_exposure_started', { target: WEB, port: 8080 });
    const panel = screen.getByTestId('web-exposure-8080');
    await userEvent.click(await within(panel).findByRole('button', { name: /CHECKING PORT 8080.*CLICK TO STOP/ }));
    expect(sent).toContainEqual({ cmd: 'stop_web_exposure', args: { target_ip: WEB, port: 8080 } });
    // The engine's answer to a second start is about that start, not the run.
    emit('web_exposure_error', { target: WEB, port: 8080, already_running: true, message: 'A web exposure check is already running for this service.' });
    expect(within(panel).getByRole('button', { name: /CHECKING PORT 8080/ })).toBeTruthy();
    expect(within(panel).queryByText(/already running/)).toBeNull();
  });

  test('a port is told the host serves HTTPS only by another port', async () => {
    // 8443 open in plain HTTP was told HTTPS was available because 8443 itself was open.
    useIntrusionStore.setState({ hosts: { [WEB]: host(WEB, [[80, 'http'], [8443, 'http']]) } });
    renderPage();
    await openHost(WEB);
    await openActions();
    await userEvent.click(screen.getByRole('button', { name: /CHECK WEB EXPOSURE — PORT 8443/i }));
    expect(sent).toContainEqual({ cmd: 'start_web_exposure', args: { target_ip: WEB, port: 8443, https_available: false } });
    await userEvent.click(screen.getByRole('button', { name: /CHECK WEB EXPOSURE — PORT 80$/i }));
    expect(sent).toContainEqual({ cmd: 'start_web_exposure', args: { target_ip: WEB, port: 80, https_available: true } });
  });
});

describe('the route trace', () => {
  test('streams hops, then the analysis, under the host that was traced', async () => {
    renderPage();
    await openHost(WEB);
    await openActions();
    await userEvent.click(screen.getByRole('button', { name: /^TRACE ROUTE$/i }));
    expect(sent).toContainEqual({ cmd: 'start_traceroute', args: { target_ip: WEB } });
    expect(await screen.findByText(/TRACING\.\.\./)).toBeTruthy();

    emit('traceroute_hop', { hop: 1, ip: '10.0.0.1', avg_rtt: 2 });
    emit('traceroute_hop', { hop: 2, ip: WEB, avg_rtt: 3, is_target: true });
    emit('traceroute_completed', { target: WEB, ok: true, analysis: [{ type: 'nat', message: 'NAT boundary at hop 1' }] });

    expect(await screen.findByText('2 HOPS')).toBeTruthy();
    expect(screen.getByText(/NAT boundary at hop 1/)).toBeTruthy();
    expect(screen.getByRole('button', { name: /TRACE AGAIN \(2 HOPS\)/i })).toBeTruthy();
  });

  test('a trace that did not run goes back to idle and says why', async () => {
    renderPage();
    await openHost(WEB);
    await openActions();
    await userEvent.click(screen.getByRole('button', { name: /^TRACE ROUTE$/i }));
    emit('traceroute_completed', { target: WEB, ok: false, error: 'tracert not found' });
    expect(await screen.findByText(/Traceroute did not run: tracert not found/)).toBeTruthy();
    expect(screen.getByRole('button', { name: /^TRACE ROUTE$/i })).toBeTruthy();
  });

  test('clicking while it runs stops it', async () => {
    renderPage();
    await openHost(WEB);
    await openActions();
    await userEvent.click(screen.getByRole('button', { name: /^TRACE ROUTE$/i }));
    await userEvent.click(screen.getByRole('button', { name: /CLICK TO STOP/i }));
    expect(sent.map(s => s.cmd)).toContain('stop_traceroute');
  });
});

describe('the SMB enumeration', () => {
  test('a share an anonymous session reached reads OPEN ACCESS', async () => {
    /*
      The panel compared with 'FULL', which the engine never sends; it sends
      'OPEN' or 'DENIED'. Every share a null session got into read ACCESS DENIED.
    */
    renderPage();
    await openHost(SMB);
    await openActions();
    await userEvent.click(screen.getByRole('button', { name: /SMB DEEP ENUMERATION/i }));
    emit('smb_enum_completed', { target: SMB, shares: [{ name: 'Public', access: 'OPEN' }, { name: 'C$', access: 'DENIED' }] });
    expect(await screen.findByText('OPEN ACCESS')).toBeTruthy();
    expect(screen.getAllByText('ACCESS DENIED')).toHaveLength(1);
  });
});

describe('the vulnerability scan', () => {
  test('sends the open ports, and an engine refusal is not shown as a clean result', async () => {
    renderPage();
    await openHost(WEB);
    await openActions();
    await userEvent.click(screen.getByRole('button', { name: /ANALYZE VULNERABILITIES/i }));
    expect(sent).toContainEqual({ cmd: 'start_vuln_scan', args: { target_ip: WEB, open_ports: [80] } });

    emit('vuln_scan_completed', { target: WEB, findings: [], error: 'policy refused' });
    expect(await screen.findByText(/Vulnerability scan did not run: policy refused/)).toBeTruthy();
    expect(screen.queryByText(/NO FINDING FROM THE CHECKS THAT RAN/)).toBeNull();
    expect(screen.getByRole('button', { name: /ANALYZE VULNERABILITIES/i })).toBeTruthy();
  });

  /*
    The drawer printed `vuln_engine.py`'s own severity label while the report
    scored the same observation through the rule set, so Telnet read MEDIUM on
    screen and HIGH (85) in the PDF, and an outdated OpenSSH banner the other
    way round.
  */
  test('each finding carries the rule set\'s severity, not the engine\'s label', async () => {
    renderPage();
    await openHost(WEB);
    emit('vuln_scan_completed', {
      target: WEB,
      findings: [
        { code: 'telnet_cleartext', vuln: 'TELNET CLEARTEXT', severity: 'MEDIUM', port: 23, description: 'telnet', cve: 'N/A' },
        { code: 'ssh_openssh_outdated', vuln: 'OPENSSH OUTDATED', severity: 'HIGH', port: 22, description: 'ssh', cve: 'N/A' },
        { code: 'mysql_exposed', vuln: 'MYSQL EXPOSED', severity: 'LOW', port: 3306, description: 'mysql', cve: 'N/A' },
        { code: 'smb_signing', vuln: 'SMB SIGNING', severity: 'HIGH', port: 445, description: 'smb', cve: 'N/A' },
      ],
    });
    const badge = async (title: string) => {
      const heading = await screen.findByText(title);
      return within(heading.parentElement as HTMLElement).getByText(/^(CRITICAL|HIGH|MEDIUM|LOW|INFO)$/).textContent;
    };
    expect(await badge('TELNET CLEARTEXT')).toBe('HIGH');
    expect(await badge('OPENSSH OUTDATED')).toBe('MEDIUM');
    expect(await badge('MYSQL EXPOSED')).toBe('MEDIUM');
    expect(await badge('SMB SIGNING')).toBe('MEDIUM');
  });

  test('an empty result names the ports it checked and the ones it could not', async () => {
    renderPage();
    await openHost(WEB);
    emit('vuln_scan_completed', { target: WEB, findings: [], ports_examined: [80], ports_without_a_check: [8081] });
    expect(await screen.findByText(/NO FINDING FROM THE CHECKS THAT RAN/)).toBeTruthy();
    expect(screen.getByText(/were open but not examined|was open but not examined/)).toBeTruthy();
  });

  test('a web port whose exposure check did not test every path is named, with or without findings', async () => {
    renderPage();
    await openHost(WEB);
    const incomplete = [{ port: 80, caveat: 'Every request was answered 400, so this check could not tell.' }];
    emit('vuln_scan_completed', { target: WEB, findings: [], ports_examined: [], ports_incomplete: incomplete });
    const note = await screen.findByTestId('vuln-incomplete-ports');
    expect(within(note).getByText(/Port 80 was not fully checked for exposed files/)).toBeTruthy();
    expect(note.textContent).toMatch(/answered 400/);
    // The port has a check behind it; the check did not finish.
    expect(screen.queryByText(/No port on this host has a check behind it/)).toBeNull();
    expect(screen.getByText(/No port was checked in full/)).toBeTruthy();

    emit('vuln_scan_completed', {
      target: WEB, ports_examined: [], ports_incomplete: incomplete,
      findings: [{ vuln: 'Plain HTTP not redirected to HTTPS', code: 'web_http_no_https_redirect', port: 80, description: 'x', cve: 'CWE-319' }],
    });
    expect(await screen.findByText(/VULNERABILITY SCAN FINDINGS/)).toBeTruthy();
    expect(screen.getByTestId('vuln-incomplete-ports').textContent).toMatch(/Port 80 was not fully checked/);
  });

  test('clicking while it runs stops it, and the result says it was stopped', async () => {
    renderPage();
    await openHost(WEB);
    await openActions();
    await userEvent.click(screen.getByRole('button', { name: /ANALYZE VULNERABILITIES/i }));
    emit('vuln_scan_started', { target: WEB });
    await userEvent.click(await screen.findByRole('button', { name: /SCANNING VULNERABILITIES.*CLICK TO STOP/ }));
    expect(sent).toContainEqual({ cmd: 'stop_vuln_scan', args: { target_ip: WEB } });

    emit('vuln_scan_completed', {
      target: WEB, findings: [], ports_examined: [], halted: true,
      ports_incomplete: [{ port: 80, caveat: 'The scan was stopped before this port was checked.' }],
    });
    const note = await screen.findByTestId('vuln-incomplete-ports');
    expect(note.textContent).toMatch(/The scan was stopped before every port was checked/);
    expect(screen.getByText(/No port was checked in full/)).toBeTruthy();
    expect(screen.getByRole('button', { name: /SCAN COMPLETED/i })).toBeTruthy();
  });

  test('a port whose every path was tested before STOP is named for its headers, not its files', async () => {
    /*
      Port 80 redirected to 443 and tested every path there; STOP came during
      port 80's header check. 443 read "was not fully checked for exposed
      files" under the .env found on it.
    */
    renderPage();
    await openHost(WEB);
    emit('vuln_scan_completed', {
      target: WEB, ports_examined: [80], halted: true,
      ports_incomplete: [{ port: 443, reached: true, exposure_complete: true,
        caveat: 'Every path was tested for exposed files; the scan was stopped before the header check.' }],
      findings: [{ vuln: 'Exposed Environment file: /.env', code: 'web_exposure_critical', port: 443, description: 'x', cve: 'CWE-538' }],
    });
    const note = await screen.findByTestId('vuln-incomplete-ports');
    expect(note.textContent).toMatch(/Port 443's response headers were not checked\. Every path was tested for exposed files/);
    expect(note.textContent).not.toMatch(/not fully checked for exposed files/);
    expect(note.textContent).toMatch(/The scan was stopped before every port was checked/);
  });
});

/*
  A check was cleared only by its own completion event. The replacement engine
  after a disconnect never sends one for the old engine's run, so the button
  stayed on SCANNING / TRACING with no way back but a reload.
*/
describe('an engine that goes away mid-check', () => {
  test('releases the vulnerability scan and the trace, and says they were interrupted', async () => {
    renderPage();
    await openHost(WEB);
    await openActions();
    await userEvent.click(screen.getByRole('button', { name: /ANALYZE VULNERABILITIES/i }));
    emit('vuln_scan_started', { target: WEB });
    await userEvent.click(screen.getByRole('button', { name: /^TRACE ROUTE$/i }));
    expect(await screen.findByText(/SCANNING VULNERABILITIES/)).toBeTruthy();
    expect(screen.getByText(/TRACING ROUTE/)).toBeTruthy();

    emit('disconnected', {});

    expect(await screen.findByRole('button', { name: /ANALYZE VULNERABILITIES/i })).toBeTruthy();
    expect(screen.getByRole('button', { name: /^TRACE ROUTE$/i })).toBeTruthy();
    expect(screen.getByText(/engine disconnected.*interrupted/i)).toBeTruthy();
  });

  test('ends the segmentation check with a reason rather than a spinner', async () => {
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: /ANALYSE NETWORK SEGMENTATION/i }));
    expect(await screen.findByText(/PROBING SEGMENT BOUNDARIES/)).toBeTruthy();
    emit('disconnected', {});
    await waitFor(() => expect(screen.queryByText(/PROBING SEGMENT BOUNDARIES/)).toBeNull());
    expect(screen.getAllByText(/engine disconnected/i).length).toBeGreaterThan(0);
  });
});

describe('archiving', () => {
  test('SAVE TO ARCHIVE freezes the inspection results into the archive', async () => {
    renderPage();
    emit('vuln_scan_completed', {
      target: WEB, findings: [{ vuln: 'Exposed admin panel', severity: 'HIGH', description: 'x', port: 80, cve: 'N/A' }],
      ports_examined: [80],
    });
    emit('web_exposure_started', { target: WEB, port: 80 });
    emit('web_exposure_completed', { target: WEB, port: 80, complete: true, findings: [] });
    emit('smb_enum_completed', { target: SMB, smbv1_enabled: false, shares: [] });

    await userEvent.click(await screen.findByRole('button', { name: /SAVE TO ARCHIVE/i }));
    await waitFor(() => expect(stored).toHaveLength(1));
    const r = stored[0];
    expect(r.type).toBe('INTRUSION');
    expect(r.targetName).toBe('10.0.0.0/24');
    expect(r.summary.totalNodes).toBe(2);
    expect(r.rawData.sessionId).toBe('S-LAN');
    const obs = r.rawData.serviceObservations;
    expect(obs.find((o: any) => o.target === WEB && o.findings?.[0]?.vuln === 'Exposed admin panel')).toBeTruthy();
    expect(obs.find((o: any) => o.source === 'web_exposure' && o.port === 80 && o.complete === true)).toBeTruthy();
    expect(r.rawData.smbEnum.target).toBe(SMB);
  });

  test('every host inspected reaches the archive, not only the last', async () => {
    /*
      The drawer shows the latest SMB, TLS and trace result, and the archive
      used to carry exactly that: inspect two hosts and the report raised the
      second.
    */
    renderPage();
    emit('smb_enum_completed', { target: SMB, smbv1_enabled: true, shares: [] });
    emit('smb_enum_completed', { target: WEB, smbv1_enabled: true, shares: [] });
    emit('deep_ssl_scan_completed', { target: SMB, port: 443, expired: true });
    emit('deep_ssl_scan_completed', { target: WEB, port: 8443, expired: true });

    await userEvent.click(await screen.findByRole('button', { name: /SAVE TO ARCHIVE/i }));
    await waitFor(() => expect(stored).toHaveLength(1));
    const raw = stored[0].rawData;
    expect(raw.smbEnums.map((x: any) => x.target).sort()).toEqual([SMB, WEB].sort());
    expect(raw.tlsInspections.map((x: any) => `${x.target}:${x.port}`).sort()).toEqual([`${SMB}:443`, `${WEB}:8443`].sort());
    // The single fields stay, for an older build reading this archive.
    expect(raw.smbEnum.target).toBe(WEB);
  });

  /*
    The listeners lived in this page, so a TLS or segmentation check that
    finished while the operator was on another page reached nothing: not the
    screen when they came back, and not SAVE INTEL.
  */
  test('a TLS and a segmentation result that land while the page is closed are kept', async () => {
    const first = renderPage();
    first.unmount();

    emit('deep_ssl_scan_completed', { target: WEB, port: 443, expired: true });
    emit('vlan_scan_completed', { subnets_analyzed: 1, vlan_map: [], findings: [] });

    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: /SAVE TO ARCHIVE/i }));
    await waitFor(() => expect(stored).toHaveLength(1));
    const raw = stored[0].rawData;
    expect(raw.tlsInspections.map((x: any) => `${x.target}:${x.port}`)).toEqual([`${WEB}:443`]);
    expect(raw.segmentation?.subnets_analyzed).toBe(1);
  });

  /*
    The early return counted the hosts the filter and the search left on
    screen, while the archive is built from every host of the sweep. A search
    that matched nothing turned SAVE INTEL into a button that did nothing.
  */
  test('SAVE TO ARCHIVE archives the sweep when the search hides every host', async () => {
    renderPage();
    expect(await screen.findByText('2 Nodes')).toBeTruthy();
    await userEvent.type(screen.getByPlaceholderText(/Search IP/), 'no-such-host');
    expect(screen.getByText('0 Nodes')).toBeTruthy();
    await userEvent.click(screen.getByRole('button', { name: /SAVE TO ARCHIVE/i }));
    await waitFor(() => expect(stored).toHaveLength(1));
    expect(stored[0].summary.totalNodes).toBe(2);
  });

  /*
    The button flipped to ARCHIVED on click, keyed on "a save was started",
    and stayed there while the write was in flight -- including when the write
    then failed.
  */
  test('SAVE TO ARCHIVE reads SAVED only once the write has succeeded', async () => {
    let finish!: () => void;
    useReportStore.setState({
      addReport: (r: any) => new Promise<void>(res => { finish = () => { keep(r); res(); }; }),
    } as any);
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: /SAVE TO ARCHIVE/i }));
    expect(await screen.findByRole('button', { name: /SAVING/i })).toBeTruthy();
    expect(screen.queryByRole('button', { name: /^SAVED/ })).toBeNull();
    finish();
    expect(await screen.findByRole('button', { name: /^SAVED \d{2}:\d{2}$/ })).toBeTruthy();
  });

  test('a failed write never reads SAVED', async () => {
    let fail!: () => void;
    useReportStore.setState({
      addReport: () => new Promise<void>((_, rej) => { fail = () => rej(new Error('disk full')); }),
    } as any);
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: /SAVE TO ARCHIVE/i }));
    expect(screen.queryByRole('button', { name: /^SAVED/ })).toBeNull();
    fail();
    expect(await screen.findByText(/ARCHIVE FAILED: this sweep was NOT stored \(disk full\)/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: /^SAVED/ })).toBeNull();
    expect(screen.getByRole('button', { name: /SAVE TO ARCHIVE/i })).toBeTruthy();
  });

  /*
    SAVE INTEL wrote a new archive on every press, and went back to reading
    SAVE INTEL a second and a half after each, so nothing stopped the same
    sweep reaching INTEL ARCHIVE twice -- and a merge of the two counted every
    host twice.
  */
  test('pressed again with nothing changed, it writes nothing and says the sweep is already there', async () => {
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: /SAVE TO ARCHIVE/i }));
    await waitFor(() => expect(stored).toHaveLength(1));
    await userEvent.click(screen.getByRole('button', { name: 'DONE' }));

    await userEvent.click(await screen.findByRole('button', { name: /^SAVED \d{2}:\d{2}$/ }));
    const panel = await screen.findByTestId('archive-next-steps');
    expect(panel.textContent).toMatch(/ALREADY IN THE ARCHIVE/);
    expect(panel.textContent).toMatch(/Nothing has changed since, so it was not saved again/);
    expect(stored).toHaveLength(1);
  });

  test('a new host turns SAVED back into SAVE TO ARCHIVE, and the next press writes it', async () => {
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: /SAVE TO ARCHIVE/i }));
    await waitFor(() => expect(stored).toHaveLength(1));
    await userEvent.click(screen.getByRole('button', { name: 'DONE' }));
    await screen.findByRole('button', { name: /^SAVED/ });

    act(() => useIntrusionStore.setState(s => ({ hosts: { ...s.hosts, '10.0.0.99': host('10.0.0.99', [[22, 'ssh']]) } })));
    await userEvent.click(await screen.findByRole('button', { name: /SAVE TO ARCHIVE/i }));
    await waitFor(() => expect(stored).toHaveLength(2));
    expect(stored[1].summary.totalNodes).toBe(3);
  });

  test('deleted from the ARCHIVE, it no longer reads SAVED', async () => {
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: /SAVE TO ARCHIVE/i }));
    await waitFor(() => expect(stored).toHaveLength(1));
    await userEvent.click(screen.getByRole('button', { name: 'DONE' }));
    await screen.findByRole('button', { name: /^SAVED/ });
    act(() => useReportStore.setState({ reports: [] }));
    expect(await screen.findByRole('button', { name: /SAVE TO ARCHIVE/i })).toBeTruthy();
  });

  test('a failed archive says nothing was stored', async () => {
    useReportStore.setState({ addReport: async () => { throw new Error('SQLITE_BUSY'); } } as any);
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: /SAVE TO ARCHIVE/i }));
    expect(await screen.findByText(/ARCHIVE FAILED: this sweep was NOT stored \(SQLITE_BUSY\)/)).toBeTruthy();
  });

  test('a node report is stored for that host alone', async () => {
    renderPage();
    await openHost(SMB);
    await openActions();
    await userEvent.click(screen.getByRole('button', { name: /EXPORT NODE REPORT/i }));
    await waitFor(() => expect(stored).toHaveLength(1));
    expect(stored[0].id).toMatch(/^NODE-10-0-0-45-/);
    expect(stored[0].rawData.hosts.map((h: any) => h.ip)).toEqual([SMB]);
    expect(await screen.findByText(/Sweep saved to the ARCHIVE\./)).toBeTruthy();
  });

  // UPDATE NOW between the sweep and SAVE gave the archive data the sweep was
  // never matched against, and a retest trusts that date.
  test('a sweep and a node report record the CVE data the sweep was matched against, not the newer', async () => {
    const data = (generated_at: string) => ({ generated_at, entry_count: 5000, source: 'NVD', origin: 'snapshot+seed' }) as any;
    useIntrusionStore.setState({ sweepCveData: data('2026-11-01T00:00:00Z') });
    useEngineStore.setState({ cveInfo: data('2026-12-20T00:00:00Z') });
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: /SAVE TO ARCHIVE/i }));
    await waitFor(() => expect(stored).toHaveLength(1));
    await openHost(SMB);
    await openActions();
    await userEvent.click(screen.getByRole('button', { name: /EXPORT NODE REPORT/i }));
    await waitFor(() => expect(stored).toHaveLength(2));
    expect(stored.map(r => r.rawData.cveData?.generated_at)).toEqual(['2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z']);
    useIntrusionStore.setState({ sweepCveData: null });
    useEngineStore.setState({ cveInfo: null });
  });
});

describe('the scan history', () => {
  const SESSIONS = [
    { id: 'S1', subnet: '192.168.1.0/24 [HomeNet]', scan_mode: 'DEEP', started_at: '2026-12-01T10:00:00Z', completed_at: '2026-12-01T10:05:00Z', host_count: 7 },
    { id: 'S2', subnet: '10.9.0.0/24', scan_mode: 'QUICK', started_at: '2026-11-30T10:00:00Z', completed_at: null, host_count: 0 },
  ];

  test('lists the sessions, filters them, and RE-SCAN opens the configurator on that mode', async () => {
    renderPage(SESSIONS);
    await userEvent.click(screen.getByRole('button', { name: /SCAN HISTORY/i }));
    expect(await screen.findByText('2 sessions recorded')).toBeTruthy();
    expect(screen.getByText('192.168.1.0/24 [HomeNet]')).toBeTruthy();

    await userEvent.type(screen.getByPlaceholderText(/Filter by subnet/), 'homenet');
    expect(screen.queryByText('10.9.0.0/24')).toBeNull();

    await userEvent.click(screen.getByRole('button', { name: /RE-SCAN/i }));
    expect(await screen.findByText('SWEEP CONFIGURATOR')).toBeTruthy();
    expect(screen.getByRole('button', { name: /DEEP SCAN/i }).getAttribute('aria-pressed')).toBe('true');
  });

  test('RE-SCAN sweeps the subnet it was asked for, not whatever is local', async () => {
    renderPage(SESSIONS);
    await userEvent.click(screen.getByRole('button', { name: /SCAN HISTORY/i }));
    await screen.findByText('2 sessions recorded');
    await userEvent.click(screen.getAllByRole('button', { name: /RE-SCAN/i })[0]);
    await userEvent.click(within(await screen.findByRole('dialog', { name: 'Sweep configurator' })).getByRole('button', { name: 'START SWEEP' }));
    await waitFor(() => expect(sent.find(s => s.cmd === 'start_intrusion')).toBeTruthy());
    expect(sent.find(s => s.cmd === 'start_intrusion')!.args.subnets).toEqual(['192.168.1.0/24']);
  });

  test('a sweep started normally covers the network in use, not this machine\'s virtual ones', async () => {
    // It named no subnet, so the engine swept every adapter's: VMware's and
    // Hyper-V's included, and their hosts were reported as the client's.
    renderPage(SESSIONS);
    await userEvent.click(screen.getByRole('button', { name: /^START SWEEP$/i }));
    expect(sent.some(s => s.cmd === 'list_sweep_targets')).toBe(true);
    await userEvent.click(within(await screen.findByRole('dialog', { name: 'Sweep configurator' })).getByRole('button', { name: 'START SWEEP' }));
    await waitFor(() => expect(sent.find(s => s.cmd === 'start_intrusion')).toBeTruthy());
    expect(sent.find(s => s.cmd === 'start_intrusion')!.args.subnets).toEqual(['10.0.0.0/24']);
  });

  test('the engine\'s list reaches the configurator', async () => {
    useIntrusionStore.setState({ sweepTargets: null });
    renderPage(SESSIONS);
    await userEvent.click(screen.getByRole('button', { name: /^START SWEEP$/i }));
    expect(screen.getByTestId('sweep-targets').textContent).toMatch(/Reading this machine's networks/);
    act(() => emit('sweep_targets', { targets: [
      { cidr: '10.8.0.0/24', address: '10.8.0.5', adapter: 'Ethernet adapter Ethernet', virtual: false, primary: true, narrowed_from: null },
    ] }));
    expect((await screen.findByRole('checkbox', { name: 'Sweep 10.8.0.0/24' }) as HTMLInputElement).checked).toBe(true);
  });

  test('AUTO DETECT reads the networks again and ticks the one in use', async () => {
    renderPage(SESSIONS);
    await userEvent.click(screen.getByRole('button', { name: /^START SWEEP$/i }));
    const inUse = await screen.findByRole('checkbox', { name: 'Sweep 10.0.0.0/24' }) as HTMLInputElement;
    await userEvent.click(inUse);
    expect(inUse.checked).toBe(false);
    await userEvent.click(screen.getByRole('button', { name: 'AUTO DETECT' }));
    expect(sent.filter(s => s.cmd === 'list_sweep_targets')).toHaveLength(2);
    expect(screen.getByTestId('sweep-targets').textContent).toMatch(/Reading this machine's networks/);
    expect((screen.getByRole('button', { name: 'AUTO DETECT' }) as HTMLButtonElement).disabled).toBe(true);
    act(() => emit('sweep_targets', { targets: [
      { cidr: '10.0.0.0/24', address: '10.0.0.7', adapter: 'Wireless LAN adapter Wi-Fi', virtual: false, primary: true, narrowed_from: null },
    ] }));
    expect((await screen.findByRole('checkbox', { name: 'Sweep 10.0.0.0/24' }) as HTMLInputElement).checked).toBe(true);
  });

  test('an engine that never lists the networks is reported, not waited on for good', async () => {
    // An engine built before `list_sweep_targets` ignores it, and the picker
    // read "Reading this machine's networks…" for as long as it was open.
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      useIntrusionStore.setState({ sweepTargets: null });
      renderPage(SESSIONS);
      await userEvent.click(screen.getByRole('button', { name: /^START SWEEP$/i }));
      expect(screen.getByTestId('sweep-targets').textContent).toMatch(/Reading this machine's networks/);
      act(() => { vi.advanceTimersByTime(8000); });
      expect(screen.getByTestId('sweep-targets').textContent)
        .toMatch(/did not list this machine's networks within 8 s.*Type a range below/);
      expect(screen.getByRole('button', { name: 'AUTO DETECT' })).toBeTruthy();
    } finally {
      vi.useRealTimers();
    }
  });

  test('a session\'s start is the stored UTC instant in local time', async () => {
    // SQLite writes "2026-12-01 10:00:00" for 10:00 UTC; read as local it was
    // listed at 10:00 in Bangkok, seven hours early.
    const tz = process.env.TZ;
    process.env.TZ = 'Asia/Bangkok';
    try {
      renderPage([{ ...SESSIONS[0], started_at: '2026-12-01 10:00:00' }]);
      await userEvent.click(screen.getByRole('button', { name: /SCAN HISTORY/i }));
      expect(await screen.findByText('2026-12-01 17:00')).toBeTruthy();
    } finally {
      process.env.TZ = tz;
    }
  });

  /*
    The bin icon deleted a sweep on one click, with no confirmation, and a
    failure was an unhandled rejection: nothing on screen said the sweep was
    still there. PURGE ALL's modal closed whether or not the purge worked.
  */
  test('deleting one session asks first, and only then deletes', async () => {
    whenInvoke('db_transaction', () => [0, 0, 0, 0, 0, 0, 1]);
    whenSql({ match: 'VACUUM', result: { rowsAffected: 0 } });
    whenSql({ match: 'wal_checkpoint', rows: [{ busy: 0, log: 0, checkpointed: 0 }] });
    renderPage(SESSIONS);
    await userEvent.click(screen.getByRole('button', { name: /SCAN HISTORY/i }));
    await screen.findByText('2 sessions recorded');
    await userEvent.click(screen.getByRole('button', { name: 'Delete session 10.9.0.0/24' }));
    const dialog = await screen.findByRole('dialog', { name: /DELETE SESSION/i });
    expect(invoked.some(c => c.cmd === 'db_transaction')).toBe(false);
    await userEvent.click(within(dialog).getByRole('button', { name: /^DELETE$/ }));
    await waitFor(() => expect(invoked.some(c => c.cmd === 'db_transaction')).toBe(true));
    const tx = invoked.find(c => c.cmd === 'db_transaction')!.args as any;
    expect(tx.steps.at(-1).values).toEqual(['S2']);
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  });

  test('a delete that fails stays open and says why', async () => {
    whenInvoke('db_transaction', () => { throw new Error('database is locked'); });
    renderPage(SESSIONS);
    await userEvent.click(screen.getByRole('button', { name: /SCAN HISTORY/i }));
    await screen.findByText('2 sessions recorded');
    await userEvent.click(screen.getByRole('button', { name: 'Delete session 10.9.0.0/24' }));
    const dialog = await screen.findByRole('dialog', { name: /DELETE SESSION/i });
    await userEvent.click(within(dialog).getByRole('button', { name: /^DELETE$/ }));
    expect(await within(dialog).findByText(/database is locked/)).toBeTruthy();
    expect(screen.getByRole('dialog', { name: /DELETE SESSION/i })).toBeTruthy();
    expect(screen.getByText('10.9.0.0/24')).toBeTruthy();
  });

  test('a PURGE ALL that fails stays open and says why', async () => {
    whenInvoke('db_transaction', () => { throw new Error('disk I/O error'); });
    renderPage(SESSIONS);
    await userEvent.click(screen.getByRole('button', { name: /SCAN HISTORY/i }));
    await screen.findByText('2 sessions recorded');
    await userEvent.click(screen.getByRole('button', { name: /^PURGE$/ }));
    const dialog = await screen.findByRole('dialog', { name: /PURGE SCAN HISTORY/i });
    await userEvent.click(within(dialog).getByRole('button', { name: /PURGE ALL/ }));
    expect(await within(dialog).findByText(/disk I\/O error/)).toBeTruthy();
    expect(screen.getByText('2 sessions recorded')).toBeTruthy();
  });

  test('a history that cannot be read says so', async () => {
    whenSql({ match: 'journal_mode', rows: [{ journal_mode: 'wal' }] });
    whenSql({ match: 'FROM scan_sessions', throws: 'database is locked' });
    renderPage([]);
    await userEvent.click(screen.getByRole('button', { name: /SCAN HISTORY/i }));
    expect(await screen.findByText(/Could not read the scan history: database is locked/)).toBeTruthy();
    expect(screen.queryByText(/Archive Empty/i)).toBeNull();
  });

  test('with nothing recorded it offers a sweep instead', async () => {
    renderPage([]);
    await userEvent.click(screen.getByRole('button', { name: /SCAN HISTORY/i }));
    expect(await screen.findByText(/Archive Empty/i)).toBeTruthy();
  });
});

describe('the sighting history', () => {
  test('each sighting is the stored UTC instant in local time', async () => {
    const tz = process.env.TZ;
    process.env.TZ = 'Asia/Bangkok';
    try {
      useIntrusionStore.setState({ hosts: { [WEB]: { ...host(WEB, [[80, 'http']]), mac: 'AA:BB:CC:DD:EE:01' } } });
      whenSql({ match: 'JOIN scan_sessions s ON h.session_id', rows: [
        { session_id: 'S-OLD', ip: WEB, os: 'Linux', discovered_at: '2026-12-01 10:00:00', started_at: '2026-12-01 09:59:00', subnet: '10.0.0.0/24' },
      ] });
      whenSql({ match: 'GROUP BY h.ip', rows: [{ ip: WEB, first: '2026-12-01 10:00:00', last: '2026-12-01 10:00:00', sightings: 1 }] });
      renderPage();
      await openHost(WEB);
      // 10:00 UTC is 17:00 in Bangkok.
      expect(await screen.findByText('2026-12-01 17:00')).toBeTruthy();
    } finally {
      process.env.TZ = tz;
    }
  });
});

describe('the host list', () => {
  test('filters by search and by the rule set, and counts what is shown', async () => {
    renderPage();
    expect(await screen.findByText('2 Nodes')).toBeTruthy();
    await userEvent.type(screen.getByPlaceholderText(/Search IP/), 'smb');
    expect(screen.getByText('1 Nodes')).toBeTruthy();
    // The card that no longer matches animates out, so it is gone after a moment.
    await waitFor(() => expect(screen.queryByText(WEB)).toBeNull());
  });

  test('a host is drawn with the icon its OS string names', async () => {
    useIntrusionStore.setState({ hosts: { [WEB]: { ...host(WEB, [[80, 'http']]), os: 'Smart Speaker (Sonos)' } } });
    renderPage();
    const icon = await screen.findByAltText('Speaker');
    expect(icon.getAttribute('src')).toBe('/icons/devices/Speaker.svg');
  });
});

/*
  What the page says it knows. Each of these claimed more than the sweep had
  established: a platform it never identified, a phase the engine was not in, a
  verdict on ports it never probed, a hardware address it never saw.
*/
describe('what the page claims', () => {
  test('a randomised MAC is drawn as a phone, not as Android', async () => {
    useIntrusionStore.setState({ hosts: {
      [WEB]: { ...host(WEB, []), os: 'Mobile Phone (Random MAC)' },
      [SMB]: { ...host(SMB, []), os: 'Apple iOS' },
    } });
    renderPage();
    expect((await screen.findByAltText('Mobile')).getAttribute('src')).toBe('/icons/devices/Mobile.svg');
    expect(screen.queryByAltText('Android')).toBeNull();
    // A platform the sweep did identify is still named.
    expect(screen.getByAltText('Apple')).toBeTruthy();
  });

  test('the progress line counts hosts, and names no phase from the percentage', async () => {
    useIntrusionStore.setState({ isActive: true, progress: 0, scannedCount: 0, totalCount: 0 });
    renderPage();
    expect((await screen.findByTestId('sweep-status')).textContent).toBe('FINDING LIVE ADDRESSES (ARP)');

    // 90%: the old line said VULNERABILITY ASSESSMENT while hosts were still being port-scanned.
    useIntrusionStore.setState({ progress: 90, scannedCount: 36, totalCount: 40 });
    await waitFor(() => expect(screen.getByTestId('sweep-status').textContent).toBe('PROBING HOSTS: 36 OF 40'));
    expect(screen.queryByText(/PHASE|VULNERABILITY ASSESSMENT/)).toBeNull();
  });

  test('a host with no open port is not called secure: the drawer says which ports were checked', async () => {
    useIntrusionStore.setState({ currentScanMode: 'QUICK', hosts: { [WEB]: host(WEB, []) } });
    renderPage();
    await openHost(WEB);
    expect((await screen.findByTestId('no-open-ports')).textContent)
      .toBe('None of the 9 ports a QUICK sweep probes is open. Ports outside that list were not checked.');
    expect(screen.queryByText(/secure/i)).toBeNull();
  });

  test('a host whose MAC was not seen says so, instead of a row of X\'s', async () => {
    renderPage();
    await openHost(WEB);
    expect((await screen.findByTestId('mac-unknown')).textContent).toMatch(/^Not seen\./);
    expect(screen.queryByText(/XX:XX/)).toBeNull();
  });

  test('with no host found, DEEP is explained, not offered as a way past a filter', async () => {
    useIntrusionStore.setState({ hosts: {}, hasScanned: true });
    renderPage();
    expect(await screen.findByText('NO TARGETS DETECTED')).toBeTruthy();
    expect(screen.queryByText(/bypass/i)).toBeNull();
    expect(screen.getByText(/probes the whole range directly/)).toBeTruthy();
  });

  test('the sweep controls keep their width, so their labels stay on one line', async () => {
    useIntrusionStore.setState({ subnets: ['10.0.0.0/24', '10.0.1.0/24', '10.0.2.0/24', '172.16.0.0/22', '172.16.4.0/22'] });
    renderPage();
    const controls = (await screen.findByRole('button', { name: /SCAN HISTORY/i })).closest('.shrink-0');
    expect(controls?.className).toMatch(/whitespace-nowrap/);
    expect(within(controls as HTMLElement).getByRole('button', { name: /^START SWEEP$/i })).toBeTruthy();
  });
});

/*
  What the page already had and did not show: the rule set's findings in words,
  the devices that answered last time and not this time, and the passive
  capture, which no archive kept.
*/
describe('what the rule set raised, on screen', () => {
  test('a card names its worst finding, without the host suffix the report needs', async () => {
    renderPage();
    const card = (await screen.findAllByTestId('card-finding'));
    // Only the SMB host raises anything; the HTTP-only host has no line.
    expect(card).toHaveLength(1);
    expect(card[0].textContent).toBe('MEDIUMSMB exposed on port 445');
    expect(card[0].textContent).not.toContain(SMB);
  });

  test('the computer that ran the sweep is named THIS MACHINE and raises nothing', async () => {
    // A real hotspot sweep reported the auditor's own laptop, 135/139/445 and
    // all, as a host of the network under audit.
    useIntrusionStore.setState(s => ({
      hosts: { ...s.hosts, [SMB]: { ...host(SMB, [[445, 'smb']]), isSelf: true } as any },
    }));
    renderPage();
    const address = await screen.findByText(SMB);
    const card = address.closest('.glass-card') as HTMLElement;
    expect(within(card).getByText('THIS MACHINE')).toBeTruthy();
    expect(within(card).getByTestId('card-self').textContent).toMatch(/not assessed/);
    expect(screen.queryAllByTestId('card-finding')).toHaveLength(0);
  });

  test('the drawer lists each finding with why, and what to do', async () => {
    renderPage();
    await openHost(SMB);
    const list = await screen.findByTestId('host-findings');
    expect(within(list).getByText(/Findings from the sweep \(1\)/i)).toBeTruthy();
    expect(within(list).getByText('SMB exposed on port 445')).toBeTruthy();
    expect(within(list).getByText(/primary lateral-movement path/)).toBeTruthy();
    expect(within(list).getByText(/enforce signing, and disable SMBv1/)).toBeTruthy();
  });

  test('a host the rule set raised nothing about says so, and points at the checks', async () => {
    renderPage();
    await openHost(WEB);
    expect((await screen.findByTestId('host-findings')).textContent).toMatch(/raised nothing.*The checks below look further/);
  });

  test('a credential finding keeps the service it names', async () => {
    const { findingHeadline } = await import('../../src/components/intrusion/hostAssessment');
    expect(findingHeadline({ title: 'Factory default login accepted — SSH (port 22) on cam (10.0.0.9)' }, '10.0.0.9'))
      .toBe('Factory default login accepted — SSH (port 22)');
    expect(findingHeadline({ title: 'Telnet exposed on port 23 — 10.0.0.9' }, '10.0.0.9')).toBe('Telnet exposed on port 23');
    expect(findingHeadline({ title: 'No host in this title' }, '10.0.0.9')).toBe('No host in this title');
  });
});

describe('devices not seen this sweep', () => {
  test('are listed once the sweep is over, within the subnet shown, less any host the sweep found', async () => {
    useIntrusionStore.setState({
      subnets: ['10.0.0.0/24'],
      disappearedDevices: ['10.0.0.31', '10.0.0.9', SMB, '192.168.9.9'],
    });
    renderPage();
    const gone = await screen.findByTestId('gone-devices');
    expect(gone.textContent).toMatch(/NOT SEEN THIS SWEEP \(2\)/);
    expect(within(gone).getByText('10.0.0.9')).toBeTruthy();
    expect(within(gone).getByText('10.0.0.31')).toBeTruthy();
    // On another subnet, or found by the sweep anyway: not listed.
    expect(within(gone).queryByText('192.168.9.9')).toBeNull();
    expect(within(gone).queryByText(SMB)).toBeNull();
    expect(gone.textContent).toMatch(/cannot tell which/);
  });

  test('nothing is drawn when the diff named none, or while a sweep runs', async () => {
    useIntrusionStore.setState({ disappearedDevices: [] });
    const { unmount } = renderPage();
    await screen.findByText(WEB);
    expect(screen.queryByTestId('gone-devices')).toBeNull();
    unmount();
    useIntrusionStore.setState({ disappearedDevices: ['10.0.0.9'], isActive: true });
    renderPage();
    await screen.findByText(WEB);
    expect(screen.queryByTestId('gone-devices')).toBeNull();
  });
});

describe('the passive capture', () => {
  const heard = (ip: string) => ({ ip, mac: `aa:bb:${ip}`, hostname: null, source: 'ARP', timestamp: '2026-12-10T10:00:00Z' });

  test('SAVE TO ARCHIVE keeps it beside the sweep, with when it started', async () => {
    usePassiveSigintStore.setState({ passiveHosts: [heard('10.0.0.77')], startTime: 1700000000000, droppedHosts: 0 });
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: /SAVE TO ARCHIVE/i }));
    await waitFor(() => expect(stored).toHaveLength(1));
    const cap = stored[0].rawData.passiveCapture;
    expect(cap.hosts.map((h: any) => h.ip)).toEqual(['10.0.0.77']);
    expect(cap.startedAt).toBe(1700000000000);
    // Never merged into the probed hosts.
    expect(stored[0].rawData.hosts.map((h: any) => h.ip).sort()).toEqual([SMB, WEB].sort());
  });

  test('a capture with no sweep behind it can be saved, and is named for what it is', async () => {
    useIntrusionStore.setState({ hosts: {}, targetSubnet: null });
    usePassiveSigintStore.setState({ passiveHosts: [heard('10.0.0.77')], startTime: 1, droppedHosts: 0 });
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: /SAVE TO ARCHIVE/i }));
    await waitFor(() => expect(stored).toHaveLength(1));
    expect(stored[0].targetName).toBe('PASSIVE CAPTURE');
    expect(stored[0].rawData.hosts).toEqual([]);
  });

  test('a capture that heard nothing adds nothing to the archive', async () => {
    usePassiveSigintStore.setState({ passiveHosts: [], droppedHosts: 0 });
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: /SAVE TO ARCHIVE/i }));
    await waitFor(() => expect(stored).toHaveLength(1));
    expect('passiveCapture' in stored[0].rawData).toBe(false);
  });
});

/*
  Triage: what is worst comes first, the filters are severities, the checks are
  in view, Esc closes what it should, and two sweeps can be compared.
*/
describe('triage', () => {
  const TELNET = '10.0.0.200';
  const three = () => useIntrusionStore.setState({ hosts: {
    [WEB]: host(WEB, [[80, 'http']]),
    [SMB]: host(SMB, [[445, 'smb']]),
    [TELNET]: host(TELNET, [[23, 'telnet']]),
  } });
  const order = () => [...document.querySelectorAll('.grid h3')].map(h => h.textContent);

  test('cards come worst first, and SORT puts them in address order', async () => {
    three();
    renderPage();
    await screen.findByText(TELNET);
    // Telnet is HIGH, SMB MEDIUM, plain HTTP nothing. By address, .200 was last.
    expect(order()).toEqual([TELNET, SMB, WEB]);
    await userEvent.click(screen.getByRole('button', { name: /SORT: WORST FIRST/ }));
    expect(order()).toEqual([SMB, WEB, TELNET]);
  });

  test('the filters are severities, each with its count', async () => {
    three();
    renderPage();
    await screen.findByText(TELNET);
    expect(screen.getByRole('button', { name: 'CRITICAL 0' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: /^WINDOWS/ })).toBeNull();
    await userEvent.click(screen.getByRole('button', { name: 'HIGH 1' }));
    await waitFor(() => expect(order()).toEqual([TELNET]));
    await userEvent.click(screen.getByRole('button', { name: 'NONE 1' }));
    await waitFor(() => expect(order()).toEqual([WEB]));
    expect(screen.getByText('1 Nodes')).toBeTruthy();
  });

  test('the checks are in the drawer\'s body, not behind a fold', async () => {
    renderPage();
    await openHost(WEB);
    const checks = await screen.findByTestId('host-checks');
    expect(within(checks).getByRole('button', { name: /ANALYZE VULNERABILITIES/i })).toBeTruthy();
    expect(screen.queryByRole('button', { name: /INSPECTION & ACTIONS/i })).toBeNull();
    // The node report stays at the foot, outside the checks.
    expect(within(checks).queryByRole('button', { name: /EXPORT NODE REPORT/i })).toBeNull();
    expect(screen.getByRole('button', { name: /EXPORT NODE REPORT/i })).toBeTruthy();
  });

  test('Esc closes the host drawer', async () => {
    renderPage();
    await openHost(WEB);
    await screen.findByTestId('host-checks');
    await userEvent.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByTestId('host-checks')).toBeNull());
  });

  test('Esc closes the history drawer, but over a dialog it closes only the dialog', async () => {
    const S = [
      { id: 'S1', subnet: '10.0.0.0/24', scan_mode: 'QUICK', started_at: '2026-12-01 10:00:00', completed_at: '2026-12-01 10:05:00', host_count: 1 },
    ];
    renderPage(S);
    await userEvent.click(screen.getByRole('button', { name: /SCAN HISTORY/i }));
    await screen.findByText('1 sessions recorded');
    await userEvent.click(screen.getByRole('button', { name: 'Delete session 10.0.0.0/24' }));
    await screen.findByRole('dialog', { name: /DELETE SESSION/i });
    await userEvent.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(screen.getByText('1 sessions recorded')).toBeTruthy();
    await userEvent.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByText('1 sessions recorded')).toBeNull());
  });

  test('two sweeps compared: hosts that came and went, ports that opened and closed', async () => {
    const S = [
      { id: 'NEW', subnet: '10.0.0.0/24 [Office]', scan_mode: 'QUICK', started_at: '2026-12-08 10:00:00', completed_at: '2026-12-08 10:05:00', host_count: 2 },
      { id: 'OLD', subnet: '10.0.0.0/24 [Office]', scan_mode: 'QUICK', started_at: '2026-12-01 10:00:00', completed_at: '2026-12-01 10:05:00', host_count: 2 },
    ];
    const HOSTS: Record<string, any[]> = {
      OLD: [{ id: 1, ip: '10.0.0.5' }, { id: 2, ip: '10.0.0.9' }],
      NEW: [{ id: 3, ip: '10.0.0.5' }, { id: 4, ip: '10.0.0.12' }],
    };
    const PORTS: Record<string, any[]> = {
      OLD: [{ host_id: 1, port: 22, service: 'ssh', banner: null }, { host_id: 1, port: 23, service: 'telnet', banner: null }],
      NEW: [{ host_id: 3, port: 22, service: 'ssh', banner: null }, { host_id: 3, port: 3389, service: 'rdp', banner: null }],
    };
    whenSql({ match: 'FROM intrusion_hosts WHERE session_id', rows: args => HOSTS[String(args[0])] ?? [] });
    whenSql({ match: 'FROM intrusion_ports p', rows: args => PORTS[String(args[0])] ?? [] });
    renderPage(S);
    await userEvent.click(screen.getByRole('button', { name: /SCAN HISTORY/i }));
    await screen.findByText('2 sessions recorded');
    // Picked newest first: the panel still reads older → newer.
    await userEvent.click(screen.getAllByRole('button', { name: 'Compare session 10.0.0.0/24 [Office]', pressed: false })[0]);
    expect(screen.getByText(/Pick one more sweep/)).toBeTruthy();
    await userEvent.click(screen.getByRole('button', { name: 'Compare session 10.0.0.0/24 [Office]', pressed: false }));

    const panel = await screen.findByTestId('sweep-comparison');
    await within(panel).findByText(/NEW HOSTS \(1\)/);
    expect(panel.textContent).toMatch(/2026-12-01.*→.*2026-12-08/);
    expect(within(panel).getByText('10.0.0.12')).toBeTruthy();
    expect(within(panel).getByText(/GONE \(1\)/)).toBeTruthy();
    expect(within(panel).getByText('10.0.0.9')).toBeTruthy();
    expect(within(panel).getByText('10.0.0.5 :3389 rdp')).toBeTruthy();
    expect(within(panel).getByText('10.0.0.5 :23 telnet')).toBeTruthy();
    expect(within(panel).queryByText(/:22 ssh/)).toBeNull();
  });

  test('a past sweep still labels the machine that ran it', async () => {
    // The live sweep said THIS MACHINE and the history did not.
    const S = [{ id: 'H1', subnet: '10.0.0.0/24 [Office]', scan_mode: 'QUICK', started_at: '2026-12-08 10:00:00', completed_at: '2026-12-08 10:05:00', host_count: 2 }];
    whenSql({ match: 'FROM intrusion_hosts WHERE session_id', rows: () => [
      { id: 1, ip: '10.0.0.5', is_self: 1 }, { id: 2, ip: '10.0.0.9', is_self: 0 },
    ] });
    whenSql({ match: 'FROM intrusion_ports p', rows: () => [] });
    renderPage(S);
    await userEvent.click(screen.getByRole('button', { name: /SCAN HISTORY/i }));
    await userEvent.click(await screen.findByText('2 nodes'));
    const badge = await screen.findByTestId('history-self');
    expect(badge.parentElement?.textContent).toMatch(/^10\.0\.0\.5/);
    expect(screen.getAllByTestId('history-self')).toHaveLength(1);
  });

  test('sweeps of different modes are compared only on the ports both probe, and say so', async () => {
    const { compareSweeps } = await import('../../src/lib/sweepCompare');
    const d = compareSweeps(
      { subnet: '10.0.0.0/24', scan_mode: 'DEEP', completed_at: 'x', hosts: [{ ip: '10.0.0.5', ports: [{ port: 3306, service: 'mysql' }, { port: 23, service: 'telnet' }] }] },
      { subnet: '10.0.0.0/24', scan_mode: 'QUICK', completed_at: null, hosts: [{ ip: '10.0.0.5', ports: [] }] },
    );
    // 3306 is not in QUICK's 9 ports: its absence says nothing.
    expect(d.closed.map(p => p.port)).toEqual([23]);
    expect(d.comparedPorts).toHaveLength(9);
    expect(d.caveats.join(' ')).toMatch(/only the 9 ports both probe/);
    expect(d.caveats.join(' ')).toMatch(/did not complete/);
  });

  test('a DEEP sweep from before port 3000 was added does not show 3000 as opened against a later one', async () => {
    // v2.0.17 added 3000 to DEEP. Compared on today's lists, the earlier sweep
    // was taken to have probed it, and Grafana read as newly opened.
    const { probedPortsRecord } = await import('../../src/lib/sweepCompare');
    const S = [
      { id: 'NEW', subnet: '10.0.0.0/24 [Office]', scan_mode: 'DEEP', probed_ports: probedPortsRecord('DEEP'),
        started_at: '2026-12-18 10:00:00', completed_at: '2026-12-18 10:05:00', host_count: 1 },
      { id: 'OLD', subnet: '10.0.0.0/24 [Office]', scan_mode: 'DEEP', probed_ports: null,
        started_at: '2026-12-10 10:00:00', completed_at: '2026-12-10 10:05:00', host_count: 1 },
    ];
    const PORTS: Record<string, any[]> = {
      OLD: [{ host_id: 1, port: 22, service: 'SSH', banner: null }],
      NEW: [{ host_id: 2, port: 22, service: 'SSH', banner: null }, { host_id: 2, port: 3000, service: 'Grafana/Node', banner: null },
            { host_id: 2, port: 5432, service: 'PostgreSQL', banner: null }],
    };
    whenSql({ match: 'FROM intrusion_hosts WHERE session_id', rows: args =>
      [{ id: args[0] === 'OLD' ? 1 : 2, ip: '10.0.0.5' }] });
    whenSql({ match: 'FROM intrusion_ports p', rows: args => PORTS[String(args[0])] ?? [] });
    renderPage(S);
    await userEvent.click(screen.getByRole('button', { name: /SCAN HISTORY/i }));
    await screen.findByText('2 sessions recorded');
    await userEvent.click(screen.getAllByRole('button', { name: 'Compare session 10.0.0.0/24 [Office]', pressed: false })[0]);
    await userEvent.click(screen.getByRole('button', { name: 'Compare session 10.0.0.0/24 [Office]', pressed: false }));
    const panel = await screen.findByTestId('sweep-comparison');
    await within(panel).findByText(/PORTS OPENED \(1\)/);
    expect(within(panel).getByText('10.0.0.5 :5432 PostgreSQL')).toBeTruthy();
    expect(within(panel).queryByText(/:3000/)).toBeNull();
    expect(panel.textContent).toMatch(
      /The earlier sweep was recorded before each sweep listed the ports it probed, and not every version probes port 3000 in a DEEP sweep, so it is not compared\./);
  });

  test('which ports two sweeps of one mode are compared on', async () => {
    const { compareSweeps, probedPortsRecord } = await import('../../src/lib/sweepCompare');
    const { tcpPorts, udpPorts } = await import('../../src/components/intrusion/sweepModes');
    const grafana = [{ ip: '10.0.0.5', ports: [{ port: 3000, service: 'Grafana/Node' }] }];
    const quiet = [{ ip: '10.0.0.5', ports: [] }];
    const sweep = (mode: string, probed: string | null | undefined, hosts: any[]) =>
      ({ subnet: '10.0.0.0/24', scan_mode: mode, probed_ports: probed, completed_at: 'x', hosts });
    const said = (d: { caveats: string[] }) => d.caveats.join(' ');

    // Both recorded with the same list: every port, and nothing to say.
    let d = compareSweeps(sweep('DEEP', probedPortsRecord('DEEP'), quiet), sweep('DEEP', probedPortsRecord('DEEP'), grafana));
    expect(d.opened.map(p => p.port)).toEqual([3000]);
    expect(d.comparedPorts).toBeNull();
    expect(d.caveats).toEqual([]);

    // Neither recorded: 3000 is left out, both ways, and said.
    d = compareSweeps(sweep('DEEP', null, quiet), sweep('DEEP', undefined, grafana));
    expect(d.opened).toEqual([]);
    expect(said(d)).toMatch(/^The sweeps were recorded before each sweep listed the ports it probed.*port 3000 in a DEEP sweep, so it is not compared\.$/);
    expect(d.comparedPorts).toHaveLength(42);
    d = compareSweeps(sweep('DEEP', probedPortsRecord('DEEP'), grafana), sweep('DEEP', null, quiet));
    expect(d.closed).toEqual([]);
    expect(said(d)).toMatch(/^The later sweep was recorded before/);

    // Recorded, but with different lists: only the ports both probed.
    const without3000 = JSON.stringify({ tcp: tcpPorts('DEEP').map(([p]) => p).filter(p => p !== 3000), udp: udpPorts('DEEP').map(([p]) => p) });
    d = compareSweeps(sweep('DEEP', without3000, quiet), sweep('DEEP', probedPortsRecord('DEEP'), grafana));
    expect(d.opened).toEqual([]);
    expect(said(d)).toBe('The sweeps probed different ports: port 3000, probed by only one of them, is not compared.');

    // QUICK has probed the same nine ports in every version: nothing is left out.
    d = compareSweeps(sweep('QUICK', null, quiet), sweep('QUICK', probedPortsRecord('QUICK'), [{ ip: '10.0.0.5', ports: [{ port: 22, service: 'SSH' }] }]));
    expect(d.opened.map(p => p.port)).toEqual([22]);
    expect(d.caveats).toEqual([]);
    expect(d.comparedPorts).toBeNull();

    // An unreadable record is taken as no record.
    d = compareSweeps(sweep('DEEP', '{"tcp": 5}', quiet), sweep('DEEP', probedPortsRecord('DEEP'), grafana));
    expect(d.opened).toEqual([]);
  });

  test('what a sweep with no record is taken to have probed is what today\'s modes probe, but for port 3000', async () => {
    // A row with no record comes from v2.0.17 or earlier; if this fails because
    // a mode's ports changed, the change belongs in the expected difference
    // here, never in the frozen list in sweepCompare.ts.
    const { compareSweeps, probedPortsRecord } = await import('../../src/lib/sweepCompare');
    const all = (mode: string) => { const r = JSON.parse(probedPortsRecord(mode)!); return [...new Set([...r.tcp, ...r.udp])]; };
    for (const [mode, beyond] of [['QUICK', []], ['STEALTH', []], ['DEEP', [3000]]] as const) {
      const d = compareSweeps(
        { subnet: '10.0.0.0/24', scan_mode: mode, probed_ports: null, completed_at: 'x', hosts: [] },
        { subnet: '10.0.0.0/24', scan_mode: mode, probed_ports: probedPortsRecord(mode), completed_at: 'x', hosts: [] },
      );
      const compared = d.comparedPorts ?? all(mode);
      expect(all(mode).filter(p => !compared.includes(p))).toEqual(beyond);
      expect(compared.filter(p => !all(mode).includes(p))).toEqual([]);
    }
    expect(probedPortsRecord('NORMAL')).toBeNull();
  });
});

describe('layout', () => {
  test('the segmentation check starts from the filter row; the counts are the chips, not a summary row', async () => {
    renderPage();
    const start = await screen.findByRole('button', { name: /ANALYSE NETWORK SEGMENTATION/i });
    expect(start.parentElement?.querySelector('[data-testid="filter-ALL"]')).toBeTruthy();
    expect(screen.queryByText(/RECON SUMMARY/)).toBeNull();
    // A severity some host has is drawn in its colour; one nobody has is dimmed.
    const med = screen.getByTestId('filter-MEDIUM');
    expect(med.className).toMatch(/text-risk-medium|text-amber|text-risk-/);
    expect(screen.getByTestId('filter-CRITICAL').className).toMatch(/text-gray-600/);
    await userEvent.click(start);
    expect(await screen.findByText(/PROBING SEGMENT BOUNDARIES/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: /ANALYSE NETWORK SEGMENTATION/i })).toBeNull();
  });

  test('a port badge says its severity in words, not only in colour', async () => {
    renderPage();
    await screen.findByText(SMB);
    const labels = screen.getAllByTestId('port-severity');
    // Only the SMB port raises anything; the HTTP port's badge carries no word.
    expect(labels.map(l => l.textContent)).toEqual(['MED']);
    expect(labels[0].parentElement?.textContent).toMatch(/^445 smbMED$/);
  });
});

vi.setConfig({ testTimeout: 15000 });


/*
  Two adapters: Wi-Fi and Ethernet both up, or a second radio joined to the
  network under audit. The page ticked the default route's network alone, put
  one SSID on the whole sweep, recorded one subnet in the History and re-swept
  only that one.
*/
describe('a machine on two networks', () => {
  const WIFI = { cidr: '10.0.0.0/24', address: '10.0.0.7', adapter: 'Wireless LAN adapter Wi-Fi', virtual: false, primary: true, narrowed_from: null, has_gateway: true };
  const WIRED = { cidr: '10.1.0.0/24', address: '10.1.0.7', adapter: 'Ethernet adapter Ethernet', virtual: false, primary: false, narrowed_from: null, has_gateway: true };
  const LAB = { cidr: '10.2.0.0/24', address: '10.2.0.20', adapter: 'Wireless LAN adapter Wi-Fi 2', virtual: false, primary: false, narrowed_from: null, has_gateway: false };
  const radio = (iface: string, ssid: string | null, ip: string | null, route: boolean) => ({
    interface: iface, guid: iface, description: iface, connected: !!ssid, ssid, bssid: null,
    local_ip: ip, cidr: null, default_route: route,
  });
  const NET = {
    connected: true, ssid: 'Office', bssid: null, auth_type: null, cipher: null, radio_type: null,
    channel: null, rssi: null, rx_mbps: null, tx_mbps: null, interface: 'Wi-Fi', local_ip: '10.0.0.7',
    subnet: '10.0.0.0/24', gateway_ip: '10.0.0.1', gateway_mac: null, gateway_is_ap: null, note: '',
    wireless_adapters: [radio('Wi-Fi', 'Office', '10.0.0.7', true), radio('Wi-Fi 2', 'Lab', '10.2.0.20', false)],
  };
  const startDialog = async () => {
    await userEvent.click(screen.getByRole('button', { name: /^START SWEEP$/i }));
    await userEvent.click(within(await screen.findByRole('dialog', { name: 'Sweep configurator' }))
      .getByRole('button', { name: 'START SWEEP' }));
    await waitFor(() => expect(sent.find(s => s.cmd === 'start_intrusion')).toBeTruthy());
    return sent.find(s => s.cmd === 'start_intrusion')!.args;
  };

  beforeEach(() => {
    (engineIPC as unknown as { _connected: boolean })._connected = true;
    useEngineStore.setState({ netContext: NET as any, join: { status: 'idle', ssid: null, stage: null, result: null, error: null } });
    useIntrusionStore.setState({ sweepTargets: [WIFI, WIRED], activeSsid: null, subnetSsids: {} });
    return () => { (engineIPC as unknown as { _connected: boolean })._connected = false; };
  });

  test('every network with a gateway is ticked, the one in use first', async () => {
    renderPage();
    expect((await startDialog()).subnets).toEqual(['10.0.0.0/24', '10.1.0.0/24']);
  });

  test('the network context is read again when the configurator opens and when the sweep starts', async () => {
    renderPage();
    const before = sent.filter(s => s.cmd === 'get_net_context').length;
    await userEvent.click(screen.getByRole('button', { name: /^START SWEEP$/i }));
    expect(sent.filter(s => s.cmd === 'get_net_context').length).toBe(before + 1);
    await userEvent.click(within(await screen.findByRole('dialog', { name: 'Sweep configurator' }))
      .getByRole('button', { name: 'START SWEEP' }));
    await waitFor(() => expect(sent.filter(s => s.cmd === 'get_net_context').length).toBe(before + 2));
  });

  test('after CONNECT & AUDIT the joined network is ticked, gateway or not', async () => {
    useIntrusionStore.setState({ sweepTargets: [WIFI, LAB] });
    useEngineStore.setState({ join: { status: 'done', ssid: 'Lab', stage: null, error: null,
      result: { ok: true, ssid: 'Lab', ip: '10.2.0.20' } as any } });
    renderPage();
    expect((await startDialog()).subnets).toEqual(['10.0.0.0/24', '10.2.0.0/24']);
  });

  /*
    The joined network used to be added again on every re-read of the list, and
    the configurator re-reads it on every open.
  */
  test('a joined network the operator unticked stays unticked when the list is read again', async () => {
    useIntrusionStore.setState({ sweepTargets: [WIFI, LAB] });
    useEngineStore.setState({ join: { status: 'done', ssid: 'Lab', stage: null, error: null,
      result: { ok: true, ssid: 'Lab', ip: '10.2.0.20' } as any } });
    renderPage();
    await userEvent.click(screen.getByRole('button', { name: /^START SWEEP$/i }));
    const lab = await screen.findByRole('checkbox', { name: 'Sweep 10.2.0.0/24' }) as HTMLInputElement;
    expect(lab.checked).toBe(true);
    await userEvent.click(lab);
    act(() => emit('sweep_targets', { targets: [WIFI, LAB] }));
    expect((screen.getByRole('checkbox', { name: 'Sweep 10.2.0.0/24' }) as HTMLInputElement).checked).toBe(false);
    await userEvent.click(within(screen.getByRole('dialog', { name: 'Sweep configurator' }))
      .getByRole('button', { name: 'START SWEEP' }));
    await waitFor(() => expect(sent.find(s => s.cmd === 'start_intrusion')).toBeTruthy());
    expect(sent.find(s => s.cmd === 'start_intrusion')!.args.subnets).toEqual(['10.0.0.0/24']);
  });

  test('RE-SCAN of another site\'s sweep does not take the joined network along', async () => {
    useIntrusionStore.setState({ sweepTargets: [WIFI, LAB] });
    useEngineStore.setState({ join: { status: 'done', ssid: 'Lab', stage: null, error: null,
      result: { ok: true, ssid: 'Lab', ip: '10.2.0.20' } as any } });
    renderPage([{ id: 'S-A', subnet: '10.0.0.0/24 [Office]', scan_mode: 'QUICK', host_count: 3,
      started_at: '2026-12-14 08:00:00', completed_at: '2026-12-14 08:05:00',
      subnets: JSON.stringify([{ cidr: '10.0.0.0/24', ssid: 'Office' }]) }]);
    await userEvent.click(screen.getByRole('button', { name: /SCAN HISTORY/i }));
    await userEvent.click(await screen.findByRole('button', { name: /RE-SCAN/i }));
    const dialog = await screen.findByRole('dialog', { name: 'Sweep configurator' });
    act(() => emit('sweep_targets', { targets: [WIFI, LAB] }));
    await userEvent.click(within(dialog).getByRole('button', { name: 'START SWEEP' }));
    await waitFor(() => expect(sent.find(s => s.cmd === 'start_intrusion')).toBeTruthy());
    expect(sent.find(s => s.cmd === 'start_intrusion')!.args.subnets).toEqual(['10.0.0.0/24']);
  });

  test('a join made after the operator chose is added to their choice', async () => {
    useIntrusionStore.setState({ sweepTargets: [WIFI, WIRED] });
    renderPage();
    await userEvent.click(screen.getByRole('button', { name: /^START SWEEP$/i }));
    await userEvent.click(await screen.findByRole('checkbox', { name: 'Sweep 10.1.0.0/24' }));
    act(() => {
      useEngineStore.setState({ join: { status: 'done', ssid: 'Lab', stage: null, error: null,
        result: { ok: true, ssid: 'Lab', ip: '10.2.0.20' } as any } });
      emit('sweep_targets', { targets: [WIFI, WIRED, LAB] });
    });
    expect((await screen.findByRole('checkbox', { name: 'Sweep 10.2.0.0/24' }) as HTMLInputElement).checked).toBe(true);
    expect((screen.getByRole('checkbox', { name: 'Sweep 10.1.0.0/24' }) as HTMLInputElement).checked).toBe(false);
  });

  test('each subnet carries its own SSID, on its chip and in the session record', async () => {
    useIntrusionStore.setState({ sweepTargets: [WIFI, LAB] });
    useEngineStore.setState({ join: { status: 'done', ssid: 'Lab', stage: null, error: null,
      result: { ok: true, ssid: 'Lab', ip: '10.2.0.20' } as any } });
    renderPage();
    await startDialog();
    expect(useIntrusionStore.getState().subnetSsids).toEqual({ '10.0.0.0/24': 'Office', '10.2.0.0/24': 'Lab' });
    const insert = sqlCalls.find(c => c.sql.includes('INSERT INTO scan_sessions'))!;
    expect(insert.args[1]).toBe('10.0.0.0/24 [Office]');
    expect(JSON.parse(insert.args[4] as string)).toEqual([
      { cidr: '10.0.0.0/24', ssid: 'Office' }, { cidr: '10.2.0.0/24', ssid: 'Lab' }]);
    act(() => useIntrusionStore.setState({ subnets: ['10.0.0.0/24', '10.2.0.0/24'] }));
    expect(screen.getByRole('button', { name: /Lab ·\s*10\.2\.0\.0\/24/ })).toBeTruthy();
    expect(screen.getByRole('button', { name: /Office ·\s*10\.0\.0\.0\/24/ })).toBeTruthy();
  });

  test('an SSID learned once the sweep is under way is written to the session row too', async () => {
    // Only the page's copy was filled: History and COMPARE showed the subnet unnamed.
    useIntrusionStore.setState({ sweepTargets: [WIFI, LAB] });
    useEngineStore.setState({
      netContext: { ...NET, wireless_adapters: [radio('Wi-Fi', 'Office', '10.0.0.7', true)] } as any,
      join: { status: 'done', ssid: 'Lab', stage: null, error: null, result: { ok: true, ssid: 'Lab', ip: '10.2.0.20' } as any },
    });
    renderPage();
    await startDialog();
    expect(useIntrusionStore.getState().subnetSsids['10.2.0.0/24'] ?? null).toBeNull();
    act(() => useIntrusionStore.setState({ subnets: ['10.0.0.0/24', '10.2.0.0/24'] }));
    act(() => useEngineStore.setState({ netContext: NET as any }));
    await waitFor(() => expect(sqlCalls.some(c => c.sql.includes('SET subnets'))).toBe(true));
    const update = sqlCalls.filter(c => c.sql.includes('SET subnets')).at(-1)!;
    expect(JSON.parse(update.args[0] as string)).toEqual([
      { cidr: '10.0.0.0/24', ssid: 'Office' }, { cidr: '10.2.0.0/24', ssid: 'Lab' }]);
    expect(sqlCalls.some(c => c.sql.includes('SET subnet =') && c.args[0] === '10.0.0.0/24 [Office]')).toBe(true);
  });

  test('the SSID shown is cleared when the engine says this machine is on none', async () => {
    useIntrusionStore.setState({ activeSsid: 'Old Network' });
    useEngineStore.setState({ netContext: { ...NET, connected: false, ssid: null, wireless_adapters: [] } as any });
    renderPage();
    await waitFor(() => expect(useIntrusionStore.getState().activeSsid).toBeNull());
    expect(screen.queryByText('Old Network')).toBeNull();
  });

  test('RE-SCAN of a sweep of two subnets sweeps both again', async () => {
    renderPage([{ id: 'S-2', subnet: '10.0.0.0/24 [Office]', scan_mode: 'QUICK', host_count: 3,
      started_at: '2026-12-15 08:00:00', completed_at: '2026-12-15 08:05:00',
      subnets: JSON.stringify([{ cidr: '10.0.0.0/24', ssid: 'Office' }, { cidr: '10.2.0.0/24', ssid: 'Lab' }]) }]);
    await userEvent.click(screen.getByRole('button', { name: /SCAN HISTORY/i }));
    expect(await screen.findByText('10.2.0.0/24 [Lab]')).toBeTruthy();
    await userEvent.click(screen.getByRole('button', { name: /RE-SCAN/i }));
    await userEvent.click(within(await screen.findByRole('dialog', { name: 'Sweep configurator' }))
      .getByRole('button', { name: 'START SWEEP' }));
    await waitFor(() => expect(sent.find(s => s.cmd === 'start_intrusion')).toBeTruthy());
    expect(sent.find(s => s.cmd === 'start_intrusion')!.args.subnets).toEqual(['10.0.0.0/24', '10.2.0.0/24']);
  });

  test('SAVE TO ARCHIVE names the archive by its networks and records every subnet', async () => {
    useIntrusionStore.setState({ subnets: ['10.0.0.0/24', '10.2.0.0/24'],
      subnetSsids: { '10.0.0.0/24': 'Office', '10.2.0.0/24': 'Lab' } });
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: /SAVE TO ARCHIVE/i }));
    await waitFor(() => expect(stored).toHaveLength(1));
    expect(stored[0].targetName).toBe('Office + Lab · 2 subnets');
    expect(stored[0].rawData.subnet).toBe('10.0.0.0/24');
    expect(stored[0].rawData.subnets).toEqual([
      { cidr: '10.0.0.0/24', ssid: 'Office' }, { cidr: '10.2.0.0/24', ssid: 'Lab' }]);
  });

  test('passive capture listens on the audited network\'s adapter, and names it', async () => {
    useIntrusionStore.setState({ subnets: ['10.0.0.0/24', '10.2.0.0/24'] });
    useIntrusionStore.setState({ sweepTargets: [WIFI, LAB] });
    renderPage();
    await userEvent.click(screen.getByRole('button', { name: '10.2.0.0/24' }));
    await userEvent.click(screen.getByRole('button', { name: 'PASSIVE SIGINT' }));
    await userEvent.click(await screen.findByRole('button', { name: /INITIATE SIGINT/i }));
    await waitFor(() => expect(sent.find(s => s.cmd === 'start_passive')).toBeTruthy());
    expect(sent.find(s => s.cmd === 'start_passive')!.args.address).toBe('10.2.0.20');
    act(() => emit('passive_started', { interface: 'Wi-Fi 2', address: '10.2.0.20', duration: null }));
    expect(await screen.findByText(/IFACE: Wi-Fi 2/)).toBeTruthy();
  });

  /*
    The join is made on the radio without the default route, and the first
    subnet, picked for the operator, is the default route's: the capture
    listened on the auditor's own network.
  */
  test('after CONNECT & AUDIT, passive capture listens on the joined network unless a chip is clicked', async () => {
    useIntrusionStore.setState({ subnets: ['10.0.0.0/24', '10.2.0.0/24'], sweepTargets: [WIFI, LAB] });
    useEngineStore.setState({ join: { status: 'done', ssid: 'Lab', stage: null, error: null,
      result: { ok: true, ssid: 'Lab', ip: '10.2.0.20' } as any } });
    renderPage();
    await userEvent.click(screen.getByRole('button', { name: 'PASSIVE SIGINT' }));
    await userEvent.click(await screen.findByRole('button', { name: /INITIATE SIGINT/i }));
    await waitFor(() => expect(sent.find(s => s.cmd === 'start_passive')).toBeTruthy());
    expect(sent.find(s => s.cmd === 'start_passive')!.args.address).toBe('10.2.0.20');
  });

  test('a joined network this machine has since left is not where passive capture listens', async () => {
    useIntrusionStore.setState({ subnets: ['10.0.0.0/24'], sweepTargets: [WIFI] });
    useEngineStore.setState({
      netContext: { ...NET, wireless_adapters: [radio('Wi-Fi', 'Office', '10.0.0.7', true)] } as any,
      join: { status: 'done', ssid: 'Lab', stage: null, error: null, result: { ok: true, ssid: 'Lab', ip: '10.2.0.20' } as any },
    });
    renderPage();
    await userEvent.click(screen.getByRole('button', { name: 'PASSIVE SIGINT' }));
    await userEvent.click(await screen.findByRole('button', { name: /INITIATE SIGINT/i }));
    await waitFor(() => expect(sent.find(s => s.cmd === 'start_passive')).toBeTruthy());
    expect(sent.find(s => s.cmd === 'start_passive')!.args.address).toBe('10.0.0.7');
  });

  test('a subnet chip clicked after the join still chooses where passive capture listens', async () => {
    useIntrusionStore.setState({ subnets: ['10.0.0.0/24', '10.2.0.0/24'], sweepTargets: [WIFI, LAB] });
    useEngineStore.setState({ join: { status: 'done', ssid: 'Lab', stage: null, error: null,
      result: { ok: true, ssid: 'Lab', ip: '10.2.0.20' } as any } });
    renderPage();
    await userEvent.click(screen.getByRole('button', { name: /10\.0\.0\.0\/24/ }));
    await userEvent.click(screen.getByRole('button', { name: 'PASSIVE SIGINT' }));
    await userEvent.click(await screen.findByRole('button', { name: /INITIATE SIGINT/i }));
    await waitFor(() => expect(sent.find(s => s.cmd === 'start_passive')).toBeTruthy());
    expect(sent.find(s => s.cmd === 'start_passive')!.args.address).toBe('10.0.0.7');
  });
});
