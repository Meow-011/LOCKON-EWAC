/**
 * LAN audit on a machine with two adapters: Wi-Fi and Ethernet both up, or a
 * second radio joined to the network under audit.
 *
 *     npm run test:components
 *
 * The rules each piece follows, one at a time: what is ticked, which SSID a
 * subnet belongs to, which radio a join uses, how two sweeps of different
 * subnets are compared, what an archive is called, and what the header says.
 * The page as a whole is in lanAudit.test.tsx ("a machine on two networks").
 */
import { describe, expect, test } from 'vitest';
import { render, screen } from '@testing-library/react';

import { defaultSelection, ssidOf, ssidsOf, addressOn } from '../../src/components/intrusion/sweepTargets';
import { SweepTargetPicker } from '../../src/components/intrusion/SweepTargetPicker';
import { joinInterface } from '../../src/lib/joinNetwork';
import { compareSweeps, sessionSubnets } from '../../src/lib/sweepCompare';
import { sweepArchiveName, nodeReport } from '../../src/lib/report/sweepArchive';
import { AuditHeader } from '../../src/components/intrusion/AuditHeader';
import type { NetContext, SweepTarget, WirelessAdapter } from '../../src/types/engine';

const target = (cidr: string, address: string, extra: Partial<SweepTarget> = {}): SweepTarget => ({
  cidr, address, adapter: null, virtual: false, primary: false, narrowed_from: null, ...extra,
});
const radio = (iface: string, ssid: string | null, ip: string | null, route = false): WirelessAdapter => ({
  interface: iface, guid: iface, description: iface, connected: !!ssid, ssid, bssid: null,
  local_ip: ip, cidr: null, default_route: route,
});
const net = (adapters: WirelessAdapter[] | undefined, extra: Partial<NetContext> = {}): NetContext => ({
  connected: true, ssid: 'Office', bssid: null, auth_type: null, cipher: null, radio_type: null,
  channel: null, rssi: null, rx_mbps: null, tx_mbps: null, interface: 'Wi-Fi', local_ip: '10.0.0.7',
  subnet: '10.0.0.0/24', gateway_ip: '10.0.0.1', gateway_mac: null, gateway_is_ap: null, note: '',
  wireless_adapters: adapters, ...extra,
});

describe('what is ticked', () => {
  const WIFI = target('10.0.0.0/24', '10.0.0.7', { primary: true, has_gateway: true });
  const WIRED = target('10.1.0.0/24', '10.1.0.7', { has_gateway: true });
  const ISOLATED = target('10.2.0.0/24', '10.2.0.20', { has_gateway: false });
  const VMNET = target('192.168.150.0/24', '192.168.150.1', { virtual: true, has_gateway: true });

  test('every real network with a gateway, the default route\'s first', () => {
    expect(defaultSelection([WIRED, VMNET, WIFI, ISOLATED])).toEqual(['10.0.0.0/24', '10.1.0.0/24']);
  });

  test('a joined network is ticked whether or not it has a gateway', () => {
    expect(defaultSelection([WIFI, ISOLATED], ['10.2.0.20'])).toEqual(['10.0.0.0/24', '10.2.0.0/24']);
    expect(defaultSelection([WIFI, ISOLATED], [null])).toEqual(['10.0.0.0/24']);
  });

  test('an engine that does not say which networks have a gateway ticks the one in use, as before', () => {
    const old = [WIFI, WIRED].map(({ has_gateway: _, ...t }) => t);
    expect(defaultSelection(old)).toEqual(['10.0.0.0/24']);
  });
});

describe('which SSID a subnet belongs to', () => {
  const two = net([radio('Wi-Fi', 'Office', '10.0.0.7', true), radio('Wi-Fi 2', 'Lab', '10.2.0.20')]);

  test('the radio whose own address is in it', () => {
    expect(ssidOf('10.0.0.0/24', two)).toBe('Office');
    expect(ssidOf('10.2.0.0/24', two)).toBe('Lab');
    // Ethernet: no radio is on it.
    expect(ssidOf('10.1.0.0/24', two)).toBeNull();
  });

  test('an engine without the list: its one SSID, for its own network only', () => {
    const old = net(undefined);
    expect(ssidOf('10.0.0.0/24', old)).toBe('Office');
    expect(ssidOf('10.1.0.0/24', old)).toBeNull();
    expect(ssidOf('10.0.0.0/24', { ...old, same_adapter: false })).toBeNull();
  });

  /*
    Two adapters on one range: the first radio found was named, whichever one the
    sweep went through.
  */
  test('two adapters on one range: the SSID of the one the sweep goes through', () => {
    const same = net([radio('Wi-Fi', 'Home', '192.168.1.34', true), radio('Wi-Fi 4', 'Client', '192.168.1.101')]);
    expect(ssidOf('192.168.1.0/24', same, '192.168.1.101')).toBe('Client');
    expect(ssidOf('192.168.1.0/24', same, '192.168.1.34')).toBe('Home');
    // Swept through the Ethernet beside them: no SSID, not the radio's.
    expect(ssidOf('192.168.1.0/24', same, '192.168.1.20')).toBeNull();
    // Without the configurator's list, the first radio, as before.
    expect(ssidOf('192.168.1.0/24', same)).toBe('Home');
    const rows = [target('192.168.1.0/24', '192.168.1.101')];
    expect(ssidsOf(['192.168.1.0/24', '10.2.0.0/24'], same, rows))
      .toEqual({ '192.168.1.0/24': 'Client', '10.2.0.0/24': null });
  });

  test('the address passive capture listens from is this machine\'s on that subnet', () => {
    expect(addressOn('10.2.0.0/24', [], two)).toBe('10.2.0.20');
    expect(addressOn('10.1.0.0/24', [target('10.1.0.0/24', '10.1.0.7')], two)).toBe('10.1.0.7');
    expect(addressOn(null, [], two)).toBe('10.0.0.7');
    expect(addressOn('172.16.0.0/24', [], two)).toBeNull();
  });
});

describe('two adapters on one range, in the Sweep Configurator', () => {
  const picker = (t: SweepTarget) => render(
    <SweepTargetPicker targets={[t]} targetsError={null} typedRanges={[]} selected={[t.cidr]}
      onToggle={() => {}} onAddRange={() => {}} onRemoveRange={() => {}} onAutoDetect={() => {}} />,
  );
  const wifi = { adapter: 'Wireless LAN adapter Wi-Fi', address: '192.168.1.34', ssid: 'Home', virtual: false };

  test('the same network: one row, naming both adapters and the one the sweep goes through', () => {
    picker(target('192.168.1.0/24', '192.168.1.20', {
      adapter: 'Ethernet adapter Ethernet', also_on: [{ ...wifi, other_network: false }],
    }));
    const text = screen.getByTestId('sweep-targets').textContent ?? '';
    expect(text).toContain('Also reached through Wireless LAN adapter Wi-Fi (192.168.1.34, "Home"). '
      + 'Swept once, through Ethernet adapter Ethernet.');
    expect(text).not.toMatch(/different network/);
  });

  test('another network on the same range: says it is not swept and how to reach it', () => {
    picker(target('192.168.1.0/24', '192.168.1.20', {
      adapter: 'Ethernet adapter Ethernet', also_on: [{ ...wifi, other_network: true }],
    }));
    const text = screen.getByTestId('sweep-targets').textContent ?? '';
    expect(text).toContain('Wireless LAN adapter Wi-Fi (192.168.1.34, "Home") is on a different network '
      + 'that uses the same range. Windows sends this sweep through Ethernet adapter Ethernet only, so that '
      + 'network is not swept: to audit it, disconnect Ethernet adapter Ethernet and sweep again.');
  });

  test('an engine that does not list the others says nothing of them', () => {
    picker(target('192.168.1.0/24', '192.168.1.20', { adapter: 'Ethernet adapter Ethernet' }));
    expect(screen.getByTestId('sweep-targets').textContent).not.toMatch(/Also reached|different network/);
  });
});

describe('the radio CONNECT & AUDIT joins on', () => {
  test('with two radios, the one that does not carry the default route', () => {
    expect(joinInterface(net([radio('Wi-Fi', 'Office', '10.0.0.7', true), radio('Wi-Fi 2', 'Lab', '10.2.0.20')])))
      .toBe('Wi-Fi 2');
  });

  test('a free radio before one on another network', () => {
    expect(joinInterface(net([radio('Wi-Fi', 'Office', '10.0.0.7', true), radio('Wi-Fi 2', 'Lab', '10.2.0.20'),
                              radio('Wi-Fi 3', null, null)]))).toBe('Wi-Fi 3');
  });

  test('with one radio, the one netsh reported, as before', () => {
    expect(joinInterface(net([radio('Wi-Fi', 'Office', '10.0.0.7', true)]))).toBe('Wi-Fi');
    expect(joinInterface(net(undefined))).toBe('Wi-Fi');
    expect(joinInterface(null)).toBeNull();
  });
});

describe('comparing two sweeps subnet by subnet', () => {
  const h = (ip: string, ...ports: number[]) => ({ ip, ports: ports.map(port => ({ port, service: 'x' })) });
  // One that lists its subnets is known to have run to its end; how an older one ended is not known (v2.1.5).
  const sweep = (subnets: string[] | null, hosts: ReturnType<typeof h>[]) => ({
    subnet: `${(subnets ?? ['10.0.0.0/24'])[0]} [Office]`,
    subnets: subnets ? JSON.stringify(subnets.map(cidr => ({ cidr, ssid: null }))) : null,
    scan_mode: 'QUICK', completed_at: '2026-12-15 08:00:00', hosts,
    archived_end: subnets ? { stopped: false, finished: subnets, unfinished: [] } : null,
  });

  test('only the subnets both covered are compared, and the rest is said', () => {
    const d = compareSweeps(
      sweep(['10.0.0.0/24', '10.1.0.0/24'], [h('10.0.0.5'), h('10.1.0.5'), h('10.1.0.6')]),
      sweep(['10.0.0.0/24'], [h('10.0.0.5', 22), h('10.0.0.9')]),
    );
    // The Ethernet hosts are not gone: the later sweep never covered them.
    expect(d.gone).toEqual([]);
    expect(d.added.map(x => x.ip)).toEqual(['10.0.0.9']);
    expect(d.caveats.join(' ')).toMatch(/10\.1\.0\.0\/24 only in the earlier.*only 10\.0\.0\.0\/24 is compared/);
    expect(d.subnets).toEqual([{ cidr: '10.0.0.0/24', added: 1, gone: 0, unseen: 0, opened: 1, closed: 0 }]);
  });

  test('each common subnet has its own count', () => {
    const both = ['10.0.0.0/24', '10.1.0.0/24'];
    const d = compareSweeps(sweep(both, [h('10.0.0.5'), h('10.1.0.5')]), sweep(both, [h('10.0.0.5'), h('10.1.0.8')]));
    expect(d.subnets).toEqual([
      { cidr: '10.0.0.0/24', added: 0, gone: 0, unseen: 0, opened: 0, closed: 0 },
      { cidr: '10.1.0.0/24', added: 1, gone: 1, unseen: 0, opened: 0, closed: 0 },
    ]);
    expect(d.caveats).toEqual([]);
  });

  test('no subnet in common compares nothing, and says so', () => {
    const d = compareSweeps(sweep(['10.0.0.0/24'], [h('10.0.0.5')]), sweep(['10.1.0.0/24'], [h('10.1.0.5')]));
    expect(d.added).toEqual([]);
    expect(d.gone).toEqual([]);
    expect(d.caveats.join(' ')).toMatch(/no subnet in common/);
  });

  test('two sweeps recorded before the list are compared whole, as before', () => {
    const d = compareSweeps(sweep(null, [h('10.0.0.5'), h('10.1.0.5')]), sweep(null, [h('10.0.0.5')]));
    expect(d.gone.map(x => x.ip)).toEqual(['10.1.0.5']);
    expect(d.subnets).toBeNull();
  });

  /*
    The first comparison after the upgrade: an older sweep of the Wi-Fi alone
    against one of Wi-Fi and Ethernet, ticked by default now. Compared whole, it
    called every Ethernet host new, and nothing said why.
  */
  test('an older sweep against one of two subnets does not call the second subnet\'s hosts new', () => {
    const d = compareSweeps(sweep(null, [h('10.0.0.5')]),
                            sweep(['10.0.0.0/24', '10.1.0.0/24'], [h('10.0.0.5'), h('10.1.0.5'), h('10.1.0.6')]));
    expect(d.added).toEqual([]);
    expect(d.subnets).toEqual([{ cidr: '10.0.0.0/24', added: 0, gone: 0, unseen: 0, opened: 0, closed: 0 }]);
    const said = d.caveats.join(' ');
    expect(said).toMatch(/earlier sweep was recorded before each sweep listed its subnets: it is taken to have covered 10\.0\.0\.0\/24/);
    expect(said).toMatch(/10\.1\.0\.0\/24 only in the later/);
  });

  test('an older sweep that found hosts on the second subnet is compared there too', () => {
    const d = compareSweeps(sweep(null, [h('10.0.0.5'), h('10.1.0.5')]),
                            sweep(['10.0.0.0/24', '10.1.0.0/24'], [h('10.0.0.5'), h('10.1.0.6')]));
    expect(d.added.map(x => x.ip)).toEqual(['10.1.0.6']);
    expect(d.gone.map(x => x.ip)).toEqual(['10.1.0.5']);
    expect(d.caveats.join(' ')).toMatch(/taken to have covered 10\.0\.0\.0\/24, 10\.1\.0\.0\/24/);
  });

  test('hosts of an older sweep outside the later one\'s subnets are left out, and counted', () => {
    const d = compareSweeps(sweep(null, [h('10.0.0.5'), h('10.1.0.5')]), sweep(['10.0.0.0/24'], [h('10.0.0.5')]));
    expect(d.gone).toEqual([]);
    expect(d.caveats.join(' ')).toMatch(/1 of its hosts lies outside the other sweep's subnets and are not compared/);
  });

  test('a session\'s subnets, from the list or from its one subnet', () => {
    expect(sessionSubnets({ subnet: '10.0.0.0/24 [Office]', subnets: null }))
      .toEqual([{ cidr: '10.0.0.0/24', ssid: 'Office' }]);
    expect(sessionSubnets({ subnet: '10.0.0.0/24', subnets: 'not json' }))
      .toEqual([{ cidr: '10.0.0.0/24', ssid: null }]);
    expect(sessionSubnets({ subnet: 'x', subnets: JSON.stringify([{ cidr: '10.0.0.0/24', ssid: 'Office' }, { cidr: '10.1.0.0/24', ssid: null }]) }))
      .toEqual([{ cidr: '10.0.0.0/24', ssid: 'Office' }, { cidr: '10.1.0.0/24', ssid: null }]);
  });
});

describe('what an archive is called', () => {
  test('the network and the subnet, or how many subnets', () => {
    expect(sweepArchiveName([{ cidr: '10.0.0.0/24', ssid: 'Office' }])).toBe('Office · 10.0.0.0/24');
    expect(sweepArchiveName([{ cidr: '10.0.0.0/24', ssid: 'Office' }, { cidr: '10.1.0.0/24', ssid: null }]))
      .toBe('Office · 2 subnets');
    expect(sweepArchiveName([{ cidr: '10.0.0.0/24', ssid: null }])).toBe('10.0.0.0/24');
  });

  test('a host\'s report is named for it and labelled with its own subnet', () => {
    const host = { ip: '10.1.0.5', hostname: null, mac: null, vendor: null, os: null, open_ports: [], status: 'up' } as any;
    const r = nodeReport(host, ['10.0.0.0/24', '10.1.0.0/24'], 1);
    expect(r.targetName).toBe('Host 10.1.0.5');
    expect(r.rawData.subnet).toBe('10.1.0.0/24');
    expect(nodeReport(host, '10.0.0.0/24', 1).rawData.subnet).toBe('10.0.0.0/24');
  });
});

describe('the header', () => {
  const props = {
    viewMode: 'ACTIVE' as const, onViewMode: () => {}, activeSsid: 'Office',
    subnets: ['10.0.0.0/24', '10.2.0.0/24'], targetSubnet: '10.0.0.0/24', activeSubnet: '10.0.0.0/24',
    onSubnet: () => {}, sweepInterrupted: false, sweepStopped: false, auditProfiles: [],
    isActive: false, progress: 0, hasHosts: true, archiveState: 'IDLE' as const,
    onHistory: () => {}, onArchive: () => {}, onToggle: () => {},
  };

  test('each subnet chip names its own network, and the one SSID is not shown beside them', () => {
    render(<AuditHeader {...props} subnetSsids={{ '10.0.0.0/24': 'Office', '10.2.0.0/24': 'Lab' }} />);
    expect(screen.getByRole('button', { name: /Lab ·\s*10\.2\.0\.0\/24/ })).toBeTruthy();
    expect(screen.queryByTestId('active-ssid')).toBeNull();
  });

  test('before a sweep names its subnets, the network in use is shown on its own', () => {
    render(<AuditHeader {...props} subnets={[]} />);
    expect(screen.getByTestId('active-ssid').textContent).toBe('Office');
  });

  test('says what its buttons do', () => {
    const { rerender } = render(<AuditHeader {...props} />);
    expect(screen.getByRole('button', { name: 'START SWEEP' })).toBeTruthy();
    expect(screen.getByRole('button', { name: /SAVE TO ARCHIVE/ })).toBeTruthy();
    rerender(<AuditHeader {...props} archiveState="ARCHIVED" savedAt={Date.UTC(2026, 11, 15, 12, 0)} />);
    expect(screen.getByRole('button', { name: /SAVED/ }).getAttribute('title')).toMatch(/^In the ARCHIVE since /);
    rerender(<AuditHeader {...props} isActive />);
    expect(screen.getByRole('button', { name: 'STOP SWEEP' })).toBeTruthy();
  });
});
