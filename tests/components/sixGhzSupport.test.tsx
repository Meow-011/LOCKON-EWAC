/**
 * "0 on 6 GHz" says whether the adapter could have heard 6 GHz at all.
 *
 *     npm run test:components
 *
 * Why this exists.
 *
 * Every survey so far counted zero access points on 6 GHz, and the coverage
 * table printed the zero with nothing beside it. From an adapter that cannot
 * tune 6 GHz that zero is a limit of the equipment; from one that can, it is a
 * result. The capability probe now states each band (`capabilities.wifi_bands`),
 * and these tests hold the three places it is read: the coverage line, the
 * method appendix's capability table, and the live readiness card.
 */
import { describe, expect, test, beforeEach } from 'vitest';
import { render, screen } from '@testing-library/react';

import { formatCoverage, type CoverageRow } from '../../src/lib/coverageDB';
import { sixGhzSupportNote, describeWifiBands } from '../../src/lib/bandSupport';
import { SettingsPage } from '../../src/pages/SettingsPage';
import { engineIPC } from '../../src/lib/ipc';
import { useEngineStore } from '../../src/stores/engineStore';
import { whenSql, resetSqlStub } from './stubs/plugin-sql';
import { whenInvoke } from './stubs/api-core';

const band = (state: string, source = 'driver band list (netsh wlan show drivers)', note?: string) =>
  ({ state, source, ...(note ? { note } : {}) });

const bands = (six: ReturnType<typeof band>) => ({
  wifi_bands: {
    adapter: 'Example Adapter',
    source: six.source,
    bands: { '2.4 GHz': band('supported'), '5 GHz': band('supported'), '6 GHz': six },
  },
});

const ROW = {
  mission_id: 'm1', computed_at: '2026-12-10 10:00:00',
  aps_2g: 41, aps_5g: 27, aps_6g: 0, aps_unknown_band: 0,
  gap_count: 0, channels_seen: '[]',
} as unknown as CoverageRow;

const bandLine = (lines: string[]) => lines.find(l => l.startsWith('Access points by band'));

describe('the coverage line', () => {
  test('a zero on 6 GHz from an adapter that cannot tune it says so', () => {
    const note = sixGhzSupportNote(bands(band('not_supported', 'driver radio types (netsh wlan show drivers)')) as any);
    expect(bandLine(formatCoverage(ROW, note))).toBe(
      'Access points by band: 41 on 2.4 GHz, 27 on 5 GHz, 0 on 6 GHz (adapter at export: 6 GHz not supported)');
  });

  test('from an adapter that can, the zero is a result and says that instead', () => {
    const note = sixGhzSupportNote(bands(band('supported')) as any);
    expect(bandLine(formatCoverage(ROW, note))).toContain('0 on 6 GHz (adapter at export: 6 GHz supported)');
  });

  test('an unknown answer, an older engine and no probe at all are all unknown', () => {
    for (const caps of [bands(band('unknown', 'driver radio types (netsh wlan show drivers)')), {}, null, undefined]) {
      expect(bandLine(formatCoverage(ROW, sixGhzSupportNote(caps as any))))
        .toContain('0 on 6 GHz (adapter 6 GHz support unknown)');
    }
  });

  test('the unknown-band count still follows the qualifier', () => {
    const row = { ...ROW, aps_unknown_band: 3 } as CoverageRow;
    expect(bandLine(formatCoverage(row, 'adapter 6 GHz support unknown')))
      .toBe('Access points by band: 41 on 2.4 GHz, 27 on 5 GHz, 0 on 6 GHz (adapter 6 GHz support unknown), 3 band unknown');
  });

  test('without a qualifier the line reads as it always did', () => {
    expect(bandLine(formatCoverage(ROW))).toBe('Access points by band: 41 on 2.4 GHz, 27 on 5 GHz, 0 on 6 GHz');
  });
});

describe('the method appendix row', () => {
  test('names every band and the source', () => {
    const text = describeWifiBands(bands(band('not_supported')).wifi_bands as any);
    expect(text).toBe('2.4 GHz supported, 5 GHz supported, 6 GHz NOT SUPPORTED '
      + '(source: driver band list (netsh wlan show drivers); adapter Example Adapter)');
  });

  test('an engine that did not report bands is UNKNOWN, not blank', () => {
    expect(describeWifiBands(undefined)).toMatch(/^UNKNOWN/);
  });
});

describe('the readiness card', () => {
  function scriptBaseline() {
    whenSql({ match: 'journal_mode', rows: [{ journal_mode: 'wal' }] });
    whenSql({ match: 'SELECT', rows: [] });
    whenSql({ match: 'PRAGMA', rows: [] });
    whenInvoke('basemap_status', () => ({ installed: false }));
  }
  const caps = (extra: object) => ({
    platform: 'Windows', elevated: false,
    scapy: { available: true }, npcap: { available: true }, raw_socket: { available: true },
    interfaces: [],
    features: { wifi_scan: { ready: true, confirmed: true, requires: 'a wireless adapter' } },
    unavailable_features: [], unconfirmed_features: [], summary: '',
    ...extra,
  });

  beforeEach(() => {
    resetSqlStub();
    (engineIPC as unknown as { send: unknown }).send = async () => undefined;
  });

  test('an 802.11ax adapter without a band list is UNKNOWN on 6 GHz, with the reason', async () => {
    scriptBaseline();
    useEngineStore.setState({ capabilities: caps(bands(band('unknown', 'driver radio types (netsh wlan show drivers)',
      '802.11ax/be is listed, but that does not mean 6 GHz'))) as any });
    render(<SettingsPage />);
    const label = await screen.findByText('WI-FI 6 GHZ BAND');
    const tile = label.parentElement!;
    expect(tile.textContent).toContain('UNKNOWN');
    expect(tile.textContent).toContain('does not mean 6 GHz');
  });

  test('a driver band list with 6 GHz is YES, and one without it is NO', async () => {
    scriptBaseline();
    useEngineStore.setState({ capabilities: caps(bands(band('supported'))) as any });
    const { unmount } = render(<SettingsPage />);
    expect((await screen.findByText('WI-FI 6 GHZ BAND')).parentElement!.textContent).toContain('YES');
    unmount();
    scriptBaseline();
    useEngineStore.setState({ capabilities: caps(bands(band('not_supported'))) as any });
    render(<SettingsPage />);
    expect((await screen.findByText('WI-FI 6 GHZ BAND')).parentElement!.textContent).toContain('NO');
  });
});
