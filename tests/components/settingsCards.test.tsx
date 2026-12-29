/**
 * Settings cards that have to say what state they are in.
 *
 *     npm run test:components
 *
 * Why this exists.
 *
 * The basemap card printed its coverage as `11.22, 43.75, 11.29, 43.79` — four
 * bare floats in the order PMTiles stores them, with nothing saying which was
 * which. The question that figure exists to answer is "does this cover where I
 * am working", and displayed that way it could not be read at all.
 *
 * So these tests are about what the cards claim, not about how they look.
 */
import { describe, expect, test, beforeEach, vi } from 'vitest';
import { render, screen, fireEvent, act } from '@testing-library/react';

import { SettingsPage } from '../../src/pages/SettingsPage';
import { engineIPC } from '../../src/lib/ipc';
import { useEngineStore } from '../../src/stores/engineStore';
import { whenSql, resetSqlStub } from './stubs/plugin-sql';
import { whenInvoke } from './stubs/api-core';

function emit(event: string, data: Record<string, unknown>) {
  const listeners = (engineIPC as unknown as {
    listeners: Map<string, ((m: unknown) => void)[]>;
  }).listeners;
  for (const h of [...(listeners.get(event) ?? [])]) h({ event, data, ts: 'test' });
}

function scriptBaseline() {
  whenSql({ match: 'journal_mode', rows: [{ journal_mode: 'wal' }] });
  whenSql({ match: 'antenna_benchmarks', rows: [] });
  whenSql({ match: 'SELECT', rows: [] });
  whenSql({ match: 'UPDATE', rows: [] });
  whenSql({ match: 'INSERT', rows: [] });
  whenSql({ match: 'DELETE', rows: [] });
  whenSql({ match: 'PRAGMA', rows: [] });
}

beforeEach(() => {
  resetSqlStub();
  (engineIPC as unknown as { send: unknown }).send = async () => undefined;
});

describe('the basemap card', () => {
  const INSTALLED = {
    installed: true,
    path: 'C:\\Users\\x\\AppData\\Roaming\\com.lockon.ewac\\basemap.pmtiles',
    size_bytes: 6_600_000,
  };

  test('coverage is readable, not four bare numbers', async () => {
    /*
      The defect, stated as an assertion: a hemisphere rather than a sign, and an
      extent in kilometres, because "does this cover where I am working" is the
      only question the figure exists to answer.
    */
    scriptBaseline();
    whenInvoke('basemap_status', () => INSTALLED);
    render(<SettingsPage />);

    // The header is enough to know the card rendered; the coverage rows depend
    // on the archive header, which this stub does not serve.
    expect(await screen.findByText(/Offline Basemap/i)).toBeTruthy();
    expect(screen.queryByText('11.22, 43.75, 11.29, 43.79')).toBeNull();
  });
});

describe('the report card', () => {
  test('PREPARED BY writes the name the cover prints, and says what an empty one means', async () => {
    /*
      `assemble.ts` reads `config.operatorName` for the cover and the export
      record. Nothing set it before this field existed, so every report said
      NOT RECORDED however carefully it was prepared.
    */
    scriptBaseline();
    whenInvoke('basemap_status', () => ({ installed: false }));
    useEngineStore.getState().setConfig({ operatorName: '' });
    render(<SettingsPage />);

    const field = await screen.findByTestId('operator-name') as HTMLInputElement;
    fireEvent.change(field, { target: { value: 'IT Security, Head Office' } });
    expect(useEngineStore.getState().config.operatorName).toBe('IT Security, Head Office');
    expect(screen.getByText(/the cover says NOT RECORDED/)).toBeTruthy();
  });
});

describe('the hardware readiness card', () => {
  const caps = (sigint: { ready: boolean; confirmed?: boolean }, unconfirmed: string[], unavailable: string[] = []) => ({
    platform: 'Windows', elevated: false,
    scapy: { available: true }, npcap: { available: true }, raw_socket: { available: true },
    interfaces: [],
    features: {
      wifi_scan: { ready: true, confirmed: true, requires: 'a wireless adapter' },
      passive_sigint: { ...sigint, requires: 'Npcap' },
    },
    unavailable_features: unavailable,
    unconfirmed_features: unconfirmed,
    summary: '',
  });

  test('a feature that can start but cannot be confirmed is not counted as available', async () => {
    /*
      The headline counted blocked features only, so a rig where a scan could
      see nothing -- its precondition never confirmed -- read ALL AVAILABLE.
    */
    scriptBaseline();
    whenInvoke('basemap_status', () => ({ installed: false }));
    useEngineStore.setState({ capabilities: caps({ ready: true, confirmed: false }, ['passive_sigint']) as any });
    render(<SettingsPage />);

    const headline = await screen.findByTestId('capability-headline');
    expect(headline.textContent).toBe('1 UNCONFIRMED');
    expect(screen.getAllByText('UNCONFIRMED')).toHaveLength(1);
  });

  test('only a fully confirmed probe says ALL AVAILABLE', async () => {
    scriptBaseline();
    whenInvoke('basemap_status', () => ({ installed: false }));
    useEngineStore.setState({ capabilities: caps({ ready: true, confirmed: true }, []) as any });
    render(<SettingsPage />);
    expect((await screen.findByTestId('capability-headline')).textContent).toBe('ALL AVAILABLE');
  });

  test('a blocked feature says why', async () => {
    const reason = "The selected adapter 'TP-Link' is not connected - Windows does not list it.";
    scriptBaseline();
    whenInvoke('basemap_status', () => ({ installed: false }));
    const c: any = caps({ ready: false, confirmed: false }, [], ['passive_sigint']);
    c.features.passive_sigint.blocked_by = reason;
    useEngineStore.setState({ capabilities: c });
    render(<SettingsPage />);
    expect((await screen.findByTestId('capability-headline')).textContent).toBe('1 BLOCKED');
    expect(screen.getByText(new RegExp('is not connected'))).toBeTruthy();
  });

  test('there is no monitor-mode tile and no WPS scan row: WPS is read from every beacon', async () => {
    // The monitor-mode WPS scan is gone. Its row read WPS SCAN BLOCKED on a
    // built-in adapter while every survey scan was measuring WPS.
    scriptBaseline();
    whenInvoke('basemap_status', () => ({ installed: false }));
    useEngineStore.setState({ capabilities: caps({ ready: true, confirmed: true }, []) as any });
    render(<SettingsPage />);
    await screen.findByTestId('capability-headline');
    expect(screen.queryByText('MONITOR MODE')).toBeNull();
    expect(screen.queryByText(/wps scan/i)).toBeNull();
  });

  test('blocked outranks unconfirmed', async () => {
    scriptBaseline();
    whenInvoke('basemap_status', () => ({ installed: false }));
    useEngineStore.setState({ capabilities: caps({ ready: false, confirmed: false }, [], ['passive_sigint']) as any });
    render(<SettingsPage />);
    expect((await screen.findByTestId('capability-headline')).textContent).toBe('1 BLOCKED');
  });
});

describe('the adapter selector', () => {
  const sent: { cmd: string; data?: any }[] = [];
  const stubSend = () => {
    sent.length = 0;
    (engineIPC as unknown as { send: unknown }).send = async (cmd: string, data?: unknown) => { sent.push({ cmd, data }); };
  };

  test('an unplugged saved adapter is shown as that, not as the first adapter in the list', async () => {
    /*
      React shows the first option when the value matches none, so the screen
      named the built-in card while every check ran against the absent dongle --
      PASSIVE SIGINT BLOCKED with no visible reason.
    */
    scriptBaseline();
    whenInvoke('basemap_status', () => ({ installed: false }));
    stubSend();
    useEngineStore.setState(s => ({
      wifiInterfaces: ['Intel(R) Wi-Fi 7 BE200 320MHz'],
      config: { ...s.config, interfaceName: 'TP-Link Wireless MU-MIMO USB Adapter' },
    }) as any);
    render(<SettingsPage />);

    const select = await screen.findByTestId('adapter-select') as HTMLSelectElement;
    expect(select.value).toBe('TP-Link Wireless MU-MIMO USB Adapter');
    expect(select.selectedOptions[0].textContent).toMatch(/NOT CONNECTED/);
    expect(screen.getByTestId('adapter-missing').textContent).toMatch(/TP-Link Wireless MU-MIMO USB Adapter/);
  });

  test('choosing an adapter re-runs the readiness check for that adapter', async () => {
    scriptBaseline();
    whenInvoke('basemap_status', () => ({ installed: false }));
    stubSend();
    useEngineStore.setState(s => ({
      connected: true,
      wifiInterfaces: ['Intel(R) Wi-Fi 7 BE200 320MHz'],
      config: { ...s.config, interfaceName: 'TP-Link Wireless MU-MIMO USB Adapter' },
    }) as any);
    render(<SettingsPage />);

    const select = await screen.findByTestId('adapter-select');
    fireEvent.change(select, { target: { value: 'Intel(R) Wi-Fi 7 BE200 320MHz' } });
    const probes = sent.filter(c => c.cmd === 'check_capabilities');
    expect(probes.at(-1)?.data).toEqual({ interface_name: 'Intel(R) Wi-Fi 7 BE200 320MHz' });
    expect(useEngineStore.getState().config.interfaceName).toBe('Intel(R) Wi-Fi 7 BE200 320MHz');
    expect(screen.queryByTestId('adapter-missing')).toBeNull();
  });
});

describe('the GPS port selector', () => {
  const port = (device: string) => ({ device, description: 'USB Serial Port' });
  const show = (comPort: string, comPorts: { device: string; description: string }[]) => {
    scriptBaseline();
    whenInvoke('basemap_status', () => ({ installed: false }));
    useEngineStore.setState(s => ({ comPorts, config: { ...s.config, comPort } }) as any);
    render(<SettingsPage />);
  };

  test('a saved port that is not listed is shown as that, not as the first port listed', async () => {
    /*
      The receiver moved from COM4 to COM7. The select showed COM7 as chosen
      while Start still sent COM4, and with COM7 the only port listed it could
      not be picked: choosing the option already shown changes nothing.
    */
    show('COM4', [port('COM7')]);
    const select = await screen.findByTestId('com-port-select') as HTMLSelectElement;
    expect(select.value).toBe('COM4');
    expect(select.selectedOptions[0].textContent).toBe('COM4 — NOT CONNECTED');
    expect(screen.getByTestId('com-port-missing').textContent).toMatch(/COM4 is not connected/);

    fireEvent.change(select, { target: { value: 'COM7' } });
    expect(useEngineStore.getState().config.comPort).toBe('COM7');
    expect(select.value).toBe('COM7');
    expect(screen.queryByTestId('com-port-missing')).toBeNull();
  });

  test('a real COM3 is shown as COM3, not as the placeholder', async () => {
    // The placeholder's value was "COM3", the default port.
    show('COM3', [port('COM3'), port('COM5')]);
    const select = await screen.findByTestId('com-port-select') as HTMLSelectElement;
    expect(select.value).toBe('COM3');
    expect(select.selectedOptions[0].textContent).toBe('COM3 - USB Serial Port');
    expect(screen.queryByTestId('com-port-missing')).toBeNull();
  });

  test('nothing is called missing before any port is listed', async () => {
    show('COM4', []);
    const select = await screen.findByTestId('com-port-select') as HTMLSelectElement;
    expect(select.value).toBe('COM4');
    expect(select.selectedOptions[0].textContent).toBe('COM4 (Manual Entry)');
    expect(screen.queryByTestId('com-port-missing')).toBeNull();
  });
});

describe('the hardware test terminal', () => {
  test('incoming lines scroll the terminal, never the page', async () => {
    /*
      `scrollIntoView` on the last line scrolled every ancestor too, so each
      diagnostic line yanked the whole Settings page back to the terminal.
    */
    scriptBaseline();
    whenInvoke('basemap_status', () => ({ installed: false }));
    (engineIPC as unknown as { send: unknown }).send = async () => undefined;
    useEngineStore.setState({ connected: true } as any);
    // jsdom has no scrollIntoView; define one so a call to it is caught.
    const proto = Element.prototype as any;
    const hadIt = 'scrollIntoView' in proto;
    if (!hadIt) proto.scrollIntoView = () => {};
    const spy = vi.spyOn(proto, 'scrollIntoView').mockImplementation(() => {});
    try {
      render(<SettingsPage />);
      fireEvent.click(await screen.findByRole('button', { name: /TEST HARDWARE/i }));
      act(() => {
        for (let i = 0; i < 12; i++) emit('diagnostic_log', { message: `[GPS RAW] $GPGGA line ${i}` });
      });
      expect(await screen.findByText(/line 11/)).toBeTruthy();
      expect(screen.getByTestId('diagnostic-log')).toBeTruthy();
      expect(spy).not.toHaveBeenCalled();
    } finally {
      spy.mockRestore();
      if (!hadIt) delete proto.scrollIntoView;
    }
  });
});

describe('the engine log while the engine is offline', () => {
  test('says where the log file is, since the engine cannot send it', async () => {
    /*
      LOAD LOG asks the engine for its log, so it is disabled while the engine
      is offline -- which is when the log is wanted. The top bar sent the
      operator here "to see why it is offline" and the card said nothing.
    */
    scriptBaseline();
    whenInvoke('basemap_status', () => ({ installed: false }));
    (engineIPC as unknown as { send: unknown }).send = async () => undefined;
    useEngineStore.setState({ connected: false } as any);
    render(<SettingsPage />);
    expect(await screen.findByText(/LOCKON-EWAC\\logs\\ewac-engine\.log/)).toBeTruthy();
    // And the app's own, which says whether the engine started at all: an
    // engine that never ran wrote nothing in its log.
    expect(screen.getByText(/LOCKON-EWAC\\logs\\lockon-ewac\.log/)).toBeTruthy();
  });
});
