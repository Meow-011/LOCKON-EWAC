/**
 * The drawer an operator opens before walking towards a radio.
 *
 *     npm run test:components
 *
 * Why this exists.
 *
 * The DIRECTION dial is the most actionable thing in this application: it is read
 * by someone deciding which way to walk. Two of its claims were corrected without
 * any test behind them.
 *
 * Phase 22 found that for an access point no estimator could place, `ap.latitude`
 * is the *receiver's* own position — so the dial pointed at the operator's feet,
 * steadily, with a crisp bearing and nothing saying so. For a mirror-ambiguous
 * one it points at whichever of two equally good candidates the estimator
 * reported, and walking the wrong way is the entire cost of that ambiguity.
 *
 * Phase 30 found the status dot and the warning were gated on `ap.is_vulnerable`
 * while the rest of the application asked the rule set. v2.0 also ties the LAN
 * AUDIT button to the network this machine is actually joined to, and words the
 * security explanation per encryption family rather than one alarming sentence
 * for all of them.
 */
import { describe, expect, test, beforeEach } from 'vitest';
import { render, screen, fireEvent, act, cleanup } from '@testing-library/react';
import { MemoryRouter, Routes, Route } from 'react-router-dom';
import { engineIPC } from '../../src/lib/ipc';

import { TargetDrawer } from '../../src/components/dashboard/TargetDrawer';
import { useMissionStore } from '../../src/stores/missionStore';
import { useEngineStore } from '../../src/stores/engineStore';
import { useUIStore } from '../../src/stores/uiStore';

const BSSID = 'AA:BB:CC:DD:EE:01';

const AP = (over: Record<string, unknown> = {}) => ({
  bssid: BSSID,
  ssid: 'TEST-NET',
  encryption: 'WPA2',
  rssi: -62,
  latitude: 13.7563,
  longitude: 100.5018,
  location_resolved: true,
  ...over,
});

/** Open the drawer on one access point, with the receiver at a given fix. */
function mount(ap: Record<string, unknown>, ego: { lat: number | null; lon: number | null } = { lat: 13.7500, lon: 100.5000 }) {
  useMissionStore.setState({ accessPoints: new Map([[BSSID, ap as any]]) } as any);
  useEngineStore.setState({
    acceptedLatitude: ego.lat, acceptedLongitude: ego.lon, acceptedHeading: 0,
  } as any);
  useUIStore.setState({ selectedBssid: BSSID } as any);
  /*
    Inside a router, because the LAN AUDIT control navigates to the audit page.
    That is the one thing this drawer does besides describe a radio, and a test
    that stubbed `useNavigate` away would stop covering the button it is here for.
  */
  return render(<MemoryRouter><TargetDrawer /></MemoryRouter>);
}

beforeEach(() => {
  useMissionStore.setState({ accessPoints: new Map() } as any);
  useUIStore.setState({ selectedBssid: null } as any);
});

describe('the DIRECTION dial', () => {
  test('an unresolved radio is told to the operator as not a bearing', () => {
    /*
      `ap.latitude` for an unresolved access point is the receiver's own
      position, so the arrow points at the operator's feet. It did that silently.
    */
    mount(AP({ location_resolved: false }));

    expect(screen.getByText(/NOT A BEARING/)).toBeTruthy();
    expect(screen.getByText(/points at\s+where it was heard from/)).toBeTruthy();
  });

  test('an ambiguous radio says the dial is one of two directions', () => {
    mount(AP({
      geometry_ambiguous: 1,
      location_mirror_lat: 13.7571,
      location_mirror_lon: 100.5018,
      location_mirror_distance_m: 89,
    }));

    expect(screen.getByText(/1 OF 2 DIRECTIONS/)).toBeTruthy();
    expect(screen.getByText(/89 m away/)).toBeTruthy();
  });

  test('a radio heard at two groups of places says the direction is in doubt', () => {
    // v2.1.4: the estimate may sit between two radios with one address, so the
    // dial may point at neither. Said before the mirror's line: it is the larger doubt.
    mount(AP({
      latitude: 19.8421,
      longitude: -141.2367,
      location_error_m: 180,
      location_two_groups: true,
      geometry_ambiguous: 1,
      location_mirror_lat: 19.8429,
      location_mirror_lon: -141.2367,
      location_mirror_distance_m: 89,
    }), { lat: 19.8400, lon: -141.2400 });

    expect(screen.getByText(/DIRECTION IN DOUBT — heard at two groups of places/)).toBeTruthy();
    expect(screen.queryByText(/1 OF 2 DIRECTIONS/)).toBeNull();
  });

  test('a resolved, unambiguous radio is not qualified at all', () => {
    // The caveats have to be absent when they do not apply, or they stop being
    // read when they do.
    mount(AP({ location_error_m: 30 }));

    expect(screen.queryByText(/NOT A BEARING/)).toBeNull();
    expect(screen.queryByText(/1 OF 2 DIRECTIONS/)).toBeNull();
    expect(screen.queryByText(/DIRECTION IN DOUBT/)).toBeNull();
  });

  test('a missing receiver fix and a missing radio position are different problems', () => {
    /*
      One is solved by waiting for satellites and the other by driving, and both
      were shown as "NO GPS FIX" until Phase 22.
    */
    const { unmount } = mount(AP(), { lat: null, lon: null });
    expect(screen.getByText('NO GPS FIX')).toBeTruthy();
    unmount();

    mount(AP({ latitude: null, longitude: null }));
    expect(screen.getByText('NO POSITION FOR THIS RADIO')).toBeTruthy();
  });

  test('the equator is a place, not a missing fix', () => {
    // `!latitude || !longitude` hid the dial on the equator and the prime
    // meridian; `coordinatePair` is the one rule, and only exactly 0, 0 is absent.
    mount(AP({ latitude: 0, longitude: 100.5018 }), { lat: 0, lon: 100.49 });

    expect(screen.queryByText('NO GPS FIX')).toBeNull();
    expect(screen.queryByText('NO POSITION FOR THIS RADIO')).toBeNull();
  });
});

describe('the LAN AUDIT control', () => {
  /*
    A sweep covers the network this machine is joined to, not the radio in the
    drawer. Offering LAN AUDIT for a radio the machine is not associated with
    would audit some other network under this one's name.
  */
  const joinedTo = (ssid: string | null, bssid: string | null) =>
    useEngineStore.setState({ netContext: { connected: !!ssid, ssid, bssid } } as any);

  test('it is offered when this machine is joined to the radio', () => {
    joinedTo('TEST-NET', BSSID);
    mount(AP({ encryption: 'WPA3' }));
    const button = screen.getByRole('button', { name: /LAN AUDIT/i });
    expect((button as HTMLButtonElement).disabled).toBe(false);
  });

  test('it is withheld, and says why, when the machine is on another network', () => {
    // On another network the drawer offers to join this one instead -- except
    // for a WEP network, which it refuses with the reason.
    joinedTo('OFFICE-LAN', '11:22:33:44:55:66');
    mount(AP({ encryption: 'WEP' }));
    expect(screen.queryByRole('button', { name: /^LAN AUDIT$/i })).toBeNull();
    const button = screen.getByTestId('connect-audit');
    expect((button as HTMLButtonElement).disabled).toBe(true);
    const hint = screen.getByTestId('audit-hint').textContent ?? '';
    expect(hint).toMatch(/OFFICE-LAN/);
    expect(hint).toMatch(/WEP is a legacy cipher/);
  });

  test('a WEP radio is never called secure', () => {
    joinedTo(null, null);
    mount(AP({ encryption: 'WEP', is_vulnerable: false }));
    expect(screen.queryByText(/SECURE/)).toBeNull();
    expect(screen.getByTestId('security-explanation').textContent).toMatch(/WEP is broken/);
  });

  test('an open network is not described as something to decrypt', () => {
    joinedTo(null, null);
    mount(AP({ encryption: 'OPEN' }));
    const text = screen.getByTestId('security-explanation').textContent ?? '';
    expect(text).toMatch(/No Wi-Fi encryption/);
    expect(text).not.toMatch(/decrypt/i);
  });

  test('TKIP is named only where the beacon offers it', () => {
    joinedTo(null, null);
    const said = (over: Record<string, unknown>) => {
      const { unmount } = mount(AP(over));
      const text = screen.getByTestId('security-explanation').textContent ?? '';
      unmount();
      return text;
    };
    const mixed = { encryption: 'WPA2', auth_type: 'WPA/WPA2-Personal' };
    expect(said({ ...mixed, cipher: 'CCMP' })).toMatch(/WPA1.* with AES: the beacon offers no TKIP/);
    expect(said({ ...mixed, cipher: 'CCMP+TKIP' })).toMatch(/The beacon offers TKIP/);
    expect(said({ ...mixed, cipher: null })).toMatch(/whether it offers TKIP is not known/);
    expect(said({ encryption: 'WPA', auth_type: 'WPA-Personal', cipher: 'CCMP' })).toMatch(/AES and no TKIP/);
  });

  test('a security that was not read says so, and a control character in the name is shown', () => {
    joinedTo(null, null);
    mount(AP({ ssid: 'KESTREL\u0001', encryption: null, is_vulnerable: false }));
    expect(screen.getByText('UNKNOWN')).toBeTruthy();
    expect(screen.getByTestId('security-explanation').textContent).toMatch(/could not be read/);
    expect(document.body.textContent).toContain('KESTREL⟨U+0001⟩');
  });
});

describe('CONNECT & AUDIT', () => {
  /*
    Joining from the drawer instead of through Windows. What has to hold: the
    passphrase leaves this component exactly once and is not kept anywhere; a
    join that landed goes on to the audit; a join that landed on a different
    radio stops and says so, because for a suspected evil twin that difference
    is the question.
  */
  const SECRET = 'correct horse battery';
  let sent: { cmd: string; data?: any }[] = [];

  beforeEach(() => {
    sent = [];
    (engineIPC as unknown as { send: unknown }).send = async (cmd: string, data?: unknown) => {
      sent.push({ cmd, data });
    };
    useEngineStore.setState({
      connected: true,
      netContext: { connected: true, ssid: 'OFFICE-LAN', bssid: '11:22:33:44:55:66', interface: 'Wi-Fi' },
      join: { status: 'idle', ssid: null, stage: null, result: null, error: null },
      savedProfiles: {},
    } as any);
  });

  function mountRouted(ap: Record<string, unknown>) {
    useMissionStore.setState({ accessPoints: new Map([[BSSID, ap as any]]) } as any);
    useUIStore.setState({ selectedBssid: BSSID } as any);
    return render(
      <MemoryRouter initialEntries={['/']}>
        <Routes>
          <Route path="/" element={<TargetDrawer />} />
          <Route path="/intrusion" element={<div>AUDIT PAGE</div>} />
        </Routes>
      </MemoryRouter>,
    );
  }

  const landed = (over: Record<string, unknown> = {}) => act(() => {
    useEngineStore.setState({
      netContext: { connected: true, ssid: 'TEST-NET', bssid: BSSID, interface: 'Wi-Fi' },
      join: {
        status: 'done', ssid: 'TEST-NET', stage: null, error: null,
        result: {
          ok: true, ssid: 'TEST-NET', family: 'WPA2', bssid_requested: BSSID, bssid_joined: BSSID,
          bssid_matches: true, interface: 'Wi-Fi', ip: '192.168.10.23',
          profile_name: 'LOCKON-AUDIT-TEST-NET-1234abcd', profile_created: true, reason: null, ...over,
        },
      },
    } as any);
  });

  test('the passphrase is sent once, cleared at once, and kept nowhere', async () => {
    mountRouted(AP({ encryption: 'WPA2', auth_type: 'WPA2-Personal' }));
    fireEvent.click(screen.getByTestId('connect-audit'));
    expect(screen.getByTestId('join-panel').textContent).toMatch(/leave OFFICE-LAN and join TEST-NET/);

    const input = screen.getByTestId('join-passphrase') as HTMLInputElement;
    expect(input.type).toBe('password');
    fireEvent.change(input, { target: { value: SECRET } });
    await act(async () => { fireEvent.click(screen.getByTestId('join-submit')); });

    const joins = sent.filter(c => c.cmd === 'join_network');
    expect(joins).toHaveLength(1);
    expect(joins[0].data).toMatchObject({ ssid: 'TEST-NET', bssid: BSSID, passphrase: SECRET, interface_name: 'Wi-Fi' });
    expect((screen.getByTestId('join-passphrase') as HTMLInputElement).value).toBe('');
    expect(JSON.stringify(useEngineStore.getState().join)).not.toContain(SECRET);
    expect(JSON.stringify(useEngineStore.getState().config)).not.toContain(SECRET);
  });

  test('a name that is not UTF-8 is joined by its octets, and any other name as before', async () => {
    // TIS-620 octets, listed one character per octet. Encoded, the listed name
    // is another network: the engine needs the octets to write the profile.
    const listed = '\u00c3\u00e9\u00d2\u00b9\u00a2\u00e9\u00d2\u00c7';
    mountRouted(AP({ ssid: listed, ssid_hex: 'C3E9D2B9A2E9D2C7', encryption: 'WPA2', auth_type: 'WPA2-Personal' }));
    fireEvent.click(screen.getByTestId('connect-audit'));
    fireEvent.change(screen.getByTestId('join-passphrase'), { target: { value: SECRET } });
    await act(async () => { fireEvent.click(screen.getByTestId('join-submit')); });
    expect(sent.filter(c => c.cmd === 'join_network')[0].data)
      .toMatchObject({ ssid: listed, ssid_hex: 'C3E9D2B9A2E9D2C7', bssid: BSSID });
    cleanup();

    sent = [];
    useEngineStore.setState({ join: { status: 'idle', ssid: null, stage: null, result: null, error: null } } as any);
    mountRouted(AP({ encryption: 'WPA2', auth_type: 'WPA2-Personal' }));
    fireEvent.click(screen.getByTestId('connect-audit'));
    fireEvent.change(screen.getByTestId('join-passphrase'), { target: { value: SECRET } });
    await act(async () => { fireEvent.click(screen.getByTestId('join-submit')); });
    const [join] = sent.filter(c => c.cmd === 'join_network');
    expect(join.data.ssid).toBe('TEST-NET');
    expect('ssid_hex' in join.data).toBe(false);
  });

  test('a join that landed on this radio goes straight on to the audit', async () => {
    mountRouted(AP({ encryption: 'WPA2' }));
    fireEvent.click(screen.getByTestId('connect-audit'));
    fireEvent.change(screen.getByTestId('join-passphrase'), { target: { value: SECRET } });
    await act(async () => { fireEvent.click(screen.getByTestId('join-submit')); });
    landed();
    expect(await screen.findByText('AUDIT PAGE')).toBeTruthy();
  });

  test('a join that landed on a different radio stops and says which', async () => {
    mountRouted(AP({ encryption: 'WPA2' }));
    fireEvent.click(screen.getByTestId('connect-audit'));
    fireEvent.change(screen.getByTestId('join-passphrase'), { target: { value: SECRET } });
    await act(async () => { fireEvent.click(screen.getByTestId('join-submit')); });
    landed({ bssid_joined: 'AA:BB:CC:DD:EE:99', bssid_matches: false });
    expect(screen.queryByText('AUDIT PAGE')).toBeNull();
    expect(screen.getByTestId('join-notice').textContent).toMatch(/AA:BB:CC:DD:EE:99, not this radio/);
    // The network is joined, so the audit is still offered -- by hand.
    expect(screen.getByRole('button', { name: /^LAN AUDIT$/i })).toBeTruthy();
  });

  /*
    A network Windows already remembers. The panel asks the engine once it
    opens and says so before anything is typed; the stored passphrase is never
    requested, and an empty field joins with the saved profile.
  */
  const savedAnswer = (saved: boolean | null) => act(() => {
    useEngineStore.setState(s => ({ savedProfiles: { ...s.savedProfiles, 'TEST-NET': saved } }) as any);
  });

  test('opening the panel asks whether Windows remembers the network', () => {
    useEngineStore.setState({ savedProfiles: {} } as any);
    mountRouted(AP({ encryption: 'WPA2' }));
    expect(sent.some(c => c.cmd === 'check_saved_profile')).toBe(false);
    fireEvent.click(screen.getByTestId('connect-audit'));
    const asks = sent.filter(c => c.cmd === 'check_saved_profile');
    expect(asks).toHaveLength(1);
    expect(asks[0].data).toEqual({ ssid: 'TEST-NET', interface_name: 'Wi-Fi' });
    // Until it answers, the hint promises nothing.
    expect(screen.getByTestId('join-saved-hint').textContent).toMatch(/if it has one/);
  });

  test('a saved network joins with an empty field and nothing is added', async () => {
    useEngineStore.setState({ savedProfiles: {} } as any);
    mountRouted(AP({ encryption: 'WPA2' }));
    fireEvent.click(screen.getByTestId('connect-audit'));
    savedAnswer(true);
    expect(screen.getByTestId('join-saved-hint').textContent).toMatch(/Saved in Windows/);
    expect(screen.getByTestId('join-panel').textContent).toMatch(/Nothing is added/);
    expect(screen.getByTestId('join-panel').textContent).not.toMatch(/temporary Wi-Fi profile is added/);

    await act(async () => { fireEvent.click(screen.getByTestId('join-submit')); });
    const joins = sent.filter(c => c.cmd === 'join_network');
    expect(joins).toHaveLength(1);
    expect(joins[0].data.passphrase).toBeNull();
  });

  test('typing a passphrase for a saved network says a temporary profile is added', () => {
    useEngineStore.setState({ savedProfiles: { 'TEST-NET': true } } as any);
    mountRouted(AP({ encryption: 'WPA2' }));
    fireEvent.click(screen.getByTestId('connect-audit'));
    fireEvent.change(screen.getByTestId('join-passphrase'), { target: { value: SECRET } });
    expect(screen.getByTestId('join-panel').textContent).toMatch(/temporary Wi-Fi profile is added/);
  });

  test('a network Windows does not remember cannot be sent without a passphrase', async () => {
    useEngineStore.setState({ savedProfiles: {} } as any);
    mountRouted(AP({ encryption: 'WPA2' }));
    fireEvent.click(screen.getByTestId('connect-audit'));
    savedAnswer(false);
    expect(screen.getByTestId('join-saved-hint').textContent).toMatch(/no saved profile/);
    expect((screen.getByTestId('join-submit') as HTMLButtonElement).disabled).toBe(true);
    await act(async () => { fireEvent.click(screen.getByTestId('join-submit')); });
    expect(sent.some(c => c.cmd === 'join_network')).toBe(false);

    fireEvent.change(screen.getByTestId('join-passphrase'), { target: { value: SECRET } });
    expect((screen.getByTestId('join-submit') as HTMLButtonElement).disabled).toBe(false);
  });

  test('a check that could not tell blocks nothing', () => {
    useEngineStore.setState({ savedProfiles: {} } as any);
    mountRouted(AP({ encryption: 'WPA2' }));
    fireEvent.click(screen.getByTestId('connect-audit'));
    savedAnswer(null);
    expect(screen.getByTestId('join-saved-hint').textContent).toMatch(/if it has one/);
    expect((screen.getByTestId('join-submit') as HTMLButtonElement).disabled).toBe(false);
  });

  test('an open network asks for no passphrase', () => {
    mountRouted(AP({ encryption: 'OPEN', auth_type: 'Open' }));
    fireEvent.click(screen.getByTestId('connect-audit'));
    expect(screen.queryByTestId('join-passphrase')).toBeNull();
    expect(sent.some(c => c.cmd === 'check_saved_profile')).toBe(false);
  });

  test('networks this cannot join honestly are refused with the reason', () => {
    for (const [ap, why] of [
      [AP({ encryption: 'WPA2', auth_type: 'WPA2-Enterprise' }), /802\.1X/],
      [AP({ ssid: '' }), /hidden network/],
    ] as const) {
      const { unmount } = mountRouted(ap as Record<string, unknown>);
      expect((screen.getByTestId('connect-audit') as HTMLButtonElement).disabled).toBe(true);
      expect(screen.getByTestId('audit-hint').textContent).toMatch(why);
      unmount();
    }
  });
});

describe('the signal history', () => {
  test('the first reading of a new selection is kept', () => {
    /*
      Two effects: append on a new RSSI, clear on a new selection. On a new
      selection the append ran first and the clear wiped it, so the second
      reading drew one bar, too few for the sparkline, and a steady RSSI never
      drew one at all.
    */
    mount(AP({ rssi: -62 }));
    expect(screen.queryByText('SIGNAL HISTORY')).toBeNull();
    act(() => { useMissionStore.setState({ accessPoints: new Map([[BSSID, AP({ rssi: -70 }) as any]]) } as any); });
    expect(screen.getByText('SIGNAL HISTORY')).toBeTruthy();
  });
});
