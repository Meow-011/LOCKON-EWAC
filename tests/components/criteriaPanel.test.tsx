/**
 * CRITERIA: the rules, read from the code that applies them.
 *
 *     npm run test:components
 *
 * Why this exists.
 *
 * The maps give every access point a shape and a colour from the rule set, and
 * nothing on screen said which rule, with what score, for what reason. The
 * panel answers that from the tables `assessAccessPoint` scores with, so these
 * tests hold it to them: every rule in the engine is a row, a rule added to the
 * engine without a row fails here, and "Why this rating?" opens on the rule the
 * access point was actually rated by.
 *
 * The rogue-AP indicators are the one part the frontend does not score. Their
 * descriptions are written in `src/lib/criteria.ts`, so a test reads the
 * engine's own `evil_twin.py` and fails when an indicator is added, renamed or
 * moves in or out of the encryption set.
 */
import { describe, expect, test, beforeEach, afterEach, vi } from 'vitest';
import { act, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { readFileSync } from 'node:fs';

import { CriteriaPanel } from '../../src/components/common/CriteriaPanel';
import { MapView } from '../../src/components/dashboard/MapView';
import { ReportMap } from '../../src/components/reports/ReportMap';
import { TargetDrawer } from '../../src/components/dashboard/TargetDrawer';
import { ArchiveTable } from '../../src/components/reports/ArchiveTable';
import {
  CRITERIA_SECTIONS, criteriaAnchor, ROGUE_INDICATORS, UNRECOGNISED_ROW,
} from '../../src/lib/criteria';
import {
  CONFIDENCE_MEANING, encryptionRuleKey, ENCRYPTION_RULE_SELECTION, ENCRYPTION_RULES, HEADLINE_COUNT_RULE,
  METHODOLOGY_VERSION, ROGUE_RULES, SEVERITY_BANDS, WPS_RULES,
} from '../../src/lib/riskEngine';
import { engineIPC } from '../../src/lib/ipc';
import { useMissionStore } from '../../src/stores/missionStore';
import { useUIStore } from '../../src/stores/uiStore';
import { useEngineStore } from '../../src/stores/engineStore';
import { instances, resetMapStub } from './stubs/maplibre-gl';
import { whenInvoke } from './stubs/api-core';

// Relative to the repository root, where vitest runs, as resultOwner.test.tsx reads its sources.
const EVIL_TWIN = readFileSync('engine/scanner/evil_twin.py', 'utf8');

/** The engine's indicator table, `WEIGHTS = { "code": weight, ... }`, in order. */
function engineWeights(): [string, number][] {
  const block = /WEIGHTS = \{([\s\S]*?)\n\}/.exec(EVIL_TWIN)?.[1] ?? '';
  return [...block.matchAll(/"([a-z_]+)":\s*(\d+)/g)].map(m => [m[1], Number(m[2])]);
}

function engineEncryptionIndicators(): string[] {
  const set = /ENCRYPTION_INDICATORS = \{([^}]*)\}/.exec(EVIL_TWIN)?.[1] ?? '';
  return [...set.matchAll(/"([a-z_]+)"/g)].map(m => m[1]).sort();
}

function engineThreshold(name: string): number {
  return Number(new RegExp(`^${name} = (\\d+)`, 'm').exec(EVIL_TWIN)?.[1]);
}

const BSSID = 'AA:BB:CC:DD:EE:01';
const AP = (over: Record<string, unknown> = {}) => ({
  bssid: BSSID, ssid: 'TEST-NET', encryption: 'WPA2', vendor: 'Acme', rssi: -62,
  latitude: 13.7563, longitude: 100.5018, location_resolved: true, ...over,
});
const WPS_UNLOCKED = { wps_scanned_at: '2026-12-01 10:00:00', wps_enabled: 1, wps_locked: 0 };

const report = (aps: Record<string, unknown>[]) => ({
  id: 'WIFI-C', type: 'WIFI_WARDRIVE', targetName: 'drive', timestamp: '2026-12-10T10:00:00Z', simulated: false,
  rawData: { accessPoints: aps, pathCoords: [[100.5, 13.75], [100.51, 13.76]] },
}) as any;

/** Where `scrollIntoView` was last called: jsdom has none, so it is recorded. */
let scrolledTo: Element | null = null;

beforeEach(() => {
  resetMapStub();
  scrolledTo = null;
  (Element.prototype as any).scrollIntoView = function scrollIntoView(this: Element) { scrolledTo = this; };
  Object.defineProperty(window.navigator, 'onLine', { value: true, configurable: true });
  whenInvoke('basemap_status', () => ({ installed: false, path: 'x', size_bytes: 0 }));
  useMissionStore.setState({ accessPoints: new Map(), pathCoords: [] } as any);
  useUIStore.setState({ selectedBssid: null } as any);
  useEngineStore.setState(s => ({ config: { ...s.config, enableHeatmap: false, enable3DBuildings: false } }) as any);
});

afterEach(() => {
  delete (Element.prototype as any).scrollIntoView;
});

const panel = () => screen.getByTestId('criteria-panel');
const ruleKeys = () => screen.getAllByTestId('criteria-rule').map(r => r.getAttribute('data-rule'));
const highlighted = () => panel().querySelector('[data-highlighted="true"]')?.getAttribute('data-rule') ?? null;

describe('the panel is the rule set', () => {
  test('every encryption, WPS and rogue rule the engine scores with is a row, and nothing else', () => {
    render(<CriteriaPanel target={{ section: 'marks' }} onClose={() => {}} />);
    const expected = [
      ...Object.keys(ENCRYPTION_RULES).map(k => `encryption:${k}`),
      `encryption:${UNRECOGNISED_ROW}`,
      ...Object.keys(WPS_RULES).map(k => `wps:${k}`),
      ...Object.keys(ROGUE_RULES).map(k => `rogue:${k}`),
    ];
    expect(ruleKeys()).toEqual(expected);
    // Each row carries its rule's own words and score, not a summary of them.
    for (const [key, rule] of Object.entries(ENCRYPTION_RULES)) {
      const row = document.getElementById(`criteria-encryption-${key}`)!;
      expect(row.textContent).toContain(rule.title);
      expect(row.textContent).toContain(rule.rationale);
      expect(row.textContent).toContain(rule.remediation);
      expect(row.textContent).toMatch(new RegExp(String.raw`score\s*${rule.score}(?!\d)`));
    }
    for (const [key, rule] of Object.entries(WPS_RULES)) {
      const row = document.getElementById(`criteria-wps-${key}`)!;
      expect(row.textContent).toContain(rule.rationale);
      expect(row.textContent).toMatch(new RegExp(String.raw`score\s*${rule.score}(?!\d)`));
    }
    for (const [key, rule] of Object.entries(ROGUE_RULES)) {
      expect(document.getElementById(`criteria-rogue-${key}`)!.textContent).toMatch(new RegExp(String.raw`score\s*${rule.score}(?!\d)`));
    }
  });

  test('every section has its anchor, and the title names the rule set version', () => {
    render(<CriteriaPanel target={{ section: 'marks' }} onClose={() => {}} />);
    for (const s of CRITERIA_SECTIONS) {
      const el = document.getElementById(criteriaAnchor(s.id));
      expect(el, s.id).toBeTruthy();
      expect(el!.textContent).toContain(s.title.toUpperCase());
    }
    expect(screen.getByRole('dialog').textContent).toContain(`v${METHODOLOGY_VERSION}`);
    // The map key itself, from the table the layers read.
    expect(screen.getByTestId('mark-key')).toBeTruthy();
  });

  test('the bands, the confidence levels and the headline rule are printed from the rule set', () => {
    render(<CriteriaPanel target={{ section: 'severity' }} onClose={() => {}} />);
    const bands = screen.getByTestId('criteria-bands');
    for (const b of SEVERITY_BANDS) expect(bands.textContent).toContain(b.level);
    expect(bands.textContent).toContain(`${SEVERITY_BANDS[0].min}–100`);
    const confidence = screen.getByTestId('criteria-confidence');
    for (const meaning of Object.values(CONFIDENCE_MEANING)) expect(confidence.textContent).toContain(meaning);
    expect(screen.getByTestId('criteria-section-severity').textContent).toContain(HEADLINE_COUNT_RULE);
  });

  test('each way of choosing an encryption rule is printed with an example the rule set agrees with', () => {
    render(<CriteriaPanel target={{ section: 'encryption' }} onClose={() => {}} />);
    const steps = screen.getByTestId('criteria-selection').querySelectorAll('li');
    expect(steps.length).toBe(ENCRYPTION_RULE_SELECTION.length);
    for (const step of ENCRYPTION_RULE_SELECTION) {
      const { encryption, auth_type, cipher } = step.example;
      expect(encryptionRuleKey(encryption, auth_type, cipher), step.when).toBe(step.rule);
      expect(step.rule in ENCRYPTION_RULES, step.rule).toBe(true);
    }
  });
});

describe('the rogue-AP indicators are the engine\'s', () => {
  test('the indicators described are the ones evil_twin.py scores, in its order', () => {
    const weights = engineWeights();
    expect(weights.length).toBeGreaterThan(0);
    expect(ROGUE_INDICATORS.map(i => i.code)).toEqual(weights.map(([code]) => code));
    expect(ROGUE_INDICATORS.filter(i => i.encryption).map(i => i.code).sort()).toEqual(engineEncryptionIndicators());
  });

  test('without the engine the weights are said to be missing, not invented', async () => {
    render(<CriteriaPanel target={{ section: 'rogue' }} onClose={() => {}} />);
    await vi.waitFor(() => expect(screen.getByText(/engine is not running/)).toBeTruthy());
    expect(screen.queryByTestId('criteria-engine-rogue')).toBeNull();
    expect(screen.getByTestId('criteria-indicators').textContent).not.toMatch(/weight \d/);
  });

  test('with the engine running it prints the weights and thresholds the engine sent', async () => {
    const weights = Object.fromEntries(engineWeights());
    const thresholds = { SUSPECTED: engineThreshold('SUSPECTED_AT'), LIKELY: engineThreshold('LIKELY_AT'), CONFIRMED: engineThreshold('CONFIRMED_AT') };
    vi.spyOn(engineIPC, 'connected', 'get').mockReturnValue(true);
    vi.spyOn(engineIPC, 'send').mockImplementation(async (cmd: string) => {
      if (cmd !== 'get_methodology') return;
      (engineIPC as any).dispatch({ event: 'methodology', data: { evil_twin: { name: 'Rogue AP / Evil Twin indicator scoring', version: 4, weights, thresholds } }, ts: '' });
    });
    render(<CriteriaPanel target={{ section: 'rogue' }} onClose={() => {}} />);
    const engine = await vi.waitFor(() => screen.getByTestId('criteria-engine-rogue'));
    expect(engine.textContent).toContain(`LIKELY at ${thresholds.LIKELY}`);
    const open = screen.getByTestId('criteria-indicators').querySelector('[data-indicator="open_clone_of_secured"]')!;
    expect(open.textContent).toContain(`weight ${weights.open_clone_of_secured}`);
  });
});

describe('opening and closing', () => {
  test('CRITERIA beside the live map\'s KEY opens the panel at the map marks', () => {
    useMissionStore.setState({ accessPoints: new Map([[BSSID, AP() as any]]) } as any);
    render(<MapView />);
    act(() => { instances[instances.length - 1].emit('load'); });
    expect(screen.queryByTestId('criteria-panel')).toBeNull();
    fireEvent.click(screen.getByTestId('criteria-open'));
    expect(panel()).toBeTruthy();
    expect(scrolledTo?.id).toBe(criteriaAnchor('marks'));
  });

  test('CRITERIA on the report\'s survey map opens the panel too', () => {
    render(<ReportMap report={report([AP()])} focusBssid={null} />);
    act(() => { instances[0].emit('load'); });
    fireEvent.click(screen.getByTestId('criteria-open'));
    expect(panel()).toBeTruthy();
    expect(scrolledTo?.id).toBe(criteriaAnchor('marks'));
  });

  test('Esc closes the panel and leaves the report map\'s focus where it was', async () => {
    render(<ReportMap report={report([AP()])} focusBssid={BSSID} />);
    act(() => { instances[0].emit('load'); });
    fireEvent.click(screen.getByTestId('why-rating'));
    expect(panel()).toBeTruthy();
    fireEvent.keyDown(document, { key: 'Escape' });
    await vi.waitFor(() => expect(screen.queryByTestId('criteria-panel')).toBeNull());
    // One Esc, one layer: the focus chip is still there.
    expect(screen.getByTestId('map-focus-chip')).toBeTruthy();
  });
});

describe('"Why this rating?" opens on the rule behind the rating', () => {
  function openDrawer(ap: Record<string, unknown>) {
    useMissionStore.setState({ accessPoints: new Map([[BSSID, ap as any]]) } as any);
    useUIStore.setState({ selectedBssid: BSSID } as any);
    render(<MemoryRouter><TargetDrawer /></MemoryRouter>);
    fireEvent.click(screen.getByTestId('why-rating'));
  }

  test('an open network, from the live drawer: the OPEN rule', () => {
    openDrawer(AP({ encryption: 'OPEN' }));
    expect(highlighted()).toBe('encryption:OPEN');
    expect(scrolledTo?.id).toBe('criteria-encryption-OPEN');
  });

  test('a possible rogue outranks its encryption, from the live drawer: that verdict\'s step', () => {
    openDrawer(AP({ encryption: 'WPA', rogue_verdict: 'LIKELY' }));
    expect(highlighted()).toBe('rogue:LIKELY');
  });

  test('unlocked WPS 2.0, from the report map\'s focused access point: the 2.0 rule', () => {
    render(<ReportMap report={report([AP({ ...WPS_UNLOCKED, wps_version: '2.0' })])} focusBssid={BSSID} />);
    act(() => { instances[0].emit('load'); });
    fireEvent.click(screen.getByTestId('why-rating'));
    expect(highlighted()).toBe('wps:enabled_unlocked_v2');
    expect(scrolledTo?.id).toBe('criteria-wps-enabled_unlocked_v2');
  });

  test('unlocked WPS 1.0, from the live drawer: the 1.0 rule, not the 2.0 one', () => {
    openDrawer(AP({ ...WPS_UNLOCKED, wps_version: '1.0' }));
    expect(highlighted()).toBe('wps:enabled_unlocked_v1_or_unstated');
  });

  test('WPA2 raises nothing, and the data table opens on the rule that says why', () => {
    const setFocusBssid = vi.fn();
    render(
      <ArchiveTable
        selectedReport={report([AP()])}
        tableData={[AP()]}
        sortConfig={null as any}
        handleSort={() => {}}
        subjectSeverity={(() => ({ severity: 'INFO', confidence: null })) as any}
        setFocusBssid={setFocusBssid}
        setViewMode={() => {}}
      />,
    );
    fireEvent.click(screen.getByTestId('why-rating'));
    expect(highlighted()).toBe('encryption:WPA2');
    expect(document.getElementById('criteria-encryption-WPA2')!.textContent).toContain('Raises no finding');
    // The link is not a row click: the row would have switched to the map.
    expect(setFocusBssid).not.toHaveBeenCalled();
  });
});
