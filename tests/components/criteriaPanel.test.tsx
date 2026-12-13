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
 *
 * The panel is also held to being readable: a contents list that follows the
 * scroll, prose in the sans face justified at a readable measure, each rule's
 * reasons folded away until asked for (and open for the rule a link came for),
 * and a diagram per section drawn from the same tables -- every rule on the
 * ruler, every branch in the trees, and the path the access point took marked.
 */
import { describe, expect, test, beforeEach, afterEach, vi } from 'vitest';
import { act, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { readFileSync } from 'node:fs';

import { CriteriaPanel } from '../../src/components/common/CriteriaPanel';
import { EncryptionFlow, rulerTicks } from '../../src/components/common/CriteriaDiagrams';
import { MapView } from '../../src/components/dashboard/MapView';
import { ReportMap } from '../../src/components/reports/ReportMap';
import { TargetDrawer } from '../../src/components/dashboard/TargetDrawer';
import { ArchiveTable } from '../../src/components/reports/ArchiveTable';
import {
  CRITERIA_SECTIONS, criteriaAnchor, encryptionSelectionStep, ROGUE_INDICATORS, UNRECOGNISED_ROW, WPS_TREE,
} from '../../src/lib/criteria';
import {
  CONFIDENCE_MEANING, encryptionRuleKey, ENCRYPTION_FINDING_MIN_SCORE, ENCRYPTION_RULE_SELECTION, ENCRYPTION_RULES,
  HEADLINE_COUNT_RULE, METHODOLOGY_VERSION, ROGUE_RULES, scoreToSeverity, SEVERITY_BANDS, WPS_RULES, wpsRuleKey,
} from '../../src/lib/riskEngine';
import { AP_MARK_COLOURS, AP_SHAPES } from '../../src/lib/apMarks';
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
const expandedRules = () => [...panel().querySelectorAll('[data-expanded="true"]')].map(r => r.getAttribute('data-rule'));
/** The boxes a diagram draws on the access point's path, in drawing order. */
const pathNodes = (testId: string) =>
  [...screen.getByTestId(testId).querySelectorAll('[data-node][data-on-path="true"]')].map(n => n.getAttribute('data-node'));
const pathEdges = (testId: string) =>
  [...screen.getByTestId(testId).querySelectorAll('[data-edge][data-on-path="true"]')].map(n => n.getAttribute('data-edge'));
const LAST_STEP = ENCRYPTION_RULE_SELECTION.length - 1;
const ALL_STEPS = ENCRYPTION_RULE_SELECTION.map((_, i) => `step-${i}`);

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
    // The map's own vocabulary, from the table the layers read: every shape's meaning.
    const shapes = screen.getByTestId('criteria-shapes');
    for (const s of AP_SHAPES) expect(shapes.textContent).toContain(s.meaning);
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
      const { encryption, auth_type, cipher, owe_transition_bssid } = step.example;
      expect(encryptionRuleKey(encryption, auth_type, cipher, owe_transition_bssid), step.when).toBe(step.rule);
      expect(step.rule in ENCRYPTION_RULES, step.rule).toBe(true);
    }
  });
});

describe('it reads as a page, not a wall', () => {
  test('the contents list names every section in order, scrolls to it and marks it', () => {
    render(<CriteriaPanel target={{ section: 'marks' }} onClose={() => {}} />);
    const toc = screen.getByTestId('criteria-toc');
    const items = [...toc.querySelectorAll('button[data-toc]')];
    expect(items.map(b => b.textContent)).toEqual(CRITERIA_SECTIONS.map(s => s.title));
    expect(toc.querySelector('[aria-current="location"]')?.getAttribute('data-toc')).toBe('marks');
    for (const s of CRITERIA_SECTIONS) {
      fireEvent.click(toc.querySelector(`[data-toc="${s.id}"]`)!);
      expect(scrolledTo?.id).toBe(criteriaAnchor(s.id));
      expect(toc.querySelector('[aria-current="location"]')?.getAttribute('data-toc')).toBe(s.id);
    }
  });

  test('the contents list follows the scroll where the browser can say what is in view', () => {
    // jsdom has none; this stands in for the browser's, as the panel uses it.
    let notify: ((entries: { target: Element; isIntersecting: boolean }[]) => void) | null = null;
    const observed: Element[] = [];
    vi.stubGlobal('IntersectionObserver', class {
      constructor(cb: typeof notify) { notify = cb; }
      observe(el: Element) { observed.push(el); }
      disconnect() {}
    });
    try {
      render(<CriteriaPanel target={{ section: 'marks' }} onClose={() => {}} />);
      expect(observed.map(el => el.id)).toEqual(CRITERIA_SECTIONS.map(s => criteriaAnchor(s.id)));
      const wps = observed.find(el => el.id === criteriaAnchor('wps'))!;
      const marks = observed.find(el => el.id === criteriaAnchor('marks'))!;
      act(() => notify!([{ target: marks, isIntersecting: false }, { target: wps, isIntersecting: true }]));
      expect(screen.getByTestId('criteria-toc').querySelector('[aria-current="location"]')?.getAttribute('data-toc')).toBe('wps');
    } finally {
      vi.unstubAllGlobals();
    }
  });

  test('prose is set to be read: the sans face, justified and hyphenated in English, at a readable measure', () => {
    render(<CriteriaPanel target={{ section: 'wps', row: 'enabled_locked' }} onClose={() => {}} />);
    const prose = [...panel().querySelectorAll('[data-prose]')];
    // The section intros, the rationale and the positions text among them.
    expect(prose.length).toBeGreaterThan(20);
    for (const p of prose) {
      expect(p.className, p.textContent ?? '').toMatch(/\bfont-sans\b/);
      expect(p.className).toMatch(/\btext-justify\b/);
      expect(p.className).toMatch(/\bhyphens-auto\b/);
      expect(p.className).toContain('max-w-[72ch]');
      expect(p.className).not.toMatch(/\bfont-mono\b/);
      expect(p.closest('[lang]')?.getAttribute('lang')).toBe('en');
    }
    const rationale = document.getElementById('criteria-wps-enabled_locked-why')!;
    expect(rationale.querySelector('[data-prose]')!.textContent).toBe(WPS_RULES.enabled_locked.rationale);
  });

  test('each card is headed by what a reader calls the rule, with its key as a tag', () => {
    render(<CriteriaPanel target={{ section: 'marks' }} onClose={() => {}} />);
    for (const [key, rule] of Object.entries(WPS_RULES)) {
      const card = document.getElementById(`criteria-wps-${key}`)!;
      expect(card.querySelector('h5')!.textContent).toBe(rule.when);
      expect(card.querySelector('code')!.textContent).toBe(key);
    }
    for (const [key, rule] of Object.entries(ENCRYPTION_RULES)) {
      expect(document.getElementById(`criteria-encryption-${key}`)!.querySelector('h5')!.textContent).toBe(rule.title);
    }
  });

  test('the reasons are folded away until asked for, and the button says so', () => {
    render(<CriteriaPanel target={{ section: 'marks' }} onClose={() => {}} />);
    expect(expandedRules()).toEqual([]);
    const card = document.getElementById('criteria-encryption-WEP')!;
    const why = card.querySelector<HTMLButtonElement>('button[data-testid="criteria-why"]')!;
    const body = document.getElementById(why.getAttribute('aria-controls')!)!;
    expect(why.getAttribute('aria-expanded')).toBe('false');
    expect(body.hidden).toBe(true);
    // Folded, not absent: the words are the rule's and stay in the page.
    expect(body.textContent).toContain(ENCRYPTION_RULES.WEP.rationale);
    fireEvent.click(why);
    expect(why.getAttribute('aria-expanded')).toBe('true');
    expect(body.hidden).toBe(false);
    expect(expandedRules()).toEqual(['encryption:WEP']);
    fireEvent.click(why);
    expect(body.hidden).toBe(true);
  });

  test('a link to one rule opens that card, and only that one', () => {
    render(<CriteriaPanel target={{ section: 'wps', row: 'enabled_unlocked_v2' }} onClose={() => {}} />);
    expect(expandedRules()).toEqual(['wps:enabled_unlocked_v2']);
    expect(highlighted()).toBe('wps:enabled_unlocked_v2');
    expect(document.getElementById('criteria-wps-enabled_unlocked_v2-why')!.hidden).toBe(false);
  });
});

describe('the diagrams are the tables, drawn', () => {
  test('there is one per section, each an image with a label that says what it shows', () => {
    render(<CriteriaPanel target={{ section: 'marks' }} onClose={() => {}} />);
    const images = screen.getAllByRole('img').filter(el => el.tagName.toLowerCase() === 'svg' && el.getAttribute('data-testid'));
    expect(images.map(el => el.getAttribute('data-testid')).sort()).toEqual([
      'criteria-flow', 'criteria-mark-grid', 'criteria-positions', 'criteria-rogue-pipeline', 'criteria-ruler', 'criteria-wps-tree',
    ]);
    for (const img of images) {
      expect(img.getAttribute('aria-label')!.length).toBeGreaterThan(60);
      expect(img.querySelector('title')!.textContent).toBe(img.getAttribute('aria-label'));
    }
  });

  test('the ruler has the bands and a tick for every rule at its score, those below the floor said to raise nothing', () => {
    render(<CriteriaPanel target={{ section: 'severity' }} onClose={() => {}} />);
    const ruler = screen.getByTestId('criteria-ruler');
    const ticks = [...ruler.querySelectorAll('[data-tick]')];
    expect(ticks.map(t => t.getAttribute('data-tick')).sort()).toEqual([
      ...Object.keys(ENCRYPTION_RULES).map(k => `encryption:${k}`), `encryption:${UNRECOGNISED_ROW}`,
      ...Object.keys(WPS_RULES).map(k => `wps:${k}`), ...Object.keys(ROGUE_RULES).map(k => `rogue:${k}`),
    ].sort());
    for (const [key, rule] of Object.entries(ENCRYPTION_RULES)) {
      const tick = ruler.querySelector(`[data-tick="encryption:${key}"]`)!;
      expect(tick.textContent).toMatch(new RegExp(`^${rule.score}\\D`));
      expect(tick.textContent!.includes('no finding')).toBe(rule.score < ENCRYPTION_FINDING_MIN_SCORE);
    }
    for (const [key, rule] of Object.entries(WPS_RULES)) {
      expect(ruler.querySelector(`[data-tick="wps:${key}"]`)!.textContent).toMatch(new RegExp(`^${rule.score}\\D`));
    }
    expect(rulerTicks().map(t => t.score)).toEqual([...rulerTicks().map(t => t.score)].sort((a, b) => b - a));
    expect(ruler.querySelectorAll('[data-band]').length).toBe(SEVERITY_BANDS.length);
  });

  test('the flowchart has a box per selection step and every rule as a leaf', () => {
    render(<CriteriaPanel target={{ section: 'encryption' }} onClose={() => {}} />);
    const flow = screen.getByTestId('criteria-flow');
    for (let i = 0; i <= LAST_STEP; i++) expect(flow.querySelector(`[data-node="step-${i}"]`)!.textContent).toContain(ENCRYPTION_RULE_SELECTION[i].check);
    for (const key of [...Object.keys(ENCRYPTION_RULES), UNRECOGNISED_ROW]) {
      expect(flow.querySelector(`[data-node="family-${key}"]`), key).toBeTruthy();
    }
    // Each step before the last points at the one rule it picks, and no two pick the same.
    const branchRules = ENCRYPTION_RULE_SELECTION.slice(0, -1).map((s, i) => flow.querySelector(`[data-node="step-${i}-leaf"]`)!.getAttribute('data-rule'));
    expect(branchRules).toEqual(ENCRYPTION_RULE_SELECTION.slice(0, -1).map(s => s.rule));
    expect(new Set(branchRules).size).toBe(branchRules.length);
    expect(pathNodes('criteria-flow')).toEqual([]);
  });

  test('every example the flowchart is built on takes its own step and ends at the rule encryptionRuleKey returns', () => {
    ENCRYPTION_RULE_SELECTION.forEach((s, i) => {
      const { encryption, auth_type, cipher, owe_transition_bssid } = s.example;
      const rule = encryptionRuleKey(encryption, auth_type, cipher, owe_transition_bssid);
      const step = encryptionSelectionStep(s.example);
      expect(step, s.check).toBe(i);
      const { unmount } = render(<EncryptionFlow row={rule} step={step!} />);
      const nodes = pathNodes('criteria-flow');
      expect(nodes.slice(0, -1)).toEqual(['start', ...ALL_STEPS.slice(0, i + 1)]);
      const end = screen.getByTestId('criteria-flow').querySelector(`[data-node="${nodes[nodes.length - 1]}"]`)!;
      expect(end.getAttribute('data-rule'), s.check).toBe(rule);
      unmount();
    });
  });

  test('the WPS tree has a leaf for every WPS rule, each reached the way wpsRuleKey decides', () => {
    render(<CriteriaPanel target={{ section: 'wps' }} onClose={() => {}} />);
    const tree = screen.getByTestId('criteria-wps-tree');
    expect(WPS_TREE.leaves.map(l => l.key).filter(Boolean).sort()).toEqual(Object.keys(WPS_RULES).sort());
    for (const leaf of WPS_TREE.leaves) {
      expect(wpsRuleKey(leaf.example), JSON.stringify(leaf.example)).toBe(leaf.key);
      const node = tree.querySelector(`[data-node="leaf-${leaf.key ?? 'none'}"]`)!;
      if (leaf.key) {
        const { score } = WPS_RULES[leaf.key];
        expect(node.textContent).toContain(`${score} · ${scoreToSeverity(score)}`);
      } else {
        expect(node.textContent).toContain('Nothing raised');
      }
    }
    for (const q of WPS_TREE.questions) expect(tree.querySelector(`[data-node="q-${q.id}"]`)!.textContent).toBe(q.text);
  });

  test('the rogue pipeline is the ladder alone without the engine, and draws its weights, thresholds and cap with it', async () => {
    const first = render(<CriteriaPanel target={{ section: 'rogue' }} onClose={() => {}} />);
    await vi.waitFor(() => expect(screen.getByText(/engine is not running/)).toBeTruthy());
    let pipe = screen.getByTestId('criteria-rogue-pipeline');
    expect([...pipe.querySelectorAll('[data-rung]')].map(r => r.getAttribute('data-rung'))).toEqual(Object.keys(ROGUE_RULES));
    expect([...pipe.querySelectorAll('[data-bar]')].map(b => b.getAttribute('data-bar'))).toEqual(ROGUE_INDICATORS.map(i => i.code));
    expect(pipe.querySelectorAll('[data-bar] rect').length).toBe(0);
    expect(pipe.textContent).toContain('drawn here when it is running');
    first.unmount();

    const weights = Object.fromEntries(engineWeights());
    const thresholds = { SUSPECTED: engineThreshold('SUSPECTED_AT'), LIKELY: engineThreshold('LIKELY_AT'), CONFIRMED: engineThreshold('CONFIRMED_AT') };
    const capped = engineEncryptionIndicators();
    vi.spyOn(engineIPC, 'connected', 'get').mockReturnValue(true);
    vi.spyOn(engineIPC, 'send').mockImplementation(async (cmd: string) => {
      if (cmd !== 'get_methodology') return;
      (engineIPC as any).dispatch({ event: 'methodology', data: { evil_twin: { weights, thresholds, capped_at_suspected_without: capped } }, ts: '' });
    });
    render(<CriteriaPanel target={{ section: 'rogue' }} onClose={() => {}} />);
    await vi.waitFor(() => screen.getByTestId('criteria-engine-rogue'));
    pipe = screen.getByTestId('criteria-rogue-pipeline');
    for (const [code, w] of engineWeights()) {
      expect(pipe.querySelector(`[data-bar="${code}"]`)!.textContent).toContain(String(w));
    }
    expect(pipe.querySelectorAll('[data-bar] rect').length).toBe(ROGUE_INDICATORS.length);
    expect(pipe.querySelector('[data-rung="LIKELY"]')!.textContent).toContain(`score ${thresholds.LIKELY} or more`);
    expect(pipe.querySelector('[data-rung="CLEAR"]')!.textContent).toContain(`below ${thresholds.SUSPECTED}`);
    expect(screen.getByTestId('criteria-rogue-cap').textContent).toContain(capped.join(', '));
  });

  test('the positions sketch and the mark grid use the map\'s own marks', () => {
    render(<CriteriaPanel target={{ section: 'positions' }} onClose={() => {}} />);
    const sketch = screen.getByTestId('criteria-positions');
    for (const part of ['route', 'reading', 'radius', 'estimate', 'mirror', 'mirror-link', 'group']) {
      expect(sketch.querySelector(`[data-part="${part}"]`), part).toBeTruthy();
    }
    expect(sketch.querySelector('[data-part="mirror"] [data-hollow="true"]')).toBeTruthy();
    expect(sketch.querySelector('[data-part="estimate"] [data-hollow]')).toBeNull();
    expect(sketch.textContent).toContain('heard from one spot only');
    const grid = screen.getByTestId('criteria-mark-grid');
    const cells = [...grid.querySelectorAll('[data-cell]')].map(c => c.getAttribute('data-cell'));
    expect(cells).toEqual(AP_SHAPES.flatMap(s => AP_MARK_COLOURS.map(c => `${s.shape}:${c.severity}`)));
    for (const s of AP_SHAPES) expect(grid.querySelector(`[data-cell^="${s.shape}:"] [data-shape="${s.shape}"]`)).toBeTruthy();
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
    expect(expandedRules()).toEqual(['encryption:OPEN']);
    // Every question asked, none of them changing the family's answer: OPEN by name.
    expect(pathNodes('criteria-flow')).toEqual(['start', ...ALL_STEPS, 'family-OPEN']);
    expect(pathEdges('criteria-flow')).toContain(`step-${LAST_STEP}>family`);
    expect(pathEdges('criteria-flow')).not.toContain('step-0>leaf');
    expect(screen.getByTestId('criteria-ruler').querySelector('[data-on-path="true"]')!.getAttribute('data-tick')).toBe('encryption:OPEN');
  });

  test('WPA2 with only TKIP, from the live drawer: the path stops at the step that rescored it', () => {
    openDrawer(AP({ encryption: 'WPA2', auth_type: 'WPA2-Personal', cipher: 'TKIP' }));
    expect(highlighted()).toBe('encryption:WPA');
    expect(pathNodes('criteria-flow')).toEqual(['start', 'step-0', 'step-1', 'step-1-leaf']);
    expect(pathEdges('criteria-flow')).toEqual(['start>step-0', 'step-0>step-1', 'step-1>leaf']);
  });

  test('the open half of an OWE pair, from the live drawer: its own element picks the transition rule', () => {
    const owe = ENCRYPTION_RULE_SELECTION.findIndex(s => s.rule === 'OWE_TRANSITION_OPEN');
    openDrawer(AP({ encryption: 'OPEN', auth_type: 'Open', cipher: 'None', owe_transition_bssid: 'AA:BB:CC:DD:EE:02' }));
    expect(highlighted()).toBe('encryption:OWE_TRANSITION_OPEN');
    expect(pathNodes('criteria-flow')).toEqual(['start', ...ALL_STEPS.slice(0, owe + 1), `step-${owe}-leaf`]);
    expect(screen.getByTestId('criteria-ruler').querySelector('[data-on-path="true"]')!.getAttribute('data-tick')).toBe('encryption:OWE_TRANSITION_OPEN');
  });

  test('the open half of an OWE pair, from the report map: the OWE half naming it is enough', () => {
    const owe = ENCRYPTION_RULE_SELECTION.findIndex(s => s.rule === 'OWE_TRANSITION_OPEN');
    const open = AP({ ssid: '', encryption: 'OPEN', auth_type: 'Open', cipher: 'None' });
    const twin = AP({ bssid: 'AA:BB:CC:DD:EE:02', encryption: 'OWE', auth_type: 'OWE', cipher: 'CCMP', owe_transition_bssid: BSSID });
    render(<ReportMap report={report([open, twin])} focusBssid={BSSID} />);
    act(() => { instances[0].emit('load'); });
    fireEvent.click(screen.getByTestId('why-rating'));
    expect(highlighted()).toBe('encryption:OWE_TRANSITION_OPEN');
    expect(pathNodes('criteria-flow')).toEqual(['start', ...ALL_STEPS.slice(0, owe + 1), `step-${owe}-leaf`]);
  });

  test('a possible rogue outranks its encryption, from the live drawer: that verdict\'s step', () => {
    openDrawer(AP({ encryption: 'WPA', rogue_verdict: 'LIKELY' }));
    expect(highlighted()).toBe('rogue:LIKELY');
    expect(expandedRules()).toEqual(['rogue:LIKELY']);
    const rungs = screen.getByTestId('criteria-rogue-pipeline').querySelectorAll('[data-rung][data-on-path="true"]');
    expect([...rungs].map(r => r.getAttribute('data-rung'))).toEqual(['LIKELY']);
    expect(pathNodes('criteria-flow')).toEqual([]);
  });

  test('unlocked WPS 2.0, from the report map\'s focused access point: the 2.0 rule', () => {
    render(<ReportMap report={report([AP({ ...WPS_UNLOCKED, wps_version: '2.0' })])} focusBssid={BSSID} />);
    act(() => { instances[0].emit('load'); });
    fireEvent.click(screen.getByTestId('why-rating'));
    expect(highlighted()).toBe('wps:enabled_unlocked_v2');
    expect(scrolledTo?.id).toBe('criteria-wps-enabled_unlocked_v2');
    expect(expandedRules()).toEqual(['wps:enabled_unlocked_v2']);
    expect(pathNodes('criteria-wps-tree')).toEqual(['q-advertised', 'q-locked', 'q-version', 'leaf-enabled_unlocked_v2']);
    expect(pathEdges('criteria-wps-tree')).toEqual(['q-advertised>q-locked', 'q-locked>q-version', 'q-version>leaf-enabled_unlocked_v2']);
  });

  test('unlocked WPS 1.0, from the live drawer: the 1.0 rule, not the 2.0 one', () => {
    openDrawer(AP({ ...WPS_UNLOCKED, wps_version: '1.0' }));
    expect(highlighted()).toBe('wps:enabled_unlocked_v1_or_unstated');
    expect(pathNodes('criteria-wps-tree')).toEqual(['q-advertised', 'q-locked', 'q-version', 'leaf-enabled_unlocked_v1_or_unstated']);
    expect(screen.getByTestId('criteria-wps-tree').querySelector('[data-node="leaf-enabled_unlocked_v2"]')!.getAttribute('data-on-path')).toBeNull();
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

describe('the data table fits its columns', () => {
  const table = (ap: Record<string, unknown>, setFocusBssid = vi.fn()) => render(
    <ArchiveTable
      selectedReport={report([ap])}
      tableData={[ap]}
      sortConfig={null as any}
      handleSort={() => {}}
      subjectSeverity={(() => ({ severity: 'CRITICAL', confidence: 'CONFIRMED' })) as any}
      setFocusBssid={setFocusBssid}
      setViewMode={() => {}}
    />,
  );

  test('the severity chip holds the severity; the confidence is spelled out under it, unwrapped', () => {
    table(AP({ encryption: 'OPEN' }));
    const chip = screen.getByTestId('severity-chip');
    // "CRITICAL / CONF" wrapped into two broken lines in a narrow column.
    expect(chip.textContent).toBe('CRITICAL');
    const cell = chip.closest('td')!;
    expect(cell.className).toContain('whitespace-nowrap');
    expect(cell.textContent).toContain('CONFIRMED');
    expect(cell.textContent).not.toMatch(/\/ CONF/);
  });

  test('position notes fold behind a count, stay in the page, and opening them is not a row click', () => {
    const setFocusBssid = vi.fn();
    table(AP({ location_error_m: 23, location_notes: ['The receiver did not move far enough.', 'Second note.'] }), setFocusBssid);
    const notes = screen.getByTestId('location-notes');
    expect(notes.tagName).toBe('DETAILS');
    expect(notes.hasAttribute('open')).toBe(false);
    expect(notes.querySelector('summary')!.textContent).toBe('2 notes');
    expect(notes.textContent).toContain('The receiver did not move far enough.');
    fireEvent.click(notes.querySelector('summary')!);
    expect(setFocusBssid).not.toHaveBeenCalled();
  });
});
