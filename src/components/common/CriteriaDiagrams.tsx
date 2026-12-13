/**
 * The CRITERIA panel's diagrams, drawn from the tables that score a survey.
 *
 * Why this exists.
 *
 * The panel printed every rule as a paragraph, and a reader looking for "why is
 * this one orange" had to read all of them. These six drawings say the same
 * things at a glance -- where each rule sits on the 0-100 scale, how a Wi-Fi
 * rule is chosen, the WPS questions in order, the rogue-AP pipeline, what a
 * position on the map is, and the map's marks -- and the cards below them keep
 * the reasons for whoever wants them.
 *
 * Nothing is drawn from a number written here. Every score, level, rule key and
 * branch comes from `src/lib/criteria.ts` and the rule set's own tables, so a
 * rule changed in `riskEngine.ts` moves on the ruler and in the trees with it;
 * the component test checks each drawing holds every rule of its table.
 *
 * Each is an inline SVG with `role="img"` and a label that says in words what
 * it shows. Colour is never the only channel: every severity is also written,
 * and the path an access point took is drawn heavier and labelled, not only
 * tinted. No glow (`npm run check:glow`).
 *
 * The frame, boxes, arrows and ink are exported: the Settings diagrams
 * (`components/settings/SettingsDiagrams.tsx`) draw with them, so the two
 * pages share one vocabulary.
 */
import { useId, type ReactNode } from 'react';
import {
  encryptionCriteriaRows, rogueCriteriaRows, UNRECOGNISED_ROW, wpsCriteriaRows, WPS_TREE,
  type CriteriaRuleRow,
} from '../../lib/criteria';
import {
  ENCRYPTION_FINDING_MIN_SCORE, ENCRYPTION_RULE_SELECTION, ROGUE_RULES, SEVERITY_BANDS,
  scoreToSeverity, type Severity,
} from '../../lib/riskEngine';
import { AP_MARK_COLOURS, AP_SHAPES } from '../../lib/apMarks';
import { SEVERITY_HEX } from '../../lib/severityStyle';
import type { EngineMethodology } from '../../lib/engineMethodology';
import { MarkGlyph } from './MarkKey';

/** The theme's colours, as SVG needs them (`index.css` holds the same values). */
export const INK = {
  strong: '#f3f4f6',
  body: '#d1d5db',
  muted: '#9ca3af',
  faint: '#6b7280',
  edge: '#4a5a7a',
  box: '#141a23',
  boxEdge: '#374560',
  path: '#c084fc',
  pathFill: '#a855f71f',
};

export const SANS = 'font-sans';
export const MONO = 'font-mono';

/** An SVG id from React's, which may hold characters a `url(#...)` will not take. */
export function useSvgId(): string {
  return `cd${useId().replace(/[^A-Za-z0-9_-]/g, '')}`;
}

/** The frame every diagram shares: scales to the column, labelled for a screen reader. */
export function Figure({ testId, label, width, height, children }: {
  testId: string; label: string; width: number; height: number; children: ReactNode;
}) {
  return (
    <svg
      role="img"
      aria-label={label}
      data-testid={testId}
      viewBox={`0 0 ${width} ${height}`}
      className="block w-full h-auto"
    >
      <title>{label}</title>
      {children}
    </svg>
  );
}

/** Arrowheads, plain and on-path. */
export function Arrows({ id }: { id: string }) {
  return (
    <defs>
      {([['a', INK.edge], ['p', INK.path]] as const).map(([k, colour]) => (
        <marker key={k} id={`${id}-${k}`} viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
          <path d="M0,0 L8,4 L0,8 z" fill={colour} />
        </marker>
      ))}
    </defs>
  );
}

/** A connector, with the answer that takes it. */
export function Edge({ id, d, on, edge, label, lx, ly, anchor = 'start' }: {
  id: string; d: string; on: boolean; edge: string; label?: string; lx?: number; ly?: number;
  anchor?: 'start' | 'middle' | 'end';
}) {
  return (
    <g data-edge={edge} data-on-path={on ? 'true' : undefined}>
      <path d={d} fill="none" stroke={on ? INK.path : INK.edge} strokeWidth={on ? 2.2 : 1.2} markerEnd={`url(#${id}-${on ? 'p' : 'a'})`} />
      {label && (
        <text x={lx} y={ly} fontSize={9.5} textAnchor={anchor} className={SANS} fill={on ? INK.path : INK.muted} fontWeight={on ? 600 : 400}>
          {label}
        </text>
      )}
    </g>
  );
}

/** A box: a question, a stage, or a rule. */
export function Node({ x, y, w, h, on, node, rule, dashed, children }: {
  x: number; y: number; w: number; h: number; on: boolean; node: string; rule?: string; dashed?: boolean;
  children: ReactNode;
}) {
  return (
    <g data-node={node} data-rule={rule} data-on-path={on ? 'true' : undefined}>
      <rect
        x={x} y={y} width={w} height={h} rx={4}
        fill={on ? INK.pathFill : INK.box}
        stroke={on ? INK.path : INK.boxEdge}
        strokeWidth={on ? 2 : 1}
        strokeDasharray={dashed ? '4 3' : undefined}
      />
      {children}
    </g>
  );
}

/** A small square of the level's colour, with the level written beside it by the caller. */
function Swatch({ x, y, severity, hollow }: { x: number; y: number; severity: Severity; hollow?: boolean }) {
  const colour = SEVERITY_HEX[severity];
  return <rect x={x} y={y} width={8} height={8} rx={1.5} fill={hollow ? 'none' : colour} stroke={hollow ? INK.faint : colour} />;
}

/** "95 · CRITICAL", or "10 · no finding" for a rule below the reporting floor. */
function scoreLine(row: Pick<CriteriaRuleRow, 'score' | 'severity' | 'raisesFinding'>): string {
  return row.raisesFinding ? `${row.score} · ${row.severity}` : `${row.score} · no finding`;
}

/** A rule as a leaf: its key, then its score and level. */
function RuleLeaf({ x, y, w, h, row, on, node, caption }: {
  x: number; y: number; w: number; h: number; row: CriteriaRuleRow; on: boolean; node: string; caption?: string;
}) {
  return (
    <Node x={x} y={y} w={w} h={h} on={on} node={node} rule={row.key} dashed={!row.raisesFinding}>
      <text x={x + 8} y={y + 15} fontSize={10.5} className={MONO} fill={INK.strong} fontWeight={600}>{caption ?? row.key}</text>
      <Swatch x={x + 8} y={y + h - 15} severity={row.severity} hollow={!row.raisesFinding} />
      <text x={x + 21} y={y + h - 7.5} fontSize={9.5} className={MONO} fill={INK.body}>{scoreLine(row)}</text>
      {on && <text x={x + w - 6} y={y + 15} fontSize={9} textAnchor="end" className={SANS} fill={INK.path} fontWeight={600}>this one</text>}
    </Node>
  );
}

// ── 1. Severity: every rule on one 0-100 scale ─────────────────────────────

interface Tick { id: string; score: number; text: string; floor: boolean }

/** Every rule the panel lists, as a point on the scale. */
export function rulerTicks(): Tick[] {
  const ticks: Tick[] = [
    ...encryptionCriteriaRows().map(r => ({
      id: `encryption:${r.key}`, score: r.score, floor: !r.raisesFinding,
      text: r.key === UNRECOGNISED_ROW ? 'Wi-Fi: a security mode no rule covers' : `Wi-Fi ${r.key}: ${r.title}`,
    })),
    ...wpsCriteriaRows().map(r => ({ id: `wps:${r.key}`, score: r.score, floor: false, text: r.label })),
    ...rogueCriteriaRows().map(r => ({ id: `rogue:${r.key}`, score: r.score, floor: false, text: `Rogue AP: the engine's verdict is ${r.key}` })),
  ];
  return ticks.sort((a, b) => b.score - a.score);
}

/**
 * The score scale split into the severity bands, with every rule at its score.
 * `marked` is `section:key` of the rule an access point was rated by.
 */
export function SeverityRuler({ marked }: { marked?: string }) {
  const hatch = `${useSvgId()}-floor`;
  const W = 640, TOP = 12, K = 3.8, LH = 15;
  const y = (s: number) => TOP + (100 - s) * K;
  const bottom = y(0);
  const bands = SEVERITY_BANDS.map((b, i) => ({ ...b, max: i === 0 ? 100 : SEVERITY_BANDS[i - 1].min - 1, top: i === 0 ? 100 : SEVERITY_BANDS[i - 1].min }));
  const ticks = rulerTicks();

  // Labels at their score where there is room, pushed apart where there is not.
  const ly: number[] = [];
  ticks.forEach((t, i) => { ly[i] = Math.max(y(t.score), i ? ly[i - 1] + LH : -Infinity); });
  for (let i = ticks.length - 1; i >= 0; i--) {
    ly[i] = Math.min(ly[i], i === ticks.length - 1 ? bottom : ly[i + 1] - LH);
  }
  const H = bottom + 14;
  const BAR = 150, BAR_W = 16, LABEL_X = 236;

  const label = `Severity scale from 0 to 100. Bands: ${bands.map(b => `${b.level} ${b.min} to ${b.max}`).join(', ')}. `
    + `A Wi-Fi security rule scoring below ${ENCRYPTION_FINDING_MIN_SCORE} raises no finding. `
    + `Rules: ${ticks.map(t => `${t.text}, ${t.score}${t.floor ? ', no finding' : ''}`).join('; ')}.`;

  return (
    <Figure testId="criteria-ruler" label={label} width={W} height={H}>
      <defs>
        <pattern id={hatch} width="5" height="5" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
          <line x1="0" y1="0" x2="0" y2="5" stroke={INK.muted} strokeWidth="1.4" />
        </pattern>
      </defs>
      <g data-testid="criteria-bands">
        {bands.map(b => (
          <g key={b.level} data-band={b.level}>
            <rect x={BAR} y={y(b.top)} width={BAR_W} height={(b.top - b.min) * K} fill={SEVERITY_HEX[b.level]} fillOpacity={0.55} stroke={SEVERITY_HEX[b.level]} />
            <text x={BAR - 10} y={y(b.top) + 13} fontSize={11} textAnchor="end" className="font-tactical" fill={SEVERITY_HEX[b.level]} fontWeight={700} letterSpacing="0.08em">{b.level}</text>
            <text x={BAR - 10} y={y(b.top) + 25} fontSize={10} textAnchor="end" className={MONO} fill={INK.muted}>{b.min}–{b.max}</text>
          </g>
        ))}
      </g>
      <g data-testid="criteria-floor">
        <rect x={BAR} y={y(ENCRYPTION_FINDING_MIN_SCORE)} width={BAR_W} height={ENCRYPTION_FINDING_MIN_SCORE * K} fill={`url(#${hatch})`} />
        <text x={BAR - 10} y={bottom - 14} fontSize={9.5} textAnchor="end" className={SANS} fill={INK.muted}>below {ENCRYPTION_FINDING_MIN_SCORE}: a Wi-Fi</text>
        <text x={BAR - 10} y={bottom - 3} fontSize={9.5} textAnchor="end" className={SANS} fill={INK.muted}>rule raises no finding</text>
      </g>
      {ticks.map((t, i) => {
        const on = t.id === marked;
        return (
          <g key={t.id} data-tick={t.id} data-on-path={on ? 'true' : undefined}>
            <path
              d={`M${BAR + BAR_W} ${y(t.score)} H${BAR + BAR_W + 12} L${LABEL_X - 34} ${ly[i] - 3.5} H${LABEL_X - 30}`}
              fill="none" stroke={on ? INK.path : INK.edge} strokeWidth={on ? 2 : 1} strokeDasharray={t.floor ? '3 2' : undefined}
            />
            <text x={LABEL_X - 6} y={ly[i]} fontSize={10.5} textAnchor="end" className={MONO} fill={on ? INK.path : INK.strong} fontWeight={on ? 700 : 500}>{t.score}</text>
            <text x={LABEL_X} y={ly[i]} fontSize={10.5} className={SANS} fill={on ? INK.path : t.floor ? INK.muted : INK.body} fontWeight={on ? 700 : 400}>
              {t.text}{t.floor ? ' — no finding' : ''}{on ? '  ◀ this one' : ''}
            </text>
          </g>
        );
      })}
    </Figure>
  );
}

// ── 2. Wi-Fi security: how a rule is chosen ────────────────────────────────

/**
 * `ENCRYPTION_RULE_SELECTION` as a flowchart: each step a question in the order
 * `encryptionRuleKey` asks it, "yes" to the rule it picks, "no" to the next; the
 * last step hands the family's own name to the table, drawn as every rule.
 *
 * `step` is the step that chose an access point's rule (`encryptionSelectionStep`)
 * and `row` the rule; with both, the path it took is drawn. With only `row`, the
 * rule is marked wherever it appears.
 */
export function EncryptionFlow({ row, step }: { row?: string; step?: number }) {
  const id = useSvgId();
  const rows = encryptionCriteriaRows();
  const byKey = new Map(rows.map(r => [r.key, r]));
  const steps = ENCRYPTION_RULE_SELECTION;
  const last = steps.length - 1;
  const known = step !== undefined && step >= 0 && step <= last;

  const W = 640, X = 20, BW = 330, BH = 42, GAP = 64, LX = 410, LW = 210, MID = X + BW / 2;
  const qy = (i: number) => 54 + i * GAP;
  const finalY = qy(last);
  const FINAL_H = 30;
  const COLS = 4, CW = 148, CH = 38, CG = 6, GX = 14;
  const gridY = finalY + FINAL_H + 26;
  const gridRows = Math.ceil(rows.length / COLS);
  const H = gridY + gridRows * (CH + CG) + 4;

  const onStep = (i: number) => known && i <= step!;
  const leafOn = (key: string, viaStep: number | 'family') =>
    known ? (viaStep === 'family' ? step === last && key === row : step === viaStep) : key === row;

  const label = 'How a Wi-Fi security rule is chosen, in order. '
    + steps.slice(0, last).map((s, i) => `Step ${i + 1}: ${s.check}? If yes, rule ${s.rule}; if no, the next step.`).join(' ')
    + ` Step ${last + 1}: ${steps[last].check}, one of: ${rows.map(r => `${r.key} ${scoreLine(r)}`).join(', ')}.`;

  return (
    <Figure testId="criteria-flow" label={label} width={W} height={H}>
      <Arrows id={id} />
      <Node x={X} y={6} w={BW} h={28} on={known} node="start">
        <text x={X + 10} y={24} fontSize={11} className={SANS} fill={INK.body}>From the beacon: family · key mgmt · ciphers · OWE pair</text>
      </Node>
      <Edge id={id} edge="start>step-0" on={known} d={`M${MID} 34 V${qy(0) - 2}`} />
      {steps.map((s, i) => {
        const isLast = i === last;
        const h = isLast ? FINAL_H : BH;
        const leafRow = byKey.get(s.rule);
        return (
          <g key={`${s.rule}-${i}`}>
            <Node x={X} y={qy(i)} w={BW} h={h} on={onStep(i)} node={`step-${i}`}>
              <text x={X + 10} y={qy(i) + (isLast ? 19 : 17)} fontSize={11} className={SANS} fill={INK.strong} fontWeight={600}>
                <tspan className={MONO} fill={INK.muted} fontWeight={400}>{i + 1}  </tspan>{s.check}{isLast ? '' : '?'}
              </text>
              {!isLast && (
                <text x={X + 24} y={qy(i) + 33} fontSize={9.5} className={MONO} fill={INK.faint}>reads {s.reads.join(' · ')}</text>
              )}
            </Node>
            {!isLast && (
              <>
                <Edge
                  id={id} edge={`step-${i}>step-${i + 1}`} on={known && i < step!}
                  d={`M${MID} ${qy(i) + BH} V${qy(i + 1) - 2}`} label="no" lx={MID + 7} ly={qy(i) + BH + 14}
                />
                <Edge
                  id={id} edge={`step-${i}>leaf`} on={known && step === i}
                  d={`M${X + BW} ${qy(i) + BH / 2} H${LX - 2}`} label="yes" lx={(X + BW + LX) / 2} ly={qy(i) + BH / 2 - 5} anchor="middle"
                />
                {leafRow && <RuleLeaf x={LX} y={qy(i)} w={LW} h={BH} row={leafRow} on={leafOn(s.rule, i)} node={`step-${i}-leaf`} />}
              </>
            )}
          </g>
        );
      })}
      <Edge id={id} edge={`step-${last}>family`} on={known && step === last} d={`M${MID} ${finalY + FINAL_H} V${gridY - 2}`} label="the rule of that name" lx={MID + 7} ly={finalY + FINAL_H + 15} />
      {rows.map((r, i) => (
        <RuleLeaf
          key={r.key}
          x={GX + (i % COLS) * (CW + CG)} y={gridY + Math.floor(i / COLS) * (CH + CG)} w={CW} h={CH}
          row={r} on={leafOn(r.key, 'family')} node={`family-${r.key}`}
          caption={r.key === UNRECOGNISED_ROW ? 'any other mode' : undefined}
        />
      ))}
    </Figure>
  );
}

// ── 3. WPS: the questions `wpsRuleKey` asks ────────────────────────────────

/** `WPS_TREE`, top to bottom; `marked` is the WPS rule an access point was scored by. */
export function WpsTree({ marked }: { marked?: string }) {
  const id = useSvgId();
  const rows = new Map(wpsCriteriaRows().map(r => [r.key, r]));
  const { questions, leaves } = WPS_TREE;
  const W = 640, X = 20, QW = 250, H_ = 40, GAP = 70, LX = 390, LW = 230, MID = X + QW / 2;
  const qy = (i: number) => 8 + i * GAP;
  const qIndex = (q: string) => questions.findIndex(x => x.id === q);
  const markedLeaf = leaves.find(l => l.key !== null && l.key === marked);
  const onQ = (q: string) => !!markedLeaf?.path.some(p => p.q === q);

  // A question's first leaf goes to its right; a second (the last question's
  // other answer) goes below it.
  const seen = new Set<string>();
  const placed = leaves.map(l => {
    const end = l.path[l.path.length - 1];
    const qi = qIndex(end.q);
    const right = !seen.has(end.q);
    seen.add(end.q);
    return { leaf: l, end, qi, x: right ? LX : X, y: right ? qy(qi) : qy(qi + 1), right };
  });
  const H = Math.max(...placed.map(p => p.y)) + H_ + 8;

  const label = 'WPS, as the rule set asks it. '
    + placed.map(p => `${p.leaf.path.map(s => `${questions[qIndex(s.q)].text} ${s.answer}`).join(', ')}: `
      + `${p.leaf.key ? `rule ${p.leaf.key}, ${scoreLine(rows.get(p.leaf.key)!)}` : 'nothing raised'}.`).join(' ');

  return (
    <Figure testId="criteria-wps-tree" label={label} width={W} height={H}>
      <Arrows id={id} />
      {questions.map((q, i) => {
        // The answer that leads on to the next question.
        const onward = i < questions.length - 1
          ? leaves.find(l => l.path[i + 1]?.q === questions[i + 1].id)?.path[i].answer : undefined;
        return (
          <g key={q.id}>
            <Node x={X} y={qy(i)} w={QW} h={H_} on={onQ(q.id)} node={`q-${q.id}`}>
              <text x={X + 10} y={qy(i) + 24} fontSize={11.5} className={SANS} fill={INK.strong} fontWeight={600}>{q.text}</text>
            </Node>
            {onward && (
              <Edge
                id={id} edge={`q-${q.id}>q-${questions[i + 1].id}`} on={onQ(questions[i + 1].id)}
                d={`M${MID} ${qy(i) + H_} V${qy(i + 1) - 2}`} label={onward} lx={MID + 7} ly={qy(i) + H_ + 17}
              />
            )}
          </g>
        );
      })}
      {placed.map(({ leaf, end, qi, x, y, right }) => {
        const on = leaf === markedLeaf;
        const node = `leaf-${leaf.key ?? 'none'}`;
        const edge = right
          ? <Edge id={id} edge={`q-${end.q}>${node}`} on={on} d={`M${X + QW} ${qy(qi) + H_ / 2} H${x - 2}`} label={end.answer} lx={(X + QW + LX) / 2} ly={qy(qi) + H_ / 2 - 5} anchor="middle" />
          : <Edge id={id} edge={`q-${end.q}>${node}`} on={on} d={`M${MID} ${qy(qi) + H_} V${y - 2}`} label={end.answer} lx={MID + 7} ly={qy(qi) + H_ + 17} />;
        const row = leaf.key ? rows.get(leaf.key) : undefined;
        return (
          <g key={node}>
            {edge}
            {row ? (
              <RuleLeaf x={x} y={y} w={right ? LW : QW} h={H_} row={row} on={on} node={node} />
            ) : (
              <Node x={x} y={y} w={LW} h={H_} on={false} node={node} dashed>
                <text x={x + 8} y={y + 16} fontSize={11} className={SANS} fill={INK.body} fontWeight={600}>Nothing raised</text>
                <text x={x + 8} y={y + 31} fontSize={9.5} className={SANS} fill={INK.muted}>not measured is not reported as disabled</text>
              </Node>
            )}
          </g>
        );
      })}
    </Figure>
  );
}

// ── 4. Possible rogue: from a shared name to a verdict ─────────────────────

type RogueMethod = NonNullable<EngineMethodology['evil_twin']>;

/**
 * Same name, indicators, score, verdict. The weights and thresholds are the
 * engine's and are drawn only when it answered (`method`); without it the
 * indicators are a plain list and the ladder is `ROGUE_RULES` alone.
 * `marked` is the verdict an access point was given.
 */
export function RoguePipeline({ indicators, method, marked }: {
  indicators: readonly { code: string; encryption: boolean }[];
  method: RogueMethod | null;
  marked?: string;
}) {
  const id = useSvgId();
  const W = 640, X = 20, BW = 600, MID = X + BW / 2;
  const weights = method?.weights ?? {};
  const weighted = indicators.some(i => typeof weights[i.code] === 'number');
  const maxW = Math.max(1, ...indicators.map(i => weights[i.code] ?? 0));
  const thresholds = method?.thresholds ?? {};
  const capped = method?.capped_at_suspected_without ?? [];

  const aY = 6, aH = 40;
  const bY = aY + aH + 22, rowH = 17, bH = 26 + indicators.length * rowH + (weighted ? 4 : 18);
  const cY = bY + bH + 22, cH = 30;
  const rungs = Object.entries(ROGUE_RULES).map(([verdict, r]) => ({ verdict, ...r, severity: scoreToSeverity(r.score) }));
  const lowest = rungs.length ? thresholds[rungs[rungs.length - 1].verdict] : undefined;
  const ladder = [...rungs.map(r => ({ ...r, clear: false })), ...(typeof lowest === 'number' ? [{ verdict: 'CLEAR', score: 0, confidence: '', severity: 'INFO' as Severity, clear: true }] : [])];
  const dY = cY + cH + 22, rungH = 24, dH = 24 + ladder.length * rungH + (capped.length ? 18 : 4);
  const H = dY + dH + 6;

  const label = 'Possible rogue access point, step by step. 1: access points broadcasting the same non-hidden network name are compared'
    + `${typeof method?.peer_window_s === 'number' ? `, if heard within ${method.peer_window_s} seconds of each other` : ''}. `
    + `2: indicators: ${indicators.map(i => `${i.code}${typeof weights[i.code] === 'number' ? ` weight ${weights[i.code]}` : ''}${i.encryption ? ' (encryption)' : ''}`).join(', ')}. `
    + '3: the weights of the indicators observed are summed. '
    + `4: verdict: ${ladder.map(r => r.clear ? `below ${lowest}, CLEAR, nothing raised` : `${r.verdict}${typeof thresholds[r.verdict] === 'number' ? ` from ${thresholds[r.verdict]}` : ''}, finding score ${r.score} ${r.severity}, confidence ${r.confidence}`).join('; ')}.`
    + (capped.length ? ` Without one of ${capped.join(', ')} the verdict stops at SUSPECTED.` : '');

  const stageTitle = (x: number, y: number, n: number, text: string) => (
    <text x={x + 10} y={y + 16} fontSize={11.5} className={SANS} fill={INK.strong} fontWeight={600}>
      <tspan className={MONO} fill={INK.muted} fontWeight={400}>{n}  </tspan>{text}
    </text>
  );

  return (
    <Figure testId="criteria-rogue-pipeline" label={label} width={W} height={H}>
      <Arrows id={id} />
      <Node x={X} y={aY} w={BW} h={aH} on={false} node="stage-name">
        {stageTitle(X, aY, 1, 'Same network name')}
        <text x={X + 24} y={aY + 32} fontSize={10} className={SANS} fill={INK.muted}>
          Access points broadcasting one non-hidden name are compared with each other
          {typeof method?.peer_window_s === 'number' ? `, if heard within ${method.peer_window_s} s` : ''}
        </text>
      </Node>
      <Edge id={id} edge="name>indicators" on={false} d={`M${MID} ${aY + aH} V${bY - 2}`} />
      <Node x={X} y={bY} w={BW} h={bH} on={false} node="stage-indicators">
        {stageTitle(X, bY, 2, weighted ? 'Indicators, by the weight this engine gives them' : 'Indicators')}
        {indicators.map((ind, i) => {
          const ry = bY + 26 + i * rowH;
          const w = weights[ind.code];
          return (
            <g key={ind.code} data-bar={ind.code}>
              <text x={weighted ? 210 : X + 24} y={ry + 9} fontSize={10} textAnchor={weighted ? 'end' : 'start'} className={MONO} fill={INK.body}>{ind.code}</text>
              {weighted && typeof w === 'number' && (
                <>
                  <rect x={218} y={ry} width={Math.max(2, (w / maxW) * 280)} height={10} rx={1.5} fill={ind.encryption ? INK.path : INK.muted} fillOpacity={ind.encryption ? 0.75 : 0.5} />
                  <text x={218 + Math.max(2, (w / maxW) * 280) + 6} y={ry + 9} fontSize={10} className={MONO} fill={INK.strong}>{w}</text>
                </>
              )}
              {ind.encryption && (
                <text x={weighted ? 592 : 250} y={ry + 9} fontSize={9.5} textAnchor={weighted ? 'end' : 'start'} className={SANS} fill={INK.path}>encryption</text>
              )}
            </g>
          );
        })}
        {!weighted && (
          <text x={X + 24} y={bY + bH - 8} fontSize={9.5} className={SANS} fill={INK.faint}>
            The weights are the engine&apos;s, and are drawn here when it is running.
          </text>
        )}
      </Node>
      <Edge id={id} edge="indicators>score" on={false} d={`M${MID} ${bY + bH} V${cY - 2}`} />
      <Node x={X} y={cY} w={BW} h={cH} on={false} node="stage-score">
        {stageTitle(X, cY + 3, 3, 'Score: the weights of the indicators observed, added up')}
      </Node>
      <Edge id={id} edge="score>verdict" on={!!marked} d={`M${MID} ${cY + cH} V${dY - 2}`} />
      <Node x={X} y={dY} w={BW} h={dH} on={false} node="stage-verdict">
        {stageTitle(X, dY, 4, 'Verdict, and the finding it raises')}
        {ladder.map((r, i) => {
          const ry = dY + 24 + i * rungH;
          const on = !r.clear && r.verdict === marked;
          const t = thresholds[r.verdict];
          return (
            <g key={r.verdict} data-rung={r.verdict} data-on-path={on ? 'true' : undefined}>
              <rect x={X + 14} y={ry} width={BW - 28} height={rungH - 4} rx={3} fill={on ? INK.pathFill : 'none'} stroke={on ? INK.path : INK.boxEdge} strokeWidth={on ? 2 : 0.8} />
              <text x={X + 24} y={ry + 14} fontSize={10.5} className={MONO} fill={on ? INK.path : INK.strong} fontWeight={600}>{r.verdict}</text>
              <text x={X + 130} y={ry + 14} fontSize={10} className={MONO} fill={INK.muted}>
                {r.clear ? `score below ${lowest}` : typeof t === 'number' ? `score ${t} or more` : ''}
              </text>
              {r.clear ? (
                <text x={X + 270} y={ry + 14} fontSize={10} className={SANS} fill={INK.muted}>nothing raised</text>
              ) : (
                <>
                  <Swatch x={X + 270} y={ry + 6} severity={r.severity} />
                  <text x={X + 283} y={ry + 14} fontSize={10} className={MONO} fill={INK.body}>
                    {r.score} · {r.severity} · confidence {r.confidence}
                  </text>
                </>
              )}
              {on && <text x={X + BW - 22} y={ry + 14} fontSize={9} textAnchor="end" className={SANS} fill={INK.path} fontWeight={600}>this one</text>}
            </g>
          );
        })}
        {capped.length > 0 && (
          <text data-testid="criteria-rogue-cap" x={X + 14} y={dY + dH - 8} fontSize={9.5} className={SANS} fill={INK.muted}>
            Capped at SUSPECTED without one of: {capped.join(', ')}
          </text>
        )}
      </Node>
    </Figure>
  );
}

// ── 5. Positions: what a mark on the map is ────────────────────────────────

/**
 * A schematic, not data: a route with its readings, an estimate with its 95%
 * radius and its mirror candidate, and the counted circle for radios heard from
 * one spot. Drawn with the map's own marks.
 */
export function PositionsSketch() {
  const W = 640, H = 236, ROUTE = 150;
  const est = { x: 230, y: 104 }, mirror = { x: 230, y: 196 };
  const colour = AP_MARK_COLOURS.find(c => c.severity === 'MEDIUM')!.hex;
  const groupColour = AP_MARK_COLOURS.find(c => c.severity === 'HIGH')!.hex;
  const readings = Array.from({ length: 15 }, (_, i) => 36 + i * 30);
  const group = { x: 548, y: ROUTE };
  const label = 'A schematic of positions on the map. A route with a reading at each point along it. '
    + 'An estimated position, filled, with a dashed ring for its 95% error radius. '
    + 'A hollow second candidate the same distance on the other side of the route, joined to it by a dashed line: the same network. '
    + 'A dashed circle with a count at one spot on the route: access points heard from one spot only, not located.';
  return (
    <Figure testId="criteria-positions" label={label} width={W} height={H}>
      <line x1={20} y1={ROUTE} x2={620} y2={ROUTE} stroke={INK.muted} strokeWidth={2} data-part="route" />
      {readings.map(x => <circle key={x} cx={x} cy={ROUTE} r={2.6} fill={INK.body} data-part="reading" />)}
      <text x={20} y={ROUTE + 18} fontSize={10} className={SANS} fill={INK.muted}>route, a reading at each dot</text>

      <circle cx={est.x} cy={est.y} r={98} fill="none" stroke={colour} strokeOpacity={0.7} strokeDasharray="5 4" data-part="radius" />
      <line x1={est.x} y1={est.y + 9} x2={mirror.x} y2={mirror.y - 9} stroke={colour} strokeWidth={1.2} strokeDasharray="3 3" data-part="mirror-link" />
      <g data-part="estimate"><MarkGlyph shape="square" color={colour} cx={est.x} cy={est.y} size={16} /></g>
      <g data-part="mirror"><MarkGlyph shape="square" color={colour} cx={mirror.x} cy={mirror.y} size={16} hollow /></g>
      <text x={est.x + 14} y={est.y + 4} fontSize={10.5} className={SANS} fill={INK.strong}>estimated position</text>
      <text x={est.x + 72} y={est.y - 70} fontSize={10} className={SANS} fill={INK.muted}>95% error radius</text>
      <text x={est.x + 14} y={mirror.y + 4} fontSize={10.5} className={SANS} fill={INK.strong}>second candidate</text>
      <text x={est.x + 14} y={mirror.y + 17} fontSize={9.5} className={SANS} fill={INK.muted}>same network, the other side of the route</text>

      <g data-part="group">
        <circle cx={group.x} cy={group.y} r={14} fill={INK.box} stroke={groupColour} strokeWidth={1.6} strokeDasharray="3 2.5" />
        <text x={group.x} y={group.y + 4} fontSize={11} textAnchor="middle" className="font-tactical" fill={INK.strong} fontWeight={700}>3</text>
      </g>
      <text x={group.x} y={group.y - 24} fontSize={10.5} textAnchor="middle" className={SANS} fill={INK.strong}>heard from one spot only</text>
      <text x={group.x} y={group.y - 37} fontSize={9.5} textAnchor="middle" className={SANS} fill={INK.muted}>not located: no baseline</text>
    </Figure>
  );
}

// ── 6. Map marks: every shape in every colour ──────────────────────────────

/** `AP_SHAPES` by `AP_MARK_COLOURS`: the twenty marks a map can draw. */
export function MarkGrid() {
  const W = 640, ROW = 30, TOP = 34, COL0 = 210, COL = 96;
  const H = TOP + AP_SHAPES.length * ROW;
  const label = `Map marks: ${AP_SHAPES.length} shapes by ${AP_MARK_COLOURS.length} colours. `
    + `Shapes: ${AP_SHAPES.map(s => `${s.shape} for ${s.label}`).join(', ')}. `
    + `Colours: ${AP_MARK_COLOURS.map(c => `${c.label} (${c.meaning})`).join(', ')}.`;
  return (
    <Figure testId="criteria-mark-grid" label={label} width={W} height={H}>
      {AP_MARK_COLOURS.map((c, j) => (
        <text key={c.severity} x={COL0 + j * COL} y={16} fontSize={10.5} textAnchor="middle" className="font-tactical" fontWeight={700} letterSpacing="0.06em" fill={c.hex}>
          {c.label.toUpperCase()}
        </text>
      ))}
      {AP_SHAPES.map((s, i) => (
        <g key={s.shape} data-row={s.shape}>
          <line x1={10} x2={W - 10} y1={TOP + i * ROW - 6} y2={TOP + i * ROW - 6} stroke={INK.boxEdge} strokeWidth={0.6} />
          <text x={14} y={TOP + i * ROW + 13} fontSize={11.5} className={SANS} fill={INK.strong}>{s.label}</text>
          {AP_MARK_COLOURS.map((c, j) => (
            <g key={c.severity} data-cell={`${s.shape}:${c.severity}`}>
              <MarkGlyph shape={s.shape} color={c.hex} cx={COL0 + j * COL} cy={TOP + i * ROW + 9} size={16} />
            </g>
          ))}
        </g>
      ))}
    </Figure>
  );
}
