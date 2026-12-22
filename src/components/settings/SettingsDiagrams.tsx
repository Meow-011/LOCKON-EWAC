/**
 * Settings diagrams: what a setting does, drawn from the value it has now.
 *
 * Why this exists.
 *
 * Several Settings cards were a control and a paragraph. The paragraph was
 * accurate, but "the next scan is not asked for until the last has ended" or
 * "the offline archive stands in when the remote map is unreachable" is a
 * sequence, and a sequence is quicker to see than to read. These four drawings
 * say what the CRITERIA panel's diagrams say about a rule: how the thing works,
 * with the case in front of you marked.
 *
 * Nothing is drawn from a number written here. The scan timeline is computed
 * from the interval the slider holds; the data path names the adapter, the COM
 * port and the baud rate that are saved, and switches to the scenario when the
 * simulation override is on; the score bar is `BENCHMARK_SCORE_PARTS`, the table
 * the card's own SCORE is computed from; the map chain names the host of the map
 * style chosen and the archive the card has just read. Change the setting and
 * the drawing changes with it.
 *
 * They reuse the CRITERIA panel's frame, boxes, arrows and ink, so the two
 * pages draw in one vocabulary: each is an inline SVG with `role="img"` and a
 * label that says in words what it shows, the path in use is heavier and
 * labelled rather than only tinted, and nothing glows (`npm run check:glow`).
 */
import { createContext, useContext, useLayoutEffect, useRef, useState, type ReactNode } from 'react';
import { Arrows, Edge, Figure, INK, MONO, Node, SANS, useSvgId } from '../common/CriteriaDiagrams';
import { BENCHMARK_SCORE_PARTS, benchmarkScore, benchmarkScoreParts } from './benchmarkScore';
import type { BenchmarkResult } from '../../lib/benchmarkDB';
import { MAP_STYLES } from '../../lib/constants';

/** "2", "2.5": the slider moves in half seconds. */
const secs = (n: number) => (Number.isInteger(n) ? `${n}` : n.toFixed(1));

/** A string cut to fit a box, the whole of it kept for the label. */
const fit = (s: string, max: number) => (s.length > max ? `${s.slice(0, max - 1)}…` : s);

/*
  How wide a drawing is laid out, in its own units.

  The frame was `max-w-3xl` around a fixed 640-unit drawing: on a full-width
  card that left the drawing in the left half with the right half empty, and
  its labels crowded into gaps sized for 640. Scaling one fixed drawing to the
  card instead makes it poster-sized. So the drawing is laid out again for the
  card's width, at one scale: the text stays the size it was, and the boxes,
  the gaps between them and the bars take the width there is.
*/
/** Screen pixels per drawing unit: the size the text was drawn at before. */
export const DIAGRAM_SCALE = 1.2;
const MIN_W = 640, MAX_W = 1100;
const DiagramWidth = createContext(MIN_W);

/** The width a diagram lays itself out to, in drawing units. */
export function useDiagramWidth(): number {
  return useContext(DiagramWidth);
}

/** The card's width in drawing units, clamped: narrower squeezes the labels, wider strays from the eye. */
export function diagramWidthFor(px: number): number {
  if (!(px > 0)) return MIN_W;
  return Math.round(Math.min(MAX_W, Math.max(MIN_W, px / DIAGRAM_SCALE)));
}

/** A figure across the card, laid out for its width. */
export function DiagramFrame({ title, children }: { title: string; children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  const [w, setW] = useState(MIN_W);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const read = () => setW(diagramWidthFor(el.getBoundingClientRect().width));
    read();
    const ro = new ResizeObserver(read);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return (
    <div ref={ref} data-diagram-width={w}>
      <div className="text-[9px] font-tactical tracking-wider text-gray-500 mb-2">{title}</div>
      <div style={{ maxWidth: w * DIAGRAM_SCALE }}>
        <DiagramWidth.Provider value={w}>{children}</DiagramWidth.Provider>
      </div>
    </div>
  );
}

// ── 1. Scan interval: one cycle after another ─────────────────────────────

/** The window the timeline shows, long enough for three cycles at the slider's maximum. */
export const TIMELINE_S = 30;

/** When each scan is asked for, and how long a cycle takes, for an interval and a scan time. */
export function scanSchedule(intervalS: number, scanS: number): { cycleS: number; starts: number[]; perMinute: number } {
  // The engine asks for the next scan once the interval since the last request
  // has passed, or at once if the scan itself took longer (`survey.py`).
  const cycleS = Math.max(intervalS, scanS);
  const starts: number[] = [];
  for (let t = 0; t < TIMELINE_S - 1e-9; t += cycleS) starts.push(Number(t.toFixed(3)));
  return { cycleS, starts, perMinute: Math.round(60 / cycleS) };
}

/**
 * Thirty seconds of a survey at the current interval: each scan request, the
 * scan it starts, and the wait before the next. Below the scan's own length the
 * interval is not what sets the pace, and the drawing shows that rather than
 * leaving it to the paragraph.
 */
export function ScanCycleTimeline({ intervalS, scanS }: { intervalS: number; scanS: number }) {
  const { cycleS, starts, perMinute } = scanSchedule(intervalS, scanS);
  const W = useDiagramWidth(), X0 = 20, X1 = W - 20, BAR_Y = 46, BAR_H = 14;
  const x = (t: number) => X0 + (Math.min(t, TIMELINE_S) / TIMELINE_S) * (X1 - X0);
  const scanBound = intervalS <= scanS;
  const wait = cycleS - scanS;
  const H = 106;

  const verdict = scanBound
    ? `shorter than a scan: the scan sets the pace, not the interval`
    : `each scan, then ${secs(wait)} s with no probe requests`;
  const label = `Scan timeline at an interval of ${secs(intervalS)} seconds, over ${TIMELINE_S} seconds. `
    + `A scan takes about ${secs(scanS)} seconds and the next is not asked for before it ends, so one starts every ${secs(cycleS)} seconds: `
    + `${starts.length} scan requests in ${TIMELINE_S} seconds, about ${perMinute} a minute, each sending probe requests. `
    + `At ${secs(intervalS)} s: ${verdict}.`;

  return (
    <Figure testId="scan-cycle-timeline" label={label} width={W} height={H}>
      <text x={X0} y={13} fontSize={10.5} className={SANS} fill={INK.strong} fontWeight={600} data-part="per-minute">
        {starts.length} scans in {TIMELINE_S} s · about {perMinute} a minute
      </text>
      <text x={X1} y={13} fontSize={9.5} textAnchor="end" className={SANS} fill={scanBound ? INK.path : INK.muted} fontWeight={scanBound ? 600 : 400} data-part="verdict">
        {secs(intervalS)} s: {verdict}
      </text>
      <line x1={X0} x2={X1} y1={BAR_Y + BAR_H / 2} y2={BAR_Y + BAR_H / 2} stroke={INK.boxEdge} strokeDasharray="2 3" />
      {starts.map((t, i) => (
        <g key={t} data-scan={i}>
          <line x1={x(t)} x2={x(t)} y1={BAR_Y - 6} y2={BAR_Y + BAR_H + 2} stroke={INK.path} strokeWidth={1.6} />
          <rect x={x(t)} y={BAR_Y} width={Math.max(1, x(t + scanS) - x(t))} height={BAR_H} rx={2} fill={INK.pathFill} stroke={INK.path} />
          {i === 0 && (
            <text x={x(t) + 4} y={BAR_Y + 10.5} fontSize={9} className={SANS} fill={INK.strong}>scan</text>
          )}
          {i === 0 && wait >= 2 && (
            <text x={(x(t + scanS) + x(t + cycleS)) / 2} y={BAR_Y + 10.5} fontSize={9} textAnchor="middle" className={SANS} fill={INK.muted}>wait</text>
          )}
        </g>
      ))}
      <text x={X0 - 3} y={BAR_Y - 12} fontSize={9} className={SANS} fill={INK.path}>▼ each tick: a scan request, probe requests on every channel</text>
      {Array.from({ length: TIMELINE_S / 5 + 1 }, (_, i) => i * 5).map(t => (
        <g key={t}>
          <line x1={x(t)} x2={x(t)} y1={BAR_Y + BAR_H + 6} y2={BAR_Y + BAR_H + 10} stroke={INK.edge} />
          <text x={x(t)} y={BAR_Y + BAR_H + 22} fontSize={9.5} textAnchor={t === 0 ? 'start' : t === TIMELINE_S ? 'end' : 'middle'} className={MONO} fill={INK.faint}>{t} s</text>
        </g>
      ))}
      <text x={X0} y={H - 4} fontSize={9} className={SANS} fill={INK.faint}>
        A scan of about {secs(scanS)} s was measured on one laptop adapter; another adapter may differ.
      </text>
    </Figure>
  );
}

// ── 2. Hardware interfaces: where a reading comes from ────────────────────

/**
 * The adapter and the receiver feeding the engine, and where its readings go.
 * With the simulation override on, the scenario stands in for both, and the
 * two real sources are drawn as not in use rather than left looking live.
 */
export function SurveyDataPath({ adapter, comPort, baudRate, intervalS, simulated, scenarioAps }: {
  adapter: string | null;
  comPort: string;
  baudRate: number;
  intervalS: number;
  simulated: boolean;
  scenarioAps: number;
}) {
  const id = useSvgId();
  const W = useDiagramWidth(), H = 150;
  // Boxes take a share of the width; the gap into the engine is the wider of
  // the two, since it carries the "readings" and "position" labels.
  const inner = W - 20;
  const LW = Math.round(Math.min(240, inner * 0.27)), MW = Math.round(Math.min(220, inner * 0.25)), RW = LW;
  const gaps = inner - LW - MW - RW;
  const LX = 10, MX = LX + LW + Math.round(gaps * 0.58), RX = W - 10 - RW;
  const JOG = 14;
  const nameChars = Math.floor((LW - 20) / 6.2);
  const A = { y: 8, h: 58 }, B = { y: 84, h: 58 };
  const M = { y: 32, h: 86 };
  const adapterName = adapter || 'none selected';
  const live = !simulated;

  const label = (simulated
    ? `Simulation override is on: a scenario of ${scenarioAps} access points along a route drives both the signal and the position, `
      + `in place of the Wi-Fi adapter (${adapterName}) and the GPS receiver (${comPort} at ${baudRate} bps), which are not used. `
    : `The Wi-Fi adapter ${adapterName} is asked to scan every ${secs(intervalS)} seconds and gives the readings. `
      + `The GPS receiver on ${comPort} at ${baudRate} bps gives the position, read after each scan. `)
    + 'The engine pairs each reading with that position; a fix that fails the quality check leaves the reading without one. '
    + `Readings go to the live map and to the local database, ewac.db${simulated ? ', in a mission marked as simulated' : ''}.`;

  const srcTitle = (x: number, y: number, text: string, on: boolean) => (
    <text x={x + 10} y={y + 17} fontSize={10.5} className="font-tactical" letterSpacing="0.06em" fill={on ? INK.strong : INK.faint} fontWeight={700}>{text}</text>
  );
  const line = (x: number, y: number, text: string, colour: string, mono = false) => (
    <text x={x + 10} y={y} fontSize={mono ? 10 : 9.5} className={mono ? MONO : SANS} fill={colour}>{text}</text>
  );

  return (
    <Figure testId="survey-data-path" label={label} width={W} height={H}>
      <Arrows id={id} />
      {simulated ? (
        <Node x={LX} y={A.y} w={LW} h={B.y + B.h - A.y} on node="scenario">
          {srcTitle(LX, A.y, 'SIMULATED SCENARIO', true)}
          {line(LX, A.y + 34, `${scenarioAps} access points along a route`, INK.body)}
          {line(LX, A.y + 50, 'drives the signal and the position', INK.body)}
          {line(LX, A.y + 74, `not used: ${fit(adapterName, nameChars - 8)}`, INK.faint)}
          {line(LX, A.y + 90, `not used: GPS on ${comPort}`, INK.faint)}
          {line(LX, A.y + 120, 'not field evidence', INK.path)}
        </Node>
      ) : (
        <>
          <Node x={LX} y={A.y} w={LW} h={A.h} on node="adapter">
            {srcTitle(LX, A.y, 'WI-FI ADAPTER', true)}
            {line(LX, A.y + 33, fit(adapterName, nameChars), adapter ? INK.body : INK.path, true)}
            {line(LX, A.y + 49, `asked to scan every ${secs(intervalS)} s`, INK.muted)}
          </Node>
          <Node x={LX} y={B.y} w={LW} h={B.h} on node="gps">
            {srcTitle(LX, B.y, 'GPS RECEIVER', true)}
            {line(LX, B.y + 33, `${comPort} · ${baudRate} bps`, INK.body, true)}
            {line(LX, B.y + 49, 'NMEA position fixes', INK.muted)}
          </Node>
        </>
      )}
      {simulated ? (
        <Edge id={id} edge="scenario>engine" on d={`M${LX + LW} ${M.y + M.h / 2} H${MX - 2}`} label="both" lx={(LX + LW + MX) / 2} ly={M.y + M.h / 2 - 5} anchor="middle" />
      ) : (
        <>
          {/* Each label sits on the run into the engine, clear of the box it points at. */}
          <Edge id={id} edge="adapter>engine" on={live} d={`M${LX + LW} ${A.y + A.h / 2} H${LX + LW + JOG} V${M.y + 22} H${MX - 2}`} label="readings" lx={LX + LW + JOG + 6} ly={M.y + 22 - 5} />
          <Edge id={id} edge="gps>engine" on={live} d={`M${LX + LW} ${B.y + B.h / 2} H${LX + LW + JOG} V${M.y + M.h - 22} H${MX - 2}`} label="position" lx={LX + LW + JOG + 6} ly={M.y + M.h - 22 + 13} />
        </>
      )}
      <Node x={MX} y={M.y} w={MW} h={M.h} on={false} node="engine">
        {srcTitle(MX, M.y, 'ENGINE', true)}
        {line(MX, M.y + 35, 'each reading gets the fix', INK.body)}
        {line(MX, M.y + 49, 'taken after its scan', INK.body)}
        {line(MX, M.y + 67, 'a fix failing the quality', INK.muted)}
        {line(MX, M.y + 80, 'check: no position', INK.muted)}
      </Node>
      <Edge id={id} edge="engine>map" on={false} d={`M${MX + MW} ${M.y + 22} H${(MX + MW + RX) / 2} V${A.y + A.h / 2} H${RX - 2}`} />
      <Edge id={id} edge="engine>db" on={false} d={`M${MX + MW} ${M.y + M.h - 22} H${(MX + MW + RX) / 2} V${B.y + B.h / 2} H${RX - 2}`} />
      <Node x={RX} y={A.y} w={RW} h={A.h} on={false} node="map">
        {srcTitle(RX, A.y, 'LIVE MAP', true)}
        {line(RX, A.y + 33, 'marks, the route, positions', INK.body)}
        {line(RX, A.y + 49, 'as they arrive', INK.muted)}
      </Node>
      <Node x={RX} y={B.y} w={RW} h={B.h} on={false} node="database">
        {srcTitle(RX, B.y, 'LOCAL DATABASE', true)}
        {line(RX, B.y + 33, 'ewac.db, on this machine', INK.body, true)}
        {line(RX, B.y + 49, simulated ? 'mission marked simulated' : 'the mission archive', simulated ? INK.path : INK.muted)}
      </Node>
    </Figure>
  );
}

// ── 3. Antenna benchmark: what the score is made of ───────────────────────

/**
 * `BENCHMARK_SCORE_PARTS` as one bar of 100 points, a segment per part at its
 * weight. With a result, each segment is filled by what that run earned and
 * the total is the SCORE the card prints; without one, the bar is the rule.
 */
export function BenchmarkScoreBar({ result }: { result: BenchmarkResult | null }) {
  const W = useDiagramWidth(), X0 = 20, X1 = W - 20, BAR_Y = 6, BAR_H = 20;
  const unit = (X1 - X0) / 100;
  const earned = result ? benchmarkScoreParts(result) : null;
  const score = result ? benchmarkScore(result) : null;
  const COL = (X1 - X0) / BENCHMARK_SCORE_PARTS.length;
  const LEG_Y = BAR_Y + BAR_H + 22;
  const H = LEG_Y + (result ? 46 : 32);

  let at = X0;
  const segments = BENCHMARK_SCORE_PARTS.map((part, i) => {
    const x = at;
    at += part.weight * unit;
    return { part, x, w: part.weight * unit, points: earned?.[i].points ?? null };
  });

  const label = `Benchmark score out of 100, in ${BENCHMARK_SCORE_PARTS.length} parts: `
    + BENCHMARK_SCORE_PARTS.map((p, i) => `${p.label}, up to ${p.weight} points, ${p.rule}`
      + (earned ? `; this run ${earned[i].points.toFixed(1)}` : '')).join('. ')
    + (score !== null ? `. Score for this run: ${score}.` : '.');

  return (
    <Figure testId="benchmark-score-bar" label={label} width={W} height={H}>
      {segments.map(({ part, x, w, points }) => (
        <g key={part.key} data-part={part.key} data-weight={part.weight} data-points={points === null ? undefined : points.toFixed(1)}>
          <rect x={x} y={BAR_Y} width={w} height={BAR_H} fill={INK.box} stroke={INK.boxEdge} />
          {points !== null && points > 0 && (
            <rect x={x} y={BAR_Y} width={points * unit} height={BAR_H} fill={INK.path} fillOpacity={0.55} />
          )}
          <text x={x + w / 2} y={BAR_Y + 14} fontSize={10.5} textAnchor="middle" className={MONO} fill={INK.strong} fontWeight={600}>
            {points === null ? part.weight : `${points.toFixed(1)} / ${part.weight}`}
          </text>
        </g>
      ))}
      {BENCHMARK_SCORE_PARTS.map((part, i) => {
        const x = X0 + i * COL;
        return (
          <g key={part.key}>
            <text x={x + 2} y={LEG_Y} fontSize={10} className="font-tactical" letterSpacing="0.06em" fill={INK.strong} fontWeight={700}>{part.label}</text>
            <text x={x + 2} y={LEG_Y + 14} fontSize={9.5} className={SANS} fill={INK.muted}>{part.rule}</text>
          </g>
        );
      })}
      {score !== null && (
        <text data-part="total" x={X1} y={H - 4} fontSize={10.5} textAnchor="end" className={SANS} fill={INK.path} fontWeight={600}>
          This run: {score} of 100, the SCORE above
        </text>
      )}
    </Figure>
  );
}

// ── 4. Offline basemap: which map is drawn ────────────────────────────────

export type ArchiveState = 'unknown' | 'none' | 'unreadable' | 'ready';

/** The host a map style fetches from, read from the style the map is given. */
export function styleHost(style: (typeof MAP_STYLES)['DARK' | 'SATELLITE']): string | null {
  try {
    if (typeof style === 'string') return new URL(style).host;
    for (const source of Object.values(style.sources ?? {}) as { tiles?: readonly string[]; url?: string }[]) {
      const url = source.tiles?.[0] ?? source.url;
      if (url) return new URL(url).host;
    }
  } catch { /* a style without a fetchable URL has no host to name */ }
  return null;
}

/**
 * The order a map takes when its basemap does not arrive (`basemapFallback.ts`):
 * the chosen online style, then the installed archive, then the flat grid. The
 * step an offline map would land on now is marked, from what the card just read.
 */
export function MapSourceChain({ mapStyle, archive, zoom }: {
  mapStyle: 'DARK' | 'SATELLITE';
  archive: ArchiveState;
  zoom?: { min: number; max: number } | null;
}) {
  const id = useSvgId();
  // The boxes take about a quarter of the width each; the gaps keep their labels clear of both boxes.
  const W = useDiagramWidth(), H = 96, BW = Math.round(Math.min(260, Math.max(154, (W - 20) * 0.24))), BH = 64, Y = 8, GAP = (W - 20 - 3 * BW) / 2;
  const hostChars = Math.floor((BW - 16) / 6);
  const xs = [10, 10 + BW + GAP, 10 + 2 * (BW + GAP)];
  const host = styleHost(MAP_STYLES[mapStyle]) ?? 'the online style';
  const styleName = mapStyle === 'SATELLITE' ? 'ORBITAL IMAGERY' : 'DARK MATTER';
  const archiveOn = archive === 'ready';
  const gridOn = archive === 'none' || archive === 'unreadable';
  const archiveLine = archive === 'ready' ? `installed${zoom ? ` · z${zoom.min}–z${zoom.max}` : ''}`
    : archive === 'none' ? 'not installed'
      : archive === 'unreadable' ? 'present, header unreadable'
        : 'not read yet';

  const label = `Which map is drawn. First the online map, ${styleName.toLowerCase()} from ${host}, while the network answers. `
    + `If it is unreachable, at startup or later, the offline archive basemap.pmtiles, which is ${archiveLine}; outside its bounds the background is plain. `
    + 'With no usable archive, the flat grid: the route and marks on a plain background, with no roads or place names. '
    + 'When the network answers again, the online map comes back by itself. '
    + (archiveOn ? 'Offline, this machine would draw the archive.' : gridOn ? 'Offline, this machine would draw the flat grid.' : '');

  const title = (x: number, text: string, on: boolean) => (
    <text x={x + 10} y={Y + 17} fontSize={10.5} className="font-tactical" letterSpacing="0.06em" fill={on ? INK.path : INK.strong} fontWeight={700}>{text}</text>
  );
  const line = (x: number, dy: number, text: string, colour: string, mono = false) => (
    <text x={x + 10} y={Y + dy} fontSize={mono ? 10 : 9.5} className={mono ? MONO : SANS} fill={colour}>{text}</text>
  );

  return (
    <Figure testId="map-source-chain" label={label} width={W} height={H}>
      <Arrows id={id} />
      <Node x={xs[0]} y={Y} w={BW} h={BH} on={false} node="online">
        {title(xs[0], 'ONLINE MAP', false)}
        {line(xs[0], 33, fit(host, hostChars), INK.body, true)}
        {line(xs[0], 49, 'while the network answers', INK.muted)}
      </Node>
      <Edge id={id} edge="online>archive" on={archiveOn || gridOn} d={`M${xs[0] + BW} ${Y + BH / 2} H${xs[1] - 2}`} label="unreachable" lx={(xs[0] + BW + xs[1]) / 2} ly={Y + BH / 2 - 5} anchor="middle" />
      <Node x={xs[1]} y={Y} w={BW} h={BH} on={archiveOn} node="archive" dashed={!archiveOn}>
        {title(xs[1], 'OFFLINE ARCHIVE', archiveOn)}
        {line(xs[1], 33, 'basemap.pmtiles', INK.body, true)}
        {line(xs[1], 49, archiveLine, archiveOn ? INK.path : INK.muted)}
      </Node>
      <Edge id={id} edge="archive>grid" on={gridOn} d={`M${xs[1] + BW} ${Y + BH / 2} H${xs[2] - 2}`} label="none usable" lx={(xs[1] + BW + xs[2]) / 2} ly={Y + BH / 2 - 5} anchor="middle" />
      <Node x={xs[2]} y={Y} w={BW} h={BH} on={gridOn} node="grid">
        {title(xs[2], 'FLAT GRID', gridOn)}
        {line(xs[2], 33, 'route and marks, plain ground', INK.body)}
        {line(xs[2], 49, 'no roads, no place names', INK.muted)}
      </Node>
      {(archiveOn || gridOn) && (
        <text data-part="offline-verdict" x={xs[0]} y={H - 6} fontSize={9.5} className={SANS} fill={INK.path} fontWeight={600}>
          {archiveOn
            ? 'Offline, this machine draws the archive; outside its bounds the background is plain.'
            : 'Offline, this machine draws the flat grid: install an archive for roads and names.'}
        </text>
      )}
    </Figure>
  );
}
