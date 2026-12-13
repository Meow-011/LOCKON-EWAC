/**
 * CRITERIA: how an access point is rated, read from the rules that rate it.
 *
 * Opened from the KEY on both survey maps and from "Why this rating?" in an
 * access point's details, which opens it on the rule behind that access point's
 * worst finding: the card is opened and marked, and the path that access point
 * took is drawn on the section's diagram.
 *
 * Every score, level, title, rationale and remediation here comes from the
 * tables `assessAccessPoint` scores with, through `src/lib/criteria.ts`; the
 * marks come from `AP_SHAPES` / `AP_MARK_COLOURS`, the bands from
 * `SEVERITY_BANDS`. Nothing is restated, so the panel cannot describe a rule the
 * survey was not scored by. The rogue-AP weights are the engine's, shown only
 * when it answers.
 *
 * Laid out to be read, not searched: a contents list that follows the scroll,
 * a diagram first in each section (`CriteriaDiagrams.tsx`), prose in the sans
 * face at a readable measure, and each rule's reasons behind a "Why" button.
 */
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Dialog, dialogButton } from './Dialog';
import { MarkSwatch } from './MarkKey';
import {
  EncryptionFlow, MarkGrid, PositionsSketch, RoguePipeline, SeverityRuler, WpsTree,
} from './CriteriaDiagrams';
import {
  CRITERIA_SECTIONS, criteriaAnchor, criteriaRowAnchor, encryptionCriteriaRows, rogueCriteriaRows,
  ROGUE_INDICATORS, wpsCriteriaRows, type CriteriaRuleRow, type CriteriaSectionId, type CriteriaTarget,
} from '../../lib/criteria';
import {
  CONFIDENCE_MEANING, ENCRYPTION_FINDING_MIN_SCORE, ENCRYPTION_RULE_SELECTION, HEADLINE_COUNT_RULE,
  METHODOLOGY_ID, METHODOLOGY_VERSION, type Confidence,
} from '../../lib/riskEngine';
import { AP_MARK_COLOURS, AP_SHAPES, MARK_NEUTRAL_HEX } from '../../lib/apMarks';
import { severityClasses } from '../../lib/severityStyle';
import { HEURISTIC_ONLY_INDICATOR } from '../../lib/apRisk';
import { describeLocalizationMethodology, MIN_ALONG_TRACK_M } from '../../lib/localization';
import { fetchEngineMethodology, type EngineMethodology } from '../../lib/engineMethodology';

type RogueMethod = NonNullable<EngineMethodology['evil_twin']>;

/**
 * Running text: the sans face, justified and hyphenated, at about 72
 * characters a line. Hyphenation needs a language, which the panel's root sets.
 */
const PROSE = 'font-sans text-[13px] leading-relaxed text-justify hyphens-auto max-w-[72ch]';

function Prose({ children, muted = false }: { children: ReactNode; muted?: boolean }) {
  return <p data-prose className={`${PROSE} ${muted ? 'text-gray-400' : 'text-gray-300'}`}>{children}</p>;
}

function Section({ id, title, children }: { id: CriteriaSectionId; title: string; children: ReactNode }) {
  return (
    <section id={criteriaAnchor(id)} data-section={id} data-testid={`criteria-section-${id}`} className="scroll-mt-2 space-y-3">
      <h4 className="text-xs font-tactical tracking-widest text-neon-300 border-b border-space-500/30 pb-1">{title.toUpperCase()}</h4>
      {children}
    </section>
  );
}

function SeverityChip({ level }: { level: string }) {
  return (
    <span className={`inline-block px-1.5 py-0.5 rounded text-[9px] font-tactical border ${severityClasses(level).chip}`}>{level}</span>
  );
}

function Chevron({ open }: { open: boolean }) {
  return (
    <svg viewBox="0 0 10 10" width="9" height="9" aria-hidden="true" className={`transition-transform ${open ? 'rotate-90' : ''}`}>
      <path d="M3 1.5 L7 5 L3 8.5" fill="none" stroke="currentColor" strokeWidth="1.6" />
    </svg>
  );
}

/**
 * One rule: what a reader calls it, when it applies and what it scores, with
 * the reasons and the fix behind a button. The rule's key is a small tag.
 */
function RuleCard({ section, row, marked, open, onToggle }: {
  section: CriteriaSectionId; row: CriteriaRuleRow; marked: boolean; open: boolean; onToggle: () => void;
}) {
  const anchor = criteriaRowAnchor(section, row.key);
  return (
    <div
      id={anchor}
      data-testid="criteria-rule"
      data-rule={`${section}:${row.key}`}
      data-highlighted={marked ? 'true' : undefined}
      data-expanded={open ? 'true' : undefined}
      className={`scroll-mt-2 rounded border px-3 py-2.5 ${marked ? 'border-neon-400/70 border-l-4 bg-neon-500/10' : 'border-space-500/25 bg-space-950/40'}`}
    >
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <h5 className="font-sans text-[13px] font-semibold text-white">{row.label}</h5>
        <code className="px-1 rounded border border-space-500/40 text-[9px] font-mono text-gray-500">{row.key}</code>
        {marked && <span className="text-[9px] font-tactical tracking-widest text-neon-300">THIS ACCESS POINT</span>}
        <span className="ml-auto flex items-center gap-1.5 text-[10px] font-mono text-gray-400">
          score <span className="text-gray-200 tabular-nums">{row.score}</span>
          <SeverityChip level={row.severity} />
          <span className="text-gray-500" title="Confidence">{row.confidence}</span>
        </span>
      </div>
      {row.when && row.when !== row.label && (
        <p className="mt-1 font-sans text-[12px] leading-snug text-gray-400"><span className="text-gray-500">When:</span> {row.when}</p>
      )}
      {!row.raisesFinding && (
        <p className="mt-1 font-sans text-[12px] text-gray-400">
          Raises no finding: below the reporting floor of {ENCRYPTION_FINDING_MIN_SCORE}.
        </p>
      )}
      <button
        type="button"
        onClick={onToggle}
        aria-expanded={open}
        aria-controls={`${anchor}-why`}
        data-testid="criteria-why"
        className="mt-1.5 inline-flex items-center gap-1.5 rounded px-1 -mx-1 text-[10px] font-tactical tracking-widest text-neon-300 hover:text-white focus:outline-none focus-visible:ring-2 focus-visible:ring-neon-400"
      >
        <Chevron open={open} /> WHY, AND WHAT TO DO
      </button>
      <div id={`${anchor}-why`} hidden={!open} className="mt-1.5 space-y-1.5">
        <Prose>{row.rationale}</Prose>
        <Prose muted><span className="font-tactical tracking-wider text-gray-300">Fix:</span> {row.remediation}</Prose>
      </div>
    </div>
  );
}

/** The scrolling element a node sits in, for the contents list to watch. */
function scrollParent(el: HTMLElement | null): HTMLElement | null {
  for (let p = el?.parentElement ?? null; p; p = p.parentElement) {
    if (/(auto|scroll)/.test(getComputedStyle(p).overflowY)) return p;
  }
  return null;
}

const rowKey = (t: CriteriaTarget | null) => (t?.row ? `${t.section}:${t.row}` : null);

export function CriteriaPanel({ target, onClose }: {
  /** Where to open, or null when closed. */
  target: CriteriaTarget | null;
  onClose: () => void;
}) {
  const open = target !== null;
  const closeRef = useRef<HTMLButtonElement>(null);
  const bodyRef = useRef<HTMLDivElement>(null);
  const [rogueMethod, setRogueMethod] = useState<RogueMethod | null | 'asking'>('asking');

  // Which cards are open, and which section the contents list marks. Both start
  // again from the target each time the panel is opened on a new one.
  const [seen, setSeen] = useState(target);
  const [expanded, setExpanded] = useState<Set<string>>(() => new Set(rowKey(target) ? [rowKey(target)!] : []));
  const [active, setActive] = useState<CriteriaSectionId>(target?.section ?? 'marks');
  if (target !== seen) {
    setSeen(target);
    setExpanded(new Set(rowKey(target) ? [rowKey(target)!] : []));
    if (target) setActive(target.section);
  }

  // The engine's own rogue-AP weights, when it is running. Not cached: a panel
  // that outlived an engine restart would print another build's numbers.
  useEffect(() => {
    if (!open) return;
    let live = true;
    setRogueMethod('asking');
    fetchEngineMethodology().then(
      m => { if (live) setRogueMethod(m?.evil_twin ?? null); },
      () => { if (live) setRogueMethod(null); },
    );
    return () => { live = false; };
  }, [open]);

  // Open on the rule asked about. `scrollIntoView` is absent from jsdom.
  useEffect(() => {
    if (!target) return;
    const el = (target.row && document.getElementById(criteriaRowAnchor(target.section, target.row)))
      || document.getElementById(criteriaAnchor(target.section));
    el?.scrollIntoView?.({ block: 'start' });
  }, [target]);

  // The contents list follows the scroll: the first section in the top third of
  // the panel is the current one, and the last once the end is reached. jsdom
  // has no IntersectionObserver, and without one the list marks what was clicked.
  useEffect(() => {
    if (!open || typeof IntersectionObserver === 'undefined') return;
    const body = bodyRef.current;
    const root = scrollParent(body);
    const sections = [...(body?.querySelectorAll<HTMLElement>('section[data-section]') ?? [])];
    const visible = new Set<string>();
    const io = new IntersectionObserver(entries => {
      for (const e of entries) {
        const id = (e.target as HTMLElement).dataset.section!;
        if (e.isIntersecting) visible.add(id); else visible.delete(id);
      }
      const first = CRITERIA_SECTIONS.find(s => visible.has(s.id));
      if (first) setActive(first.id);
    }, { root, rootMargin: '0px 0px -65% 0px', threshold: 0 });
    sections.forEach(s => io.observe(s));
    const atEnd = () => {
      if (root && root.scrollTop + root.clientHeight >= root.scrollHeight - 4) {
        setActive(CRITERIA_SECTIONS[CRITERIA_SECTIONS.length - 1].id);
      }
    };
    root?.addEventListener('scroll', atEnd, { passive: true });
    return () => { io.disconnect(); root?.removeEventListener('scroll', atEnd); };
  }, [open]);

  const jump = (id: CriteriaSectionId) => {
    setActive(id);
    document.getElementById(criteriaAnchor(id))?.scrollIntoView?.({ block: 'start' });
  };
  const toggle = (key: string) => setExpanded(prev => {
    const next = new Set(prev);
    if (next.has(key)) next.delete(key); else next.add(key);
    return next;
  });
  const marked = (section: CriteriaSectionId, key: string) => target?.section === section && target.row === key;
  const cards = (section: CriteriaSectionId, rows: CriteriaRuleRow[]) => (
    <div className="space-y-2">
      {rows.map(row => (
        <RuleCard
          key={row.key} section={section} row={row} marked={marked(section, row.key)}
          open={expanded.has(`${section}:${row.key}`)} onToggle={() => toggle(`${section}:${row.key}`)}
        />
      ))}
    </div>
  );
  const loc = describeLocalizationMethodology();
  const engine = rogueMethod !== 'asking' ? rogueMethod : null;
  const at = (s: CriteriaSectionId) => (target?.section === s ? target.row : undefined);

  return (
    <Dialog
      open={open}
      wide
      testId="criteria-panel"
      title={`CRITERIA — rule set ${METHODOLOGY_ID} v${METHODOLOGY_VERSION}`}
      onClose={onClose}
      initialFocus={closeRef}
      footer={<button ref={closeRef} type="button" onClick={onClose} className={dialogButton.quiet}>Close</button>}
    >
      <div lang="en" ref={bodyRef} className="md:grid md:grid-cols-[9.5rem_minmax(0,1fr)] md:gap-6">
        <nav aria-label="Criteria sections" data-testid="criteria-toc" className="mb-4 md:mb-0 md:sticky md:top-0 md:self-start">
          <ol className="flex flex-wrap gap-1.5 md:flex-col md:gap-0.5">
            {CRITERIA_SECTIONS.map(s => (
              <li key={s.id}>
                <button
                  type="button"
                  onClick={() => jump(s.id)}
                  aria-current={active === s.id ? 'location' : undefined}
                  data-toc={s.id}
                  className={`w-full text-left px-2 py-1 rounded border-l-2 font-sans text-[12px] leading-snug transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-neon-400 ${active === s.id
                    ? 'border-neon-400 bg-neon-500/10 text-white font-semibold'
                    : 'border-transparent text-gray-400 hover:text-white hover:bg-space-800'}`}
                >
                  {s.title}
                </button>
              </li>
            ))}
          </ol>
        </nav>

        <div className="min-w-0 space-y-8">
          <Prose>
            How each access point is rated, read from the rules that score the survey, the maps and the
            report. The report&apos;s method appendix prints the same rule set, version {METHODOLOGY_VERSION}.
            Each section opens with a diagram; the reasons behind each rule are under its &ldquo;Why&rdquo; button.
          </Prose>

          <Section id="marks" title="Map marks">
            <Prose>
              Each access point is one mark. Its shape is the kind of its worst finding, its colour that
              finding&apos;s severity.
            </Prose>
            <MarkGrid />
            <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1 max-w-[72ch]" data-testid="criteria-shapes">
              {AP_SHAPES.map(s => (
                <div key={s.shape} className="contents">
                  <dt className="flex items-center gap-1.5 font-sans text-[12px] text-gray-200">
                    <MarkSwatch shape={s.shape} color={MARK_NEUTRAL_HEX} /> {s.label}
                  </dt>
                  <dd className="font-sans text-[12px] text-gray-400">{s.meaning}</dd>
                </div>
              ))}
            </dl>
            <Prose>
              Grey ({AP_MARK_COLOURS[AP_MARK_COLOURS.length - 1].label}) means no finding was raised, which is
              not a clearance. Several findings: the shape of the worst. When two share the worst severity, the
              first in this order wins: {AP_SHAPES.map(r => r.label).join(', then ')}. A hollow mark and a dashed
              circle with a count are explained under Positions.
            </Prose>
          </Section>

          <Section id="severity" title="Severity and confidence">
            <Prose>
              Every rule gives a score from 0 to 100, and the score sets the level. Every rule this tool
              applies is on the scale below at its score.
            </Prose>
            <SeverityRuler marked={rowKey(target) ?? undefined} />
            <Prose>
              Severity is how serious the issue would be; confidence is how sure this tool is that it is real.
              They are reported side by side, never folded into one.
            </Prose>
            <dl className="space-y-1.5 max-w-[72ch]" data-testid="criteria-confidence">
              {(Object.entries(CONFIDENCE_MEANING) as [Confidence, string][]).map(([level, meaning]) => (
                <div key={level} className="grid grid-cols-[6.5rem_minmax(0,1fr)] gap-x-3">
                  <dt className="font-tactical tracking-wider text-[11px] text-gray-200 pt-0.5">{level}</dt>
                  <dd className={`${PROSE} text-gray-300`} data-prose>{meaning}</dd>
                </div>
              ))}
            </dl>
            <Prose>{HEADLINE_COUNT_RULE}</Prose>
          </Section>

          <Section id="encryption" title="Wi-Fi security rules">
            <Prose>
              The rule is chosen from the security family, the key management and the pairwise ciphers in the
              beacon, and for an open network whether the beacon pairs it with an Enhanced Open (OWE) one,
              asking these questions in order. No security mode reported: not assessed and no finding, which
              is not a clearance.
            </Prose>
            <EncryptionFlow row={at('encryption')} step={target?.section === 'encryption' ? target.step : undefined} />
            <details className="group">
              <summary className="cursor-pointer select-none font-sans text-[12px] text-gray-400 hover:text-white">
                Each step in full
              </summary>
              <ol className="mt-2 list-decimal pl-5 space-y-1.5" data-testid="criteria-selection">
                {ENCRYPTION_RULE_SELECTION.map(step => (
                  <li key={`${step.rule}-${step.check}`} className={`${PROSE} text-gray-300`} data-prose>
                    {step.when}{' '}
                    <span className="font-mono text-[11px] text-gray-500">
                      e.g. {[
                        step.example.encryption, step.example.auth_type, step.example.cipher,
                        step.example.owe_transition_bssid ? `paired with OWE ${step.example.owe_transition_bssid}` : '',
                      ].filter(Boolean).join(' / ')} → {step.rule}
                    </span>
                  </li>
                ))}
              </ol>
            </details>
            {cards('encryption', encryptionCriteriaRows())}
          </Section>

          <Section id="wps" title="WPS">
            <Prose>
              Read from the beacon. An access point whose WPS was not measured raises nothing, and is not
              reported as having WPS disabled.
            </Prose>
            <WpsTree marked={at('wps')} />
            {cards('wps', wpsCriteriaRows())}
          </Section>

          <Section id="rogue" title="Possible rogue / evil twin">
            <Prose>
              The engine compares access points broadcasting the same non-hidden network name and scores each
              for how far it deviates from the rest. Its verdict sets the score as well as the confidence, as
              the ladder shows, and a SUSPECTED one is held out of the headline figure.
            </Prose>
            <RoguePipeline indicators={ROGUE_INDICATORS} method={engine} marked={at('rogue')} />
            {cards('rogue', rogueCriteriaRows())}
            <Prose>
              What each indicator looks for (engine/scanner/evil_twin.py). Without one of the encryption
              indicators the verdict stops at SUSPECTED: another vendor, a shared channel or a stronger signal
              is also what a range extender or a second mesh brand looks like.
            </Prose>
            <dl className="space-y-1.5 max-w-[72ch]" data-testid="criteria-indicators">
              {ROGUE_INDICATORS.map(i => (
                <div key={i.code} data-indicator={i.code}>
                  <dt className="font-mono text-[11px] text-gray-200">
                    {i.code}
                    {i.encryption && <span className="text-gray-500"> (encryption)</span>}
                    {engine && typeof engine.weights?.[i.code] === 'number' && (
                      <span className="text-gray-500"> weight {engine.weights[i.code]}</span>
                    )}
                  </dt>
                  <dd className={`${PROSE} text-gray-400`} data-prose>{i.meaning}</dd>
                </div>
              ))}
            </dl>
            {rogueMethod === 'asking' ? (
              <Prose muted>Asking the engine for this build&apos;s weights and thresholds…</Prose>
            ) : rogueMethod ? (
              <div className="space-y-1" data-testid="criteria-engine-rogue">
                <Prose>
                  This build ({rogueMethod.name ?? 'rogue-AP scoring'}
                  {typeof rogueMethod.version === 'number' ? ` v${rogueMethod.version}` : ''}): weights are summed,
                  and the verdict thresholds are{' '}
                  {Object.entries(rogueMethod.thresholds ?? {}).map(([k, v]) => `${k} at ${v}`).join(', ') || 'not stated'}.
                  {typeof rogueMethod.peer_window_s === 'number' && ` Only access points heard within ${rogueMethod.peer_window_s} s of each other are compared.`}
                </Prose>
                {(rogueMethod.limitations ?? []).map(l => (
                  <Prose key={l} muted>- {l}</Prose>
                ))}
              </div>
            ) : (
              <Prose muted>
                The engine is not running, so this build&apos;s indicator weights and verdict thresholds are not
                shown. The report&apos;s method appendix prints them when it is exported with the engine running.
              </Prose>
            )}
            <Prose muted>An archive that carries only the older evil-twin flag: {HEURISTIC_ONLY_INDICATOR.detail}</Prose>
          </Section>

          <Section id="positions" title="Positions">
            <Prose>
              Estimates from signal measurements, not surveyed locations. An access point is never observed
              directly: what is recorded is where the receiver was and how strong the signal was there, and a
              position is inferred from that.
            </Prose>
            <PositionsSketch />
            <Prose>Error radius (95%): {loc.error_radius_meaning} The dashed ring on the map is that radius.</Prose>
            <Prose>
              Second candidate: when the route past an access point was straight, the measurements fit a
              position on either side of it equally well, and which side is correct cannot be determined. The
              radius covers both. One turn in a re-drive resolves it. The map draws it hollow, in the same shape
              and colour, on a dashed line, for the selected access point only: it is the same network, not
              another one.
            </Prose>
            <Prose>
              Unlocated: an access point is placed only once the places it was heard from span at
              least {MIN_ALONG_TRACK_M} m of travel. Driving fast, one heard in a single scan cycle was heard from
              one spot, so there is no baseline and it stays unlocated however strong the signal. Those heard
              from one spot are drawn as one dashed circle with a count, coloured by the worst among them; they
              are listed in the table and the report, and driving or walking past them places them.
            </Prose>
          </Section>
        </div>
      </div>
    </Dialog>
  );
}
