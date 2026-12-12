/**
 * CRITERIA: how an access point is rated, read from the rules that rate it.
 *
 * Opened from the KEY on both survey maps and from "Why this rating?" in an
 * access point's details, which opens it on the rule behind that access point's
 * worst finding, marked.
 *
 * Every score, level, title, rationale and remediation here comes from the
 * tables `assessAccessPoint` scores with, through `src/lib/criteria.ts`; the
 * marks come from `AP_SHAPES` / `AP_MARK_COLOURS`, the bands from
 * `SEVERITY_BANDS`. Nothing is restated, so the panel cannot describe a rule the
 * survey was not scored by. The rogue-AP weights are the engine's, shown only
 * when it answers.
 */
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Dialog, dialogButton } from './Dialog';
import { MarkKey, MarkSwatch } from './MarkKey';
import {
  CRITERIA_SECTIONS, criteriaAnchor, criteriaRowAnchor, encryptionCriteriaRows, rogueCriteriaRows,
  ROGUE_INDICATORS, wpsCriteriaRows, type CriteriaRuleRow, type CriteriaSectionId, type CriteriaTarget,
} from '../../lib/criteria';
import {
  CONFIDENCE_MEANING, ENCRYPTION_FINDING_MIN_SCORE, ENCRYPTION_RULE_SELECTION, HEADLINE_COUNT_RULE,
  METHODOLOGY_ID, METHODOLOGY_VERSION, SEVERITY_BANDS, type Confidence,
} from '../../lib/riskEngine';
import { AP_SHAPES, MARK_NEUTRAL_HEX } from '../../lib/apMarks';
import { severityClasses } from '../../lib/severityStyle';
import { HEURISTIC_ONLY_INDICATOR } from '../../lib/apRisk';
import { describeLocalizationMethodology, MIN_ALONG_TRACK_M } from '../../lib/localization';
import { fetchEngineMethodology, type EngineMethodology } from '../../lib/engineMethodology';

type RogueMethod = NonNullable<EngineMethodology['evil_twin']>;

function Section({ id, title, children }: { id: CriteriaSectionId; title: string; children: ReactNode }) {
  return (
    <section id={criteriaAnchor(id)} data-testid={`criteria-section-${id}`} className="scroll-mt-2 space-y-2.5">
      <h4 className="text-xs font-tactical tracking-widest text-neon-300 border-b border-space-500/30 pb-1">{title.toUpperCase()}</h4>
      {children}
    </section>
  );
}

const P = ({ children }: { children: ReactNode }) => (
  <p className="text-[11px] font-mono text-gray-400 leading-relaxed">{children}</p>
);

function SeverityChip({ level }: { level: string }) {
  return (
    <span className={`inline-block px-1.5 py-0.5 rounded text-[9px] font-tactical border ${severityClasses(level).chip}`}>{level}</span>
  );
}

/** One rule: its key, score, level and confidence, then why and what to do. */
function RuleRow({ section, row, marked }: { section: CriteriaSectionId; row: CriteriaRuleRow; marked: boolean }) {
  return (
    <div
      id={criteriaRowAnchor(section, row.key)}
      data-testid="criteria-rule"
      data-rule={`${section}:${row.key}`}
      data-highlighted={marked ? 'true' : undefined}
      className={`scroll-mt-2 rounded border px-3 py-2 ${marked ? 'border-neon-400/70 bg-neon-500/10' : 'border-space-500/25 bg-space-950/40'}`}
    >
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-[10px] font-tactical tracking-widest text-gray-200">{row.key}</span>
        <span className="text-[11px] font-mono text-white">{row.title}</span>
        <span className="ml-auto flex items-center gap-1.5 text-[10px] font-mono text-gray-400">
          score <span className="text-gray-200 tabular-nums">{row.score}</span>
          <SeverityChip level={row.severity} />
          <span className="text-gray-500">{row.confidence}</span>
        </span>
      </div>
      {row.when && <p className="mt-1 text-[10px] font-mono text-gray-500">When: {row.when}</p>}
      {!row.raisesFinding && (
        <p className="mt-1 text-[10px] font-mono text-gray-500">
          Raises no finding: below the reporting floor of {ENCRYPTION_FINDING_MIN_SCORE}.
        </p>
      )}
      <p className="mt-1 text-[11px] font-mono text-gray-400 leading-relaxed">{row.rationale}</p>
      <p className="mt-1 text-[10px] font-mono text-gray-500 leading-relaxed">Fix: {row.remediation}</p>
    </div>
  );
}

export function CriteriaPanel({ target, onClose }: {
  /** Where to open, or null when closed. */
  target: CriteriaTarget | null;
  onClose: () => void;
}) {
  const open = target !== null;
  const closeRef = useRef<HTMLButtonElement>(null);
  const [rogueMethod, setRogueMethod] = useState<RogueMethod | null | 'asking'>('asking');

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

  const jump = (id: CriteriaSectionId) => document.getElementById(criteriaAnchor(id))?.scrollIntoView?.({ block: 'start' });
  const marked = (section: CriteriaSectionId, key: string) => target?.section === section && target.row === key;
  const loc = describeLocalizationMethodology();
  const bands = SEVERITY_BANDS.map((b, i) => ({ ...b, max: i === 0 ? 100 : SEVERITY_BANDS[i - 1].min - 1 }));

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
      <div className="space-y-6">
        <div className="space-y-2">
          <P>
            How each access point is rated, read from the rules that score the survey, the maps and the
            report. The report&apos;s method appendix prints the same rule set, version {METHODOLOGY_VERSION}.
          </P>
          <nav className="flex flex-wrap gap-1.5" aria-label="Criteria sections">
            {CRITERIA_SECTIONS.map(s => (
              <button
                key={s.id}
                type="button"
                onClick={() => jump(s.id)}
                className="px-2 py-1 text-[10px] font-tactical tracking-wider rounded border border-space-500/30 bg-space-800 text-gray-300 hover:text-white hover:bg-space-700 transition-colors"
              >
                {s.title}
              </button>
            ))}
          </nav>
        </div>

        <Section id="marks" title="Map marks">
          <P>
            Each access point is one mark. Its shape is the kind of its worst finding, its colour that
            finding&apos;s severity.
          </P>
          <MarkKey />
          <P>
            Several findings: the shape of the worst. When two share the worst severity, the first in this
            order wins: {AP_SHAPES.map(r => r.label).join(', then ')}.
          </P>
          <div className="space-y-1.5">
            <div className="flex items-start gap-2.5">
              <span className="shrink-0 w-4 pt-0.5"><MarkSwatch shape="diamond" color={MARK_NEUTRAL_HEX} /></span>
              <P>Filled: the estimated position.</P>
            </div>
            <div className="flex items-start gap-2.5">
              <span className="shrink-0 w-4 pt-0.5"><MarkSwatch shape="diamond" color={MARK_NEUTRAL_HEX} hollow /></span>
              <P>
                Hollow, the same shape and colour, on a dashed line: the second candidate of a position that
                fits either side of the route equally well. Drawn for the selected access point only; it is
                the same network, not another one.
              </P>
            </div>
            <div className="flex items-start gap-2.5">
              <span className="shrink-0 w-4 h-4 mt-0.5 flex items-center justify-center rounded-full border border-dashed border-gray-400 text-[7px] font-tactical text-gray-300">3</span>
              <P>
                Dashed circle with a count: access points heard from one spot and never located, coloured by
                the worst among them. See Positions.
              </P>
            </div>
          </div>
        </Section>

        <Section id="severity" title="Severity and confidence">
          <P>Every rule gives a score from 0 to 100; the score sets the level.</P>
          <div className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 items-center" data-testid="criteria-bands">
            {bands.map(b => (
              <div key={b.level} className="contents">
                <SeverityChip level={b.level} />
                <span className="text-[11px] font-mono text-gray-300 tabular-nums">{b.min}–{b.max}</span>
              </div>
            ))}
          </div>
          <P>
            Severity is how serious the issue would be; confidence is how sure this tool is that it is real.
            They are reported side by side, never folded into one.
          </P>
          <div className="space-y-1" data-testid="criteria-confidence">
            {(Object.entries(CONFIDENCE_MEANING) as [Confidence, string][]).map(([level, meaning]) => (
              <p key={level} className="text-[11px] font-mono text-gray-400 leading-relaxed">
                <span className="text-gray-200 font-tactical tracking-wider">{level}</span> — {meaning}
              </p>
            ))}
          </div>
          <P>{HEADLINE_COUNT_RULE}</P>
        </Section>

        <Section id="encryption" title="Wi-Fi security rules">
          <P>The rule is chosen from the security family, the key management and the pairwise ciphers in the beacon, in this order:</P>
          <ol className="list-decimal pl-5 space-y-1" data-testid="criteria-selection">
            {ENCRYPTION_RULE_SELECTION.map(step => (
              <li key={step.rule} className="text-[11px] font-mono text-gray-400 leading-relaxed">
                {step.when}{' '}
                <span className="text-gray-500">
                  e.g. {[step.example.encryption, step.example.auth_type, step.example.cipher].filter(Boolean).join(' / ')} → {step.rule}
                </span>
              </li>
            ))}
          </ol>
          <P>
            No security mode reported: not assessed and no finding, which is not a clearance.
          </P>
          <div className="space-y-2">
            {encryptionCriteriaRows().map(row => (
              <RuleRow key={row.key} section="encryption" row={row} marked={marked('encryption', row.key)} />
            ))}
          </div>
        </Section>

        <Section id="wps" title="WPS">
          <P>
            Read from the beacon. An access point whose WPS was not measured raises nothing, and is not
            reported as having WPS disabled.
          </P>
          <div className="space-y-2">
            {wpsCriteriaRows().map(row => (
              <RuleRow key={row.key} section="wps" row={row} marked={marked('wps', row.key)} />
            ))}
          </div>
        </Section>

        <Section id="rogue" title="Possible rogue / evil twin">
          <P>
            The engine compares access points broadcasting the same non-hidden network name and scores each
            for how far it deviates from the rest. Its verdict sets the score as well as the confidence, as the ladder
            below shows, and a SUSPECTED one is held out of the headline figure.
          </P>
          <div className="space-y-2">
            {rogueCriteriaRows().map(row => (
              <RuleRow key={row.key} section="rogue" row={row} marked={marked('rogue', row.key)} />
            ))}
          </div>
          <P>
            The indicators (engine/scanner/evil_twin.py). Without one of the encryption indicators the verdict
            stops at SUSPECTED: another vendor, a shared channel or a stronger signal is also what a range
            extender or a second mesh brand looks like.
          </P>
          <div className="space-y-1" data-testid="criteria-indicators">
            {ROGUE_INDICATORS.map(i => (
              <p key={i.code} data-indicator={i.code} className="text-[11px] font-mono text-gray-400 leading-relaxed">
                <span className="text-gray-200">{i.code}</span>
                {i.encryption && <span className="text-gray-500"> (encryption)</span>}
                {rogueMethod && rogueMethod !== 'asking' && typeof rogueMethod.weights?.[i.code] === 'number' && (
                  <span className="text-gray-500"> weight {rogueMethod.weights[i.code]}</span>
                )}
                {' '}— {i.meaning}
              </p>
            ))}
          </div>
          {rogueMethod === 'asking' ? (
            <P>Asking the engine for this build&apos;s weights and thresholds…</P>
          ) : rogueMethod ? (
            <div className="space-y-1" data-testid="criteria-engine-rogue">
              <P>
                This build ({rogueMethod.name ?? 'rogue-AP scoring'}
                {typeof rogueMethod.version === 'number' ? ` v${rogueMethod.version}` : ''}): weights are summed,
                and the verdict thresholds are{' '}
                {Object.entries(rogueMethod.thresholds ?? {}).map(([k, v]) => `${k} at ${v}`).join(', ') || 'not stated'}.
                {typeof rogueMethod.peer_window_s === 'number' && ` Only access points heard within ${rogueMethod.peer_window_s} s of each other are compared.`}
              </P>
              {(rogueMethod.limitations ?? []).map(l => (
                <p key={l} className="text-[10px] font-mono text-gray-500 leading-relaxed">- {l}</p>
              ))}
            </div>
          ) : (
            <P>
              The engine is not running, so this build&apos;s indicator weights and verdict thresholds are not
              shown. The report&apos;s method appendix prints them when it is exported with the engine running.
            </P>
          )}
          <P>An archive that carries only the older evil-twin flag: {HEURISTIC_ONLY_INDICATOR.detail}</P>
        </Section>

        <Section id="positions" title="Positions">
          <P>
            Estimates from signal measurements, not surveyed locations. An access point is never observed
            directly: what is recorded is where the receiver was and how strong the signal was there, and a
            position is inferred from that.
          </P>
          <P>Error radius (95%): {loc.error_radius_meaning} The dashed ring on the map is that radius.</P>
          <P>
            Second candidate: when the route past an access point was straight, the measurements fit a
            position on either side of it equally well, and which side is correct cannot be determined. The
            radius covers both. One turn in a re-drive resolves it.
          </P>
          <P>
            Unlocated: an access point is placed only once the places it was heard from span at
            least {MIN_ALONG_TRACK_M} m of travel. Driving fast, one heard in a single scan cycle was heard from
            one spot, so there is no baseline and it stays unlocated however strong the signal. Those heard
            from one spot are drawn as one dashed circle with a count; they are listed in the table and the
            report, and driving or walking past them places them.
          </P>
        </Section>
      </div>
    </Dialog>
  );
}
