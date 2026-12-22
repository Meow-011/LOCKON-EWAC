/**
 * END MISSION, asked rather than done on the click.
 *
 * The button ended the mission at once and said nothing more. The survey then
 * sat on the dashboard until the operator found ARCHIVE in the top bar, which
 * is what puts it in the ARCHIVE where reports are made; ending by mistake
 * could not be taken back. This says what was recorded, what is wrong with it
 * that can still be fixed by driving on, and then ends and saves in one step.
 *
 * There was a choice here, END ONLY or END & SAVE, and a paragraph explaining
 * two archives to choose between. Saving is what an ended survey is for, and a
 * save of the same survey twice is already refused as "already archived", so
 * the choice only added a step and a way to forget the save.
 */
import { useRef, useState } from 'react';
import { Dialog, dialogButton } from '../common/Dialog';
import { formatDistance, formatDuration, type MissionDebrief } from '../../lib/missionDebrief';

const errText = (err: unknown) =>
  err instanceof Error ? err.message : typeof err === 'string' ? err : 'unknown error';

function Figure({ label, value, tone = 'text-white' }: { label: string; value: string | number; tone?: string }) {
  return (
    <div className="bg-space-950/50 border border-space-500/20 rounded-lg px-3 py-2">
      <div className="text-[9px] font-mono text-gray-500 uppercase tracking-wider">{label}</div>
      <div className={`text-lg font-tech tabular-nums ${tone}`}>{value}</div>
    </div>
  );
}

export function EndMissionModal({
  open, debrief, onKeepSurveying, onEndOnly, onEndAndSave,
}: {
  open: boolean;
  debrief: MissionDebrief | null;
  onKeepSurveying: () => void;
  /** Ends the mission. The panel closes when it settles. */
  onEndOnly: () => Promise<void>;
  /**
   * Ends the mission and saves it. Throwing after the mission ended is
   * reported as that: ended, not saved.
   */
  onEndAndSave: () => Promise<void>;
}) {
  const [busy, setBusy] = useState<null | 'end' | 'save'>(null);
  const [error, setError] = useState<{ which: 'end' | 'save'; text: string } | null>(null);
  const keepRef = useRef<HTMLButtonElement>(null);

  const run = async (which: 'end' | 'save') => {
    if (busy) return;
    setBusy(which);
    setError(null);
    try {
      await (which === 'end' ? onEndOnly() : onEndAndSave());
    } catch (err) {
      console.error('[EndMission] failed:', err);
      setError({ which, text: errText(err) });
    } finally {
      setBusy(null);
    }
  };

  const close = () => { if (!busy) { setError(null); onKeepSurveying(); } };
  const nothing = !!debrief && debrief.accessPoints === 0;

  return (
    <Dialog
      open={open}
      title={`END MISSION${debrief ? `: ${debrief.name}` : ''}`}
      tone="critical"
      onClose={close}
      closable={!busy}
      initialFocus={keepRef}
      testId="end-mission"
      footer={error ? (
        <button type="button" onClick={close} className={dialogButton.quiet}>CLOSE</button>
      ) : (
        <>
          <button ref={keepRef} type="button" onClick={close} disabled={!!busy} className={`${dialogButton.quiet} mr-auto`}>
            KEEP SURVEYING
          </button>
          <button type="button" onClick={() => run(nothing ? 'end' : 'save')} disabled={!!busy}
            className={nothing ? dialogButton.danger : dialogButton.primary}>
            {busy === 'end' ? 'ENDING…' : busy === 'save' ? 'SAVING…' : 'END MISSION'}
          </button>
        </>
      )}
    >
      {debrief && (
        <div className="space-y-4">
          {debrief.simulated && (
            <div className="text-[10px] font-tactical tracking-widest text-risk-high">SIMULATED SURVEY: nothing here was measured.</div>
          )}
          <div className="grid grid-cols-4 gap-2">
            <Figure label="Duration" value={formatDuration(debrief.durationS)} />
            <Figure label="Route" value={formatDistance(debrief.distanceM)} />
            <Figure label="Access points" value={debrief.accessPoints} />
            <Figure label="High risk" value={debrief.highRisk} tone={debrief.highRisk > 0 ? 'text-risk-high' : 'text-white'} />
          </div>

          {debrief.unresolved > 0 && (
            <div data-testid="unresolved-warning" className="text-[11px] font-mono text-amber-300 bg-amber-400/10 border border-amber-400/40 rounded px-3 py-2 leading-relaxed">
              {debrief.unresolved === debrief.accessPoints
                ? `None of the ${debrief.accessPoints} access points has a position`
                : `${debrief.unresolved} of the ${debrief.accessPoints} access points have no position`}: the
              receiver did not move far enough past them, or heard them from only two places. They are kept,
              marked UNRESOLVED, at the point they were heard from or the middle of the two. KEEP SURVEYING and
              drive past them to place them.
            </div>
          )}

          {(debrief.moving ?? 0) > 0 && (
            <div data-testid="moving-note" className="text-[11px] font-mono text-gray-300 bg-space-800/60 border border-space-500/30 rounded px-3 py-2 leading-relaxed">
              {debrief.moving} access point(s) moved with the rig: heard strongly from places too far apart for a
              fixed transmitter, so most likely a phone hotspot or a device in the vehicle. They are not placed,
              and their findings are kept.
            </div>
          )}

          {(debrief.apart ?? 0) > 0 && (
            <div data-testid="apart-note" className="text-[11px] font-mono text-gray-300 bg-space-800/60 border border-space-500/30 rounded px-3 py-2 leading-relaxed">
              {debrief.apart} access point(s) were heard at places too far apart for one fixed transmitter at the
              strengths read there: a radio carried between the places, two radios with the same address, or a
              long-range or elevated access point. They are not placed, and their findings are kept.
            </div>
          )}

          {nothing ? (
            <p className="text-xs font-mono text-gray-400 leading-relaxed">
              No access point was heard, so there is nothing to save to the ARCHIVE.
            </p>
          ) : (
            <p className="text-xs font-mono text-gray-400 leading-relaxed">
              <span className="text-white">END MISSION</span> ends the survey and saves it to the ARCHIVE, where reports are made.
            </p>
          )}

          {error && (
            <p role="alert" className="text-xs font-mono text-risk-critical border border-risk-critical/40 bg-risk-critical/10 rounded px-3 py-2">
              {error.which === 'save'
                ? <>The mission has ended, but it was NOT saved: {error.text}. SAVE TO ARCHIVE in the top bar can try again.</>
                : <>The mission could not be ended: {error.text}.</>}
            </p>
          )}
        </div>
      )}
    </Dialog>
  );
}
