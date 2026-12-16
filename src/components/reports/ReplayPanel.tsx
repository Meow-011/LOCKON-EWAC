/**
 * The replay bar along the bottom of the report's map: play, pause, speed, a
 * scrubber, the clock and how many access points had been heard.
 *
 * It works out frames (src/lib/report/replay.ts) and hands them to the map
 * through `onFrame`; the map does the drawing. `onFrame(null)` puts the map
 * back as it was.
 */
import { useCallback, useEffect, useRef, useState } from 'react';
import type { Map as MapLibreMap } from 'maplibre-gl';

import { formatElapsed, loadReplay, replayFrame, UNTIMED_STEP_MS, type Replay } from '../../lib/report/replay';
import type { ReplayFrame } from '../../lib/report/replay';
import type { Report as IntelReport } from '../../stores/reportStore';
import {
  canRecordVideo, DEFAULT_VIDEO_QUALITY, isVideoQuality, megabytesPerMinute, plannedVideoFrame,
  recordReplay, RecordingCancelled, RecordingFailed, VIDEO_QUALITIES, type VideoQuality,
} from '../../lib/report/replayVideo';
import { downloadBlob } from '../../lib/report/archive';
import { exportBaseName } from '../../lib/report/exports/apRows';
import { useUIStore } from '../../stores/uiStore';

const SPEEDS = [1, 10, 60] as const;

export function ReplayPanel({ report, onFrame, onClose, getMap }: {
  report: IntelReport;
  onFrame: (frame: ReplayFrame | null) => void;
  onClose: () => void;
  /** The map being drawn on, for SAVE VIDEO. Without it there is no button. */
  getMap?: () => MapLibreMap | null;
}) {
  const [replay, setReplay] = useState<Replay | null | undefined>(undefined);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState<(typeof SPEEDS)[number]>(10);
  /** Milliseconds from the start of the replay. */
  const [pos, setPos] = useState(0);
  const posRef = useRef(0);
  const [frame, setFrame] = useState<ReplayFrame | null>(null);
  const onFrameRef = useRef(onFrame);
  onFrameRef.current = onFrame;
  /** Recording progress, 0..1, or null when not recording. */
  const [recording, setRecording] = useState<number | null>(null);
  const [videoNote, setVideoNote] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  // A value from an older or edited store falls back to the default.
  const storedQuality = useUIStore(s => s.videoQuality);
  const setVideoQuality = useUIStore(s => s.setVideoQuality);
  const quality: VideoQuality = isVideoQuality(storedQuality) ? storedQuality : DEFAULT_VIDEO_QUALITY;
  // Leaving the panel mid-recording stops it rather than leaving it running.
  useEffect(() => () => abortRef.current?.abort(), []);

  useEffect(() => {
    let live = true;
    setReplay(undefined);
    loadReplay(report).then(r => { if (live) setReplay(r); }, () => { if (live) setReplay(null); });
    return () => { live = false; };
  }, [report]);

  const show = useCallback((r: Replay, at: number) => {
    posRef.current = at;
    setPos(at);
    const f = replayFrame(r, r.start + at);
    setFrame(f);
    onFrameRef.current(f);
    return f;
  }, []);

  // The first frame as soon as there is something to show, and the map put
  // back when the bar closes.
  useEffect(() => {
    if (replay) show(replay, 0);
    return () => onFrameRef.current(null);
  }, [replay, show]);

  const duration = replay ? replay.end - replay.start : 0;

  useEffect(() => {
    if (!playing || !replay) return;
    let raf = 0;
    let last = performance.now();
    // performance.now() rather than the callback's timestamp, which is not
    // on the same clock in every environment.
    const tick = () => {
      const now = performance.now();
      const next = Math.min(duration, posRef.current + (now - last) * speed);
      last = now;
      show(replay, next);
      if (next >= duration) { setPlaying(false); return; }
      raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [playing, speed, replay, duration, show]);

  const toggle = () => {
    if (!replay) return;
    // Play from the end starts again.
    if (!playing && posRef.current >= duration) show(replay, 0);
    setPlaying(p => !p);
  };

  const heard = frame?.heard ? frame.heard.size : replay?.bssids.length ?? 0;
  const clockAt = (r: Replay, at: number) => r.timed
    ? new Date(r.start + at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
    : null;
  const clock = replay ? clockAt(replay, pos) : null;

  const videoOk = !!getMap && canRecordVideo();
  /*
    The frame size is worked out from the map as it is when the bar draws, so
    the line under the bar says what this window would record, not a nominal
    1080p. A resize since then changes the real frame, and the saved note
    gives that.
  */
  const videoMap = videoOk ? getMap?.() ?? null : null;
  const planned = videoMap ? plannedVideoFrame(quality, videoMap) : null;
  const videoLength = duration / speed;
  const videoMaxMb = Math.max(1, Math.ceil((megabytesPerMinute(quality) * videoLength) / 60_000));
  const saveVideo = async () => {
    const map = getMap?.();
    if (!replay || !map || recording !== null) return;
    setPlaying(false);
    setVideoNote(null);
    const ctl = new AbortController();
    abortRef.current = ctl;
    setRecording(0);
    try {
      const { blob, type, width, height } = await recordReplay({
        map, durationMs: duration, speed, quality, signal: ctl.signal,
        onProgress: f => setRecording(f),
        seek: at => {
          const f = show(replay, at);
          return {
            title: report.targetName,
            clock: clockAt(replay, at),
            elapsed: `${formatElapsed(at)} / ${formatElapsed(duration)}`,
            heard: `${f.heard ? f.heard.size : replay.bssids.length} / ${replay.bssids.length}`,
            speed,
            at: f.at,
            bearing: f.bearing,
          };
        },
      });
      const fileName = `${exportBaseName(report)}_replay.${type.ext}`;
      downloadBlob(blob, fileName);
      setVideoNote(`Saved ${fileName} (${width}×${height}, ${(blob.size / 1_048_576).toFixed(1)} MB) to the download folder.`);
    } catch (err) {
      setVideoNote(err instanceof RecordingCancelled ? 'Recording cancelled; nothing was saved.'
        : err instanceof RecordingFailed ? err.message
          : `Could not record the video: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      abortRef.current = null;
      setRecording(null);
    }
  };

  return (
    <div data-testid="replay-panel" className="w-full bg-space-900/95 backdrop-blur-sm border border-space-500/40 rounded-lg shadow-xl px-3 py-2">
      {replay === undefined && <div className="text-[10px] font-mono text-gray-400 py-1">Reading the route's times…</div>}
      {replay === null && (
        <div className="flex items-center gap-3 text-[10px] font-mono text-gray-400 py-1">
          <span className="flex-1">Nothing to replay: the route has fewer than two points.</span>
          <button type="button" onClick={onClose} className="px-2 py-1 font-tactical text-gray-300 hover:text-white">CLOSE</button>
        </div>
      )}
      {replay && (
        <>
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={toggle}
              disabled={recording !== null}
              aria-label={playing ? 'Pause' : 'Play'}
              className="w-8 h-8 shrink-0 rounded-full bg-neon-500/20 border border-neon-500/60 text-neon-300 hover:bg-neon-500/30 flex items-center justify-center"
            >
              {playing
                ? <svg width="12" height="12" viewBox="0 0 12 12" fill="currentColor"><rect x="2" y="1" width="3" height="10" /><rect x="7" y="1" width="3" height="10" /></svg>
                : <svg width="12" height="12" viewBox="0 0 12 12" fill="currentColor"><path d="M3 1l8 5-8 5z" /></svg>}
            </button>
            <div className="flex bg-space-950/70 border border-space-500/30 rounded p-0.5 shrink-0" role="group" aria-label="Replay speed">
              {SPEEDS.map(s => (
                <button
                  key={s}
                  type="button"
                  aria-pressed={speed === s}
                  disabled={recording !== null}
                  onClick={() => setSpeed(s)}
                  className={`px-2 py-1 text-[10px] font-mono rounded ${speed === s ? 'bg-space-700 text-white' : 'text-gray-400 hover:text-gray-200'}`}
                >
                  {s}×
                </button>
              ))}
            </div>
            <input
              type="range"
              aria-label="Replay position"
              min={0}
              max={duration}
              step={replay.timed ? 1000 : UNTIMED_STEP_MS}
              value={pos}
              disabled={recording !== null}
              onChange={e => { setPlaying(false); show(replay, Number(e.target.value)); }}
              className="flex-1 min-w-0 accent-neon-400 cursor-pointer"
            />
            <div className="shrink-0 text-right font-mono leading-tight">
              <div className="text-[11px] text-white" data-testid="replay-clock">
                {clock ?? `point ${Math.min(replay.fixes.length, Math.floor(pos / UNTIMED_STEP_MS) + 1)} of ${replay.fixes.length}`}
              </div>
              <div className="text-[10px] text-gray-500">{formatElapsed(pos)} / {formatElapsed(duration)}</div>
            </div>
            <div className="shrink-0 text-right font-mono leading-tight" data-testid="replay-heard">
              <div className="text-[11px] text-white">{heard} / {replay.bssids.length}</div>
              <div className="text-[9px] font-tactical tracking-widest text-gray-500">APS HEARD</div>
            </div>
            {videoOk && (
              <select
                aria-label="Video quality"
                value={quality}
                disabled={recording !== null}
                onChange={e => { if (isVideoQuality(e.target.value)) setVideoQuality(e.target.value); }}
                title="How sharp SAVE VIDEO records, and so how big the file is"
                className="shrink-0 bg-space-950/70 border border-space-500/30 rounded px-1 py-1 text-[10px] font-mono text-gray-300 hover:text-white cursor-pointer"
              >
                {(Object.keys(VIDEO_QUALITIES) as VideoQuality[]).map(q => (
                  <option key={q} value={q} className="bg-space-900">{VIDEO_QUALITIES[q].label}</option>
                ))}
              </select>
            )}
            {videoOk && (recording === null ? (
              <button
                type="button"
                onClick={saveVideo}
                title={`Save the replay as a video, recorded at ${speed}×: about ${formatElapsed(videoLength)} long, up to about ${videoMaxMb} MB. Keep this window open while it records.`}
                className="shrink-0 px-2 py-1 text-[10px] font-tactical tracking-widest rounded border border-neon-500/40 text-neon-300 hover:bg-neon-500/20"
              >
                SAVE VIDEO
              </button>
            ) : (
              <button
                type="button"
                onClick={() => abortRef.current?.abort()}
                data-testid="replay-recording"
                title="Stop recording; nothing is saved"
                className="shrink-0 px-2 py-1 text-[10px] font-tactical tracking-widest rounded border border-risk-high/50 text-risk-high hover:bg-risk-high/15 tabular-nums"
              >
                ● REC {Math.round(recording * 100)}% · CANCEL
              </button>
            ))}
            <button
              type="button"
              onClick={onClose}
              aria-label="Close replay"
              className="shrink-0 w-7 h-7 rounded text-gray-400 hover:text-white hover:bg-space-700 flex items-center justify-center"
            >
              <svg width="12" height="12" viewBox="0 0 12 12" stroke="currentColor" strokeWidth="1.6"><path d="M2 2l8 8M10 2l-8 8" /></svg>
            </button>
          </div>
          {(frame?.inDropout || !replay.timed || replay.untimedAps > 0) && (
            <div className="mt-1.5 text-[10px] font-mono leading-snug text-amber-200/90" data-testid="replay-note">
              {frame?.inDropout && <span className="text-amber-300">GPS DROPOUT: no fix here; the marker holds at the last one. </span>}
              {!replay.timed
                ? 'This archive has no GPS times (the mission rows are gone, or it was imported), so the route plays one point a second at 1× and every access point is shown throughout.'
                : replay.untimedAps > 0
                  ? `${replay.untimedAps} access point${replay.untimedAps === 1 ? ' has' : 's have'} no first-heard time and ${replay.untimedAps === 1 ? 'is' : 'are'} shown throughout.`
                  : ''}
            </div>
          )}
          {recording !== null && (
            <div className="mt-1.5 text-[10px] font-mono text-gray-300">Recording at {speed}×: keep this window open and in front until it finishes.</div>
          )}
          {videoOk && recording === null && (
            <div className="mt-1.5 text-[10px] font-mono text-gray-500" data-testid="replay-video-quality">
              Video: {VIDEO_QUALITIES[quality].label}
              {planned ? `, ${planned.width}×${planned.height}` : ''} ({VIDEO_QUALITIES[quality].hint}),
              up to about {megabytesPerMinute(quality)} MB a minute.
            </div>
          )}
          {videoNote && recording === null && (
            <div className="mt-1.5 text-[10px] font-mono text-gray-300" data-testid="replay-video-note">{videoNote}</div>
          )}
          <div className="mt-1 text-[9px] font-mono text-gray-600">Positions are the final estimates, not what was known at each moment.</div>
        </>
      )}
    </div>
  );
}
