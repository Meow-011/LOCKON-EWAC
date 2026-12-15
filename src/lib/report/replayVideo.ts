/**
 * A survey replay saved as a video file.
 *
 * The replay is played once from start to end at the speed the operator chose
 * and recorded as it plays: the map's own canvas, with what MapLibre does not
 * draw into it painted on top -- the vehicle, the counted circles of unplaced
 * access points and the S/E dots are DOM markers floating over the canvas, and
 * a recording of the canvas alone would show none of them -- and a caption
 * saying what the video is, when, and how much had been heard.
 *
 * Recorded in real time with MediaRecorder rather than rendered frame by
 * frame. The replay does not move the camera, so the tiles are those already
 * on screen and nothing has to load mid-recording; real time keeps this free
 * of an encoder and a muxer to ship. It also means the window has to stay
 * open: a minimised window stops animation frames, and the recording with it.
 *
 * MP4 when this WebView can write it (H.264 plays everywhere a report goes),
 * WebM otherwise. A container whose recording failed here is not tried first
 * again in this session: SAVE VIDEO pressed again records the next one.
 */
import type { Map as MapLibreMap } from 'maplibre-gl';

export const VIDEO_FPS = 30;
/** Enough for satellite imagery at 1080p without visible blocking. */
const VIDEO_BITS_PER_SECOND = 8_000_000;
/** The last frame is held this long, so the video does not stop on a blink. */
const END_HOLD_MS = 1500;
/** How long to wait for a recorder that was stopped to hand over its last data. */
const STOP_WAIT_MS = 3000;

export interface VideoType { mimeType: string; ext: 'mp4' | 'webm' }

/**
 * H.264 Baseline levels and the frame size, in 16x16 macroblocks, each allows.
 * A level is a ceiling on the frame: Baseline 3.1, the usual `avc1.42E01F`,
 * stops at 1280x720, and the map's canvas in fullscreen on a 1080p screen, or
 * at 125 % scaling, is larger. An encoder given a frame over its level may
 * refuse it mid-recording, so the level is chosen for the frame.
 */
const H264_LEVELS: ReadonlyArray<readonly [hex: string, maxMacroblocks: number]> = [
  ['1F', 3_600], // 3.1
  ['20', 5_120], // 3.2
  ['28', 8_192], // 4.0
  ['32', 22_080], // 5.0
  ['33', 36_864], // 5.1
];

/** The H.264 codec string for a frame of this size: the lowest level that holds it. */
export function h264Codec(width: number, height: number): string {
  const blocks = Math.ceil(width / 16) * Math.ceil(height / 16);
  const level = H264_LEVELS.find(([, max]) => blocks <= max) ?? H264_LEVELS[H264_LEVELS.length - 1];
  return `avc1.42E0${level[0]}`;
}

function candidates(size?: { width: number; height: number }): VideoType[] {
  return [
    { mimeType: `video/mp4;codecs=${size ? h264Codec(size.width, size.height) : 'avc1.42E01F'}`, ext: 'mp4' },
    { mimeType: 'video/mp4', ext: 'mp4' },
    { mimeType: 'video/webm;codecs=vp9', ext: 'webm' },
    { mimeType: 'video/webm;codecs=vp8', ext: 'webm' },
    { mimeType: 'video/webm', ext: 'webm' },
  ];
}

/** Containers whose recording failed in this session, tried last from then on. */
const failedExts = new Set<VideoType['ext']>();

/** Forget the failures above; for tests. */
export function resetVideoFailures(): void { failedExts.clear(); }

/**
 * The first container this WebView can record, for a frame of `size` when
 * given, or null when it can record none. One that already failed here comes
 * after every other that is supported.
 */
export function pickVideoType(
  isSupported: (type: string) => boolean = t => typeof MediaRecorder !== 'undefined' && MediaRecorder.isTypeSupported(t),
  size?: { width: number; height: number },
): VideoType | null {
  const supported = candidates(size).filter(c => isSupported(c.mimeType));
  return supported.find(c => !failedExts.has(c.ext)) ?? supported[0] ?? null;
}

/** Whether a replay can be saved as video here at all. */
export function canRecordVideo(): boolean {
  return typeof MediaRecorder !== 'undefined'
    && typeof HTMLCanvasElement !== 'undefined'
    && typeof HTMLCanvasElement.prototype.captureStream === 'function'
    && pickVideoType() !== null;
}

/** What the caption says at one moment. */
export interface Caption {
  title: string;
  /** Wall-clock time of the moment, when the archive has times. */
  clock: string | null;
  elapsed: string;
  heard: string;
  speed: number;
}

/** Where the vehicle is and which way it points, for the frame being recorded. */
export interface VideoFrame extends Caption {
  at: readonly [number, number] | null;
  bearing: number;
}

/** The caption's lines, top to bottom. */
export function captionLines(c: Caption): string[] {
  return [
    c.title,
    [c.clock, c.elapsed].filter(Boolean).join('  ·  '),
    `${c.heard} APs heard  ·  ${c.speed}×`,
  ];
}

const even = (n: number) => Math.max(2, Math.floor(n / 2) * 2);

function roundRect(ctx: CanvasRenderingContext2D, x: number, y: number, w: number, h: number, r: number) {
  ctx.beginPath();
  ctx.moveTo(x + r, y);
  ctx.arcTo(x + w, y, x + w, y + h, r);
  ctx.arcTo(x + w, y + h, x, y + h, r);
  ctx.arcTo(x, y + h, x, y, r);
  ctx.arcTo(x, y, x + w, y, r);
  ctx.closePath();
}

/** One round element drawn as it looks; `alpha` is what its ancestors' opacity leaves. */
function drawRound(
  ctx: CanvasRenderingContext2D,
  el: HTMLElement,
  origin: { left: number; top: number },
  alpha: number,
  label: string,
): void {
  const cs = getComputedStyle(el);
  const opacity = alpha * Number.parseFloat(cs.opacity || '1');
  if (!(opacity > 0) || cs.display === 'none' || cs.visibility === 'hidden') return;
  const r = el.getBoundingClientRect();
  if (r.width <= 0) return;
  const x = r.left - origin.left + r.width / 2;
  const y = r.top - origin.top + r.height / 2;
  const radius = r.width / 2;
  const border = Number.parseFloat(cs.borderTopWidth || '0') || 0;
  ctx.save();
  ctx.globalAlpha = opacity;
  ctx.beginPath();
  ctx.arc(x, y, Math.max(0, radius - border / 2), 0, Math.PI * 2);
  if (cs.backgroundColor && cs.backgroundColor !== 'transparent') {
    ctx.fillStyle = cs.backgroundColor;
    ctx.fill();
  }
  if (border > 0) {
    ctx.lineWidth = border;
    ctx.strokeStyle = cs.borderTopColor || '#94a3b8';
    ctx.setLineDash(cs.borderTopStyle === 'dashed' ? [border * 2, border * 1.5] : []);
    ctx.stroke();
  }
  if (label) {
    ctx.setLineDash([]);
    ctx.fillStyle = cs.color || '#f8fafc';
    ctx.font = `${cs.fontWeight || 'bold'} ${cs.fontSize || '10px'} ${cs.fontFamily || 'sans-serif'}`;
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(label, x, y + 0.5);
  }
  ctx.restore();
}

/**
 * A SPREAD ring (`spreadGroupElement`): its spokes, then the dots heard so far
 * and the counted centre over them. Drawn as one circle, the ring's transparent
 * root came out as its count alone.
 */
function drawSpreadRing(
  ctx: CanvasRenderingContext2D,
  el: HTMLElement,
  origin: { left: number; top: number },
): void {
  const cs = getComputedStyle(el);
  const alpha = Number.parseFloat(cs.opacity || '1');
  if (!(alpha > 0) || cs.display === 'none' || cs.visibility === 'hidden') return;
  const svg = el.querySelector('svg');
  if (svg) {
    const box = svg.getBoundingClientRect();
    ctx.save();
    ctx.globalAlpha = alpha;
    for (const line of Array.from(svg.querySelectorAll('line'))) {
      const at = (name: string) => Number.parseFloat(line.getAttribute(name) ?? '0') || 0;
      ctx.beginPath();
      ctx.moveTo(box.left - origin.left + at('x1'), box.top - origin.top + at('y1'));
      ctx.lineTo(box.left - origin.left + at('x2'), box.top - origin.top + at('y2'));
      ctx.lineWidth = at('stroke-width') || 1;
      ctx.strokeStyle = line.getAttribute('stroke') ?? 'rgba(148,163,184,0.35)';
      ctx.stroke();
    }
    ctx.restore();
  }
  for (const dot of Array.from(el.querySelectorAll<HTMLElement>('[data-bssid]'))) drawRound(ctx, dot, origin, alpha, '');
  const count = el.querySelector<HTMLElement>('[data-part="count"]');
  if (count) drawRound(ctx, count, origin, alpha, (count.textContent ?? '').trim());
}

/**
 * The round DOM markers over the map -- the counted circles, the SPREAD rings
 * and the S/E dots -- drawn as they look: their size, fill, border, dash,
 * opacity and label, read from the computed style so this cannot drift from
 * the elements themselves.
 */
export function drawMarkerElements(
  ctx: CanvasRenderingContext2D,
  container: HTMLElement,
  origin: { left: number; top: number },
  skip: (el: HTMLElement) => boolean,
): void {
  for (const el of Array.from(container.querySelectorAll<HTMLElement>('.maplibregl-marker'))) {
    if (skip(el)) continue;
    if (el.querySelector('[data-part="count"]')) drawSpreadRing(ctx, el, origin);
    else drawRound(ctx, el, origin, 1, (el.textContent ?? '').trim());
  }
}

/** The replay's vehicle, as `vehicleElement` draws it: a ring and an arrow along `angle`. */
export function drawVehicle(ctx: CanvasRenderingContext2D, x: number, y: number, angle: number): void {
  ctx.save();
  ctx.translate(x, y);
  ctx.shadowColor = 'rgba(0,0,0,0.7)';
  ctx.shadowBlur = 4;
  ctx.shadowOffsetY = 2;
  ctx.beginPath();
  ctx.arc(0, 0, 11, 0, Math.PI * 2);
  ctx.fillStyle = 'rgba(2,6,23,0.85)';
  ctx.fill();
  ctx.shadowColor = 'transparent';
  ctx.lineWidth = 2;
  ctx.strokeStyle = '#38bdf8';
  ctx.stroke();
  ctx.rotate((angle * Math.PI) / 180);
  ctx.beginPath();
  ctx.moveTo(0, -8);
  ctx.lineTo(5.5, 5);
  ctx.lineTo(0, 2);
  ctx.lineTo(-5.5, 5);
  ctx.closePath();
  ctx.fillStyle = '#7dd3fc';
  ctx.fill();
  ctx.restore();
}

/** The caption, bottom left, and a line saying what the marks are. */
export function drawCaption(ctx: CanvasRenderingContext2D, width: number, height: number, c: Caption): void {
  const lines = captionLines(c);
  const pad = 12;
  const lineH = [22, 18, 18];
  const fonts = ['600 17px Rajdhani, Inter, sans-serif', '14px "JetBrains Mono", monospace', '14px "JetBrains Mono", monospace'];
  ctx.save();
  let w = 0;
  lines.forEach((l, i) => { ctx.font = fonts[i]; w = Math.max(w, ctx.measureText(l).width); });
  const boxW = w + pad * 2;
  const boxH = lineH.reduce((a, b) => a + b, 0) + pad * 1.5;
  const x = 16;
  const y = height - boxH - 30;
  roundRect(ctx, x, y, boxW, boxH, 8);
  ctx.fillStyle = 'rgba(2,6,23,0.82)';
  ctx.fill();
  ctx.lineWidth = 1;
  ctx.strokeStyle = 'rgba(56,189,248,0.45)';
  ctx.stroke();
  ctx.textAlign = 'left';
  ctx.textBaseline = 'top';
  let ty = y + pad * 0.75;
  lines.forEach((l, i) => {
    ctx.font = fonts[i];
    ctx.fillStyle = i === 0 ? '#f8fafc' : '#cbd5e1';
    ctx.fillText(l, x + pad, ty);
    ty += lineH[i];
  });
  ctx.font = '12px Inter, sans-serif';
  ctx.fillStyle = 'rgba(203,213,225,0.85)';
  ctx.textBaseline = 'bottom';
  ctx.fillText('LOCKON EWAC replay · positions are the final estimates, not what was known at each moment', 16, height - 10);
  void width;
  ctx.restore();
}

export class RecordingCancelled extends Error {
  constructor() { super('Recording cancelled.'); this.name = 'RecordingCancelled'; }
}

/**
 * Play the replay once at `speed` and record it. `seek(t)` moves the replay to
 * `t` ms from its start (drawing it on the map) and says what to caption.
 */
export async function recordReplay(opts: {
  map: MapLibreMap;
  durationMs: number;
  speed: number;
  seek: (t: number) => VideoFrame;
  onProgress?: (fraction: number) => void;
  signal?: AbortSignal;
}): Promise<{ blob: Blob; type: VideoType }> {
  const { map, durationMs, speed, seek, onProgress, signal } = opts;
  const source = map.getCanvas();
  const container = map.getContainer();
  const width = even(source.width);
  const height = even(source.height);
  const scale = source.clientWidth > 0 ? source.width / source.clientWidth : 1;

  const type = pickVideoType(undefined, { width, height });
  if (!type) throw new Error('This computer cannot record video here (no MediaRecorder format available).');

  const out = document.createElement('canvas');
  out.width = width;
  out.height = height;
  const ctx = out.getContext('2d');
  if (!ctx) throw new Error('Could not draw the video frames (no 2D canvas).');

  let current = seek(0);
  /*
    In MapLibre's `render` event, while the frame it just drew is still in the
    WebGL buffer: read any later and it may already have been cleared.
  */
  const compose = () => {
    ctx.clearRect(0, 0, width, height);
    ctx.drawImage(source, 0, 0, width, height);
    ctx.save();
    ctx.scale(width / (source.clientWidth || width), height / (source.clientHeight || height));
    const origin = source.getBoundingClientRect();
    drawMarkerElements(ctx, container, origin, el => el.dataset.testid === 'replay-vehicle'
      || !!el.querySelector('[data-testid="replay-vehicle"]'));
    if (current.at) {
      const p = map.project([current.at[0], current.at[1]]);
      drawVehicle(ctx, p.x, p.y, current.bearing - map.getBearing());
    }
    drawCaption(ctx, source.clientWidth || width / scale, source.clientHeight || height / scale, current);
    ctx.restore();
  };

  /*
    Everything from the stream on is undone in `finally`, whichever step
    throws: a recorder that could not be made or started left `compose` drawing
    on every render of this map, and the capture track running, for good.
  */
  const chunks: Blob[] = [];
  let stream: MediaStream | null = null;
  let recorder: MediaRecorder | null = null;
  let stopped: Promise<void> = Promise.resolve();
  try {
    stream = out.captureStream(VIDEO_FPS);
    const rec = new MediaRecorder(stream, { mimeType: type.mimeType, videoBitsPerSecond: VIDEO_BITS_PER_SECOND });
    recorder = rec;
    rec.ondataavailable = e => { if (e.data && e.data.size > 0) chunks.push(e.data); };
    stopped = new Promise<void>(resolve => { rec.onstop = () => resolve(); });
    map.on('render', compose);
    map.triggerRepaint();

    /*
      An encoder that fails mid-recording says so with `error` and stops; the
      replay used to play on to its end and the empty or cut file was saved
      as though it had worked.
    */
    await new Promise<void>((resolve, reject) => {
      let over = false;
      const end = (err?: Error) => {
        if (over) return;
        over = true;
        if (err) reject(err); else resolve();
      };
      rec.onerror = (e: Event) => end(new RecordingFailed(type, describeError(e)));
      rec.start(1000);
      const startedAt = performance.now();
      let endedAt: number | null = null;
      const tick = () => {
        if (over) return;
        if (signal?.aborted) { end(new RecordingCancelled()); return; }
        if (rec.state === 'inactive') { end(new RecordingFailed(type, 'the recorder stopped by itself')); return; }
        const now = performance.now();
        const t = Math.min(durationMs, (now - startedAt) * speed);
        current = seek(t);
        map.triggerRepaint();
        onProgress?.(durationMs > 0 ? t / durationMs : 1);
        if (t >= durationMs) {
          endedAt ??= now;
          if (now - endedAt >= END_HOLD_MS) { end(); return; }
        }
        requestAnimationFrame(tick);
      };
      requestAnimationFrame(tick);
    });
  } catch (err) {
    if (err instanceof RecordingCancelled || err instanceof RecordingFailed) throw err;
    throw new RecordingFailed(type, err instanceof Error ? err.message : String(err));
  } finally {
    map.off('render', compose);
    // Waited on only when stopped here: a recorder that never started, or that
    // an error already stopped, may never say `stop` again.
    if (recorder && recorder.state !== 'inactive') {
      recorder.stop();
      await Promise.race([stopped, new Promise<void>(r => setTimeout(r, STOP_WAIT_MS))]);
    }
    stream?.getTracks().forEach(t => t.stop());
  }
  const blob = new Blob(chunks, { type: type.mimeType.split(';')[0] });
  if (blob.size === 0) throw new RecordingFailed(type, 'the recording came out empty');
  return { blob, type };
}

function describeError(e: Event): string {
  const err = (e as Event & { error?: unknown }).error;
  if (err instanceof Error && err.message) return err.message;
  if (err && typeof err === 'object' && 'name' in err) return String((err as { name: unknown }).name);
  return 'the encoder stopped';
}

/**
 * A recording that did not produce a video. The container is remembered as
 * failed, so the next try records the next one, and the message says which.
 */
export class RecordingFailed extends Error {
  constructor(type: VideoType, why: string) {
    failedExts.add(type.ext);
    const next = pickVideoType();
    const again = next && next.ext !== type.ext
      ? ` Press SAVE VIDEO again to record it as ${next.ext.toUpperCase()}.`
      : '';
    super(`The ${type.ext.toUpperCase()} recording failed (${why}); nothing was saved.${again}`);
    this.name = 'RecordingFailed';
  }
}
