/**
 * A MapLibre that records what it was told, and draws nothing.
 *
 * Why this is allowed here.
 *
 * `vitest.config.ts` states the rule: the only things a component test may stand
 * in for are the ones a browser cannot provide. WebGL is one of them — jsdom has
 * no canvas context and no layout engine, so the real MapLibre throws on
 * construction and every page that holds a map was untestable for that reason
 * alone. The risk rule set, the archive readers and the palettes stay real.
 *
 * What this is, and what it deliberately is not.
 *
 * It **records calls**. It does not simulate behaviour: no tiles, no projection,
 * no layer ordering semantics, no hit testing. A stub that pretends to render
 * gives confidence in the stub rather than in the application, and this project
 * has already been bitten once by a check that passed because its subject had
 * disappeared.
 *
 * So the tests built on it assert *what the component told the map to draw* —
 * which sources were filled with which features, which popup was given which
 * HTML, which style was swapped in when the network failed. Whether the result
 * appears correctly on a screen is not knowable here and is not claimed; see the
 * engineering log's gaps section.
 *
 * Handlers registered through `on` are kept so a test can fire `error`, `load`,
 * `styledata` and `idle` by hand. That is the whole point for the basemap
 * fallback: it is a state machine driven by events that never arrive in jsdom.
 */

type Handler = (e?: any) => void;

/*
  The real `Map`, captured before this module exports one of its own.

  `export const Map = FakeMap` shadows the global inside this file, so a plain
  `new Map()` in the recorder below constructed a FakeMap, which constructed a
  FakeMap, until the stack ran out. It took a stack trace to see, because the
  error points at the field initialiser rather than at the name.
*/
const NativeMap = globalThis.Map;

/** Everything one map instance was asked to do, for assertions. */
export interface MapRecord {
  styles: any[];
  sources: InstanceType<typeof NativeMap>;
  layers: { id: string; def: any; beforeId?: string }[];
  data: InstanceType<typeof NativeMap>;
  filters: { id: string; filter: any }[];
  paint: { id: string; prop: string; value: any }[];
  layout: { id: string; prop: string; value: any }[];
  terrain: any[];
  eased: any[];
  flown: any[];
  fitted: any[];
  removed: boolean;
  /** How many `updateData` diffs were applied, across sources. */
  diffs?: number;
  /** Images registered with `addImage`, by name, with the options they were given. */
  images: InstanceType<typeof NativeMap>;
  /** How each zoom gesture is set now: off, at the pointer, or around the centre. */
  zoom: { scroll: ZoomMode; touch: ZoomMode; dblclick: boolean };
}

export type ZoomMode = 'off' | 'pointer' | 'center';

/*
  The zoom handlers, as far as `enable` and `disable` go.

  One behaviour of the real thing is modelled rather than recorded, because a
  test that passed without it would be passing against a MapLibre that does not
  exist: `ScrollZoomHandler.enable` returns at once when the handler is already
  enabled (maplibre-gl 6.21, `if (this.isEnabled()) return;`), so asking an
  enabled scroll zoom to work around the centre changes nothing. The pinch
  handler sets its option on every call, and the double-click one has none.
*/
function zoomHandler(get: () => ZoomMode, set: (m: ZoomMode) => void, returnsIfEnabled: boolean) {
  return {
    enable(o?: any) {
      if (returnsIfEnabled && get() !== 'off') return;
      set(o && o.around === 'center' ? 'center' : 'pointer');
    },
    disable() { set('off'); },
    isEnabled() { return get() !== 'off'; },
  };
}

export class FakeMap {
  readonly record: MapRecord = {
    styles: [], sources: new NativeMap(), layers: [], data: new NativeMap(),
    filters: [], paint: [], layout: [], terrain: [],
    eased: [], flown: [], fitted: [], removed: false, images: new NativeMap(),
    // MapLibre's defaults: every gesture on, zooming at the pointer.
    zoom: { scroll: 'pointer', touch: 'pointer', dblclick: true },
  };
  readonly scrollZoom = zoomHandler(() => this.record.zoom.scroll, m => { this.record.zoom.scroll = m; }, true);
  readonly touchZoomRotate = zoomHandler(() => this.record.zoom.touch, m => { this.record.zoom.touch = m; }, false);
  readonly doubleClickZoom = {
    enable: () => { this.record.zoom.dblclick = true; },
    disable: () => { this.record.zoom.dblclick = false; },
    isEnabled: () => this.record.zoom.dblclick,
  };
  private handlers = new NativeMap<string, Handler[]>();
  private styleLoaded = true;
  private canvas = {
    style: {} as Record<string, string>,
    // Enough of a canvas for the replay's video recorder to size its frames.
    width: 800, height: 600, clientWidth: 800, clientHeight: 600,
    getBoundingClientRect: () => ({ left: 0, top: 0, width: 800, height: 600 }),
    // And for the report figure's capture: an image long enough to pass its
    // blank check. What it shows is not knowable here; which basemap it was
    // drawn on is, from `record.styles`.
    toDataURL: () => `data:image/jpeg;base64,${'A'.repeat(8000)}`,
  };
  private container = typeof document !== 'undefined' ? document.createElement('div') : null;

  constructor(opts: any) {
    this.record.styles.push(opts?.style);
    instances.push(this);
  }

  /** Fire an event the way MapLibre would. The reason this stub exists. */
  emit(event: string, payload?: any) {
    for (const h of [...(this.handlers.get(event) ?? [])]) h(payload);
  }

  on(event: string, a?: any, b?: any) {
    // `on(event, layerId, handler)` and `on(event, handler)` both occur. The
    // layer-scoped form is keyed by layer so a test can hover one specific mark.
    const [key, handler] = typeof a === 'string' ? [`${event}:${a}`, b] : [event, a];
    if (!this.handlers.has(key)) this.handlers.set(key, []);
    this.handlers.get(key)!.push(handler);
    return this;
  }
  once(event: string, handler: Handler) { return this.on(event, handler); }
  off(event: string, a?: any, b?: any) {
    const [key, handler] = typeof a === 'string' ? [`${event}:${a}`, b] : [event, a];
    this.handlers.set(key, (this.handlers.get(key) ?? []).filter(h => h !== handler));
    return this;
  }
  getContainer() { return this.container; }
  /** No projection: a fixed point, enough for what draws over the map. */
  /*
    A flat projection, a million pixels a degree: far enough apart that two
    30 m cells never land within a merge distance, and close enough that a
    test can put two groups a few pixels apart on purpose.
  */
  project(lngLat: any) {
    const lng = Number(Array.isArray(lngLat) ? lngLat[0] : lngLat?.lng);
    const lat = Number(Array.isArray(lngLat) ? lngLat[1] : lngLat?.lat);
    return Number.isFinite(lng) && Number.isFinite(lat) ? { x: lng * 1e6, y: -lat * 1e6 } : { x: 400, y: 300 };
  }
  getBearing() { return 0; }
  /** A repaint is a `render` event, as MapLibre fires one after drawing. */
  triggerRepaint() { this.emit('render'); }

  controls: any[] = [];
  addControl(control: any) { this.controls.push(control); return this; }
  getCanvas() { return this.canvas; }
  /*
    The pixel ratio, as MapLibre keeps it: an override or the screen's (1 in
    jsdom), and a canvas resized to it. `pixelRatios` is every one set, so a
    test can see the recorder raise it and put it back.
  */
  _overridePixelRatio: number | null = null;
  pixelRatios: Array<number | null> = [];
  getPixelRatio() { return this._overridePixelRatio ?? 1; }
  setPixelRatio(ratio: number | null) {
    this._overridePixelRatio = ratio;
    this.pixelRatios.push(ratio);
    this.canvas.width = Math.round(this.canvas.clientWidth * this.getPixelRatio());
    this.canvas.height = Math.round(this.canvas.clientHeight * this.getPixelRatio());
    this.emit('resize');
  }
  /*
    The layers the application added, as a style lists them. 3D terrain walks
    this list to hide the basemap's labels, and it must not hide the marks.
  */
  getStyle() { return { layers: this.record.layers.map(l => l.def) }; }
  isStyleLoaded() { return this.styleLoaded; }

  setStyle(style: any) {
    this.record.styles.push(style);
    /*
      A real style swap drops every source and layer the application owns, which
      is the fact both maps are written around — they re-register on `styledata`.
      Modelled because a stub that kept them would make the re-registration look
      unnecessary.
    */
    this.record.sources.clear();
    this.record.layers.length = 0;
    // Images added at run time go with the style too.
    this.record.images.clear();
    return this;
  }

  addImage(id: string, image: any, options?: any) {
    if (this.record.images.has(id)) throw new Error(`An image named "${id}" already exists.`);
    this.record.images.set(id, { image, options });
    return this;
  }
  hasImage(id: string) { return this.record.images.has(id); }

  addSource(id: string, def: any) {
    this.record.sources.set(id, def);
    return this;
  }
  /*
    One object per source, as MapLibre returns: the live map keeps a ledger per
    source keyed on its identity, and a fresh object per call would send every
    batch down the full-replacement path and leave the diff path untested.
  */
  private sourceHandles = new NativeMap<string, any>();
  getSource(id: string) {
    if (!this.record.sources.has(id)) return undefined;
    let handle = this.sourceHandles.get(id);
    if (!handle) {
      handle = {
        setData: (d: any) => { this.record.data.set(id, d); return Promise.resolve(); },
        /*
          Applied the way MapLibre's worker applies it -- removes, then adds that
          replace a feature with the same id -- so a test reading the recorded
          data sees the state the map would draw, whichever path produced it.
        */
        updateData: (diff: any) => {
          const current = this.record.data.get(id)?.features ?? [];
          const gone = new Set([...(diff.remove ?? []), ...(diff.add ?? []).map((f: any) => f.id)]);
          const features = diff.removeAll ? [] : current.filter((f: any) => !gone.has(f.id));
          this.record.data.set(id, { type: 'FeatureCollection', features: [...features, ...(diff.add ?? [])] });
          this.record.diffs = (this.record.diffs ?? 0) + 1;
          return Promise.resolve();
        },
      };
      this.sourceHandles.set(id, handle);
    }
    return handle;
  }

  addLayer(def: any, beforeId?: string) {
    this.record.layers.push({ id: def.id, def, beforeId });
    return this;
  }
  getLayer(id: string) { return this.record.layers.find(l => l.id === id); }

  setFilter(id: string, filter: any) { this.record.filters.push({ id, filter }); return this; }
  /** Feature state, as the map would hold it: per source, per feature id. */
  featureState = new NativeMap<string, NativeMap<string | number, Record<string, unknown>>>();
  setFeatureState(f: { source: string; id: string | number }, state: Record<string, unknown>) {
    if (!this.featureState.has(f.source)) this.featureState.set(f.source, new NativeMap());
    const bySource = this.featureState.get(f.source)!;
    bySource.set(f.id, { ...(bySource.get(f.id) ?? {}), ...state });
    return this;
  }
  removeFeatureState(f: { source: string; id?: string | number }) {
    if (f.id === undefined) this.featureState.delete(f.source);
    else this.featureState.get(f.source)?.delete(f.id);
    return this;
  }
  setPaintProperty(id: string, prop: string, value: any) { this.record.paint.push({ id, prop, value }); return this; }
  setLayoutProperty(id: string, prop: string, value: any) { this.record.layout.push({ id, prop, value }); return this; }
  setTerrain(t: any) { this.record.terrain.push(t); return this; }

  easeTo(o: any) { this.record.eased.push(o); return this; }
  flyTo(o: any) { this.record.flown.push(o); return this; }
  fitBounds(b: any, o?: any) { this.record.fitted.push({ bounds: b, options: o }); return this; }
  getZoom() { return 14; }
  remove() { this.record.removed = true; }
}

/** Every popup this test rendered, newest last. */
export interface PopupRecord { html: string; lngLat: any; added: boolean }
export const popups: PopupRecord[] = [];

export class FakePopup {
  private rec: PopupRecord = { html: '', lngLat: null, added: false };
  constructor(_opts?: any) { popups.push(this.rec); }
  setLngLat(ll: any) { this.rec.lngLat = ll; return this; }
  setHTML(html: string) { this.rec.html = html; return this; }
  addTo() { this.rec.added = true; return this; }
  remove() { this.rec.added = false; return this; }
}

export interface MarkerRecord { element: HTMLElement | null; lngLat: any; rotation: number; added: boolean }
export const markers: MarkerRecord[] = [];

export class FakeMarker {
  private rec: MarkerRecord;
  constructor(opts?: any) {
    this.rec = { element: opts?.element ?? null, lngLat: null, rotation: 0, added: false };
    markers.push(this.rec);
  }
  setLngLat(ll: any) { this.rec.lngLat = ll; return this; }
  setRotation(r: number) { this.rec.rotation = r; return this; }
  addTo() { this.rec.added = true; return this; }
  getElement() { return this.rec.element ?? document.createElement('div'); }
  remove() { this.rec.added = false; return this; }
}

class FakeLngLatBounds {
  readonly points: any[] = [];
  extend(p: any) { this.points.push(p); return this; }
  /*
    `isEmpty` is modelled rather than left off, because the report map asks it
    before framing: an archive with nothing positioned must not be fitted to an
    empty box. Leaving it out made the component throw, which the first run of
    `reportMap.test.tsx` reported as nine failures with one cause.
  */
  isEmpty() { return this.points.length === 0; }
}

/** Map instances created since the last reset, oldest first. */
export const instances: FakeMap[] = [];

export function resetMapStub() {
  instances.length = 0;
  popups.length = 0;
  markers.length = 0;
  protocols.length = 0;
}

export const protocols: string[] = [];

const api = {
  Map: FakeMap,
  Popup: FakePopup,
  Marker: FakeMarker,
  LngLatBounds: FakeLngLatBounds,
  NavigationControl: class { },
  ScaleControl: class { },
  FullscreenControl: class { constructor(public options?: any) { } },
  addProtocol: (name: string) => { protocols.push(name); },
  removeProtocol: () => { },
};

export const Map = FakeMap;
export const Popup = FakePopup;
export const Marker = FakeMarker;
export const LngLatBounds = FakeLngLatBounds;
export const NavigationControl = api.NavigationControl;
export const ScaleControl = api.ScaleControl;
export const FullscreenControl = api.FullscreenControl;
export const addProtocol = api.addProtocol;
export const removeProtocol = api.removeProtocol;
export default api;
