/**
 * The interactive survey map on the Reports page.
 *
 * A move, not a merge: this is the component that was at the bottom of
 * `ReportsPage.tsx`, unchanged. The layers it shares with the live tactical map
 * went to `src/lib/map/surveyLayers.ts` in the phase before this one, and what is
 * left here is what makes this map the report's rather than the dashboard's --
 * framing the archive with `fitBounds`, flying to a selected access point, and
 * the uncertainty paint the OFF / HOVER / ALL ring control makes affordable (the
 * control itself is shared with the live map now). Since then also the replay, and focus on one access point, which
 * reads that access point's readings from the database when it starts.
 *
 * It is 620 lines, which is why it is a file. Inside `ReportsPage` it was the
 * last fifth of a page about exporting documents, and the two subjects had
 * nothing to say to each other.
 */
import { useEffect, useMemo, useRef, useState } from 'react';
import * as maplibregl from 'maplibre-gl';

import { MAP_DEFAULT_CENTER, MAP_STYLES, isRemoteMapStyle } from '../../lib/constants';
import { coordinatePair, finiteNumber } from '../../lib/numbers';
import { visibleText } from '../../lib/html';
import { apMark, isHighRiskSeverity, type ApMark } from '../../lib/apMarks';
import { apMirror, isMirrorAmbiguous, isUnresolved } from '../../lib/position';
import { ringNoteOf, uncertaintyCaveat, uncertaintyFeatures } from '../../lib/mapUncertainty';
import { apsOf, isWirelessReport, localMissionIdOf } from '../../lib/report/archive';
import {
  addApLayers,
  UNHEARD_STATE,
  addApSource,
  addFocusLayers,
  addHeatmapLayer,
  addTerrain,
  addTrackLayers,
  setTrackData,
  applyApFocus,
  FOCUS_FADE,
  isBssid,
  setFocusReadings,
  type FocusReading,
  isMarkerClick,
  mirrorMarkLayout,
  MIRROR_MARK_PAINT,
} from '../../lib/map/surveyLayers';
import { groupFocusState, groupFocusStyle, groupUnresolved, mergeNearbyGroups, spreadGroupElement, unresolvedGroupElement, type UnresolvedGroup } from '../../lib/map/unresolvedGroups';
import { getApReadings, getMissionPauses } from '../../lib/wardrivingDB';
import { readMissionTrack } from '../../lib/report/surveyTracks';
import { drawTrack, GAP_THRESHOLD_SECONDS, type TimedTrack } from '../../lib/track';
import { useEscapeToClose } from '../common/useEscapeToClose';
import { trackArrows, trackEndElement, trackEnds, vehicleElement } from '../../lib/map/trackDecor';
import type { ReplayFrame } from '../../lib/report/replay';
import { ReplayPanel, type ReplayScope } from './ReplayPanel';
import { formatDistance } from '../../lib/missionDebrief';
import { attachBasemapFallback, initialBasemap, prefetchOfflineBasemap, type BasemapFallback } from '../../lib/map/basemapFallback';
import { apPopupFacts, apPopupHtml, mirrorPopupHtml } from '../../lib/map/popups';
import { useEngineStore } from '../../stores/engineStore';
import type { Report as IntelReport } from '../../stores/reportStore';
import { MarkKey } from '../common/MarkKey';
import { CriteriaPanel } from '../common/CriteriaPanel';
import { MapChip } from '../common/MapChip';
import { ringsDrawn, UncertaintyRingControl, type RingMode } from '../common/UncertaintyRingControl';
import { criteriaTargetOfAp, type CriteriaTarget } from '../../lib/criteria';

/** A route shorter than this is a survey taken standing still. */
const STATIONARY_ROUTE_M = 50;

/**
 * The route an archive draws, without its database: its own path, with the
 * times and pauses written into it where it has them (every archive taken
 * after src/lib/track.ts). An archive without them is one segment, as before.
 */
function archivedTrack(report: IntelReport): TimedTrack {
  const raw = report.rawData ?? {};
  // On the globe, not merely finite: `setLngLat([0, 500])` on the route's end
  // marker throws, and it threw from an effect for an archive stored before
  // imports were checked.
  const coords: [number, number][] = Array.isArray(raw.pathCoords)
    ? raw.pathCoords.filter((c: any) => Array.isArray(c) && Math.abs(c[0]) <= 180 && Math.abs(c[1]) <= 90)
    : [];
  const times = Array.isArray(raw.pathTimes) && raw.pathTimes.length === coords.length ? raw.pathTimes : null;
  const pauses = Array.isArray(raw.pathPauses) ? raw.pathPauses : [];
  return { coords, times, pauses };
}

/**
 * The box round a set of positions, and a key that is equal when the box is:
 * the map frames again only when the key changes. Null with nothing to frame.
 */
function boxOf(points: readonly (readonly [number, number])[]): { key: string } | null {
  let w = Infinity, s = Infinity, e = -Infinity, n = -Infinity;
  for (const [lon, lat] of points) {
    w = Math.min(w, lon); e = Math.max(e, lon);
    s = Math.min(s, lat); n = Math.max(n, lat);
  }
  if (w === Infinity) return null;
  return { key: [w, s, e, n].map(v => v.toFixed(6)).join(',') };
}

/**
 * What the focus chip says about the readings of the focused access point.
 * `absent` is an archive whose mission is not in this computer's database --
 * imported, or deleted since -- which kept the estimates and not the readings.
 */
type FocusReadings =
  | { bssid: string; status: 'loading' | 'absent' | 'error' }
  | { bssid: string; status: 'ok'; points: FocusReading[] };

/**
 * `focusBssid` is the row the table last sent here. Clicking a dot focuses it
 * on the map alone; leaving focus, however it is left, calls `onClearFocus` so
 * the table's choice is cleared too and the same row can focus again.
 */
/**
 * The topmost mark under the pointer that is on show. In a replay the marks not
 * yet heard are hidden by feature state but still there to be hit, so a hover
 * or a click on an empty-looking spot found one of them.
 */
function shownMark(e: any): any | null {
  const features: any[] = Array.isArray(e?.features) ? e.features : [];
  return features.find(f => f?.state?.[UNHEARD_STATE] !== true) ?? null;
}

type MapFilter = 'ALL' | 'HIGH_RISK' | 'OPEN';

/** MAP FILTER: whether an access point is drawn. One rule for the dots, the unplaced groups and the replay's count. */
function passesFilter(filter: MapFilter, ap: any, highRisk: boolean): boolean {
  return filter === 'HIGH_RISK' ? highRisk
    : filter === 'OPEN' ? ap.encryption === 'OPEN'
    : true;
}

/**
 * The replay's scope under a filter other than ALL: the BSSIDs the map draws,
 * so the bar's count and the video's caption count what is on the map.
 */
function replayScopeOf(report: IntelReport, filter: MapFilter): ReplayScope | null {
  if (filter === 'ALL' || !isWirelessReport(report)) return null;
  const simulated = !!report.simulated;
  const bssids = new Set<string>();
  for (const ap of apsOf(report)) {
    if (typeof ap?.bssid !== 'string') continue;
    if (passesFilter(filter, ap, isHighRiskSeverity(apMark(ap, simulated).severity))) bssids.add(ap.bssid.toUpperCase());
  }
  return { label: filter === 'HIGH_RISK' ? 'RISK' : 'OPEN', bssids };
}

export function ReportMap({ report, focusBssid, onClearFocus }: {
  report: IntelReport;
  focusBssid: string | null;
  onClearFocus?: () => void;
}) {
  const mapContainer = useRef<HTMLDivElement>(null);
  /** The whole panel: what fullscreen enlarges, so the controls come along. */
  const panelRef = useRef<HTMLDivElement>(null);
  const mapRef = useRef<maplibregl.Map | null>(null);
  const popupRef = useRef<maplibregl.Popup | null>(null);
  const [mapFilter, setMapFilter] = useState<MapFilter>('ALL');
  const replayScope = useMemo(() => replayScopeOf(report, mapFilter), [report, mapFilter]);
  /**
   * How much of the position uncertainty to draw.
   *
   * Every ring was drawn at once, at 8% fill. That is fine for a dozen access
   * points and mathematically doomed for a hundred: overlapping alpha compounds,
   * so 100 rings over one block reach 1 - 0.92^100 = 99.97% opacity. The result
   * was a solid orange disc that hid the markers underneath and communicated
   * nothing about any individual estimate.
   *
   * The radius itself is not hidden by this control — it is in every popup, in
   * the tables and in the PDF. This decides only whether the ring is painted,
   * and defaults to the one access point the cursor is actually on. The live map
   * has the same control, from the same component.
   */
  const [ringMode, setRingMode] = useState<RingMode>('HOVER');
  const [hoveredBssid, setHoveredBssid] = useState<string | null>(null);
  /** What ALL leaves undrawn -- positions with no radius, or no second candidate. */
  const [ringCaveat, setRingCaveat] = useState<string | null>(null);

  /**
   * Bumped whenever the map's layers are (re)registered, so the data effects
   * re-run and push the access points and the GPS track back onto a style that
   * has just been rebuilt. Without it a fallback to the offline style produced a
   * map with no markers at all.
   */
  const [layersEpoch, setLayersEpoch] = useState(0);
  /**
   * True once the remote basemap failed and the offline style was substituted.
   * The panel says so, because an operator screenshotting an empty-looking map
   * for a report has to be able to tell "no networks here" from "no basemap".
   */
  const [basemapFault, setBasemapFault] = useState<string | null>(null);
  const basemapDegraded = basemapFault !== null;
  /** Whether the panel may say the online map comes back by itself: not while it waits for the connection to change. */
  const [basemapReturns, setBasemapReturns] = useState(true);
  const degradedRef = useRef(false);
  /**
   * How many markers on this map have a second, equally good candidate position.
   * The map says so on its face: a viewer who screenshots it must not be able to
   * read a two-answer position as one pin.
   */
  const [ambiguousOnMap, setAmbiguousOnMap] = useState(0);
  /** Unlocated access points drawn as counted groups, and of how many plotted. */
  const [unresolvedOnMap, setUnresolvedOnMap] = useState({ unresolved: 0, moving: 0, apart: 0, of: 0 });
  /** The CRITERIA panel: where it is open, or null. */
  const [criteria, setCriteria] = useState<CriteriaTarget | null>(null);
  /** The route's length as drawn, for the unlocated note. */
  const [routeM, setRouteM] = useState(0);
  /** The stretches with no position recorded, for the key. */
  const [bridges, setBridges] = useState({ count: 0, metres: 0 });
  /**
   * The mission's own timed track from `gps_logs`, when this computer holds it:
   * that is what tells a dropout or a pause from route for an archive written
   * before its path carried times. Null until read, or when it is not here.
   */
  const [timedTrack, setTimedTrack] = useState<{ reportId: string; track: TimedTrack } | null>(null);
  useEffect(() => {
    // Not for an imported archive: its mission is on another computer, and a
    // mission here with the same id would be drawn as its route.
    const missionId = localMissionIdOf(report);
    if (!missionId) { setTimedTrack(null); return; }
    let live = true;
    (async () => {
      try {
        const fixes = await readMissionTrack(missionId);
        if (!live || fixes.length < 2) return;
        const pauses = await getMissionPauses(missionId).catch(() => [] as number[]);
        if (!live) return;
        setTimedTrack({
          reportId: report.id,
          track: { coords: fixes.map(f => [f.lon, f.lat] as [number, number]), times: fixes.map(f => f.t), pauses },
        });
      } catch {
        // Not here (imported, or deleted since): the archive's own path is drawn.
      }
    })();
    return () => { live = false; };
  }, [report]);
  /** DOM markers: the unlocated groups and the two ends of the route. */
  const markersRef = useRef<maplibregl.Marker[]>([]);
  /** Each unlocated circle and its members, for the replay's running count. */
  const groupsRef = useRef<{ el: HTMLElement; count: HTMLElement; bssids: string[] }[]>([]);
  /*
    The unlocated groups as the 30 m cells make them, and their markers as
    drawn: merged by screen distance at the zoom of the moment, so they are
    drawn again on every zoom (`drawGroups`). SPREAD draws each as a ring of
    clickable dots instead, as the live map's does.
  */
  const rawGroupsRef = useRef<UnresolvedGroup[]>([]);
  const groupMarkersRef = useRef<maplibregl.Marker[]>([]);
  const [spread, setSpread] = useState(false);
  const spreadRef = useRef(spread);
  spreadRef.current = spread;
  const drawGroupsRef = useRef<() => void>(() => {});
  /** The replay: open or not, the frame on the map, the vehicle, the count last drawn. */
  const [replayOpen, setReplayOpen] = useState(false);
  const replayFrameRef = useRef<ReplayFrame | null>(null);
  const vehicleRef = useRef<maplibregl.Marker | null>(null);
  const heardSizeRef = useRef(-1);
  /** Each drawn mark's feature id, by upper-cased BSSID: what replay state is set on. */
  const markIdsRef = useRef<Map<string, number>>(new Map());
  /** The marks a replay has hidden as not yet heard, by upper-cased BSSID. */
  const unheardRef = useRef<Set<string>>(new Set());
  // Another archive is another route.
  useEffect(() => { setReplayOpen(false); }, [report.id]);

  /**
   * The access point in focus, or null. While one is: every other dot and
   * unlocated circle fades, the focused one is ringed and drawn larger, only its
   * uncertainty ring and its second candidate are drawn, and the places it was
   * heard from are points. See "The survey map: focus on one access point" in
   * the engineering log.
   */
  const [focused, setFocused] = useState<string | null>(focusBssid);
  const focusedRef = useRef<string | null>(focusBssid);
  focusedRef.current = focused;
  useEffect(() => { setFocused(focusBssid); }, [focusBssid]);
  const [readings, setReadings] = useState<FocusReadings | null>(null);
  const onClearFocusRef = useRef(onClearFocus);
  onClearFocusRef.current = onClearFocus;
  /** Leave focus, from Esc, the chip's X or a click on empty map. */
  const exitFocus = () => {
    if (focusedRef.current === null) return;
    focusedRef.current = null;
    setFocused(null);
    popupRef.current?.remove();
    onClearFocusRef.current?.();
  };
  const exitFocusRef = useRef(exitFocus);
  exitFocusRef.current = exitFocus;
  useEscapeToClose(focused !== null, exitFocus);
  // Another archive: a focus on an access point it does not hold is dropped.
  useEffect(() => {
    const f = focusedRef.current?.toUpperCase();
    if (f && !apsOf(report).some((a: any) => typeof a?.bssid === 'string' && a.bssid.toUpperCase() === f)) exitFocus();
    // exitFocus reads refs only.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [report]);
  /**
   * The click that last landed on a mark. A map-wide click handler sees every
   * click, marks included, and leaves focus only for one that did not hit any:
   * MapLibre hands the layer handlers and the map-wide one the same event, the
   * layer handlers first because they are registered first.
   */
  const markClickRef = useRef<unknown>(null);

  /*
    Where the camera is, and who put it there. See "The survey map stays where
    you put it" in the engineering log.

    The map frames an archive once: when its positions first reach the map,
    and again only if more of them arrive (the mission's timed track, read
    after the archive's own path) before the operator has touched the map.
    A drag, a zoom, a click or a row flown to from the table holds the camera
    where it is until another archive is opened. Nothing else moves it: not a
    focus, a hover, a filter, the readings arriving, a re-registered style or
    a re-render with an equal archive.

    It used to frame on every run of the data effect, and that effect re-runs
    on `layersEpoch`, which `styledata` bumps -- and MapLibre fires `styledata`
    after every paint, filter or layout change. Clicking a dot changes paint,
    so every click threw the view back to the whole survey.
  */
  const frameRef = useRef<{ reportId: string; key: string; held: boolean } | null>(null);
  const reportIdRef = useRef(report.id);
  reportIdRef.current = report.id;
  /** The table row last flown to, as `archive|bssid`: each row flies once. */
  const flownRef = useRef<string | null>(null);
  /** The operator has the camera: no framing until another archive. */
  const holdFrame = () => {
    const f = frameRef.current;
    if (f && f.reportId === reportIdRef.current) f.held = true;
    else frameRef.current = { reportId: reportIdRef.current, key: '', held: true };
  };
  const holdFrameRef = useRef(holdFrame);
  holdFrameRef.current = holdFrame;

  const mapStyle = useEngineStore(s => s.config.mapStyle) || 'DARK';
  const enable3DBuildings = useEngineStore(s => s.config.enable3DBuildings);
  const enableHeatmap = useEngineStore(s => s.config.enableHeatmap);

  useEffect(() => {
    if (!mapContainer.current) return;

    // Clean up previous map instance if re-initializing due to style change
    if (mapRef.current) {
      mapRef.current.remove();
      mapRef.current = null;
    }

    degradedRef.current = false;
    setBasemapFault(null);
    setBasemapReturns(true);
    // A new map starts at the default centre: it has framed nothing yet.
    frameRef.current = null;
    flownRef.current = null;

    // The same start and the same fallback as the dashboard map: see
    // basemapFallback.ts. This used to drop to the grid for good on any error,
    // one failed terrain tile included, and never used an installed archive.
    const addProtocol = (name: string, handler: any) => maplibregl.addProtocol(name, handler as any);
    prefetchOfflineBasemap(addProtocol);
    const online = typeof navigator === 'undefined' || navigator.onLine !== false;
    const startOffline = isRemoteMapStyle(mapStyle) && !online;
    const initial = initialBasemap(MAP_STYLES[mapStyle], startOffline);
    degradedRef.current = startOffline;
    setBasemapFault(initial.fault);

    const map = new maplibregl.Map({
      container: mapContainer.current,
      style: initial.style as any,
      center: MAP_DEFAULT_CENTER,
      zoom: 15,
      attributionControl: false,
      interactive: true,
      pitch: enable3DBuildings ? 60 : 0,
    });
    map.addControl(new maplibregl.NavigationControl({ showCompass: true }), 'top-right');
    /*
      The panel, not the map's own container. MapLibre enlarges the map's
      container by default, and REPLAY, the ring and filter switches, the
      position note and the replay bar are this panel's, beside it: in
      fullscreen every one of them was left behind.
    */
    map.addControl(new maplibregl.FullscreenControl({ container: panelRef.current ?? undefined }), 'top-right');
    map.addControl(new maplibregl.ScaleControl({ maxWidth: 200 }), 'bottom-left');

    popupRef.current = new maplibregl.Popup({
      closeButton: false,
      closeOnClick: false,
      offset: 10,
      className: 'tactical-popup pointer-events-none'
    });

    /**
     * Register every source and layer this panel owns.
     *
     * Idempotent, and called from both `load` and `styledata`. MapLibre does not
     * fire `load` when the style request fails, and every source and layer used
     * to be registered inside that one handler — so with no network the operator
     * got a blank panel with no access points and no GPS track, and no error.
     * On a report page that is worse than a broken map: an empty map exported as
     * evidence reads as "nothing was found here".
     */
    const registerLayers = () => {
      if (!map.getStyle()) return;
      if (map.getSource('gps-path') && map.getSource('aps-data')) {
        // Already registered against the current style.
        setLayersEpoch(e => e + 1);
        return;
      }

      addTrackLayers(map);
      // Which way the route went. See src/lib/map/trackDecor.ts.
      if (!map.getSource('gps-path-arrows')) map.addSource('gps-path-arrows', {
        type: 'geojson',
        data: { type: 'FeatureCollection', features: [] }
      });
      if (!map.getLayer('gps-path-arrows')) map.addLayer({
        id: 'gps-path-arrows',
        type: 'line',
        source: 'gps-path-arrows',
        layout: { 'line-join': 'round', 'line-cap': 'round' },
        // Secondary to the data: thin and faint, so a chevron is never read as
        // a mark. They were 2.5 px at 0.95 and read as long white Y shapes.
        paint: { 'line-color': '#e0f2fe', 'line-width': 1.5, 'line-opacity': 0.5 }
      });
      // The route driven so far, while the replay runs. See ReplayPanel.
      if (!map.getSource('replay-trail')) map.addSource('replay-trail', {
        type: 'geojson',
        data: { type: 'FeatureCollection', features: [] }
      });
      if (!map.getLayer('replay-trail')) map.addLayer({
        id: 'replay-trail',
        type: 'line',
        source: 'replay-trail',
        layout: { 'line-join': 'round', 'line-cap': 'round' },
        paint: { 'line-color': '#38bdf8', 'line-width': 4, 'line-opacity': 1 }
      });

      addApSource(map);

      // The uncertainty a marker cannot carry on its own. A dot is a claim of a
      // point; the ring is the radius that claim actually has. Added before the
      // marker layers so it always draws underneath them.
      if (!map.getSource('ap-uncertainty')) map.addSource('ap-uncertainty', {
        type: 'geojson',
        data: { type: 'FeatureCollection', features: [] }
      });
      if (!map.getLayer('ap-uncertainty-fill')) map.addLayer({
        id: 'ap-uncertainty-fill',
        type: 'fill',
        source: 'ap-uncertainty',
        paint: {
          'fill-color': ['case', ['==', ['get', 'ambiguous'], true], '#f59e0b', '#38bdf8'],
          'fill-opacity': 0.08
        }
      });
      if (!map.getLayer('ap-uncertainty-outline')) map.addLayer({
        id: 'ap-uncertainty-outline',
        type: 'line',
        source: 'ap-uncertainty',
        paint: {
          'line-color': ['case', ['==', ['get', 'ambiguous'], true], '#f59e0b', '#38bdf8'],
          'line-width': 1,
          'line-opacity': 0.55,
          'line-dasharray': [2, 2]
        }
      });

      addApLayers(map, { heatmap: enableHeatmap });
      // Where the focused access point was heard from, under the dots.
      addFocusLayers(map, 'aps-low-risk');

      if (!map.getSource('ap-mirror')) map.addSource('ap-mirror', {
        type: 'geojson',
        data: { type: 'FeatureCollection', features: [] }
      });
      /*
        Both layers read one source that holds the joining lines and the candidate
        points together, so each has to say which it draws.

        Without the filter the circle layer below rendered a ring at every vertex
        of every line -- MapLibre draws a circle layer at each vertex, not only at
        Point features -- which put a 7px hollow candidate ring on top of the
        *primary* pin of every ambiguous access point. The primary then looked like
        a candidate too, in the figure whose whole job is to distinguish them.

        It is fixable in a line because the shared builder tags every feature with
        its `kind`; the inline version this replaced carried no such tag, which is
        why the defect had nowhere to be caught.

        Hidden until an access point is focused, and then drawn for that one
        only. Drawn for every ambiguous access point at once, a real survey put
        74 hollow circles and dashed lines on the map, a fifth kind of circle
        among dots, rings, unlocated groups and the route's ends.
      */
      if (!map.getLayer('ap-mirror-link')) map.addLayer({
        id: 'ap-mirror-link',
        type: 'line',
        source: 'ap-mirror',
        filter: ['==', ['get', 'kind'], 'link'],
        layout: { visibility: 'none' },
        paint: {
          'line-color': '#f59e0b',
          'line-width': 1.5,
          'line-opacity': 0.7,
          'line-dasharray': [3, 2]
        }
      });
      // The focused access point's own mark, hollow: its shape, its colour.
      if (!map.getLayer('ap-mirror-point')) map.addLayer({
        id: 'ap-mirror-point',
        type: 'symbol',
        source: 'ap-mirror',
        filter: ['==', ['get', 'kind'], 'mirror'],
        layout: mirrorMarkLayout(0.8) as any,
        paint: MIRROR_MARK_PAINT as any
      });

      // 3D terrain, skipped once the basemap has degraded: the terrain tiles are
      // remote too, so requesting them when the network is already known to be
      // unavailable only produces more failed requests.
      if (enable3DBuildings && !fallback.isActive()) addTerrain(map);

      if (enableHeatmap) addHeatmapLayer(map, 'ap-uncertainty-fill');

      const handleMouseEnter = (e: any) => {
        // A mark a replay hides as not yet heard is still under the pointer.
        const feature = shownMark(e);
        if (!feature || !popupRef.current) return;
        map.getCanvas().style.cursor = 'crosshair';

        const props = feature.properties;
        // Drives the uncertainty ring in HOVER mode.
        setHoveredBssid(typeof props.bssid === 'string' ? props.bssid : null);
        const coords = feature.geometry.coordinates.slice();

        while (Math.abs(e.lngLat.lng - coords[0]) > 180) {
          coords[0] += e.lngLat.lng > coords[0] ? 360 : -360;
        }

        popupRef.current.setLngLat(coords as [number, number]).setHTML(apPopupHtml(props)).addTo(map);
      };

      const handleMouseLeave = () => {
        map.getCanvas().style.cursor = '';
        if (popupRef.current) popupRef.current.remove();
        setHoveredBssid(null);
      };

      /** The mirror pin explains itself, or it is just an unexplained circle. */
      const handleMirrorEnter = (e: any) => {
        map.getCanvas().style.cursor = 'crosshair';
        if (!e.features || e.features.length === 0 || !popupRef.current) return;
        const props = e.features[0].properties;
        const coords = e.features[0].geometry.coordinates.slice();
        popupRef.current.setLngLat(coords as [number, number]).setHTML(mirrorPopupHtml(props)).addTo(map);
      };

      /** A click on a dot focuses it; on the focused one's second candidate, keeps focus. */
      const handleDotClick = (e: any) => {
        const feature = shownMark(e);
        if (!feature) return;
        markClickRef.current = e?.originalEvent ?? e;
        const bssid = feature.properties?.bssid;
        if (typeof bssid === 'string' && bssid) setFocused(bssid);
      };
      const handleMarkClick = (e: any) => { markClickRef.current = e?.originalEvent ?? e; };
      const handleMapClick = (e: any) => {
        // Any click on the map, a mark's included: the operator is reading it.
        holdFrameRef.current();
        if ((e?.originalEvent ?? e) === markClickRef.current) return;
        if (isMarkerClick(e)) return;
        exitFocusRef.current();
      };

      if (!hoverBound) {
        map.on('mouseenter', 'aps-low-risk', handleMouseEnter);
        map.on('mouseleave', 'aps-low-risk', handleMouseLeave);
        map.on('mouseenter', 'aps-high-risk', handleMouseEnter);
        map.on('mouseleave', 'aps-high-risk', handleMouseLeave);
        map.on('mouseenter', 'ap-mirror-point', handleMirrorEnter);
        map.on('mouseleave', 'ap-mirror-point', handleMouseLeave);
        // The layer handlers before the map-wide one: see `markClickRef`.
        map.on('click', 'aps-low-risk', handleDotClick);
        map.on('click', 'aps-high-risk', handleDotClick);
        map.on('click', 'ap-mirror-point', handleMarkClick);
        map.on('click', handleMapClick);
        hoverBound = true;
      }

      fallback.layersRegistered();
      // Tell the data effects to push the report back onto the new style.
      setLayersEpoch(e => e + 1);
    };

    let hoverBound = false;

    // A drag, a wheel, a pinch or a zoom button: MapLibre passes the input
    // event. Its own moves -- fitBounds, flyTo, a resize -- carry none.
    map.on('movestart', (e: any) => { if (e?.originalEvent) holdFrameRef.current(); });
    // The circles are merged by how close they are on screen, which a zoom changes.
    map.on('zoomend', () => drawGroupsRef.current());

    map.on('load', registerLayers);
    // `styledata` covers every later style swap, including the offline fallback
    // below. Registration is idempotent, so running twice is harmless.
    map.on('styledata', registerLayers);

    const fallback: BasemapFallback = attachBasemapFallback(map, {
      styleName: mapStyle,
      remoteStyle: isRemoteMapStyle(mapStyle) ? MAP_STYLES[mapStyle] : null,
      startOffline,
      sentinelSource: 'aps-data',
      onFault: message => {
        // A patchy basemap under intact layers is reported in the console, not
        // on the panel: the banner below is for a basemap that is not there.
        const replaced = fallback.isActive();
        degradedRef.current = replaced;
        setBasemapFault(replaced ? message : null);
        setBasemapReturns(fallback.returnsByItself());
      },
      addProtocol,
      tag: 'ReportMap',
    });

    mapRef.current = map;

    return () => {
      for (const m of markersRef.current) m.remove();
      markersRef.current = [];
      for (const m of groupMarkersRef.current) m.remove();
      groupMarkersRef.current = [];
      vehicleRef.current?.remove();
      vehicleRef.current = null;
      fallback.dispose();
      if (mapRef.current) {
        mapRef.current.remove();
        mapRef.current = null;
      }
    };
  }, [mapStyle, enable3DBuildings, enableHeatmap]);

  const updateMapData = () => {
    if (!mapRef.current || !report.rawData) return;
    const map = mapRef.current;
    // `loaded()` is false while a style is still settling, and was the second
    // reason a rebuilt map came back empty. The sources are what matter here.
    if (!map.getSource('aps-data') || !map.getSource('gps-path')) return;

    /*
      Every position the archive holds, whatever the filter: the frame is the
      archive's, so narrowing to RISK or OPEN changes what is drawn and leaves
      the camera alone. An unlocated access point sits on the receiver, so its
      own pair covers the counted circle it is drawn in.
    */
    const frame: [number, number][] = [];
    const features: any[] = [];
    /*
      What survived the filter, for the shared overlay builder.

      The rings, the mirror candidates and the line joining each pair used to be
      assembled here, inline, in a local array that happened to be called
      `uncertaintyFeatures` -- while `src/lib/mapUncertainty.ts` held a second
      implementation of the same overlay for the live map, with different layer
      ids, different paint and a different answer to the overlapping-rings
      problem. Two maps, one subject, no shared code: the exact failure the live
      one's own header says it exists to prevent.

      One builder now. This map asks for no radius limit; the live map, which has
      the same OFF / HOVER / ALL control but is read at survey density while
      driving, keeps `RING_LIMIT_M`.
    */
    const plotted: any[] = [];
    /** Each plotted radio's mark, for its second candidate's hollow copy. */
    const marks = new Map<string, ApMark>();
    // One filter for the dots and the unlocated groups, so the two cannot keep
    // different sets.
    const passes = (ap: any, highRisk: boolean) => passesFilter(mapFilter, ap, highRisk);

    const markIds = new Map<string, number>();
    if (isWirelessReport(report)) {
      apsOf(report).forEach((ap: any, index: number) => {
        // `coordinatePair` rather than a truthiness test followed by `isNaN`:
        // the pair it rejects is exactly the pair the rest of the project
        // rejects, and longitude 0 is a place rather than an absent column.
        const pair = coordinatePair(ap.latitude, ap.longitude);
        if (pair) {
          const lat = pair.lat;
          const lon = pair.lon;
          frame.push([lon, lat]);
          // The second candidate is as much the answer as the first one is.
          const mirror = apMirror(ap);
          if (mirror) frame.push([mirror.lon, mirror.lat]);

          // Grouped below instead. Every unlocated estimate sits on the
          // receiver, so plotting them one by one stacked a whole stationary
          // survey into one pile that still read as N separate places.
          if (isUnresolved(ap)) return;

          // Risk on this map comes from the same rule set as the tables and the
          // PDF, so a marker's colour and its row's severity cannot disagree.
          // The same call the live map makes: one assessment gives the colour,
          // the shape and the RISK split. See src/lib/apMarks.ts.
          const mark = apMark(ap, !!report.simulated);
          const severity = mark.severity;
          const isHighRisk = isHighRiskSeverity(severity);

          if (passes(ap, isHighRisk)) {
            const ambiguous = isMirrorAmbiguous(ap);
            plotted.push(ap);
            marks.set(ap.bssid, mark);

            // A numeric id, its place in the archive, for the replay's feature state.
            markIds.set(String(ap.bssid).toUpperCase(), index);
            features.push({
              type: 'Feature',
              id: index,
              properties: {
                bssid: ap.bssid,
                ssid: ap.ssid,
                rssi: ap.rssi,
                // Whether there is a reading at all, for the heatmap's filter.
                // `rssi` is nullable and the weight expression cannot say so.
                hasReading: finiteNumber(ap.rssi) !== null,
                // The popup's facts, under the names src/lib/map/popups.ts reads.
                ...apPopupFacts(ap, !!report.simulated, severity),
                // The mark's colour and shape; `severity` came with the facts.
                shape: mark.shape,
                ambiguous,
              },
              geometry: {
                type: 'Point',
                coordinates: [lon, lat]
              }
            });
          }
        }
      });
    }

    const apsSource = map.getSource('aps-data') as maplibregl.GeoJSONSource;
    if (apsSource) {
      apsSource.setData({
        type: 'FeatureCollection',
        features
      });
    }
    // The ids are this archive's; state left from another one would land on
    // whatever mark now has the same number. A replay re-applies its own below.
    map.removeFeatureState({ source: 'aps-data' });
    unheardRef.current = new Set();
    markIdsRef.current = markIds;

    /*
      One builder, two sources.

      `ringLimitM: Infinity` because this map answers the overlap problem with the
      OFF / HOVER / ALL control beside it rather than by leaving the widest radii
      out. The live map has the same control and keeps the limit as well, for
      its ALL.
    */
    const overlay = uncertaintyFeatures(plotted, { ringLimitM: Infinity, markOf: ap => marks.get(ap.bssid) });

    const uncertaintySource = map.getSource('ap-uncertainty') as maplibregl.GeoJSONSource | undefined;
    if (uncertaintySource) {
      uncertaintySource.setData({
        type: 'FeatureCollection',
        features: overlay.features.filter((f: any) => f.properties.kind === 'ring'),
      } as any);
    }

    const mirrorSource = map.getSource('ap-mirror') as maplibregl.GeoJSONSource | undefined;
    if (mirrorSource) {
      mirrorSource.setData({
        type: 'FeatureCollection',
        features: overlay.features.filter((f: any) => f.properties.kind !== 'ring'),
      } as any);
    }
    // The count of second candidates actually drawn, which is not the count of
    // access points flagged ambiguous -- a flag can arrive without coordinates.
    setAmbiguousOnMap(overlay.mirrorsDrawn);
    setRingCaveat(uncertaintyCaveat(overlay));

    /*
      The route, broken where nothing was recorded and steadied where the
      receiver crawled (src/lib/track.ts). The mission's timed track when this
      computer has it, the archive's own path otherwise.
    */
    const track = timedTrack && timedTrack.reportId === report.id ? timedTrack.track : archivedTrack(report);
    const route = track.coords;
    const drawn = drawTrack(track);
    for (const c of route) frame.push([c[0], c[1]]);
    setTrackData(map, drawn);
    setBridges({ count: drawn.bridges.length, metres: drawn.bridgeM });

    // The DOM markers: counted groups for the unlocated, and the route's ends.
    for (const m of markersRef.current) m.remove();
    markersRef.current = [];
    const simulated = !!report.simulated;
    const groups = isWirelessReport(report)
      ? groupUnresolved(apsOf(report), ap => apMark(ap, simulated), passes)
      : [];
    rawGroupsRef.current = groups;
    drawGroups();
    const unresolved = groups.reduce((s, g) => s + g.n, 0);
    const moving = groups.reduce((s, g) => s + g.moving, 0);
    const apart = groups.reduce((s, g) => s + g.apart, 0);
    setUnresolvedOnMap({ unresolved, moving, apart, of: plotted.length + unresolved });

    const ends = trackEnds(route);
    if (ends) {
      const put = (kind: 'start' | 'end' | 'both', at: readonly [number, number]) => markersRef.current.push(
        new maplibregl.Marker({ element: trackEndElement(kind) }).setLngLat([at[0], at[1]]).addTo(map)
      );
      if (ends.sameSpot) put('both', ends.start);
      else { put('end', ends.end); put('start', ends.start); }
    }
    (map.getSource('gps-path-arrows') as maplibregl.GeoJSONSource | undefined)?.setData(trackArrows(drawn.segments) as any);
    setRouteM(drawn.routeM);

    /*
      Framed once per archive: see `frameRef`. A later run frames again only
      when the box has grown (the timed track arrived) and the operator has
      not touched the map since.

      Zoom 17 at most. A survey whose marks all sit within a few metres -- a
      stationary one, or one access point -- was framed at 18, which left a
      single street and nothing to say where it was.
    */
    const located = frame.filter(([lon, lat]) => Number.isFinite(lon) && Number.isFinite(lat));
    const box = boxOf(located);
    const framed = frameRef.current;
    const fresh = !framed || framed.reportId !== report.id;
    if (box && !replayFrameRef.current && (fresh || (!framed.held && framed.key !== box.key))) {
      const bounds = new maplibregl.LngLatBounds();
      for (const p of located) bounds.extend(p);
      map.fitBounds(bounds, { padding: 60, maxZoom: 17 });
      frameRef.current = { reportId: report.id, key: box.key, held: false };
    }

    // A replay in progress keeps its state across a filter change or a
    // rebuilt style: the groups and the dots were just redrawn in full.
    if (replayFrameRef.current) applyReplay(replayFrameRef.current, true);
    // The groups are new elements: give them the focus and the replay's counts.
    paintGroups();
  };

  /*
    The two things that narrow what is drawn, combined in one place: the replay
    (which access points had been heard by then) and the focus (one access
    point). The replay owns the dot layers' filters and focus never touches
    them -- focus is paint -- so entering or leaving focus mid-replay leaves the
    replay's narrowing exactly as it was.
  */
  const heardFilter = (): any[] | null => {
    const heard = replayFrameRef.current?.heard ?? null;
    return heard ? ['in', ['upcase', ['get', 'bssid']], ['literal', [...heard]]] : null;
  };

  /** The second candidate and its line: hidden unless focused, then only the focused one's. */
  const applyMirrorFilters = () => {
    const map = mapRef.current;
    if (!map) return;
    const focus = focusedRef.current;
    const heard = heardFilter();
    for (const [id, kind] of [['ap-mirror-link', 'link'], ['ap-mirror-point', 'mirror']] as const) {
      if (!map.getLayer(id)) continue;
      const parts: any[] = [['==', ['get', 'kind'], kind]];
      if (focus) parts.push(isBssid(focus));
      if (heard) parts.push(heard);
      map.setFilter(id, (parts.length === 1 ? parts[0] : ['all', ...parts]) as any);
      map.setLayoutProperty(id, 'visibility', focus ? 'visible' : 'none');
    }
  };

  /** The unlocated groups' markers, for the zoom of the moment and the SPREAD switch. */
  const drawGroups = () => {
    const map = mapRef.current;
    for (const m of groupMarkersRef.current) m.remove();
    groupMarkersRef.current = [];
    groupsRef.current = [];
    if (!map) return;
    const merged = mergeNearbyGroups(rawGroupsRef.current, g => map.project([g.lon, g.lat]));
    for (const g of merged) {
      const el = spreadRef.current ? spreadGroupElement(g, bssid => setFocused(bssid)) : unresolvedGroupElement(g);
      const count = (el.querySelector('[data-part="count"]') as HTMLElement | null) ?? el;
      groupsRef.current.push({ el, count, bssids: g.aps.map(a => String(a.bssid).toUpperCase()) });
      groupMarkersRef.current.push(new maplibregl.Marker({ element: el }).setLngLat([g.lon, g.lat]).addTo(map));
    }
    paintGroups();
  };
  drawGroupsRef.current = drawGroups;
  useEffect(() => { drawGroupsRef.current(); }, [spread]);

  /** Each unlocated circle: its heard count in a replay, and faded or outlined under focus. */
  const paintGroups = () => {
    const heard = replayFrameRef.current?.heard ?? null;
    const focus = focusedRef.current;
    for (const g of groupsRef.current) {
      const n = heard ? g.bssids.filter(b => heard.has(b)).length : g.bssids.length;
      g.count.textContent = String(n);
      groupFocusStyle(g.el, groupFocusState(g.bssids, focus), FOCUS_FADE);
      if (n === 0) g.el.style.opacity = '0';
      // A spread ring shows only the dots heard so far, as the marks do.
      if (heard && g.count !== g.el) {
        for (const dot of g.el.querySelectorAll<HTMLElement>('[data-bssid]')) {
          dot.style.visibility = heard.has(String(dot.dataset.bssid).toUpperCase()) ? '' : 'hidden';
        }
      } else if (g.count !== g.el) {
        for (const dot of g.el.querySelectorAll<HTMLElement>('[data-bssid]')) dot.style.visibility = '';
      }
    }
  };

  /**
   * Draw one replay frame, or with null put the map back as it was.
   *
   * The route so far is drawn bright over the full route dimmed, the vehicle
   * is a marker turned to its heading, and only the access points heard by
   * then are shown: a mark not yet heard has the `unheard` feature state, and
   * each unlocated circle counts only its heard members. Nothing changes but
   * when the number heard does, and then only the marks that changed.
   */
  const applyReplay = (f: ReplayFrame | null, force = false) => {
    replayFrameRef.current = f;
    const map = mapRef.current;
    if (!map) return;
    const active = f !== null;

    (map.getSource('replay-trail') as maplibregl.GeoJSONSource | undefined)?.setData({
      type: 'Feature', properties: {},
      geometry: { type: 'MultiLineString', coordinates: f ? f.trail : [] },
    } as any);
    if (map.getLayer('gps-path-line')) map.setPaintProperty('gps-path-line', 'line-opacity', active ? 0.25 : 0.9);
    if (map.getLayer('gps-path-arrows')) map.setLayoutProperty('gps-path-arrows', 'visibility', active ? 'none' : 'visible');

    if (f?.at) {
      if (!vehicleRef.current) {
        vehicleRef.current = new maplibregl.Marker({ element: vehicleElement(), rotationAlignment: 'map' })
          .setLngLat([f.at[0], f.at[1]]).addTo(map);
      } else {
        vehicleRef.current.setLngLat([f.at[0], f.at[1]]);
      }
      vehicleRef.current.setRotation(f.bearing);
    } else {
      vehicleRef.current?.remove();
      vehicleRef.current = null;
    }

    const size = f?.heard ? f.heard.size : -1;
    if (!force && size === heardSizeRef.current) return;
    heardSizeRef.current = size;
    const heard = f?.heard ?? null;
    // Feature state, changed only for the marks whose answer changed: see
    // UNHEARD_STATE for why this is not a layer filter.
    const ids = markIdsRef.current;
    const next = new Set<string>();
    if (heard) for (const key of ids.keys()) if (!heard.has(key)) next.add(key);
    const before = unheardRef.current;
    for (const key of before) {
      const id = ids.get(key);
      if (!next.has(key) && id !== undefined) map.setFeatureState({ source: 'aps-data', id }, { [UNHEARD_STATE]: false });
    }
    for (const key of next) {
      const id = ids.get(key);
      if ((force || !before.has(key)) && id !== undefined) map.setFeatureState({ source: 'aps-data', id }, { [UNHEARD_STATE]: true });
    }
    unheardRef.current = next;
    applyMirrorFilters();
    paintGroups();
  };

  /**
   * Paint only the rings the operator asked for.
   *
   * Done with a layer filter rather than by rebuilding the GeoJSON: the
   * geometry is unchanged, only its visibility is, and re-running the source
   * update on every hover would rebuild every polygon in the archive.
   */
  useEffect(() => {
    const map = mapRef.current;
    if (!map || !map.getLayer('ap-uncertainty-fill')) return;

    // OFF stays off under focus: it is the operator's own choice, and the
    // radius is in the popup either way. Otherwise focus draws its one ring.
    // The same rule as the live map's: see `ringsDrawn`.
    const drawn = ringsDrawn(ringMode, focused, hoveredBssid);
    const visible = drawn !== 'none';
    const single = drawn !== 'all';
    const filter = drawn === 'all' || drawn === 'none'
      ? null
      : drawn.bssid
      ? isBssid(drawn.bssid) as any
      // An empty BSSID matches nothing, which is what HOVER means with no hover.
      : ['==', ['get', 'bssid'], '__none__'] as any;

    for (const id of ['ap-uncertainty-fill', 'ap-uncertainty-outline']) {
      if (!map.getLayer(id)) continue;
      map.setLayoutProperty(id, 'visibility', visible ? 'visible' : 'none');
      map.setFilter(id, visible ? filter : null);
    }
    // A single ring can afford to be legible; a hundred stacked cannot.
    if (map.getLayer('ap-uncertainty-fill')) {
      map.setPaintProperty('ap-uncertainty-fill', 'fill-opacity',
        single ? 0.14 : 0.04);
    }
    if (map.getLayer('ap-uncertainty-outline')) {
      map.setPaintProperty('ap-uncertainty-outline', 'line-opacity',
        single ? 0.9 : 0.35);
    }
  }, [ringMode, hoveredBssid, focused, layersEpoch]);

  /*
    Focus, on the map. Paint, filters and the small readings source only: the
    access-point source is not rebuilt, which on a 10,000-point archive is the
    difference between a click and a pause. `layersEpoch` re-applies it to a
    rebuilt style, the heatmap switch included.
  */
  useEffect(() => {
    const map = mapRef.current;
    if (!map) return;
    applyApFocus(map, focused, !!enableHeatmap);
    applyMirrorFilters();
    paintGroups();
    // applyMirrorFilters and paintGroups read refs, not state.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focused, layersEpoch, enableHeatmap]);

  /*
    The places the focused access point was heard from, read from this
    computer's database when focus starts. The archive holds the estimates, not
    the readings, so an archive with no mission here -- imported, or deleted
    since -- has none to draw, and the chip says so.
  */
  useEffect(() => {
    if (!focused) { setReadings(null); return; }
    // An imported archive's readings are not on this computer, whatever its id.
    const missionId = localMissionIdOf(report);
    if (!missionId) { setReadings({ bssid: focused, status: 'absent' }); return; }
    let live = true;
    setReadings({ bssid: focused, status: 'loading' });
    getApReadings(missionId, focused).then(
      points => {
        if (!live) return;
        setReadings(points === null ? { bssid: focused, status: 'absent' } : { bssid: focused, status: 'ok', points });
      },
      err => {
        if (!live) return;
        console.warn('[ReportMap] could not read the focused access point\'s readings:', err);
        setReadings({ bssid: focused, status: 'error' });
      },
    );
    return () => { live = false; };
  }, [focused, report]);

  useEffect(() => {
    const map = mapRef.current;
    if (!map) return;
    setFocusReadings(map, readings?.status === 'ok' && readings.bssid === focused ? readings.points : []);
  }, [readings, focused, layersEpoch]);

  // `layersEpoch` is the dependency that makes the data survive a style rebuild.
  useEffect(() => {
    updateMapData();
    // updateMapData closes over `report`, `mapFilter` and `timedTrack`, all listed here.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [report, mapFilter, layersEpoch, timedTrack]);

  /*
    A row from the table: fly to it, once. Not on every `layersEpoch`, which
    is any style change, a hover's included: that flew the view back to the
    row's access point whenever the operator moved the pointer over a dot.
    After the layers are registered, so the archive's first framing has
    happened and does not undo the flight; the flight then holds the camera.
  */
  useEffect(() => {
    const map = mapRef.current;
    // Cleared (focus left): the same row can fly again.
    if (!focusBssid) { flownRef.current = null; return; }
    if (!map || !report.rawData || !map.getSource('aps-data')) return;
    const flight = `${report.id}|${focusBssid}`;
    if (flownRef.current === flight) return;
    flownRef.current = flight;

    const ap = apsOf(report).find((a: any) => a.bssid === focusBssid);
    const focus = ap ? coordinatePair(ap.latitude, ap.longitude) : null;
    if (ap && focus) {
      holdFrame();
      map.flyTo({
        center: [focus.lon, focus.lat],
        zoom: 18,
        essential: true,
        duration: 1500
      });

      if (popupRef.current) {
        // The hover popup's builder, so focusing a row and hovering its mark say
        // the same things, the unresolved case included.
        const severity = apMark(ap, !!report.simulated).severity;
        popupRef.current
          .setLngLat([focus.lon, focus.lat])
          .setHTML(apPopupHtml(apPopupFacts(ap, !!report.simulated, severity)))
          .addTo(map);
      }
    }
    // holdFrame reads refs only.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focusBssid, report, layersEpoch]);

  return (
    <div ref={panelRef} className="w-full h-full relative group bg-space-950">
      <div ref={mapContainer} className="w-full h-full" />

      {/* The top-left notes, stacked in one column so the basemap notice, whose
          height depends on its message, cannot slide under the position note. */}
      <div className="absolute top-3 left-3 z-20 max-w-[440px] flex flex-col gap-2">
        {/* What is focused, and the way out of it. */}
        {focused && (() => {
          const ap = apsOf(report).find((a: any) => typeof a?.bssid === 'string' && a.bssid.toUpperCase() === focused.toUpperCase());
          const ssid = typeof ap?.ssid === 'string' && ap.ssid.trim() ? visibleText(ap.ssid) : 'hidden network';
          const r = readings?.bssid === focused ? readings : null;
          const places = r?.status === 'ok' ? r.points.length : 0;
          const note = !r || r.status === 'loading' ? 'reading…'
            : r.status === 'absent' ? 'readings not stored in this archive'
            : r.status === 'error' ? 'readings could not be read'
            : places === 0 ? 'no located readings stored'
            : `heard from ${places} place${places === 1 ? '' : 's'}`;
          // What its own ring will not show. This map draws every radius, so
          // only a missing radius or a missing second candidate.
          const ringNote = ringNoteOf(ap, Infinity);
          return (
            <div data-testid="map-focus-chip" className="flex items-center gap-2 self-start max-w-full rounded px-2.5 py-1 bg-space-900/90 border border-neon-400/50 backdrop-blur-sm">
              <span className="text-[10px] font-tactical tracking-widest text-neon-300 shrink-0">FOCUS</span>
              <span className="min-w-0 truncate text-[10px] font-mono text-gray-200">
                {ssid} <span className="text-gray-500">{ap?.bssid ?? focused}</span>
              </span>
              <span data-testid="map-focus-readings" className="shrink-0 text-[10px] font-mono text-gray-500">{note}</span>
              {ringNote && (
                <span data-testid="map-focus-ring" className="shrink-0 text-[10px] font-mono text-amber-400/90">{ringNote}</span>
              )}
              {ap && (
                <button
                  type="button"
                  data-testid="why-rating"
                  onClick={() => setCriteria(criteriaTargetOfAp(ap, !!report.simulated))}
                  className="shrink-0 text-[10px] font-mono text-neon-400 hover:text-neon-300 underline underline-offset-2"
                >
                  Why this rating?
                </button>
              )}
              <button
                type="button"
                onClick={exitFocus}
                aria-label="Leave focus"
                title="Show every access point again (Esc)"
                className="shrink-0 text-gray-400 hover:text-white transition-colors"
              >
                <svg xmlns="http://www.w3.org/2000/svg" className="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round"><path d="M18 6 6 18M6 6l12 12" /></svg>
              </button>
            </div>
          );
        })()}
        {/* A degraded basemap must be stated on the panel itself. An operator who
            screenshots this view for a report would otherwise hand over an empty
            map that reads as "nothing was found in this area". */}
        {basemapDegraded && (
          <div className="bg-amber-400/15 border border-amber-400/50 rounded px-3 py-2 backdrop-blur-sm">
            <div className="text-[10px] font-tactical tracking-widest text-amber-300 mb-0.5">BASEMAP OFFLINE</div>
            <div className="text-[10px] font-mono text-amber-200/90 leading-snug">
              {basemapFault}{basemapReturns ? ' The online map comes back by itself once the connection answers.' : ''} The access point markers and the GPS track below are complete and unaffected. Do not read missing streets as missing coverage, and do not use this view as a coverage screenshot.
            </div>
          </div>
        )}

        {/*
          A dashed ring is the radius the marker at its centre is entitled to, a
          hollow copy of a mark (drawn for the selected access point only) is a
          second position that fits the measurements as well as the pin it is
          joined to, and a counted circle is radios that have no position at all.
          None of it means anything to a viewer who is not told.

          A chip, collapsed: open by default it was a yellow block over the
          north-west of the survey, and folded it was still a full sentence
          across the map. What a screenshot must not lose stays on the chip --
          how many have no position and how many have two, in amber -- and that
          the marks are estimates is in its tooltip and the first line inside it.
        */}
        {(() => {
          /*
            A hotspot in the car is drawn in the counted circles with the
            unlocated, but it is not "unplaced" for want of a drive past it:
            no route places it. So it is counted on its own, and `unplaced`
            is the number a better route would reduce.
          */
          const { unresolved: unplacedAll, moving, apart, of } = unresolvedOnMap;
          const unresolved = unplacedAll - moving;
          const parts = [
            unresolved > 0 ? `${unresolved} unplaced` : '',
            ambiguousOnMap > 0 ? `${ambiguousOnMap} ambiguous` : '',
            moving - apart > 0 ? `${moving - apart} moves with the rig` : '',
            apart > 0 ? `${apart} heard too far apart` : '',
          ].filter(Boolean);
          return (
            <MapChip
              testId="position-note"
              label="POSITIONS"
              summary={parts.length > 0 ? parts.join(' · ') : null}
              tone={parts.length > 0 ? 'warn' : 'muted'}
              title={'Estimates from signal measurements, not surveyed locations.'
                + (unresolved > 0 ? ` ${unresolved} of the ${of} access points have no position.` : '')
                + (ambiguousOnMap > 0 ? ` ${ambiguousOnMap} have two equally good positions.` : '')
                + (moving - apart > 0 ? ` ${moving - apart} ${moving - apart === 1 ? 'moves' : 'move'} with the rig and ${moving - apart === 1 ? 'has' : 'have'} no position to find.` : '')
                + (apart > 0 ? ` ${apart} ${apart === 1 ? 'was' : 'were'} heard at places too far apart for one fixed transmitter and ${apart === 1 ? 'is' : 'are'} not placed.` : '')
                + ' Click for what each mark means.'}
              after={
                /* Beside the key this chip holds: why a mark is the shape and colour it is. */
                <button
                  type="button"
                  data-testid="criteria-open"
                  onClick={() => setCriteria({ section: 'marks' })}
                  title="How each access point is rated: the rules behind every shape, colour and severity"
                  className="shrink-0 px-1.5 py-0.5 text-[10px] font-tactical tracking-widest rounded border border-space-500/40 bg-space-800/80 text-gray-300 hover:text-white transition-colors"
                >
                  CRITERIA
                </button>
              }
            >
              <p className="text-gray-200">Estimates from signal measurements, not surveyed locations.</p>
              {unresolved > 0 && (
                <p data-testid="unresolved-note" className="text-amber-200/90">
                  <span className="text-amber-300">
                    {unresolved === of ? `None of the ${of} access points has a position` : `${unresolved} of the ${of} access points have no position`}:
                  </span>{' '}
                  {routeM < STATIONARY_ROUTE_M
                    ? `the route is ${formatDistance(routeM)}, too short to place any of them.`
                    : 'the receiver did not move far enough past them, or heard them from only two places.'}
                  {' '}Each dashed circle counts those heard from one spot.
                </p>
              )}
              {ambiguousOnMap > 0 && (
                <p className="text-amber-200/90">
                  <span className="text-amber-300">{ambiguousOnMap} access point{ambiguousOnMap === 1 ? ' has' : 's have'} TWO equally good positions</span>: select one to see its alternative.
                </p>
              )}
              {moving - apart > 0 && (
                <p data-testid="moving-note" className="text-amber-200/90">
                  <span className="text-amber-300">{moving - apart} access point{moving - apart === 1 ? ' moves' : 's move'} with the rig</span>: heard strongly from places too far apart for a fixed transmitter, so a hotspot or a device in the vehicle. No route places {moving - apart === 1 ? 'it' : 'them'}; {moving - apart === 1 ? 'it is' : 'they are'} counted in the dashed circles with the unlocated.
                </p>
              )}
              {apart > 0 && (
                <p data-testid="apart-note" className="text-amber-200/90">
                  <span className="text-amber-300">{apart} access point{apart === 1 ? ' was' : 's were'} heard too far apart</span>: heard from places too far apart for one fixed transmitter at the strengths read there, so the readings fit a radio carried between the places, two radios with one address, or a long-range or elevated access point. {apart === 1 ? 'It is' : 'They are'} not placed, and {apart === 1 ? 'is' : 'are'} counted in the dashed circles with the unlocated.
                </p>
              )}
              <div className="pt-1.5 border-t border-space-500/30 text-gray-400 space-y-1">
                <p>Hovering a marker draws the radius containing roughly 95% of that estimate; the figure is in the popup either way, and UNCERTAINTY RING switches between the hovered one, all of them, and none.</p>
                <p>Clicking a marker, or a row in the table, selects it: the others fade, its radius is drawn, and small white points show where it was heard from, larger where the signal was stronger. Esc, the X or a click on empty map shows everything again.</p>
                {ambiguousOnMap > 0 && <p>Two positions: the route past those radios was straight, so which side they are on cannot be determined. Selecting one draws the alternative as a hollow copy of its mark, the same shape and colour, on a dashed line: the same network, not another one. One turn in a re-drive resolves it.</p>}
                {unresolved > 0 && <p>No position: the receiver did not move far enough past them, or heard them from only two places, for any estimator to run. They are listed in the table and the report; driving or walking past them places them.</p>}
                <p>The green S is where the route started and E where it ended; the arrows on the line point the way it went. At crawling speed the line is steadied for drawing, so the fix wandering is not drawn as a zig-zag; the recorded track is unchanged.</p>
                <p data-testid="bridge-note">
                  A thin dashed grey line means no position was recorded between its ends: a GPS dropout of over {GAP_THRESHOLD_SECONDS} s, or a pause. Nobody was seen to travel along it, so it has no arrows and is not counted in the route's length.
                  {bridges.count > 0 && ` This route has ${bridges.count} such ${bridges.count === 1 ? 'stretch' : 'stretches'}, spanning ${formatDistance(bridges.metres)}.`}
                </p>
                <div className="pt-1.5 border-t border-space-500/30">
                  <p className="mb-1">Each access point is one mark. Its shape is the kind of its worst finding, its colour that finding's severity, as in the findings table:</p>
                  <MarkKey />
                </div>
              </div>
            </MapChip>
          );
        })()}
      </div>
      {/* The bottom edge: the controls, and under them the replay bar when it
          is open, in one column so the bar can never cover the controls. */}
      <div className="absolute left-3 right-4 bottom-4 z-20 flex flex-col items-end gap-2 pointer-events-none">
      <div className="flex flex-wrap justify-end items-end gap-3 pointer-events-auto max-w-full">
        {/* Unlocated access points as one dot each around where they were heard, as on the live map. */}
        {unresolvedOnMap.unresolved > 0 && (
          <div className="flex flex-col items-end gap-1.5">
            <div className="text-[10px] font-tactical text-gray-400 mb-1 mr-1 tracking-widest drop-shadow-md">UNPLACED</div>
            <div className="flex bg-space-900/90 backdrop-blur-sm border border-space-500/30 rounded-lg p-1 shadow-lg w-max">
              <button
                type="button"
                data-testid="spread-toggle"
                aria-pressed={spread}
                onClick={() => setSpread(v => !v)}
                title={spread
                  ? 'Draw the unplaced access points as counted circles again'
                  : 'Draw each unplaced access point as its own dot around where it was heard, so each can be clicked. The ring arranges them; it is not their positions.'}
                className={`px-3 py-1.5 text-[10px] font-tactical rounded transition-colors ${spread ? 'bg-space-700 text-white shadow-sm' : 'text-gray-400 hover:text-gray-200'}`}
              >
                {spread ? 'REGROUP' : 'SPREAD'}
              </button>
            </div>
          </div>
        )}
        {/* The route, played back from its start. */}
        {isWirelessReport(report) && (
          <div className="flex flex-col items-end gap-1.5">
            <div className="text-[10px] font-tactical text-gray-400 mb-1 mr-1 tracking-widest drop-shadow-md">ROUTE</div>
            <div className="flex bg-space-900/90 backdrop-blur-sm border border-space-500/30 rounded-lg p-1 shadow-lg w-max">
              <button
                type="button"
                aria-pressed={replayOpen}
                onClick={() => setReplayOpen(o => !o)}
                title="Play the route back from start to end, with each access point appearing when it was first heard"
                className={`px-3 py-1.5 text-[10px] font-tactical rounded transition-colors ${replayOpen ? 'bg-neon-500/25 text-neon-300 shadow-sm' : 'text-gray-400 hover:text-gray-200'}`}
              >
                REPLAY
              </button>
            </div>
          </div>
        )}
        {/*
          Uncertainty rings. Drawn for the hovered access point by default:
          painting all of them at once turned a dense block into one solid disc
          that hid the markers and said nothing about any single estimate.
          The radius stays in the popup, the tables and the PDF regardless.
          The same control as the live map's.
        */}
        <UncertaintyRingControl mode={ringMode} onChange={setRingMode} caveat={ringCaveat} />

        {/* Geospatial Map Filters */}
        <div className="flex flex-col items-end gap-1.5">
          <div className="text-[10px] font-tactical text-gray-400 mb-1 mr-1 tracking-widest drop-shadow-md">MAP FILTER</div>
          <div className="flex bg-space-900/90 backdrop-blur-sm border border-space-500/30 rounded-lg p-1 shadow-lg w-max">
            <button
              onClick={() => setMapFilter('ALL')}
              className={`px-3 py-1.5 text-[10px] font-tactical rounded transition-colors ${mapFilter === 'ALL' ? 'bg-space-700 text-white shadow-sm' : 'text-gray-400 hover:text-gray-200'}`}
            >
              ALL
            </button>
            <button
              onClick={() => setMapFilter('HIGH_RISK')}
              className={`px-3 py-1.5 text-[10px] font-tactical rounded transition-colors ${mapFilter === 'HIGH_RISK' ? 'bg-risk-high/30 text-risk-high shadow-sm' : 'text-gray-400 hover:text-risk-high'}`}
            >
              RISK
            </button>
            <button
              onClick={() => setMapFilter('OPEN')}
              className={`px-3 py-1.5 text-[10px] font-tactical rounded transition-colors ${mapFilter === 'OPEN' ? 'bg-risk-critical/30 text-risk-critical shadow-sm' : 'text-gray-400 hover:text-risk-critical'}`}
            >
              OPEN
            </button>
          </div>
        </div>
      </div>
      {replayOpen && (
        <div className="w-full pointer-events-auto">
          <ReplayPanel report={report} onFrame={f => applyReplay(f)} onClose={() => setReplayOpen(false)} getMap={() => mapRef.current} scope={replayScope} />
        </div>
      )}
      </div>
      <CriteriaPanel target={criteria} onClose={() => setCriteria(null)} />
    </div>
  );
}
