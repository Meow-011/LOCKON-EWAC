import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import * as maplibregl from 'maplibre-gl';
import 'maplibre-gl/dist/maplibre-gl.css';
import { MAP_DEFAULT_CENTER, MAP_DEFAULT_ZOOM, MAP_STYLES } from '../../lib/constants';
import {
  addApLayers, addApSource, addFocusLayers, addHeatmapLayer, addTerrain, addTrackLayers,
  BRIDGE_DASH, BRIDGE_HEX, setTrackData, applyApFocus, FOCUS_FADE, isBssid, setFocusReadings, type FocusReading,
  isMarkerClick, mirrorMarkLayout, MIRROR_MARK_PAINT,
} from '../../lib/map/surveyLayers';
import { attachBasemapFallback, initialBasemap, prefetchOfflineBasemap } from '../../lib/map/basemapFallback';
import { apDeviceFacts, apPopupFacts, apPopupHtml, mirrorPopupHtml } from '../../lib/map/popups';
import { RING_LIMIT_M, ringNoteOf, uncertaintyCaveat, uncertaintyFeatures, type UncertaintyFeatures } from '../../lib/mapUncertainty';
import { apMirror, isMirrorAmbiguous } from '../../lib/position';
import { coordinatePair, finiteNumber } from '../../lib/numbers';
import { apMark, isHighRiskSeverity, MARK_NEUTRAL_HEX, type ApMark } from '../../lib/apMarks';
import { useEngineStore } from '../../stores/engineStore';
import { observationsOf, useMissionStore } from '../../stores/missionStore';
import { useUIStore } from '../../stores/uiStore';
import { FeatureLedger } from '../../lib/map/featureDiff';
import { spreadOffsets, spreadRadius } from '../../lib/map/spread';
import { groupFocusState, groupFocusStyle, groupUnresolved, SPREAD_DOT_CLASSES, unresolvedGroupElement, type UnresolvedGroup } from '../../lib/map/unresolvedGroups';
import { mapFilterCounts, passesMapFilter, type MapFilter } from '../../lib/map/mapFilter';
import { drawTrack } from '../../lib/track';
import {
  applyFollowZoom, displayHeading, followDoubleClickZoom, sameLonLat, stepVehicleHold,
  VEHICLE_HOLD_START, type LonLat, type VehicleHold,
} from '../../lib/map/vehicleDisplay';
import { gpsStepFloorM } from '../../lib/localization';
import { RouteAdvice } from './RouteAdvice';
import { MarkKey, MarkSwatch } from '../common/MarkKey';
import { CriteriaPanel } from '../common/CriteriaPanel';
import { ringsDrawn, UncertaintyRingControl, type RingMode } from '../common/UncertaintyRingControl';
import type { CriteriaTarget } from '../../lib/criteria';

// Jitter removed as per user request to show exact real locations

// The popups, and `positionQualifier` with them, are in src/lib/map/popups.ts,
// shared with the Reports map.

/**
 * One row of the map key per thing the map actually draws.
 *
 * At module scope so the swatches are not rebuilt on every render. It is the
 * same subject as `positionQualifier` in src/lib/map/popups.ts, said in a panel
 * rather than a popup.
 *
 * The colours and dash patterns are the layer paint values repeated literally. A
 * swatch that only approximates the mark it describes is worse than none: the
 * operator would be matching the wrong shape.
 *
 * The access-point marks themselves -- four shapes, five colours -- come first,
 * from `MarkKey`, which reads the same table the layers do. These rows are the
 * rest of what the map draws.
 */
const MAP_KEY_ROWS: { swatch: ReactNode; label: string; note: string }[] = [
  {
    swatch: <span className="block w-3.5 h-3.5 rounded-full" style={{ border: '1px dashed #94a3b8' }} />,
    label: '95% radius',
    note: 'the dot is an inference with a width',
  },
  {
    swatch: <span className="block w-3.5 h-3.5 rounded-full" style={{ border: '1px dashed #f59e0b' }} />,
    label: 'Radius, side undetermined',
    note: 'widened to cover both candidates',
  },
  {
    swatch: (
      <span className="relative block w-4 h-4" aria-hidden="true">
        <svg viewBox="0 0 16 16" className="absolute inset-0 w-4 h-4">
          <line x1="0" y1="16" x2="7" y2="9" stroke="#f59e0b" strokeWidth="1" strokeDasharray="1 2" />
        </svg>
        <span className="absolute right-0 top-0"><MarkSwatch shape="triangle" color={MARK_NEUTRAL_HEX} hollow size={10} /></span>
      </span>
    ),
    label: 'Second candidate',
    note: 'hollow, same shape and colour; of the selected one only',
  },
  {
    swatch: (
      <svg viewBox="0 0 16 16" className="w-4 h-4" aria-hidden="true">
        <circle cx="3" cy="11" r="1.5" fill="#f8fafc" />
        <circle cx="8" cy="8" r="2.5" fill="#f8fafc" />
        <circle cx="13" cy="5" r="3.5" fill="#f8fafc" opacity="0.8" />
      </svg>
    ),
    label: 'Where it was heard',
    note: 'the selected one; larger is stronger',
  },
  {
    swatch: (
      <span className="flex items-center justify-center w-4 h-4 rounded-full border border-dashed border-gray-400 text-[7px] font-tactical text-gray-300">
        3
      </span>
    ),
    label: 'Heard here, not located',
    note: 'never moved far enough, or moves with the rig (counted apart on hover); coloured by the worst among them',
  },
  {
    swatch: <span className="block w-4 h-0.5 rounded" style={{ background: '#38bdf8' }} />,
    label: 'Track driven',
    note: 'accepted fixes only, not raw GPS; steadied for drawing at crawling speed',
  },
  {
    swatch: (
      <svg viewBox="0 0 16 4" className="w-4 h-1" aria-hidden="true">
        <line x1="0" y1="2" x2="16" y2="2" stroke={BRIDGE_HEX} strokeWidth="1.5" strokeOpacity="0.7"
          strokeDasharray={BRIDGE_DASH.map(d => d * 1.5).join(' ')} />
      </svg>
    ),
    label: 'No position recorded',
    note: 'a GPS dropout or a pause; joins the two ends, not counted as distance',
  },
];

/**
 * The key, as a panel.
 *
 * Its own component so the control cluster reads as a cluster of controls, and so
 * the panel can be given its own row in that column -- it is wider and far taller
 * than any button beside it, and nesting it in a cell put it across its
 * neighbours.
 */
function MapKeyPanel({ onClose }: { onClose: () => void }) {
  return (
    <div className="pointer-events-auto w-[252px] rounded border border-space-500/40 bg-space-950/92 backdrop-blur-sm shadow-xl overflow-hidden">
      <div className="flex items-center justify-between px-3 py-1.5 border-b border-space-500/25">
        <span className="text-[9px] font-tactical tracking-widest text-gray-400">MAP KEY</span>
        <button
          onClick={onClose}
          className="text-gray-500 hover:text-gray-200 transition-colors"
          title="Close the key"
        >
          <svg xmlns="http://www.w3.org/2000/svg" className="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round"><path d="M18 6 6 18M6 6l12 12" /></svg>
        </button>
      </div>
      <div className="px-3 py-2 border-b border-space-500/20">
        <MarkKey />
      </div>
      <div className="px-3 py-2 space-y-1.5">
        {MAP_KEY_ROWS.map(row => (
          <div key={row.label + row.note} className="flex items-start gap-2.5">
            <span className="shrink-0 w-4 flex items-center justify-center pt-0.5">{row.swatch}</span>
            <span className="min-w-0 leading-tight">
              <span className="block text-[10px] font-mono text-gray-300">{row.label}</span>
              <span className="block text-[9px] font-mono text-gray-600">{row.note}</span>
            </span>
          </div>
        ))}
      </div>
      {/*
          The undrawn radii are stated here as well as where they apply, because a
          reader counting rings has to know that some are missing by design rather
          than by failure.
      */}
      <div className="px-3 pb-2 pt-1 border-t border-space-500/20">
        <p className="text-[9px] font-mono text-gray-600 leading-snug">
          UNCERTAINTY RING draws the radius of the access point under the cursor or in
          focus; ALL draws every one. Radii wider than {RING_LIMIT_M} m are left undrawn
          &mdash; at survey density they overlap into one unreadable mass. The focus chip
          and the popup say when an access point&rsquo;s own radius is one of them, and
          ALL states how many under its buttons. Every radius is in the exported report.
        </p>
      </div>
    </div>
  );
}

/**
 * One unlocated group, spread out: a dot per access point on rings around the
 * spot it was heard from, each joined to the centre by a thin line.
 *
 * The offsets are pixels (see src/lib/map/spread.ts), so the ring keeps its size
 * at every zoom and cannot be read as positions. The dots are dashed, like the
 * grouped marker, because the position of each is still unknown. Only the dots
 * take the pointer, so the map can still be dragged through the ring.
 */
function spreadGroupElement(g: UnresolvedGroup) {
  const offsets = spreadOffsets(g.aps.length);
  const half = Math.ceil(spreadRadius(g.aps.length)) + 10;
  const size = half * 2;

  const root = document.createElement('div');
  root.dataset.testid = 'spread-group';
  root.style.width = `${size}px`;
  root.style.height = `${size}px`;
  root.style.position = 'relative';
  root.style.pointerEvents = 'none';

  const svgNs = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(svgNs, 'svg');
  svg.setAttribute('width', String(size));
  svg.setAttribute('height', String(size));
  svg.style.position = 'absolute';
  svg.style.inset = '0';
  for (const o of offsets) {
    const line = document.createElementNS(svgNs, 'line');
    line.setAttribute('x1', String(half));
    line.setAttribute('y1', String(half));
    line.setAttribute('x2', String(half + o.x));
    line.setAttribute('y2', String(half + o.y));
    line.setAttribute('stroke', 'rgba(148,163,184,0.35)');
    line.setAttribute('stroke-width', '1');
    svg.appendChild(line);
  }
  root.appendChild(svg);

  const centre = document.createElement('div');
  centre.className = 'absolute rounded-full border border-dashed border-gray-400 text-[9px] font-tactical text-gray-300 flex items-center justify-center';
  centre.style.width = '20px';
  centre.style.height = '20px';
  centre.style.left = `${half - 10}px`;
  centre.style.top = `${half - 10}px`;
  centre.style.background = 'rgba(2,6,23,0.75)';
  centre.textContent = String(g.n);
  root.appendChild(centre);

  g.aps.forEach((ap, i) => {
    const o = offsets[i];
    const dot = document.createElement('div');
    dot.dataset.bssid = ap.bssid;
    // Coloured by its own worst finding, like a located mark; still a dashed
    // circle, because its position is still unknown.
    dot.className = 'absolute rounded-full border-2 border-dashed cursor-pointer transition-transform hover:scale-125 '
      + (SPREAD_DOT_CLASSES[ap.severity] ?? SPREAD_DOT_CLASSES.INFO);
    dot.style.width = '14px';
    dot.style.height = '14px';
    dot.style.left = `${half + o.x - 7}px`;
    dot.style.top = `${half + o.y - 7}px`;
    dot.style.pointerEvents = 'auto';
    dot.title = `${ap.ssid || '(hidden network)'}  ${ap.bssid}${ap.severity !== 'INFO' ? `  -  ${ap.severity}` : ''}\n`
      + 'Position not determined: it was heard from this spot, and the ring only '
      + 'arranges it so it can be clicked. Click for details.';
    dot.addEventListener('click', (e) => {
      e.stopPropagation();
      useUIStore.getState().setSelectedBssid(ap.bssid);
    });
    root.appendChild(dot);
  });
  return root;
}

/** The store's sightings as points to draw; a pair that is not a position is not one. */
function readingsOf(history: readonly { lat: number; lon: number; rssi: number }[]): FocusReading[] {
  const out: FocusReading[] = [];
  for (const o of history) {
    const at = coordinatePair(o.lat, o.lon);
    if (at && Number.isFinite(o.rssi)) out.push({ lat: at.lat, lon: at.lon, rssi: o.rssi });
  }
  return out;
}

/** MAP FILTER buttons: what each keeps lives in `lib/map/mapFilter.ts`. */
const FILTER_BUTTONS: { filter: MapFilter; label: string; on: string; idle: string }[] = [
  { filter: 'ALL', label: 'ALL', on: 'bg-space-700 text-white', idle: 'hover:text-gray-200' },
  { filter: 'HIGH_RISK', label: 'RISK', on: 'bg-risk-high/30 text-risk-high', idle: 'hover:text-risk-high' },
  { filter: 'OPEN', label: 'OPEN', on: 'bg-risk-critical/30 text-risk-critical', idle: 'hover:text-risk-critical' },
  { filter: 'EVIL_TWIN', label: 'EVIL TWIN', on: 'bg-neon-500/30 text-neon-400', idle: 'hover:text-neon-400' },
];

export function MapView() {
  const mapContainer = useRef<HTMLDivElement>(null);
  const mapRef = useRef<maplibregl.Map | null>(null);
  const egoMarkerRef = useRef<maplibregl.Marker | null>(null);
  /*
    Markers for access points no estimator could place.

    DOM markers rather than a MapLibre symbol layer, because a symbol layer with
    text needs `glyphs` and the offline style deliberately has none -- the count
    would vanish in exactly the degraded conditions where it matters most.
  */
  const unresolvedMarkersRef = useRef<maplibregl.Marker[]>([]);
  /** Each unlocated marker's element and members (upper-cased), for focus. */
  const unresolvedGroupsRef = useRef<{ el: HTMLElement; bssids: string[]; spread: boolean }[]>([]);
  /**
   * The click that last landed on a mark: see the map-wide click handler, which
   * leaves focus only for a click on empty map.
   */
  const markClickRef = useRef<unknown>(null);
  /** The selection last drawn, so leaving it closes the popup it opened. */
  const prevSelectedRef = useRef<string | null>(null);
  /** The readings last drawn, so a scan batch that did not change them sends nothing. */
  const drawnReadingsRef = useRef<{ history: unknown; epoch: number }>({ history: null, epoch: -1 });
  // What each source last received, so a batch sends only what changed.
  const apLedgerRef = useRef(new FeatureLedger());
  const ringLedgerRef = useRef(new FeatureLedger());
  const egoPulseRef = useRef<HTMLDivElement | null>(null);
  const egoVehicleNodeRef = useRef<HTMLDivElement | null>(null);
  const popupRef = useRef<maplibregl.Popup | null>(null);
  /** One-shot: force a remote basemap attempt on the next map build. */
  const forceRemoteRef = useRef(false);

  const [autoFollow, setAutoFollow] = useState(true);
  /*
    The vehicle as drawn, which is not always the accepted fix: stopped, it is
    held where it stopped (see `stepVehicleHold`). The recentring follows this,
    so a held car is a still map.
  */
  const [vehicleAt, setVehicleAt] = useState<LonLat | null>(null);
  const holdRef = useRef<VehicleHold>(VEHICLE_HOLD_START);
  /** The heading last drawn, kept while too slow for a new one to mean anything. */
  const headingRef = useRef<number | null>(null);
  /** The position the map was last centred on while following, so it is centred once per move. */
  const centredRef = useRef<string | null>(null);
  /** Whether the map is following now, for the `dblclick` handler bound at build time. */
  const followingRef = useRef(false);
  const [mapFilter, setMapFilter] = useState<MapFilter>('ALL');
  // SPREAD: unlocated access points as individual, clickable dots around the
  // spot they were heard from, instead of one counted marker per spot.
  const [spreadUnresolved, setSpreadUnresolved] = useState(false);
  const [unresolvedCount, setUnresolvedCount] = useState(0);
  /** Of those, how many move with the rig: unplaced, but not for want of a drive past. */
  const [movingCount, setMovingCount] = useState(0);

  /**
   * Bumped every time the GPS / AP sources + layers are (re)registered on the
   * style. The data effects depend on it, so a style / 3D / heatmap rebuild —
   * or an automatic offline fallback — re-applies the existing track and
   * contacts instead of leaving the operator with an empty map until the next
   * scan batch arrives (which, on an archived mission, never happens).
   */
  const [layersReady, setLayersReady] = useState(0);

  /*
    What the uncertainty overlay is not showing, in words.

    The rings and the second candidates are drawn from the same columns the report
    prints, but a ring wider than the area surveyed cannot be drawn without making
    the map unreadable (see `RING_LIMIT_M`), and some positions carry no radius at
    all. Both are absences, and an absence on a map reads as a clean result unless
    something says otherwise.

    It was a line along the bottom of the map, always. It is now said where it
    applies: under UNCERTAINTY RING while ALL is drawing every ring, and for one
    access point in the focus chip and its popup (`ringNoteOf`).
  */
  const [uncertaintyNote, setUncertaintyNote] = useState<string | null>(null);
  /*
    Which uncertainty rings are drawn: the hovered or focused access point's by
    default, as on the report's map. Every ring at once was forty-six dashed
    circles over a parked survey. Kept for this view's session, like the KEY.
  */
  const [ringMode, setRingMode] = useState<RingMode>('HOVER');
  const [hoveredBssid, setHoveredBssid] = useState<string | null>(null);

  /*
    The key, collapsed by default.

    There was none at all, which was already a gap -- a filled dot, a hollow
    dashed circle with a number in it and a blue line are three different kinds of
    statement -- and adding the uncertainty overlay made it three symbols worse.
    The report's figure has carried a KEY since it was written; the live map, which
    is what the operator actually acts on, explained nothing.

    Collapsed because the map is the content and a permanent panel costs the corner
    of a view that is often fullscreen. Open on a click, and kept for the session
    only: it is a reference, not a preference.
  */
  const [showKey, setShowKey] = useState(false);
  /** The CRITERIA panel: where it is open, or null. */
  const [criteria, setCriteria] = useState<CriteriaTarget | null>(null);

  /** Basemap health. `null` message == healthy. */
  const [basemapFault, setBasemapFault] = useState<string | null>(null);
  const [basemapRetry, setBasemapRetry] = useState(0);
  const [isOnline, setIsOnline] = useState(
    () => typeof navigator === 'undefined' || navigator.onLine !== false
  );

  const scanning = useEngineStore(s => s.scanning);
  const gpsLocked = useEngineStore(s => s.gpsLocked);
  /*
    The accepted fix, not the raw one.

    The vehicle marker was drawn from `latitude`/`longitude` straight off the
    receiver, so parked it crawled around the map, span on the spot — course over
    ground is the direction of the receiver's own noise at zero speed — and with
    auto-follow on it dragged the whole map with it. The track already refused to
    record that as travel; the marker had no such rule, and the troubleshooting
    note saying this was fixed in v1.0.0 was describing the track.

    The raw pair is still what the readouts use, because satellite count and HDOP
    are facts about the fix. Where the operator *is* is a different claim, and it
    does not change until a fix is GPS_STEP_M away from the last one accepted.
  */
  const latitude = useEngineStore(s => s.acceptedLatitude);
  const longitude = useEngineStore(s => s.acceptedLongitude);
  const heading = useEngineStore(s => s.acceptedHeading);
  // For the drawn vehicle only: whether it is stopped, and the floor its scatter is judged by.
  const speed = useEngineStore(s => s.speed);
  const hdop = useEngineStore(s => s.hdop);

  const mapStyle = useEngineStore(s => s.config.mapStyle) || 'DARK';
  const enable3DBuildings = useEngineStore(s => s.config.enable3DBuildings);
  const enableHeatmap = useEngineStore(s => s.config.enableHeatmap);
  
  const accessPoints = useMissionStore(s => s.accessPoints);
  const pathCoords = useMissionStore(s => s.pathCoords);
  const pathTimes = useMissionStore(s => s.pathTimes);
  const pathPauses = useMissionStore(s => s.pathPauses);
  const viewingMissionId = useMissionStore(s => s.viewingMissionId);
  const filterCounts = useMemo(() => mapFilterCounts(accessPoints.values()), [accessPoints]);

  /**
   * The unlocated markers under focus: faded unless the selected access point is
   * one of theirs, and then outlined -- the whole circle, or with SPREAD its own
   * dot. Reads the store, so it is right whichever effect calls it.
   */
  function paintUnresolvedFocus() {
    const focus = useUIStore.getState().selectedBssid;
    for (const g of unresolvedGroupsRef.current) {
      const state = groupFocusState(g.bssids, focus);
      if (!g.spread) {
        groupFocusStyle(g.el, state, FOCUS_FADE);
        continue;
      }
      groupFocusStyle(g.el, state === 'other' ? 'other' : 'none', FOCUS_FADE);
      for (const dot of g.el.querySelectorAll<HTMLElement>('[data-bssid]')) {
        const mine = focus !== null && (dot.dataset.bssid ?? '').toUpperCase() === focus.toUpperCase();
        groupFocusStyle(dot, mine ? 'member' : 'none', FOCUS_FADE);
      }
    }
  }
  
  const selectedBssid = useUIStore(s => s.selectedBssid);
  const egoVehicle = useUIStore(s => s.egoVehicle);
  const mapFullscreen = useUIStore(s => s.dashboardFocus === 'map');
  const toggleDashboardFocus = useUIStore(s => s.toggleDashboardFocus);
  /**
   * The map is centred on the vehicle and keeps it there. What the crosshair,
   * the zoom around the car and the FOLLOWING button all mean.
   */
  const following = autoFollow && gpsLocked && !viewingMissionId;

  useEffect(() => {
    if (!mapContainer.current) return;
    
    // Clean up previous map instance if re-initializing due to style change
    const prevZoom = mapRef.current?.getZoom() ?? MAP_DEFAULT_ZOOM;
    if (mapRef.current) {
      mapRef.current.remove();
      mapRef.current = null;
    }

    // navigator.onLine is only a HINT — a captive portal still reports "online",
    // and a stale "offline" can follow a reconnect. It therefore only decides
    // where we START; the actual decision is made by the map.on('error') handler.
    // An explicit operator RETRY always attempts the remote basemap, even if
    // navigator.onLine still claims we are offline (it lags behind reality).
    const forceRemote = forceRemoteRef.current;
    forceRemoteRef.current = false;
    const startOffline =
      !forceRemote && typeof navigator !== 'undefined' && navigator.onLine === false;

    // The installed archive is read now, so a later fallback can swap to it at
    // once. See basemapFallback.ts, which both maps share.
    const addProtocol = (name: string, handler: any) => maplibregl.addProtocol(name, handler as any);
    prefetchOfflineBasemap(addProtocol);
    let disposed = false;
    const initial = initialBasemap(MAP_STYLES[mapStyle], startOffline);
    setBasemapFault(initial.fault);

    const map = new maplibregl.Map({
      container: mapContainer.current,
      style: initial.style as any,
      // `coordinatePair`, not `lat && lon`. A truthiness test treats latitude 0 or
      // longitude 0 as no fix, and this project already has one rule for that:
      // the equator and the prime meridian are real places, only exactly 0, 0 is
      // the absent value, and an out-of-range pair is not a position either.
      center: (() => {
        const fix = coordinatePair(latitude, longitude);
        return fix ? [fix.lon, fix.lat] as [number, number] : MAP_DEFAULT_CENTER;
      })(),
      zoom: prevZoom,
      attributionControl: false,
      interactive: true,
      pitch: enable3DBuildings ? 60 : 0, // Tilt map for 3D effect
    });

    map.addControl(new maplibregl.NavigationControl({ showCompass: true, visualizePitch: true }), 'top-right');
    // No scale bar on the live map. MapLibre's is a light box drawn in the
    // bottom row beside KEY, CRITERIA and the ring and filter toggles, and it
    // crowded them. Distance on this map is read from the uncertainty rings and
    // the target drawer, which state metres. The archive map (`ReportMap`)
    // keeps its scale bar: it is captured into the PDF figure, where a reader
    // has nothing else to measure by.

    const container = document.createElement('div');
    container.dataset.testid = 'ego-vehicle';
    container.className = 'relative w-16 h-16 flex items-center justify-center';

    /*
      The scanning indicator, as a ring rather than a pulse.

      It was `animate-ping`: a filled disc expanding out of the vehicle twice a
      second, the largest moving thing on the map, sitting on exactly the ground
      the operator is reading. A static ring says the same thing -- a scan is
      running -- without animating over the data, and the top bar says it in words.
    */
    const pulse = document.createElement('div');
    pulse.className = 'absolute inset-2 rounded-full border border-neon-400/70 transition-opacity duration-300 opacity-0';
    egoPulseRef.current = pulse;
    container.appendChild(pulse);

    const car = document.createElement('div');
    car.className = 'absolute w-10 h-10 z-10 bg-contain bg-center bg-no-repeat transition-all duration-500';
    egoVehicleNodeRef.current = car;
    container.appendChild(car);

    /*
      Created hidden, and at the map's centre only because a Marker must be
      given some coordinate to exist.

      It used to be placed at MAP_DEFAULT_CENTER and left visible, which draws a
      vehicle in central Bangkok on a survey anywhere else in the country. There
      is nothing on screen to say it is a placeholder: it looks exactly like a
      position, so the first thing the operator sees is the rig somewhere it has
      never been. Hidden until a fix arrives, "we do not know yet" is shown as
      nothing at all, which is what it is.
    */
    container.style.visibility = 'hidden';
    const egoMarker = new maplibregl.Marker({ element: container, rotationAlignment: 'map' })
      .setLngLat(MAP_DEFAULT_CENTER)
      .addTo(map);

    egoMarkerRef.current = egoMarker;
    mapRef.current = map;

    // Initialize global hover popup
    popupRef.current = new maplibregl.Popup({
      closeButton: false,
      closeOnClick: false,
      offset: 15,
      className: 'tactical-popup'
    });

    // --- Sources + layers live in a NAMED function so they can be registered
    // --- on `load` AND again after an automatic fallback / style swap. They must
    // --- never be trapped inside a closure only `load` can reach: MapLibre does
    // --- not fire `load` when the style request fails, which used to leave the
    // --- operator with a blank panel and no track or contacts at all.
    const registerDataLayers = () => {
      addTrackLayers(map);

      addApSource(map);

      /*
        The uncertainty overlay, under the dots.

        Registered before `aps-low-risk` so the marks stay legible on top of their
        own rings; MapLibre draws in insertion order and a 90 m ring over a 5 px
        dot would hide the thing it qualifies.

        No fill on the rings. The report figure tried one and found that real
        surveys put a hundred and sixty radii within a few streets of each other,
        overlapping hundreds deep — at 3.5% fill that reaches 99.9% opacity, so no
        opacity is low enough. The edge carries the radius.
      */
      map.addSource('ap-uncertainty', {
        type: 'geojson',
        data: { type: 'FeatureCollection', features: [] }
      });

      map.addLayer({
        id: 'ap-uncertainty-ring',
        type: 'line',
        source: 'ap-uncertainty',
        filter: ['==', ['get', 'kind'], 'ring'],
        paint: {
          // Amber where which side of the road is undetermined, grey where the
          // position is single-valued and only imprecise. Two different
          // statements, and painting them alike would collapse them into one.
          'line-color': ['case', ['get', 'ambiguous'], '#f59e0b', '#94a3b8'],
          'line-width': 1,
          'line-opacity': 0.45,
          'line-dasharray': [2, 2]
        }
      });

      /*
        The second candidate and its line are hidden until an access point is
        selected, and then drawn for that one only. Drawn for every ambiguous
        access point at once they were a fifth kind of circle on a map that
        already had four. See the focus effect below.
      */
      map.addLayer({
        id: 'ap-uncertainty-link',
        type: 'line',
        source: 'ap-uncertainty',
        filter: ['==', ['get', 'kind'], 'link'],
        layout: { visibility: 'none' },
        paint: {
          // The line is what stops the second candidate being read as another
          // radio on the next street. It is the same transmitter.
          'line-color': '#f59e0b',
          'line-width': 1,
          'line-opacity': 0.5,
          'line-dasharray': [1, 2]
        }
      });

      /*
        Hollow, like the report draws it, because a filled mark of the same size
        would be counted as a second access point -- and in its access point's
        own shape and colour, so it reads as that radio's other place. Under
        the marks, as before; `addApLayers` registers the images both use.
      */
      addApLayers(map, { heatmap: enableHeatmap });

      map.addLayer({
        id: 'ap-uncertainty-mirror',
        type: 'symbol',
        source: 'ap-uncertainty',
        filter: ['==', ['get', 'kind'], 'mirror'],
        layout: mirrorMarkLayout(0.6) as any,
        paint: MIRROR_MARK_PAINT as any
      }, 'aps-low-risk');
      // Where the selected access point was heard from, under the dots.
      addFocusLayers(map, 'aps-low-risk');

      // 3D terrain, skipped while the basemap is degraded — the terrain tiles
      // are remote too, so asking for them when the network is already known to
      // be unavailable only produces more failed requests.
      if (enable3DBuildings && !fallback.isActive()) addTerrain(map);

      if (enableHeatmap) addHeatmapLayer(map, 'ap-uncertainty-ring');

    };

    /**
     * Idempotent, re-entrancy safe wrapper. `addSource` re-fires `styledata`
     * synchronously, and a style swap silently drops every source we own, so
     * 'aps-data' is used as the sentinel for "our layers exist on this style".
     */
    let registering = false;

    const ensureDataLayers = () => {
      if (disposed || registering) return;
      if (!map.isStyleLoaded()) return;
      if (map.getSource('aps-data')) return;
      registering = true;
      try {
        registerDataLayers();
        fallback.layersRegistered();
        // Tell the data effects to re-apply the current track + contacts.
        setLayersReady(v => v + 1);
      } catch (err) {
        console.error('[MapView] Failed to register map data layers:', err);
      } finally {
        registering = false;
      }
    };

    // A style that fails, a source that keeps failing, a request that hangs:
    // the same handling as the Reports map. See basemapFallback.ts.
    const fallback = attachBasemapFallback(map, {
      styleName: mapStyle,
      startOffline,
      online: isOnline,
      sentinelSource: 'aps-data',
      onFault: setBasemapFault,
      addProtocol,
      tag: 'MapView',
    });

    map.on('load', ensureDataLayers);
    map.on('styledata', ensureDataLayers);
    map.on('idle', ensureDataLayers);

    // --- GeoJSON Hover Interactions (registered once per map instance; MapLibre
    // --- tolerates layer-scoped listeners bound before the layer exists) ---
    const handleMouseEnter = (e: any) => {
      map.getCanvas().style.cursor = 'crosshair';
      if (!e.features || e.features.length === 0 || !popupRef.current) return;
      
      const props = e.features[0].properties;
      // Drives the uncertainty ring in HOVER mode.
      setHoveredBssid(typeof props?.bssid === 'string' ? props.bssid : null);
      const coords = e.features[0].geometry.coordinates.slice();

      // If multiple points overlap, it's fine, we show the top one
      while (Math.abs(e.lngLat.lng - coords[0]) > 180) {
        coords[0] += e.lngLat.lng > coords[0] ? 360 : -360;
      }

      // With this map's ring limit, so a radius too wide to draw says so.
      popupRef.current.setLngLat(coords as [number, number]).setHTML(apPopupHtml({ ...props, ringLimitM: RING_LIMIT_M })).addTo(map);
    };

    const handleMouseLeave = () => {
      map.getCanvas().style.cursor = '';
      if (popupRef.current) popupRef.current.remove();
      setHoveredBssid(null);
    };

    /*
      The hollow mark needs to be able to say what it is.

      Unlabelled, a hollow mark 80 m from a filled one is read as another access point
      — which is the opposite of the truth. It is the same transmitter, in the
      place the survey geometry cannot rule out.
    */
    const handleMirrorEnter = (e: any) => {
      map.getCanvas().style.cursor = 'help';
      if (!e.features || e.features.length === 0 || !popupRef.current) return;
      const props = e.features[0].properties;
      const coords = e.features[0].geometry.coordinates.slice();
      popupRef.current.setLngLat(coords as [number, number]).setHTML(mirrorPopupHtml(props)).addTo(map);
    };
    map.on('mouseenter', 'ap-uncertainty-mirror', handleMirrorEnter);
    map.on('mouseleave', 'ap-uncertainty-mirror', handleMouseLeave);

    map.on('mouseenter', 'aps-low-risk', handleMouseEnter);
    map.on('mouseleave', 'aps-low-risk', handleMouseLeave);
    map.on('mouseenter', 'aps-high-risk', handleMouseEnter);
    map.on('mouseleave', 'aps-high-risk', handleMouseLeave);

    /*
      Selecting from the map. A click on a dot selects it, which opens the
      drawer and focuses the map on it, as a row in the scan feed does. A click
      on empty map leaves the selection.

      MapLibre hands the layer handlers and the map-wide one the same event, the
      layer handlers first because they are registered first, so the map-wide
      one can tell a click on a mark from a click on nothing.
    */
    const handleDotClick = (e: any) => {
      markClickRef.current = e?.originalEvent ?? e;
      const bssid = e?.features?.[0]?.properties?.bssid;
      if (typeof bssid === 'string' && bssid) useUIStore.getState().setSelectedBssid(bssid);
    };
    const handleMarkClick = (e: any) => { markClickRef.current = e?.originalEvent ?? e; };
    map.on('click', 'aps-low-risk', handleDotClick);
    map.on('click', 'aps-high-risk', handleDotClick);
    map.on('click', 'ap-uncertainty-mirror', handleMarkClick);
    map.on('click', (e: any) => {
      if ((e?.originalEvent ?? e) === markClickRef.current) return;
      if (isMarkerClick(e)) return;
      if (useUIStore.getState().selectedBssid) useUIStore.getState().setSelectedBssid(null);
    });

    /*
      A drag is the operator looking somewhere else, so it ends following. A
      zoom does not: while following, it happens around the vehicle (below), so
      the vehicle stays where it was and there is nothing to break.
    */
    map.on('dragstart', () => {
      setAutoFollow(false);
    });

    /*
      Zoom around the vehicle while following. Applied here as well as in the
      effect below because a rebuilt map starts with MapLibre's defaults.
      MapLibre's double-click zoom always zooms at the point clicked, so while
      following it is off (see `applyFollowZoom`) and a double click zooms here,
      around the centre -- onto the drawn vehicle, so a recentre the double
      click interrupted is finished by it.
    */
    applyFollowZoom(map, followingRef.current);
    centredRef.current = null;
    map.on('dblclick', (e: any) => {
      if (!followingRef.current) return;
      const at = holdRef.current.shown;
      map.easeTo({
        zoom: followDoubleClickZoom(map.getZoom(), !!e?.originalEvent?.shiftKey),
        ...(at ? { center: at } : {}),
      });
    });

    return () => {
      disposed = true;
      fallback.dispose();
      if (mapRef.current) {
        mapRef.current.remove();
        mapRef.current = null;
      }
    };
  }, [mapStyle, enable3DBuildings, enableHeatmap, basemapRetry]);

  // Handle Vehicle Skin Updates
  useEffect(() => {
    if (egoVehicleNodeRef.current) {
      const bgUrl = egoVehicle.includes('.') ? egoVehicle : `${egoVehicle}.png`;
      egoVehicleNodeRef.current.style.backgroundImage = `url('/map/vehicles/${bgUrl}')`;
    }
  }, [egoVehicle]);

  // Handle Pulse Animation state
  useEffect(() => {
    if (egoPulseRef.current) {
      if (scanning) {
        egoPulseRef.current.classList.remove('opacity-0');
        egoPulseRef.current.classList.add('opacity-100');
      } else {
        egoPulseRef.current.classList.add('opacity-0');
        egoPulseRef.current.classList.remove('opacity-100');
      }
    }
  }, [scanning]);

  /*
    Where the vehicle is drawn: the accepted fix, held while the vehicle is
    stopped. Display only -- the track and the database are fed elsewhere, from
    the fixes themselves, and this changes none of it.
  */
  useEffect(() => {
    // One rule for what counts as a fix. `!latitude || !longitude` hid the vehicle
    // on the equator and on the prime meridian.
    const fix = coordinatePair(latitude, longitude);
    const next = stepVehicleHold(holdRef.current, {
      at: fix ? [fix.lon, fix.lat] : null,
      speedKmh: speed,
      floorM: gpsStepFloorM(hdop),
      now: Date.now(),
    });
    holdRef.current = next;
    setVehicleAt(prev => (sameLonLat(prev, next.shown) ? prev : next.shown));
  }, [latitude, longitude, speed, hdop]);

  // The ego marker, at the drawn position.
  useEffect(() => {
    const marker = egoMarkerRef.current;
    if (!mapRef.current || !marker) return;

    // Hide ego vehicle during archive viewing
    if (viewingMissionId) {
       marker.getElement().style.display = 'none';
       return;
    }
    marker.getElement().style.display = 'flex';

    if (!vehicleAt) {
      // No fix, no vehicle. See the note where the marker is created.
      marker.getElement().style.visibility = 'hidden';
      return;
    }
    marker.getElement().style.visibility = 'visible';
    marker.setLngLat(vehicleAt);
    // `layersReady` included so the freshly-created ego marker is moved off
    // MAP_DEFAULT_CENTER immediately after a map rebuild, rather than waiting
    // for the next GPS tick (which never arrives in archive review).
  }, [vehicleAt, viewingMissionId, layersReady]);

  /*
    Which way it points: the reported heading while moving, the last one while
    too slow for course over ground to mean anything (`displayHeading`). Its own
    effect, so a turn of the icon never moves the map.
  */
  useEffect(() => {
    headingRef.current = displayHeading(heading, speed, headingRef.current);
    egoMarkerRef.current?.setRotation(headingRef.current ?? 0);
  }, [heading, speed, layersReady]);

  /*
    Keep the vehicle in the centre while following: once per change of the drawn
    position, and once on starting to follow. Not on a heading, a selection
    cleared or a re-render -- each of those used to ease the map back to the car,
    which after a zoom at the pointer was the car sliding across the screen.
  */
  useEffect(() => {
    const map = mapRef.current;
    if (!map || !following || selectedBssid || !vehicleAt) {
      centredRef.current = null;
      return;
    }
    const key = `${vehicleAt[0]},${vehicleAt[1]}`;
    if (centredRef.current === key) return;
    centredRef.current = key;
    map.easeTo({ center: vehicleAt });
  }, [vehicleAt, following, selectedBssid, layersReady]);

  // Zoom around the vehicle while following, at the pointer otherwise.
  useEffect(() => {
    followingRef.current = following;
    if (mapRef.current) applyFollowZoom(mapRef.current, following);
  }, [following, layersReady]);

  // Track connectivity — a HINT only, used for the initial style choice and to
  // explain the degraded state. The error handler remains the authority.
  useEffect(() => {
    const goOnline = () => setIsOnline(true);
    const goOffline = () => setIsOnline(false);
    window.addEventListener('online', goOnline);
    window.addEventListener('offline', goOffline);
    return () => {
      window.removeEventListener('online', goOnline);
      window.removeEventListener('offline', goOffline);
    };
  }, []);

  // Handle GPS Path line updates.
  // `layersReady` is a dependency so the trail is re-applied after any map
  // rebuild (style / 3D / heatmap toggle) or offline fallback, instead of
  // waiting for the next GPS fix — which never comes on an archived mission.
  useEffect(() => {
    if (!mapRef.current) return;
    const map = mapRef.current;

    /*
      Broken where nothing was recorded, and steadied where the rig crawled:
      src/lib/track.ts. A path with no times (a test, or a store set by hand)
      is drawn whole, as it always was.
    */
    const updateSource = () => {
      setTrackData(map, pathCoords.length > 1
        ? drawTrack({ coords: pathCoords, times: pathTimes.length === pathCoords.length ? pathTimes : null, pauses: pathPauses })
        : null);
    };

    // No `map.once('load', ...)` here: the sources are guaranteed to exist by
    // the time `layersReady` bumps, and one-shot listeners piled up per effect
    // run while the map was unloaded.
    updateSource();
  }, [pathCoords, pathTimes, pathPauses, layersReady]);

  // Handle FitBounds when loading an archive (re-framed after a map rebuild too,
  // so switching to satellite view for a report screenshot keeps the framing)
  useEffect(() => {
    if (viewingMissionId && pathCoords.length > 1 && mapRef.current) {
      const bounds = new maplibregl.LngLatBounds();
      pathCoords.forEach(coord => bounds.extend(coord));
      mapRef.current.fitBounds(bounds, { padding: 50, duration: 2000 });
    }
  }, [viewingMissionId, layersReady]);

  // Handle Map AP Data updates (also re-applied on every `layersReady` bump)
  useEffect(() => {
    if (!mapRef.current) return;
    const map = mapRef.current;
    
    const updateAPSource = () => {
      const source = map.getSource('aps-data') as maplibregl.GeoJSONSource;
      if (!source) return;

      const features: any[] = [];
      /*
        The access points that survived the filter, kept so the uncertainty
        overlay is built from exactly the marks that are on the map. Built from a
        second pass over `accessPoints` and the rings would annotate radios the
        filter had just hidden.
      */
      const plotted: any[] = [];
      /** Each plotted radio's mark, for its second candidate's hollow copy. */
      const marks = new Map<string, ApMark>();
      accessPoints.forEach(ap => {
        /*
          `coordinatePair`, the rule every other map and export uses. This
          checked `!= null` and `isNaN`, which exactly 0, 0 -- the value an
          absent column decays into -- passes, so the radio was drawn in the
          Gulf of Guinea while the uncertainty overlay beside it said it had no
          position. A latitude of 95 was drawn too.
        */
        const pair = coordinatePair(ap.latitude, ap.longitude);
        if (pair) {
          const { lat, lon } = pair;

          // Unresolved positions are grouped below instead of plotted here. All
          // of them sit on the receiver -- measured at 1.6 m apart across twelve
          // transmitters 30 to 300 m away -- so drawing them individually stacks
          // them into one unreadable pile that still reads as N separate places.
          if (ap.location_resolved === false) return;

          let show = true;
          /*
            The rule set, not `is_vulnerable || OPEN`.

            The report's map derives this from `assessAccessPoint` + `worstOf`
            under a comment saying "so a marker's colour and its row's severity
            cannot disagree"; this map asked a different question, so a WPA2
            network the rule set raises a HIGH finding against without the engine
            having set `is_vulnerable` was green here and red in the document made
            from the same mission -- and the RISK filter kept different sets.

            Once per access point per batch: the mark (colour and shape, see
            src/lib/apMarks.ts) and the RISK split both come from this one call.
          */
          const mark = apMark(ap, !!ap.simulated);
          const isHighRisk = isHighRiskSeverity(mark.severity);

          if (!passesMapFilter(mapFilter, ap, isHighRisk)) show = false;

          if (show) {
            plotted.push(ap);
            marks.set(ap.bssid, mark);
            features.push({
              // The id `updateData` diffs by; see `FeatureLedger`.
              id: ap.bssid,
              type: 'Feature',
              properties: {
                bssid: ap.bssid,
                ssid: ap.ssid,
                rssi: ap.rssi,
                // Whether there is a reading at all, for the heatmap's filter.
                // `rssi` is nullable and the weight expression cannot say so.
                hasReading: finiteNumber(ap.rssi) !== null,
                vendor: ap.vendor,
                encryption: ap.encryption,
                isHighRisk,
                // The mark: colour from the worst finding's severity, shape
                // from its kind. The popup names the severity too.
                severity: mark.severity,
                shape: mark.shape,
                /*
                  Carried so the popup can qualify the dot it is describing.

                  A dot is an assertion, and these three columns are what the
                  report prints beside the same coordinate. Reaching `MapView` on
                  every feature and never being read is how the screen came to be
                  more confident than the document made from it.

                  `?? null` rather than omitted: MapLibre serialises feature
                  properties through the style, and an absent key and a null one
                  are not distinguishable on the way out, so the popup has to
                  treat null as "not stated" either way.
                */
                locationErrorM: finiteNumber(ap.location_error_m),
                ambiguous: isMirrorAmbiguous(ap),
                mirrorDistanceM: apMirror(ap)?.distanceM ?? null,
                locationMethod: ap.location_method ?? null,
                // Always true in this source -- unresolved access points returned
                // above and are grouped into counted markers instead. Stated
                // explicitly because the same qualifier serves the selection
                // popup, which reads the record directly and can see a false one.
                resolved: true,
                // Which device it is on, and whether it was placed with it.
                ...apDeviceFacts(ap),
              },
              geometry: {
                type: 'Point',
                coordinates: [lon, lat]
              }
            });
          }
        }
      });

      applyPlan(source, apLedgerRef.current);
      function applyPlan(target: maplibregl.GeoJSONSource, ledger: FeatureLedger, data = features) {
        /*
          Only what changed goes to the worker. Rebuilding is cheap; handing the
          worker every ring of a 10,000-AP survey was 24 MB per batch. See
          src/lib/map/featureDiff.ts.
        */
        const plan = ledger.plan(target, data);
        if (plan.kind === 'full') {
          void target.setData(plan.data);
        } else if (plan.kind === 'diff') {
          target.updateData(plan.diff).catch((err: unknown) => {
            // A refused diff leaves the source in an unknown state: the next
            // batch replaces it whole.
            console.warn('[Map] incremental update refused; replacing the source next batch:', err);
            ledger.reset();
          });
        }
      }

      /*
        The rings and the second candidates, from the same columns the report
        reads and through the same helpers, so the live map and the document
        cannot disagree about one mission again.
      */
      const uncertainty: UncertaintyFeatures = uncertaintyFeatures(plotted, { markOf: ap => marks.get(ap.bssid) });
      const uncertaintySource = map.getSource('ap-uncertainty') as maplibregl.GeoJSONSource;
      if (uncertaintySource) {
        // A ring, a link and a mirror can all belong to one radio, so the id
        // carries the kind.
        const ringFeatures = uncertainty.features.map((f: any, i: number) => ({
          ...f,
          id: f.properties?.bssid ? `${f.properties.kind}:${f.properties.bssid}` : `${f.properties?.kind}:#${i}`,
        }));
        applyPlan(uncertaintySource, ringLedgerRef.current, ringFeatures);
      }
      setUncertaintyNote(uncertaintyCaveat(uncertainty));
    };

    /*
      One marker per place the operator stood, not one per access point. The
      reasoning, and the grid, are in src/lib/map/unresolvedGroups.ts, which the
      report's map uses too.
    */
    const updateUnresolved = () => {
      for (const m of unresolvedMarkersRef.current) m.remove();
      unresolvedMarkersRef.current = [];
      unresolvedGroupsRef.current = [];

      // The same rule as the plotted marks, so a grouped count and a dot
      // cannot disagree about which radios are the ones to look at.
      const groups = groupUnresolved(
        accessPoints.values(),
        ap => apMark(ap, !!ap.simulated),
        (ap, high) => passesMapFilter(mapFilter, ap, high),
      );
      setUnresolvedCount(groups.reduce((sum, g) => sum + g.n, 0));
      setMovingCount(groups.reduce((sum, g) => sum + g.moving, 0));

      for (const g of groups) {
        const el = spreadUnresolved ? spreadGroupElement(g) : unresolvedGroupElement(g);
        unresolvedGroupsRef.current.push({ el, bssids: g.aps.map(a => String(a.bssid).toUpperCase()), spread: spreadUnresolved });
        unresolvedMarkersRef.current.push(
          new maplibregl.Marker({ element: el })
            .setLngLat([g.lon, g.lat])
            .addTo(map)
        );
      }
      // New elements: give them the current selection's focus.
      paintUnresolvedFocus();
    };
    // Same as the GPS path: driven by `layersReady`, never by a one-shot
    // `load` listener (those accumulated one per effect run).
    updateAPSource();
    updateUnresolved();
    return () => {
      for (const m of unresolvedMarkersRef.current) m.remove();
      unresolvedMarkersRef.current = [];
    };
  }, [accessPoints, mapFilter, layersReady, spreadUnresolved]);

  /*
    Focus on the selected access point.

    Every other dot fades, the selected one is ringed in white and drawn larger,
    only its ring and its second candidate are drawn, and the places it was heard
    from are points. Paint, filters and one small source: the access-point source
    is not rebuilt, which at 10,000 radios is the difference between a click and
    a pause. Leaving the selection -- Esc, the drawer's Close, the chip's X, a
    click on empty map -- sets every one of them back. The ring is the effect
    below, which the UNCERTAINTY RING control drives as well.
  */
  useEffect(() => {
    const map = mapRef.current;
    if (!map) return;
    applyApFocus(map, selectedBssid, !!enableHeatmap);
    const kind = (k: string) => ['==', ['get', 'kind'], k];
    for (const [id, k] of [['ap-uncertainty-link', 'link'], ['ap-uncertainty-mirror', 'mirror']] as const) {
      if (!map.getLayer(id)) continue;
      map.setFilter(id, (selectedBssid ? ['all', kind(k), isBssid(selectedBssid)] : kind(k)) as any);
      map.setLayoutProperty(id, 'visibility', selectedBssid ? 'visible' : 'none');
    }
    paintUnresolvedFocus();
    if (prevSelectedRef.current && !selectedBssid) popupRef.current?.remove();
    prevSelectedRef.current = selectedBssid;
  }, [selectedBssid, layersReady, enableHeatmap]);

  /*
    The rings UNCERTAINTY RING asks for: the focused or hovered access point's,
    every one, or none. A layer filter, so a hover rebuilds no geometry. The
    rings over `RING_LIMIT_M` are not in the source at all.
  */
  useEffect(() => {
    const map = mapRef.current;
    if (!map || !map.getLayer('ap-uncertainty-ring')) return;
    const ring = ['==', ['get', 'kind'], 'ring'];
    const drawn = ringsDrawn(ringMode, selectedBssid, hoveredBssid);
    map.setLayoutProperty('ap-uncertainty-ring', 'visibility', drawn === 'none' ? 'none' : 'visible');
    map.setFilter('ap-uncertainty-ring', (
      drawn === 'all' || drawn === 'none' ? ring
      // An empty BSSID matches nothing, which is what HOVER means with no hover.
      : ['all', ring, drawn.bssid ? isBssid(drawn.bssid) : ['==', ['get', 'bssid'], '__none__']]
    ) as any);
  }, [ringMode, selectedBssid, hoveredBssid, layersReady]);

  // Where the selected access point was heard from: the sightings the store
  // keeps for its estimate, redrawn only when they change.
  useEffect(() => {
    const map = mapRef.current;
    if (!map) return;
    const history = selectedBssid ? observationsOf(accessPoints.get(selectedBssid)) : null;
    const drawn = drawnReadingsRef.current;
    if (drawn.history === history && drawn.epoch === layersReady) return;
    drawnReadingsRef.current = { history, epoch: layersReady };
    setFocusReadings(map, history ? readingsOf(history) : []);
  }, [selectedBssid, accessPoints, layersReady]);

  // Handle Target Selection FlyTo
  useEffect(() => {
    if (!mapRef.current || !selectedBssid) return;
    
    // Disable auto-follow when manually inspecting a target to prevent camera tug-of-war
    setAutoFollow(false);

    // Fetch the AP directly to avoid putting accessPoints in the dependency array
    const ap = useMissionStore.getState().accessPoints.get(selectedBssid);
    // The same coordinate rule as everywhere else, instead of `ap.latitude &&
    // ap.longitude` -- which also rejected the equator and the prime meridian.
    const target = ap ? coordinatePair(ap.latitude, ap.longitude) : null;
    if (ap && target) {
      // Fly map to the exact target location
      mapRef.current.flyTo({
        center: [target.lon, target.lat],
        zoom: 17,
        essential: true,
        duration: 1500
      });

      // Auto-open Popup to highlight selection
      if (popupRef.current) {
        // The hover popup's builder: selecting a row from the scan feed, which
        // is how an operator usually arrives at a radio, says the same things.
        popupRef.current
          .setLngLat([target.lon, target.lat])
          .setHTML(apPopupHtml({ ...apPopupFacts(ap, !!ap.simulated), ringLimitM: RING_LIMIT_M }))
          .addTo(mapRef.current);
      }
    }
  }, [selectedBssid]);

  // HTML Marker logic has been removed. Using pure GeoJSON rendering for performance and exact location accuracy.

  return (
    <div className="relative glass-card overflow-hidden h-full bg-space-950">
      {/* Map Header */}
      <div className="absolute top-0 left-0 right-0 z-10 flex items-center justify-between px-4 pr-12 py-2 bg-gradient-to-b from-space-900/90 to-transparent pointer-events-none">
        <div className="flex items-center gap-2">
          {gpsLocked ? (
             <div className="w-1.5 h-1.5 rounded-full bg-signal-strong animate-pulse-slow" />
          ) : scanning ? (
             <div className="w-1.5 h-1.5 rounded-full bg-risk-high animate-pulse" />
          ) : (
            <div className="w-1.5 h-1.5 rounded-full bg-gray-600" />
          )}
          <span className="text-xs text-tactical text-gray-300 tracking-wider">SURVEY MAP</span>
        </div>

        {/* Fullscreen Toggle */}
        <button 
          onClick={() => toggleDashboardFocus('map')}
          className="text-gray-400 hover:text-white transition-colors p-1.5 z-20 pointer-events-auto bg-space-950/80 rounded border border-space-500/30 backdrop-blur-sm hover:bg-space-800 shadow-lg mt-1 mr-1"
          title={mapFullscreen ? "Collapse Map" : "Expand Map"}
        >
          {mapFullscreen ? (
            <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M8 3v3a2 2 0 0 1-2 2H3m18 0h-3a2 2 0 0 1-2-2V3m0 18v-3a2 2 0 0 1 2-2h3M3 16h3a2 2 0 0 1 2 2v3"/></svg>
          ) : (
            <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M15 3h6v6M9 21H3v-6M21 3l-7 7M3 21l7-7"/></svg>
          )}
        </button>
      </div>

      {/* Map Container */}
      <div ref={mapContainer} className={`w-full h-full min-h-[300px] transition-opacity duration-700 ${scanning && !gpsLocked ? 'opacity-30 mix-blend-luminosity' : 'opacity-100'}`} />

      {/*
          The top-left column, under the title: the route advice and the focus
          chip, stacked so neither can slide under the other.
      */}
      <div className="absolute top-9 left-3 z-20 max-w-[60%] flex flex-col items-start gap-1.5 pointer-events-none">
      {/* Whether the route is placing access points well, while it can still be acted on. */}
      <RouteAdvice />

      {/* What the map is focused on, and the way out of it. */}
      {selectedBssid && (() => {
        const ap = accessPoints.get(selectedBssid);
        const ssid = typeof ap?.ssid === 'string' && ap.ssid.trim() ? ap.ssid : 'hidden network';
        const places = readingsOf(observationsOf(ap)).length;
        // What its own ring will not show: too wide to draw, or no radius at all.
        const ringNote = ringNoteOf(ap, RING_LIMIT_M);
        return (
          <div data-testid="map-focus-chip" className="max-w-full flex items-center gap-2 rounded px-2.5 py-1 bg-space-900/90 border border-neon-400/50 backdrop-blur-sm pointer-events-auto">
            <span className="text-[10px] font-tactical tracking-widest text-neon-300 shrink-0">FOCUS</span>
            <span className="min-w-0 truncate text-[10px] font-mono text-gray-200">
              {ssid} <span className="text-gray-500">{selectedBssid}</span>
            </span>
            <span data-testid="map-focus-readings" className="shrink-0 text-[10px] font-mono text-gray-500">
              {places > 0 ? `heard from ${places} place${places === 1 ? '' : 's'}` : 'no readings in memory'}
            </span>
            {ringNote && (
              <span data-testid="map-focus-ring" className="shrink-0 text-[10px] font-mono text-amber-400/90">{ringNote}</span>
            )}
            <button
              type="button"
              onClick={() => useUIStore.getState().setSelectedBssid(null)}
              aria-label="Leave focus"
              title="Show every access point again (Esc)"
              className="shrink-0 text-gray-400 hover:text-white transition-colors"
            >
              <svg xmlns="http://www.w3.org/2000/svg" className="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round"><path d="M18 6 6 18M6 6l12 12" /></svg>
            </button>
          </div>
        );
      })()}
      </div>

      {/* Degraded basemap indicator — the map is the offline grid or the
          installed archive, and the scan is untouched. Never implies the scan
          or recording has failed. The second line names neither backdrop: it
          used to say "the offline grid" over a full offline street map. */}
      {basemapFault && (
        <div className="absolute top-9 left-1/2 -translate-x-1/2 z-30 max-w-[92%] pointer-events-auto">
          <div className="flex items-start gap-2.5 px-3 py-2 rounded border border-signal-fair/50 bg-space-950/90 backdrop-blur-sm shadow-lg">
            <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4 shrink-0 mt-0.5 text-signal-fair" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <path d="M12 2 2 21h20L12 2z" />
              <line x1="12" y1="9" x2="12" y2="14" />
              <line x1="12" y1="17.5" x2="12" y2="17.5" />
            </svg>
            <div className="min-w-0">
              <div className="text-[11px] font-tactical tracking-widest text-signal-fair">
                BASEMAP DEGRADED{isOnline ? '' : ' — NO NETWORK'}
              </div>
              <div className="text-[10px] font-mono text-gray-300 mt-0.5 leading-snug">
                {basemapFault}
              </div>
              <div className="text-[10px] font-mono text-signal-strong mt-1 leading-snug">
                Scanning, GPS logging and recording are UNAFFECTED — contacts and
                track are drawn as usual.
              </div>
            </div>
            <button
              onClick={() => {
                forceRemoteRef.current = true;
                setBasemapRetry(v => v + 1);
              }}
              className="shrink-0 self-center px-2 py-1 text-[9px] font-tactical tracking-widest rounded border border-space-500/50 text-gray-300 hover:text-white hover:border-gray-400 transition-colors"
              title="Rebuild the map and retry the remote basemap"
            >
              RETRY
            </button>
          </div>
        </div>
      )}

      {/* NO FIX Overlay */}
      {scanning && !gpsLocked && (
        <div className="absolute inset-0 pointer-events-none flex flex-col items-center justify-center bg-space-950/40 backdrop-blur-[2px] z-20">
           <svg className="w-12 h-12 text-risk-critical animate-spin-slow mb-4 opacity-80" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1">
             <circle cx="12" cy="12" r="10" strokeDasharray="16 16" />
             <path d="M12 2v4M12 18v4M4.93 4.93l2.83 2.83M16.24 16.24l2.83 2.83M2 12h4M18 12h4" />
           </svg>
           <div className="text-risk-high font-tactical tracking-widest text-lg animate-pulse">WAITING FOR GPS FIX</div>
           <div className="text-gray-400 font-mono text-xs mt-2">Wi-Fi is still being recorded. Positions are added once the receiver has a fix.</div>
        </div>
      )}

      {/* Crosshair: only while the map is following the vehicle, when the
          centre of the map *is* the vehicle. Otherwise it marked an arbitrary
          point and read as a target. */}
      {following && (
        <div data-testid="map-crosshair" className="absolute inset-0 pointer-events-none flex items-center justify-center z-10">
          <div className="relative w-8 h-8">
            <div className="absolute top-0 left-1/2 -translate-x-1/2 w-px h-2.5 bg-space-500/40" />
            <div className="absolute bottom-0 left-1/2 -translate-x-1/2 w-px h-2.5 bg-space-500/40" />
            <div className="absolute left-0 top-1/2 -translate-y-1/2 h-px w-2.5 bg-space-500/40" />
            <div className="absolute right-0 top-1/2 -translate-y-1/2 h-px w-2.5 bg-space-500/40" />
          </div>
        </div>
      )}

      {/* Nothing to show yet: say what puts something here. */}
      {!scanning && !viewingMissionId && accessPoints.size === 0 && (
        <div data-testid="map-empty" className="absolute inset-0 pointer-events-none flex items-center justify-center z-10">
          <div className="px-4 py-3 rounded-lg bg-space-950/80 border border-space-500/30 backdrop-blur-sm text-center max-w-xs">
            <div className="text-xs font-tactical tracking-widest text-gray-300">NO SURVEY ON THE MAP</div>
            <div className="text-[11px] font-mono text-gray-500 mt-1 leading-relaxed">
              Press Start Scan to begin one, or open one from Past Surveys.
            </div>
          </div>
        </div>
      )}

      {/*
          Map Controls Container.

          A column, not a row with the key panel inside one of its cells. The panel
          is 252px wide and about 200px tall and it opened upward from inside the
          left-hand cell, which put it across the MAP FILTER buttons sitting beside
          that cell -- the kind of overlap that depends on the panel's height and so
          survives a quick look at one viewport. Giving it its own row above the
          controls makes the collision impossible rather than unlikely.
      */}
      {/*
          The row is about 800px of buttons and did not wrap: in a narrow
          window it ran off the left edge of the map. It now wraps, right-aligned,
          inside the map's width.
      */}
      <div data-testid="map-controls" className="absolute bottom-4 right-4 z-20 flex flex-col items-end gap-2 pointer-events-none max-w-[calc(100%-2rem)]">
        {showKey && <MapKeyPanel onClose={() => setShowKey(false)} />}
        <div className="flex flex-wrap justify-end items-end gap-3 max-w-full">
        {/*
            What the marks mean.

            Every row describes one thing that is actually drawn, and each swatch is
            built from the same colours and dash pattern as the layer that draws it
            -- a key painted from memory is a second source of truth and would
            drift from the map it describes. The wording says what a mark *claims*
            rather than what it looks like, because that is the part an operator
            cannot infer from the screen.
        */}
        <button
            onClick={() => setShowKey(v => !v)}
            className={`pointer-events-auto px-2.5 py-1.5 text-[10px] font-tactical tracking-widest rounded border transition-colors shadow-lg backdrop-blur-sm ${
              showKey
                ? 'bg-space-700 border-space-500/50 text-white'
                : 'bg-space-900/90 border-space-500/30 text-gray-400 hover:text-gray-200'
            }`}
            title="What the marks on this map mean"
          >
            KEY
          </button>
        {/* Why a mark is the shape and colour it is: the rules, read from the code. */}
        <button
            data-testid="criteria-open"
            onClick={() => setCriteria({ section: 'marks' })}
            className="pointer-events-auto px-2.5 py-1.5 text-[10px] font-tactical tracking-widest rounded border transition-colors shadow-lg backdrop-blur-sm bg-space-900/90 border-space-500/30 text-gray-400 hover:text-gray-200"
            title="How each access point is rated: the rules behind every shape, colour and severity"
          >
            CRITERIA
          </button>

        {/* Which rings are drawn; under it, in ALL, what ALL leaves out. */}
        <UncertaintyRingControl mode={ringMode} onChange={setRingMode} caveat={uncertaintyNote} />

        {/* Geospatial Map Filters */}
        <div className="flex flex-col items-end gap-1.5 pointer-events-auto">
          <div className="text-[10px] font-tactical text-gray-400 mb-1 mr-1 tracking-widest drop-shadow-md">MAP FILTER</div>
          <div className="flex bg-space-900/90 backdrop-blur-sm border border-space-500/30 rounded-lg p-1 shadow-lg w-max">
            {FILTER_BUTTONS.map(({ filter, label, on, idle }) => (
              <button
                key={filter}
                data-testid={`map-filter-${filter}`}
                onClick={() => setMapFilter(filter)}
                aria-pressed={mapFilter === filter}
                title={`${filterCounts[filter]} access point(s) with a position on the map`}
                className={`px-3 py-1.5 text-[10px] font-tactical rounded transition-colors flex items-center gap-1.5 ${mapFilter === filter ? `${on} shadow-sm` : `text-gray-400 ${idle}`}`}
              >
                {label}
                {/* A zero is shown, dimmed: "none found" is the answer. */}
                <span className={`font-mono tabular-nums ${filterCounts[filter] === 0 ? 'opacity-40' : 'opacity-80'}`}>
                  {filterCounts[filter]}
                </span>
              </button>
            ))}
            {/* Only when there is something to spread: radios heard from a
                spot the receiver never moved far enough from to locate them. */}
            {unresolvedCount > 0 && (
              <>
                <div className="w-px bg-space-500/40 mx-1 my-1" />
                <button
                  data-testid="spread-toggle"
                  onClick={() => setSpreadUnresolved(v => !v)}
                  aria-pressed={spreadUnresolved}
                  title={spreadUnresolved
                    ? 'Group the unlocated access points back into one counted marker per spot.'
                    : `Spread the ${unresolvedCount} unlocated access point(s)${movingCount > 0 ? ` (${unresolvedCount - movingCount} not located, ${movingCount} moving with the rig)` : ''} into individual dots around the spot they were heard from, so each can be clicked. Their positions are still unknown: the ring is only an arrangement.`}
                  className={`px-3 py-1.5 text-[10px] font-tactical rounded transition-colors ${spreadUnresolved ? 'bg-space-700 text-white shadow-sm' : 'text-gray-400 hover:text-gray-200'}`}
                >
                  {spreadUnresolved ? 'REGROUP' : 'SPREAD'}
                </button>
              </>
            )}
          </div>
        </div>

        {/*
            Following, in words. It was a round icon whose only change was a few
            extra spokes, so whether the map was following -- the thing that
            decides whether a zoom keeps the car in place -- had to be inferred.
            FOLLOWING while it is; FOLLOW, as the way back, once a drag has ended it.
        */}
        {gpsLocked && !viewingMissionId && (
          <button
            data-testid="map-follow"
            aria-pressed={autoFollow}
            onClick={() => {
              setAutoFollow(true);
              const fix = coordinatePair(latitude, longitude);
              const at: LonLat | null = vehicleAt ?? (fix ? [fix.lon, fix.lat] : null);
              if (at && mapRef.current) {
                // Centred here, so the follow effect does not ease over this flight.
                centredRef.current = `${at[0]},${at[1]}`;
                mapRef.current.flyTo({ center: at, zoom: 17, duration: 1000 });
              }
            }}
            className={`pointer-events-auto shrink-0 flex items-center gap-1.5 px-2.5 py-1.5 text-[10px] font-tactical tracking-widest rounded border transition-colors shadow-lg backdrop-blur-sm ${
              autoFollow
                ? 'bg-space-900/90 border-signal-strong/70 text-signal-strong'
                : 'bg-space-900/90 border-space-500/30 text-gray-400 hover:text-gray-200 hover:border-gray-400'
            }`}
            title={autoFollow
              ? 'Following the vehicle: it stays in the centre, and zooming keeps it there. Drag the map to look elsewhere.'
              : 'Follow the vehicle again: centre the map on it and keep it there.'}
          >
            <svg aria-hidden="true" xmlns="http://www.w3.org/2000/svg" className="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <circle cx="12" cy="12" r="8" />
              <circle cx="12" cy="12" r="3" fill={autoFollow ? 'currentColor' : 'none'} />
              <line x1="12" y1="1" x2="12" y2="4" />
              <line x1="12" y1="20" x2="12" y2="23" />
              <line x1="1" y1="12" x2="4" y2="12" />
              <line x1="20" y1="12" x2="23" y2="12" />
            </svg>
            {autoFollow ? 'FOLLOWING' : 'FOLLOW'}
          </button>
        )}
        </div>
      </div>

      <CriteriaPanel target={criteria} onClose={() => setCriteria(null)} />
    </div>
  );
}
