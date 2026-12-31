# Architecture and project layout

> **[← Back to the README](../README.md)** ·
> [Features](FEATURES.md) · [Install](INSTALL.md) · [Architecture](ARCHITECTURE.md) · [Testing](TESTING.md) · [Troubleshooting](TROUBLESHOOTING.md) ·
> [Engineering log](ENGINEERING_LOG.md) · [Playbook](PLAYBOOK.md) · [AP location methods](AP_LOCATION_METHODS.md) · [GPS & survey](GPS_AND_SURVEY.md)


How the three stacks fit together, where every file lives, and the two
pipelines whose behaviour is easiest to get wrong.

## System architecture

LOCKON utilizes a **"Decoupled Triple-Stack Architecture"**:

```
┌────────────────────────────────────────────────────────┐
│  Frontend (React 19 + Tailwind 4 + Zustand + Framer)   │
│  "Dark Tactical" UI - Unidirectional data flow for     │
│   high-frequency state updates (GPS ticks, AP batches) │
│  Location: Likelihood Grid / Track Pos / Multilateration│
└─────────────────────────┬──────────────────────────────┘
                          │ Tauri commands + engine:// events
┌─────────────────────────┴──────────────────────────────┐
│  Core (Tauri v2 / Rust)                                │
│  Owns the engine process (engine.rs), SQLite plugin +  │
│  transactions (db.rs), navigation guard, basemap.rs,   │
│  database backups, also before migrations (backup.rs), │
│  and its own log (app_log.rs)                          │
└─────────────────────────┬──────────────────────────────┘
                          │ Sidecar process: JSON lines on stdin/stdout
┌─────────────────────────┴──────────────────────────────┐
│  Engine (Python 3.13 - PyInstaller .exe)               │
│  ├─ scanner/wifi.py     → PyWiFi + EMA + Trend Detect  │
│  ├─ scanner/oui.py      → Scapy Manufdb (50k+ mfg)     │
│  ├─ scanner/lan.py      → LAN Recon (ARP, Ports, TTL)  │
│  ├─ scanner/smb_enum.py → NTLMSSP & EternalBlue checks │
│  ├─ scanner/ssl_check.py→ TLS Certificate Deep Scan    │
│  ├─ scanner/traceroute.py→ Visual Hop-by-Hop Trace     │
│  ├─ scanner/vlan_detect.py→ Segmentation (VLAN inferred)│
│  ├─ scanner/cve_db.py   → Offline Threat Intelligence  │
│  ├─ scanner/passive.py  → Passive LAN discovery        │
│  ├─ scanner/web_exposure.py → Exposed .env, .git, dumps│
│  ├─ scanner/vuln_engine.py → Modular vulnerability scan│
│  ├─ gps/reader.py       → NMEA 0183 + HDOP extraction  │
│  │    └─ Re-find by USB identity / name / NMEA probe   │
│  ├─ ipc/gps_track.py    → GPS loop + fix checks        │
│  │    ├─ HDOP Quality Filter (>5.0 = reject)           │
│  │    └─ Haversine Speed Outlier (>200km/h = reject)   │
│  └─ ipc/handler.py      → command router + event emit  │
└────────────────────────────────────────────────────────┘
```

## Project structure

> 📖 **[View the Operational Playbook (PLAYBOOK.md)](PLAYBOOK.md)** for detailed technical workflows on how SCAN, LAN AUDIT, the web exposure check and ANTENNA BENCHMARK execute under the hood.

> 📡 **[View the AP Location Methods Encyclopedia (AP_LOCATION_METHODS.md)](AP_LOCATION_METHODS.md)** for a deep dive into the mathematical models behind our Wardriving GPS tracking (Likelihood Grid, Track Position and Multilateration; GPR was removed in v2.0.6).

```
LOCKON-EWAC/
├── docs/                         # Technical documentation & Playbooks
│   ├── PLAYBOOK.md               # Architecture and Logic Flows
│   └── AP_LOCATION_METHODS.md    # Geolocation Algorithm Encyclopedia
├── src/                          # React Frontend
│   ├── components/
│   │   ├── layout/               # AppShell, Sidebar, TopBar, BackupWarning
│   │   ├── dashboard/            # MapView, ScanFeed, KpiGrid, Drawers
│   │   ├── intrusion/            # LAN audit page: HostList, drawer/, PassiveSigintView, TlsCertificatePanel
│   │   ├── reports/              # Archive list and table, ReportMap, ReplayPanel (replay + SAVE VIDEO), ExportMenu, PdfPreviewModal
│   │   ├── settings/             # The Settings cards, one file each, and SettingsDiagrams (how a setting works, drawn from its value)
│   │   └── common/               # ConfirmModal, Dialog, ErrorBoundary, MarkKey, CriteriaPanel, CriteriaDiagrams, MapChip, UncertaintyRingControl (shared UI components)
│   ├── hooks/                    # useKeyboardShortcuts
│   ├── pages/                    # Dashboard, LAN Audit (IntrusionPage), Reports, Settings
│   ├── stores/                   # Zustand state (7 stores; 4 use persist middleware)
│   │   ├── engineStore.ts        # Engine config (persisted to localStorage)
│   │   ├── missionStore.ts       # Wardriving APs & GPS trail
│   │   ├── intrusionStore.ts     # LAN audit hosts & sessions (sessionStorage, survives a reload)
│   │   ├── auditResultsStore.ts  # Finished LAN inspection results (sessionStorage)
│   │   ├── reportStore.ts        # Intel reports (SQLite-synced)
│   │   ├── passiveSigintStore.ts # Passive LAN discovery session state
│   │   ├── uiStore.ts            # UI preferences & visual settings (localStorage)
│   │   └── sessionPersist.ts     # sessionStorage for persist, safe when storage fails
│   ├── types/                    # TypeScript types (34 EngineCommands)
│   └── lib/                      # IPC, engine routing, persistence, rules, report building
│       ├── ipc.ts                # Engine IPC over the Rust host, with auto-reconnect
│       ├── engineRouter.ts       # 57 engine events -> stores (no React, no DOM); connection events + poll
│       ├── engineEvents/         #   the rest, one registrar per subject
│       │   ├── context.ts        #   store aliases + the hooks routing cannot do itself
│       │   ├── survey.ts         #   APs (WPS per row), GPS, survey stop/error/simulation
│       │   ├── scanHealth.ts     #   scan_stalled / scan_resumed: a radio that stopped scanning
│       │   ├── wifiFaults.ts     #   when the Wi-Fi stopped and came back, into the mission's record
│       │   ├── intrusion.ts      #   sweep progress/scope/hosts/diff + inspection results
│       │   ├── passive.ts        #   passive capture hosts/counts/state, whichever tab is shown
│       │   └── network.ts        #   net context, join/forget, audit profiles
│       ├── database.ts           # SQLite helper (getDb, query, execute, executeTransaction)
│       ├── wardrivingDB.ts       # Mission & AP persistence
│       ├── intrusionDB.ts        # Scan session & host persistence
│       ├── joinNetwork.ts        # Joining a network to audit: the engine's rules, mirrored for the drawer
│       ├── sweepScope.ts         # Per-subnet scope readings the live notices and the report share
│       ├── reportDB.ts           # Intel report CRUD + export stamping
│       ├── findingsDB.ts         # Findings and retest baselines
│       ├── sweepChecks.ts        # What an archive's checks settled and its CVE matches rest on, host by host; what a baseline keeps of it
│       ├── retestEvidence.ts     # Whether one visit read what a finding of the other rests on
│       ├── surveyControl.ts      # Start, pause, resume, end; and resume after an engine restart
│       ├── coverageDB.ts         # Survey coverage, frozen into the archive
│       ├── wifiOutages.ts        # Route driven with the Wi-Fi not scanning, or not known to be, from the logged faults
│       ├── benchmarkDB.ts        # Antenna benchmark records
│       ├── riskEngine.ts         # The one rule set behind every severity
│       ├── localization.ts       # The AP position estimators
│       ├── estimateFields.ts     # The AP fields an estimate fills, for the live and the replayed path
│       ├── severityStyle.ts      # One colour per severity: screen and print
│       ├── signalStyle.ts        # One set of RSSI bands (reception, never risk)
│       ├── keyManagement.ts      # Personal / Enterprise / transition, from auth_type
│       ├── routeAdvice.ts        # Live read: is the route placing access points?
│       ├── track.ts              # The route as drawn: bridges over dropouts and pauses, display smoothing
│       ├── gpsSettling.ts        # Nothing is recorded until the first fixes agree
│       ├── devices.ts            # Networks grouped into devices, placed once per device
│       ├── numbers.ts            # Numeric reads that refuse to invent a measurement
│       ├── cidr.ts               # Which range an address is in; not three octets of text
│       ├── csv.ts                # RFC 4180 cells, neutralised against formula injection
│       ├── time.ts               # Database timestamps read as UTC; printed Gregorian, 24-hour
│       ├── constants.ts          # App and map constants (no thresholds; see the note in it)
│       ├── cspReporter.ts        # Names a Content-Security-Policy violation
│       ├── appLog.ts             # An error nothing caught, to the app's log by name and masked message
│       ├── html.ts               # Escaping between an SSID and a map popup
│       ├── basemap.ts            # Offline basemap: pmtiles:// over two narrow Rust commands
│       ├── basemapStyle.ts       # The offline style; names no host, which a test enforces
│       ├── databaseBackup.ts     # BACK UP NOW, and the copy made before an update: asks the host; sends no path
│       ├── webCache.ts           # PURGE's last step: the host empties WebView2's cache of map tiles
│       ├── mapUncertainty.ts     # The radius and the second candidate, on the live map too
│       ├── map/
│       │   ├── surveyLayers.ts   # The layers both maps draw, defined once, and focus on one AP
│       │   ├── basemapFallback.ts # What both maps do when the basemap does not arrive, or the connection goes and comes back
│       │   ├── popups.ts         # The access point popups both maps open
│       │   ├── mapFilter.ts      # MAP FILTER: which access points each button keeps, and how many
│       │   ├── spread.ts         # SPREAD: an unlocated group fanned out in screen pixels
│       │   ├── vehicleDisplay.ts # The live vehicle: held while stopped, its heading, zoom around it while following
│       │   ├── markIcons.ts      # The four mark shapes as distance-field images, tinted per severity
│       │   └── featureDiff.ts    # Send a GeoJSON source only what changed
│       ├── position.ts           # A position, what it is worth, and how to draw it
│       ├── apRisk.ts             # Between a stored record and the one risk rule set
│       ├── apMarks.ts            # A map mark: colour from the worst finding's severity, shape from its kind
│       ├── criteria.ts           # CRITERIA: the rule set's tables as rows, and where "Why this rating?" opens
│       ├── engineMethodology.ts  # The engine's own methodology: asked by the report and the CRITERIA panel
│       ├── bandSupport.ts        # Whether the adapter could tune each band: beside the 6 GHz count, and in the appendix
│       └── report/
│           ├── archive.ts        # Reading an archive and wording it for a document
│           ├── assemble.ts       # Every figure the report states, gathered before drawing
│           ├── geometry.ts       # One definition of where things sit on a page
│           ├── icons.ts          # Vector glyphs drawn beside each section heading
│           ├── layout.ts         # Page furniture: fit, headings, paragraphs, callouts
│           ├── thaiFont.ts       # Thai in the PDF: Sarabun, switched in per line
│           ├── surveyMap.ts      # The drive and its access points, rendered offscreen
│           ├── pdfMarks.ts       # The four mark shapes in jsPDF primitives, for the figure's key
│           ├── kmz.ts            # A zip writer, so an exported map carries its own pins
│           ├── document.ts       # The report body in reading order, drawn by the export and the tests
│           ├── findingGroups.ts  # Findings grouped by issue: TOP ACTIONS and FINDINGS read one grouping
│           ├── positionCodes.ts  # A position's caveats as one-letter codes, for the PDF and the CSV
│           ├── surveyTracks.ts   # One GPS track per archive, broken at dropouts
│           ├── replay.ts         # A survey's route and first-heard times, as replay frames
│           ├── replayVideo.ts    # SAVE VIDEO: the replay recorded at Standard, High or Sharpest
│           ├── sweepArchive.ts   # The records SAVE INTEL and EXPORT NODE REPORT write
│           ├── savedBy.ts        # The build and position method an archive records when it is saved
│           ├── sections/         # Each document section, one module each (limits.ts: the summary's limits)
│           └── exports/          # CSV, KML, GeoJSON: archive in, document text out
├── engine/                       # Python Backend (Sidecar)
│   ├── scanner/
│   │   ├── wifi.py               # 802.11 WiFi scanning (PyWiFi + EMA)
│   │   ├── wlan_join.py          # Joins a network to audit under a temporary LOCKON-AUDIT- profile
│   │   ├── oui.py                # OUI Vendor Lookup (50k+ manufacturers)
│   │   ├── lan.py                # LAN sweep: run_scan, scan_host, what was and was not asked
│   │   ├── lan_discovery.py      #   UDP sweep, ARP read, alive filter, SSDP/NetBIOS/mDNS
│   │   ├── lan_host.py           #   addresses, MAC + vendor, TTL, the OS guess
│   │   ├── lan_probe.py          #   TCP/UDP probes, banners + versions, SNMP
│   │   ├── lan_http.py           # HTTP to a device, never through the system proxy
│   │   ├── ssl_check.py          # TLS Certificate Deep Scan
│   │   ├── traceroute.py         # Visual Hop-by-Hop Traceroute
│   │   ├── vlan_detect.py        # Segmentation check; the VLAN id is inferred, no 802.1Q frames are sent
│   │   ├── smb_enum.py           # NTLMSSP & EternalBlue checks
│   │   ├── cve_db.py             # Offline CVE Intelligence Matrix
│   │   ├── passive.py            # Passive LAN discovery (ARP, DHCP, mDNS)
│   │   ├── vuln_engine.py        # Modular Vulnerability Scanner
│   │   ├── web_exposure.py       # Files and pages a web server should never serve, proven by body
│   │   ├── netsh_wlan.py         # Windows netsh parser: cipher, auth, BSS Load (fallback)
│   │   ├── wlan_api.py           # WLAN API + beacon RSN and WPS: security in any Windows language
│   │   ├── net_context.py        # The one honest way to attach an IP to an AP
│   │   ├── evil_twin.py          # Rogue-AP scoring (the only source of a verdict)
│   │   ├── ap_track.py           # Shared sighting tracker (live scan and simulator)
│   │   ├── adapter_cal.py        # A second adapter's signal put on the first one's scale, per band
│   │   ├── scan_health.py        # A radio that stopped scanning, told apart from an empty street
│   │   ├── wifi_bands.py         # Which bands the adapter can tune; 802.11ax is never read as 6 GHz
│   │   └── simulator.py          # The rehearsal scenario, always flagged simulated
│   ├── gps/
│   │   └── reader.py             # NMEA GPS serial reader (HDOP)
│   ├── ipc/
│   │   ├── handler.py            # IPC router: shared state, emit, validators, dispatch
│   │   ├── network.py            #   join, forget, saved profiles, network context
│   │   ├── lan_audit.py          #   the sweep and the inspections on what it found
│   │   ├── hardware.py           #   interfaces, hardware test, antenna benchmark
│   │   ├── survey.py             #   wardriving survey, Wi-Fi loop
│   │   └── gps_track.py          #   GPS loop + the check each fix passes
│   ├── tests/                    # 46 files, 1357 tests; no third-party packages needed
│   ├── models/                   # Pydantic data models
│   ├── main.py                   # Sidecar entry point: logging, stdio encoding, the IPC loop
│   ├── rf.py                     # Frequency and channel maths, shared by the scanner and the benchmark
│   ├── capability.py             # What this hardware can actually do
│   ├── cve_feed.py               # CVE snapshot: CPE-matched NVD pull, merged over the seed
│   ├── build_stamp.py            # Which build this is: git describe, build time, dependency versions
│   ├── logging_setup.py          # File logging, with profile folders by their variable; stdout stays the IPC channel
│   ├── runctl.py                 # One stop signal per run, so a restart cannot revive the last one
│   ├── winsys.py                 # Windows tools by their System32 path, never by bare name
│   ├── power.py                  # The lid's battery action, read at START; a sleep seen as a jump in wall time
│   ├── requirements.txt          # Direct dependencies
│   ├── requirements.lock.txt     # The exact versions a release is built from, with hashes
│   └── requirements-build.lock.txt  # PyInstaller and its dependencies, the same way
├── src-tauri/                    # Rust / Tauri Core
│   ├── binaries/                 # Compiled Python sidecar - rebuild after engine changes
│   │   └── ewac-engine/          # One directory: the exe plus _internal/ (must stay siblings)
│   ├── src/
│   │   ├── main.rs               # Entry point; calls lib.rs
│   │   ├── lib.rs                # Plugins, migrations, commands, navigation guard
│   │   ├── app_log.rs            # lockon-ewac.log beside the engine's: fixed words and numbers, and the page's errors masked
│   │   ├── engine.rs             # Starts, feeds and stops the engine; the renderer cannot spawn
│   │   ├── db.rs                 # db_transaction: a batch of statements in one transaction
│   │   ├── sql_guard.rs          # SQLite authorizer: the page's SQL cannot ATTACH or VACUUM INTO a file
│   │   ├── backup.rs             # VACUUM INTO a new file in Downloads, on a connection the page never gets: BACK UP NOW, and a copy before migrations run
│   │   ├── explorer.rs           # Explorer on a file the host chose (OPEN FOLDER, SHOW IN FOLDER)
│   │   ├── web_cache.rs          # Empties WebView2's HTTP cache (the map tiles) for PURGE, and nothing else of its profile
│   │   └── basemap.rs            # Byte ranges from one fixed path; no fs permission
│   ├── migrations/               # SQLite database schemas (34), pinned to LF by .gitattributes
│   └── tauri.conf.json           # Tauri config; csp (build) and devCsp (dev) are separate; WebView2's browser arguments
├── tests/                        # 33 frontend suites (1304 tests)
│   ├── entries/                  # esbuild entry points, so a module can be bundled for Node
│   ├── stubs/                    # Real SQLite and a fake engine host, not mocks; both refuse what the Tauri IPC refuses
│   └── components/               # 41 files, 726 tests: vitest + jsdom against real components
│       └── stubs/maplibre-gl.ts  # Records what the map was told; draws nothing (jsdom has no WebGL)
├── scripts/
│   ├── cdp.mjs                   # Shared CDP plumbing for both app harnesses
│   ├── csp-smoke-test.mjs        # Drives the app over CDP; fails if the policy blocked anything
│   ├── export-smoke-test.mjs     # Exports a real PDF and diffs it against the baseline
│   ├── pdfdiff.mjs               # Compares what two PDFs *say*, ignoring dates and digests
│   ├── benchmark.mjs             # Memory and CPU of the app's own process tree, by phase
│   ├── readme-shots/             # Retakes the README screenshots: a made-up town, a simulated survey of it
│   ├── check-docs.mjs            # Every mechanically checkable claim in the docs
│   ├── check-ci-parity.mjs       # No source file is hidden from a fresh clone; $? survives -e
│   ├── check-report-margins.mjs  # Nothing in the report PDF is drawn off the page
│   ├── check-severity-classes.mjs # Every severity/signal class has a rule in the built CSS
│   ├── check-sidecar-resources.mjs # Starts the frozen engine; the bundle is what was built
│   ├── check-migration-eol.mjs   # Migrations are LF and registered; a CRLF one breaks startup
│   ├── check-installer.mjs       # The Inno installer ships what tauri.conf.json bundles
│   ├── check-card-icons.mjs      # Every Settings card heading carries an icon
│   ├── check-risk-claims.mjs     # Only the rule set decides how bad something is
│   ├── check-map-parity.mjs      # The two maps draw the same things the same way
│   ├── check-no-glow.mjs         # No zero-offset shadows; offset ones are depth
│   ├── check-fonts.mjs           # Every declared face has a file; no font CDN anywhere
│   ├── check-fonts-runtime.mjs   # Measures, in the shipped WebView2, which family is in use
│   ├── check-cleartext-urls.mjs  # No third-party host over plain HTTP in anything exported
│   ├── check-kmz-assets.mjs      # Every icon the KML names is packed and on disk
│   ├── check-basemap-runtime.mjs # Blocks the tile hosts and reads the archive from disk
│   ├── check-map-onscreen.mjs    # The offline basemap and a 10,000-AP map, measured on screen
│   ├── field-accuracy.mjs        # Position error on a real drive, against APs at known positions
│   ├── refresh-fonts.mjs         # Re-fetches the self-hosted woff2 (needs a network)
│   ├── fetch-basemap-glyphs.mjs  # Map label glyphs; fontstacks read from the theme
│   ├── make-kml-icons.py         # Draws the two placemark pins, so none are borrowed
│   ├── pin-python-hashes.mjs     # Adds PyPI's SHA-256 digests to the engine's lock files
│   └── migrate-legacy-db.mjs     # Carries data forward from the older schema line
└── public/                       # Served as-is at the web root
    ├── brand/                    # The LOCKON logo (sidebar, About, favicon)
    ├── icons/devices/            # Host-type icons on the LAN audit host list
    ├── illustrations/            # Empty-state artwork
    ├── map/glyphs/               # Offline basemap label glyphs (fetch-basemap-glyphs.mjs)
    ├── map/style-previews/       # Map style thumbnails in Settings
    ├── map/vehicles/             # Ego-vehicle markers; file names are stored in settings
    └── report/                   # The PDF report's cover image
```

## GPS quality pipeline

Every stage here exists because the stage was missing once and something wrong
was drawn on the map. Nothing is stamped on an access point or added to the
track until it has passed all four, and nothing is recorded at all until the
first fixes agree (GPS SETTLING, `src/lib/gpsSettling.ts`; see
[GPS and survey technique](GPS_AND_SURVEY.md)).

```
  NMEA Sentence (GPGGA / GPRMC)
          │
          ▼
  ┌────────────────────────┐   GGA gps_qual == 0?
  │ Stage 0: does the      │   RMC status == 'V'?
  │ receiver stand behind  │────── YES ──▶ ❌ REJECT
  │ this? (gps/reader.py)  │              (no fix / void sentence)
  └────────┬───────────────┘
           │ NO — it is a real fix
           ▼
  ┌───────────────────┐     HDOP > 5.0?
  │ Stage 1: HDOP     │────── YES ──▶ ❌ REJECT
  │ Quality Filter    │               (poor satellite geometry)
  └────────┬──────────┘
           │ NO
           ▼
  ┌────────────────────┐    Speed > 200 km/h?
  │ Stage 2: Speed     │────── YES ──▶ ❌ REJECT
  │ Outlier (Haversine)│              (GPS jump / multipath)
  └────────┬───────────┘
           │ NO
           ▼
     ✅ VALID POSITION
     ├─▶ Stamp on AP (scan loop)
     │
     └─▶ ┌──────────────────────┐   moved < gpsStepFloorM(hdop):
         │                      │   GPS_STEP_M (5 m), or 5 m × HDOP
         │ Stage 3: is this a   │────── YES ──▶ ⏸ NOT RECORDED
         │ step, or scatter?    │              (stationary jitter)
         │ (engineEvents/       │
         │  survey.ts)          │
         └────────┬─────────────┘
                  │ NO — real travel
                  ▼
            Appended to the track
```

**Stage 0** reads the field each sentence carries about its own validity, which
nothing did until v1.0.0. A receiver with no fix still emits GGA and still fills
in a latitude — the last one it believed, or a partial solution — and a receiver
that *loses* lock keeps emitting those, overwriting the last good position every
time. That is where a parked vehicle got both a moving track and a heading.

**Stage 3** is not cosmetic, and it is the one with consequences beyond the
display. The track **is** the baseline the localizer trilaterates from, so
recording scatter as travel offers that scatter to the estimators as survey
geometry. One archived survey holds 280 fixes spanning 9.9 m.

**What happens downstream when the track is still too short.** The estimators do
not try. `estimateLocation` gates on `MIN_ALONG_TRACK_M` *before* dispatching to
any method, returns a position marked `resolved: false`, and the map groups
those into one counted marker per place the operator stood rather than stacking
them. See [§4d of the location methods encyclopedia](AP_LOCATION_METHODS.md).

## Tech stack

| Layer | Technology | Version |
|---|---|---|
| **Core** | [Tauri](https://tauri.app/) (Rust) | v2.0 |
| **Frontend** | [React](https://react.dev/) | v19.1 |
| **Build** | [Vite](https://vite.dev/) | v8.4 |
| **Styling** | [Tailwind CSS](https://tailwindcss.com/) | v4.2 |
| **State** | [Zustand](https://zustand.docs.pmnd.rs/) | v5.0 |
| **Animation** | [Framer Motion](https://motion.dev/) | v15.0 |
| **Maps** | [MapLibre GL JS](https://maplibre.org/) | v6.20 |
| **Routing** | [React Router](https://reactrouter.com/) | v7.14 |
| **Engine** | [Python](https://python.org/) (PyInstaller sidecar) | 3.13 |
| **WiFi** | [PyWiFi](https://github.com/awkman/pywifi) | v1.1 |
| **Packets** | [Scapy](https://scapy.net/) | v2.8 |
| **GPS** | [PyNMEA2](https://github.com/Knio/pynmea2) + [PySerial](https://github.com/pyserial/pyserial) | v1.19 / v3.5 |
| **Database** | SQLite (via [Tauri SQL Plugin](https://v2.tauri.app/plugin/sql/)) | WAL mode |
| **TypeScript** | [TypeScript](https://www.typescriptlang.org/) | v7.0 |
