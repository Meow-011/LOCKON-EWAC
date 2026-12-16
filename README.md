<div align="center">
  <img src="public/brand/LOCKON_logo.svg" alt="LOCKON EWAC Logo" width="250" />

  <h1>LOCKON EWAC</h1>

  <p>
    <a href="https://github.com/Meow-011/LOCKON-EWAC/actions/workflows/ci.yml"><img src="https://github.com/Meow-011/LOCKON-EWAC/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <img src="https://img.shields.io/badge/Status-Active_Development-8b5cf6.svg" alt="Status" />
    <img src="https://img.shields.io/badge/React-19-blue.svg" alt="React" />
    <img src="https://img.shields.io/badge/Tauri-2.0-yellow.svg" alt="Tauri" />
    <img src="https://img.shields.io/badge/Python-3.13-3776AB.svg" alt="Python" />
    <img src="https://img.shields.io/badge/Tailwind-4.2-06B6D4.svg" alt="Tailwind" />
  </p>
</div>

**LOCKON EWAC** (Early Warning And Control) is a desktop application for auditing an organisation's own networks: Wi-Fi surveys ("wardriving"), LAN audits, and the reports that come out of them.

Built with an ultra-responsive Next-Gen UI simulating a military command center, LOCKON combines the high-performance execution of **Rust (Tauri v2)**, the visual richness of **React 19 / Vite 8**, and the deep networking capabilities of **Python** - the engine frozen by **PyInstaller** and delivered with the app as one [`lockon-ewac-setup.exe`](https://github.com/Meow-011/LOCKON-EWAC/releases/latest)
built with **Inno Setup 7**. Nothing else is needed on the machine: no Python, no Node, no runtime to install first, no account, no cloud.

**What the whole thing is built around: the report has to survive being
questioned.** Every estimated position carries an error radius and says so when
it could not be established at all; every coverage figure states what it did not
reach; and every finding records the rule and the evidence behind it. A
confident wrong answer does more damage than a crash.

**v2.0 is an audit tool, not an attack tool.** Deauthentication, traffic
interception, brute force, password spraying, handshake capture and cracking
were removed from the engine — not hidden — along with the wordlists and the
credential vault. What remains surveys, inspects and reports. See the
[engineering log](docs/ENGINEERING_LOG.md#v20-an-audit-tool-not-an-attack-tool).

## Screenshots

The screenshots that used to be here were taken from v1 and showed attack
features v2.0 removed, so they were taken down rather than left to describe a
different program. `npm run previews` retakes them from the running application
against a simulated survey.

**[Install and build →](docs/INSTALL.md)** · **[What it does →](#key-capabilities)**

> **Lore & Origin:** The designation **EWAC** is heavily inspired by the highly-specialized "Reconnaissance Mobile Suits" of the *Mobile Suit Gundam* universe. Across various factions from the Earth Federation's **RGM-79EW EWAC GM** and **EWAC Jegan** to the Principality of Zeon's **MS-06E Zaku Reconnaissance Type**, these units operate in the shadows. Equipped with massive radomes and passive radar systems, they gather critical intelligence on enemy disposition without giving away their own positions. Much like its namesakes, LOCKON serves as a tactical data-gathering platform, sweeping the local area for unseen network signals and weaknesses so that they can be fixed.

<div align="center">
  <img src="img/for-readme/Jegan_banner.gif" alt="Another JEGAN" />
</div>

## Key Capabilities

### Wardriving Module
- **Real-time AP Discovery:** Passive 802.11 Access Point scanning with instantaneous vulnerability assessments (OPEN / WEP / WPA downgrades / WPA3 identification) and 5 GHz / 6 GHz spectrum awareness.
- **A second Wi-Fi adapter scans too:** plug in a USB adapter and the survey scans with it as well, with nothing to set. Windows scans one adapter only about every three seconds, so a second adds its own readings (on the bench, 37 readings a minute with one adapter, 199 with two). Its signal is put on the first adapter's scale, band by band, from moments both heard the same access point, so positions are not pulled toward whichever adapter reads hotter.
- **Driver-accurate security fields (Windows):** authentication string, pairwise cipher, 802.11 generation and **associated-station counts** come from `netsh wlan show networks mode=bssid`, because PyWiFi's Windows backend reports cipher as `NONE` for every network and calls a WPA3-Personal AP "WPA2". `cipher` and `auth_type` had been declared in the schema and the types all along and were never once populated; WPA3 networks were being understated as WPA2 in the report and fed to the rogue-AP scorer as such. Station counts are a client census with no monitor mode. Localized `netsh` output yields nothing rather than a half-filled record — gaps scattered through a scan look like findings.
- **Expanded scan feed:** the compact card beside the map is for glancing at while driving; expanded, it becomes a table carrying signal trend, cipher and authentication, band/channel/radio, client count, estimated distance, first/last seen, and **the reasons behind a risk verdict** rather than an orange chip. Only the access point this machine is associated with carries an address — a beacon is layer 2 and has no IP, so every other row says so instead of showing a blank that reads like missing data.
- **WPS Detection:** WPS state, lock and version are read from each access point's beacon elements on every survey scan, through the ordinary Wi-Fi interface: no monitor-mode adapter and no separate scan. An access point the fallback scan reported, which carries no beacon elements, is shown as WPS not measured rather than "no WPS".
- **Tactical Map Replay:** MapLibre-GL integration that tracks NMEA GPS signals and visualizes network density overlays along your driving route.
- **AP Location Estimators** (`src/lib/localization.ts`, regression-tested against simulated ground truth — see *Localization Accuracy* below):
  - **Likelihood Grid** *(default)* — grid search for the position that best explains every reading, so it can place a transmitter **off** the surveyed path. Most accurate of the three on most simulated routes, and the only one that still works from a single straight pass. Reports an error radius in metres and flags a mirrored candidate when the route cannot rule one out.
  - **Track Position** — signal-weighted average of the sighting positions. A convex combination of points you drove through, so it **cannot leave the path that was driven**. Fast; a sanity baseline, not a transmitter fix.
  - **Multilateration** — least-squares fit of modelled ranges, solved to convergence. Can leave the path, but needs more sightings and a route with real shape before it beats the grid.
  - **None of the three runs without a baseline.** Below `MIN_ALONG_TRACK_M` (25 m of travel) `estimateLocation` refuses *before* dispatching to any method and returns a position marked unresolved, because no search can recover a position the geometry does not contain. Until v1.0.0 the estimators ran anyway, and the result was not merely imprecise but unstable — a few dB of fading moved it tens of metres, so access points visibly crawled around the map. A stationary survey now groups them into one counted marker per place the operator stood, and says to drive past them. **SPREAD** (beside MAP FILTER) fans each group out into dashed dots, one per radio, on rings measured in screen pixels rather than metres — so each can be clicked for its details without the ring being read as positions.
  - Every estimate carries the **route geometry** it was derived from and its caveats, and all three use a **frequency-corrected** path loss model. Two of the three also carry an **error radius**; Track Position deliberately does not, because a convex combination of the sighting positions has no meaningful uncertainty to quote.
  - **Live preview** under Settings → RF Tuning drives a synthetic route past a transmitter at a known position and runs the *real* estimator over the sightings — not an illustration, so it cannot drift from the code. Toggling between a straight pass and a route with one turn is the quickest way to see why mirror ambiguity exists: on the straight pass the panel draws both equally good candidates and states the separation.
- **GPS Quality Pipeline:** Four stages, each of which exists because it was once missing and something wrong was drawn on the map:
  - **Fix validity** — GGA's `gps_qual` and RMC's `status` are read, which nothing did until v1.0.0. A receiver with no fix still emits sentences and still fills in a latitude, and one that *loses* lock keeps emitting them and overwriting the last good position. That is where a parked vehicle got both a moving track and a heading.
  - **HDOP Filter** — Rejects readings with poor satellite geometry (HDOP > 5.0).
  - **Speed Outlier Detection** — Haversine-based filter rejecting GPS jumps exceeding 200 km/h.
  - **Movement threshold** — a fix joins the track only once it is `GPS_STEP_M` (5 m) from the last one, or HDOP × 5 m when the fix reports a poorer HDOP, so a receiver standing still under a weak fix does not draw its scatter as travel (`gpsStepFloorM`). Not cosmetic: the track **is** the baseline the estimators trilaterate from, so recording stationary scatter as travel hands them a survey geometry that does not exist.
- **OUI Vendor Identification:** Built-in Scapy `manufdb` integration providing offline lookup for over 50,000 MAC manufacturer prefixes. Capable of detecting Randomized (Locally Administered) MAC addresses.
- **Sonar Audio:** a short Web Audio ping when a new access point is heard, and a harsher one when it is high risk, so the operator does not have to watch the screen while driving.
- **Rogue AP / Evil Twin Scoring:** each access point is scored against the others broadcasting its SSID on seven weighted indicators (an open clone of a secured SSID, a vendor mismatch, an encryption downgrade, and others), and the reasons reach the report. WPA2/WPA3 transition mode is recognised as legitimate. Described under "Rogue AP / Evil Twin Detection" below.

<img src="img/for-readme/Wardriving%20Module.jpg" alt="Wardriving Module" width="100%">

---

### LAN Audit Module
- **CONNECT & AUDIT:** join the network an access point belongs to straight from the target drawer, instead of leaving the app for Windows. OPEN, WPA2-Personal and WPA3-Personal; Enterprise (802.1X), WEP, WPA1 and hidden networks are refused with the reason. It adds a temporary `LOCKON-AUDIT-` profile set to connect manually, hands the passphrase to Windows once through a file deleted immediately (never logged, echoed or stored by the app), and **reports which radio Windows actually joined** — it joins by SSID, so with several access points on one network it may pick another, which for a suspected evil twin is the whole question. The LAN AUDIT page lists any temporary profile left in Windows with a FORGET button; Windows then rejoins its usual network.
- **Choose what is swept:** the Sweep Configurator lists this machine's subnets with their adapters. The network in use is ticked, VMware, Hyper-V/WSL and VPN adapters are marked virtual and left unticked, and a range behind a router can be typed in.
- **ARP-Based Host Validation:** Pre-filters alive hosts via ARP cache before port scanning - eliminates false positives from NAT/ICS ghost responses.
- **Smart Port Scanning:** three modes — `QUICK` (9 ports), `DEEP` (36 TCP + 7 UDP, plus SSL analysis, and one SNMPv3 discovery request on UDP 161 that carries no community string or password), `STEALTH` (shuffled order, one port at a time, randomized gaps — useful for checking whether your own IDS notices a slow, spread-out sweep). Every QUICK and DEEP probe goes through a shared pool capped at 128 concurrent sockets. The sweep reports how much of the range it actually probed: the ARP pre-filter can reduce a /24 to a handful of addresses, and `intrusion_scope` states `addresses_in_range` against `addresses_probed` so a narrow sweep is never read as a clean result.
- **TTL-Based OS Fingerprinting:** Analyzes ICMP TTL values to classify hosts as Windows / Linux / Router without admin privileges.
- **Web Title Grabbing:** Extracts HTML `<title>` from HTTP/HTTPS services for intelligent device identification (routers, NVRs, IoT gear).
- **MAC Address & Hardware Vendor Resolution:** Retrieves MAC via `ipconfig /all` (local NICs) and ARP cache (remote hosts), with Locally-Administered bit stripping for accurate OUI vendor lookup.
- **Scan History Diff Detection:** Compares current vs. previous scan results to detect newly appeared and disappeared devices in real-time.
- **Context-Aware Vulnerability Matrix:** Port-to-CVE mapping that factors in OS version and service banner. EternalBlue (445) and BlueKeep (3389) are flagged only as suspected, and only when a DEEP sweep reads a Windows version of 7 / Server 2008 R2 or earlier from the host's SMB service — a patched host, or for BlueKeep one enforcing NLA, is not affected, and that cannot be told from outside.
- **Offline CVE Intelligence Engine:** A localized, high-speed vulnerability lookup engine that maps raw service banners (e.g., Apache 2.4.49, vsftpd 2.3.4) against a curated matrix of high-impact Common Vulnerabilities and Exposures (CVEs) without requiring internet access.
- **Intelligent Risk Scoring:** Dynamically styles UI elements (IP colors, port badges) based on the calculated threat level from the CVE database rather than generic open ports.
- **VPN/Overlay Filtering:** VMware, Hyper-V/WSL, Tailscale and other VPN adapters are offered marked VIRTUAL and left unticked, judged by the adapter (its name, description and MAC), not its address range, so a real network on 172.31.x or 100.64/10 can be swept. Two adapters on one range are one row that says which adapter the sweep goes through, and when the other is a different network, that it is not swept.
- **No password guessing:** no sweep tries a login or an SNMP community string (removed in v2.0.7: on a client's network such attempts can lock accounts and go past an audit). An archive recorded by an older build still shows the factory logins and community strings it found accepted.
- **Web Exposure Check:** about forty-five files a web server should never hand out — `.env`, `.git/config`, database dumps, private keys, Spring Boot actuator endpoints, `phpinfo()` — each proven from the body it returned, never from a status code. A server that answers 200 for every URL is detected and discounted; secret values are never copied into a finding.
- **SSL/TLS Deep Scan:** inspection of the server's own certificate (the chain is not validated) covering expiry, self-signed detection, weak cipher audit, deprecated TLS 1.0/1.1 probing, and HSTS verification.
- **Visual Traceroute:** hop-by-hop path to a host via the platform's `tracert`, with per-hop latency, reverse DNS, and an analysis pass that flags a NAT boundary, a run of filtered hops, a latency spike, and whether the target answered at all. It carries into the report as a *Network Path Context* section rather than as findings — a NAT boundary describes the route, not a weakness in it. There is no TTL readout and no geolocation; both were claimed here and neither exists.
- **Segmentation check:** for each subnet the sweep covered, whether its gateway answers and whether two DHCP servers answer one request. The VLAN id is inferred from the address range and says so; no tagged frames are sent.

---

### Reports & Archive
- **Exports are one grouped menu.** PDF, CSV, JSON, KMZ and GeoJSON live under a single `EXPORT` menu grouped by what the reader of the file will do with it. The map export is a KMZ rather than a KML because the two placemark icons travel inside it: as hrefs they were fetched from Google over plain HTTP, which meant a cleartext request leaving the client's machine at the moment they opened the assessment. `PURGE` sits outside the menu, behind a divider, because it is irreversible. Spatial exports are disabled with the reason shown for a LAN sweep, which has no coordinates in it, rather than accepting the click and answering with a toast.
- **Persistent Asset Database:** Native SQLite persistence layer (`ewac.db`) for all intel reports, findings, and host discovery state. Prevents `QuotaExceededError` from local storage limitations and ensures enterprise-scale data integrity.
- **Comprehensive Intelligence Reports:** Select multiple archives across both wardriving surveys and LAN audits to combine them into a single PDF, complete with an **Interactive Clickable Table of Contents**. The PDF is written for the people who own the networks: a two-page executive summary with the top actions and what the report cannot tell you, then findings grouped by issue with one row per affected network or host. Its length follows the findings, not the number of networks heard; the per-network detail is in the CSV and KMZ.
- **Archive import:** IMPORT on the Archive page loads an archive from a JSON file. It is marked as imported on screen ("IMPORTED — NOT FROM THIS TOOL") and in the PDF, because this installation cannot vouch for where it came from.
- **Replay as video:** SAVE VIDEO on a survey map's replay bar plays the route once at the chosen speed and saves it as a video (MP4 where Windows' WebView can write one, WebM otherwise), with the vehicle, the counted circles and a caption giving the survey, the time and how many access points had been heard. The video shows what the map shows: under MAP FILTER its count is of those access points, and the caption names the filter. It records in real time, so the window stays open until it finishes. A quality beside the button sets how sharp, and so how big, the file is: Standard (720p, up to about 30 MB a minute), High (the map as on screen, the default) or Sharpest (the map drawn at up to twice the screen's detail, up to about 150 MB a minute); the choice is remembered.
- **In-App PDF Viewer:** Exported PDF reports can be previewed immediately within the app via a full-screen modal overlay, providing seamless intelligence review without relying on external PDF viewers.
- **Dynamic Network Context:** Automatically captures and appends Wi-Fi SSID context to subnet archives in the background, making historical analysis significantly easier.
- **Scan History (LAN AUDIT):** a drawer listing every recorded sweep, with inline details, a filter, a RE-SCAN button that reopens the sweep setup on that subnet and mode, and empty sweeps dimmed.
- **Mission Debriefing:** Structured report generation with risk scoring, remediation guidance, and a PREPARED BY line taken from Settings → Report.
- **Offline-First Privacy:** All recon data, GPS logs, and network footprints are stored strictly on the local SQLite database, and nothing about a survey or an audit is sent anywhere — no telemetry, no account. Two things do reach the internet, and both can be avoided: the online map loads its tiles from CARTO, Esri and Amazon S3, which see the area being viewed (install an offline basemap and it needs none), and a CVE refresh asks the NVD, only when the operator presses the button.

<img src="img/for-readme/Reports%20%26%20Archive.jpg" alt="Reports & Archive" width="100%">

---

### Passive LAN Discovery
- **Zero emission:** maps active hosts on the joined network without sending a packet.
- **LAN Host Discovery:** Analyzes ARP, DHCP, and mDNS broadcast packets to identify hosts, IP addresses, and hostnames.
- **No device tracking.** v1 also recorded nearby phones' Wi-Fi probe requests (MAC and SSID history). That is personal data an infrastructure audit does not need, and it was removed in v2.0.

---

### Report Integrity

The output of this tool is a report someone acts on, so the data behind it has to be traceable:

- **Simulator runs are flagged.** `is_simulated` is recorded on missions, access points, scan logs, sessions and reports. The PDF marks it on the cover, in the executive summary and its table of archives, and in every page footer, and a mixed export names which operations were which. On screen, the top bar reads SIMULATED SURVEY while one runs, and SIMULATION ON while the override is set.
- **No fabricated measurements.** The dashboard's satellite count and every position, coverage and signal figure are read from real sources. Where a value is unavailable the UI shows a dash instead of a placeholder.
- **No secrets in a finding.** The web exposure check reports that an `.env` is readable by naming its keys, never its values; an accepted default login is reported by account name and service.
- **The exported report carries a digest.** A digest cannot appear inside the bytes it measures, so there are two. Every page of the PDF prints the first 16 characters of the SHA-256 of the document as built, before that stamp was added. The SHA-256 of the file as saved is stored on the report row with who exported it and when.

---

### Risk Methodology

Severity comes from one rule set (`src/lib/riskEngine.ts`) and every finding records **why**.

This replaced five separate rule sets that disagreed with each other — badly enough that one PDF could count a WPA1 network in its headline "vulnerable" figure while printing that same network as `[LOW]` in the table below it. `vulnerability_results`, `RISK_THRESHOLDS` and `risk_score` all existed in the schema and were never written, so the Reports page's LAN vulnerable count filtered on an always-null column and was permanently zero.

- **Five levels** (CRITICAL/HIGH/MEDIUM/LOW/INFO) from a 0-100 score, with the bands printed in the report so a label can be checked.
- **The criteria on screen.** CRITERIA beside either survey map's key, and "Why this rating?" on an access point, open the rules the rating came from: every Wi-Fi security, WPS and rogue-AP rule with its score, level, reason and fix, read from the tables the rule set scores with rather than restated.
- **Confidence is separate from severity.** A suspected rogue AP is a high-severity finding at low confidence, not a low-severity one — a reader needs both facts. `CONFIRMED` means directly observed; `LIKELY` means inferred from strong evidence such as a version banner but not exercised; `SUSPECTED` means indicators present but insufficient to assert.
- **Findings persist with a stable fingerprint**, so a retest recognises the same issue instead of reporting everything as new. A baseline keeps the findings of the archive it was recorded from; the PDF's retest section sorts them into STILL OPEN, NEWLY FOUND, NO LONGER SEEN (surveyed again, issue absent) and NOT RE-CHECKED — and never calls anything fixed on the strength of not having seen it.
- **CVE findings say they were banner-matched, not exploited**, and carry the age of the CVE data they came from.

<img src="img/for-readme/Risk%20Methodology.jpg" alt="Risk Methodology" width="100%">

---

### Rogue AP / Evil Twin Detection

Indicator scoring (`engine/scanner/evil_twin.py`), not a single rule, because the single rule was wrong in the environments this tool is pointed at.

The previous heuristic was "same SSID with two encryption types → both are evil twins", which meant **every organisation running WPA2/WPA3 transition mode would have been reported as operating evil twins** — a false accusation aimed at a correct modern configuration. It also flagged the legitimate AP and the impostor identically, and could not see the attack it was named after (a clone that matches the encryption and differs only in hardware).

- Eleven weighted indicators: open clone of a secured SSID, a shared-password copy of an 802.1X (Enterprise) SSID, vendor/OUI mismatch, a look-alike name (one that displays or reads as another AP's: invisible characters, other Unicode forms, or Cyrillic and Greek letters that look Latin), encryption downgrade, unexpected encryption split, a radio up for minutes beside an estate up for days (beacon TSF), other beacon elements than the same vendor's other APs, channel conflict, signal outlier, locally administered MAC. The last five, and vendor mismatch, cannot tell a clone from an extender or a restarted AP, and a look-alike name can be one name stored in two spellings, so without an encryption indicator the verdict stops at SUSPECTED.
- Group-level indicators attach to the **deviating** AP, not to every AP sharing the SSID, so the victim is not accused alongside the rogue.
- Peers are the access points heard within the last 30 seconds (`PEER_WINDOW_S`), and signal is compared only within one scan cycle, so on a drive a chain's SSID heard kilometres apart is not scored as a clone of itself.
- WPA2/WPA3 transition and legacy mixed mode are recognised as legitimate and score nothing.
- Verdicts are `CLEAR / SUSPECTED / LIKELY / CONFIRMED`; only LIKELY and above set the flag that reaches the report. `describe_methodology()` ships the weights, thresholds and stated limitations into the report appendix.

<img src="img/for-readme/Rogue%20AP%20and%20Evil%20Twin%20Detection.jpg" alt="Rogue AP / Evil Twin Detection" width="100%">

---

### Localization Accuracy

Measured, not asserted. `tests/localization.test.mjs` runs a simulated drive — transmitter 40 m off a road, 300 m pass, 6 dB shadowing — and assert on the error in metres, so a regression shows up as a number.

**What the estimators scored before this was tested:**

| method | error | what was actually wrong |
|---|---|---|
| peak RSSI (baseline) | 40.7 m | — the number every method has to beat |
| weighted centroid | 40.6 m | off-track displacement **0.0 m in every trial**: a convex combination of collinear points is mathematically stuck on the line |
| trilateration | 38.6 m | solver ran 10 fixed gradient steps and stopped at **~65% convergence**; it also seeded from a hash of the BSSID, so part of every coordinate came from the MAC address |
| bayesian grid | 16.7 m | but picked the **wrong side of the road in 2 runs out of 5** and reported no uncertainty |
| GPR "sub-metre" | **225.4 m** | prior mean of 0 dBm (stronger than any real reading) plus a grid padded 55 m past the data, so the peak escaped outside the surveyed area — while reporting 69% confidence |

**After:** multilateration **66–79% better** where geometry allows; GPR **225 m → 40 m**, and later removed, since its peak can never leave the driven path; 5 GHz APs no longer placed 1.80x too far away (6 GHz 2.13x); every estimate now carries an error radius that was verified to cover the real error.

#### The transmitter's power is unknown, and that was not accounted for

Everything above simulates a transmitter whose power is exactly the constant the
estimator assumes: `-40 dBm at 1 m`. That makes it a test of the *search*, not of
the *model*. Real equipment is nowhere near that uniform — an enterprise access
point at full EIRP against a phone hotspot is well over 10 dB apart before
antenna gain — and a passive survey cannot tell which one it is looking at.

A power error does not merely widen the answer. Every modelled distance scales by
the same factor, so the fit slides the transmitter toward or away from the road to
compensate. Measured on a route with one turn, 200 trials per cell:

| real power vs assumed | median error, before | stated radius covered the truth |
|---|---|---|
| exactly as assumed | 9.3 m | 98% |
| 3 dB of spread | 13.5 m | 77% |
| **6 dB** | **18.1 m** | **52%** |
| 10 dB | 25.3 m | 43% |

The report prints that radius as "roughly 95% of the posterior". At the ordinary
case of a few dB it was covering half the time.

**The obvious fix made it worse, which is why it is not what shipped.** Fitting the
power freely — profiling it out of the likelihood, so the estimate depends only on
the *shape* of the signal along the route — is invariant to EIRP by construction.
Measured, it flattens the likelihood surface enough that the estimate runs away:
on the turn route with the power known it went from 9.3 m to 22.2 m and coverage
from 98% to 53%, with a p90 error of 202 m.

What shipped instead is a prior. The power may move by `POWER_PRIOR_DB` (2 dB,
chosen from the sweep below), and the stated radius is widened by the positional
error that `TX_POWER_SPREAD_DB` (6 dB) of unmodelled difference would induce —
proportional to the estimate's distance from the nearest sighting, because that is
how the error actually scales. Both constants are published in the report's method
appendix.

| real power vs assumed | median before | median after | coverage before | coverage after |
|---|---|---|---|---|
| exactly as assumed | 9.3 m | 11.4 m | 98% | **100%** |
| 3 dB | 13.5 m | **11.7 m** | 77% | **96%** |
| 6 dB | 18.1 m | **13.9 m** | 52% | **94%** |
| 10 dB | 25.3 m | **16.8 m** | 43% | **89%** |

It costs two metres when the assumption happens to hold — which it never exactly
does — and returns four to eight when it does not, while making the radius mean
what it says.

#### Route geometry decides what is possible

With every sighting on one straight line the likelihood is symmetric about that line, so **which side the transmitter is on cannot be determined**. Measured in simulation, not in the field, over five noise seeds per route:

| route | median error | wrong side |
|---|---|---|
| single straight pass | 31 m | 2 of 5 |
| **same street driven twice** | 25 m | **5 of 5** |
| two parallel streets | 13 m | 0 of 5 |
| **route with one turn** | **5 m** | **0 of 5** |
| loop around the block | 14 m | 0 of 5 |

**Driving the same street again makes it worse, not better** — a second pass only reinforces the symmetry. One turn resolves it. The app detects this geometry, records it per AP, and the report names both candidate positions and their separation rather than showing one dot for a coin flip.

#### What the three selectable methods score today

Same harness, median absolute error over five noise seeds:

| route driven | Likelihood Grid | Multilateration | Track Position | Peak RSSI |
|---|---|---|---|---|
| straight, 300 m | **12 m** | 42 m | 40 m | 42 m |
| same street twice | **12 m** | 43 m | 40 m | 43 m |
| two parallel streets | 8 m | **7 m** | 10 m | 21 m |
| one turn (L-shape) | **15 m** | 23 m | 43 m | 43 m |
| loop around the block | **16 m** | 19 m | 20 m | 64 m |

The grid is best on four of the five routes and a metre behind on the fifth, which is why it is the default. It used
not to be: a fresh install defaulted to Track Position — the method whose own
description says it cannot leave the surveyed path and is "a sanity baseline,
not a transmitter fix" — so an operator who never opened Settings got exactly
that in their report.

#### Shape is not enough; scale is also checked

Consumer GPS scatter is roughly circular, which scores a near-perfect
cross/along ratio. The linearity test measured the shape of the cloud and never
asked how big it was, so a parked rig was told *"2 m of deviation across 5 m of
travel. Enough shape to determine which side of the track an AP lies on."* It is
not enough for anything.

| constant | value | what it rejects |
|---|---|---|
| `MIN_ALONG_TRACK_M` | 25 m | sightings that never travelled — a stationary receiver's scatter |
| `MIN_CROSS_TRACK_M` | 8 m | perpendicular deviation within GPS noise, however good the ratio |
| `LINEARITY_AMBIGUOUS_BELOW` | 0.15 | a route straight relative to its own length |

The two are deliberately separate. A dead-straight 165 m drive has zero
cross-track spread and plenty of baseline: it is mirror-ambiguous, not
stationary, and telling that operator to "drive past the access point" when they
just did would be worse than silence. The live preview in Settings → RF Tuning
reads the geometry as *stationary*, *straight — side unknown* or *shaped*, and
during a survey a chip under the map's title shows STATIONARY or how many access
points could be on either side, with the advice in its tooltip and a click away.

#### And below the baseline, nothing is estimated at all

For a long time `insufficientBaseline` was detected and then ignored: it set a
flag, wrote a note, tinted a label — and the estimator ran anyway. That answer
is not merely imprecise, it is **unstable**. Solving for a transmitter a hundred
metres away from a cluster of sightings ten metres across is ill-conditioned, so
a few dB of fading moves it tens of metres and the access points visibly crawl
around the map. Choosing Multilateration made it worse, because the most
geometry-hungry method degrades furthest when there is no geometry.

`estimateLocation` now gates **before** dispatch — not inside each estimator,
because no search can recover a position the geometry does not contain, and
three of them failing differently produced three wrong answers instead of one
honest refusal. What is reported instead is the mean of where the receiver
stood, marked `resolved: false`, with a radius from the strongest reading.

That radius needed correcting twice, in opposite directions. The peak of *n*
readings is the luckiest one, so the distance it implies is short by about
`sigma * sqrt(2 ln n)` — measured, the first version covered the true position
in **4 runs in 10**. Correcting it with the *single-reading* spread on top then
double-counted and gave 100% coverage at a median radius **4.2×** the error it
covered: a circle 1.4 km across for a transmitter 279 m away, true and useless.
Using the max-of-*n* spread gives **99.5% coverage at 2.3×**. Both bounds are
asserted, because they pull against each other and any radius covers if it is
made large enough.

On the map these group into **one numbered marker per place the operator
stood** — every unresolved estimate lands on the receiver, measured at 1.6 m
apart across twelve transmitters 30 to 300 m away, so individual dots would
stack into a pile that still implied twelve positions. Moving resolves it, and
the marker says so.

#### The peak fallback no longer understates itself

When there are too few sightings for anything better the estimate falls back to
the strongest reading, and it reported the modelled distance to the AP *as* its
error radius: 14 m of claimed uncertainty against 42 m of measured error,
printed in the report as a confidence bound. A distance derived from one reading
carries that reading's shadowing spread, so the radius is multiplied by
`SINGLE_READING_DISTANCE_FACTOR_95 = 10^(2 sigma / (10 n))` — about 3.0x — which
is derived from the model rather than written down, so it follows if sigma or
the exponent changes. Measured agreement after: 42/44, 64/69, 39/36 m.

#### The radio model

Reference power is corrected for frequency: 5 GHz reads about 6.5 dB weaker and 6 GHz about 7.8 dB weaker than 2.4 GHz at the same range, and using one reference for all three placed the higher bands far too distant. The absolute 2.4 GHz reference (-40 dBm at 1 m) is a rule of thumb, **not a calibration against measured hardware** — distances scale with it, so systematic error is possible. The relative band correction is physics and is reliable. All of this, including the confidence-to-metres mapping, is printed in the report's method appendix.

#### Cost

The grid search was 40 ms per AP, which is nine seconds of frozen UI to open a 200-AP archive. It is now ~6 ms: squared-distance arithmetic (no square root in the inner loop), typed arrays, the posterior reusing the search grid instead of a third pass, and a capped diverse subset of sightings. Live scanning is additionally bounded by a per-second estimation budget so a dense city block cannot saturate the render thread, and archive post-processing yields to the event loop as it goes.

<img src="img/for-readme/Localization%20Accuracy.jpg" alt="Localization Accuracy" width="100%">

---

### Survey Coverage

The report states what was surveyed, not only what was found — so "no vulnerable APs on the north side" can be told apart from "never drove the north side".

Recorded per mission (`mission_coverage`): distance travelled, duration, GPS fix count, bounding box, average/worst HDOP, average satellites, **GPS dropout count and longest gap**, and per-band AP counts. Distance deliberately excludes legs across a dropout, because a straight line drawn over a four-minute outage is not ground that was surveyed. HDOP and satellite count are now written to `scan_logs`; the engine always reported them and the UI always displayed them, but nothing stored them, so fix quality was unrecoverable after a drive.

**A mission that was never ended is closed honestly.** One left ACTIVE — the app closed mid-survey, a start that failed — is closed the next time the app opens, with its last recorded observation as its end rather than "now", marked INTERRUPTED in the mission archive, and its coverage says so. The database this was found on had 13 of 29 missions stuck ACTIVE.

<img src="img/for-readme/Survey%20Coverage.jpg" alt="Survey Coverage" width="100%">

---

### Hardware Readiness

`check_capabilities` probes Npcap, raw layer-2 capture, elevation and the Wi-Fi interface, and Settings shows the result per feature with the reason anything is blocked. A feature is READY or BLOCKED; a feature that could start but whose precondition was never verified would show **UNCONFIRMED**, and that is never summed into ALL AVAILABLE, on screen or in the report.

This is the gap most likely to produce a *wrong* report. A passive capture with no Npcap returns nothing, and nothing is indistinguishable from a clean result. The only precondition anything used to check was whether scapy could be imported, which succeeds on a machine with no Npcap at all.

**WPS needs no special hardware.** It is read from each access point's beacon elements on every survey scan, through the ordinary Wi-Fi interface, so there is no monitor-mode check and no WPS row in Settings. The separate monitor-mode WPS scan that once needed one has been removed.

**Antenna Benchmarking:** a multi-pass scan that compares adapters and antennas — 2.4/5/6 GHz channel coverage and the RSSI distribution — so the hardware choice is made on measurements. Its 0-100 score is drawn as the four parts it is made of, from the same table that computes it.

<img src="img/for-readme/Hardware%20Readiness.jpg" alt="Hardware Readiness" width="100%">

---

### Offline Field Operation

The map falls back to a bundled offline style when the basemap cannot load, and **keeps the AP markers and the GPS track**.

Previously every source and layer was registered inside MapLibre's `load` event, which never fires when the style request fails — so with no network the operator got a blank panel with no markers, no track and no error message, while the scan ran correctly behind it. There is now an `error` handler, an automatic fallback, a watchdog for the captive-portal case, and a visible banner stating that scanning and recording are unaffected.

**Nothing is fetched at startup any more.** The four interface typefaces are carried in the build rather than requested from Google: a security tool that opens a connection to a third party every time it starts is making a request somebody eventually has to explain, and the tool used to look like one application on a desk and a different one in the field. The shipped policy now names no font host at all.

**Cartography can be carried too.** Install a PMTiles archive and the offline map is a real map — coastline, roads and place names, read straight off the disk with no tile server. It is not shipped, because the right extract depends on where the work is: the planet is tens of gigabytes and a city is a few. **Settings → Local Data → Offline basemap** shows the path, whether the file was readable, what it covers, and which map this machine would draw offline; [INSTALL.md](docs/INSTALL.md#the-offline-basemap-optional-and-worth-it) has the one command that produces one. Without an archive the offline style is still a plain backdrop with your markers and track on it.

<img src="img/for-readme/Offline%20Field%20Operation.jpg" alt="Offline Field Operation" width="100%">

---

### System Hardening & UX
- **Zero-Error TypeScript Build:** 100% type-safe compilation with strict mode enabled. All IPC commands are mapped to the `EngineCommand` union **and `engineIPC.send()` is typed against it**, so a mistyped command name is a compile error rather than a silent "Unknown command" at runtime.
- **Auto-Reconnect Engine:** Exponential backoff reconnection mechanism for the Python sidecar with real-time UI feedback (reconnecting/reconnected/failed toast notifications).
- **The host owns the engine.** The Rust host starts the Python sidecar with a fixed working directory and stops it cleanly before the app exits; the page only asks. The renderer holds no shell permission at all, cannot navigate the window off the application, and a reload replaces the engine instead of leaving the old one running.
- **Configuration Persistence:** Engine settings (COM port, baud rate, map style, location method, 3D/heatmap toggles) persist across app restarts via Zustand middleware.
- **Tactical Confirm Modal:** Destructive actions (purge history, delete a mission or sweep) use a branded modal instead of native browser dialogs.
- **Global Keyboard Shortcuts:** `Ctrl+1-4` page navigation, `Esc` close drawers/modals, `Ctrl+B` toggle sidebar, `Ctrl+,` settings, `F11` fullscreen, and **`Ctrl+S` start/stop a live wardriving scan** — that last one creates a mission row, so it is worth knowing before you press it.
- **Error Boundary:** React ErrorBoundary wrapper catches fatal component crashes and displays a recovery UI instead of a white screen.
- **Non-Blocking Toasts:** All user feedback uses professional, color-coded toast notifications instead of blocking `alert()` dialogs.
- **One instance per machine.** Two copies of LOCKON open one SQLite file through two sqlx pools and two sidecars, and all three consequences are bad: on a fresh profile both run the migrations and race `_sqlx_migrations`, so one loses with a checksum error nobody caused by editing anything; two engines send commands to one adapter, so a capture started in one window cannot be stopped from the other; and both write `access_points` and `scan_logs` for the same mission, so the rows interleave and a report built afterwards cannot tell which sighting came from which drive. The second launch focuses the existing window instead of exiting silently — an operator who double-clicks the icon wants the app, and a launcher that appears to do nothing is the reason they click again.
- **The engine says which build it is.** `ready` carries a build stamp — compiled-or-source, build time, `git describe`, Python version — and Settings shows it, flagged amber when it was built from a dirty working tree. This existed because a `UnicodeDecodeError` already fixed in the source went on being reported from the field for two days: the engine reported a hardcoded `"0.1.0"` that has never changed, the frontend store's `engineVersion` field was declared and never written, and nothing anywhere could say the running `.exe` predated the fix. The stamp is also what an exported report's provenance records, because a severity traced to a rule set is only auditable if the software that applied it can be named. **Rebuild the sidecar after every change to `engine/`** — the badge in Settings is how you check.

---

## Documentation

This page is the overview. Everything else lives beside it, so a reader looking
for one thing does not have to scroll past the other nine.

| | |
|---|---|
| **[Install and build](docs/INSTALL.md)** | Quick start, development setup, building the Python sidecar, and the adapter / antenna / GPS hardware that decides what the tool can actually do |
| **[Architecture](docs/ARCHITECTURE.md)** | The three stacks and how they talk, every file and what is in it, the GPS validation pipeline, the tech stack |
| **[Operational playbook](docs/PLAYBOOK.md)** | How SCAN, LAN AUDIT, the web exposure check and the antenna benchmark execute, step by step |
| **[GPS and survey technique](docs/GPS_AND_SURVEY.md)** | Which receiver, where to put the antenna, and how to drive so positions can be resolved at all — the one part where what *you* do decides whether the output is usable |
| **[AP location methods](docs/AP_LOCATION_METHODS.md)** | The maths behind wardriving position estimates — track position, multilateration and the likelihood grid — and what each one measured |
| **[Testing](docs/TESTING.md)** | Every check, and what each test file is holding in place. Most rows name a defect that reached a document before the test existed |
| **[Troubleshooting](docs/TROUBLESHOOTING.md)** | Symptoms, causes, and what to do — including the limits that are the platform's rather than this tool's |
| **[Engineering log](docs/ENGINEERING_LOG.md)** | What was built and in what order, and the known gaps, stated plainly |
| **[Contributing](CONTRIBUTING.md)** | How to set up, what to run before a pull request, and the traps that have already bitten — the compiled sidecar, Tailwind classes built from variables, `Number()` on a measurement |
| **[Security policy](SECURITY.md)** | How to report a vulnerability privately, and the security posture stated plainly rather than left to be discovered |
| **[Third-party notices](THIRD-PARTY-NOTICES.md)** | Every dependency, its licence, and why this project is GPL-2.0-only rather than permissive |

```bash
git clone https://github.com/Meow-011/LOCKON-EWAC.git
cd LOCKON-EWAC && npm install
# then follow docs/INSTALL.md — the Python sidecar has to be built before the app will run
```

---

## Licence

**GPL-2.0-only.** The full text is in [`LICENSE`](LICENSE); the reasoning and
the full dependency inventory are in
[`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md).

This is not a preference, it is what the build requires. The engine imports
**scapy** in four modules and PyInstaller bundles it into the `ewac-engine`
executable that ships with the installer. scapy is `GPL-2.0-only` — version 2
with no "or later" clause — so the distributed binary is a combined work that
must carry GPLv2, and GPLv3 is not available to upgrade to. Licensing the source
permissively would not have changed the binary's obligations; it would only have
made the project state one thing while shipping another.

v1's one recorded tension — `requests`, Apache-2.0, which the FSF considers
incompatible with GPLv2 — went with the brute-force module that used it, and the
bundled wordlists whose redistribution terms were unestablished are no longer
shipped. The same question stood for bcrypt and PyNaCl, two Apache-2.0 packages
that came in with paramiko; v2.0.7 removed the default-credential check, paramiko's
only user, and both went with it. The notices file records this.

This is not legal advice. Before distributing publicly, have the combination
reviewed by someone qualified.

## Security Notice
LOCKON EWAC is built for **auditing networks you own or are permitted to assess** — an organisation's own Wi-Fi and LAN, and academic research. It contains no attack capability; even so, scanning a network that is not yours may be unlawful where you are. The developers hold no liability for misuse.

## Acknowledgements
- **Desktop Framework:** [Tauri](https://tauri.app/) — Ultra-lightweight Rust-based desktop runtime.
- **WiFi Scanning:** [PyWiFi](https://github.com/awkman/pywifi) — Cross-platform wireless interface control.
- **Packet Capture:** [Scapy](https://scapy.net/) — passive capture and protocol parsing.
- **GPS Parsing:** [PyNMEA2](https://github.com/Knio/pynmea2) — NMEA 0183 sentence parser.
- **Map Rendering:** [MapLibre GL JS](https://maplibre.org/) — Open-source vector map SDK.
- **Animation:** [Framer Motion](https://motion.dev/) — Production-ready React animation library.
- **State Management:** [Zustand](https://zustand.docs.pmnd.rs/) — Minimal, fast, scalable state for React.
- **Lore Inspiration:** The *Mobile Suit Gundam* franchise — EWAC GM, EWAC Jegan, and all recon mobile suits that fight in the shadows.
