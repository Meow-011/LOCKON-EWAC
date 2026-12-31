# LOCKON EWAC - Operational Playbook

> **[← Back to the README](../README.md)** ·
> [Features](FEATURES.md) · [Install](INSTALL.md) · [Architecture](ARCHITECTURE.md) · [Testing](TESTING.md) · [Troubleshooting](TROUBLESHOOTING.md) ·
> [Engineering log](ENGINEERING_LOG.md) · [Playbook](PLAYBOOK.md) · [AP location methods](AP_LOCATION_METHODS.md) · [GPS & survey](GPS_AND_SURVEY.md)


This playbook documents the internal architecture, data flow, and logic sequences for the core operational modes of the LOCKON EWAC system. Use this as a reference guide when troubleshooting, extending functionality, or understanding how the React frontend interacts with the Python/Rust backend.

---

## 1. WARDRIVING (SCAN)
**Objective:** Passive 802.11 Access Point Discovery & Geolocation mapping with GPS-validated coordinate pinning.

### Flow Sequence
1. **Trigger (`TopBar.tsx`)**: 
   - User clicks **"Start Scan"**.
   - `createMission` (`src/lib/wardrivingDB.ts`) writes the SQLite mission record; `startMission` in `missionStore.ts` then puts it in state.
   - IPC payload `{"cmd": "start_scan", "data": {"mission_id", "simulate", "com_port", "baud_rate", "interface_name", "scan_interval"}}` is sent via `engineIPC`.
2. **Backend Execution (`engine/ipc/survey.py`)**:
   - Python spawns two background daemon threads: `_wifi_loop` (in `survey.py`) and `_gps_loop` (in `engine/ipc/gps_track.py`). The Wi-Fi loop starts a third, `_extra_adapters_loop`, which looks for other Wi-Fi adapters every 10 s (`EXTRA_ADAPTER_POLL_S`) and scans with each on its own thread. A second adapter's readings are put on the selected adapter's scale per band by `RssiCalibrator` (`engine/scanner/adapter_cal.py`): the median difference of at least 8 readings of one access point both heard within 2 s. Until then they are held back. A band still short of 8 such pairs 30 s after that adapter's first reading on it is published adjusted by the median of the pairs it has, refined by each later one, or as read when it has none, and said once per band in a toast that gives the number of pairs. The 30 s start again for such bands when the adapter is plugged back in or carries on after the selected adapter was missing (`restart_wait`), and a reading on no known band is never published. One calibrator serves a run, from Start or Resume to Pause, so a different adapter swapped in mid-run starts from the first one's offset.
   - `engine/scanner/wifi.py` triggers a scan on the Wi-Fi adapter via `pywifi`, and the loop reads the results as soon as the WLAN service says the scan is complete (`ScanNotifier` in `engine/scanner/wlan_api.py`), or after the scan interval when no such notice comes. The readings are built from the Windows WLAN API's rows when it answers for the scanned adapter, which takes about 0.03 s against `pywifi`'s 0.5–0.7 s; otherwise from `pywifi`, filled in from the WLAN API and then `netsh`. A reading the OS has not heard again since the last cycle is skipped rather than re-reported.
   - **Scan interval**: 3 s by default, the gap between scan requests. The engine accepts 0.5–300 s; the Settings slider (RF Tuning → SCAN INTERVAL) offers 1–10 s and recommends 2–3 s. A change while a scan is running is sent as `set_scan_interval` and takes effect without restarting.
   - `engine/gps/reader.py` continuously parses NMEA 0183 sentences from the Serial COM port (e.g., U-blox receiver), extracting lat, lon, altitude, HDOP, satellites, speed, and heading.
   - **Which port**: the one in Settings (`com_port`). The operator does not have to get it right. When it is missing, or opens and sends no checksummed NMEA for 10 s (`SILENT_PORT_SECONDS`, `search_if_silent`), the reader looks for the receiver on the other ports, read only, with DTR and RTS low and nothing written, likely receivers first (`_probe_order`), and takes one only when exactly one sends NMEA; the port it is found on becomes the GPS port in Settings. Two or more ports sending NMEA are named to the operator, and none is used until one is chosen in Settings (PAUSE and RESUME) or the others are unplugged. What a found receiver sent during the search is thrown away when it is taken. Before the take, what the port in Settings received during the search is read without waiting (`_holds_nmea`): a receiver slow to start that holds NMEA there keeps that port, and the port found is closed (`_settle`). STOP ends a search at the port it is reading; a STOP as the search takes a port waits for the take and closes it (`_port_lock`, held by `start()`, `stop()` and the take).
3. **GPS Quality Pipeline (`reader.py`, then `engine/ipc/gps_track.py` → `_validate_gps`)**:
   - Four stages, each of which exists because it was once missing and something wrong was drawn on the map. Before any of them records anything, the survey waits for the first fixes to agree (GPS SETTLING, `src/lib/gpsSettling.ts`; see [GPS and survey technique](GPS_AND_SURVEY.md)):
     - **Stage 0: Fix validity** (`engine/gps/reader.py`) — GGA's `gps_qual` (0 = no fix) and RMC's `status` ('V' = void) are read. Nothing read them until v1.0.0, and both sentences still carry a latitude and a course when they are saying the position is unusable. A receiver that *loses* lock keeps emitting them and overwrote the last good fix each time, which is where a parked vehicle got both a moving track and a heading.
     - **Stage 1: HDOP Quality Filter** — Rejects readings with HDOP > 5.0 (poor satellite geometry). HDOP of 0 ("not reported") is accepted, which is why Stage 0 matters: a receiver with no fix often reports no HDOP either.
     - **Stage 2: Speed Outlier Detection** — Uses Haversine distance to calculate implied speed between consecutive valid readings. Rejects readings implying > 200 km/h (GPS multipath/jump). After 20 rejections in a row (`_GPS_REJECTS_BEFORE_REBASELINE`) the reference position is rebuilt from the current fix and a `gps_error` says so, so a stale reference (the rig was moved, or the simulator ran first) cannot reject every fix for the rest of the drive. Two fixes judged less than 0.1 s apart (`READ_TOGETHER_SECONDS`: one second's GGA and RMC, or a burst the driver held) are judged as 1 s apart, and the one accepted becomes the reference; up to v2.1.0 they were accepted unchecked and the reference stayed on the first, so the live fixes after a burst were refused.
     - **Stage 3: Movement threshold** (`src/lib/engineEvents/survey.ts`) — a validated fix joins the **track** only once it is `gpsStepFloorM` from the last recorded one: `GPS_STEP_M` (5 m), or 5 m × HDOP when that is larger. Consumer GPS scatters several metres while stationary, and one archived survey holds 280 fixes spanning 9.9 m end to end.
   - Only validated GPS coordinates are stamped onto AP results and emitted to the map trail.
   - **Stage 3 is not cosmetic, and operators should understand why.** The track is the baseline the estimators trilaterate from. Recording scatter as travel does not merely draw a messy line — it hands the localizer a survey geometry that does not exist.
4. **WiFi Signal Processing (`engine/scanner/ap_track.py`)**:
   - **EMA Smoothing**: Raw RSSI values are smoothed using Exponential Moving Average (`EMA_ALPHA = 0.6`) to reduce jitter from Windows WiFi cache.
   - **Trend Detection**: An AP's first sighting is `NEW`; after that it is classified as `RISING`, `FALLING`, `STABLE`, or `PEAK` based on consecutive EMA deltas.
   - **OUI Vendor Lookup** (`engine/scanner/oui.py`): The BSSID is matched against Scapy's built-in `manufdb`, providing offline lookup for over 50,000 MAC manufacturer prefixes. Capable of detecting Randomized MACs.
   - **Timestamps**: `first_seen` and `last_seen` ISO timestamps are tracked per AP.
5. **Data Pipeline**:
   - WiFi results (BSSID, SSID, RSSI, Encryption, Vendor, Trend, Timestamps) and validated GPS coordinates are merged in `engine/ipc/survey.py` (`_publish_aps`).
   - Python emits the `aps_batch` event to the Tauri frontend over stdout/stdin.
6. **Location Estimators (`src/lib/localization.ts`)**:
   - Three methods, selectable in Settings → RF Tuning. All are regression-tested against simulated ground truth in `tests/localization.test.mjs` (`npm test`) — read that file before changing any of the maths.
   - **Likelihood Grid** (`bayesian_grid`, recommended) — coarse-to-fine grid search for the position that best explains every reading, in local metres. Expands the search when the peak lands on a boundary, and derives an **error radius** from the posterior spread instead of discarding it.
     - The **only** method that can place a transmitter off the surveyed path.
     - Detects the mirror ambiguity (below) and reports both candidates.
     - **Does not assume it knows the transmitter's power.** `-40 dBm at 1 m` is one constant for every access point in the world, and real EIRP spans well over 10 dB. A power error scales every modelled range by the same factor, so the fit slides the transmitter toward or away from the road to absorb it: median error on an L-route went 9.3 m → 18.1 m at 6 dB of spread, and the stated 95% radius covered the truth **52%** of the time. The power is now given 2 dB of slack (`POWER_PRIOR_DB`, chosen by sweep) and the radius is widened by what 6 dB of unmodelled difference would cost, proportional to the estimate's distance from the nearest sighting. Coverage at 6 dB is now 94%. Fitting the power *freely* was measured and is worse — see `docs/AP_LOCATION_METHODS.md` §4b-iii before revisiting it.
   - **Track Position** (`weighted_centroid`) — signal-weighted average of sighting positions. A convex combination, so it **cannot leave the path that was driven** (measured: 0.0 m off-track in every trial). Fast; a baseline, not a fix.
   - **Multilateration** (`trilateration`) — Levenberg-Marquardt least squares over modelled ranges, run **to convergence**. The previous implementation ran ten fixed gradient steps and stopped at ~65% of its correction, and seeded from a hash of the BSSID so part of every coordinate came from the MAC address. Both are gone; the fix improved accuracy 66–79% where route geometry allows.
   - **Route geometry decides what is possible.** With all sightings on one straight line the likelihood is symmetric about that line, so which side the AP is on cannot be determined. Measured over five seeds: a single straight pass landed on the wrong side 2 times in 5; **driving the same street twice got it wrong 5 times in 5**, because a second pass reinforces the symmetry. A route with one turn: 0 in 5, and the median error dropped from 31 m to 5 m. Tell operators to turn a corner.
   - **No baseline, no estimate — and this is the one to brief operators on.** Below `MIN_ALONG_TRACK_M` (25 m of travel) `estimateLocation` refuses **before** dispatching to any method. It is not a limitation of one estimator: no search can recover a position the geometry does not contain, and three of them failing in three different ways produced three wrong answers instead of one honest refusal. Until v1.0.0 they ran anyway, and the result was not merely imprecise but *unstable* — solving for a transmitter a hundred metres away from a cluster of sightings ten metres across is ill-conditioned, so a few dB of fading moved the answer tens of metres and the access points visibly crawled around the map. Selecting Multilateration made it worse, because the most geometry-hungry method degrades furthest when there is no geometry.
     - What the operator sees instead: **one numbered marker per place they stood**, giving the count of access points heard from there. Grouped on a ~30 m grid rather than averaged, so two stops stay two markers rather than one between them where nothing was measured.
     - What resolves it: **move.** Drive or walk past the access points. The marker's tooltip says so.
   - **Cost is bounded.** The grid search is ~6 ms per AP (down from 40 ms). Live scanning is limited by a per-second estimation budget so a dense block cannot saturate the render thread; archive post-processing yields to the event loop as it runs.
7. **Rendering (`MapView.tsx`)**:
   - Renders AP markers as GeoJSON points with null-safe coordinate filtering. Access points whose position could not be resolved are **not** in that source — they are grouped into counted DOM markers instead, because every one of them lands on the receiver (measured at 1.6 m apart across twelve transmitters 30 to 300 m away) and would otherwise stack into one unreadable pile that still implies that many distinct positions.
     - DOM markers rather than a MapLibre symbol layer on purpose: symbol text needs `glyphs`, and the flat-grid fallback has none, so the count would disappear in exactly the degraded conditions where it matters most. (A DOM marker is also unaffected by which basemap is underneath, which matters more now that an installed PMTiles archive is one of the possibilities.)
   - Vehicle position (ego marker) follows validated GPS trail, and is **hidden until a fix exists**. It used to be created at `MAP_DEFAULT_CENTER` and left visible, which drew a vehicle in central Bangkok on a survey anywhere else.
   - Map uses `useRef` imperatively to bypass React re-renders for 60FPS performance.
8. **Persistence & Post-Processing (`wardrivingDB.ts`)**:
   - Every AP observation is logged as a `scan_log` (bssid, rssi, lat, lon, mission_id) for future replay.
   - GPS trail points are logged as `gps_log` entries for route reconstruction.
   - **Archive load**: the history cap rises to **100 sightings** per AP, selected for spatial and signal diversity rather than raw strength, and the position is estimated again over them. See `docs/AP_LOCATION_METHODS.md` for the measurements behind the estimators.
---

> **Everything above is what the software does.** What *you* do decides more
> about a survey's quality than any setting in it: an access point's position is
> fixed by where ranges taken from **different places** intersect, so a parked
> survey locates nothing and a straight route cannot tell which side of it a
> radio sits on. See **[GPS and survey technique](GPS_AND_SURVEY.md)**.

---

## 2. LAN AUDIT (START SWEEP)
**Objective:** Deep scanning of local subnets to identify active hosts, open ports, OS variants, and vulnerabilities.

### Flow Sequence
0. **Joining the network to be audited (optional, `TargetDrawer.tsx`)**:
   - A sweep covers the network this machine is joined to. When the drawer's access point is not that network, **CONNECT & AUDIT** joins it: `{"cmd": "join_network", "data": {"ssid", "bssid", "encryption", "auth_type", "passphrase", "interface_name"}}`, plus `ssid_hex` for a name whose octets are not UTF-8 (below).
   - `engine/scanner/wlan_join.py` writes a temporary `LOCKON-AUDIT-...` profile (connect manually), hands it to `netsh wlan add profile` through a file deleted at once, connects, and polls `netsh wlan show interfaces` until this SSID is associated and DHCP has answered. Emits `join_network_progress` (`profile` / `connecting` / `address`), then `join_network_completed` with `bssid_joined` and `bssid_matches` — Windows joins by SSID, so it may join another radio of the same network — or `join_network_error`.
   - Refused during a sweep or a passive capture, and for Enterprise, WEP, WPA1 and hidden networks, each with the reason. With no passphrase it reuses the profile Windows already saved for the SSID, creating nothing.
   - On a join that landed on this radio with an address, the drawer goes straight to LAN AUDIT. The page lists the `LOCKON-AUDIT-` profiles Windows still holds (`list_audit_profiles` → `audit_profiles`) with **FORGET** (`forget_network`, which deletes only that prefix).
1. **Trigger (`IntrusionPage.tsx`, `SweepConfigModal.tsx`)**: 
   - User clicks **START SWEEP**, which opens the **SWEEP CONFIGURATOR** and asks the engine for this machine's subnets (`list_sweep_targets`, answered by `sweep_targets`: each subnet with its adapter, whether it carries the default route, and whether the adapter is virtual). Under **NETWORKS TO SWEEP** the network in use is ticked; other adapters are offered unticked, and a VMware, Hyper-V/WSL or VPN adapter is marked VIRTUAL, whatever its address range. Two adapters on one range are one row, named for the adapter Windows sends the sweep through, with the other listed under it; if the other is on a different network that uses the same range (a different gateway or SSID), the row says that network is not swept and that disconnecting the first adapter is how to audit it. A range can be typed in (at most a /22); one holding none of this machine's addresses has every address probed directly, since ARP cannot see past a router. Then QUICK SWEEP, DEEP SCAN or STEALTH MODE (the default-credentials check DEEP once offered was removed in v2.0.7). **START SWEEP** begins it.
   - `startIntrusion` updates `intrusionStore` to an active state, generating a unique `SCAN-[timestamp]` Session ID.
   - IPC payload `{"cmd": "start_intrusion", "data": {"scan_mode": "QUICK", "session_id", "subnets": [...]}}` is sent with the ticked networks, the first swept as primary; a RE-SCAN from history ticks the one subnet it was asked for.
2. **Backend Execution (`engine/scanner/lan.py`, with discovery in `engine/scanner/lan_discovery.py` and probes in `engine/scanner/lan_probe.py`)**:
   - **Phase 0 (Which subnet)**: the page sends the ticked list and the first is primary; the rest are swept in background threads. A caller that sends no list gets every adapter's subnet, with `get_all_subnets()` promoting the one carrying the **default route** to primary. The page used to send no list, so a laptop's VMware and Hyper-V networks were swept and reported beside the network being audited. Interface order alone used to decide this, which on a machine with VMware adapters gave the full sweep to an empty `192.168.198.0/24` while the operator's real network was scanned as an afterthought — reported as "swept the subnet, 0 hosts", true of the wrong subnet.
   - **Phase 1 (Host Discovery)**: Fires a UDP datagram at each address in the range (port 53) to force ARP resolution — not ICMP, which needs admin on Windows — then waits `ARP_SETTLE_SECONDS` (1.5 s) and reads the OS ARP table. Only addresses in that table are probed. If ARP finds no host other than this machine, DEEP probes the whole range; QUICK and STEALTH probe only `.1`, `.254` and this machine's own addresses.
     - **An adapter network wider than /22 is narrowed** to the /22 around this machine (`MAX_SWEEP_PREFIX`).
     - **The range is the CIDR, not an assumed /24.** `_udp_ping_sweep` enumerates the actual network. It previously took the first three octets and swept 1-254 regardless of prefix length, which sent datagrams *outside* a `/25` and covered 254 of 65,534 addresses on a `/16`.
     - **Capped at `MAX_UDP_SWEEP_ADDRESSES` (1,024) per subnet.** Each datagram to an unused address causes an ARP broadcast the whole segment must process, so sweeping a `/16` in full would degrade the network under assessment. Addresses beyond the cap are never contacted.
     - **This narrows the sweep, and it is reported.** On a wireless guest network 254 addresses routinely reduce to 2. The engine emits `intrusion_scope` per subnet with `addresses_in_range`, `addresses_probed`, `skipped_by_arp_filter` and `addresses_never_swept`, plus the raw `udp_sweep` counters; `intrusion_complete` carries the totals across every subnet. Two different caveats, kept apart on purpose: a host that is powered on but silent, firewalled against ARP, or slow is **asked and absent**, while an address past the cap was **never asked**. Only the first is even a weak observation, and **absence in either case is not evidence that nothing is there**.
   - **Phase 2 (Service Enumeration)**: TCP connect scans against the live hosts. **QUICK and STEALTH = 9 ports** (`TARGET_PORTS`); **DEEP = 37 TCP + 7 UDP**. Grabs service banners and HTTP `<title>` tags for context. A web answer is read to its page's title, for 2,048 bytes and at most 1 s after its headers (`TITLE_READ_S`), and no further than the point where no title can follow; the `Server` header is read from the headers alone, for HTTP, HTTPS and SSDP. The counts shown in the Sweep Configurator have to match these lists — they describe the scope of the sweep in the report, and they drifted once already.
     - **DEEP also does, per host:** TLS inspection (`deep_ssl_scan`) on one port, the first of `TLS_PORTS` (443, 8443, 9443, 5986, 6443, in that order) that is open. Up to v2.0.18 it took whichever of them answered first, which on a host with two of them open could change from run to run, and the findings with it. That inspection is about 11 TLS connections to the port (`TLS_CONNECTIONS` in `sweepModes.ts`: the certificate, TLS 1.0 and 1.1, the negotiated suite and one per weak family, and the HSTS request), some offering only weak ciphers, so an IDS may log it as a TLS scan; the DEEP card says so. UDP probes of 53, 123, 137, 161, 500, 1900 and 5353; on 161, one SNMPv3 discovery request with no community string (an agent that speaks only v1/v2c does not answer it); when 445 is open, the Windows version from the SMB NTLM challenge, whether signing is required (read from the negotiate that exchange opens with, so no extra packet), and whether SMBv1 is accepted (one more negotiate; a measured refusal drops the EternalBlue inference). Signing not required and SMBv1 accepted are reported as the on-demand SMB check reports them, with the same findings (`host.smb`, scored by `assessHost`). No login or community string is tried.
     - QUICK's and DEEP's TCP port probes run through one shared pool capped at `MAX_PORT_PROBE_THREADS` (128). Host workers: 50 for QUICK, 100 for DEEP, 10 for STEALTH. DEEP's 100 workers used to spawn a thread per port each, so the scanner could ask the OS for roughly 3,600 threads at once. **The cap is on the TCP probes only.** Each live host's TTL ping and reverse DNS lookup, and in DEEP its TLS and SMB checks, run in the host's own worker, and DEEP's seven UDP probes (the SNMPv3 request among them) get a thread and a socket each, all outside the pool: a simulated DEEP sweep of a /24 where every address had an open port peaked at 930 threads and 700 UDP sockets, and three such /24s at 1,732 threads and 1,400 sockets. A probe still queued in the pool when its run is stopped never starts (`_probe_port_for_run`), so STOP and a new sweep do not wait behind the old queue; one already connecting runs out its timeout.
     - **STEALTH** shuffles the port order, probes one port at a time with a 0.1-0.5 s gap and 0.5-2.0 s between hosts, ten hosts at a time, and uses a longer per-connection timeout. Its port probes are slower and less bursty than QUICK's, but **discovery is not slowed**: like every mode it starts with one UDP datagram to each address in the range, sent in one burst (253 datagrams within a millisecond on a /24), and the SSDP, NetBIOS and mDNS queries. A full-subnet scan is still a pattern an IDS correlates. Describe it as lower-noise port probing, never as evasion. Its timeout is passed to `scan_port` as a parameter: it used to be assigned to `self.timeout` while ten workers raced, which could leave the scanner permanently slow.
   - **Phase 3 (OS Fingerprinting)**: Analyzes ICMP TTL return values (e.g., `128` = Windows, `64` = Linux/Unix, `255` = Cisco/Router) and reads the network card's maker from the table the Wi-Fi survey uses (`engine/scanner/oui.py`; a locally administered address names nobody, and `HYPERVISOR_OUIS` names the virtual machines that table does not). The device guess (`determine_os`) goes from what says most to what says least: a Windows version the SMB service volunteered (DEEP), the services' own words, the host's name, ports that name a device or Windows (`_ports_outweigh_maker`), the maker (`_device_from_maker`), the other ports, a randomised address with nothing open against it, and the TTL. HP has no maker rule: a printer is a host with 9100, 631 or 515 open, which only DEEP probes. 445 alone, or beside a web page, is Windows unless the TTL is not one Windows sends, or Apple, Raspberry Pi, Synology or QNAP made the machine. No finding reads the guess.
3. **Vulnerability Mapping & UI Polish**:
   - Python emits discovered hosts to the frontend.
   - **Offline CVE Intelligence (`cve_db.py`)**: During parsing, the engine cross-references open ports, service banners, and OS with an offline matrix of known CVEs (e.g., flagging Apache 2.4.49 for CVE-2021-41773).
     - The matrix in force is the hand-curated seed **with any downloaded snapshot merged over it**, never replaced by it. Replacing it was a real defect: a successful NVD pull returned none of 14 of the seed's 23 entries — Heartbleed among them — and switched those findings off while reporting the data as current. A refresh may only ever add. `active_matrix()` owns that, and memoises the merge because `lookup_cves` is called once per service per host.
     - A lookup collects **every** version key that matches, most specific first, not just the narrowest. With only the seed loaded no product had both a line key and an exact key inside it, so taking a single winner looked correct; a snapshot has both routinely, and the narrower key silently shadowed the wider one's advisory.
     - `fixed_in` is a property of the CVE **within a version line**, earliest winning, and seed entries are exempt from a downloaded bound. NVD describes some flaws both as a range fixed before version X and as X itself affected; taken literally that reports a host running the release that contains the fix.
     - A downloaded range is keyed to the line of its lower bound, and a range with **both bounds** is also matched by comparing versions (`_range_index`, built once per matrix), so it reaches every line it spans: regreSSHion, which NVD gives for OpenSSH as 8.5p1 and as 8.6 up to and including 9.8, was keyed at 8.5 and 8.6 and missed every host from 8.7 to 9.7p1 until v2.1.0. Such a match is labelled `version_range`. A range with no upper bound is still matched only in its own line, one with no lower bound not at all, and a version that cannot be placed (`2.4`, a release candidate, a pre-release letter) is not matched across lines. Nor is a release that adds a letter or a portable number to an upper bound NVD states inclusively: "up to and including 9.8" is kept as `affected_to` beside its `fixed_in` of 9.9, and 9.8p1, the release that fixed regreSSHion, is left out; from v2.1.1 so is an OpenSSH release with no portable number at such a bound (OpenBSD's own 9.8, which fixed it as well, or a vendor's 9.8p1 with the number left out). And from v2.1.1 a range is not matched in another line at or past a release the advisory's own description names as fixed in that line (`_fixed_in_line_by_description`): NVD gives CVE-2018-16845 for nginx as 1.1.3 up to 1.15.6, while its text says "before versions 1.15.6, 1.14.1", so 1.14.1 and 1.14.2 were reported. Wording that only looks like a fix (another vendor's package, a two-number release, a description cut short) is not read as one, which keeps the match. Over every range in a real snapshot that names such a fix, the rule takes out three advisories in three lines, each fixed there by its own text. Ranges are compared only in data downloaded in snapshot format 3 (`cve_feed.compares_ranges`), which keeps that bound; older data keeps each range in its own line until **UPDATE NOW** (Settings, Local Data, CVE intelligence) replaces it. `coverage_note` says which in the report.
     - **A vendor's build that names no distribution** (`vendor_build`, from v2.1.1): an OpenSSH release with no portable number (`OpenSSH_8.7`, as Red Hat Enterprise Linux 9 and the distributions built from it send it, and as OpenBSD's own sshd sends its release) and Microsoft's `OpenSSH_for_Windows_9.5` are qualified as possibly fixed by their vendor, at SUSPECTED, with a basis that is true whoever built them. Those vendors patch without changing the version, so the finding sends the reader to the vendor's advisories rather than to a version outside the range, which a patched build never reaches. A banner that names a distribution keeps the distribution's reason.
     - **Advisories a server banner cannot speak to** are dropped, not downgraded: a platform-bound flaw without a banner naming the platform, and a flaw in the OpenSSH clients (`ssh`, `scp`, `ssh-agent` and the rest, read from the description), which a malicious server exploits against a user, not the sshd that was found. From v2.1.1 the client's own configuration counts as the client (`VerifyHostKeyDNS`, `ssh_config`): CVE-2025-26465 was reported on nearly every sshd from 6.9 to 9.8 once ranges were compared across lines. Client-only advisories whose wording no safe pattern reads are named by id (`_CLIENT_SIDE_CVES`): six old ones, and from v2.1.3 CVE-2024-39894, CVE-2019-6110 and CVE-2021-36368, named before any of them was matched: none is in the snapshot of 2026-12-20, and given a range with a lower bound, each would match every sshd in it.
     - **What a host's other ports say** (`qualify_host_matches`, once a host's ports are read, nothing sent): a distribution one banner names (`OpenSSH_8.4p1 Debian-5+deb11u3`) qualifies the untagged matches on the rest of the host as possibly backported, at SUSPECTED; and an OpenSSL a plain-HTTP Server header names is reported on the host's TLS port, once per host, or kept on the plain port at SUSPECTED when no TLS port was seen using it.
     - Updates query NVD **by CPE** (`virtualMatchString`) and keep only matches whose vendor and product are the ones asked about. A keyword search pulled a cPanel advisory into the Apache table and told a stock RHEL 7 host it was vulnerable to a mod_ssl flaw. What a pull could not establish — products that came back empty, result sets that hit the page cap — is recorded in the snapshot and named in `coverage_note`, because a product nobody could retrieve must not read as a product with nothing against it. Each request has one deadline and a size cap (`_get_json`, `_read_capped`); an answer that ends before its Content-Length, or a chunked one before its last chunk, fails as "the answer was cut off after N of M bytes" (or "after N bytes"), and the data in force stays as it was. Up to v2.1.2 the first read as a JSON parse error and the second as `IncompleteRead(0 bytes read)`.
   - **Advisories that cannot be banner-matched (`OS_INFERRED_CVES` in `cve_db.py`)**: SMB and RDP publish no patch level, so EternalBlue (445) and BlueKeep (3389) can only be inferred from the Windows version plus an open port. The version is the NT version the host's SMB service reports in its NTLM challenge ("Windows 6.1 build 7601"), which a DEEP sweep reads from every host with 445 open; `annotate_host_inferences()` adds the advisories for NT 6.1 and earlier. The OS guess is not used — it says "Windows", never a release — so a host with no SMB version gets no inference. (It used to be matched against the OS guess, and could never fire.) Every one carries `inferred: true` and a `basis`, and the rule set reports them at **SUSPECTED, not LIKELY**: a patched host is indistinguishable from an unpatched one by this method. Severity is unchanged — the flaw is as serious as it is; only the confidence differs, which is why severity and confidence are separate fields.
     - This used to live in the frontend as `getPortIntel`, a private table of six CVE ids with its own severities and colours. Two of them could never reach the report, because the engine's matcher works from banner versions — so an operator saw "CVE-2019-0708 BlueKeep CRITICAL" on screen and the exported document said nothing about it. **There is no CVE knowledge in the frontend any more.**
   - **Risk scoring in the UI comes from the same rule set as the report.** The LAN audit page (`src/components/intrusion/hostAssessment.ts`) calls `assessHost(toHostInput(host, false))` — the identical call the report makes — and colours borders, text and port badges from `severityStyle`. It used to run its own ladder with a fallback that scored by port number alone, where any of 445/21/23/3389/5900/**22** open made a host HIGH; `riskEngine` has no rule for port 22 at all, so an SSH-only host was HIGH on screen and absent from the report. That heuristic appeared in five places, including the `criticalNodes` figure persisted to `intel_reports`, and is gone from all of them.

4. **Deep inspection, per host and per network.**
   The sweep tells you what answered. These say what is wrong with it, and each is
   started by the operator rather than run automatically, because every one of
   them talks to the target.

   - **Per host, under INSPECTION & ACTIONS in the drawer:** vulnerability scan, SMB
     enumeration, the web exposure check, route trace, and **TLS /
     certificate inspection**. The TLS panel is offered on whichever implicit-TLS
     port the sweep actually found open — 443, 8443, 465, 636, 993, 995 — and
     deliberately not on 80, because this scanner does not speak STARTTLS and a
     failure there would read like a result.
   - **Every panel is gated on which host it belongs to.** The engine names the
     subject in each payload, and the drawer renders a result only under that
     host. Without the gate, scanning host A and then opening host B showed A's
     CRITICAL finding under B's header, with the button reading SCAN COMPLETED.
   - **An inconclusive check is shown beside the findings, not instead of them.**
     `ssl_check.py` builds an explicit `inconclusive` list on a stated rule — "a
     check that did not run produces an entry in `inconclusive`, never a finding" —
     and the panel prints it with the sentence that its absence from the findings
     is not a pass. A TLS check that could not complete looks exactly like one
     that found nothing wrong.

   - **Per network, beside the recon summary: ANALYSE NETWORK SEGMENTATION.**
     Reads every subnet the sweep found, pings each one's assumed gateway for
     inter-VLAN reachability, compares gateway MACs already in the ARP cache, and
     broadcasts one DHCP discover to count the servers that answer. The DHCP part has to bind UDP 68, which normally needs
     elevation and is held by the Windows DHCP client, so it usually reports that
     it could not run.
   - **Most of what it reports is inferred, and it says which.** A VLAN id here is
     the third octet of the range and a gateway is the first usable address by
     convention; only the gateway's reachability is measured. The engine ships
     `vlan_id_basis` and `gateway_basis` alongside the values so no screen can
     render one as the other, and the report's table prints the basis inside the
     cell rather than in the column header — a header can be skimmed past.
   - **It is carried as context, not as findings**, like the traceroute path: a
     findings count is a figure management acts on, and this check cannot tell a
     deliberate flat network from an accidental one. The one measured result —
     two DHCP servers answering one discover — travels in the engine's own
     findings list, where it belongs.

   Results from all of these are frozen into the archive when the sweep is saved.
   The PDF derives every finding from that blob rather than from the database, so
   a result left in component state would be watched on screen and absent from the
   document.

---

## 3. ANTENNA BENCHMARK
**Objective:** Evaluate the performance, gain, and channel distribution of the attached Wi-Fi adapter/antenna.

### Flow Sequence
1. **Trigger (`src/components/settings/BenchmarkCard.tsx`)**:
   - User clicks **"RUN BENCHMARK"**.
   - IPC payload `{"cmd": "run_benchmark"}` is sent.
2. **Backend Execution (`engine/ipc/hardware.py`)**:
   - Refuses if the selected adapter is not connected.
   - Asks the OS for three ordinary scans through `pywifi`, waiting 4 seconds after each, and reads what the adapter reports on whatever bands it supports. It does not tune channels or capture beacons itself.
   - Keeps only the *strongest RSSI* per BSSID seen across all passes, with its channel.
3. **Data Return**: 
   - Emits `benchmark_progress` (`aps_found`) after each pass, then `benchmark_result` with `interface`, `rssi_values`, `channels`, `total_aps` and `duration_ms`. The frontend gives up after 5 minutes.
4. **Visualization (`src/components/settings/BenchmarkCard.tsx`, bands counted in `useHardwareRuns.ts`)**: 
   - Frontend renders the breakdown inline (no charting library is used; `recharts` is not a dependency):
     - **Score, APs detected, strongest / weakest / average signal and duration.**
     - **Signal Distribution**: one stacked bar of Excellent (≥ -50 dBm), Good (-51 to -60), Fair (-61 to -70) and Weak (< -70).
     - **Band breakdown**: 2.4 / 5 / 6 GHz counts, plus networks whose band was not reported.
     - **Comparison History**: earlier runs, with a side-by-side comparison of two.

---

## 4. STATE & PERSISTENCE ARCHITECTURE (DATA LAYER)
**Objective:** Manage high-frequency data streams without UI freezing, while ensuring long-term data persistence.

### Components
1. **Zustand Stores (Real-time State)**:
   - `missionStore.ts` — Wardriving AP state and sighting history. The estimator maths lives in `src/lib/localization.ts`; a state container is the wrong place for numerical code that needs testing.
   - `engineStore.ts` — GPS position, config (locationMethod, scanInterval, COM port and baud rate, map style, operator name), hardware status. **Uses `persist` middleware** to save that config across app restarts. There is no HDOP setting: the 5.0 limit is fixed in the engine.
   - `intrusionStore.ts` — LAN audit state.
   - `auditResultsStore.ts` — finished per-host inspection results, kept in `sessionStorage` so they survive a reload or a move to another screen.
   - `reportStore.ts` — Intel reports with full SQLite synchronization (add, delete, rename, **clearAll**).
   - `passiveSigintStore.ts` — passive LAN discovery session state (kept across navigation).
   - `uiStore.ts` — UI preferences (vehicle icon, visual toggles).
   - This decouples the UI from the database overhead. React components only subscribe to specific slices of the state to minimize re-renders.
2. **SQLite via Tauri Plugin (Persistent Database)**:
   - Built on `tauri-plugin-sql` and managed via `wardrivingDB.ts` / `intrusionDB.ts` / `benchmarkDB.ts`.
   - **Wardriving Tables**: `missions`, `access_points` (one row per BSSID, across missions), `mission_access_points` (what each mission observed of each AP), `scan_logs` (every AP observation), `gps_logs` (GPS trail points), `mission_coverage`.
   - **Intrusion Tables**: `scan_sessions`, `intrusion_hosts`, `intrusion_ports`.
   - **Benchmark Table**: `antenna_benchmarks` (antenna performance records).
   - **Intel Tables**: `intel_reports` (generated PDF reports with metadata).
   - **Findings**: `findings` (one row per issue, with a stable fingerprint), `assessment_baselines` (retest snapshots) and `baseline_findings` (the findings each baseline recorded).
   - Multi-statement writes go through `executeTransaction` (`src/lib/database.ts`), which runs them in one transaction on the host (`src-tauri/src/db.rs`).
   - Data is explicitly flushed to the DB at strategic intervals (e.g., `completeMission()` when stopping a scan, or `createSession()` when archiving a sweep).
   - This ensures that if the app crashes, the UI reloads gracefully without losing archived intelligence.
   - **Backup**: Settings → Local Data → Database backup has one button, BACK UP NOW. The host writes a copy with `VACUUM INTO` to the Downloads folder as `LOCKON-EWAC-backup-YYYY-MM-DD-HHMMSS.db`, adding `-2`, `-3` when that name is taken, so no file is overwritten (`src-tauri/src/backup.rs`). While it is written the file ends in `.partial`, so an interrupted copy never looks finished. A finished copy that another program holds open is renamed as soon as it is let go, waiting as long as the copy took (at least 1.5 s, at most 30 s); after that it is kept under its `.partial` name and the message says where, never deleted. The page sends no path. The row shows the path and size and a SHOW IN FOLDER button. Restoring is manual: see docs/TROUBLESHOOTING.md.
   - **Backup before an update**: when the database has a migration still to run, the host copies it the same way before the SQL plugin runs any, from a read-only connection of its own, as `LOCKON-EWAC-backup-YYYY-MM-DD-HHMMSS-before-v<version>.db`, and keeps the first and the newest such copy made by each of the last three versions, with up to two more of each that hold what those do not: it compares the last row of each table, because a copy made after an older one was put back holds work that neither the first nor the newest may have (`src-tauri/src/backup.rs`, a plugin registered ahead of the SQL plugin in `lib.rs`). sqlx stops at a failed migration, so every later start, by the same version or one that fixes it, copies a database the earlier migrations have changed. `_sqlx_migrations` records which migrations ran, not whether a start succeeded, so the host reads it in each earlier copy, newest first, and walks back while a copy cannot have come from a start that succeeded: one the same version made, or one that records exactly what the next does. It stops at a copy that records a migration the next lacks (the database was restored past it) and at one another version made that records less (that start may have succeeded). The newest copy walked that records what the oldest does is the copy from before the update, unless the database still records the same, when this start's own copy is: the startup error and the Local Data card name it, under whatever name it has (a renamed one, or a finished `.partial`), and it is kept, with the copies on the way back to it where the version changes. A copy that is only in the cloud (a OneDrive placeholder) is not opened. Only a name the host writes exactly (a version `x.y.z`, then `-2` to `-99` at most) is pruned, so a copy renamed to keep is not. No window exists while the copy runs. A copy that cannot be made is printed to the host's stderr, shown as a warning when the window opens and on the Local Data card with the reason, and never stops the app from starting. A copy cut short leaves a `.partial`, and may leave a `.partial-journal` beside it; before the next copy the host deletes those it named itself, a `.partial` only when it is empty or its journal is still there (SQLite deletes the journal when the copy commits), so a finished copy kept under that name stays.

---

## 5. IPC BRIDGE PROTOCOL (RUST ↔ PYTHON ↔ REACT)
**Objective:** Maintain a highly decoupled system where Python handles network packet sniffing and React handles UI, bridged by Rust.

### How it Works
1. **Tauri Shell Plugin (Sidecar)**:
   - The Python engine (`ewac-engine.exe`) is spawned by Rust as a sidecar process.
2. **Standard I/O JSON Protocol**:
   - React sends commands via `engineIPC.send()`: e.g., `{"cmd": "start_scan", "data": {...}}`.
   - Every command is typed via the `EngineCommand` union in `src/types/engine.ts` for compile-time safety. The union and the `handlers` dict in `engine/ipc/handler.py` currently hold the same **34** keys, and every one has a caller in the UI; `engine/tests/test_handler_routing.py` holds which method each reaches.
   - Rust forwards this to Python's `stdin`.
   - Python processes the command and emits data back via `stdout`: e.g., `{"event": "aps_batch", "data": {"aps": [...], "total": n}, "ts": ...}`.
   - **Auto-Reconnect**: If the sidecar crashes, the IPC layer automatically retries with exponential backoff, emitting `reconnecting`/`reconnected`/`reconnect_failed` events.
3. **Simulator Mode** (`engine/scanner/simulator.py`):
   - Drives a scenario: a vehicle moving along a route past 11 access points at known positions, with RSSI from the same path-loss model `src/lib/localization.ts` inverts, plus 6 dB log-normal shadowing.
   - Sightings go through `ApTracker` and `evil_twin.analyze` — the same code a live scan uses — so trend, map pinning and rogue verdicts behave as they will in the field.
   - The route contains a turn on purpose. A straight route is mirror-ambiguous, so a scenario without one would rehearse the localizer at its worst; `test_simulator.py` fails if the turn is ever removed.
   - The scenario plants a rogue AP (an open clone of a secured SSID) and a legitimate WPA2/WPA3 transition pair. It does not label either: the detector has to reach the verdict, and the pair must stay CLEAR.
   - *Why?* So a report can be rehearsed before the field. The old mode emitted one hardcoded AP at a fixed point, which exercised no localization, no rogue grouping and no coverage — the operator's first real look at their own report was on the road.
   - Every row it produces is stamped `simulated`, and the report refuses to present it as field evidence.

---

## 6. AUDIO TELEMETRY SYSTEM (SONAR)
**Objective:** Provide situational awareness without requiring line-of-sight to the dashboard.

### Logic (inline in `src/components/layout/AppShell.tsx`)

> There is no `AudioEngine.ts`. `playSonarPing` is defined and called inside `AppShell.tsx`.
- Uses the HTML5 Web Audio API to synthesize the tone.
- `playSonarPing` plays once per newly seen access point (once per batch when several arrive together), called from `src/lib/engineEvents/survey.ts`. An AP already seen does not ping again.
- **Two tones**: a 600 Hz sine for an ordinary AP, and a square wave sweeping 880 → 440 Hz when the new AP is high risk by `isHighRiskAp`. There is no rate scaling: the ping does not speed up as high-risk APs accumulate.

---

## 7. THE INTELLIGENCE MATRIX (RISK SCORING)
**Objective:** Accurately classify threats to reduce alert fatigue and highlight true vulnerabilities.

> **Single source of truth: `src/lib/riskEngine.ts`.** Do not restate the scale here or recompute it per view. Five separate rule sets used to coexist, and they disagreed badly enough that one PDF counted a WPA1 network in its headline "vulnerable" figure while printing that same network as `[LOW]` in the table below it. The rules, the bands and the confidence definitions are exported by `describeMethodology()` and printed in the report's method appendix, so a reader can audit any label.

### Shape of the scale
- **Five levels** — `CRITICAL / HIGH / MEDIUM / LOW / INFO` — derived from a 0-100 score through documented bands.
- **Confidence is a separate axis** from severity. `CONFIRMED` was directly observed; `LIKELY` was inferred from strong evidence such as a version banner but not exercised; `SUSPECTED` needs manual verification. A suspected rogue AP is a high-severity finding at low confidence, **not** a low-severity one.
- **Every finding records its reason** (`rationale`) and the rule version that produced it (`methodology`), and carries a stable `fingerprint` so a retest recognises the same issue instead of reporting it as new.

### What drives the score
- **Wi-Fi:** encryption (OPEN and WEP dominate, except the open half of an Enhanced Open transition pair, which the OWE Transition Mode element identifies and which is MEDIUM since rule set 10: only clients that cannot do OWE are on it; WPA1 and TKIP are deprecated, and a finding names the one the beacon showed: WPA1 accepted with AES alone is not said to offer TKIP, and a cipher that was not read is said not to have been), **WPS exposure** — a recoverable WPS PIN undermines an otherwise sound WPA2 network, which is exactly why an encryption-only verdict was not enough; it is scored by the advertised version, because WPS 2.0 requires a PIN lockout and 1.0 does not — and **rogue-AP verdicts** from the indicator scoring in `engine/scanner/evil_twin.py`.
- **LAN:** web files proven exposed by their content, CVEs matched from service banners (recorded as `LIKELY`, since they were not exploited), and exposed services. An archive recorded before v2.0.7 may also hold a factory login or SNMP community string the sweep found accepted, still reported as before.

Ports and CVE identifiers are inputs to those rules, not a scale of their own. Read the file for the current values rather than trusting a copy here.

---

## 8. THE BUILD PIPELINE & SIDECAR PATTERN
**Objective:** Seamlessly package a multi-language application into a single distributable executable.

### The Sidecar Process
- Tauri officially supports "Sidecars" (embedding external binaries). We leverage this to package our Python engine.
- **PyInstaller Pipeline**: Before building the React/Tauri app, the Python code in `engine/` is built with PyInstaller in **onedir** mode from `engine/ewac-engine-x86_64-pc-windows-msvc.spec`, with `--distpath ../src-tauri/binaries`.
- **File Placement**: The output is the folder `src-tauri/binaries/ewac-engine/`, holding the executable named for the target triple (`ewac-engine-x86_64-pc-windows-msvc.exe`) and its `_internal/` folder beside it. The two must stay siblings: `tauri.conf.json` ships the executable as the sidecar (`binaries/ewac-engine/ewac-engine`) and `_internal` as a resource next to it.
- **CRITICAL DEV NOTE**: Changes to the `engine/` python scripts will **NOT** reflect in the Tauri app until you re-run PyInstaller. The Tauri Dev server only hot-reloads the React frontend and Rust backend.

---

## 9. HARDWARE & PRIVILEGE REQUIREMENTS
**Objective:** Maximize functionality without requiring unnecessary OS-level permissions.

### Privilege Mapping
- **Passive Wardriving & Quick LAN Scans**: Requires **No Administrator Privileges**. The app uses standard user-level APIs (`arp -a`, `ipconfig`, standard TCP connect sockets) to gather intelligence. This makes deployment highly frictionless.
- **Passive LAN discovery and VLAN detection**:
  - Require **Npcap**, installed with administrator-only access **off** (the engine runs as a standard user). Raw 802.11 support and WinPcap compatibility mode are not needed.
- **WPS** needs neither Npcap nor a monitor-mode adapter: it is read from each access point's beacon elements on every survey scan, through the ordinary Wi-Fi interface.
- **The segmentation check** needs no Npcap: it uses `ping`, the ARP cache and an ordinary UDP socket. Its rogue DHCP part must bind UDP 68, which the Windows DHCP client holds and which normally needs elevation; without it that part reports "could not run" rather than a pass.
- **Nothing requires Administrator.** v1's deauthentication and interception did; both were removed in v2.0.

---

## 10. DATABASE SCHEMA & MIGRATION FLOW
**Objective:** Ensure backward compatibility and robust data structuring as the app updates.

### Migration Engine (`tauri-plugin-sql`)
- When the Rust backend initializes, it checks the `ewac.db` SQLite file.
- It sequentially runs `.sql` files found in `src-tauri/migrations/` (e.g., `001_initial_schema.sql`, `002_intrusion_schema.sql`). This guarantees the schema is always up-to-date.

### Relational Structure

**Wardriving Module:**
- `access_points` is keyed by BSSID and holds one row per radio across all missions; it has no `mission_id`.
- `missions` (1) ↔ (N) `mission_access_points`: what each mission observed of each AP (encryption, rogue verdict, first and last seen), so one mission's view does not overwrite another's.
- `missions` (1) ↔ (N) `scan_logs`: Every individual AP observation is archived with RSSI, GPS coordinates, and timestamp. Archive replay reads all of a mission's sightings and runs the estimator again over them.
- `missions` (1) ↔ (N) `gps_logs`: GPS trail points are stored for route reconstruction on the tactical map.

**Intrusion Module:**
- `scan_sessions` (1) ↔ (N) `intrusion_hosts` (1) ↔ (N) `intrusion_ports`: Every LAN Sweep generates a session. Hosts found are linked, allowing the app to diff results between sessions (detecting "NEW TARGETS").

**Benchmark Module:**
- `antenna_benchmarks`: Standalone records for antenna performance comparisons.

---

## 11. MAPGL & WEBGL RENDERING ARCHITECTURE
**Objective:** Maintain 60FPS fluid mapping while rendering thousands of dynamic geospatial points.

### The React ↔ MapLibre Bottleneck
- Standard React state updates (`setState`) trigger component re-renders. If we bound map markers directly to React State while receiving 10 GPS updates per second, the map would freeze or flicker.

### The `useRef` Optimization (`MapView.tsx`)
- The MapLibre instance is stored in a React `useRef` hook.
- **Access points are not DOM markers.** They are a single `geojson` source updated with `source.setData(...)`, which is what keeps a dense spectrum cheap to draw. The DOM `Marker`s in this file are the **ego marker** (the vehicle), which is moved imperatively with `setLngLat()`, and the counted markers for access points that could not be placed (§1, step 7), grouped on a ~30 m grid.
- Either way the React render cycle is bypassed for position updates.
- This creates an ultra-smooth map panning and marker updating experience, essential for high-speed vehicular Wardriving operations.
- **Null-safe filtering**: GeoJSON sources filter out APs with null coordinates to prevent rendering errors.

---

## 12. 5GHz/6GHz SPECTRUM AWARENESS
**Objective:** Detect and visualize advanced Wi-Fi frequency bands (5GHz and Wi-Fi 6E/6GHz) alongside traditional 2.4GHz networks.

### Logic (`engine/rf.py`, called from `engine/scanner/ap_track.py`)
- Takes the `frequency` the scan reported for the AP.
- **Unit Normalization (`normalize_freq`):** Windows Native API often returns frequencies in kHz (e.g., `2412000`), and some drivers report Hz. The value is divided by 1000 until it is at most 7250 (up to four times); anything still outside 2000–7250 MHz is treated as unknown (`None`), not guessed.
- **Band Classification (`freq_to_band`):**
  - `freq >= 5925` → `6G`
  - `freq >= 4900` → `5G`
  - otherwise → `2.4G`
  - unknown frequency → no band
- **Channel Derivation (`freq_to_channel`):** Calculates the Wi-Fi channel from the frequency (e.g., `(freq - 5000) // 5` for 5GHz, the 802.11ax anchors for 6GHz), or `None` when it cannot be placed.
- The frontend dynamically displays purple (`5G`) and pink (`6G`) badges on the Scan Feed.

---

## 13. EVIL TWIN DETECTION
**Objective:** Identify potentially malicious access points masquerading as legitimate networks.

> **Rewritten.** The rule described here previously — "same SSID, conflicting
> encryption types, therefore evil twin" — was removed because it accuses every
> WPA2/WPA3 transition-mode deployment, which is the standard way to roll out
> WPA3. A report that calls a correctly configured corporate network a rogue
> access point is worse than one that says nothing, and it was documented here
> as the current method long after the code stopped using it.

### Detection (`engine/scanner/evil_twin.py`)

Scoring is done in the engine over the access points heard in the **last 30
seconds** (`PEER_WINDOW_S`), not per scan batch and not the whole session: a twin
is only visible relative to its peers, so a per-batch view would miss a pair split
across two scans, while a whole-session view grouped a chain's SSID heard
kilometres apart and scored the branches as clones of each other. This is why a
verdict can be upgraded on a later cycle than the first sighting.

An SSID whose octets are not UTF-8 (a router set up in TIS-620, GBK or another
older code page) is kept one character per octet by the scanner, on the WLAN
API and PyWiFi paths alike (`ssid_name`), and compared only with access points
broadcasting the same octets: it is not folded or read for look-alike letters,
because how it displays depends on the device. Decoded with replacement
characters, as the WLAN API path did, two different Thai or Chinese names could
become one, and an open network beside an unrelated secured one was flagged as
its evil twin.

Such an access point carries its octets as `ssid_hex` (upper-case hex, up to
the first NUL; absent for a UTF-8 name), and CONNECT & AUDIT sends them with
the join. `wlan_join` writes the profile for those octets, checks the 32-octet
limit and names the profile by them, and refuses a request whose octets are not
the listed name's. Encoded as UTF-8, the listed name was another network: the
profile named an SSID nothing broadcasts, the join timed out as if the
passphrase were wrong, and a name of more than 16 such octets was refused as
too long. The join is confirmed by the octets the WLAN API reads. Where only
netsh can be read, it shows the name its own way, so a join it reports connected
is kept and called unverified rather than undone.

**Eleven weighted indicators** (methodology version 11), kept explicit so the report can quote the
methodology instead of presenting a black-box verdict:

| Indicator | Weight | What it means |
|---|---|---|
| `open_clone_of_secured` | 50 | An open network sharing an SSID with a secured one. The strongest single signal. Encryption indicator. |
| `key_management_mismatch` | 45 | A shared password (PSK or SAE) for an SSID another AP serves with 802.1X (Enterprise) logins. Reaches LIKELY alone. SAE beside PSK (WPA3 transition, or SAE-only on 6 GHz) is not a mismatch. Encryption indicator. |
| `vendor_mismatch` | 25 | Another company's hardware than the rest of the SSID (compared by company; an unknown maker is never a mismatch). |
| `lookalike_ssid` | 25 | A name that displays as another AP's but is a different string (invisible characters such as a zero-width space, a right-to-left override, a control character, a variation selector or a Hangul filler, all of Unicode's default-ignorable code points, or the Braille blank U+2800, a tab or a line break read as a space, or other Unicode forms of the same letters, an accent written as a separate mark included, even with an invisible character between it and its letter), or that is written with Cyrillic or Greek letters that look like the Latin letters of another AP's name ("HOME" with a Cyrillic O). Only the name with the look-alike letters is marked, and only beside a name in a script it does not use. That name is also the only one compared with the other names it reads as for the indicators above and below; the network it imitates is compared only with the APs that share its own name, so it is never marked for being the odd one out beside its copy. The letters are 72 from the Unicode confusables table (UTS #39); Latin look-alikes such as "rn" for "m" are not folded. |
| `encryption_downgrade` | 20 | WEP or WPA1 while its peers offer WPA2/WPA3. WPA1, WPA2 and WPA3 access points under one name are an estate being renewed: the WPA1 one is marked there only on another vendor's hardware. WPA1 beside WPA3 with no WPA2 is marked. Encryption indicator. |
| `unexpected_encryption_split` | 15 | An encryption pair that is not a known-legitimate combination, on the weaker side. An access point whose security was not read is on neither side. Encryption indicator. |
| `fresh_boot` | 15 | Its radio up for under an hour (beacon TSF) while every other AP for the SSID with a known uptime has been up a day or more. A TSF of zero or past five years is not an uptime. |
| `element_fingerprint_mismatch` | 15 | Two or more band-neutral beacon elements (802.11k/r, Interworking, Extended Capabilities, vendor elements; presence only) differ from most of the same vendor's other APs for the SSID. |
| `channel_conflict` | 10 | Shares a channel with another AP for the SSID, counted only beside a vendor difference. |
| `signal_outlier` | 10 | 20 dB or more stronger than the other APs for the SSID in the same scan cycle. |
| `oui_randomized` | 10 | A locally-administered (randomised) MAC. |

**Verdict thresholds**: `SUSPECTED` at 25, `LIKELY` at 45, `CONFIRMED` at 70. Below 25 the AP is
`CLEAR` and raises nothing. Without an encryption indicator the verdict stops at `SUSPECTED`: another
vendor, a shared channel, a stronger signal, a fresh radio or other beacon elements are also what an
extender, a second mesh brand or a restarted access point looks like. The TSF and the element
fingerprint come from the Windows WLAN API; with the netsh or PyWiFi fallback they are not compared.

**Legitimate pairs are never accused.** `{WPA2, WPA3}` (transition mode), `{WPA2, WPA2PSK}` (naming
variants of one thing), `{WPA, WPA2}` (legacy mixed mode — weak, but not a twin) and
`{WPA3, WPA3SAE}` all score zero. `test_simulator.py` asserts that the scenario's legitimate
transition pair is never accused, alongside asserting the planted rogue is caught.

**Reporting**: `missionStore` counts `ap.is_evil_twin` as supplied by the engine and does not
recompute it. The verdict, its score and its indicator list travel with the AP into the archive, and
`riskEngine` turns a non-CLEAR verdict into a finding whose rationale quotes the indicators that
fired. Severity scales with the verdict (`SUSPECTED` 45, `LIKELY` 75, `CONFIRMED` 90) — see the note
in `riskEngine.ts` on why this one rule lets the verdict scale severity as well as confidence.

---

## 14. PASSIVE LAN DISCOVERY (ZERO-EMISSION)
**Objective:** Gather network intelligence without transmitting any packets at all. Unlike STEALTH mode in the active sweep, this genuinely emits nothing, so there is no traffic for an IDS to correlate — the limit is what happens to drift past the antenna.

### Flow Sequence
1. **Trigger (`PassiveSigintView.tsx`)**:
   - User clicks **INITIATE SIGINT** in the passive view.
   - One IPC payload is sent: `{"cmd": "start_passive", "data": {"duration": null, "interface": "..."}}` (no duration means it runs until stopped).
2. **Backend Execution (`engine/scanner/passive.py`)**:
   - Initializes a raw packet sniffer using Scapy (`sniff(store=False)`, BPF filter `arp or port 67 or port 68 or port 5353`), in one-second slices so a stop takes effect promptly.
   - **LAN Host Discovery**: Inspects `ARP`, `DHCP` (UDP 67/68), and `mDNS` (UDP 5353) packets. Extracts IPs, MACs, Hostnames, and Vendors.
   - Emits `passive_started`, then `passive_host` per discovered host, and
     `passive_stopped` or `passive_error` when it ends.
3. **Frontend Integration**:
   - Hosts appear as their broadcasts are heard; nothing is transmitted. v1 also tracked client devices by their Wi-Fi probe requests (MAC and SSID history); that was removed in v2.0 as personal data an infrastructure audit does not need.

---

## 15. SMB DEEP ENUMERATION
**Objective:** Interrogate port 445 using raw sockets to extract OS, Domain info, and test for EternalBlue/SMBv1 without authentication.

### Flow Sequence
1. **Trigger (`src/components/intrusion/drawer/SmbEnumeration.tsx`)**:
   - User clicks **"SMB DEEP ENUMERATION"**, offered on a host with port 139 or 445 open. The engine connects on 445.
   - IPC payload `{"cmd": "start_smb_enum", "data": {"target_ip": "..."}}` is sent.
   - **Frontend Guard**: A 90-second watchdog starts when the engine reports `smb_enum_started`. An enumeration can legitimately take about a minute; the watchdog only resets the panel if the engine dies without answering.
2. **Backend Execution (`engine/scanner/smb_enum.py`)**, in this order:
   - **SMBv1 Check (EternalBlue indicator)**: Checks whether the server accepts the SMBv1 dialect `NT LM 0.12`. Three states: accepted (the finding), refused (also a measurement), or could not be asked; `smbv1_note` says which.
   - **NTLMSSP Challenge**: Negotiates over SMB2 (SMB1 for a host that does not speak SMB2) and sends an anonymous NTLM Negotiate. Parses the server's Challenge to extract the computer name, domain and Windows version.
   - **SecurityMode & Signing**: Reads `SecurityMode` from the SMB2 Negotiate response, or the SMB1 one for an SMB1-only host, to decide whether SMB signing is required (safe) or not required (relay risk). A DEEP sweep reads the same field from the negotiate its NTLM read sends (`_ntlm_info_and_signing`), and the two share the parser (`_smb2_signing_required_of`), so they cannot disagree.
   - **Null Session & Share Discovery**: Attempts an anonymous session. If one is established, it issues a `Tree Connect` for each of 10 common share names (`IPC$`, `C$`, `ADMIN$`, `D$`, `NETLOGON`, `SYSVOL`, `Users`, `Public`, `print$`, `Share`) and reads whether each is reachable, refused, or absent. A server refusing the null session outright is recorded as such, with `shares_note`.
3. **Data Return**:
   - Emits `smb_enum_completed` with the extracted metadata, share lists, and
     signing status, plus an `inconclusive` list naming any of SMBv1, signing and
     shares that could not be answered. The payload names its own target, so the
     result cannot be labelled with whichever host happens to be selected when it
     arrives.

---

## 16. WEB EXPOSURE CHECK

Files and pages a web server should never hand out — `.env`, `.git/config`,
database dumps, private keys, directory listings, a debugger console, Spring
Boot actuator endpoints, `phpinfo()`, Apache `server-status` and more: 58 paths,
plus the debug error pages of four frameworks. Replaces the v1 wordlist-driven
directory scanner.

### Flow Sequence
1. **Trigger:** In the LAN AUDIT host drawer, **CHECK WEB EXPOSURE — PORT n** for
   each web port the sweep found open; the vulnerability scan (**ANALYZE
   VULNERABILITIES**, §17) runs the same check on every open web port. The DEEP
   sweep itself does not run it.
2. **Baselines:** `engine/scanner/web_exposure.py` first requests four paths
   that cannot exist: a plain one, a dot-file, a nested one and a `.json`.
   Servers route these shapes differently. A 200 for one of them means a
   catch-all, and any later body that resembles that answer is discarded.
   Resembles, not equals: the echoed path, tokens (20 or more letters and
   digits of base64's alphabet), long hex ids and numbers are taken out first,
   and two bodies that share 90% of their four-character pieces are the same
   page. That measure takes time in proportion to the body, so rows in a new
   order in every answer cost no more than the same rows, and STOP is read
   between comparisons.
3. **Scheme:** unless the caller says, the port's usual scheme is tried first.
   If the first answer shows the port speaks the other one (a 400 saying plain
   HTTP was sent to an HTTPS port, a connection reset, or a TLS handshake
   answered in plain text), the check runs over that one. If most of the
   paths that are not dot-files are redirected to HTTPS on the same address,
   the paths are checked there, on the port most of the redirects name, and
   the findings name that port. What the first port served itself (a file it
   answered 200, its login page) is kept beside them; in the panel such a
   finding carries its port. An HTTPS port that redirects to itself is not
   asked twice. The panel shows the URL that was checked, and why.
4. **Checks:** each path is asked once, with a GET for its first 8 KiB (a
   Range header; a 206 counts like a 200). Redirects are not followed, and an
   answer counts only when the path's validator recognises the body (KEY=value
   lines for `.env`, a `[core]` section for a git config, a SQLite header for a
   database file, the title a server gives a directory listing, and so on).
   A body sent with `Content-Encoding: gzip` or `deflate`, though none was asked
   for, is decompressed before it is compared or recognised, up to 8 KiB of
   output from at most 8 KiB of input, so a compression bomb costs no more than
   a page. The size of such a file is not given: the server states the
   compressed one.
   Nothing that changes the server is asked: a GET on `/actuator/heapdump`
   makes the process write a dump of its memory, so the actuator's index is
   read instead and an exposed heap dump is reported from it. Each request has
   one deadline (10 s) from connecting to its last byte, and STOP cuts the
   requests in flight; STOP on one port's button stops that port's run. A
   header the check cannot read (a Location with an unclosed IPv6 bracket, a
   date out of range) is passed over, not fatal. On plain HTTP the root page
   is read too, and the one page on the same host it redirects to: a password
   field there is `web_cleartext_login`; a 401 whose `WWW-Authenticate` offers
   Basic (in any case, among other challenges or in another header) is
   `web_cleartext_basic_auth`, MEDIUM, once per port, without the realm; and a
   root that does not send the browser to HTTPS (by a redirect or a meta
   refresh) is `web_http_no_https_redirect` when another port of the host
   serves HTTPS. No request is added for these.
5. **Debug pages:** the answers to the baselines are read too. Django with
   `DEBUG = True`, Rails' detailed exceptions, ASP.NET with custom errors off
   and IIS's detailed errors each answer a missing path with a page of their
   own.
6. **Secrets withheld:** a finding records what the file *is* — an `.env`'s key
   names, a git remote with credentials stripped, a listing's entry count —
   never the values or the file names. A secret is told by its name
   (`DB_PASSWORD`) or by the shape of its value (a URL with a password in it,
   a private key, Laravel's `base64:` key), so `DATABASE_URL` counts; a key
   made for the browser (a Firebase web config's `apiKey`, a Stripe `pk_`
   key) does not. An `.env` value in quotes may run over several lines (a PEM
   key), and a quote no later line closes is a value on its own line; an
   htpasswd may hold any hash Apache or nginx reads, each with nginx's
   `:comment` field after it, and a `{PLAIN}` password makes it CRITICAL;
   every `url`, `pushurl`, `[url]` rewrite and `http.extraheader` in a git
   config is read, a value in double quotes as git reads it, and user
   information is taken out of every URL a shown remote holds.
7. **Completeness:** `web_exposure_completed` carries `paths_total`,
   `paths_attempted`, `paths_answered`, `paths_refused`, `paths_unread`,
   `complete`, `halted`, `scheme` and `url`. A run is complete only when every path got an answer
   that says something. A path with no answer makes it incomplete, and so does
   a 429 (refused) or a 5xx (failed): that path was not tested, and the caveat
   names the statuses. So does a body in an encoding that cannot be undone
   (`br`, `zstd`, a broken gzip stream; `paths_unread`), unless what was read of
   it proves the file or it is the catch-all's own answer; and so do the root
   page and the answer to a missing path when they come that way, because
   neither could be read for a login form or a debug page. A server can answer in bulk: when more than half of the
   answers to paths that are not dot-files (no part of the path starts with a
   dot; the two such baselines count) are a redirect, 400, 421, 429 or 5xx,
   every such answer tested nothing about its path, a dot-file's too, and is
   not counted as tested. Unless the run moved to HTTPS (step 3), it is
   incomplete, and the caveat says how many requests got which answer and
   where they were sent (what the targets shared, when each path got its
   own); when every request got the same one, it says that instead. At half
   or fewer nothing changes: a directory's trailing-slash redirect is an
   answer. A stopped run is not judged this way, and a STOP after the last
   path changes nothing. The panel then says Incomplete and NO FINDING
   (INCOMPLETE), never NOTHING EXPOSED, and the report lists the run under
   WHAT THIS REPORT CANNOT TELL YOU.
8. **Findings:** graded per file (`web_exposure_critical|high|medium|low`),
   CONFIRMED, each with the engine's remedy for that file. A Werkzeug debugger
   console is `web_debug_console` (HIGH), or `web_debug_console_open`
   (CRITICAL) when it asks for no PIN. Written to `findings` and the archive
   like every other inspection result.

## 17. MODULAR VULNERABILITY ENGINE
**Objective:** Automatically verify the existence of known vulnerabilities or misconfigurations on discovered open ports.

### Flow Sequence
1. **Trigger (`src/components/intrusion/drawer/InspectionActions.tsx`)**:
   - User clicks **"ANALYZE VULNERABILITIES"** on a scanned host.
   - IPC payload `{"cmd": "start_vuln_scan", "data": {"target_ip": "...", "open_ports": [21, 80, 3306...]}}` is sent.
   - While it runs, the same button stops it (`stop_vuln_scan`): between ports, and in a web exposure check's requests.
2. **Backend Execution (`engine/scanner/vuln_engine.py`)**:
   - The engine iterates through the `open_ports` list and fires specific modular tests:
     - **Port 21 (FTP):** Uses Python's `ftplib` to test `anonymous` login.
     - **Port 22 (SSH):** Reads the banner: protocol v1, OpenSSH older than 7.4 or 8.0, and Dropbear (common on embedded devices with default logins).
     - **Port 6379 (Redis):** Sends raw `INFO` command over socket to check for `NOAUTH` exposure.
     - **Port 3306 (MySQL):** Reads the greeting; a server that offers a password plugin to anyone who connects is reported as an exposed interface (LOW).
     - **Port 23 (Telnet):** Connects and checks for a cleartext login prompt.
     - **Port 445 (SMB):** Whether signing is required, over SMB2 or SMB1.
     - **Web ports (HTTP/HTTPS):** The full web exposure check (§16) plus the response headers: server version disclosure, `X-Powered-By`, and missing clickjacking protection.
3. **Result Mapping**:
   - Emits `vuln_scan_completed` with `findings` (each with `vuln`, `code`, `severity`, `port`, `description` and `cve`), `ports_examined`, `ports_without_a_check`, `ports_incomplete`, `halted` and a `caveat`: a check that could not reach its service looks the same as one that found nothing, so an empty result is not a clean bill of health. `ports_incomplete` lists each web port whose exposure check did not test every path, with its caveat; such a port is not in `ports_examined`, and the drawer names it. A service's files found through two ports (80 redirecting to 443) are reported once, and its paths are asked once. The event is sent whatever happens: a port whose check raises is left out of `ports_examined` (a web port is listed incomplete with the error), and a scan stopped with a port left unchecked sets `halted`, which the drawer states, and lists each web port it never reached as incomplete with `reached: false` (the report's appendix does not count those among the ports the check was run on). A web port whose every path was tested when STOP came, by its own run or through another port's redirect, is listed incomplete with `reached: true` and `exposure_complete: true`: only its header check was skipped. The drawer says its response headers were not checked, and the report counts it as checked for files and does not name it among the web checks that did not test every path.
   - The drawer shows them under **VULNERABILITY SCAN FINDINGS**, with the severity the rule set gives each finding rather than the engine's own label.

---

## 18. INTELLIGENCE ARCHIVE (SCAN HISTORY)
**Objective:** Provide a fast, queryable, and context-rich database of all historical network sweeps.

### Flow Sequence & Features
1. **Dynamic Context Population (`intrusionDB.ts`)**:
   - Scans triggered via "Auto-detect" initialize their database record as `Auto-detecting...`.
   - Once the Python engine reports the subnet it resolved (`intrusion_subnets_found`), `updateSessionSubnet()` renames the historical record in the background to that subnet plus the connected Wi-Fi SSID (e.g., `192.168.1.0/24 [Starbucks_WiFi]`).
2. **Tactical UI Rendering (`src/components/intrusion/ScanHistoryDrawer.tsx`)**:
   - **Zero-Node Dimming**: Sweeps that returned 0 hosts are visually deprioritized (`opacity-50 grayscale`) to draw the operator's eye towards successful reconnaissance data.
   - **Inline Accordions**: Clicking a session fetches the associated `intrusion_hosts` via `getSessionHosts()`. Instead of scrolling to a separate panel, the discovered nodes animate open inline directly beneath the session card using `framer-motion`. The subnet is a button, so the keyboard opens the list too, and hosts that could not be read are said to be unread, with TRY AGAIN.
   - **How it ended**: COMPLETE, STOPPED (STOP SWEEP, the engine's aborted end, a disconnect, or a subnet that stopped early), or ENDED for a sweep from before v2.1.5 whose end neither its row nor a saved archive records. `completeSession()` keeps it as `end` in the JSON of `probed_ports`; `completed_at` is only when the sweep ended, however it did.
   - **COMPARE** (`src/lib/sweepCompare.ts`) lists a host as gone only where the later sweep had finished the subnet; on one it did not finish the host is NOT SEEN, PERHAPS NOT REACHED.
   - **Quick Re-Scan**: A dedicated `RE-SCAN` button strips the SSID context, loads the original scan parameters (e.g., `DEEP` mode), and immediately primes the Sweep Configurator for re-engagement.
   - **Delete one, or PURGE all**: each session has a delete button, and **PURGE** clears every recorded sweep (`deleteAllSessions`). Both ask first in a confirm modal (**DELETE** / **PURGE ALL**), and deleting a sweep removes its hosts, ports and findings with it.

---

## 19. COMPREHENSIVE REPORTING ENGINE
**Objective:** Consolidate tactical intelligence into professional, executive-ready deliverables with interactive navigation.

### Flow Sequence & Features
> **Where this code lives.** Reading an archive and wording its values for a
> document is in `src/lib/report/archive.ts` — `apsOf`, `hostsOf`,
> `smbEnumOf`, `assessReport`, `worstBySubject`, `formatMetres`,
> `positionCaveats`, `wpsLabel` and about forty more, most of them pure and now
> reachable from a test. The PDF builder is `buildAndSavePDF` in
> `src/components/reports/useArchiveExports.ts`, beside the other exports; it
> was inside the page, which was 3,524 lines at its largest. Data preparation
> moved to `src/lib/report/assemble.ts`, the drawing primitives to
> `src/lib/report/layout.ts`, every section to `src/lib/report/sections/`, and
> the page itself is now a composition of `src/components/reports/`. The characterization test that Phase 11 in
> [ENGINEERING_LOG.md](ENGINEERING_LOG.md) asked for first exists: `pdfdiff`
> compares the text streams of two exported documents, and every extraction
> was verified byte-identical against it before being kept.

1. **Multi-Report Aggregation (`src/components/reports/ArchiveList.tsx`)**: 
   - Users can multi-select any combination of Wardriving Missions and LAN Recon Sweeps using the global archive checklist.
   - The engine iterates through the `reportsArray` and seamlessly constructs a unified document containing all targeted intelligence.
2. **Interactive Table of Contents**:
   - Every PDF export reserves page 2 for a Table of Contents (TOC) and fills it once the sections are drawn (`src/lib/report/sections/tableOfContents.ts`).
   - Uses `jspdf` internal link annotations (`doc.link()`) mapped to specific page coordinates, allowing stakeholders to click a TOC entry and jump to that section.
3. **Cover and Executive Summary**:
   - The cover is supplied artwork carrying the title; the identification panel over it (target, report id, prepared by, data source) is real text. If the artwork cannot be read, a plain dark cover with a red rule is drawn instead so the document is still complete.
   - The **EXECUTIVE SUMMARY** (two pages at most) states what was assessed, one row per archive (when, what it covered, where the data came from), the counts by severity, **TOP ACTIONS** (one row per issue, with how many networks or hosts it affects and what to do; within a severity, an issue with a CONFIRMED finding comes before a LIKELY one and a LIKELY one before an all-SUSPECTED one, as in FINDINGS) and **WHAT THIS REPORT CANNOT TELL YOU** (coverage gaps, unprobed addresses, a QUICK or STEALTH sweep's few ports per host, SUSPECTED findings, unmeasured WPS, positions, ownership, equipment limits).
   - Then, in reading order (`src/lib/report/document.ts`): SURVEY COVERAGE and the SURVEY MAP; SUBNET SWEEP COVERAGE for a LAN audit; **POSITIONS**, which says what a coordinate is worth and explains the one-letter caveat codes (M mirror-ambiguous, S too little travel, R moves with the rig, F heard too far apart, G heard at two groups of places, D placed with its device, E lower bound, A approximate, N other note, U no position) before any coordinate appears; **FINDINGS**, every MEDIUM-or-higher issue with its reason and remedy once and one row per affected network or host, LOW and INFO counted by issue (the CSV lists each of those with its network or host; their reason and remedy are on screen); a NETWORKS inventory for a survey of up to 50 networks and a HOSTS table for each LAN audit (either one a sentence instead when it would have no rows: no network heard, no host answered); RETEST against a chosen baseline; and a short METHOD AND LIMITATIONS appendix.
   - A report's length follows its findings, not the number of networks heard. Per-network detail the PDF no longer lists (every network, both mirror candidates, the estimator's notes with their figures) is in the CSV (`POSITION_CODES`, `POSITION_NOTES`) and the KMZ. The KMZ draws only the networks with a position; its summary counts every network and says how many it left off the map, why, and how many of those are CRITICAL or HIGH.
   - **The KMZ and the CSV file each access point the same way** (`src/lib/report/exports/apFolders.ts`): under its worst severity, then under the issue of one finding. That finding is a rogue verdict of LIKELY or CONFIRMED where there is one, because whose radio it is comes first, and the worst finding otherwise. It names the KMZ folder and the CSV's ISSUE, and its fix is the card's WHAT TO DO and the CSV's WHAT_TO_DO. Every finding is in the CSV's FINDINGS, and the others are under ALSO FOUND on the card. The mark's colour and shape follow the worst finding, as on the app's maps. The CSV's SEVERITY says "No finding" where nothing was raised and "not assessed" for the computer that ran a LAN sweep.
4. **Two controls.** The header row is an `EXPORT` menu
   (`src/components/reports/ExportMenu.tsx`, grouped DOCUMENT (PDF) / DATA (CSV,
   RETEST CSV once a baseline is chosen, JSON to clipboard) / SPATIAL (KMZ,
   GeoJSON; disabled for a LAN sweep), plus the
   retest baseline under COMPARE AGAINST) and `PURGE`. `PURGE` is outside the menu because it is
   irreversible, and a destructive action one row below "JSON to clipboard" in
   a list of exports is how an engagement gets deleted by someone who meant to
   send it. The menu panel is rendered through a portal: the card it sits in is
   `overflow-hidden`, so an absolutely positioned dropdown is clipped at the
   card edge and how much survives depends on the window height.
5. **In-App PDF Viewer (Modal Overlay)**:
   - When a PDF export completes, instead of forcing the user into restrictive OS-level PDF viewer flows (which are often blocked by Tauri's webview sandbox), the application keeps a `blob:` URL of the document.
   - The notification ("PDF WRITTEN … CLICK TO VIEW") is clickable for 8 seconds. Clicking it opens the **PDF REPORT PREVIEW** modal (`PdfPreviewModal.tsx`), which shows the PDF in an `iframe`. If saving to disk failed, the same notification offers the in-app view of the document that was built.
6. **Replay and SAVE VIDEO (`src/components/reports/ReplayPanel.tsx`)**:
   - **REPLAY** under ROUTE on a survey's map opens a one-row bar: play, 1× / 10× / 60×, a scrubber, the clock, and how many access points had been heard by then. Frames come from the mission's own times (`src/lib/report/replay.ts`: `gps_logs` for the route, the first `scan_logs` row of each access point), and each access point appears when it was first heard.
   - The count follows **MAP FILTER**: under RISK or OPEN it counts only the access points the map shows, and says which (`RISK APS HEARD`).
   - The caveats are marks with their text on hover: **NO FIX** beside the clock during a GPS dropout, ⚠ when the archive has no GPS times or some access points have no first-heard time, and ⓘ for what the positions are (the final estimates, not what was known at each moment).
   - **SAVE VIDEO** plays the replay once at the chosen speed and records it in real time (`src/lib/report/replayVideo.ts`), MP4 where the WebView can write it and WebM otherwise, with the vehicle, the unplaced circles and a caption drawn over the map. The quality beside it says what each costs: Standard (up to 720p, about 30 MB a minute), High (as on screen, the default, about 60) or Sharpest (the map drawn at up to twice the screen's pixel ratio, up to 4K, about 150). Recording started, saved, cancelled or failed is a toast. Keep the window open and in front until it finishes: a minimised window stops the frames.
7. **Retest against a baseline (`compareToBaseline` in `src/lib/findingsDB.ts`, drawn by `src/lib/report/sections/retestDelta.ts`)**:
   - A baseline (**Record this as a baseline** under COMPARE AGAINST in the EXPORT menu) keeps the findings of the archive it was recorded from and the id of its sweep, and from v2.1.4 that archive's id, time and kind (a sweep, a host report from EXPORT NODE REPORT, or a survey; versioned JSON in `assessment_baselines.notes`, no migration). From v2.1.5 it also keeps, in the same JSON, what a retest reads of that archive: per host the open ports with the products and versions read on each, which checks ran, whether the Windows version was read, the CVEs with the product and version each rests on, and the MAC address where the host has a finding; the date and size of the CVE data; whether the sweep was stopped; or, for a survey, the access points each rogue one was compared with, what it left unread of each access point it heard, and its Wi-Fi outages. A retest reads this and not the archive, so deleting the archive changes no comparison. The host records are kept up to about 256 KB (some 1,500 hosts), those with findings first. Nothing is claimed about a host left out: a baseline finding there is NOT RE-CHECKED, and one only the retest has is NOT CHECKED IN THE BASELINE. The access points are bounded alike, at over 10,000. Deleting the sweep or survey, or PURGE, deletes it with the baseline. An export compared against it sorts every finding into STILL OPEN, NEWLY FOUND, NOT CHECKED IN THE BASELINE, NO LONGER SEEN and NOT RE-CHECKED, and calls nothing fixed.
   - **Every row is in the RETEST CSV** (EXPORT, under DATA, with the baseline chosen; `buildRetestCsv` in `src/lib/report/exports/csv.ts`). The PDF prints at most 60 rows a group and points to it. The CSV is the comparison a PDF of the selected archive holds (`ReportData.retest`), one row per finding: RETEST (the group), SEVERITY, SUBJECT, FINDING, RISK_SCORE, SUBJECT_TYPE, CATEGORY, FINGERPRINT, BASELINE, BASELINE_RECORDED (UTC) and, from v2.1.5, BASELINE_GATHERED (UTC), BASELINE_GATHERED_FROM ("Sweep ended" or "Archive saved") BASELINE_SWEEP_STOPPED ("Stopped after 60 of 254 planned addresses"), empty where the PDF says it cannot be told or the sweep was not stopped, and BASELINE_CVE_DATA and RETEST_CVE_DATA (the date of the CVE data each side was matched against, UTC), in the PDF's order, written as the other CSVs are (every cell quoted, a formula neutralised). It is made from one archive, so a merged PDF's groups are that archive's comparison alone, and the merged PDF's sentence says so. A baseline that holds only a count gives no file and says why, as the PDF does.
   - **The section dates the baseline by when its data was gathered**: when its sweep ended (`scan_sessions.completed_at`, written at the end and at STOP SWEEP), or else when the archive it was recorded from was saved, kept with the baseline even after that archive is deleted; for a baseline recorded before v2.1.4, when the earliest archive of its sweep or survey on this computer was saved. When it was recorded as a baseline follows where that differs, so a sweep four weeks old recorded on the day of the retest reads as four weeks old. With none of these, the section says it cannot be told, and why: a sweep's archive and end both gone, a survey's archive gone, or an older baseline (from a host report, or a sweep saved with no session) that names no sweep or survey.
   - **A baseline whose sweep was stopped** (STOP SWEEP, `aborted` in its archive) is said to be, before the counts, with how many of its planned addresses it had reached (`sweepScopes`). A finding on an address it never reached is NEWLY FOUND although nobody looked there then, as those addresses are only counted; a host the sweep names as not probed (`failedHosts`, its probe failed) is NOT CHECKED IN THE BASELINE.
   - **Hosts are matched by address, not by device.** A baseline host finding at an address where the baseline's archive and the export each record a MAC address, none the same, is NOT RE-CHECKED instead of NO LONGER SEEN: another device may hold the address now (a DHCP lease). A missing MAC on either side changes nothing. With several archives in the export, each is asked by itself (v2.1.5): where one met another device at the address, only a sweep that met the baseline's own can show a finding gone. The host that moved appears at its new address as NEWLY FOUND.
   - **Ports** are read from each sweep's own record (`scan_sessions.probed_ports`): a finding on a port the baseline's sweep did not probe is NOT CHECKED IN THE BASELINE (an exposed service, a CVE, or a service check's finding, such as a Redis or MySQL one after a QUICK baseline, which probes neither port), and a baseline finding is NO LONGER SEEN only on a port a retest sweep probed (a service CVE needs more, below). A service check's finding (SMB, TLS, a web file, Telnet, Redis) is NO LONGER SEEN, as the port is, when a retest sweep that saw the host probed its port and found it closed; one archive in the export listing the port open is enough to leave it NOT RE-CHECKED.
   - **A finding is NO LONGER SEEN only when what it rests on was read again** (v2.1.5, `src/lib/retestEvidence.ts`). A probed port or an access point heard again is not enough:
     - *A service CVE* needs its port found closed, or the product read again with another version (every product and version the finding rests on) by a sweep whose CVE data covers the baseline's: no older, and with at least 95% as many entries. The count alone may fall a little in newer data, as NVD rewrites a list of releases as one range; data of another kind, such as the built-in list, is far smaller. A service that hides its version, answers too late or states the same version is NOT RE-CHECKED. EternalBlue and BlueKeep, inferred from the Windows version, need a DEEP sweep that read that version over SMB again. An OpenSSL named in a web server's header is not gone while another port of the host still names that version.
     - *A rogue access point* needs to be scored again while heard together with the network it was compared with, the security of both read. Alone on the air it is compared with nothing, so it is NOT RE-CHECKED. So is one that was raised only by readings that change by themselves (how long it has been up, its signal, its channel).
     - *An access point's security* needs that security read; for a finding about TKIP or WPA3 transition mode, the ciphers and the key management too.
   - **A finding only the retest has is NEWLY FOUND only when the baseline read what it rests on** (v2.1.5, the same rules asked of the baseline). Otherwise it is NOT CHECKED IN THE BASELINE, as it may have been there all along:
     - *A service CVE* on a port the baseline lists open, where the baseline read no version, or one that may be the same, or where its CVE data does not cover the retest's. So after UPDATE NOW between the two visits, a CVE on a service that was already there is not called new, not even where the version changed: the older data could not have shown it. EternalBlue and BlueKeep need the baseline to have read the Windows version. On a port the baseline did not list open, the service itself is new, and its CVEs are NEWLY FOUND.
     - *An access point's security or WPS* the baseline heard and did not read, and *a rogue access point* it heard without the network it copies. An access point that took that network's name since is NEWLY FOUND.
     - *An access point the baseline never heard* is NEWLY FOUND, which does not mean it was absent: it may have been out of range, off, or passed while the Wi-Fi was not scanning. The section's key says so, and a box above the counts says when the baseline's survey recorded such outages, and for how long.
   - **The CVE data of both sides stands side by side** above the counts (date and number of entries), with a sentence where one does not cover the other. A sweep's archive and a host report record the data in force when the sweep started, so UPDATE NOW during the sweep, or before SAVE TO ARCHIVE, does not give them data they were not matched against (v2.1.5).
   - **One CVE on one host and port is one issue**, whichever kind of evidence each visit filed it under (a version match, a possibly backported one because another port names a distribution, an inference): it is STILL OPEN (v2.1.5).
   - **A port-only Telnet, Redis or MySQL finding and the service check's proof are one issue.** The check (INSPECT) runs only on the hosts the operator inspects, and its finding (`telnet_cleartext`, `redis_no_auth`, `mysql_exposed`) replaces the port-only one on the same host and port (`dedupeFindings`). The retest compares the two as one (`SUPERSEDES_EXPOSED_PORT`, read from `src/lib/riskEngine.ts`): seen on both visits, it is STILL OPEN whichever visit ran the check, listed as the export holds it. Until v2.1.3 a retest that inspected a host the baseline had not called the exposure NO LONGER SEEN and the proof NEWLY FOUND, and the reverse NEWLY FOUND and NOT RE-CHECKED. From v2.1.4 an export that holds the retest sweep saved both before and after INSPECT counts the issue once: the port-only finding is dropped where the export holds its proof.
   - **The checks the operator runs by hand** (INSPECT, WEB EXPOSURE, the SMB drawer's null-session share check) are read from the archives too. A finding of one on a host and port the baseline's archive lists open but holds no record of that check for is NOT CHECKED IN THE BASELINE: INSPECT by the ports it examined (`ports_examined`; a scan from before that list counts as having looked everywhere, a web check that ran in part as having looked, a port a stopped scan never reached as not), the web exposure check anywhere on the host (a run follows a redirect to HTTPS on the same address to another port, and the archive does not keep where), the share check where its question was answered (`shares` a list, empty or not). Until v2.1.4 anonymous FTP, a readable `/.git/config` or an open share on a host nothing had changed on was NEWLY FOUND when only the retest ran the check. The other way, a baseline finding of one of these is NOT RE-CHECKED while its port is open, even when the check ran again and found nothing: the record does not tell a service that passed from one that did not answer. Confirm that fix by hand.
   - **The SMB and TLS checks a DEEP sweep runs itself** are read from the archives (`src/lib/sweepChecks.ts`): the baseline's from what it kept of the archive it was recorded from (from v2.1.5), for one recorded by v2.1.4 from that archive, and for an older baseline from every archive of its sweep on this computer, the retest's from the archives in the export. A baseline finding of SMB signing, SMBv1 or TLS is NO LONGER SEEN when the sweep's own check ran there at the baseline and completed at the retest on the same host and port; a check that did not complete at the retest (a weak family left untested, an HSTS request unanswered, no SMB reading) leaves it NOT RE-CHECKED, and so does a finding the drawer raised rather than the sweep. A new SMB signing or SMBv1 finding on a host the baseline's archive lists with 445 open but holds no such reading for, or a weak cipher accepted only in families the baseline's check marked not tested, is NOT CHECKED IN THE BASELINE. So is a TLS finding on a host and port the baseline's archive lists open but holds no TLS record for, the sweep's or the drawer's: QUICK and STEALTH inspect no TLS, and DEEP inspects only the first HTTPS port a host has open, so after a QUICK or STEALTH baseline a DEEP retest's TLS findings are not new. One on a port the baseline's sweep probed and found closed stays NEWLY FOUND, as an SMB finding does on a 445 that was closed, and as any check's finding does. Nothing is moved on less than that record: with no row for the baseline's sweep, or no archive of it, those findings stay NEWLY FOUND, unless the port itself was one the baseline's sweep did not probe (above). A baseline recorded from a host report has no sweep row, so of what it lacks only a CVE is moved to NOT CHECKED IN THE BASELINE, on what its own record shows it read.
   - **The first retest against a baseline from before v2.1.0 shows one-time artefacts.** v2.1.0 keys three kinds of CVE finding differently (vsftpd 2.3.4, a match another port's distribution qualifies, an OpenSSL reported on the TLS port), so until v2.1.5 one unfixed issue appeared twice: under NO LONGER SEEN, keyed as the baseline had it, and under NEWLY FOUND, keyed as v2.1.0 has it. From v2.1.5 the first two are STILL OPEN, as they stay on their port; the OpenSSL, now on another port, is NOT RE-CHECKED on the old one and NOT CHECKED IN THE BASELINE on the TLS port, or NEWLY FOUND there where the baseline's archive is gone or lists that port closed. SMB signing and SMBv1, which no sweep read before v2.1.0, and the RC4, 3DES, DES and EXPORT families, which v2.0.18 could not offer, are under NOT CHECKED IN THE BASELINE from v2.1.1 (NEWLY FOUND in v2.1.0). Record a new baseline from a v2.1.x sweep and these go away.

---

## 20. SSL/TLS CERTIFICATE DEEP SCAN
**Objective:** Audit the cryptographic posture of HTTPS services by inspecting certificate metadata, cipher suites, and protocol versions.

### Flow Sequence
1. **Trigger (`src/components/intrusion/drawer/TlsInspection.tsx`)**: User clicks **"TLS / CERTIFICATE INSPECTION"** on a host with any of 443, 465, 636, 993, 995 or 8443 open. The lowest of those open ports is scanned: `{"cmd": "start_deep_ssl_scan", "data": {"target_ip", "port"}}`. A DEEP sweep also runs the same scan on its own (§2, phase 2).
2. **Backend Execution (`engine/scanner/ssl_check.py`)**:
   - **Certificate Inspection**: Connects through `audit_tls_context()` (`CERT_NONE`, no hostname check) and reads the server's own (leaf) certificate. Nothing verifies a chain or trusts an issuer.
   - Extracts: Common Name (CN), Subject Alternative Names (SANs), Issuer, Expiry Date, Protocol Version, Cipher Name & Bit Strength.
   - **Self-Signed Detection**: Compares the full Issuer name to the full Subject name.
   - **Weak Cipher Audit (`check_weak_ciphers`)**: **Not** a full enumeration. Reads the negotiated suite, then offers each weak family on its own (capped at TLS 1.2), one connection per family, to see whether the server accepts it. Flags names containing `RC4`, `DES`, `3DES`, `NULL`, `EXPORT`, `anon`, `MD5` or `RC2`, or a key under 128 bits.
     - **NULL and anonymous** are offered through OpenSSL (`_offer_only`), as before.
     - **RC4, 3DES, DES and EXPORT**, which the engine's OpenSSL 3 cannot offer even at security level 0, are offered in a ClientHello the engine builds itself (`_offer_hello`, since v2.1.0). Up to v2.0.18 those four were "not tested" on every host. Exactly what is sent, once per family: one TLS record (type 22, record version TLS 1.0) holding one ClientHello, whose version is TLS 1.2 for RC4 and 3DES, TLS 1.1 for DES and TLS 1.0 for EXPORT (the highest each family is defined for); 32 random bytes; an empty session id; only that family's suites (`HELLO_FAMILIES`: 9 RC4, 11 3DES, 6 DES and 15 EXPORT suites, every key exchange except PSK, SRP and Kerberos) plus the renegotiation SCSV (0x00FF); null compression; and, on the TLS 1.2 hellos only, the supported_groups (x25519, P-256, P-384, P-521), ec_point_formats (uncompressed) and signature_algorithms extensions. No server name, no session ticket, nothing else.
     - The server's answer, at most four records within the scan's timeout, is read and the connection closed: nothing is sent after the hello, so no key exchange is made. A ServerHello choosing one of the offered suites is an acceptance, recorded with the suite's name and strength. A `handshake_failure`, `protocol_version` or `insufficient_security` alert, or a close with no answer, is a refusal. Anything else (another alert, a suite that was not offered, a reset, no answer in time, bytes that are not TLS) leaves the family untested, with the reason.
     - A family that could not be offered, or whose answer could not be read, is listed in `families_not_tested`, never reported as refused. The TLS card then grades no better than A, greys that share of the cipher bar and names the families (**NOT TESTED**); the report's WHAT THIS REPORT CANNOT TELL YOU names the service and the families.
   - **Deprecated TLS Probing (`check_deprecated_tls`)**: Attempts handshakes with `TLS 1.0` and `TLS 1.1` to verify if the server accepts them. A version this client could not offer, or whose handshake ended in neither (a reset, a timeout), is left in `deprecated_tls.untested`, not refused.
   - **HSTS Check (`check_hsts`)**: Inspects the `Strict-Transport-Security` response header. A request that gets no answer leaves `hsts.enabled` null, not false.
   - **What did not complete is not a pass.** On the sweep's TLS card (`TlsCertificatePanel.tsx`, in the host drawer) an untested version or an unanswered HSTS request grades no better than A, the HSTS badge is a grey **? HSTS** with the reason on hover rather than **✗ HSTS**, and a **NOT ESTABLISHED** line names the checks; up to v2.1.0 the card graded such a service A+. The report's WHAT THIS REPORT CANNOT TELL YOU names the service and the checks, unless another record of that service (a later inspection from the drawer) answered them.
3. **Combined Report (`deep_ssl_scan`)**: Aggregates all findings into one report with severity-tagged entries, plus an `inconclusive` list of the checks that could not run (shown as **NOT ESTABLISHED** in the panel). Emitted as `deep_ssl_scan_completed`, or `ssl_scan_error`.

---

## 21. VISUAL TRACEROUTE
**Objective:** Map the network path to a target host with hop-by-hop latency and TTL analysis.

### Flow Sequence
1. **Trigger (`src/components/intrusion/drawer/InspectionActions.tsx`)**: User clicks **"TRACE ROUTE"** on a discovered host: `{"cmd": "start_traceroute", "data": {"target_ip"}}`. Clicking again while it runs stops it (`stop_traceroute`).
2. **Backend Execution (`engine/scanner/traceroute.py`)**:
   - Runs the OS `tracert -d` with at most 30 hops and a 2-second wait per hop (the engine accepts 1–64 hops and 1–10 s).
   - Reads the round-trip latency of each hop from its output.
   - Resolves hostnames via reverse DNS where available, within a 3-second budget shared by all hops (`RDNS_BUDGET_SECONDS`).
3. **Data Return**: Emits `traceroute_started`. The hops are parsed once `tracert` exits, so the `traceroute_hop` events arrive together at the end rather than live, followed by `traceroute_completed` with the hops, an `ok` flag and a path analysis. A failed or timed-out trace emits `traceroute_error` first, and the completion still carries any hops it reached.

---

## 22. VLAN DETECTION
**Objective:** Describe how the subnets a sweep covered are separated. See §2, step 4 for what is inferred and what is measured.

### Flow Sequence
1. **Trigger (`src/components/intrusion/SegmentationPanel.tsx`)**: User clicks **"ANALYSE NETWORK SEGMENTATION"** above the host list: `{"cmd": "start_vlan_detect", "data": {}}`. The engine uses the subnets of the last sweep.
2. **Backend Execution (`engine/scanner/vlan_detect.py`)**:
   - Takes the VLAN id from the third octet of each range and the gateway from its first usable address, and labels both as inferred (`vlan_id_basis`, `gateway_basis`).
   - Measures whether each gateway answers one ping (a reply must carry a TTL to count).
   - Findings it can raise: `inter_vlan` (this machine reached another subnet's assumed gateway), `shared_gateway` (two subnets' gateways share a MAC in the ARP cache), `flat_network` (three or more subnets inside one /16), and `rogue_dhcp` (more than one DHCP server answered a single discover). The DHCP part must bind UDP 68; when it cannot, it says it could not run rather than reporting a pass.
   - Sends no 802.1Q tagged frames.
3. **Data Return**: Emits `vlan_scan_started`, then `vlan_scan_completed`. The result is carried in the report as context; a rogue DHCP server is the one finding.

---

## 23. SYSTEM HARDENING ARCHITECTURE
**Objective:** Ensure long-term reliability and maintainability of the application through defensive coding patterns.

### Key Components
1. **Engine Auto-Reconnect (`src/lib/ipc.ts`)**:
   - If the Python sidecar crashes or becomes unresponsive, the IPC layer automatically attempts reconnection using exponential backoff, `min(1000 * 2^n, 30000)` ms over at most 10 attempts — 1s, 2s, 4s, 8s, 16s, then capped at 30s.
   - Emits `reconnecting`, `reconnected`, and `reconnect_failed` events to the frontend.
   - `AppShell.tsx` displays a pulsing banner while the engine is disconnected and a toast on success/failure; the routing of those events lives in `src/lib/engineRouter.ts`.
2. **Config Persistence (`engineStore.ts`)**:
   - Uses Zustand's `persist` middleware with `partialize` to save only the `config` object (COM port, baud rate, scan interval, map style, location method, operator name, 3D/heatmap toggles) to `localStorage`.
   - Runtime state (GPS coordinates, connection status) is explicitly excluded from persistence.
3. **Tactical Confirm Modal (`src/components/common/ConfirmModal.tsx`)**:
   - Replaces all native `window.confirm()` calls with a branded, animated modal supporting `danger`, `warning`, and `info` variants.
   - Uses Framer Motion for spring-based entrance/exit animations with a blurred backdrop.
   - `onConfirm` may be async: the modal stays open until it settles, and shows the error if it throws, so a purge that failed does not look like one that worked.
4. **Error Boundary (`src/components/common/ErrorBoundary.tsx`, wrapped around the routes in `App.tsx`)**:
   - React ErrorBoundary wrapper prevents white-screen crashes by catching component-level errors and displaying a recovery UI.
   - `componentDidCatch` sends the error's name and its masked message to the app's own log (`recordPageError` in `src/lib/appLog.ts`). It never sends the stack, props or state.
5. **Non-Blocking Toast System (`AppShell.tsx`)**:
   - Engine errors, disconnections, and reconnection events use color-coded toasts (red for errors, orange for warnings, purple otherwise). Engine toasts last 5 seconds by default, toasts raised elsewhere in the app 4 seconds (6 for errors), and "Engine reconnected" 3 seconds.
6. **Type-Safe IPC (`src/types/engine.ts`)**:
   - All 34 engine commands are mapped to the `EngineCommand` union type, ensuring compile-time safety for every IPC call.
7. **Report DB Sync (`reportStore.ts` + `reportDB.ts`)**:
   - `clearAll()` action now executes `DELETE FROM intel_reports` before clearing UI state, preventing zombie reports on reload.
8. **The app's own log (`src-tauri/src/app_log.rs`, `src/lib/appLog.ts`)**:
   - **Where.** The host writes `lockon-ewac.log` beside the engine's log in `%LOCALAPPDATA%\LOCKON-EWAC\logs`. It uses the engine's line layout and rotates as the engine's log does: 2 MB a file and three older files.
   - **What it records:**
     - the app's start, from a plugin registered right after single-instance, so a second copy writes nothing;
     - the app's close;
     - each engine start, stop (with who asked) and exit (with the exit code);
     - an engine ended because it had not stopped `STOP_GRACE` (4 s) after it was asked;
     - what the copy before an update did;
     - a start that failed, by kind;
     - a panic, by file name and line only.
   - **Page errors.** The page sends three kinds through the `app_log` command: an error nothing caught, a rejection nothing handled, and an error an error boundary caught. Each is sent as its kind, the error's name and its message, never a stack.
   - **Masking.** The page masks the message, and the host masks it again:
     - secrets are withheld: the value after `passphrase`, `password`, `pass`, `psk`, `pwd`, `secret`, `token`, `key` or `authorization` and a `:` or `=`, the rest of the message after `passphrase` or `password` and a space, and what a Wi-Fi profile holds in `<keyMaterial>`;
     - quoted text, URLs, paths (a profile folder with a space in its name too), MACs (with no separator and in short form too), IP addresses (after a word and a colon too), degrees with minutes, numbers with four or more decimals, and a pair of numbers written as a position are replaced;
     - the result is one line of at most 300 characters.

     Both sides are tested against the 50 cases in `tests/app-log-cases.json`. What the masking does not recognise is listed in SECURITY.md's "Data at rest" row.
   - **Limits.** The page sends at most 10 errors a minute and 100 a page load, and the next error it sends says how many it did not send. The host writes at most 10 a minute and 100 a run, and its next line counts what it and the page refused.
   - **A closed console.** The host writes each line to the file first, then to stderr, and a stderr that is closed or gone stops nothing: a release build has no console.
   - **The engine's log** writes a folder of the Windows profile as the variable that names it (`logging_setup.shown_paths`, from v2.1.4): `Engine starting (log: %LOCALAPPDATA%\LOCKON-EWAC\logs\ewac-engine.log)`. The `ready` event and the tail the Engine Log card shows still carry the real path.

---

## 24. KEYBOARD SHORTCUTS
**Objective:** Enable fast, keyboard-driven navigation for tactical operators.

### Implementation (`src/hooks/useKeyboardShortcuts.ts`)
- Registered globally in `AppShell.tsx` via the `useKeyboardShortcuts()` hook.
- **Input Guard**: Shortcuts are disabled when focus is inside `<input>`, `<textarea>`, or `contentEditable` elements.

### Shortcut Map

| Shortcut | Action |
|---|---|
| `Ctrl + 1` | Navigate to Dashboard |
| `Ctrl + 2` | Navigate to LAN Audit |
| `Ctrl + 3` | Navigate to Reports |
| `Ctrl + 4` | Navigate to Settings |
| `Ctrl + ,` | Open Settings |
| `Ctrl + B` | Collapse or expand the sidebar |
| `Ctrl + S` | Start, pause or resume the survey, exactly as the top bar's buttons do (`src/lib/surveyControl.ts`): creates a mission if none is active, says so while the engine is disconnected, and counts once however long it is held |
| `F11` | Toggle fullscreen |
| `Escape` | Dispatches the `lockon:escape` event. `AppShell.tsx` closes the first of: the mission archive, the selected access point, the dashboard focus. |

---

