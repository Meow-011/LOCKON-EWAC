# Engineering log

> **[← Back to the README](../README.md)** ·
> [Features](FEATURES.md) · [Install](INSTALL.md) · [Architecture](ARCHITECTURE.md) · [Testing](TESTING.md) · [Troubleshooting](TROUBLESHOOTING.md) ·
> [Engineering log](ENGINEERING_LOG.md) · [Playbook](PLAYBOOK.md) · [AP location methods](AP_LOCATION_METHODS.md) · [GPS & survey](GPS_AND_SURVEY.md)

What has been built, what was taken out, and what is known to be missing.
Carried openly because a tool whose output is a report someone acts on should
not overstate itself.

The log of forty-three phases that led to v1.0.0 is kept verbatim in
[history/ENGINEERING_LOG_v1.md](history/ENGINEERING_LOG_v1.md). It describes the
v1.0.0 tree, so its paths and identifiers are not checked against this one.

## Roadmap

- [x] **Join a network from the target drawer** (CONNECT & AUDIT, below).

Nothing else is planned. WATCHLIST (alert on named BSSIDs) and FLEET (register
the organisation's own access points) were dropped: the operator already knows
which networks are theirs, and the tool is meant to stay as simple to use as
possible. New features have to earn their place against that.

## v2.0: an audit tool, not an attack tool

### What was removed, and why

Deauthentication (STRIKE), ARP-spoofing interception (MITM), brute force,
credential spraying, the auto-attack chain, handshake and PMKID capture, the
hashcat export and the DECRYPTOR page, the bundled wordlists, the credential
vault, per-device probe tracking and the engagement-scope gate.

Three reasons. The repository is public and ships an installer, and tools made
specifically to attack networks are a legal exposure for whoever distributes
them. An organisation's IT department can approve a survey-and-inspection tool;
it will not approve one that spoofs ARP and cracks passphrases. And the November
2026 review found most of the serious defects in exactly these modules — an
interception that survived the app closing, a brute force that reported a
credential for any web server answering 200.

They were removed from the engine, not hidden in the interface: anything that
can write to the sidecar's stdin could otherwise still reach them.
`test_handler.py` sends each removed command and requires `Unknown command`.

**The data went with them.** Migration 020 drops `credentials`,
`cracking_history`, `vault_meta` and `clients`, and strips the vault snapshot
that archived reports carried under `credentials`. A DROP leaves the rows'
bytes in free pages, so the migration leaves a `maintenance_flags` row and the
first open afterwards runs `vacuumAndCheckpoint` (`src/lib/database.ts`).
`test_migrations.py` holds both halves: a DROP alone leaves the secrets in the
file, and DROP plus the reclaim does not. `evidence_files`, `engagement_scope`
and `audit_log` are left in place — they hold no secrets, they may be the only
record of a past engagement, and PURGE still clears `evidence_files`.

**And one licence tension went with them.** `requests` (Apache-2.0) was used
only by the brute forcer; it is no longer a dependency, so the combined GPLv2
binary no longer carries it.

### What changed in what stayed

- **Web exposure check** (`engine/scanner/web_exposure.py`) replaces the
  wordlist-driven DirBuster and the seven-path secrets check. About forty paths,
  each with a validator that proves the file from its body; a random-path
  baseline catches servers that answer 200 for everything; redirects are not
  followed; secret values are never copied into a finding (an `.env` is reported
  by its key names, a git remote with its credentials stripped); a run where
  nothing answered is never `complete`. Findings carry their file's grade
  (`web_exposure_critical|high|medium|low`) and are CONFIRMED, because the body
  proved them. Rule set version 5.
- **The default credential check is opt-in**, DEEP only, and only on a JSON
  `true`. It also reaches the report for the first time: the engine always sent
  `default_creds` as a list, one entry per service, and the frontend read a
  single object, so `default_creds.username` was undefined and an accepted
  factory login never became a finding. `defaultCredsOf` reads both shapes.
- **LAN AUDIT** replaces "INTRUSION" in the interface. The target drawer offers
  it only for the network this machine is joined to, and says which network a
  sweep would reach otherwise. Its security text is worded per encryption
  family; an OPEN network is no longer "vulnerable to decryption".
- **The report** prints PREPARED BY from Settings → Report instead of an
  engagement record, and drops the scope, audit-trail, credentials and evidence
  sections. The rogue-AP section states the station count the access point
  published, not a list of third-party MAC addresses.

### Defects fixed from the November 2026 review

- **A GPS dropout pinned every sighting to the last fix.** The router logged
  `engineStore.latitude`, which nothing clears, instead of the position the
  engine stamped on the access point (null when there is no fix).
- **Every retest baseline covered the whole installation.** It read
  `report.missionId`, which does not exist; the id is in `rawData`. LAN audit
  archives now carry their `sessionId` too.
- **A weaker later batch downgraded a stored rogue finding.** Findings were
  assessed from the raw event; they are assessed from the merged store record,
  which keeps the better-informed verdict.
- **Archiving a replayed mission attached it to another mission**, and EXIT
  PLAYBACK only closed the drawer.
- **The HIGH RISK tile used the engine's old flag** instead of the rule set.
- **The NEW badge never cleared**, and per-host inspection results leaked into
  the next sweep's archive.
- **Opening a large sweep in the history ran one query per host**, and a slower
  answer could land under a different session's header.
- **WEP was labelled OPEN.** Windows prints a WEP network as "Authentication:
  Open, Encryption: WEP".
- **Multi-statement writes are transactions.** `db_transaction`
  (`src-tauri/src/db.rs`) runs a batch on the SQL plugin's own pool inside one
  transaction; deleting a mission, deleting a sweep, saving a host with its
  ports and PURGE use it.
- **VACUUM is followed by a WAL checkpoint.** In WAL mode the rewritten pages go
  to `ewac.db-wal` and the main file keeps the deleted rows until a checkpoint.
- **The Rust host owns the engine** (`src-tauri/src/engine.rs`). The renderer
  held `shell:allow-spawn`, and the shell plugin applies a caller-supplied
  working directory and environment unchecked — while the engine ran Windows
  tools by bare name. The renderer now holds no shell permission; the host
  starts the engine with a fixed directory, a reload replaces the engine instead
  of orphaning it, and the engine is asked to stop before it is killed.
- **Every Windows tool is run by its System32 path** (`engine/winsys.py`), and
  the engine sets `NoDefaultCurrentDirectoryInExePath` for its children.
- **The window cannot be navigated off the application** (a navigation guard in
  `src-tauri/src/lib.rs`), and the CSP adds `form-action 'none'`.
- **Dependencies are pinned** (`engine/requirements.lock.txt`), the build stamp
  records the versions of the packages that shape a report, and pyflakes is
  clean.

### Found by driving the built application

The suites above were green before any of these were found. Each was found by
building the sidecar from `requirements.lock.txt` on Python 3.13, running `tauri
build`, and driving the built app over the DevTools Protocol through one
simulated survey: launch, every screen, a refused navigation, PREPARED BY,
start, pause, end, archive, PDF export, reload, close.

- **A refused navigation stopped the engine for good.** `AppShell` still had a
  `beforeunload` handler that disconnected the engine, from when the page owned
  the process. `beforeunload` fires for every navigation *attempt*, including one
  the navigation guard then refuses, so the page stayed open with no engine, and
  because the stop was deliberate the reconnect loop never brought it back. It
  also raced the next page's start on every reload. The host owns the lifecycle
  now, so the handler is gone.
- **A failed Start Scan left a mission ACTIVE for ever.** `createMission` ran
  before the send that threw. The check now comes first. The database this was
  found on had 13 of 29 missions stuck ACTIVE from v1.
- **An engine that died before `ready` was restarted every second for ever.**
  The backoff was reset when the start resolved, which proves only that a
  process was created. It resets on `ready` now.
- **Commands could reach the engine out of order**, because each `engine_send` is
  its own async task on the host. Sends are serialised in `ipc.ts`.
- **A hung engine could hang the app's exit.** The plugin's write is blocking,
  and it ran under the host lock. Writes go through a per-engine writer thread
  and a bounded queue, and the kill goes through a process handle.
- **The report still described v1.** The method appendix listed "handshake
  capture, PMKID capture, client association observation" as things monitor mode
  limits, and the LAN AUDIT drawer was headed "OFFENSIVE MODULES & ACTIONS".

The last three were found by an independent review of the host code, not by the
run. The hung-engine path in particular is reasoned, not exercised: nothing in
the test set makes the engine stop reading stdin.

### After the first build: seven follow-ups

- **CONNECT & AUDIT** (`engine/scanner/wlan_join.py`, `src/lib/joinNetwork.ts`).
  The target drawer joins the network an access point belongs to instead of
  saying NOT CONNECTED. A temporary `LOCKON-AUDIT-` profile set to connect
  manually; the passphrase handed to netsh once through a file deleted in a
  `finally`, and never logged, echoed or stored; a failed attempt removes what
  it created; the BSSID actually joined is reported, because Windows joins by
  SSID. Enterprise, WEP, WPA1 and hidden networks are refused with the reason.
  The profile XML was checked against real `netsh` (OPEN / WPA2 / WPA3 with a
  Thai SSID, read back as "Connect manually", then removed). Joining a real
  network was not exercised: it would have taken this machine off the
  network it was on.
- **A network Windows already remembers needs no passphrase**, and the join
  panel now says so when it opens (`check_saved_profile`). Only yes or no comes
  back; the stored key is never read, because `netsh wlan connect` lets Windows
  use it. The check used to keep `show profiles` lines whose label said
  "profile", which on a Thai or German Windows is none: it asked for a
  passphrase the machine had, and LAN AUDIT never offered a LOCKON-AUDIT-
  profile for removal. It now asks netsh by name and reads the exit code, and
  the list is read by layout. Checked against this machine's real netsh (51
  profiles, a Thai one among them); a localized Windows was not available, so
  that case rests on the faked output in `test_wlan_join.py`.
- **Missions left ACTIVE are closed** (migration 021, `closeInterruptedMissions`).
  At the last recorded observation, never "now", with `end_reason =
  'INTERRUPTED'`, an archive tag and a coverage note. A column, not a status:
  `missions.status` carries a CHECK SQLite cannot alter in place.
- **The live screen says a survey is simulated**, as the report always has.
- **UNCONFIRMED is a third capability state.** The WPS scan can start without
  confirmed monitor mode and then sees nothing; it was summed into ALL AVAILABLE
  in Settings and into "no finding is limited by adapter capability" in the
  report.
- **Tcl/Tk is no longer bundled** (about 9 MB); only scapy's Kerberos ticket
  editor imported it.
- **The live map sends only what changed** (`src/lib/map/featureDiff.ts`).
  Measured with real access point records at 430 (the largest real mission),
  2,000, 5,000 and 10,000: the rule set and feature building stay under 16 ms,
  but every batch handed the worker every uncertainty ring -- 1.0, 4.9, 12.1
  and 24.4 MB, 7 to 153 ms of serialisation alone. A batch in which 5% of
  radios moved now sends about 5% of that.
- **MapLibre 5 → 6.** Closes the last `npm audit` finding. ESM-only, so the
  worker URL is set once in `main.tsx`, and `worker-src` drops `blob:`.

### Kept across a reload

**A reload emptied the LAN audit.** The hosts were written to SQLite as they
were found, but the page started from an empty store, and every inspection
result -- web exposure, the vulnerability scan, SMB, TLS, traceroute, VLAN --
was component state, lost on a reload and also on nothing more than switching
to another page and back. The sweep (`intrusionStore`) and the finished results
(`auditResultsStore`) are now kept in sessionStorage: they survive a reload but
not the app closing, where the History takes over. A check that was running is
not kept, because the reload stopped it with the engine; a sweep that was
running comes back marked as cut short.

### The survey map

- **Dots scale with the zoom** (`surveyLayers.ts`, so the Reports map too). A
  flat 5 / 7 px stacked into one blot at city zoom and was smallest relative to
  the map at street zoom.
- **MAP FILTER prints a count per button**, from one predicate
  (`src/lib/map/mapFilter.ts`) that the dots, the grouped unlocated radios and
  the counts all read.
- **The heatmap is one hue rising in lightness.** It was a rainbow ending in
  red, where red already means a HIGH-risk radio and, on the app's own signal
  scale, a weak one.
- **The crosshair shows only while following the vehicle**; an empty map says
  what puts something on it; the moving scan line is gone.
- **Wording:** TACTICAL MAP is SURVEY MAP, TARGET INTEL is ACCESS POINT, and
  "ACQUIRING SATELLITE UPLINK" is "WAITING FOR GPS FIX", which now also says
  Wi-Fi is still being recorded.

None of this was looked at in the running app; jsdom has no layout engine and
draws no canvas.

### Local Data in Settings

- **The CVE update dropped the newest records.** NVD pages a CPE's records
  oldest first, and the pull stopped after five pages, so the MySQL snapshot on
  the development machine held 876 CVEs and none published after 2021: a
  current 8.0 server would get no findings from the years that concern it.
  `_fetch_cpe_items` (`engine/cve_feed.py`) reads the first page for the total
  and, when it is over the cap, takes the pages from the end. The note says how
  many of how many were loaded and from what date, and a snapshot written before
  this says it is missing the newest, because an update fixes it. Exercised
  against a fake NVD; a real pull has not been run since.
- **The basemap badge is a state, not a file size.** The archive installed on
  the development machine covers Florence while every survey on it was in
  Bangkok, and the card showed a green "6 MB". It now compares the archive's
  bounds with the track centres of the last ten real missions and says READY,
  PARTIAL or OUT OF AREA.
- **OPEN FOLDER** (`open_basemap_folder`, `src-tauri/src/basemap.rs`) opens the
  folder the archive goes in. It takes no argument: the host picks the folder
  and runs Explorer by its full path.
- **The notes under each row line up with the facts** (a shared grid in
  `DataRow.tsx`; a fixed indent had put them under the badge). Counts carry
  thousands separators and dates read `29 Nov 2026`.

### Wardriving audit: what the report could not see

- **Security detail no longer depends on the language Windows is set to.**
  WPA3, Personal/Enterprise and the cipher came only from parsing `netsh wlan`,
  whose labels are translated: on a Thai Windows the parse found nothing and
  PyWiFi's answer stood, which calls WPA3 "WPA2". `engine/scanner/wlan_api.py`
  reads the same scan cache through `WlanGetNetworkBssList` and decodes the
  beacon's RSN element, which is numbers. It is tried first, netsh second. It is
  also per BSSID where netsh is per SSID, and it names WPA3 transition mode. When
  neither answers, `status` carries `security_detail: "none"` and the top bar
  says SECURITY DETAIL UNAVAILABLE. Compared against netsh on the development
  machine (English Windows, one network in range): identical, except that the
  API named the transition mode netsh did not. Not yet run on a non-English
  Windows.
- **Personal and Enterprise are shown, not scored.** The rule set scores the
  encryption family, so WPA2-Personal and WPA2-Enterprise were identical
  everywhere. `src/lib/keyManagement.ts` reads `auth_type`; the target drawer,
  the archive table and the PDF's Security column show it, and each wardrive's
  telemetry page counts it, with how many could not be read. Whether a network
  that belongs to the organisation should be on a shared passphrase is the
  reader's call, as with every network the operator knows is theirs.
- **The map says when the route cannot place access points.** The route was
  assessed in Settings, which nobody has open while driving. `RouteAdvice` on
  the survey map reads the last minute of fixes and how many positions so far
  could be on either side of the road, and says STATIONARY or asks for a turn.
  Silent when there is nothing to do.
- **The same survey cannot be archived twice.** The ARCHIVE label came back
  2.5 s after SAVED and a second press wrote an identical report; the
  development database held two, two seconds apart. Same mission, same access
  points, same route is now answered "already archived as ...".

### LAN audit: what was measured and never reached the report

The archive is what the report is built from, so anything measured and left out
of it is something the report cannot raise. Seven of those, closed:

- **The DEEP sweep's TLS check.** `host.ssl_cert` is the same `deep_ssl_scan`
  payload the on-demand inspection returns; it was drawn in the host drawer and
  scored nowhere. `assessHost` now runs it through `tlsObservations`. The two
  produce the same fingerprints for the same port, and `dedupeFindings` keeps
  one, so an expired certificate inspected twice is still one finding.
- **Three certificate checks with no rule.** `ssl_check.py` measured a SHA-1
  signature, expiry inside 30 days and a start date in the future;
  `tls_signature_sha1`, `tls_certificate_expiring` and
  `tls_certificate_not_yet_valid` score them.
- **Shares an anonymous session reached.** One finding per share with
  `access: "OPEN"`: administrative shares CRITICAL, others HIGH, IPC$ MEDIUM.
  DENIED is the right answer and raises nothing; `shares: null` (not answered)
  raises nothing either. The drawer compared `access` with `'FULL'`, which the
  engine never sends, so every open share was labelled ACCESS DENIED on screen.
- **Rogue DHCP, and the flat-network inference.** `assessSegmentation` files
  them against the swept range as NETWORK findings. Rogue DHCP is SUSPECTED
  (relays and redundant pairs answer the same way); a flat network is LOW and
  SUSPECTED, because it is read from address ranges and may be deliberate. The
  rest of the segmentation check stays context.
- **One SMB, TLS and traceroute result per archive.** The drawer keeps the
  latest of each, and so did the archive. `useInspections` now keeps every
  result of the sweep by subject, the archive carries `smbEnums`,
  `tlsInspections` and `traceroutePaths`, and the single fields stay for older
  builds. An older archive's single field reads as a list of one.
- **UDP ports matched TCP rules by number.** `EXPOSED_UDP_RULES` covers UPnP
  (1900), IKE (500) and NetBIOS name service (137). DNS, NTP and mDNS answering
  inside a LAN is the network working and raises nothing; SNMP is judged by its
  community strings, as before.
- **Credentials in transit on plain HTTP.** The web exposure check reads the
  root of a plain-HTTP service (and the one page it redirects to on the same
  host): a password field there is `web_cleartext_login`, HIGH. A service that
  answers without redirecting to HTTPS is `web_http_no_https_redirect`, LOW,
  only when the sweep saw HTTPS open on the same host. Nothing is submitted.

### RF tuning: what the survey was actually measuring

- **The same reading, published again at a new position.** Windows keeps each
  access point's last beacon between scans and returns it unchanged, older each
  time, whenever it is asked. The scan loop asked every cycle and stamped what
  came back with the fix it had just taken. On one driven survey (814 m of
  route) half the logged readings repeated the previous one exactly, 432 of
  them after the car had moved more than 5 m (median 17 m): positions were
  pulled along the direction of travel and one measurement counted several
  times. The WLAN API gives each entry's receive time (`ullHostTimestamp`).
  A reading whose time has not moved is now skipped, and a reading is placed
  between the GPS fixes either side of when it was heard, or given no position
  when no fix is within a few seconds. The WLAN API is read every cycle for
  this; the netsh fallback has no receive time and behaves as before.
- **GPR no longer overwrites positions.** DEEP GPR ANALYSIS saved its peak as
  the access point's position, and reopening the mission kept it in preference
  to the grid as "the most accurate estimate". It is the peak of a smoothed
  signal field and lies on the route by construction. It is reported in one
  toast per batch; a stored GPR position from an older version is recomputed.
  The Settings note that said GPR was fitted on every archive is corrected.
- **One location method, two folded away.** The grid leads; track position and
  multilateration sit under "low-spec machine", with the measured cost (grid
  under 1 ms per AP on a recent laptop, the others under 0.1 ms, and a live cap
  of 60 ms of estimation per second). Saved settings on the old
  `weighted_centroid` default move to the grid once (`migrateEngineConfig`).
- **The scan interval says what it trades:** more readings against more probe
  requests, not "aggressive / stealthy". The CURRENT ROUTE line in Settings is
  gone; the map's route chip says the same thing live.
- **Follow-ups from the second look.** The scan loop recorded the fix it read
  with the time it read it, not when the fix was taken; `get_position` returns
  a fix up to eight seconds old, so during a GPS dropout every reading was
  placed at the last point before it. It is recorded at its own time now
  (`_fix_time`). The interval reaches a running scan (`set_scan_interval`);
  it used to be read only at start. The slider marks 2-3 s as recommended,
  with the measurement behind it: 1 s ran 35 scans a minute against 16 at 3 s
  for about 14% more readings, 2 s and 3 s gave the same, 5 s a fifth fewer.
  When netsh answers instead of the WLAN API, reading ages are unknown and
  the top bar says POSITIONS LESS PRECISE.
- **A fresh reading no longer takes a stale fix.** Only readings heard more
  than 1.5 s before the cycle went through the fix history; a fresher one took
  the cycle's own fix, which `get_position` returns for up to eight seconds
  after the receiver stops. For the first eight seconds of a dropout every
  reading was placed at the last point before it, up to about 90 m behind the
  car at 40 km/h. Every reading with a receive time is now placed by the
  history. The netsh fallback, which has none, still takes the cycle's fix.

### Opening the database once

`getDb` stored the handle as soon as `Database.load` resolved, before the WAL
switch, the post-020 VACUUM and `closeInterruptedMissions` had run. A caller in
that window got the handle at once: a mission it created could be closed as
INTERRUPTED by the open still in progress, and callers that arrived before the
load resolved each loaded the database again. The open is now one shared
promise every caller waits for, dropped on failure so the next caller retries.
The window was milliseconds except during the one-time VACUUM after upgrading
from v1. `tests/dbOpen.test.mjs` races a caller against the open, and
fails on the old `getDb`.

### The December 2026 review: what reached the report wrong

A read of the frontend against the database found nine places where the
document, the CSV or the page said something the survey did not.

- **The retest delta was inverted.** A finding is one row per fingerprint, and
  every later sighting moved it to the newer mission; the delta then looked
  findings up by the baseline's mission. By retest time the issues still
  present had left it, so STILL OPEN listed what had *not* been seen again,
  NEWLY FOUND was always empty, and FIXED and REGRESSED needed a status nothing
  in the app ever set. A baseline now keeps the findings of the archive it was
  recorded from (`baseline_findings`, migration 022), and the delta compares
  them with the findings of the archives being exported: STILL OPEN, NEWLY
  FOUND, NO LONGER SEEN (the subject was surveyed again by a check that always
  runs on it, and the issue was absent) and NOT RE-CHECKED (it was not, or the
  check only runs on request). Nothing is called fixed. A baseline recorded
  before 022 kept only a count, and the section says so instead of comparing.
- **A replay showed another mission's access point.** `access_points` is one
  row per BSSID; the upsert never touched the encryption, so the first sighting
  ever recorded won, and the vulnerable and rogue flags were the maximum over
  every mission. What a mission saw is now kept per mission
  (`mission_access_points`), backfilled for existing missions from the shared
  row, which is what they replayed as anyway. The shared row takes the freshest
  security reading.
- **A replayed simulator run archived as FIELD data.** The column is
  `is_simulated` and everything reads `simulated`; `getMissionData` now sets it.
- **Every LAN sweep carried the last one's hosts.** They were cleared only on a
  change of subnet, and the page never passes one: SAVE INTEL archived site A's
  hosts under site B's sweep. A sweep now starts empty.
- **RE-SCAN never sent its subnet.** The engine swept whatever was local and
  the page filtered the result to the historical range, showing nothing.
- **The LAN CSV scored ports only.** What the inspections proved was CRITICAL in
  the PDF and INFO in the CSV; rows now come from `assessReport`, as the PDF's do.
- **A stop read as a GPS dropout.** Fixes were written only on movement and
  coverage calls any 30 s gap a dropout. A stationary receiver now re-records
  the position it is already at every 10 s, adding no step and no distance.
- **An engine crash left a sweep running** on HALT SCAN with its session open.
  The disconnect now ends it as interrupted, keeps what it found, completes the
  session row and shows the passive capture stopped.
- **PURGE left the archive list in memory,** and an export afterwards said its
  digest was "(recorded)" about an UPDATE that matched nothing. The purge
  clears the in-memory copies; `recordExport` fails on a row that is gone and
  the toast says NOT RECORDED.

### The December 2026 engine review

Read end to end against the code; each fix has a test that fails on the old
code.

- **The LAN sweep had no subnet on a Windows not in English.** Subnets came
  from the label "IPv4 Address" and the default route from the "Active Routes"
  heading; on a German Windows both found nothing, and the fallback ran only on
  an exception. `ipconfig` is read by position (an address line is followed by
  its mask line) and `route print` by row shape. Subnets were always a /24; the
  adapter's own mask is used now, and a network wider than /22 is swept as the
  1,024-address block around this machine, with the scope event naming the
  real network and saying the rest was not swept (`MAX_SWEEP_PREFIX`).
- **CONNECT & AUDIT checked the wrong adapter and then deleted the join.** It
  read the first connected adapter in English, so with a second radio, or on a
  localized Windows, a join that had worked "timed out" and its profile was
  deleted -- disconnecting it -- with "a wrong passphrase looks like this". The
  state comes from the WLAN API for the adapter that joined
  (`wlan_join.connection_state`); when nothing could be read the profile is
  kept and the result says the join was not verified.
- **Every mDNS responder was named `udp.local`.** The regex took whatever
  preceded `\x05local`, which in a DNS-SD reply is `_udp`. The reply is parsed
  as DNS (`mdns_host_name`): the A record for the sender, else an SRV target.
- **Apache behind the Debian/Ubuntu default page lost its CVEs.** The title
  "Apache2 Ubuntu Default Page" was read before the Server header and gave
  version "2". The header comes first and a dotted version is required.
- **SMB signing was asked only over SMB1**, which Windows 10 1709+ refuses, so
  "enabled but not required" was never reported on a modern host. SMB2 first,
  through `smb_enum`; SMB1 as the fallback.
- **Passive DHCP hostnames were almost all dropped**: keyed on the source
  address, which for DISCOVER and REQUEST is 0.0.0.0. Option 50, `ciaddr` or
  the client's MAC carry the name now.
- **Rogue-AP scoring compared each AP with the whole session**, across
  missions. On a drive an SSID heard kilometres apart formed one group and a
  fresh strong reading against a stale weak one reached LIKELY. Peers are APs
  heard within 30 s (`PEER_WINDOW_S`), signal is compared within one cycle,
  and Start clears the cache. Methodology version 3.
- **A stopped survey's loops could outlive it.** Stop waited 2 s for loops that
  sleep the whole interval; one asleep at Stop carried on after the next Start,
  beside the new one. Loops are bound to their run and sleep on an event Stop
  sets.
- **WPS 2.0 access points read as "1.0"**: 0x104A is frozen at 0x10; the
  version comes from the WFA vendor extension.
- **The hardware test stole GPS sentences** from the running survey's port; it
  reports the survey's last fix instead. **`get_methodology`** ran the
  capability probe on the stdin thread, so Stop waited behind it.
- **Checks that talk to a device went through the system proxy**, whose
  `<local>` bypass does not cover private addresses: a corporate proxy's own
  Server header was reported as the target's and Basic-auth headers were sent
  to it. `engine/scanner/lan_http.py` opens without a proxy; the CVE feed keeps it.
- **Every refused SSH login stayed open**, on this machine and on the target.
  Each attempt is closed.

Not verified on hardware: the WLAN API connection query was checked against
`netsh` on one single-radio machine; the two-radio join and a localized
Windows are exercised with recorded output only.

### Closing the gaps the tests could not reach

Three items were on the list below because no test could reach them. All three
were run on the built application on 2026-12-08, and one of them was hiding a
defect.

- **The offline basemap after a launch with no network.** The new
  `check:map:onscreen` drives the release build over CDP with no hook added to
  the application, and counts requests to `/map/glyphs/`: only the offline style
  takes its labels from there, and MapLibre asks for a glyph range only to draw a
  label from a tile it already has, so a request means the style is on the canvas
  and covers the view. With the tile hosts blocked, the offline street map drew.
  With `navigator.onLine` false from the first script — how a rig is opened in a
  dead spot — the map stayed a black grid for the whole session, over an installed
  archive. The swap to the archive lived only on the lost-the-network-later path,
  and a cold start marks that path taken before the archive's header has been
  read. `MapView.tsx` now adopts the archive once it is read on either path; both
  scenarios draw it, and `basemapFallback.test.tsx` fails on the old code. The
  banner's second line also said contacts were "shown on the offline grid" over a
  full street map, and now names neither backdrop.
- **10,000 access points on screen.** The same harness writes a synthetic
  mission into the real database (copied aside first and restored byte for byte,
  checked by hash, afterwards), replays it from Mission Archive and records every
  animation frame. The replay took 7.3 s from the click, with one 0.56 s long
  task while the features were built; after that, 60 fps with no frame over 17 ms,
  both settled and through five drags and eight wheel steps. The first version of
  the harness dragged and zoomed back to where it started, so a map that ignored
  the input would have passed on smooth frames of a still picture; the moves now
  end elsewhere and the before and after screenshots must differ.
- **The uninstaller.** A silent uninstall of 2.0.0 exited 0, removed
  `C:\Program Files\LOCKON EWAC`, the Programs and Features entry and the Start
  menu shortcuts, and left all twelve data files byte-identical (hashed before and
  after), as a silent run must: deleting a survey is not something to do on a run
  nobody is watching. The released installer then put 2.0.0 back per-machine, and
  the engine started with the app and exited when it closed.

### The second December 2026 review

A review of the whole tree after v2.0.0 found 47 defects. None crashed the
application; most made a report say something false or leave something out,
which for an audit tool is the failure that matters. Every one has a test that
failed on the code before it.

**What the LAN audit could not see.**
- TLS expiry, issuer and self-signed status came from `getpeercert()`, which is
  empty on an unverified connection — so they were missing for exactly the
  self-signed appliances an audit meets. They are parsed from the DER now.
- MySQL, Redis and Elasticsearch volunteer no version, and the sweep read banners
  on seven ports only, so their CVE entries could never match. The MySQL
  handshake, Redis `INFO server`, Elasticsearch `GET /` and SMTP greetings are
  read now; MariaDB's `5.5.5-` prefix is not mistaken for MySQL 5.5.5.
- `8.9p1` matched no OpenSSH entry, so no Linux SSH server ever did. Portable
  suffixes compare as releases, and distribution builds are SUSPECTED, since
  they may carry backported fixes.
- EternalBlue and BlueKeep keyed on an OS string the sweep never produced. They
  now use the Windows version in the NTLM challenge SMB sends (DEEP sweeps).
- An FTP server that accepts any login was reported as accepting the factory
  default, CRITICAL and CONFIRMED. A random login must now be refused first.
- Any host ending in .1 or .254 was labelled the gateway; the routing table
  decides now. Header checks followed redirects to other hosts and reported a
  cloud portal's headers as the device's; they stay on the device.
- The device diff compared every ARP entry with the last sweep of any network,
  so changing site announced every device as new or gone. Passive discovery
  named hosts after service types (`_googlecast._tcp`). The current Wi-Fi
  association was read from localized `netsh` text and was "not associated" on
  non-English Windows. The AP tracker survived from one survey into the next.
  An NVD pull could drop a version range behind an exact entry for the same CVE.

**What the report said.**
- KEY CRITICAL FINDINGS listed six categories by name; an audit whose only
  serious issue was an unauthenticated Redis printed CRITICAL + HIGH = 1 over an
  empty box. Every HIGH category is listed now, and a test reads the categories
  from the rule set.
- One Thai character in a target name made jsPDF re-encode the whole line as
  UTF-16 ("\0T\0A\0R…") on the cover and the contents. Names go through
  `ascii()` and are cut to the page; Thai prints as "?" — no Thai font is
  embedded. (Since fixed: see *Thai in the report*.)
- The figure joined every archive's GPS track into one line, so two stationary
  surveys 3 km apart read as a 3 km drive. Tracks are per archive, broken at
  dropouts. It also ignored the offline archive, and a failed capture removed the
  section silently.
- The rogue-AP and WPS tables printed bare coordinates, "0.00000, 0.00000"
  included; single-answer positions lost their estimator notes in the PDF only.
  The contents note and four tables ran past the margin.
- SQLite writes UTC with no zone and `new Date()` reads that as local, so stamps
  were seven hours off in Bangkok, on screen and in the exports; the PDF printed
  three clocks, one with a Buddhist year. `src/lib/time.ts` reads every stamp;
  the PDF prints one zoned local clock and the exports ISO UTC.
- The LAN AUDIT drawer showed the engine's severity label (Telnet MEDIUM) where
  the report used the rule set's (HIGH), and the archive's HIGH RISK tile used a
  rule of its own. Both use the rule set.

**What the operator met.**
- A disconnect left CONNECT & AUDIT on "CONNECTING…", and the inspections and
  the CVE update on their spinners, until a restart. Every in-flight run ends on
  `disconnected`, and the operator is told what was interrupted.
- A TLS or segmentation result that arrived while LAN AUDIT was closed was lost,
  from the screen and from SAVE INTEL. The router keeps them in a store.
- A purge whose VACUUM failed said PURGE COMPLETE while the rows were still
  readable in the file. It says PURGE INCOMPLETE, and it clears the browser-side
  copies too. Scan History's PURGE ALL left evidence rows, and a per-session
  delete had no confirmation and no error handling.
- Replay used one location method whatever Settings said, and could be started
  over a running mission, which detached it while the engine kept writing.
- The archive's simulated flag came from the switch at the moment of archiving,
  and RESUME used the switch rather than the mission, so one mission could mix
  field and simulated data. The flag comes from the mission; the switch is locked
  while one runs.
- An offline basemap installed after launch was not used until a restart: the
  "none installed" answer was cached. The scan feed filtered unknown security as
  OPEN and unknown band as 2.4G. Its rows and the confirm dialog could not be used
  from the keyboard.

**Shell, installer and build.**
- The page held `sql:default` and `allow-execute`: it could open a database at
  any path, or `ATTACH` / `VACUUM INTO` a file anywhere — one script injection
  past the CSP from a file in the Startup folder. The host now preloads `ewac.db`
  and withholds `allow-load`, and `src-tauri/src/sql_guard.rs` puts an authorizer
  on every SQLite connection that refuses both; `cargo test` proves it.
- The installer ran `taskkill /F` before Restart Manager could ask, ending a
  survey in progress — and every other user's copy. It asks first now, and
  touches only its own session; a silent run still closes the app, as an
  unattended upgrade must.
- "Delete all" at uninstall left the WebView2 profile, whose tile cache shows
  where surveys were done. It is named and deleted.
- INSTALL.md said the installer defaults to per-user (it defaults to all users),
  that the digest is reproducible (the tag build of v2.0.0's commit differs from
  the published file), that Node 18 and Python 3.10 build the tree (22.13 and
  3.12 do), and that the installer is 115 MB. The release build now has exact
  toolchains, hash-pinned Python packages, `cargo --locked`, no UPX, a build
  stamp from the commit time, and a tag that must match the version files and
  pass every suite before anything is built. Tauri's MSI/NSIS bundles, which
  carried no licence and no data prompt, are switched off.
- The runtime harnesses killed every `lockon-ewac.exe` by name, an operator's
  own copy included. They refuse to start beside one and stop only what they
  launched.

### Thai in the report

**What was wrong.** jsPDF's built-in fonts are WinAnsi. Up to v2.0 one Thai
character in a target name or SSID made jsPDF re-encode the whole line as
UTF-16, so the cover read "\0T\0A\0R…"; v2.0.1 put every string through
`ascii()`, which printed each Thai character as "?". For an owner who is Thai,
surveying Thai sites, that was most target names.

**What was done.** Sarabun (Cadson Demak, OFL 1.1) is bundled in Regular and
Bold (`src/assets/fonts/`, inlined into the bundle; no network). `ascii()` keeps
Thai and printed every other script — Cyrillic, CJK, accented Latin — as "?"
(accented Latin was later kept too; see *Accented names in the report*).
`installThaiText` (`src/lib/report/thaiFont.ts`) wraps `text`,
`getStringUnitWidth` and `splitTextToSize` on the one jsPDF instance the export
creates: a line that contains Thai is measured and drawn in Sarabun at the same
size and weight, a line that does not exactly as before. Autotable measures and
draws through the same methods, so a Thai SSID in a table cell needs no hook of
its own. Wrapping a paragraph with Thai in it measures each line in the font it
will be drawn in and breaks Thai between words (`Intl.Segmenter`), never between
a letter and its marks. The font is added to a document the first time Thai is
drawn, so a report without Thai is byte-for-byte the file it was (a test pins
this); one with Thai grows by the subset of the glyphs used — about 49 KB for
regular and bold on a 15-page survey.

**Shaping, and what the page looked like.** jsPDF does no OpenType shaping. The
first render drew every glyph at its default position, and it was wrong where it
matters: the tone mark of ที่ sat inside the vowel beneath it and vanished, so
ที่นี่ read ทีนี; the tone mark of น้ำ landed on the circle of sara am; ปั๊ม's
marks crossed the tail of the ป. Noto Sans Thai was no way out — it carries no
Latin, and like every OFL Thai font surveyed (Kanit, Prompt, IBM Plex Sans Thai,
Noto Serif Thai and a dozen more) it puts a tone mark at the low position and
relies on the shaper to raise it. So the four substitutions a Thai shaper makes
are made in `placeThaiMarks`, with Sarabun's own alternate glyphs, chosen as
HarfBuzz chooses them for these files: a tone mark over an upper vowel or before
sara am is drawn in its raised `.small` form, an upper mark on ป ฝ ฟ in its
`.narrow` form, a lower vowel under ฎ ฏ ญ ฐ against the consonant's short form.
The font file is not modified; the alternates are mapped at private-use code
points in jsPDF's in-memory copy, and the ToUnicode map points them back, so
text copied out of the PDF is the text that went in. Rendered at 200 dpi after
the change, ผู้ใช้, น้ำ, ที่นี่, ปั๊ม, เจ้าหน้าที่, สำนักงานใหญ่ and
กรุงเทพมหานคร read correctly in headings, body text and table cells, regular and
bold. Two things are still visibly short of a shaping renderer: a tone mark
stacked over an upper vowel on ป ฝ ฟ (ปี่, ปั๊ม) sits slightly right of where
HarfBuzz nudges it, over the tail rather than beside it; and in autotable's
tight cell leading a raised tone mark on a wrapped second line can touch a
descender on the line above. Both are legible.

### The third December 2026 review

A fresh read of the whole tree after v2.0.2, by two reviewers who were given the
earlier reviews and this log so as not to repeat them, found thirteen defects and
three structural causes. Every defect has a test that failed on the code before.

**What reached the report wrong.**
- A survey archived at End Mission printed no position caveats. The live store
  and the replay each copied the estimate's fields by hand, and the live copy
  never set `location_notes` or the along/cross-track spread, so the PDF's
  position-quality notes, the CSV's `POSITION_NOTES` and the KML caveats were
  empty for a live archive and present for the same mission replayed. Its
  "Strongest RSSI" was the last reading. Both paths now take their fields from
  `estimateFields()` (`src/lib/estimateFields.ts`); the archive takes the peak
  reading and no longer stores the store's sighting history in `raw_data`.
- An access point heard only while parked was exported as "[CANDIDATE A OF 2]"
  beside "a straight route", with null mirror coordinates. An unresolved
  estimate carries `geometry_ambiguous = 1` too, and only the PDF figure read
  `location_resolved`. `isMirrorAmbiguous()` is false for it now; the CSV has
  `LOCATION_RESOLVED` and the KML and GeoJSON say no position was derived.
- An AP the rogue scorer never assessed exported as CLEAR. It is NOT SCORED.
- An SSH server or a Basic-auth page that accepts any login was reported as a
  default credential, risk 100. FTP already tried a random account first; SSH and
  HTTP do now, and the HTTP responses are closed.
- A DEEP sweep stopped and followed by a RE-SCAN of another subnet filed the
  first site's late hosts under the second, and the old run's completion ended
  the new one. The engine checks the run is current before it reports a host and
  echoes the page's session id on every sweep event; the router drops the rest.
- The OS guess matched substrings: "Dashboard" on IIS was a router (by "boa"),
  "Praxis" a camera, "Pilot" an iLO. Words match whole, and the Server header is
  read before the page title. This machine's own MAC was found by `ip in section`,
  so 10.1.1.2 matched 10.1.1.25.

**What could stall the laptop.**
- GPR fitted every reading of up to twenty access points at once: about a
  gigabyte each on a two-hour survey. It fits at most 500 readings, one request
  at a time.
- Stop then Start within one sniff slice left the old passive or WPS loop
  running beside the new one, and its cleanup then ended the new run. Each run
  has its own stop signal (`engine/runctl.py`), as the survey already did.
- A server sending a byte every two seconds held a probe worker indefinitely;
  banner and web-exposure reads have an overall deadline.
- GPS fix age used the wall clock, so a clock stepped back made a dead receiver
  current. It uses the monotonic clock.
- `start_intrusion` swept whatever subnets it was given: a /8 was sixteen million
  strings, an IPv6 range never finished. Caller subnets are IPv4, narrowed like a
  discovered adapter; what cannot be swept is reported, and the rest is swept.

**The Reports map.** It fell back to the flat grid for good on any error, one
terrain tile included, and never used the installed offline archive. The
dashboard's handling moved to `src/lib/map/basemapFallback.ts` and both maps use
it; their four copies of the access point popup moved to `src/lib/map/popups.ts`,
which also gave the Reports popups the unresolved-position statement they lacked.

### The fourth December 2026 review

A fourth read of the tree after the third review's fixes found that the report
could still state things the data did not support, that four features did not
do what they said, and that v1's attack framing survived in places nobody
reads until an approver does. Every defect has a test that failed before.

**What reached the report wrong.**
- CVE-2017-7269, an IIS 6.0 flaw, was asserted for IIS 7.5, while the 6.0
  entry sat in a separate `iis` table a "Microsoft-IIS" banner never reached.
  CVE-2021-31166, an HTTP.sys flaw in two Windows releases, was matched from
  the "Microsoft-IIS/10.0" banner every IIS since 2015 sends. The tables are
  merged with 6.0 alone, the lookup reads every matching key, and
  CVE-2021-31166 is no longer matched from a banner.
- An NVD range kept only its upper bound, so a release before the affected
  range was reported. `affected_from` is kept and honoured.
- Elasticsearch carried a Kibana CVE; Redis CVE-2022-0543 (a Debian packaging
  flaw) was reported as a banner match. One is gone, the other is inferred.
- Heartbleed was missed on OpenSSL letter releases (`1.0.1f`) and on an OpenSSL
  token in a Server header. Both are read now, and CVE-2016-2107 is bounded so
  the letter matching does not flag patched 1.0.2 releases.
- A retest called a port "no longer seen" when the retest's sweep mode never
  probed that port. It is only said for ports the retest probed.
- Imported archives were exported as field data in the CSV, GeoJSON and KML;
  two sites sharing 192.168.1.0/24 merged their hosts; a Wi-Fi archive's rows
  took their severity from the worst sighting in any archive; a later
  archive's WPS scan was discarded; the appendix described the authentication
  a sweep attempted from the current settings, not the archive. Each now reads
  the archive's own record. LAN hosts are keyed by archive and address, so two
  sweeps of one LAN in one document list a host twice, once per sweep.
- PRIORITISED FINDINGS had a STATUS column that only ever said OPEN; it is gone.
- After the landscape Wi-Fi telemetry annexe every later section page was
  landscape too, because jsPDF's `addPage()` repeats the last orientation.

**What did not work.**
- CONNECT & AUDIT read the IPv4 address of whichever adapter came first, not
  the one the join used.
- The segmentation check analysed every adapter's subnet with side effects,
  not the subnets the sweep covered, and a crashed worker left the panel
  spinning. It ends with a completion that carries the error, shown as such.
- GPS rebaselines did not say how many fixes had been rejected first.
- A stopped Npcap service was reported available because its DLL was present.
- When the engine could not be restarted the banner stayed on "Reconnecting
  (attempt 10)" and pointed at a log card that cannot load while offline. It
  now says to restart and where the log file is.
- `check:installer` printed "no digest documented" over the per-release digest
  table it could no longer read.

**What v1 left behind.**
- The About card described "an advanced agentic network warfare platform"
  with PMKID capture and Hashcat. It describes the audit tool now.
- The host drawer offered an EXPLOIT SUGGESTION under a CVE: a Metasploit
  module and a ready-to-run command with the host's address filled in. The
  engine no longer attaches one and the drawer shows none.
- INSTALL.md and the installer still said two features need elevation; the
  documents named a "Settings > Offline Basemap" card that does not exist;
  TROUBLESHOOTING gave v1's start-up time and a dev-checkout path to
  allow-list; the README listed the removed evil-twin heuristic. The uninstall
  prompt now says to copy `ewac.db` out before answering Yes.

### The fifth December 2026 review

Two reviewers read the tree after the fourth review's fixes, one on the engine
and one on the interface and report, with the earlier reviews and this log in
hand. Eight engine defects were reproduced with scripts before any fix; every
defect below has a test that failed on the code before.

**What the report or the screen said beyond the data.**
- A stopped LAN sweep was recorded as fully probed: the completion event sent
  the planned count and progress 100, and a stopped additional subnet's scope
  record lost its range, so the report showed "In range 0" and no callout. The
  engine now reports what was probed, marks the run `aborted`, and restates
  each stopped subnet's scope; the interface merges scope updates instead of
  replacing them, stores an unsent figure as not recorded rather than 0, and
  marks a sweep cut short by HALT, an engine disconnect or a reload as stopped.
  Addresses that answered ARP but were not reached before the stop are counted
  apart from "asked, silent". An additional subnet's never-contacted addresses
  were also printed as asked and silent.
- Positions that could not be resolved were counted as "well constrained" in
  the PDF, which never said UNRESOLVED; the CSV, KML and GeoJSON did.
- A LAN-only PDF printed a green rogue-AP verdict and WPS advice for a wireless
  survey that was never done. Wireless and LAN sections now print only when
  the document holds that kind of archive.
- Starting a new sweep left the previous sweep's TLS, vulnerability, VLAN and
  trace results on screen, owned by every host, reading as clean.
- The TLS panels, the sweep's certificate card and the segmentation panel
  showed the engine's severities (an expired certificate HIGH, rogue DHCP
  HIGH) while the report scored the same observations MEDIUM.
- The executive summary said the sweeps mapped "the external and internal
  attack surfaces", and service findings named relay tools. Both are plain
  audit language now.

**What the audit missed.**
- A host that speaks only SMB1 was never reported as having SMBv1 enabled:
  the SMB1 probe ran only after an SMB2 negotiate succeeded. Signing and the
  Windows version are now read over SMB1 too.
- TLS reads used Python's default client cipher list, so a server offering only
  RSA key exchange failed the handshake: its certificate went unassessed and
  its Server header (and the CVEs in it) unread. They use one permissive audit
  context now, and cipher families this build cannot offer are reported as not
  tested rather than as refused.
- When the ARP read failed, this machine's own address counted as a live host,
  so neither fallback ran and the sweep probed only itself, while advising a
  DEEP re-run that would do the same.
- SNMP was detected only through community "public"; the default-credential
  check stopped at the first open HTTP port.

**In the field.**
- The GPS reader slept after every sentence without a fix, so a
  multi-constellation receiver fell seconds behind the vehicle and every
  access point was placed back along the route. It sleeps only when the port
  has nothing to read.
- With two Wi-Fi adapters, the other adapter's cached row shadowed the selected
  one's, and the selected adapter's new readings were dropped as stale.
- The fallback parser labelled WEP and unclassifiable networks OPEN; the GPS
  jump filter timed itself on the wall clock.
- LAN AUDIT stayed filtered to the previous network's subnet after a new sweep,
  and SAVE INTEL then did nothing; it also read ARCHIVED before the write had
  finished. A GPS recovery notice showed the GPS as unlocked.

### The final December 2026 review

A last read before release, aimed at the fifth review's own changes, found ten
defects, four of them introduced by those changes. Each has a test that failed
on the code before.

- The GPS reader's fix for falling behind the vehicle made an unplugged
  receiver spin a core at 100%: a read that raised was reported as "a line
  with no fix", which no longer pauses. A failed read pauses now, a port that
  keeps failing is closed, and the reader reopens it when it comes back.
- A sweep archived straight after HALT printed its planned count as probed,
  under a callout saying the figures were what had been probed before the
  stop; after a disconnect or a reload it stayed that way. A stopped subnet's
  probed figure is now not recorded until the engine restates it.
- A DEEP sweep whose ARP read failed probes the whole range since the fifth
  review, but its caveat, the report and a toast still called it a fallback
  sample to be treated as unsurveyed. They say the whole range was probed.
- Additional subnets went on being probed after `intrusion_complete`, so the
  sweep looked finished, SAVE INTEL archived it as fully probed, and the
  session's host count was written early. The engine now completes the sweep
  only after every subnet has finished, with a bounded wait; the progress bar
  counts every subnet while it waits.
- The certificate card graded a certificate it could not read A, in green, and
  counted one finding several times when the engine described it in several
  lines. It says NOT ASSESSED, and grades by distinct rule-set findings.
- An SMB1-only host with signing switched off was described as "enabled but
  not required"; a sweep that never started was called stopped; an engine
  error mid-sweep reported no address probed above a list of probed hosts; and
  the engine's restatement after a stop re-fired scope notices with a false
  reason.

### The last read before v2.0.3

A last read aimed at the final review's own changes found six more defects,
two of them common.

- HALT erased the probed figure of an additional subnet that had already
  finished, because the engine restated only a subnet it had cut short; the
  report then said that figure was not recorded. A subnet that finishes now
  says so, and keeps its figure through a stop.
- While the engine waited for additional subnets, its progress counted every
  subnet, so the bar fell from 100% and a disconnect recorded the all-subnet
  count as the primary's. The bar stays the primary's, and a line under it
  counts what the other subnets have left.
- A stopped DEEP sweep whose ARP read failed was described as having probed
  the whole range beside a figure that said otherwise.
- A sweep that failed after its additional subnets started waited up to five
  minutes for them while the page had already ended it. A failure now stops
  them like HALT, and its completion carries the error.
- A GPS port that never opened was reported as a receiver that had stopped
  sending, from the previous survey's fix; and a port that opened but could not
  be read was reopened three times a second. It now backs off to 30 s.

### v2.0.4: two LAN sweep gaps closed

Both were listed below as known gaps; both overstated what a sweep covered.

- **A host whose probe raised was lost.** The primary subnet's workers called
  `scan_host` with no `try`, so an exception ended that worker, the host was
  not reported, and the completion still counted the whole plan as probed. An
  additional subnet ended entirely on one host's exception. Both now go
  through `_probe_host`: the host is skipped, the sweep goes on, and the
  subnet's final scope names it (`addresses_failed`, and the first twenty in
  `failed_hosts` with their errors). It is counted in `addresses_not_reached`,
  neither as probed nor as silent. The page shows one toast per subnet, and the
  PDF's SUBNET SWEEP COVERAGE prints SOME ADDRESSES COULD NOT BE PROBED with
  the addresses.
- **An additional subnet that was given up on went on sending.** When
  `_wait_for_secondaries` stops waiting (10 s after a HALT, or 300 s with no
  host finished), `_give_up_secondaries` now restates the subnet with what it
  had reached, before the completion, and the subnet's thread stops at its next
  host. Once `intrusion_complete` is sent, `_emit_run` drops anything else from
  that run.

### v2.0.4: a Wi-Fi survey cycle of 3 s, not 4

Measured first, from a copy of the database of the two December 2026 surveys
(15,520 readings): the gap between one access point's readings was 4–5 s in
most cases, and 8–9 s or 12–13 s in about a fifth, where a scan missed it. In
the driven survey 386 of 764 access points were heard once. A cycle was the
scan interval (3 s), the read, and a half-second pause.

Then on the machine. On its Intel BE200 a scan took 2.2–3.3 s from request to
the WLAN service's scan-complete notice, and `pywifi`'s `scan_results()` took
0.5–0.7 s a call where the WLAN API read the same cache in 0.03 s. Side by side
the two listed the same BSSIDs with the same signal and SSID.

- The loop reads as soon as the scan is done (`ScanNotifier`, on
  `wlan_notification_acm_scan_complete`), and the interval is the gap between
  scan requests rather than a sleep before every read. The half second is gone.
  Until the adapter has sent one notice the wait is the interval, so a driver
  that sends none loses nothing.
- Readings are built from the WLAN API's rows when it answered for the scanned
  adapter with signal and frequency (`_readings_from_wlanapi`); `pywifi` is
  read only otherwise.

The real loop on the real adapter, standing still, 45 s a run: the old one
cycled every 3.9–4.2 s for 196–235 fresh readings a minute; the new one every
3.0–3.1 s for 248–315.

Across intervals, two rounds in opposite order: 1 s, 2 s and 3 s all cycled
in 2.9–3.1 s (20–23 scans a minute) for the same readings, 335–404 a minute,
because the loop does not ask for a scan before the last one ends; 5 s gave
about a fifth fewer. The *WHY 2–3 s* text in Settings → RF Tuning says so now.
It had said 1 s ran 35 scans a minute for 14% more readings, which described
the old loop. Not yet measured on a drive.

### v2.0.5: the Sweep Configurator in two columns

The panel grew with its text and was centred in the page, with no height limit
and no scroll. With DEEP or STEALTH selected on a short window, the title and
START SWEEP were pushed off the top and bottom edges.

- The modes and the credential box are on the left; the selected mode is
  explained on the right. The explanation covers the ports probed, how the sweep
  runs, what the hosts see, and when to use it. The panel is held inside the
  page: the header and buttons stay put, and each column scrolls on its own.
- The credential warning stays beside its checkbox, not only in the
  explanation, because ticking it means real login attempts. The estimate moved
  into the button row so the left column stays short enough to show that box on
  a 1100 × 700 window.
- Everything the explanation states about the engine lives in
  `sweepModes.ts`: ports, hosts at a time, STEALTH spacing, SNMP communities and
  default credentials. `sweepConfig.test.tsx` reads each of these back out of the
  engine source, and the card counts are computed from the lists, so the
  9 / 43 / 9 the report repeats cannot drift from what is probed.
- The estimate is drawn in the mono face: Rajdhani drew its `~` as a dash.

Checked by rendering the component against the app's stylesheet at 1400 × 900
and 1100 × 700 for each mode. The running app was in use, so it was not
relaunched for this.

### v2.0.5: END MISSION asks, and says what comes next

END MISSION ended the mission on the click and said nothing more. The survey
reached INTEL ARCHIVE, where reports are made, only if the operator found
ARCHIVE in the top bar. A LAN audit was saved from another page as another
archive, and the only way to put both in one PDF was MULTI in INTEL ARCHIVE,
which nothing named. Ending by mistake could not be taken back.

- **The END MISSION panel** opens instead. It shows the duration, the route
  length, the access points and the high-risk count. When access points have no
  position (the receiver did not move far enough), it says how many, while
  driving on can still fix that. Its buttons are KEEP SURVEYING (focused),
  END ONLY and END & SAVE. END & SAVE writes the mission's end before the
  archive, so the coverage frozen into the archive has the mission's end.
- **The next-steps panel** opens after END & SAVE, after ARCHIVE, and after
  SAVE INTEL on the LAN audit page. It offers OPEN REPORT and EXPORT PDF. It
  also offers COMBINE for an archive of the other kind saved within 12 hours,
  and says plainly how the two are put together. INTEL ARCHIVE then opens with
  that archive selected, or with the two ticked under MULTI, through
  `reportsIntent` in the UI store, which the page reads once.
- **One archive writer.** The ARCHIVE button's body became
  `archiveCurrentSurvey` (`src/lib/archiveSurvey.ts`), so the button and
  END & SAVE cannot write different archives of one survey.
- **`Dialog` renders into document.body.** The top bar's backdrop filter makes
  it the containing block for fixed children, which would have laid the panel
  out inside a 48-pixel bar.

### v2.0.5: the report's survey map, readable on a survey that did not move

On a stationary survey the report's SURVEY MAP looked broken. Several causes
added up:

- **Every access point stacked on the receiver.** None had a position, and the
  report's map plotted them one by one. The live map had long grouped them into
  a counted circle per spot. That grouping moved to
  `src/lib/map/unresolvedGroups.ts`, and both maps now use it, with the same
  filter as the dots. The note on the map says how many have no position and
  why: either the route was too short to place any of them, or the receiver did
  not move past them.
- **Framed at zoom 18.** With every mark within a few metres, `fitBounds`
  zoomed down to a single street. It now stops at 17.
- **The map started below the window.** The box begins part way down a
  scrolling page, so the controls along its bottom edge were out of sight.
  Choosing SURVEY MAP now scrolls the whole box into view.
- **The position note covered about a third of the map.** It is one line until
  opened. The warnings a screenshot must keep (no position, two positions) stay
  visible either way. It and the basemap notice now stack in one column. Before,
  the basemap notice sat at a fixed offset and its longer messages slid under
  the note.

The route also gained an S and an E, or one marker when it ends where it
began, and arrows pointing the way it went (`src/lib/map/trackDecor.ts`). The
arrows are short line features rather than a symbol layer, because the offline
basemap may carry no sprite or glyphs. `check:map` lists the arrow layer as
report-only.

Headless Edge would not run MapLibre's WebGL rendering here. The DOM parts
(notes, circles, end markers) were checked on screen; the arrow geometry is
checked by the tests only.

### v2.0.5: replaying a survey's route

The report's SURVEY MAP has a REPLAY control. It plays the route from start
to end at 1×, 10× or 60×, with a scrubber, the clock, and how many access
points had been heard by then.

- **The times are the mission's own.** The archive keeps only the path's
  coordinates. The times come from `gps_logs`, and each access point's first
  `scan_logs` row says when it appears. An archive whose mission rows are gone
  (purged, or imported) plays point by point, one point a second at 1×, with
  every access point shown, and the bar says so. A replay must not suggest an
  order of discovery it does not have.
- **A GPS dropout is not crossed.** Past the coverage code's 30-second
  threshold the receiver holds at its last fix, the trail breaks there, and the
  bar says GPS DROPOUT.
- **Positions are the final estimates.** What the estimator thought at each
  moment was not kept, and the bar says this too.
- **How it draws.** `src/lib/report/replay.ts` works out the frames, and
  `ReplayPanel` runs the clock. `ReportMap.applyReplay` draws each frame:
  - the route so far over the full route dimmed;
  - a vehicle marker turned to its heading;
  - an extra BSSID filter on the dot layers, changed only when the number heard
    changes;
  - each unlocated circle counting only its heard members.

  `applyReplay(null)` restores the exported `AP_LAYER_FILTERS` exactly.
- **A bug the tests found.** The loop first used the timestamp that
  `requestAnimationFrame` passes, which is not on `performance.now()`'s clock
  everywhere. Under jsdom the clock never advanced. It now reads
  `performance.now()`.

Not done: exporting the replay as a video file.

### v2.0.5: LAN AUDIT says only what the sweep established

A review of the LAN AUDIT page found five places where the screen said more
than the sweep knew.

- **A randomised MAC was drawn as Android.** The engine labels such a host
  "Mobile Phone (Random MAC)", and the icon table sent that to Android, so an
  iPhone with private addressing showed the Android robot. It now gets a plain
  phone (`Mobile.svg`). Apple and Android are named only when the sweep found
  the platform itself.
- **The progress line named phases from the percentage.** Under 30% it said
  HOST DISCOVERY, under 85% PORT SCANNING, and above that VULNERABILITY
  ASSESSMENT. The engine's percentage is hosts probed out of hosts planned, and
  each host is discovered, scanned and assessed in one pass. The line now says
  `PROBING HOSTS: n OF m`. Before the first count it says it is reading ARP,
  which is the one stage that really does come first.
- **"Node appears secure."** This was a verdict on 9 ports when the sweep was
  QUICK. The drawer now names the ports the mode probes and says the rest were
  not checked.
- **`XX:XX:XX:XX:XX:XX` for a MAC that was never seen.** That reads as a masked
  address. The drawer now says no ARP entry was found, and why that happens.
- **The empty state offered DEEP "to bypass basic filters".** That is the
  wrong register for an audit tool, and it is not what DEEP does. It now says
  what DEEP does differently: when nothing answers ARP, it probes the whole
  range.

The header also kept SCAN HISTORY and SAVE INTEL from wrapping onto two lines
when there are many subnet chips. The controls now keep their own width, and
the chips wrap in the space left.

### v2.0.5: LAN AUDIT shows what it already had

Three things the LAN audit had in hand and never put on screen.

- **The rule set's findings, in words.** RECON SUMMARY said "1 VULN" and the
  card was tinted, but nothing said what the finding was until the PDF.
  - Each card now names its worst finding and how many others there are.
  - The drawer opens with FINDINGS FROM THE SWEEP: severity, confidence,
    rationale and fix, the same text the report prints.
  - `findingHeadline` drops the "— host (ip)" suffix that the report's
    all-hosts table needs.
- **Devices that left.** The engine's diff has always had two halves, and the
  router stored both, but only NEW TARGET was drawn. A device that left got a
  five-second toast and nothing else. NOT SEEN THIS SWEEP now lists them, within
  the subnet shown and minus any host the sweep found anyway. The line says the
  sweep cannot tell switched off from gone.
- **The passive capture.** Whatever PASSIVE SIGINT heard was lost when the app
  closed.
  - SAVE INTEL now freezes it as `rawData.passiveCapture`: the rows, when the
    capture started, the adapter, and how many rows were dropped. It is never
    merged into `hosts`, where a passive row would read "probed, nothing open".
  - A capture with no sweep behind it can be saved on its own, named PASSIVE
    CAPTURE.
  - The PDF prints it after the probed hosts as HEARD PASSIVELY, NOT PROBED,
    with no severity. A station the sweep also probed is counted rather than
    repeated.

While there, a quiet truncation was found. The passive list kept 50 rows and
dropped the oldest without a word, under a note that called the list complete.
It now keeps 4,096, counts any row dropped beyond that, and says so on screen
and in the report.

### v2.0.5: LAN AUDIT triage

- **Worst first.** Cards were sorted by address, so a CRITICAL host at `.200`
  sat below a hundred quiet ones. They now sort by worst severity, then score,
  then address. SORT switches to address order.
- **Severity filters.** WINDOWS and LINUX/UNIX matched a substring of an OS
  guess. The chips are now ALL, CRITICAL, HIGH, MEDIUM, LOW (which includes
  INFO) and NONE, each with its count. An empty chip stays visible, dimmed,
  because "0 CRITICAL" is itself a result. The OS can still be searched.
- **Checks in view.** The drawer's checks were folded shut at its foot under
  INSPECTION & ACTIONS. They are now a CHECKS section in the body, just under
  the findings. EXPORT NODE REPORT is the footer.
- **Esc.** Esc now closes the host and history drawers (`useEscapeToClose`).
  If a dialog is open over a drawer, the drawer leaves Esc to the dialog, so one
  press closes one layer.
- **Comparing two sweeps.** COMPARE on two sessions in SCAN HISTORY lists new
  hosts, hosts gone, and ports opened and closed, oldest to newest
  (`src/lib/sweepCompare.ts`). It compares only what both sweeps could have
  seen:
  - When the modes differ, only the ports both probe are compared. A DEEP
    sweep's 3306 missing from a QUICK sweep is a question the second sweep
    never asked.
  - Different targets and an incomplete sweep are flagged.
  - `intrusion_ports` keeps no protocol, so TCP and UDP on the same number
    count as one port.

### v2.0.5: LAN AUDIT polish

- **The segmentation check's start button sits in the RECON SUMMARY row.** It
  was a full-width bar holding one button, about 50 px of the host list's
  height before the check had run. The panel takes that space once it has a
  result.
- **Port badges say their severity in words** (`CRIT`, `HIGH`, `MED`, `LOW`)
  as well as in colour. Amber and red are one colour to a red-green colour-blind
  reader.

All four LAN AUDIT changes were checked on screen in headless Edge, with the
real page and made-up hosts. That covered the header beside five subnet chips,
the cards, the drawer with and without findings, and the progress line during a
sweep.

### v2.0.5: one archive per sweep, named for what it is

- **SAVE INTEL wrote a copy on every press.** It went back to reading SAVE
  INTEL after a second and a half, so nothing on the page said the sweep was
  already in INTEL ARCHIVE, and a merge of two copies counted every host
  twice. The survey's ARCHIVE has refused that for a while. SAVE INTEL now
  compares what it would write with the archives already there (as JSON,
  which is how `raw_data` is stored). If one matches, it writes nothing and
  opens the panel as ALREADY IN INTEL ARCHIVE.
  - The button reads `SAVED 19:42` for as long as that archive exists and
    nothing it holds has changed on the page. That covers hosts, the
    inspection results and the passive capture.
  - A passive capture that is still running changes every few seconds, so it
    is never "already" saved. That is true, not a fault.
- **A survey archive is named by its mission:** `WARDESK-2026-12-10 18:05`,
  the name and the time it started.
  - It was `FIELD SCAN 7:31:03 PM`, the time of the save in the machine's
    locale, which matched nothing on screen.
  - The start time stays in the name because the mission name is one per day.
  - The mission store keeps the name past `stopMission`, as it already kept
    the id, because END & SAVE ends the mission before it archives.
  - Older archives keep their old names.
- **The next-steps panel.**
  - The archives it offers to combine with are one group under one heading.
    Each row is named, with the time it was saved, how far apart the two
    saves were, and its size. They were cards that all read COMBINE WITH
    WI-FI SURVEY.
  - Every step has an arrow, so it reads as a button. The step most likely
    wanted is picked out: the closest archive to combine with, or else OPEN
    REPORT.
  - How MULTI works is said once, inside the group. The footnote that
    repeated it appears only when nothing can be combined.
  - OPEN REPORT no longer promises a LAN audit a map or KML and GeoJSON.
    INTEL ARCHIVE disables both exports for it, and the KML export is a KMZ.

The panel was checked on screen in headless Edge in both states: with two
archives to combine with, and with none. The SAVED label on the button was
checked only in tests.

### v2.0.6: a survey that outlives a reload key and the idle timer

A field test of v2.0.5 lost a survey five minutes in: the laptop lid closed,
Windows went into Modern Standby at 10:22:13 and came out at 10:26:06, and
three seconds later the page reloaded. The reload replaced the engine, and the
next database open ended the mission as INTERRUPTED. The 61 access points it had
heard were still in MISSION ARCHIVE, but the map was empty.

The reload came from Vite's client, which reloads the page when its socket comes
back, so the installed app would not have done that part. But F5 and Ctrl+R
reload the installed app too, and one key pressed by mistake had the same result.

- **Reload keys are refused while work is running:** a survey (paused or not), a
  LAN sweep or a passive capture. The toast names what is running and says a
  reload would end it. Anything else that tries to reload, Vite's client
  included, gets the `beforeunload` prompt and can be cancelled. Neither stops
  anything. The `beforeunload` handler removed earlier stopped the engine; this
  one only asks.
- **The computer is kept awake while the app is collecting**
  (`src-tauri/src/keep_awake.rs`). This uses a power request, not
  SetThreadExecutionState, which belongs to the calling thread, while a Tauri
  command runs on whatever thread is free. It asks for the display as well as
  the system, because on Modern Standby the display turning off is what starts
  standby. `powercfg /requests` lists it as "LOCKON EWAC: Wi-Fi survey running".
  A paused survey does not hold it.
- **Closing the lid still sleeps the computer.** That is the power plan's
  setting, and the app has no say in it.

The guard's logic has component tests, and the Rust compiles. Whether WebView2
honours the refused key and shows the prompt, and whether Windows grants the
power request, is not something tests can show. It is to be checked in the
running app.

The same field test ran on an engine sidecar built three days earlier
(`2.0.0 · v1.0.0-34-g26a6528-dirty`), which its report recorded. `tauri dev`
does not rebuild the sidecar. Rebuilt from v2.0.5.

### v2.0.6: GPR removed, and the engine with it shrinks to a quarter

The question was whether rewriting the engine in Rust would make it faster.
Measured first:

- The engine is ready about a second after it starts.
- A Wi-Fi scan cycle is about three seconds, which is how long Windows and the
  adapter take to sweep the channels.
- A LAN sweep is socket timeouts and replies.
- GPS sends one fix a second.

None of that is the language. What the measurement did turn up was size: of the
engine's 151 MB, 104 MB was scipy, numpy and scikit-learn, and the only code
that imported them was the GPR module behind DEEP GPR ANALYSIS.

That button no longer did anything anyone could use. GPR's peak lies on the
driven path by construction, so it had already stopped being saved over the
position estimate, and its result was a toast saying the estimates were
unchanged. Removed:

- the button, the GPR module and the listeners for its two events;
- the `run_gpr` command, which is now answered as an unknown command;
- the reader of raw sightings that only the button used;
- scikit-learn, numpy and scipy, and joblib, threadpoolctl, narwhals and
  cloudpickle, which came in with them, from the requirements, the lock, the
  PyInstaller spec, the build stamp and THIRD-PARTY-NOTICES.

Measured on the build from a fresh venv installed from the new lock:

| | v2.0.5 | after |
|---|---|---|
| Engine onedir | 151 MB, 681 files | 36 MB, 148 files |
| Ready after start (warm) | 0.9–1.3 s | 0.8–1.0 s |
| Working set when idle | ~101 MB | ~97 MB |

Start-up and memory barely moved, because the three were only imported when GPR
ran. The gain is the download and the disk. The installer's own size will be
known when the release workflow builds it. The libraries were about 37 MB
compressed, out of 82 MB.

Archives saved by earlier versions can still hold a position labelled GPR. As
before, it is recomputed from the sightings when the mission is opened, and the
label still reads in the report.

### v2.0.7: Choosing what a sweep covers

A LAN sweep covered every adapter's subnet without asking. The page sent
`start_intrusion` with no subnet list, and the engine swept everything
`ipconfig` reported. On the development laptop that was the Wi-Fi network plus
VMware's VMnet1 and VMnet8 and two Hyper-V vEthernet networks (WSL and the
Default Switch). The seven real sweeps in the database show it: every one of
them lists this laptop's own address on each of those four adapters (two
192.168.x.1 for VMware, two 172.x.x.1 for Hyper-V), and 43 host rows read
"Virtual Machine". In an audit, that puts the auditor's machine and VMs in the
client's report.

- **The engine lists, the operator ticks.** `list_sweep_targets` answers with
  each subnet, the adapter it is on as `ipconfig /all` names it, whether it
  carries the default route, and whether the adapter is virtual. The Sweep
  Configurator shows the list under NETWORKS TO SWEEP. The network in use is
  ticked. Other adapters are offered unticked, and a virtual one is marked
  VIRTUAL and says it is this machine's own network. The page now always sends
  the ticked list, and the first is swept as primary.
- **Virtual is read by shape, in any language.** An adapter is virtual when its
  MAC has a hypervisor's or a TAP driver's prefix, or when its heading or
  description names VMware, Hyper-V, vEthernet, WSL, TAP/TUN, a VPN, a tunnel,
  Docker, Tailscale or ZeroTier. The description is the line before the MAC,
  because Windows prints them in that order in every language. Only the heading
  and the description are searched, so a DNS suffix such as vpn.example.com
  does not make the office network virtual.
- **A range can be typed in**, at most a /22 (1,024 addresses), as one sweep
  covers. A range holding none of this machine's addresses, such as a server
  VLAN behind a router, used to be pre-filtered against this machine's ARP
  table, which can never hold it: QUICK probed .1 and .254 and the range was
  reported as swept. Now every address in it is probed directly, in every mode,
  and the scope says so. There is still no ping or ARP discovery past a router,
  so a host with none of the probed ports open does not appear.
- A History RE-SCAN ticks the one subnet it was asked for, offered as a typed
  range when it is not one of this machine's now.
- **AUTO DETECT** reads this machine's networks again and ticks the one in use.
  When the engine does not answer within 8 s the picker says so; an engine
  built before `list_sweep_targets` ignored it, and the picker read "Reading
  this machine's networks…" for as long as it was open.
- **The computer running the sweep is THIS MACHINE.** A real sweep of a phone
  hotspot found two hosts: the phone, and the laptop running the sweep, whose
  135, 139 and 445 were reported as findings about the network. The engine now
  marks a host whose address is one of this machine's own (`isSelf`); it is
  listed with its ports, labelled THIS MACHINE, and `assessHost` raises nothing
  for it, so it is in no count, archive figure or report finding.

Checked against this laptop's own `ipconfig /all`: the Wi-Fi network came
first and ticked, and VMnet1, VMnet8 and both vEthernet networks were marked
virtual. A sweep of a phone hotspot from the development build, its range
typed in because that build's engine predated `list_sweep_targets`, swept that
range alone and found no virtual-adapter address, where every earlier sweep of
that network had four. The list itself has been seen only in jsdom.
### v2.0.7: an access point with no encryption reading was not saved

A 23-minute survey on 2026-12-11 archived 2,501 access points, but its mission
held only 2,479. The other 22 were all from one vendor, all hidden networks.
Their WLAN API rows carried no security reading, so the engine sent
`encryption: null`. `access_points.encryption` is `NOT NULL` (migration 001),
the insert failed, and `logAccessPoint` stopped there: no mission row and no
signal reading. They were on the map and in the archive, and nowhere in the
database. The error went to the console.

`logAccessPoint` now writes `UNKNOWN`, the column's own default, when no
encryption is reported, and `UNKNOWN` never replaces a reading an earlier
sighting had. The mission row keeps NULL, which already meant "not reported".
The new test failed with the same `NOT NULL constraint failed` before the fix.

### v2.0.7: Engine findings that claimed more than the evidence

Five places where the engine produced a finding its evidence did not support.
Each was reproduced before it was fixed, and each fix errs toward missing, the
direction `coverage_note` already declares.

- **A version that names only a line.** `Samba 4.6`, `MySQL 5.5` and
  `Elasticsearch 1.4` matched CVEs fixed inside those lines (in 4.6.4, 5.5.24
  and 1.4.3), and a snapshot range fixed in 2.4.52 matched `Apache/2.4`. The
  comparison padded the version with zeros, so a line read as its oldest
  release. `lookup_cves` now skips an entry when the version is too coarse to
  say which side of its `fixed_in` or `affected_from` it falls. OpenSSH,
  Dropbear, IIS and Jenkins name full releases in two parts, so for them a
  two-part version is still exact.
- **Client-side OpenSSH advisories.** NVD files sshd and the ssh, scp and
  ssh-agent clients under one product, so a client flaw matched an sshd banner
  on the version alone. The seed's CVE-2023-38408 (ssh-agent PKCS#11) was HIGH
  against every host reporting 9.1. It is gone from the seed, and descriptions
  that name the client binaries are skipped. The local snapshot had 12 such
  CVEs.
- **Windows-only advisories.** These are skipped unless the banner shows a
  Windows build. That covers the seed's Tomcat CVE-2019-0232, snapshot entries
  whose NVD configuration requires `cpe:2.3:o:microsoft:windows` (the feed now
  records this as `platform: windows`), and descriptions that say "on Windows".
  The local snapshot had 149 such entries.
- **EternalBlue on a host with SMBv1 off.** The inference rested on the Windows
  version alone. When that version is Windows 7 / Server 2008 R2 or older, a
  DEEP sweep now asks the host whether it accepts SMBv1. A measured refusal
  drops CVE-2017-0144, and an unanswered question changes nothing. BlueKeep is
  an RDP flaw and is not affected.
- **Web exposure on catch-all servers.** The baseline compared a hash of the
  raw body. A catch-all that echoes the path or stamps a request id therefore
  differed on every path, and its body then met a lenient validator. Measured
  results: `url:http://host/.htpasswd` became a CRITICAL password file,
  `{"error": "not found"}` a MEDIUM configuration file, and a body starting
  `404` a HIGH Subversion working copy. Three baselines are now requested
  (plain, dot-file, nested) and compared after the echoed path, hex ids and
  numbers are flattened. The validators are strict as well: an htpasswd line
  needs a real hash format, `entries` needs its layout, an `.env` must be mostly
  assignments, and an API error envelope is not configuration.

Distribution backports were already handled: a banner naming a distribution
marks each match `inferred` and `possibly_backported`, with a basis, and the
rule set reports it at SUSPECTED.

### v2.0.7: Rule set 7: counts a reviewer can defend

The headline CRITICAL + HIGH figure was the number a reviewer would strike out
first. It counted every CRITICAL and HIGH row, so:

- **A guess weighed as much as a demonstration.** An EternalBlue inferred from a
  Windows version (SUSPECTED by design) sat in the headline beside an anonymous
  FTP login that was accepted. SUSPECTED CRITICAL and HIGH findings are now held
  out and counted apart as `toVerify`, printed under the figure as needing
  verification. The severity tables still list every finding.
- **One old web server was thirty-five findings.** Each CVE matched from a
  banner was its own row. They are one finding per port and kind of evidence
  (banner match, distribution build, OS-era inference), at the worst CVE's
  severity, naming every CVE worst first with the banner it was matched from.
  The fingerprint is `service_cve|<port>`; the retest's port check reads both
  forms (`sweepCovers` since v2.0.18).
- **One guest SSID on twelve radios was twelve issues.** The headline counts an
  encryption or WPS issue once per network name (`Finding.network`, not
  stored), and OPEN NETWORKS on the dashboard counts networks too. A hidden
  network has no name to group by and a rogue AP is about the radio, so both
  stay per radio.
- **Port-only rules claimed what nobody tested.** Redis, MongoDB, Elasticsearch
  and VNC were HIGH on "often ships without a password". They are MEDIUM and
  say the password was not tested; when a check does demonstrate it on the same
  port (`redis_no_auth`, `telnet_cleartext`, `mysql_exposed`), `dedupeFindings`
  drops the port-only row instead of counting one exposure twice.

`critical_nodes` in the archive index counts a host only on a CRITICAL the
headline counts. The CVE data a report states is the one recorded in the
archive when the sweep was saved (`rawData.cveData`), not the one in force at
export, so updating the data between a sweep and its report no longer redates
every CVE in it. The history view remembers the machine that ran a sweep
(`intrusion_hosts.is_self`, migration 023; NULL for rows saved before).

The engine side of the same review (#35) stops line-only versions matching
patch-level ranges, drops client-side and Windows-only advisories that a server
banner cannot show, drops EternalBlue when the host refuses SMBv1, and rejects
web-exposure hits from servers that answer every path. A distribution banner
was already SUSPECTED there (`possibly_backported`); it now gets its own
finding with the distribution's reason instead of the OS-inference wording.

Not verified on a live network yet: the counts come from tests built on the
shapes the engine sends, and the first real sweep after this should be read
against them.

### v2.0.7: no password and no community string is tried

Two checks still logged in to devices the auditor does not own: the opt-in
default credential check (eight factory logins against SSH, FTP and HTTP Basic
auth on DEEP) and the SNMP read every DEEP sweep made with six guessed
community strings. Both show in the target's logs, both can trip a lockout
policy, and both are access rather than observation, the same line v2.0 drew
for brute force. The owner chose to remove them rather than keep them behind a
checkbox.

- **Engine.** `lan_credentials.py` is gone, and with it the
  `check_default_credentials` parameter, the hosts' `default_creds` and
  `snmp_communities`, and the scope payload's credential flag. A
  start message that still carries the flag is accepted and ignored. UDP 161
  now gets one SNMPv3 discovery request (`SNMPV3_DISCOVERY_PROBE`), which
  carries no community string; an agent that speaks only v1/v2c does not answer
  it, so it is no longer found. That is the price, and the sweep explanation
  says so.
- **Dependencies.** paramiko was used only by the SSH login, so it went, and
  bcrypt, PyNaCl and invoke with it. That settles the Apache-2.0 question the
  notices file had left open for bcrypt and PyNaCl. `cryptography`, which the
  TLS check needs and which only paramiko had pulled in, is now listed directly.
- **Interface.** The CHECK DEFAULT CREDENTIALS box and its plumbing are gone.
  A new archive carries `credentialFree: true` instead of
  `defaultCredentialCheck`, and the method appendix says those sweeps tried no
  password and no community string.
- **Older archives still read as they were.** The rule set keeps its
  `default_creds` and `snmp_communities` rules, the host drawer, archive table,
  CSV and per-report detail still show what an older sweep found accepted, and
  the appendix names a pre-v2.0.7 DEEP sweep's community strings and login
  check exactly as before. Removing those would make a report from an older
  archive silently drop a finding it had made, so the rule set version is not
  bumped: no rule changed what it says.
- **Left as they were**: the anonymous FTP login in the service inspection, and
  the SMB null session in the share enumeration. Neither guesses a password, and
  the appendix states each where it ran.

### v2.0.7: RF accuracy: what the review of real survey data found (engine)

Read against the owner's own data (seven missions, 4,398 access points, 85,595
readings) and the engine code. Channel and frequency agreed on every reading,
RSSI is the driver's dBm and the 6 GHz plan is right. These were not:

- **Good GPS fixes thrown away while driving.** The GPS loop and the Wi-Fi loop
  both validate the latest fix, the Wi-Fi loop up to a second later. Judged
  again, an accepted fix moved the reference's time to "now" and left its
  position behind, so the next fix was divided by a fraction of the interval
  it was driven in: at 50 km/h a fix one second on, checked 0.2 s after the
  repeat, implied 250 km/h and was rejected. Roughly one cycle in seven at
  50 km/h, two in five at 100 km/h, each a lost fix and a false GPS error. A
  fix is now judged once, keyed by its timestamp.
- **Evil twins that were a mesh.** One house's TP-Link mesh came out as two
  LIKELY evil twins and four SUSPECTED: the vendor database names TP-Link two
  ways, a mesh node's locally administered BSSID counted both as randomised and
  as a different vendor, and mesh nodes share a channel by design. Vendors are
  compared by company, an unknown maker is never a mismatch, a shared channel
  counts only beside a real vendor difference, the randomised-MAC weight is 10,
  and without an encryption anomaly nothing goes above SUSPECTED, because a
  router with another maker's extender looks in its beacons exactly like a
  clone. Rogue methodology version 4. On the same data the stored 23 SUSPECTED
  and 3 LIKELY become 3 SUSPECTED, pooling whole missions.
- **Security understated.** WPA/WPA2 mixed mode (both the RSN and WPA elements)
  was "WPA2-Personal" with the RSN cipher only; it is now "WPA/WPA2-Personal"
  with both elements' ciphers, so the TKIP it still accepts is visible.
  802.1X-SHA-256 alone is "WPA3-Enterprise" rather than WPA2. OWE matched no
  family and was stored as unknown; it is now its own family. How these are
  scored is the rule set's business (rule set 8, frontend).
- **WPS never measured.** The WPS check needed a monitor-mode capture, which
  almost no Windows adapter can do: in the data, not one of 4,398 access points
  had a WPS reading. Windows already returns every access point's beacon
  elements with each scan, and the Simple Configuration element is among them,
  so WPS is now read on every scan: on, locked and version when the element is
  there, measured off when the elements were read without it, not measured when
  none were read.
- **An unplugged adapter replaced without a word.** With the selected adapter's
  GUID no longer listed, the WLAN API read every other adapter, and the built-in
  card's readings carried on as the dongle's. It is now a recoverable scan error
  and nothing is published until the adapter is back. An adapter chosen in
  Settings that is missing when the survey starts is said, with the one used.
- **Smaller.** GPS sentences from any constellation's talker ($GB, $BD, $GL,
  $GA, $GI, $GQ) are read; GGA quality 6-8 (dead reckoning, manual, simulated)
  is not a position; a BSSID Windows lists twice keeps the entry heard last.

Left as they are: the PyWiFi fallback, used only when the WLAN API is
unavailable, has no receive time and still republishes cached readings; first
and last seen use the cycle's clock rather than the receive time.

### v2.0.7: RF accuracy: what the review of real survey data found (frontend)

A review of seven real missions, read from a copy of the database, and of
simulations against known ground truth, found the survey's own numbers
claiming more than they could support in six places. This is the interface
half; the engine half (cipher and key management per beacon, WPS from the
beacon elements, OWE) is logged with the engine.

- **Rule set 8.** The encryption rule read the family alone, so a WPA2 network
  still accepting TKIP, 548 of them in one survey, raised nothing.
  `encryptionRuleKey` now reads the family, `auth_type` and `cipher` together:
  WPA2 still accepting TKIP or WPA1 is `WPA2TKIP` (55, MEDIUM), WPA2 with TKIP
  alone is scored as WPA (72), WPA3 transition mode is `WPA3TRANSITION` (10,
  no finding) and Enhanced Open is `OWE` (30, LOW). Without those two fields,
  as in every older archive, the key is the family and nothing moves, so
  fingerprints stay stable. The badges and the drawer use the same key.
  `METHODOLOGY_VERSION` 7 to 8.
- **WPS from the beacon.** A row the engine marks `wps_measured` is a WPS
  measurement, timed by its `heard_at`; the store and `logAccessPoint` take
  the freshest one, and a row without the flag never erases or invents one. The
  SCAN WPS button, which needed a monitor-mode adapter almost nobody has, is
  gone. A retest now counts a WPS finding on a radio whose beacon was read again
  as re-checked, so WPS switched off reads NO LONGER SEEN rather than NOT
  RE-CHECKED.
- **A parked receiver's radius.** The best-of-n peak correction counted stored
  points, and a receiver whose GPS repeats one coordinate stores one point for
  hundreds of readings: its 95% radius covered the transmitter in 36% of runs at
  40 readings and in none at 400. A merged cell now keeps a `count`, and the
  correction uses `readingCount`. Simulated coverage is now 100% at a 159 to
  185 m radius.
- **Mirror candidates 0 m away.** An access point on the line of travel
  reflects onto itself, and the grid, which lacked the separation guard
  multilateration had, recorded it as a second candidate: 91 rows of one
  archive said "two candidates, 0 m apart". The grid now applies
  `MIRROR_MIN_SEPARATION_M` as well.
- **Opening a long mission froze the window.** The replay folded every reading
  in through `mergeObservation`, re-running `selectDiverse` per new cell once
  the cap was reached: 16.6 s for 200 access points heard from 500 places each.
  `historyFromReadings` groups the readings and thins once per access point,
  yielding by time: 0.5 s, broken up. The live store kept 60 points per access
  point and a replay 100, so the same mission archived live and from its
  replay printed different positions; both use `HISTORY_CAP` now.
- **Stale positions in an archive.** The live estimate runs on a time budget,
  and with many access points in range the budget starved the same ones: 229 of
  789 more than ten sightings behind in a simulation. `settleEstimates`
  re-estimates every access point whose estimate is behind its readings before
  `archiveCurrentSurvey` reads the store. The throttle also counted points, so a
  parked receiver adding readings without points was never re-estimated; it
  counts readings now.
- **STATIONARY never showed after a drive.** The route grows only on movement,
  so a car parked after driving still had the drive as its last sixty points
  and read as shaped. `missionStore.lastMovedAt` records when the route last
  grew, and 20 s (`STATIONARY_AFTER_MS`) without growth is stationary.

**Left as it is**: with a path-loss exponent well off the model's (2.8 against
2.5), the grid still offers a real but wrong mirror candidate in about a third
of straight passes. It errs toward saying "could be either side", which is
the safe direction.

### v2.0.7: The monitor-mode WPS scan is gone

The engine still answered `scan_wps` and `stop_wps` after the SCAN WPS button
left the interface in #39, so the monitor-mode sniff behind them
(WPSDetector in scanner/wps_detect.py) had no caller. WPS is read from the
Simple Configuration element in each access point's beacon elements on every
survey scan (`wlan_api.wps_from_ies`), through the ordinary Wi-Fi interface,
which needs neither Npcap nor monitor mode. The old scan needed both, and on
the built-in adapters most operators carry it came back inconclusive.

Keeping it cost more than dead code. The capability probe still listed a
`wps_scan` feature and asked the adapter's driver for monitor mode, so on a
built-in card Settings showed WPS SCAN BLOCKED, "driver supports managed mode
only" — while every scan was measuring WPS from the beacon. The method
appendix had grown a filter to keep that row out of the report.

Removed end to end: the two commands (now answered as unknown, like any other),
WPSDetector and its Scapy sniff, the driver query (`check_monitor_mode`,
`query_operation_modes`, Npcap's WlanHelper) that existed only for it, the
`wps_scan` feature and the `monitor_mode` block of the capability report, the
MONITOR MODE tile in Settings and its row in the method appendix, and the
frontend's wps_scan_complete and wps_error listeners with the store action and
database writer they fed. The beacon parser (`_parse_wps_ie`) moved into
`wlan_api.py`. Npcap is now needed for passive LAN discovery and VLAN detection
only, and without its raw 802.11 option; no feature needs a monitor-mode
adapter.

What did not change: archives keep their `wps_scanned_at`, and a measurement an
old `scan_wps` run made is read exactly as before. It was a real reading of a
real beacon.

### v2.0.8: WPS by version, and a stop the log can explain

A 64-minute drive with a v2.0.7 build, WPS read from every beacon, found 118
access points advertising WPS: 115 not locked (111 WPS 2.0, 4 WPS 1.0) and 3
locked. Every unlocked one was HIGH (75) under a rationale saying WPS was
"enabled without lockout" and the PIN "effectively recoverable", and they were
115 of the report's 163 CRITICAL and HIGH findings. One rule made up most of
the headline, and it claimed more than the beacon shows:

- AP Setup Locked says whether the access point is locked at the moment it was
  heard. Not being locked is not evidence that it has no lockout.
- Wi-Fi Simple Configuration 2.0 makes a PIN brute-force lockout mandatory.
  WPS 1.0 does not.
- The beacon does not show whether the PIN method is enabled, or only the push
  button.

**Rule set 9.** `assessAccessPoint` scores WPS by the advertised version
(`wpsVersion2OrLater`). WPS 2.0 or later and not locked is MEDIUM (55),
CONFIRMED because the advertisement is what was observed; the rationale says
the access point was not locked when heard, that 2.0 requires a lockout but
firmware varies and some chipsets are open to offline PIN recovery (Pixie
Dust), and that the PIN method cannot be seen from the beacon. WPS 1.0, or no
readable version (an archive from before the parser read the WFA Version2
subelement), stays HIGH (75), reworded to what the beacon supports: 1.0 has no
mandated lockout, so a PIN brute force is likely to succeed unless the vendor
added one. Locked stays LOW (35). The title names the version, the remediation
is unchanged, and the fingerprint is still the access point plus `wps`, so a
retest matches and shows the severity change instead of a new finding. On that
drive the 163 CRITICAL and HIGH findings would be 52. `toApInput` and the archive's HIGH
RISK query carry the version, so the live map, the archive tile and the report
agree. The WPS table, the key findings line and the archive badge (UNLOCKED,
where it said OPEN PIN) were reworded to match. `METHODOLOGY_VERSION` 8 to 9.

**The engine log explains a stop.** On the same drive, GPS and Wi-Fi recording
ended at the same second, 36 minutes before END MISSION, and nothing recorded
why. Either the operator pressed PAUSE or Ctrl+S (`stop_scan`), or the Wi-Fi
loop caught an exception and sent a scan error and an aborted stop; neither
wrote to the engine log. Now the log has an INFO line when a survey starts
(mission, hardware or simulator, interface, interval) and when `stop_scan` is
handled (mission, access points heard), the full traceback when the Wi-Fi or
GPS loop dies, and a WARNING for each scan error the survey reports (an
adapter missing or replaced, a radio returning no results), once per
transition as the event already is. No network name or address is logged. Which
of the two stopped that drive cannot be recovered now; the next one will say.

### v2.0.8: The survey map: focus on one access point

The owner's screenshots of a real 510-AP survey showed why the maps were hard
to read. Five different things were circles: the access point dots, 74 hollow
amber mirror candidates each on a dashed line, the counted circles for radios
heard from one spot and never located, the uncertainty rings, and the S and E
at the ends of the route. The chevrons showing which way the route went were
2.5 px white lines at 0.95 opacity and read as long white Y shapes, as loud as
the data. And selecting an access point did nothing to pick it out.

This is the first of three steps the owner approved; the second gives the
marks different shapes and four severity colours, the third a page of the
criteria. Here, selecting an access point focuses both maps on it:

- every other dot fades to `FOCUS_FADE` (15%) and the selected one is ringed in
  white and drawn four pixels larger at every zoom. It is paint only
  (`applyApFocus`, built by `apDotPaint` in `src/lib/map/surveyLayers.ts`): the
  access point source, which holds up to ten thousand features, is not rebuilt
  when focus changes. The unfocused paint has one definition, which the layers
  are created with and which leaving focus sets back, so "back to normal"
  cannot drift from "normal";
- only its uncertainty ring is drawn, and only its own second candidate and
  link. Unfocused, no mirror candidate is drawn at all; the report's POSITIONS
  note still counts them, and now says that selecting one shows its
  alternative. The live map's key says the same of its candidate row;
- the places it was heard from are small white points, larger where the signal
  was stronger, in the shared `ap-focus-readings` layer under the dots. The
  live map takes them from the sightings the store keeps for its estimate
  (`observationsOf`). The report's map reads them from `scan_logs` for that
  archive's mission and BSSID when focus starts (`getApReadings`), one point
  per spot at its strongest reading. An archive whose mission is not in this
  computer's database, because it was imported or has since been deleted,
  keeps the estimates and not the readings: the map draws nothing extra and
  the focus chip says the readings are not stored in this archive;
- a counted circle for unlocated radios fades too, unless the selected one is
  among its members, in which case it is outlined (and, spread out on the live
  map, the selected radio's own dot is);
- a chip on the map names what is focused, with an X. Esc, the X, a click on
  empty map, or on the live map closing the drawer all leave focus, and every
  paint value, filter and layout property goes back to its unfocused value.

On the report's map a click on a dot focuses it as a click on its table row
always has. On the live map a click on a dot now selects it, opening the drawer
as a row in the scan feed does; the selection is the focus. A map-wide click
handler cannot tell a click on a mark from one on nothing, so each layer's
click handler records the event first and the map-wide one leaves focus only
for an event no mark claimed.

The replay owns the dot layers' filters (which access points had been heard by
a given moment) and focus never touches them, being paint. The mirror layers
and the unlocated circles are narrowed by both, so one function each combines
the two, and entering or leaving focus mid-replay leaves the replay's state
exactly as it was rather than restoring the full set. The heatmap switch
rebuilds the map, and focus is applied again to the rebuilt one.

The UNCERTAINTY RING control's OFF still means off while focused. The live map
still leaves out radii wider than `RING_LIMIT_M`, so a focused access point
with a wider radius has no ring there; the popup states it.

The route's chevrons are now half the length (30 m an arm at most, a 120th of
the route), 1.5 px and 0.5 opacity, so they read as a footnote to the line. The
PDF's own static figure (`src/lib/report/surveyMap.ts`) is unchanged.

### v2.0.8: The survey map: shape for the problem, colour for the severity

The second of the three steps. Every access point on both maps was a circle in
one of two colours: red (`#ef4444`) where the rule set's worst finding was HIGH
or above, green (`#10b981`) otherwise. The report beside the map grades findings
in four levels, so a MEDIUM rogue suspicion and a network with nothing raised
were the same green dot; red against green is the pair a red-green colour-blind
reader cannot tell apart; and with every mark on the map a circle, nothing but
colour separated an access point from its second candidate or from a counted
group.

A mark now carries two things, each on its own channel:

| Shape | Kind of the worst finding |
|---|---|
| ◆ diamond | a possible rogue or evil twin: verdict SUSPECTED, LIKELY or CONFIRMED, or the bare `is_evil_twin` flag (which `toApInput` reads as SUSPECTED) |
| ▲ triangle | an open network (the encryption finding whose rule key is OPEN) |
| ■ square | WPS enabled, locked or not |
| ● circle | anything else, WEP, WPA1/TKIP, OWE and an unrecognised mode included, or no finding |

| Colour | Severity of the worst finding |
|---|---|
| `#ef4444` | CRITICAL |
| `#f97316` | HIGH |
| `#eab308` | MEDIUM |
| `#22c55e` | LOW |
| `#94a3b8` | none raised (or INFO only). Not the INFO badge's blue: nothing to act on is not a level, and grey is not a clearance |

The colours are the badges' (`SEVERITY_HEX` in `src/lib/severityStyle.ts`, held
to `--color-risk-*` in `index.css` by a test), so a CRITICAL mark is the red of
a CRITICAL badge. When two findings share the worst severity, the shape goes to
the rogue, then the open network, then WPS; the tie is decided by severity, not
by a score the reader cannot see beside the colour. A WPA1 network with WPS
unlocked is a square while the rule set scores the two alike (both HIGH today)
and would become a circle if WPS ever scored lower than WPA1.
The tests read the severities from the rule set rather than writing them down,
so they hold across rule set changes.

Both tables and the rule live in one place, `src/lib/apMarks.ts`: `AP_SHAPES`
(in order of precedence), `AP_MARK_COLOURS`, `markOfFindings`, and `apMark`,
which runs `assessAccessPoint(toApInput(...))` once. It is called once per
access point when a map builds its features (the live map per batch, the
report map per archive or filter change) and the result travels as the
feature properties `severity` and `shape`. `isHighRisk` is derived from the same
call, so the RISK filter and the colour are one answer. The PDF figure uses
`markBySubject` over the report's own findings, beside `worstFor`, so it draws a
radio with the findings the document prints for it. The criteria page in the
third step reads the same two tables.

How it is drawn. A circle layer draws circles only, so the two dot layers are
symbol layers now, still `aps-low-risk` and `aps-high-risk` with the same
`isHighRisk` filters: the replay's narrowing (`AP_LAYER_FILTERS`), the click and
hover handlers, the MAP FILTER buttons and `check:map` all key on those ids, and
the split still does work (HIGH and CRITICAL are larger and on top). Each shape
is one signed distance field registered with `addImage(..., { sdf: true })` and
tinted by `icon-color`, so twenty shape-and-colour combinations are four images
(eight with the hollow ones). The fields are computed into a `Uint8Array` from a
closed-form distance per shape (`src/lib/map/markIcons.ts`), not drawn on a
canvas, because jsdom has none. `addApLayers` registers them, so whatever re-adds
the layers after a basemap switch, the offline fallback or the heatmap rebuild
re-adds the images too, and a `styleimagemissing` listener puts back any
`ap-mark-*` image a style comes back without. `icon-size` follows the zoom with
the circles' old radii divided by the image's radius; `icon-allow-overlap` and
`icon-ignore-placement` are on, because a symbol layer otherwise hides marks
that collide, which on this map would hide the dense places. `symbol-sort-key`
puts worse marks on top. The dark edge is the image's halo, with no blur.

Focus changed in one respect. The focused mark used to be drawn four pixels
larger; a mark's size is now `icon-size`, a layout property, and changing a
layout property re-lays out every symbol in the layer, which is the cost focus
was written to avoid. Focus stays paint only: every other mark fades to
`FOCUS_FADE` through `icon-opacity`, and the focused one gets a 2.5 px white
halo. The colour does not change under focus. The heatmap still shrinks the
marks (a fixed `icon-size`) and drops their edge, and the replay's filters are
untouched.

3D terrain hid every symbol layer in the style, to stop MapLibre dropping basemap
labels in 3D. That would have hidden every access point, so `addTerrain` now
skips layers on this application's own sources; the marks draw images, not
glyphs, so the reason for hiding labels does not reach them.

The second candidate of the focused access point is its own mark, hollow: the
same shape in the same colour, on the same dashed amber line. `uncertaintyFeatures`
takes a `markOf` option, and both maps pass the marks they already computed, so
the overlay module does not ask the rule set. A hollow triangle 80 m from a
filled one reads as that radio's other place, where a hollow amber circle beside
a red one read as something else.

Unlocated groups stay dashed circles, because a group stands for several radios
and takes none of their shapes, but are coloured by the worst severity among
their members (`GROUP_SEVERITY_CLASSES`); spread out, each member's dot is
coloured by its own. Before, any high-risk member made the whole circle
CRITICAL red.

The PDF figure is a MapLibre capture, so it draws the same symbol layer from
the same images, in the print palette (`SEVERITY_RGB`, with no finding apart
from INFO as before), filled for a measured estimate and hollow for a mirror
twin or an unresolved position. The marks are 5.5 px instead of the 3.4 px dot:
at that size a triangle and a circle were the same speck on paper. The key under
it keeps its census of the severities present and gains a row with all four
shapes and how many radios each holds, drawn with jsPDF primitives
(`drawPdfMark` in `src/lib/report/pdfMarks.ts`: `triangle`, `lines` for the
diamond, `rect`, `circle`) in one neutral grey, since shape is the channel that
survives a greyscale printer. The caption says what each shape means.

The live map's KEY and the report map's position note (under MORE) show the same
key, `MarkKey`, built from the same tables. The hover popup names the severity
in its own colour on both maps; the live map's popup did not name it at all.

What has not been checked: how the marks read on a real screen and a real print.
Everything above is asserted against what each map was told, against a MapLibre
stub that draws nothing. The size of a triangle next to a circle at street zoom,
whether a hollow mark is legible over satellite imagery, and how the PDF
figure prints in greyscale are for a person to look at.

### v2.0.8: CRITERIA: the rules, read from the code that applies them

The third of the three steps. The owner asked for "a button or a page that
explains the criteria used to classify each AP: what each type is, what it
means, why it was classified that way". The maps now say what kind of problem
an access point has and how bad it is, and nothing on screen said which rule
had decided it. A reader had the PDF's method appendix or the source.

**CRITERIA** opens a panel over the page (a wide `Dialog`, so Esc closes it,
focus goes back, and the report map's own Esc for leaving focus stands aside
while it is open). It sits beside the KEY on the live map and in the report
map's POSITIONS note, which holds that map's key. Its sections, each with an
anchor:

- **Map marks**: `MarkKey` itself, the tie order read from `AP_SHAPES`, filled
  against hollow, and the dashed counted circle;
- **Severity and confidence**: the bands from `SEVERITY_BANDS`, what each
  confidence level claims (`CONFIDENCE_MEANING`), and what the headline counts
  (`HEADLINE_COUNT_RULE`, the sentence the method appendix prints for rule set
  7);
- **Wi-Fi security rules**: how a rule is chosen from the family, key
  management and cipher (`ENCRYPTION_RULE_SELECTION`), then every row of
  `ENCRYPTION_RULES` with its score, level, title, rationale and remediation,
  the ones below `ENCRYPTION_FINDING_MIN_SCORE` marked as raising nothing, and
  the unrecognised-mode row;
- **WPS**: every row of `WPS_RULES`;
- **Possible rogue / evil twin**: the ladder from `ROGUE_RULES` and what each
  indicator looks for;
- **Positions**: what an estimate is, the 95% radius, the second candidate, and
  why an access point heard from one spot stays unlocated. The wording is the
  report's POSITIONS note and method appendix; the 25 m comes from
  `MIN_ALONG_TRACK_M` and the radius sentence from
  `describeLocalizationMethodology`.

The title carries the rule set version, `METHODOLOGY_VERSION`.

Nothing in it is restated. To make that true, the tables `assessAccessPoint`
scores with were exported rather than copied. `ENCRYPTION_RULES` and rule set
9's `WPS_RULES` were already tables, and are exported; each WPS row gained a
`when` line saying what the beacon has to show for it, and `wpsRuleKey` (the
lock, then `wpsVersion2OrLater`) is now what `assessAccessPoint` picks the row
with, so "Why this rating?" and the finding cannot name different rules. The
rogue ladder (90, 75, 45) was literals inside `assessAccessPoint` and inside
`describeMethodology`, twice, and is now `ROGUE_RULES`, read by both. The
unrecognised-mode finding, the confidence meanings and the headline sentence
moved into constants the same way. No score, band, rationale, title or
fingerprint changed, and `describeMethodology()` returns what it did, so the
rule set version stays 9. `src/lib/criteria.ts` turns the tables into rows.

The way a rule is chosen is prose, which could drift from `encryptionRuleKey`.
So each step of `ENCRYPTION_RULE_SELECTION` carries an input that takes that
branch, and the component test runs every example through
`encryptionRuleKey` and checks it lands on the rule the step names.

The rogue-AP indicators are scored by the engine, not here. When the engine
answers `get_methodology` the panel prints this build's weights beside each
indicator, the verdict thresholds, the peer window and the engine's own
limitations. When it does not, the panel says the weights are not shown rather
than writing any down. What each indicator looks for is described in
`ROGUE_INDICATORS`, and the test reads `engine/scanner/evil_twin.py`'s `WEIGHTS`
and `ENCRYPTION_INDICATORS`, so an indicator added, renamed or moved in or out
of the encryption set fails it. `fetchEngineMethodology` moved from
`src/lib/report/archive.ts` into `src/lib/engineMethodology.ts` (re-exported
from where it was) so the live map can ask without importing the report store.

"Why this rating?" sits in the live drawer's SECURITY ASSESSMENT heading, in the
report map's focus chip and under each severity chip in the DATA TABLE. It opens
the panel on the rule behind the access point's worst finding, ties broken in
`AP_SHAPES` order as the mark's shape is, and marks that row: a rogue verdict
opens on its step of the ladder, WPS on its WPS rule (2.0 or later, 1.0 or no
version, or locked, as `wpsRuleKey` decides), an encryption finding on
its rule's row, read from the finding's fingerprint. An access point with no
finding opens on the encryption rule that scored it below the floor, so a WPA2
network is explained by the WPA2 row rather than by an empty panel. The report
map's hover popup does not carry the link: it opens on hover, closes when the
pointer leaves the mark and takes no pointer events, so nothing in it can be
clicked. The focus chip, which a click on the mark opens, carries it instead.

The tests hold the panel to the tables: every key of `ENCRYPTION_RULES`,
`WPS_RULES` and `ROGUE_RULES` is a row in that order and nothing else is, with
its own title, rationale, remediation and score. Two node tests run every row
through `assessAccessPoint` and check `describeMethodology()` reads the same
tables, so a score edited in a table moves the finding and a literal written
beside it again fails.

What has not been checked: how the panel reads on a real screen. The tests
render it in jsdom, which lays nothing out, so whether a highlighted row lands
in view when the panel opens, and whether 56 rem is comfortable on a field
laptop, are for a person to look at.

### v2.0.8: CRITERIA, readable: diagrams first, reasons on demand

The owner opened the CRITERIA panel in the app and found a wall of text. The
screenshot showed why: every paragraph was set in the monospace face, lines ran
to about 130 characters, each card was headed by a code key (`enabled_unlocked_v2`)
followed by "WPS" again, every card printed its condition, its full rationale
and its fix at once, and six long sections had no contents list.

The panel keeps every word and every anchor it had, and is laid out to be read:

- **A contents list** on the left, sticky, naming the six sections. A click
  scrolls to one; while scrolling, the first section in the top third of the
  panel is marked (`aria-current`), read from an `IntersectionObserver` on the
  panel's own scroller, and the last once the end is reached. jsdom has none,
  and the effect returns without one. Below the `md` width it wraps into a row
  above the content.
- **Prose in the sans face**, 13 px, justified with `hyphens: auto` under
  `lang="en"`, at most 72 characters a line. The monospace stays for keys,
  scores and numbers. Justification without hyphenation leaves rivers in a
  column this narrow, which is why the two go together.
- **Cards headed by what a reader calls the rule**: the rule's title for Wi-Fi
  security, what the beacon showed for WPS (the table's `when`; it has no
  titles, so "WPS" three times named nothing). The key is a small tag beside
  it. The card shows the label, when it applies, the score, the level and the
  confidence; the rationale and the fix sit behind a "Why, and what to do"
  button with `aria-expanded`. Folded is `hidden`, not removed, so the rule's
  own words are still in the page and the tests that hold the panel to the
  tables still read them. Each row now carries a `label`, and each Wi-Fi rule a
  `when` built from the selection table.
- **A diagram first in each section**, an inline SVG in
  `src/components/common/CriteriaDiagrams.tsx` with `role="img"` and a label
  that says in words what it shows. None draws a number of its own:
  - the severity ruler is `SEVERITY_BANDS` on a 0-100 bar with every rule from
    `encryptionCriteriaRows`, `wpsCriteriaRows` and `rogueCriteriaRows` at its
    score, labels pushed apart where scores crowd, and the band below
    `ENCRYPTION_FINDING_MIN_SCORE` hatched as raising no finding;
  - the Wi-Fi flowchart is `ENCRYPTION_RULE_SELECTION`, one question per step
    in the order `encryptionRuleKey` asks, "yes" to the rule it picks, the last
    step handing the family's name to every rule. The table was prose, so each
    step gained a short `check` and the `reads` it looks at; neither decides
    anything;
  - the WPS tree is `WPS_TREE` in `src/lib/criteria.ts`: advertised, locked,
    version 2.0 or later, each leaf a `WPS_RULES` row with its score and level,
    and an example per leaf that the test runs through `wpsRuleKey`;
  - the rogue pipeline goes from the shared name to the indicators, the sum and
    the verdict. With the engine running the indicators are bars of its
    weights, the ladder carries its thresholds, and its
    `capped_at_suspected_without` list is printed; without it the indicators
    are a list and the ladder is `ROGUE_RULES` alone;
  - the positions sketch is a schematic in the map's marks (`MarkGlyph`, the
    `MarkSwatch` drawing inside a larger figure): a route with its readings, an
    estimate with its 95% ring, the hollow mirror candidate across the route on
    a dashed line, and the counted dashed circle for radios heard from one spot;
  - the mark grid is `AP_SHAPES` by `AP_MARK_COLOURS`, all twenty marks.
- **The path an access point took** is drawn when the panel is opened by "Why
  this rating?": heavier, in the accent colour and labelled "this one", so not
  by colour alone. The WPS tree follows the leaf's answers; the rogue ladder
  marks the verdict's rung; the ruler marks the rule's tick. The flowchart
  needs to know which step chose the rule, and `encryptionRuleKey` returns only
  the rule, so `encryptionSelectionStep` reads its answers rather than
  repeating its logic: if the full answer equals the family's alone, the last
  step applied; otherwise the one earlier step naming that rule did. The target
  now carries that `step` when the access point's input is known.

Every entry point is unchanged: CRITERIA on both maps, "Why this rating?" in the
drawer, the report map's focus chip and the data table, the `criteria-<section>`
and `criteria-<section>-<key>` anchors, Esc closing one layer, and the text the
panel prints when the engine is not running. The modal stays the 56 rem `wide`
dialog: a 9.5 rem contents column leaves the content about 650 px, enough for a
72-character measure and the diagrams at their drawn size.

The component suite grew from 15 tests to 29. What has not been checked is the
running app: jsdom lays nothing out, so how the diagrams scale on a field
laptop, whether the sticky list holds inside the dialog's scroller, and how
hyphenation reads in WebView2 are for a person to look at. The diagrams were
rendered to static markup and looked at in a headless browser while being
built, which shows the drawing, not the panel around it.

### v2.0.8: The survey map: details where they belong

A parked survey of 46 access points showed, on the live map: a sentence across
the top ("Stationary: positions will not improve until the vehicle moves."), a
line along the bottom ("Uncertainty not fully drawn: 2 radius over 120 m not
drawn · 2 with no stated radius") and a dashed ring around every access point.
The report's map had a yellow POSITIONS block over its north-west corner. Each
said something true, and together they covered the map the operator was
reading.

Nothing was dropped. Each statement moved to where it applies:

- **Rings.** The live map now has the report map's UNCERTAINTY RING control,
  from one shared component (`src/components/common/UncertaintyRingControl.tsx`):
  ON HOVER (the default: the ring of the access point under the cursor or in
  focus), ALL, or OFF. Both maps decide what to draw with the same
  `ringsDrawn`: focus narrows ALL and HOVER to one ring, and OFF stays off
  under focus. The mode is each view's own state for the session, like the KEY.
  It is not saved and has no Settings entry. The live map keeps `RING_LIMIT_M`.
- **What a ring cannot show.** The bottom banner is gone. For one access point,
  `ringNoteOf` says it in the focus chip ("+/- 150 m, too wide to draw", "no
  stated radius", "second candidate not recorded"), and the live map's popup
  adds "too wide to draw" to a radius over the limit. With ALL on, the
  aggregate line from `uncertaintyCaveat` appears small and grey under the
  control, and in the ALL button's tooltip. The report map draws every radius,
  so its ALL line can only name radii that were never stated. That line is new
  there, and so is the per-access-point note in its focus chip. The KEY's
  footnote says where to look.
- **Route advice** is a chip under SURVEY MAP (`src/components/common/MapChip.tsx`):
  a dot and STATIONARY or n/m EITHER SIDE, in the same amber as before. The
  sentence is in the tooltip and opens on a click, Enter or Space, with
  `aria-expanded`. Every kind of advice uses the same chip, which shares one
  top-left column with the focus chip so the two cannot overlap. It goes when
  the advice clears.
- **POSITIONS** on the report map is the same chip, collapsed: "POSITIONS · 386
  unplaced · 74 ambiguous", with any zero part left out. It stays amber when
  either count is non-zero, so a screenshot still carries the warning. The
  tooltip and the first line inside both say the positions are estimates, not
  surveyed locations. Opened, the chip holds the full note, including what was
  under MORE and the mark key. CRITERIA stays beside the chip, open or closed.

What has not been checked: how the chips and the control read on a real
screen, and whether the bottom-right controls still fit on one row on a narrow
window now that the live map has a third group. The tests assert what each map
was told to draw and what the DOM holds, against the MapLibre stub.

### v2.0.8: A GPS that moves ports, or arrives late

`GPSReader.reconnect()` reopened only the COM name the survey started with, and
only for a port that had opened and then been dropped. Windows gives a USB
receiver a different COM number in a different USB socket, so a receiver pulled
out and plugged back in beside where it was never came back, and one plugged in
after Start was never looked for. Either way the drive carried on with no
positions until Stop and Start.

The reader now takes the receiver's identity (USB VID/PID, serial number, hwid,
description, from `serial.tools.list_ports`) each time its port opens, and while
a survey runs without it, looks for it in this order: by identity under any COM
name; by the name it last had, unless the listing shows another device there;
and, only when no serial number names it, on a port that appeared since Start
or since the loss, of the same VID/PID if known, that sends
`NMEA_PROBE_SENTENCES` checksummed sentences within `NMEA_PROBE_SECONDS`, and
only if exactly one such port does. A device that was plugged in before Start is
never opened by the search; one that is probed and stays quiet is closed and not
opened again while it stays plugged in. The search runs after one second, then
backs off to `RETRY_MAX_SECONDS` (five). The identity outlives the survey, so the
next Start finds a receiver that moved even though the setting still names the
old port. The setting itself is not changed: there was no path from the engine
to it, and this did not add one.

What the operator sees uses the `gps_error` channel the UI already reads: a
receiver that stops answering is a `waiting` warning, and one found again is
`recovered` news naming the port it is on now (`_say_gps_notices`). A port that
fails at Start says it is still waiting. A reconnect also re-baselines the jump
check: the reference fix's age is measured on the monotonic clock, which need
not count time the laptop slept, so a rig woken somewhere else would have had
twenty fixes thrown away and a false jump warning first.

Not field-tested yet: the same socket, a different socket, and plug-in after
Start, on the real receiver. The tests drive a fake port listing; what Windows
lists, and how fast, while a USB device re-enumerates is the part they cannot
show.

### v2.0.8: Scans that stop, and bands the adapter can't hear

Two findings from an RF review of the code and a 64-minute drive, both about a
silence the report could not explain.

**A radio that stops scanning looked like an empty street.** A survey publishes
what each scan newly heard, so airplane mode switched on mid-drive, an adapter
that did not come back properly after resume, or a driver refusing every
request all recorded nothing, with nothing said. Three signals were there and
each was thrown away: PyWiFi's `scan()` calls `WlanScan` and discards its return
code, the loop waited for the scan-complete notice and, on a timeout, counted
nothing, and `stale_skipped` -- readings that were only the OS's cached copy --
was set every cycle and never read. Now:

- `trigger_scan` makes the same call through PyWiFi's own handle and helper and
  keeps the code (`last_scan_rc`). PyWiFi is third-party and not edited; where
  its internals are not as expected, its public `scan()` runs as before and the
  code is unknown.
- `ScanHealth` (`engine/scanner/scan_health.py`) judges each cycle on whether
  the scan happened, never on whether anything was found. A refused request, a
  `scan_fail` notice, a missing notice on an adapter that has been seen to send
  them, or a cache that lists access points none of which were re-heard is a bad
  cycle. A completed scan that heard nothing new is a good one: that is an empty
  area and the radio is working. No notice support and nothing listed is no
  evidence either way. Fresh readings make any cycle good, whatever became of
  its own request: Windows runs scans of its own, and a handle gone stale after
  resume refuses every request while those keep arriving.
- `scan_stalled` is emitted once after `STALL_CYCLES` (5) consecutive bad
  cycles spanning `STALL_SECONDS` (15 s), with the reason, the counts and the
  `WlanScan` code; `scan_resumed` once when the radio is heard again. Both
  conditions, because each alone is wrong at one end of the interval slider: a
  busy driver refuses one or two requests while roaming, and five cycles at
  the 0.5 s minimum are 2.5 s of noise. At the default 3 s interval the warning
  comes on the sixth refused cycle, 15 s, about 150 m at 35 km/h. Logged at
  WARNING.
- A stall never stops the survey: whatever the radio hears once it is back is
  worth keeping. Losing the adapter outright is still `scan_error`'s to report,
  and a cycle with that error is not counted toward a stall.
- The frontend shows it as the other survey warnings are shown: a toast, and a
  WI-FI NOT SCANNING badge in the top bar (`scanStall` in the engine store)
  until `scan_resumed`, or until the survey is started or stopped.

**"0 on 6 GHz" said nothing about the adapter.** No survey has recorded a 6 GHz
access point. The coverage comment said to read the count with the capability
probe, which reported no bands. `check_wifi_bands` now reads
`netsh wlan show drivers` and reports each band as supported, not supported or
unknown, with its source (`engine/scanner/wifi_bands.py`). On Windows 11 the
driver lists its bands with frequency ranges, which are parsed rather than the
localized label. Without that list the radio types are used, and they say less
than they seem to: 802.11b/g mean 2.4 GHz and 802.11a/ac mean 5 GHz, an adapter
with neither 802.11ax nor 802.11be cannot tune 6 GHz, and 802.11ax alone is
never read as 6 GHz. `WlanGetInterfaceCapability` returns the same radio types
and no bands, so it is not asked. The coverage line now reads, for example,
"0 on 6 GHz (adapter at export: 6 GHz not supported)"; the method appendix has a
Wi-Fi bands row and Hardware Readiness a WI-FI 6 GHZ BAND tile.

On the BE200 this was measured on, the driver lists 2.4, 5 and 6 GHz. So the
zero on that rig is not the adapter. Whether Windows' active scan finds 6 GHz
access points along the route (they are found mostly through PSC channels and
the reduced neighbour reports of 2.4/5 GHz radios) needs a field check next to
a known 6 GHz access point.

What this does not do: the probe describes the adapter at the time of the
probe, not the one a mission was surveyed with. Storing it per mission needs a
migration, which was out of scope here, so the report says "adapter at export"
and is right only while the rig is unchanged. And none of the stall detection
has met airplane mode, a resume or a busy driver on real hardware yet; the
tests script `WlanScan`, the notices and the cache.

### v2.0.8: Reports that say what wasn't recorded

A review of the RF side found four places where a report stated more than the
data held. All four are fixed here, with migration 024 (`recording_record`).

**Time with nothing recorded counted as surveyed.** Coverage measured gaps only
between consecutive GPS points. The time from the start of the mission to the
first fix, and from the last fix to the end, was never measured. On the
longest field mission (3,812 s) the stored row said 0 dropouts. In fact the
last 2,170 s, 57% of the mission, recorded nothing at all, and the report
called it covered. Both end gaps now count by the same 30 s rule as a gap in
the middle. Coverage also works out a recorded timeline from GPS points and
scan readings together, since readings still arrive during a GPS dropout. It
stores `recorded_seconds`, `unrecorded_seconds` and each unrecorded stretch
(`unrecorded_spans`) on the frozen coverage row. The report prints "Time
recorded" and one "Unrecorded stretch" line per span, and adds a callout when a
stretch is long. A coverage row from before the migration prints as it did.

Why a stretch is empty used to be lost, so the report could not tell a pause
from a crash. A new `mission_events` table records PAUSED and RESUMED (the
PAUSE button and Ctrl+S), SCAN_ERROR and SCAN_RECOVERED (the engine's scan
fault events), NO_ADAPTER (once per mission, however often the engine repeats
it) and SCAN_ABORTED. An event explains a stretch if it falls inside it or up
to one threshold before it starts. The stretch counts as resumed if a RESUMED
or SCAN_RECOVERED follows. On the development database the other seven missions
are unchanged, except a 286 s interrupted one: 234 s of it unrecorded.

**A hotspot in the car was placed with a confident radius.** A transmitter that
travels with the receiver is heard strongly everywhere, so every estimator
fitted it somewhere along the route. `detectMovingWithRig` flags an access
point heard at -60 dBm or stronger from places more than 300 m apart. A fixed
transmitter cannot do that: of two such places one is at least 150 m from it,
where the model expects about -94 dBm and free space with a transmitter 6 dB
hot about -78 dBm. A flagged one is not placed by any method. It is shown as
**moves with the rig** in the map popup, the archive table, END MISSION, the
report's position section and per-report detail, and the exports leave its
position blank. Its security findings are kept. Across eight field missions
(6,684 access-point histories) it flags four, with medians of -32 to -42 dBm
heard across 1.4 to 3.5 km. The shipped estimator had placed one of them within
80 m. Method and threshold sweep: [AP location methods, §4e](AP_LOCATION_METHODS.md).

**A stop beside a transmitter pushed it away.** A grid cell read k times keeps
its strongest reading less a best-of-k correction. That correction used the 6 dB
shadowing, which separates places, but repeats at one spot share their
shadowing and differ by about 2.2 dB (measured parked). A cell read 100 times
was lowered 18.2 dB instead of 7.6 dB, so the place the car had stopped read
about 10 dB weaker than it was. `TEMPORAL_SIGMA_DB` (2.5 dB: the measured
2.2 dB, plus rounding to whole dB, plus a small margin) now sizes that
correction. The 6 dB figure stays for the shadowing likelihood (and stayed
for the parked radius until the next section). On the anonymised readings of the 510-AP field mission, compared
with the shipped estimator: 124 positions resolved before and 123 after (the one
lost is the hotspot above). 73 of the 123 are exactly unchanged. Across all of
them the median shift is 0 m (p90 13.7 m, max 43.4 m). The 28 with a cell read
five or more times moved a median 7 m, and their median radius fell from
27.8 m to 22.0 m (p90 82.1 to 61.6 m). The simulator's 95% coverage tests pass
unchanged, and a new ground-truth test with a two-minute stop beside the
transmitter fails with the old correction.

**Speed was in whichever unit the source used, and reading times were not
kept.** `gps_logs.speed` and `scan_logs.speed` held knots from a receiver and
km/h from the simulator, with nothing saying which. A reading took the HDOP,
satellites and speed of the app's latest fix, not the fix the engine placed it
from, and its only time was the insert time. The engine now sends `speed_kmh`
on every GPS update, and with each placed reading the fix it used (`fix_at`,
`fix_hdop`, `fix_satellites`, `fix_speed_kmh`). They are stored in new columns
`speed_kmh`, `heard_at` and `fix_at`. A new column was chosen over rewriting
`speed` in place, because the old rows cannot be converted reliably: a mission's
`is_simulated` flag says which unit it used, but `gps_logs` has no such flag,
and an imported row has no provenance at all. `speedKmhSql` reads both:
`speed_kmh` where present, otherwise `speed` converted by the mission's
simulated flag. Nothing in the app reads speed back yet. The helper exists so
the first thing that does cannot get the unit wrong.

What needs a field drive: a PAUSE and RESUME on real hardware producing the
event rows and the report line; a real adapter unplugged mid-survey, to confirm
the engine's "No Wi-Fi interface found" wording is what NO_ADAPTER matches; the
WLAN API path carrying `heard_at` and `fix_at` through; `speed_kmh` on a real
receiver matching the speedometer; and a phone hotspot in the car being flagged
while roadside access points are not. The map legends (live and report) and
the parked-radius estimate (`estimateUnresolved`) were left for the next
section, because those components were being changed on another branch.

### v2.0.8: Networks and the devices that broadcast them

A BSSID is a network, not a box. A home router with 2.4 and 5 GHz networks and
a guest SSID on each is four BSSIDs, and the report counted four access points.
Each was also placed from its own readings alone, so the same drive past the
same router placed one of its networks and left the next "no position", and a
hidden network was a bare address. On the 510-network field survey 365 BSSIDs
shared their first five octets with another, in 88 groups; 73 of the groups
spanned both bands.

**Grouping.** `groupDevices` (`src/lib/devices.ts`) makes networks whose
addresses share the first five octets (`DEVICE_PREFIX_OCTETS`) candidates. A
locally administered address (bit 0x02 of the first octet) has no vendor
prefix, so it joins only by structure: a sibling's own address with the local
bit set and the last octet within 7 (`DEVICE_LA_LAST_OCTET_WINDOW`), or another
local address with the same five leading octets. There is no last-octet window
for global addresses: on the 510 drive pairs 32 or more apart were never heard
from the same place, but on the two larger drives half of them were.

**The co-location gate.** Consecutive addresses can be an office's row of
access points. Candidates join only when their strongest readings are no
farther apart than their two spreads together, and never less than 40 m
(`DEVICE_GATE_FLOOR_M`, about a scan's travel: neighbouring readings were a
median 18 to 27 m apart on three drives). A network's spread is the larger of
the farthest place it read within 6 dB of its strongest and the range its
strongest reading implies. The first version used the 6 dB footprint alone and
split 33 of 89 groups, most of them a pair heard once each; with the implied
range it splits 20. Linkage is complete, so a chain of neighbours does not
become one device. Same-band pairs under 8 apart stay together in 600 of 604
cases; pairs 32 or more apart split in 72 of 99. Simulated, one device stays
together in 95 runs of 100 or more and two devices 150 m apart split in 75 or
more.

**One position per device.** `pooledHistory` merges the device's readings per
band into ~2 m cells (one radio's virtual networks are one measurement, not
several) and keeps the bands apart; each reading keeps its frequency, so the
model's band correction is the per-band offset. A network with no position
alone takes the device's, marked **placed with its device**
(`location_pooled`). One placed alone keeps its own unless the device's radius
is smaller and the two agree within the sum of their radii. A network that
moves with the rig is never pooled into a fixed device, and a pooled fit that
looks like it moves is refused. The replay (`getMissionData`) and the live
settle before an archive (`settleEstimates`) both run `resolveDevices`; the
store keeps each network's own estimate in `_estimate`, so pooling never feeds
on itself. Fields travel in the archive's JSON, so no migration. Position method
version 2 (`LOCALIZATION_VERSION`), printed in the appendix with the rule.

On the anonymised readings of three field missions (counts only):

| Mission | BSSIDs | Devices | Groups failing the gate | Positions before | After | Hidden named by a sibling |
|---|---|---|---|---|---|---|
| 510 | 510 | 251 | 20 of 89 | 123 | 242 | 108 of 131 |
| 2,479 | 2,479 | 1,627 | 32 of 541 | 903 | 1,367 | 262 of 631 |
| 3,020 | 3,020 | 1,883 | 38 of 629 | 923 | 1,479 | 456 of 830 |

On the 510 mission, 119 positions are placed with their device, 41 networks
placed alone took the device's tighter fit, 52 kept their own (12 of them
because the device's disagreed), none was refused for moving, and placed
multi-network devices went from 41 to 58 of 87.

**What the report says.** Findings stay per network, because each network's
security is its own. The executive summary and the coverage table say "510
networks (BSSIDs) from about 251 devices"; the ACCESS POINTS tile still counts
networks. The archive table, the per-report detail and the map popup say "1 of 3
networks on this device", and a hidden network "hidden network on the same
device as" its sibling's name. An archive from before this has no device fields
and is counted in networks only.

**Moves with the rig, counted apart.** The live map's SPREAD tooltip, the
report map's POSITIONS chip ("2 unplaced · 1 ambiguous · 1 moves with the rig"),
the route-advice chip and the counted circles' titles now count a travelling
hotspot separately. It was counted as unplaced or ambiguous, the two numbers a
better route reduces; no route reduces this one.

**The parked radius, with the temporal sigma.** `estimateUnresolved` corrected
its peak with the 6 dB shadowing and then shrank the spread with a max-of-n
factor. Every reading there is at one place and shares its shadowing, so the
best-of-k bias is the 2.5 dB temporal one (`repeatBiasDb`, as for a repeated
grid cell), and the spread left is one place's shadowing against the model,
which reading again does not reduce (`SINGLE_READING_DISTANCE_FACTOR_95`). With
a simulator that draws one shadowing value per parked survey plus 2.2 dB per
reading, the old form covered 100% at 4.4 to 5.5 times the error, the new 97 to
100% at 3.1 to 4.1 times; under the old independent-draw simulator it still
covers 93 to 98%. On the 510 mission the 386 unresolved radii fall from a
median 116 m to 103 m (p90 266 to 210 m). `peakDistanceCorrection` and
`peakSpreadFactor95` stay exported for the record in
[AP location methods, §4d](AP_LOCATION_METHODS.md); nothing calls them.

Not done here: the rule set's `METHODOLOGY_VERSION` (`riskEngine.ts` was being
changed on another branch), so the position method carries its own version.

What needs a field drive: a dual-band router heard once per band from
different stops, to see the two placed together and close to the box; an
office or campus with consecutive-address enterprise access points, to see
whether the gate splits them; the live settle at END MISSION on real hardware,
for time on a large survey (`resolveDevices` yields every 30 ms); and a real
stop beside a known transmitter, to check the parked radius covers it without
being several times too large.

### v2.0.8: Twins that copy the name but not the keys, and the open half of OWE

A review of the rogue-AP scorer and the encryption rules against the last
field drive (510 access points) found the scorer blind in three places and one
rule scoring a network as worse than it is.

**A shared-password copy of an Enterprise network scored nothing.** The scorer
compared security families, and WPA2-Enterprise and WPA2-Personal are both
"WPA2"; `auth_type` was never read. A PSK twin of an 802.1X network is the
classic setup for collecting passwords: clients configured for the Enterprise
network will not join it on their own, but a person offered "enter the
password" types their account password, and the handshake is cracked offline.
`key_management_mismatch` (45) marks an AP asking for a shared password (PSK,
SAE or transition) for a name another AP serves with 802.1X. Only the password
side is marked; an Enterprise copy of a PSK network collects nothing. It is an
encryption indicator, so it is not held at SUSPECTED: an extender or a mesh
node repeats the network's own security, and a pre-shared key is not a way of
extending an Enterprise network, whose clients hold no key for it. 45 is
`LIKELY_AT`, so the copy is LIKELY alone, and CONFIRMED beside a vendor
mismatch, as an open copy is. SAE beside PSK is not compared: it is how WPA3 is
rolled out, as transition mode in one BSS or as SAE-only on 6 GHz (which
requires it) beside PSK on 2.4/5 GHz. A PSK copy of a WPA3-Personal network is
therefore not caught by it, and the limitation says so.

**Two beacon fields were read and thrown away.** `WLAN_BSS_ENTRY` carries the
beacon's Timestamp (the TSF timer, which starts at zero when the radio comes
up) and the information elements; neither reached the scorer. Both now do, as
`_tsf_uptime_s` and `_ie_fingerprint`, underscored so the survey keeps them out
of what it publishes and stores: the indicator's detail states the evidence.

- `fresh_boot` (15): a radio up for under an hour while every other AP for the
  name whose uptime is known has been up a day or more. A clone brought up for
  an attack has run for minutes, the estate for days; an estate rebooted after
  a power cut is young throughout and nothing fires. A TSF of zero (a driver
  with no value) or past five years is not an uptime.
- `element_fingerprint_mismatch` (15): one vendor's AP for the name whose
  beacon carries two or more different band-neutral elements from most of the
  same vendor's other APs. Only elements whose presence is a setting of the
  network or the AP's software count: 802.11r Mobility Domain, 802.11k RM
  capabilities, Interworking, Roaming Consortium, Extended Capabilities, and
  vendor elements other than WPA, WPS, Wi-Fi Direct/Display and OWE Transition.
  Rates, DS, ERP, power constraint, TPC, country, HT/VHT/HE/EHT and the other
  extension elements differ between a 2.4 and a 5 GHz radio of one AP by design
  and are left out; presence only, since Extended Capabilities carries a
  2.4 GHz-only bit. One difference can be per radio (11r on one band, a second
  chipset's element), so it takes two. Within one vendor only: across vendors
  the elements differ anyway, and that is `vendor_mismatch`. With two members
  that differ neither is the majority, and both are marked.

Neither can tell a clone from an AP just restarted or another model, so neither
is an encryption indicator and each alone is under SUSPECTED (25); together, or
beside `oui_randomized` or a vendor mismatch, they reach SUSPECTED and stop
there. Rogue methodology version 5; `describe_methodology()` publishes the new
weights, the cap, both thresholds and four new limitations, and the CRITERIA
panel prints them with a description of each new indicator.

On the real data, replayed through both versions in 30 s windows, six recent
missions (3,365 access points, the 510-AP drive among them) score identically:
every AP CLEAR under v4 and v5, the same `oui_randomized` and `signal_outlier`
marks, and `key_management_mismatch` never fires. No SSID in any of them has
an Enterprise AP beside a Personal one, even across a whole mission. The TSF
and the elements were never stored, so how often `fresh_boot` and
`element_fingerprint_mismatch` fire on real estates cannot be measured from
any archive; they are untested in the field.

**The open half of Enhanced Open was scored as a plain open network.** OWE
transition mode runs an open BSS and an OWE BSS under one name, and each beacon
carries the Wi-Fi Alliance's OWE Transition Mode element (vendor-specific, OUI
50-6F-9A, type 0x1C) naming the other's BSSID and SSID. Nothing read it, so the
open half was OPEN: 95, CRITICAL, as though no client on it could be
encrypted. On the drive every one of the 12 OWE BSSIDs sat on an access point
that also had a hidden open BSSID, and all 22 hidden open BSSIDs were CRITICAL.

`wlan_api.owe_transition_from_ies` parses the element; a short, overlong or
truncated one, or an all-zero or group BSSID, names nothing. Each row carries
`owe_transition_bssid` and `owe_transition_ssid`, and an open row that only the
OWE row's element names is paired from it within the scan. Migration 025 stores
both beside `auth_type` on the shared and the per-mission row, freshest
non-null winning. Rule set 10 adds `OWE_TRANSITION_OPEN` (60, MEDIUM,
CONFIRMED): a client that supports OWE is moved to the encrypted half, so the
open half carries only the clients that cannot, and their traffic is readable.
That is a weaker path kept open beside a sound one, the shape of `WPA2TKIP`
(55) and worse than it, because this path has no encryption; but not the
network-wide exposure of WPA1 (72) or OPEN (95). The station count is stated,
because the open half's clients are the unencrypted ones. The open half is
recognised from its own element or from the OWE half's naming it
(`pairOweTransitions`, applied to every report's access points). The finding
keeps the OPEN fingerprint, so a retest against an earlier baseline reports a
severity change, not a new issue. The selection step sits before "the family
name alone", reads the family and the OWE pair, and the CRITERIA flowchart,
ruler and badges show it. `METHODOLOGY_VERSION` 9 to 10.

The drive's archive predates the element being read, so none of its rows
change: they carry no pairing and are scored OPEN as before. Estimated by
device only (not implemented in the rating, which reads the element and
nothing else): 15 of the 22 hidden open BSSIDs share an access point and a band
with an OWE BSSID, 11 of them one or two apart in the last octet. A re-survey
should rate those 15 (perhaps all 22, if the other OWE halves were not heard)
as `OWE_TRANSITION_OPEN`.

What needs a field test: an AP planted with a PSK copy of an Enterprise SSID
(LIKELY expected, and nothing on the Enterprise APs); an AP restarted mid survey
beside an estate up for days (`fresh_boot` expected, CLEAR alone); a laptop
hotspot broadcasting a same-vendor SSID, to see the element fingerprint differ;
how often both new indicators fire on a drive through ordinary estates, and on
mesh nodes that restart independently; and a re-survey of the drive's OWE
estate, to confirm both halves carry the element and the open half becomes
MEDIUM.

### v2.0.9: The live map holds still

"While I'm standing still, zooming in or out sometimes makes the car on the
map move." Three causes behind one sentence, all in how the live map draws
the vehicle, none in what is recorded.

- **The zoom moved the car, and the next fix slid it back.** MapLibre zooms a
  scroll wheel, a pinch and a double click at the pointer, so a zoom anywhere
  but over the car moved the car off the centre; the map was following it, and
  the next fix eased the map back under it. Follow ended on a drag and not on
  a zoom, so it never let go. While following, scroll and pinch now zoom
  around the centre, which is the vehicle (`applyFollowZoom` in
  `src/lib/map/vehicleDisplay.ts`). The scroll handler is switched off before
  it is switched on again, because `ScrollZoomHandler.enable` in maplibre-gl
  6.21 returns at once when the handler is already enabled and
  `enable({ around: 'center' })` on its own changes nothing. The double-click
  handler has no such option, so while following it is off and the map zooms
  on `dblclick` itself, one level in, out with Shift, onto the drawn vehicle.
  Not following, all three are MapLibre's own again. A drag still ends
  following; a zoom does not, since it no longer moves anything.
- **The map was recentred for every heading.** The recentring sat in the
  marker's effect with the heading among its dependencies, so a turn of the
  icon, a cleared selection or a rebuild eased the map back to the car. It is
  its own effect now, and recentres once per change of the drawn position and
  once on starting to follow.
- **The heading of a parked vehicle is noise, and sometimes north.** The store
  already keeps the heading of the last accepted step, but a parked receiver
  still steps past its floor now and then, and that step brings a course over
  ground that is the direction of its own scatter -- or 0, because
  `engine/gps/reader.py` reads an RMC sentence with no course as 0.0. Below
  5 km/h (`HEADING_MIN_SPEED_KMH`, a brisk walk) the icon keeps the last
  heading it drew. A receiver that never reports speed gets the accepted
  heading as before, because holding it would freeze the icon for the whole
  drive.
- **The car hopped.** `gpsStepFloorM` is one sigma of the fix's stated error,
  and a parked receiver's scatter crosses one sigma routinely, so the accepted
  position still stepped every so often. Once the speed has stayed under
  2 km/h (`STILL_SPEED_KMH`) for 3 s (`STILL_AFTER_MS`, three fixes at 1 Hz --
  a moving vehicle does not read that low three times running, and one slow
  reading at a junction does not start a hold), the drawn vehicle is held where
  it stood: not at the hop that started the hold, which is usually the step
  being judged. It lets go at 5 km/h, the same number that makes the heading
  believable, or when the accepted position is two floors from the held one
  (`HOLD_RELEASE_FLOORS`, 10 m on a good fix), so a vehicle rolled forward
  with its speed reading stuck low still shows within a car length or two. A
  receiver that reports no speed never starts a hold -- nothing says it has
  stopped -- and gets the floor alone, as before. The route advice's
  `STATIONARY_AFTER_MS` was not reused: it is 20 s without the route growing,
  which is the right wait before telling the operator to move and far too long
  to wait before stopping a hop.

The hold is display only. The track, `gps_logs` and the localizer's baseline
are fed from the fixes in `src/lib/engineEvents/survey.ts` and none of this
reaches them; the store's accepted fix still moves on a hop, and a test pins
that it does while the marker does not.

The recentre button said whether the map was following only by a few extra
spokes on its icon. It is a chip like KEY and CRITERIA now: FOLLOWING, in the
fix colour with `aria-pressed`, while it is; FOLLOW, grey, once a drag has
ended it, and pressing it flies to the vehicle at zoom 17 as before -- without
the recentre the follow effect used to start in the same render, which cut the
flight short. The vehicle's `transition-all` was looked at and left: MapLibre
moves and turns the marker through the container's `transform`, and the
transition is on the car image inside it, which only ever changes its picture.

Tests: five in `tests/liveMap.test.mjs` for the rules, ten in
`tests/components/mapFollow.test.tsx` for the map, with the MapLibre stub now
carrying the three zoom handlers and the early return above. What the stub
cannot say is whether a zoom looks steady on a screen. To check in the app:
zoom with the wheel and with a double click away from the car, parked and
while driving -- the car should not move on the screen; drag the map and
FOLLOWING should read FOLLOW, with the wheel zooming at the pointer again;
press FOLLOW and it should fly back and follow. Known limits: a two-finger
pinch on a touch screen that also slides is a drag to MapLibre and ends
following; a parked receiver whose scatter wanders slowly past two floors
moves the car once, to be held again there; and once held, a vehicle creeping
under 5 km/h is drawn in steps of two floors (about 10 m on a good fix).

### v2.0.9: A route line that only draws where the receiver was

Three surveys that loop back to their start showed the same three faults on the
map: the line ran straight through buildings, it zig-zagged in car parks and at
walking pace, and the start point sat a few metres off.

**Straight lines across what was not recorded.** Both maps drew `pathCoords` as
one line. It carried no time, so the last fix before a GPS dropout or a PAUSE
was joined to the first fix after it. On the owner's data that is 91 m across a
56 s dropout on one survey and 211 m across 95 s on another. The PDF figure
already broke its line there (`splitAtGaps`) and coverage already left that leg
out of the distance; the two maps a reader actually looks at did neither.

The track now carries its times in a parallel array, `pathTimes`, with
`pathPauses` beside it for the operator's PAUSE and RESUME. A parallel array
rather than a third element on each pair: `[lon, lat, t]` is read as an altitude
by every GeoJSON and KML consumer, and every archive written before this has no
times at all. One rule in `src/lib/track.ts` decides where the line is route and
where it is a bridge: two consecutive fixes more than `GAP_THRESHOLD_SECONDS`
apart (the same 30 s as coverage, now defined there and re-exported by
`coverageDB.ts`), or a PAUSE or RESUME between them, however short. Both maps
put the route in `gps-path` and the bridge in `gps-bridge`, a thin dashed
slate line under the route, through `setTrackData` in the shared layer module,
so `check:map` has nothing to compare. A bridge has no direction arrows and adds
nothing to the route's length, on the report map, in END MISSION's distance and
in coverage, which now also skips a leg with a pause in it. The live KEY has a
row for it, and the report's POSITIONS chip says what it means and how many
there are.

Where the times come from: the live store stamps each point as it is recorded;
an archive carries `pathTimes` and `pathPauses` in its `raw_data`; a replay from
MISSION ARCHIVE reads them from `gps_logs` and `mission_events`; and the report
map reads the mission's own timed track from `gps_logs` when this computer holds
it, so the owner's existing archives are fixed without being re-archived. An
archive with none of these, imported from another machine before this change, is
drawn whole, as it always was.

On the seven field surveys with a route, three are broken: one at 1 dropout
(91 m of a 4,595 m line moves from route to bridge), one at 2 (26 m of 6,443 m,
the longest gap 145 s) and one at 4 (361 m of 821 m, the largest the 211 m
above). No pause falls between two fixes: the only one recorded ends a survey.

**Zig-zag at crawling speed.** A point is recorded once it is the step floor
(`gpsStepFloorM`, 5 m at a good fix) from the last, and at walking pace most of
what clears five metres is the fix wandering. The record stays as it is, because
the localizer and coverage read it. The drawing is steadied instead: a centred
[1, 2, 1] / 4 average run twice, applied in full below 6 km/h, fading to nothing
at 15 km/h, within a segment only, never to the first or last point, and never
to an untimed track. At 30 km/h it does nothing, so a corner is drawn exactly
where it was recorded; a right angle walked at five-metre steps moves 2.65 m.
Measured on the seven surveys, the length of the legs under 10 km/h falls from
6,557 m to 4,355 m (34%): from 2% on a survey that barely moved to 43% on a
walked one, and 37% on a ten-hour walk. One pass gave 25% and three 38%, with
the most a point moved growing from 5.8 m to 8.5 m to 10.3 m; two it is.

**The start point.** A survey recorded its first fix the moment it arrived. Now
nothing is recorded until `SETTLE_FIXES` (5) fixes in a row each have HDOP at
most 2.0 and land within their step floor of where the two before them said they
would be (`src/lib/gpsSettling.ts`). For a receiver standing still that is
"within the floor of each other"; for one already moving it is "moving the way
it was moving", so a survey started on the road is not held. It never holds for
more than 30 s, so a poor sky still gets a route, and it starts again after a
gap of more than 30 s or a pause. The vehicle marker and the readouts follow
every fix meanwhile, and the top bar's GPS chip says GPS SETTLING.

What the data says about it, plainly. Every survey's receiver was already warm:
the first route row is within a second of START and the first fixes have HDOP
0.52 to 1.34 where one is stated. On the fixes stored with the readings (sampled at the scan's
pace, not every fix) the gate settles 6 to 18 s after the first one and moves
the first point 0 to 6.3 m; at one fix a second it is about five seconds. The
larger part of the "start point off" is something else: parked at the start,
with the receiver reporting under 2 km/h, the recorded points of three surveys
drift 10 to 15 m over one to two minutes, and the fixes behind them wander 6 m
or more at HDOP under 1, a few centimetres a second. Each fix agrees with the
one before, so no settling rule sees it, and the receiver's speed cannot stand
in for one: on one survey it read 0 km/h on fixes 70 m apart. The smoother
draws that wander shorter; it does not move the S.

Readings heard while settling keep the position the engine gave them. The
engine places each reading from its own fix history, and the fixes in question
are within the step floor of the settled one on this data. Withholding them would
discard every network heard in the first seconds to correct a few metres, and
the localizer already treats a reading's position as uncertain by tens of
metres. The conservative choice is not to alter evidence the engine stands
behind.

**Fix quality on the route.** Migration 026 adds `hdop` and `satellites` to
`gps_logs`, written from the fix a point was recorded from and from the current
fix on a heartbeat row. Coverage states the share of the route (by distance,
of the stretch with a stated HDOP) recorded on a fix with HDOP over 2, and says
nothing when there is none.

What is not changed: the PDF figure still breaks at dropouts only (not at
pauses) and is not smoothed, and the replay's trail breaks at dropouts only.
What needs a drive: GPS SETTLING showing for a few seconds at START and after a
RESUME; a dashed bridge after a PAUSE and after a tunnel; the walked loops drawn
without the zig-zag; and the HDOP share appearing in a report made on a poor fix.

### v2.0.10: The survey map stays where you put it

Three reports about the SURVEY MAP tab of INTEL ARCHIVE: pressing it covered
the other two tab buttons, the REPLAY control could not be found, and clicking
one access point after another kept throwing the view back to the same place.

**The tabs and REPLAY: a box that clipped.** The tabs and the map's pane sat
in a box with `overflow: hidden` that flex shrank to whatever the summary cards
left of the scrolling column, and the pane under the tabs had a floor of
max(520 px, 60vh). On the default 900 px window that floor is taller than what
was left, so the pane overflowed the box and the box cut it off: the map's
bottom edge, where its controls and REPLAY are, was below the cut. Opening the
map then called `scrollIntoView` on the pane, and `scrollIntoView` scrolls every
scrollable ancestor, a box with `overflow: hidden` included. It scrolled the
clipping box until the pane's top met the box's top, which moved the tab row
out of the box. That box has no scrollbar, so nothing brought the tabs back.

The box is now exactly the height of the scrolling column (`h-full`, with a
360 px floor for the smallest window) and clips nothing; the pane takes what
the tab row leaves (`flex-1 min-h-0`) instead of demanding a floor of its own.
The column scrolls the summary away and the tabs, the map and its bottom
controls fit in one screen at any window height above the floor. Choosing SURVEY
MAP scrolls that one column, by `revealIn` in
`src/components/reports/ArchiveDataViews.tsx`, the least that shows the whole
box; when the box is taller than the column its top wins, so the tab row is
never the part left out. `scrollIntoView` is not used. The three views are
still one box of one height. MapLibre follows its container's size by itself
(`trackResize`, a ResizeObserver in maplibre-gl 6.21), so the map is redrawn at
the new size when the window changes and needs no `resize()` call of its own.

**The view jumping back: a frame on every style change.** The report map
called `fitBounds` from its data effect every time that effect ran, and the
effect re-runs on `layersEpoch`. `layersEpoch` is bumped by `styledata`, and
MapLibre fires `styledata` after every paint, filter or layout change
(`Style.update` in maplibre-gl 6.21 fires it whenever the style changed).
Clicking a dot focuses it, focus is paint, so every click reframed the whole
survey. Hovering a dot did the same through the uncertainty ring's filter. The
fly-to for a row chosen in the table had `layersEpoch` among its dependencies
too, so after choosing a row any hover flew the view back to that row.

The map now frames an archive once, when its positions first reach the map,
and remembers which archive it framed and the box it framed to. It frames again
only for another archive, or when the box grows before the operator has
touched the map: the mission's timed track, read from `gps_logs` after the
archive's own path is drawn, can widen it. A drag, a wheel or pinch, a zoom
button (a `movestart` that carries the input event, which MapLibre's own moves
do not), any click on the map, or a row flown to from the table hands the
camera to the operator until another archive is opened. A row from the table
is flown to once, after the first framing so the framing cannot undo it, and
again only after its focus is left.

A decision: the MAP FILTER no longer moves the camera. The frame is the
archive's, every position it holds whatever the filter shows, so ALL, RISK
and OPEN change what is drawn and leave the view where it is. Before, a filter
framed only what it kept.

The `styledata` bump itself is left alone: it is how the layers and the data
come back after the offline basemap replaces the style, and it is harmless now
that a re-run of the data effect no longer moves the camera. It still rebuilds
the access-point source on a style change, which is a cost and not a fault.

Tests: eleven in `tests/components/reportMap.test.tsx`, firing `styledata` by
hand after each change as MapLibre would. Clicking dots, an empty-map click,
hovering, the ring control and the filter make no `fitBounds`, `flyTo` or
`easeTo`; a re-render with an equal archive in a new object does not reframe;
another archive is framed once; a row from the table is flown to once; the timed
track widens the frame once before the map is touched and not after a drag,
while a move the map made itself does not count as touching it. Eight of them
fail against the previous code. Two check the box: REPLAY and the bottom
controls are inside the map's pane, under the tab row, and the pane has no floor
of its own inside a box that does not clip. Three in
`tests/components/reportsPage.test.tsx` give the column and the box a position
on screen, which jsdom cannot lay out: SURVEY MAP scrolls the column until the
whole box is in view, on a column shorter than the box the box's top lands on
the column's top, nothing between the tab row and the column clips or scrolls,
and `scrollIntoView` is never called.

To check in the app, on the default window and on a short one: open an archive,
press SURVEY MAP, and the three tabs and the map's bottom row (ROUTE / REPLAY,
UNCERTAINTY RING, MAP FILTER) should all be on screen; press REPLAY and its bar
should open under them. Click several dots in turn, hover others, switch the
filter: the view should not move. Choose a row in DATA TABLE: the map should
fly to it once and stay. Pick another archive: it should be framed once. Known
limit: where the column itself is shorter than the box's 360 px floor, the
tabs are shown and the map's bottom edge needs the column scrolled to reach.

### v2.0.10: Settings that show how they work

Several Settings cards were a control and a paragraph. The paragraphs were
right, but "the next scan is not asked for until the last has ended" and "the
archive stands in when the remote map is unreachable" are sequences, and a
sequence is quicker to see than to read. Four cards now carry a small drawing
in the CRITERIA panel's vocabulary (its frame, boxes, arrows and ink, now
exported from `CriteriaDiagrams.tsx`), in
`src/components/settings/SettingsDiagrams.tsx`. Each is an inline SVG with
`role="img"` and a label that says what it shows, at most 768 px wide so a
full-width card does not scale it to poster height, and each is drawn from the
value the setting holds now:

- **RF Tuning: thirty seconds at this interval.** Each scan request, the scan
  it starts, and the wait before the next, computed from the slider's value and
  `MEASURED_SCAN_S`. The engine asks for the next scan once the interval since
  the last request has passed, or at once when the scan took longer
  (`survey.py`), so a cycle is the longer of the two. At 1, 2 or 3 s it draws
  ten scans and "about 20 a minute" and says the scan, not the interval, sets
  the pace; at 5 s, six and about 12. That is the measured table behind the
  recommended 2-3 s, and the WHY paragraph reads the same constant for "a scan
  takes about 3 s".
- **Hardware Interfaces: where a reading comes from.** The saved adapter, the
  COM port and baud rate, the engine pairing each reading with the fix taken
  after its scan (a fix failing the quality check leaves it without a
  position), and the live map and `ewac.db` it goes to. With SIMULATION
  OVERRIDE on, the scenario stands in for both sources, the adapter and port
  are drawn as not used, and the database box says the mission is marked
  simulated.
- **Antenna Benchmark: how the score is made.** The SCORE had no explanation
  on screen; its weights were a comment beside the arithmetic. They are a
  table now, `BENCHMARK_SCORE_PARTS` in `benchmarkScore.ts`: APs heard up to
  40 (all at 50), average signal up to 30 (-90 to -50 dBm), weakest heard up
  to 20 (-50 to -100 dBm), the share rated excellent or good up to 10. The
  card's number and the bar are both read from it, so the bar cannot explain a
  different formula. Before a run it is the rule; after one, each part is
  filled by what the run earned and the total is the SCORE above it. The
  arithmetic is unchanged, and a test holds it to the old inline formula.
- **Local Data: which map is drawn.** The chain `basemapFallback.ts` follows:
  the online style (its host read from `MAP_STYLES`, so it names cartocdn or
  arcgisonline as the style chosen), then `basemap.pmtiles`, then the flat
  grid, with the step this machine would land on offline marked from the
  archive the card has just read. Nothing is marked until it has been read.

**HARDWARE READINESS in one row.** The four tiles were `grid-cols-2
sm:grid-cols-3`, so NPCAP DRIVER, RAW L2 SOCKET and ELEVATED filled a row and
WI-FI 6 GHZ BAND wrapped alone beneath them. They are `grid-cols-2
lg:grid-cols-4`: one row at the normal window width, two by two below it, never
three and one. There are four in every state the card renders tiles in (an
engine with no band report still gets the 6 GHz tile, as "not reported"), and
the detail wraps inside its quarter (`min-w-0`, `break-words`), which the
driver's longest 6 GHz sentence needs.

Considered and left as they are, because a drawing there would decorate rather
than explain: About (a logo and four sentences), Engine Log and Report (a
button or a field whose paragraph already says exactly where the value goes),
Live System Diagnostics (already four status tiles), Visual Preferences and
Map Style (already pictures of what they choose), the location method (the
live estimator preview already runs the real code over a drive), and Danger
Zone (its steps are the controls). Hardware Readiness got no dependency
drawing either: the engine sends each feature's `requires` as text and says
nothing about which tile feeds which feature, so a drawn mapping would be
written here and could go on claiming it after the engine changed.

No setting, option or behaviour changed. `settingsDiagrams.test.tsx` holds
each drawing to the value it is given and to having an accessible name, the
score to the old formula, and the tiles to four in a `lg:grid-cols-4` grid.
The README's images for these sections are illustrations, not screenshots of
Settings, so none of them went stale.

### v2.0.10: A survey that knows when the computer slept

A walked survey on 13 December came back with a 22-minute hole and a route that
jumped 529 m to a place nobody went, then 694 m back nine seconds later. The
owner had closed the lid on battery. Windows put the laptop to sleep; nothing
recorded, and nothing said so.

**What happened, row by row.** The engine's GPS loop read the serial port on
wake and got the oldest line the driver had kept: a fix from before the sleep,
or from the receiver's own backlog. The engine's 200 km/h check passed it,
because its reference was 22 minutes old and anything is plausible over 22
minutes. That stale fix became the reference, the true fixes were refused for
being 694 m from it, and after about twenty refusals (nine seconds) the engine
rebuilt its reference and recording carried on. The page recorded the stale fix
as a route point and drew the line out to it and back. The coverage notes said
nothing about why 22 minutes were empty, and the top bar's timer, which added
one second per tick, was 22 minutes short of the mission's own duration.

**Stale NMEA is dropped in the engine.** Every GGA and RMC sentence carries the
UTC time of its fix. `engine/gps/reader.py` compares that time of day with the
system clock's (`_wrap_day` folds the difference into ±12 h, so midnight is not
a day out), and never reads RMC's date, which a receiver with the GPS
week-rollover fault gets 1024 weeks wrong. The computer's clock is not trusted
to agree with the receiver: the offset is learned as the largest receiver-minus-
system difference seen, which is the freshest fix, and a fix more than
`STALE_NMEA_SECONDS` (5 s) behind it is dropped. If Windows steps the clock (it
often does on wake), every fix suddenly looks behind; a run of them that agree
within 2 s for 5 s of system time is taken as the new offset. And a read that
resumes after more than `READ_GAP_FLUSH_SECONDS` (5 s), or that itself took that
long, flushes the driver's input buffer and is not parsed. A sentence with no
time is judged as before.

**The page refuses an impossible jump too.** The engine's check is a gate in the
engine; the page records what it is sent. `jumpStep` in `src/lib/gpsSettling.ts`
judges each fix against the last one the page used, within 30 s, at the same
200 km/h (`JUMP_KMH`, with the interval floored at one second so two fixes
written in one instant are not infinitely fast). A fix over it moves neither the
marker nor the route and is not written. If the reference was the wrong one,
`JUMP_CONFIRM_FIXES` (3) refused fixes that agree with each other are believed
and the reference moves to them. A 120 km/h motorway passes with room.

**Existing tracks are drawn without the spike, and the raw rows are kept.**
`spikeFlags` in `src/lib/track.ts` looks within each stretch of route (between
bridges, never across one) for a point both of whose legs imply over 200 km/h
while its neighbours agree; at either end of a stretch, a point whose only leg
does while the next legs do not. Two such points in a row are left alone, since
which side of a lasting jump is wrong cannot be told. Both maps, the PDF figure
and coverage's distance and area leave the flagged point out; coverage still
counts its row and its notes say how many were left out. On mission 8664d01a
(56 route rows, read from a copy of the database) exactly one point is flagged,
the stale one; the drawn route goes from 876 m to 182 m (the 694 m leg back was
the difference; the 529 m leg out was already a 22-minute bridge), the bridge
across the sleep now leads to the true fix, and the stored coverage distance of
875 m recomputes to 181 m.

**Sleep is seen by the engine, not the page.** The engine runs a `sleep-watch`
thread for the life of a survey: it waits one second and reads the wall clock,
and a jump of more than `SLEEP_GAP_SECONDS` (15 s) is a sleep. A timer in the
page was the other candidate and was rejected: the WebView may slow a minimised
window's timers, which would read as sleep when it was not. On a jump the engine
resets its GPS reference (so the first true fix is not refused against a
position from before the sleep) and emits `computer_slept` with `from` and `to`,
the last moment it ran and the first moment it ran again. The page writes them
as `SUSPENDED` and `WOKE` in `mission_events` at those times (migration 027
widens the table's `CHECK`; RESUMED was not reused because it means the operator
pressed Resume), breaks the route there as at a PAUSE, and says: *"This computer
slept for 22 min during the survey; nothing was recorded. Closing the lid puts it
to sleep."* Coverage gives the stretch the cause ASLEEP, preferred over a scan
fault logged as the lid closed, and its notes say *"The computer was asleep from
18:51 to 19:14 (22 min); nothing was recorded."* A sleep explains only the
stretch it lies in: on the field mission the two silent minutes that ended a
second before the lid closed are not called sleep. The top bar's timer now adds
the whole seconds that actually passed, so it agrees with the duration the
report states.

**A mission recorded before this has no sleep events**, and its report cannot
know. For an unexplained stretch in the middle of two minutes or more, with
neither a fix nor a reading, the line now ends *"as when the computer is asleep
or the app is not running"*: a likeness, not a claim. On the field mission both
its silent stretches (2 min and 22 min) read that way.

**START warns about the lid.** `engine/power.py` reads the active power scheme's
battery lid action with `PowerGetActiveScheme` and `PowerReadDCValueIndex`
(subgroup `4f971e89-…`, setting `5ca83367-…`) from `powrprof.dll`, loaded by its
System32 path, and `GetPwrCapabilities` for whether there is a lid at all;
nothing parses `powercfg` output and nothing writes a setting. On Sleep,
Hibernate or Shut down, START in a field survey says *"Closing the lid will put
this laptop to sleep and stop recording. To keep scanning with the lid closed,
set 'When I close the lid' (on battery) to 'Do nothing'."*, once per mission.
No lid, Do nothing, a rehearsal, or anything that cannot be read says nothing.
The owner's laptop reads lid present, battery action Sleep.

What needs the hardware: a lid-close test on battery mid-survey (the wake toast,
the route break, the coverage note); the START warning, and its absence once the
setting is Do nothing; and a survey across a clock resync.

### v2.0.10: A report a client can read in ten minutes

A real export of one 35-minute survey of 545 networks ran to 151 pages. The
owner's verdict: too much, some of it unusable, much of it hard to read. A
synthetic survey built to the same shape (545 networks from about 334 devices,
the real estimator note templates, the same mix of open, WEP, WPA, WPS and
rogue verdicts, a coverage row with three GPS dropouts) drew 154 pages through
the real builder in Node, 159 with a LAN audit beside it, and showed where they
went:

| Section | Before | After |
|---|---|---|
| Cover, contents | 2 | 2 |
| Executive summary | 2 | 2 |
| Survey coverage (map page not drawn in Node) | 1 | 1 |
| Prioritised findings / rogue AP / WPS exposure | 17 + 4 + 12 | -- |
| Position quality, with the estimator's notes per network | 47 | -- |
| Positions (summary and code legend) | -- | 1 |
| Findings, grouped by issue | -- | 11 |
| Telemetry annexe (landscape, every network) | 64 | 0 |
| Method appendix | 5 | 2 |
| **Total, wireless only** | **154** | **19** |
| **Total, with a 40-host LAN audit** | **159** | **23** |

Most of the 151 pages said the same thing more than once. Each finding was a
row under PRIORITISED FINDINGS; the rogue-AP and WPS ones were listed again in
their own sections; every network was listed a fourth time in the landscape
annexe; and 494 networks had a heading of their own under POSITION QUALITY over
the same four sentences with different numbers in them.

**What changed.** The body is drawn in reading order by `document.ts`:
EXECUTIVE SUMMARY, SURVEY COVERAGE, SUBNET SWEEP COVERAGE, POSITIONS, FINDINGS,
a per-archive NETWORKS or HOSTS inventory, RETEST, and the appendix.

- The executive summary is two pages at most. It holds one table of archives,
  giving when each was recorded, what it covered (duration, route, networks,
  time with nothing recorded, dropouts) and its source. That table replaced the
  TARGETS IN SCOPE list, which repeated it. Below it are the counts, a note on
  what CRITICAL + HIGH counts, and TOP ACTIONS: one row per issue, with how many
  networks or hosts it affects and what to do. TOP ACTIONS replaced the KEY
  CRITICAL FINDINGS box and the remediation matrix, which named the same
  categories twice. Last comes WHAT THIS REPORT CANNOT TELL YOU, a line for each
  limit that applies to this document: coverage gaps, unprobed addresses,
  SUSPECTED findings, unmeasured WPS, positions, ownership and the equipment.
  These limits were each stated once, in their own section, so a reader who
  stopped at the summary met none of them.
- FINDINGS groups findings by issue (`findingGroups.ts`). An access point's
  issue is keyed on the rule's title stem, and a host's on its remedy. Each
  group prints its severity, score, confidence, reason and fix once, then one
  row per affected network or host. A network row gives the position with its
  95% radius, the position codes, and the evidence particular to that network:
  stations seen on an open network, or each rogue indicator with its weight.
  The rogue groups say once that a verdict is not an accusation. LOW and INFO
  are counted by issue and pointed at the CSV. The WPS denominator ("read for M
  of N; the others are unmeasured, not WPS-free") and the rogue "not proof"
  line stay. TOP ACTIONS and FINDINGS read one grouping, so the count in the
  summary is the number of rows in the section.
- POSITIONS replaces POSITION QUALITY. A position's caveat is a one-letter code
  (`positionCodes.ts`): M mirror-ambiguous, S too little travel, R moves with
  the rig, D placed with its device, E lower bound, A approximate, N other note,
  U no position. Each code is explained once with its count, and printed beside
  every coordinate. A note the module does not recognise is coded N rather than
  dropped, and the method's own description is not a caveat. The section comes
  before FINDINGS so the legend precedes the first coordinate.
- The per-network detail the PDF no longer prints is in the exports. That
  covers both mirror candidates and the estimator's sentences with their
  figures. The CSV gains `POSITION_CODES` beside `POSITION_NOTES`, so a row in
  the report can be found and read in full there. The KMZ was unchanged.
- The landscape annexe is gone. A survey of up to 50 networks (`INVENTORY_LIMIT`)
  is still listed, one network per row on portrait pages. Five networks and no
  list would read as a report that forgot them. A larger survey is not listed:
  POSITIONS says so and points at the CSV. Every network with an issue is
  listed under FINDINGS either way. As a side effect, the integrity stamp is no
  longer drawn at y = 283.5 mm on a landscape page 210 mm tall.
- The appendix is two pages. It keeps the tooling table, the severity bands on
  one row, the confidence scale, the rogue-AP method, and the estimators
  actually used. It keeps the 95% radius, the device rule, the limits of the
  positions, the CVE vintage, the capability probe and its callout, and what
  was not covered. Its last paragraph is the integrity statement. The full rule
  score table moved out, because every group now states its score and the rule
  set's name and version point at the CRITERIA panel. Also cut: the signal
  model's constants beyond one line, the radius-to-confidence conversion row,
  the paragraph on an estimator the survey may not have used, and the
  duplicated "not filtered by ownership" and severity caveats.

Nothing honest was cut. The simulated and imported marks, coverage gaps,
unconfirmed severities, the WPS denominator, the "no finding is not secure"
box and the integrity stamp are all still printed and still tested.
`reportPdf.test.mjs` asserts the compact forms: the TOP ACTIONS rows, the
code legend, the absence of per-network prose and of any landscape page, and a
size that follows the findings. One test checks that a 400-network survey with
30 open networks is at most 12 pages, with 30 network rows.

### v2.0.11: Accented names in the report

**What was wrong.** `ascii()` kept ASCII and Thai and printed everything else
as "?", so an SSID such as `Café_Müller_5G` reached the PDF as `Caf?_M?ller_5G`
and a Vietnamese one was mostly question marks. The font that could draw them
was already in the document: Sarabun carries Latin-1, Latin Extended-A and
Vietnamese as well as Thai.

**What was done.** `LATIN_EXTRA_CHARS` (`src/lib/report/archive.ts`) lists
the code points beyond ASCII that both Sarabun weights map, read from the two
fonts' character maps and intersected, not from a list of what Latin usually
needs. A code point the font lacked would print as a blank box, which says less
than "?". `ascii()` keeps them, after composing the string (NFC), so an "e"
plus a combining accent is the one "é" the font has. `thaiFont.ts` draws any
line containing them in Sarabun, by the same one-font-per-line rule as Thai.
No new font, no new code path: a report with only ASCII names is the same file
it was.

**What checks it.** `archive.test.mjs` asserts German, Spanish, Polish,
Romanian and Vietnamese names, the euro sign and ™ survive `ascii()`; that a
decomposed "é" is composed; and that Greek and Cyrillic still become "?".
`reportPdf.test.mjs` draws a report with accented and Vietnamese SSIDs and an
accented target name, and asserts each is printed whole, in Sarabun, on the
cover and in its table cells, with nothing past the margin. A sample PDF was
checked by eye in Chrome's PDF viewer: `Café_Müller_5G`, `Quán Phở Đà Nẵng`,
`Łódź-Gość`, `Señor_Niño™` and a Thai SSID print correctly. A Cyrillic SSID
still prints as "?".

### v2.0.11: The live map without a scale bar

MapLibre's scale bar sat in the live map's bottom-left corner as a light box,
in the same row as KEY, CRITERIA and the ring and filter toggles, and the owner
found it crowded them. It is gone from the live map (`MapView.tsx`). Distances
there are stated in metres by the uncertainty rings and the target drawer. The
archive map (`ReportMap.tsx`) keeps its scale bar, because it is captured into
the PDF figure and a reader of the page has nothing else to measure by.

### v2.0.11: A KMZ that can be read in Google Earth

**What was wrong.** The owner opened a KMZ of a 510-AP survey in Google Earth
Pro and could not read it. Measured from that file:

- 658 placemarks in one flat list, with no folders;
- every name drawn on the map at once;
- 318 access points with no finding mixed in with the rest;
- each of 74 ambiguous positions drawn as a pin named `[CANDIDATE A OF 2]`, a
  diamond named `[CANDIDATE B OF 2 - MIRROR]` and a line;
- 131 hidden networks named by their whole BSSID;
- a 19-line plain-text description under every pin;
- no route, key or summary.

The biggest cause was not in the list at all. 386 of the 510 access points could
not be placed, and each was drawn as its own mark where it was heard: a pile
along the road, each mark implying a radio there. The app's maps have grouped
those for some time (`groupUnresolved`). The KMZ never did. Its marks also used
their own symbols: every access point a circle, the second candidate a diamond,
which on the app's maps means "possible rogue".

**What was done.** `src/lib/report/exports/kml.ts` was rewritten to organise the
document the way the report is:

| Folder | What is in it | At open |
|---|---|---|
| Survey route | the track from `surveyTracksFor`, broken where the GPS dropped out | on |
| CRITICAL / HIGH / MEDIUM / LOW | placed access points, then one folder per issue, with counts | on |
| No finding | placed access points that raised nothing | off |
| Heard, not placed | one dashed ring per spot, by the same grouping as the app; its card lists the members | on |
| Second possible positions | the hollow mark and its line, as one placemark per pair | off |
| Position uncertainty (95%) | one ring per placed access point, by severity | off |

Marks take the app's vocabulary (`apMarks.ts`): colour is the worst finding's
severity and shape is its kind. Hollow is the second candidate. Labels are
hidden until the pointer is on a mark. Each mark has a one-line summary in the
Places panel and an HTML card instead of Google Earth's default balloon. The
document opens with a summary and key and is framed straight down over
everything it draws.

`scripts/make-kml-icons.py` draws the nine icons: four shapes filled and hollow,
and the dashed ring. `check:kmz` now reads the `KML_ICONS` table.

On the survey that prompted it, the file opens with 135 placemarks visible
instead of 658, and none of its names drawn. The KMZ is 84 KB, up from 42 KB.

**What did not change.** Every value is escaped. The cards are CDATA, and each
value is HTML-escaped first, so "]]>" in an SSID cannot end the section; a test
holds that. An ambiguous position still carries both candidates. Nothing
unplaced is drawn as a position.

**The card, second pass.** The owner opened it in Google Earth Pro. The map
and folders were readable, but the card was not. It was a table of eight rows,
then the findings with their fix in grey, then the position written three times
over. The card now answers in the order someone clicking a mark asks:

1. The band names the finding and its confidence.
2. The network's facts are one row of chips. Security is coloured by the worst
   finding about it, and a rogue verdict that is not clear gets a red chip.
3. The fix is the only boxed thing on the card. Any other finding follows it
   under "Also found", named by its issue.
4. The position takes three lines: a status pill and the radius, one sentence
   if it needs one, and the figures in small type.

The heard-here card lists its members under one heading per level. The radius
rings have a card of their own, so they no longer fall back to Google Earth's
balloon.

The document line under the title used to count findings: "45 critical" above
a folder "CRITICAL · 9". The 45 included access points that were never placed,
so the two read as a contradiction. The line now counts placed and unplaced
access points.

The font is Segoe UI or Tahoma instead of Arial, because Google Earth's renderer
spaced small Arial badly ("w as"). That is the reason for the change; it has
not been checked that the change fixes the spacing.

**What has been checked, and what has not.** The owner opened the first pass in
Google Earth Pro, and the folders, marks, route and hover labels worked there.
The second-pass card was built from the real archive and rendered in Chrome. It
has not been opened in Google Earth, and Google Earth's balloon renderer is not
Chrome's: chips with rounded corners and the font change are the parts most
likely to look different there. Google Earth Web has not been tried, because
the survey is not to be uploaded.

### v2.0.12: LAN audit across two adapters

**What was wrong.** The owner plugged in a USB Wi-Fi adapter beside the built-in
one, so the laptop was on two networks, and LAN AUDIT behaved as if it were on
one. Reading the code path by path:

- Only the default route's network was ticked. The other was offered unticked,
  as v2.0.7 decided (above), and nothing on the page said it had been left out.
- Ticked anyway, the second network was barely swept. The UDP ping sweep that
  fills the ARP table, and the NetBIOS, mDNS and SSDP queries, went to the
  primary subnet only. The second subnet's pre-filter read an ARP table nothing
  had filled for it: in QUICK it fell back to .1, .254 and this machine, and
  its scope said every other address was never contacted. What it did probe,
  it probed one host at a time while the primary ran fifty.
- One SSID was shown for the whole sweep: the first connected radio's, which
  need not be the radio in use. It went on the session label and was never
  cleared when the Wi-Fi dropped. CONNECT & AUDIT joined on that same radio, so
  it took the laptop off its own network while the second radio sat idle.
- The engine kept one NEW/GONE baseline per machine. A sweep of one network
  replaced the other's, and the next sweep of the first was "a different
  network" with nothing reported.
- A session recorded the primary subnet and one SSID. RE-SCAN swept that
  subnet alone. COMPARE called every host on the second subnet new or gone
  against a sweep that never covered it.
- An archive was named after the primary subnet. A host's report was labelled
  with the primary's subnet wherever the host was, and was called `NODE: <ip>`.
- Passive capture listened on the Wi-Fi survey adapter from Settings, whichever
  network was being audited, and its header said `ALL`.

**The v2.0.7 decision is reversed.** Every real network with an active default
route's gateway is now ticked, the default route's first. v2.0.7 ticked only the
network in use. That was meant to keep the auditor's own networks out of the
client's results, and the cause of that problem was the virtual adapters, which
stay unticked and marked VIRTUAL. A second real adapter with a gateway is a
network the laptop has deliberately joined, usually the one under audit. Leaving
it unticked lost half the audit without saying so. Ticking it costs one untick
when it is not wanted. The engine now says which networks have a gateway
(`has_gateway`). An engine that does not say gets the old default.

**What was done.**

- **Every swept subnet is discovered the same way.** `_run_scan` sends each
  additional subnet its own UDP ping sweep before the single ARP read, and the
  scope reports it. NetBIOS asks on each subnet's broadcast. SSDP and mDNS go out
  of each adapter, named by its own address (`IP_MULTICAST_IF`). An additional
  subnet's hosts are probed by a pool of `max_threads` workers; STEALTH keeps
  its ten. A subnet swept on its own still says that nothing contacted its
  unprobed addresses.
- **The net context lists every wireless adapter** (`wireless_adapters`). For
  each it gives the name, GUID, SSID, address and network, read by layout in any
  language, and whether the default route leaves from it. The radio described as
  "in use" is that one, not the first connected one.
- **Each subnet has its own SSID**, read when the configurator opens and again
  when the sweep starts. It is shown on the subnet's chip, stored in the
  session, and used in the archive name. The single SSID follows the engine
  both ways, so it is cleared when the machine is on no network.
- **CONNECT & AUDIT joins on the radio that does not carry the default route**,
  preferring one that is free. With one radio it joins as before. The network it
  joined is ticked next time, whether or not it has a gateway. FORGET removes the
  temporary profile from every radio, since the join may have used either.
- **One baseline per subnet.** Each subnet is compared with the last sweep that
  covered it. A subnet with no earlier sweep says nothing, and a different
  gateway on one subnet does not silence the other.
- **Sessions record every subnet** (migration 028, `scan_sessions.subnets`,
  JSON of `{cidr, ssid}`). RE-SCAN sweeps them all again. COMPARE compares only
  the subnets both sweeps covered, says which ones only one sweep covered, and
  counts the changes per subnet. Older rows compare as before.
- **Archives.** `rawData.subnets` lists every subnet with its SSID, and
  `rawData.subnet` is still the primary. A LAN archive is named `SSID · subnet`,
  or `SSID · N subnets` for several. A host's report is `Host <ip>`, labelled
  with the host's own subnet.
- **Passive capture** sends this machine's address on the subnet being viewed.
  The engine listens on the interface that holds that address, and the header
  names the interface the engine reports (`passive_started`).
- The header buttons read START SWEEP, STOP SWEEP and SAVE TO ARCHIVE.

**What was not changed.** Two networks with the same CIDR, one per adapter,
still collapse into one target, and hosts are still keyed by IP alone. 172.31.x
is still dropped as WSL. Wired adapters are listed by `list_sweep_targets`, not
by the net context.

**What has been checked, and what has not.** The engine, front-end and component
suites cover each rule above, with stubbed adapters. None of it has been tried on
real hardware with two adapters. Not yet seen in the field: the multicast
queries leaving by the second adapter, the per-radio join, and the passive
interface found by address.

### v2.0.12: Review of the unreleased changes

A review of everything merged since v2.0.11 found these before any of it
shipped. Each fix has a test that fails without it.

- **SAVE VIDEO could save an empty or cut file as though it had worked.** The
  recorder had no `error` handler and nothing checked that any data came back.
  If the encoder failed mid-recording, the replay played on and the
  0.0 MB file was downloaded with "Saved". The likely trigger is the codec
  string: `avc1.42E01F` is H.264 Baseline level 3.1, which tops out at
  1280x720, and the recorded canvas in fullscreen on a 1080p screen, or at
  125 % scaling, is larger. Now the level is chosen for the frame
  (`h264Codec`). An `error`, a recorder that stops by itself, or an empty
  recording ends the run with a message and saves nothing. The container that
  failed is tried last for the rest of the session, so SAVE VIDEO pressed again
  records WebM.
- **A recorder that could not be made or started was never cleaned up.**
  `compose` stayed on the map's `render` event for the life of the map, and the
  capture track kept running. Everything from the stream on is now undone in
  `finally`.
- **SPREAD was missing from the video.** A ring's root is transparent, so it was
  drawn as one circle with its count. Its spokes, heard dots and centre are now
  drawn.
- **CONNECT & AUDIT re-ticked its network on every read of the list**, and the
  configurator reads the list on every open. A RE-SCAN of another site's sweep
  swept the joined network too, and an untick did not last past the next open.
  It is added once per join now.
- **COMPARE of a sweep from before migration 028 against a two-subnet sweep**
  called every host on the second subnet new, with no caveat. The older sweep's
  subnets are now inferred: the subnet its row names, and any of the other
  sweep's subnets it found hosts on. The result says so, and counts its hosts
  that fall outside.
- **A subnet's SSID could stay null in the session row.** A null stored at START
  was taken over the network context the engine had sent since. A name learned
  later reached only the page's copy, not the row, so History and COMPARE
  showed the subnet unnamed.
- **After a two-radio CONNECT & AUDIT, passive capture listened on the
  auditor's own network.** The join uses the radio without the default route,
  but the subnet picked for the operator is the default route's. It now listens
  on the joined network until a subnet chip is clicked.
- **One engine test failed whenever the whole suite ran in one process.**
  `test_scan_health.py` restored the `_run_wait` staticmethod as a plain
  function, so every later loop received `self` as its stop event. CI runs each
  file separately and never saw it.

Not yet tried in the app: whether this WebView2 accepts the higher H.264
levels, and the WebM fallback after a failure.

### v2.0.13: A review of the whole code

A second review read the whole code rather than the latest changes. Everything
it found was older than v2.0.12. Each fix has a test that fails without it.

**What the reports said**

- **Samba was reported as Windows 7, with EternalBlue and BlueKeep.** Samba's
  NTLM server sends a fixed version block, 6.1 build 0, and the SMB read turned
  it into "Windows 6.1 build 0". A Linux server or NAS with 445 open therefore
  got CRITICAL Windows 7 findings. No Windows release has build 0, so that
  block is no longer read as a Windows version, and `_nt_version` refuses it
  too.
- **A downloaded CVE snapshot dropped OpenSSL findings across series.** Fixes
  are grouped by the first two version numbers, so 1.0.1 and 1.0.2 shared one
  group, and the 1.0.1 fix (1.0.1t) was stamped on the 1.0.2 entry: 1.0.2g read
  as fixed. A fix below an entry's own first affected release is no longer
  applied to it. This happens when the snapshot is merged, so a snapshot
  already downloaded is repaired too. The release after a lettered version is
  now the next letter (1.0.2u, then 1.0.2v), and the same for OpenSSH's p
  numbers.
- **A stop of more than 30 s was drawn and archived as a GPS dropout.** The
  heartbeat written while standing still went to `gps_logs` only, so the
  in-memory track had a gap at every red light: a dashed bridge on the live
  map, a missing leg in the debrief distance, and "a GPS dropout of over 30 s"
  on the archive's map, while the PDF, read from `gps_logs`, said there were
  none. The heartbeat now repeats the last point in the track as well.
- **GPS took dead-reckoning positions from RMC.** GGA quality 6 was refused, but
  RMC with status A and mode E (u-blox's dead reckoning) was accepted, and kept
  the last real GGA's HDOP beside it. RMC now needs a measured mode where the
  receiver sends one, and keeps a GGA quality only from the same or the
  previous epoch.
- **A line cut short became a position on the prime meridian.** `readline()`
  returns what arrived before its timeout, pynmea2 takes the checksum as
  optional, and a missing E/W read as longitude 0. Only lines whose checksum
  is right are parsed, and a fix needs both hemispheres.
- **The PDF survey figure counted mobile devices as unplaced radios** and said
  the receiver had not moved far enough to place them. They are left off the
  figure and out of its counts, as everywhere else, and the caption says how
  many.
- **The LAN CSV left out findings not filed under a host's IP**: a rogue DHCP
  server (a network finding) and the web paths filed under `host:port`. A
  `host:port` joins its host's row; anything else gets a row of its own.
- **One survey's WPS reading was replayed as every survey's** (migration 029).
  WPS stayed on the shared `access_points` row when 022 moved the rest per
  mission, so a later survey that found WPS off took an earlier one's finding
  away. It is now recorded per mission. Older missions keep the shared reading
  only if it was taken during them.
- **A /16 narrowed to a /22 lost "the rest was not swept".** The picker offers
  the narrowed /22, and the engine saw a /22 asked for and recorded no
  narrowing. It now recognises an adapter's narrowed range, and the narrowing
  is no longer carried over from one sweep to the next.

**What was lost or held up**

- **Passive capture lost hosts while its tab was not shown.** Its listeners
  lived in the PASSIVE view, and the engine sends a host's first sighting once.
  They are in the router now (`src/lib/engineEvents/passive.ts`).
- **HALT in DEEP could take a minute, and lose the run's completion.** The only
  stop check came after the port probes; reverse DNS, TLS, UDP and SMB followed.
  They now check before each phase, and a stopped primary waits no longer than
  a secondary's grace for its workers. A stopped run with a session sends its
  completion even after a new sweep started, and HALT completes the session row
  itself, since the page drops another session's events. A second Stop no
  longer clears the first one's id.
- **A Wi-Fi adapter plugged in after Start was never used.** The loop said it
  was retrying every 5 s but only re-read the interface found at Start. It
  looks for one again on each retry.
- **A Wi-Fi loop that died left the GPS port open**, so the next Start was told
  the port was in use, "most often LOCKON itself". The abort now stops the GPS
  as Stop does. A Stop and a quick Resume can no longer let the old run's port
  search take the new run's port.

**Smaller**

- Two DHCP servers behind one relay, or pointing at the same boot server, are
  told apart by their server identifier (option 54), not `siaddr`.
- A cleartext-login redirect is followed only to the same host and port;
  `http://192.168.1.10` no longer matched a target of 192.168.1.1.
- RETRY on a failed basemap left the vehicle blank and the scanning ring off.
- The target drawer's RSSI line dropped a new selection's first reading.
- Distances and averages of longitude are taken across the antimeridian.
- A `findings` row belonged to whichever survey saw the issue last (migration
  030); deleting that survey deleted it for the earlier one too. Nothing reads
  the table yet, but each row now belongs to one mission or sweep.

**A second read of these fixes** found five smaller things, fixed with them:

- A halted run still reading ipconfig could give the next sweep its "rest of X
  was not swept" note, or write over the next sweep's own. Each run now keeps
  to its own mapping.
- HALT records the host count shown at the click. Hosts already on their way
  are saved after it, so when the next sweep has started by the time the
  halted run completes, the halted row is counted again from the saved hosts.
- A measured sighting with WPS off kept the WPS version of an earlier one. The
  version now goes with the rest of the reading, on the mission's row and the
  shared one.
- A GGA quality was kept beside an RMC position only within 1.5 s, which
  blanked the HDOP between GGAs on a receiver that sends them every few
  epochs. It is kept for 5 s.
- The survey figure counted mobile devices only when they had a coordinate,
  and the tables counted all of them.

Not yet tried in the app or on hardware: the GPS changes on a u-blox receiver,
the late Wi-Fi adapter, and migrations 029 and 030 through the app. Both
migrations were applied to a copy of a real 159 MB database in under 0.1 s.

### v2.0.13: Untrusted input, and a database that keeps growing

A fourth review looked at what comes from outside the app and at what changes
as the database grows.

**What comes from outside**

- **An imported archive could take the whole app down, on every visit.** Only
  six keys were checked for presence. `open_ports: "22"`, a null access point
  or a route point at latitude 500 threw while the page was drawn, the one
  error boundary around the app replaced every screen, and the Reports page
  selected the same archive again after REINITIALIZE. Imports are now checked
  field by field (`src/lib/report/normaliseArchive.ts`): wrong types are
  converted or dropped, coordinates off the globe are removed, a future
  timestamp is set to the import time, and the toast says how much was
  corrected. The archive pane has its own boundary with DELETE THIS ARCHIVE,
  so an archive stored before this cannot do it either, and a coverage row
  stored with text figures still formats.
- **An imported archive's mission id read this machine's data.** The report map
  and the PDF drew this machine's route and coverage for that id. An imported
  archive now uses only what it carries, and its CVE date is not printed for a
  merge that includes local archives.
- **Names with invisible characters.** An SSID with a right-to-left override can
  display as another network's name, and one with a zero-width space looks the
  same as the original. On screen, in popups, the KML and the CSV, invisible
  format characters are now shown as a marker such as `⟨U+202E⟩` (the PDF
  already printed "?"). The evil-twin scoring groups names by what they
  display as, so such a copy is compared with the network it copies, and a
  name that displays as another's but is a different string is an indicator
  of its own (`lookalike_ssid`, methodology version 6). Look-alike letters
  from another script are not caught.
- **One odd ARP packet broke passive capture's results.** An ARP whose hardware
  address is not Ethernet gave a bytes MAC, and every later summary failed to
  serialise. Only a 6-byte address and a dotted IPv4 address are kept.

**A database that keeps growing**

- **A delete rewrote the whole file, even during a survey.** Deleting a mission
  or a sweep ran VACUUM at once: 7.7 s on a 255 MB test database, holding the
  file while the survey's writes, which are not retried, waited behind it.
  While a survey, a sweep or a passive capture is running, the rewrite is left
  for the next start (`reclaimSoon`); the rows are gone at once either way.
  Deleting an archive now gives its space back in the same way.
- **Every start read every archive's data.** Fifty archives were 37 MB parsed
  and held for the session. The list now reads a small digest per archive
  (migration 031) and an archive's data is read when it is opened, with the
  six most recent kept in memory: 159 ms and 36.9 MB became 4 ms and 15 KB.
  Older rows get their digest the first time they are listed.
- **The archive drawer scanned all of `scan_logs` twice.** It counts from
  `mission_access_points` now. A network heard without a signal reading now
  counts toward its mission.
- **A deleted mission left its networks behind** in `access_points`. They are
  deleted with it unless another mission still names them. `idx_scan_bssid`,
  which no query reads, is kept: the foreign key check on that delete uses it
  (120 networks took 75 ms with it, 14.7 s without).
- **The live track was redrawn in full on every fix.** It is redrawn at most
  once a second, or less often when a draw is slow, and always ends on the
  latest track. A draw still costs more as the track grows.
- **The dashboard counters re-assessed every access point on every batch.**
  Only new or changed ones are assessed now.

Not yet tried in the app: the first start that fills in the digests on a real
database (migration 031 itself ran on a copy of one in 0.01 s), and the
deferred reclaim at the next start after a delete during a survey.

### v2.0.14: The follow-ups left after v2.0.13

Four of the five things v2.0.13 knowingly left alone; the fifth, look-alike
letters, has its own section below.

- **The live route no longer costs more with every hour driven.** v2.0.13 only
  limited how often the whole route was redrawn. It is now drawn as two parts:
  an older part sent again about every 500 fixes, and a tail of at most about
  500 fixes sent on every fix (`src/lib/map/trackSplit.ts`). The two parts meet
  only at a fix with three clean fixes either side, so spike removal,
  smoothing and gaps never reach across the join, and the parts joined are
  exactly the whole route drawn at once (a test checks this on random routes
  with gaps, pauses and spikes at and around the join). Per fix: 0.3 ms at
  20,000 and 100,000 points, from 30 ms and 117 ms; the older part costs
  13–73 ms once every ~500 fixes. The throttle is gone, so the route follows
  every fix again. Not yet seen on a real map: where the parts meet, the line's
  rounded ends overlap, which may leave a dot slightly more solid than the
  90 %-opaque line about every 500 fixes.
- **The Past Surveys drawer reads each mission's HIGH RISK count from the
  mission.** It used to send every (mission, network) row to the window to judge
  them, 11 MB at 30,000 rows. Migration 032 stores the count with the version of
  the rules it was judged by, and triggers clear it whenever a row it depends on
  changes, the shared network row included, so the stored number cannot drift
  from a fresh count. A count that raced a sighting is returned but not stored.
  `tests/apRisk.test.mjs` pins a digest of the rules' answers, so a change to
  the rules that forgets to raise the version fails. On a copy of a real
  database the counts are identical and the drawer reads 0.01 MB instead of
  3.7 MB. Measured on a 250,000-row database, the triggers add nothing
  measurable to a survey's writes.
- **Networks left behind by deleting a mission before v2.0.13 are removed**
  (migration 033), the same rule `deleteMission` uses: 163 of 5,801 on a real
  database, in 12 ms. No reader needed them.
- **The PDF prints a character no font in it draws as its code point**,
  `<U+1F337>`, instead of "?" per UTF-16 unit. Two networks named with
  different emoji were both "??Home"; about 20 names on a real database carry
  one.

Migrations 032 and 033 were also applied through sqlx's own migrator to a copy
of a real database: the earlier 31 checksums matched, and the triggers exist
and fire.

### v2.0.14: Look-alike letters in network names

v2.0.13 grouped network names by what they display as, but "HOME" with a
Cyrillic or Greek capital O in place of the Latin one displays as "HOME" too,
and it was still compared with nothing. The evil-twin scoring now reads a name
through a table of 72 Cyrillic and Greek letters that look like Latin ones,
taken from the Unicode confusables table (UTS #39, `confusables.txt` 18.0.0)
and kept in `engine/scanner/evil_twin.py` with no new dependency. Names that
read the same are grouped, and a name written with those letters, beside a name
in a script it does not use, carries `lookalike_ssid` (methodology version 7).
The Latin original is never the one marked, a Russian or Greek name with no
Latin look-alike heard beside it is not marked, and two identical names are
one network.

Not caught: Latin look-alikes ("rn" for "m", "0" for "O", "I" for "l"), which
would set ordinary names beside each other; other scripts (Armenian,
Cherokee); and a Latin copy of a Cyrillic or Greek network's name. A genuine
Cyrillic name heard within 30 s of an unrelated Latin name that reads the same
is grouped with it and marked: SUSPECTED on that indicator alone, more if the
two also differ in encryption.

### v2.0.15: Dependency advisories and a test that timed out under load

`cargo audit` had never been run on the Rust host. It found nine advisories;
eight are fixed by updates the existing version ranges already allow:

- **libsqlite3-sys 0.30.1 → 0.40.0** (RUSTSEC-2026-0459, a CVE in the bundled C
  SQLite). Our own dependency on it was pinned to 0.30 (it is reached for the
  authorizer in `src-tauri/src/sql_guard.rs`); sqlx-sqlite 0.9.1 accepts up to
  0.40, so the pin moved there and both resolve to the same crate, as before.
- **serde_json 1.0.157** (three advisories), **url 2.5.9**, **crossbeam-epoch
  0.9.21**, **tokio 1.54.2**, and **plist 1.10.5**, which brings **quick-xml
  0.42** (two advisories; plist reaches it through tauri-utils, at build time).
- Left: **rkyv 0.7.46** (RUSTSEC-2026-0235) is in `Cargo.lock` but is built
  for no target (`cargo tree -i rkyv --target all` prints nothing): an optional
  dependency the lock lists and nothing compiles.

npm: six patch updates within the declared ranges (vite 8.4.4, maplibre-gl
6.22.0, framer-motion 15.0.3, @tauri-apps/cli 2.13.1, @types/react,
@testing-library/user-event); `npm audit` and `pip-audit` on the engine's lock
found nothing.

`tests/components/trackBridges.test.tsx`'s 530-render live-route test took
about 1.2 s alone and 6-7 s beside the other files on a busy machine, past
vitest's default 5 s; it failed that way three times in one day and passed
alone each time. It now has 30 s. `.vitest/`, `.pytest_cache/` and Claude
Code's agent worktrees are ignored; `check:ci` fails on a file git ignores, so
a stale `engine/.pytest_cache` in the tree fails it locally.

### v2.0.15: SAVE VIDEO quality

SAVE VIDEO recorded one quality: the map's canvas as it is on screen, at
8 Mbps. A small choice beside the button now sets how sharp, and so how big,
the file is, and the line under the bar says what this window would record:

| Quality | Frame | Bitrate | Up to about |
|---|---|---|---|
| Standard | the canvas scaled down to 1280x720 (never up) | 4 Mbps | 30 MB a minute |
| High (default) | the canvas as on screen, as before | 8 Mbps | 60 MB a minute |
| Sharpest | the map drawn at up to twice the screen's pixel ratio | 20 Mbps | 150 MB a minute |

The frame is the map's canvas, so a sharper video cannot come from bitrate
alone. Sharpest raises MapLibre's pixel ratio (`setPixelRatio`) for the
recording and sets it back in `finally`, whatever happens, to no override, so
the map goes on following the screen; pinning today's ratio would stop that
when the window moves to another monitor. It stops short of twice where the
canvas would pass MapLibre's 4096-pixel side or the frame H.264 level 5.1
(36,864 macroblocks, about 4096x2304), so a 1080p map at 100 % becomes a
3840x2160 video. Every quality is capped at level 5.1 by scaling the frame
down, so the codec string always names a level the frame fits. Markers, the
vehicle and the caption are placed in CSS pixels and scaled to the frame, so
they sit where they are on screen and keep their size against the map at any
quality. The choice is kept in `uiStore` with the vehicle, the only other
preference that outlives the session.

The sizes are ceilings: the bitrate is the encoder's target, and a map that
barely changes often comes in under it. Not tried in the app yet: whether this
laptop's graphics keep 30 frames a second at Sharpest (a stutter would show as
a jerky vehicle, not a wrong timeline, since the recording is real time), and
how each looks and how big it comes out in the WebView's own encoder.

### v2.0.15: Sweep targets on 172.31.x, and two adapters on one range

Two things v2.0.12 left alone in the list of networks a sweep is offered.

- **172.31.x and 100.64/10 are decided by the adapter, not the range.** Every
  address there was dropped as WSL or Tailscale, but 172.31.0.0/16 is AWS's
  default VPC range and part of the 172.16/12 many offices use, and some ISPs
  give CGNAT addresses on the LAN side: an auditor on such a network could not
  sweep it. The Sweep Configurator now lists every adapter's network and leaves
  the virtual ones unticked, whatever their range, so WSL on 172.31.x is offered
  marked VIRTUAL as WSL on 172.28.x always was, and a real adapter there is an
  ordinary network. A sweep given no list (and the segmentation check before any
  sweep) reads plain `ipconfig`, which prints adapter headings but no MAC; there,
  an address in those ranges is left out only when its heading names a virtual
  adapter (vEthernet, WSL, Tailscale, VMware...) or, off Windows, when no adapter
  can be named. Nothing else that path does changed.
- **Two adapters on one range are one row that names both.** The second one
  vanished from the list. Windows sends every probe to a range out of one
  adapter, so there is one sweep, and the row is now the adapter it goes through
  (asked of the routing table by connecting a UDP socket, which sends nothing),
  with the other listed under it (`also_on`). When the two are shown to be
  different networks that share the range -- a different gateway on each one's
  default route, different SSIDs, or one virtual and one real -- the row says the
  other network is not swept and that disconnecting the adapter the sweep goes
  through is how to audit it. Otherwise it says "Swept once, through ...", which
  is true either way. The same gateway address is not taken as one network: two
  home routers are both 192.168.1.1, so only a difference counts. A sweep's SSID
  (chips, session, archive) is now the adapter it went through, not the first
  radio found on the range.

Not done: binding each probe to an adapter so both networks could be swept in
one run; it would rebuild the sweep for a case one disconnect solves. Two
networks on one range that differ in nothing read here (both wired, or wired
and wireless, behind gateways with the same address) are not told apart, and
the row claims only that the range is swept once. `arp -a` lists every
adapter's table, and the sweep reads them all, so a host the other adapter
already knew can still appear in such a sweep. Ranges that overlap without
being equal (a /22 on one adapter, a /24 inside it on another) are two rows, as
before.

Not yet tried on real hardware: two adapters on one range. The route read and
the per-route gateways were checked on this machine with one network up; the
second USB radio was not joined to anything.

### v2.0.15: A second Wi-Fi adapter scans too

Windows scans one adapter about every three seconds, and no faster however the
interval is set (measured in December: 1, 2 and 3 s all gave a ~3 s cycle). At
driving speed that is a few readings per access point. A survey now also scans
with every other Wi-Fi adapter the machine has, each on its own thread, with
nothing to set: the adapter chosen in Settings is the first, and a USB adapter
plugged in mid-survey joins within 10 s.

- **More readings.** The survey loop itself, stationary, 90 s each (BE200 +
  TP-Link MU-MIMO USB): one adapter 37 readings a minute of 8 access points,
  both 199 a minute of 22. The BE200 heard little that evening: it was also
  carrying Windows' Mobile Hotspot, which leaves a radio less time to scan.
- **On one signal scale.** Two adapters do not report the same strength for
  the same beacon, and the localizer turns strength into distance and pins an
  access point at its peak. So each extra adapter's readings are put on the
  first adapter's scale (`engine/scanner/adapter_cal.py`): whenever both hear
  the same access point within 2 s by the OS's own receive times, the
  difference is a sample, and the offset is the median of the latest 150, per
  band. Measured that way the USB adapter was +2 dB on 5 GHz and -4 dB on
  2.4 GHz; paired by read time it had looked like +17 dB, which is why it is
  measured on every survey and not written down. A band's readings are held
  back until it has 8 samples (about 40 s on the bench); a band the first
  adapter never hears alongside is published unadjusted after 30 s.
- **Only readings with a receive time.** An extra adapter's readings come from
  the WLAN API alone, since its receive time is what pairs them and places
  them on the route; the PyWiFi fallback has none, so an adapter that only
  answers through it adds nothing.
- **The first adapter stays in charge.** Scan-health checks, the "adapter
  disconnected" message and the GPS fix it reads are the first adapter's;
  while it is missing the others pause, since its message says nothing is
  recorded until it is back. An extra adapter pulled out is said once, as a
  toast (`extra_adapter`), and the survey carries on.
- **Two threads publish.** `_publish_aps` (the rogue-AP cache) and the shared
  `ApTracker` (trend and peak) are each behind a lock.

Not yet tried on a drive: how much the second adapter adds at speed, and how
steady the offsets stay as the access points change.

### v2.0.16: The replay bar in one row, and its count under MAP FILTER

The replay bar grew up to five lines under its controls: the quality's frame
size and MB a minute, "Recording at 60×: keep this window open", the saved
file's name and size, the GPS dropout and missing-times notes, and "Positions
are the final estimates". Each came and went with the state, so the bar rose
and fell over the map, and most of it was not needed most of the time. It is
one row now, the same height whatever is happening:

- **The quality** says what it costs in the choice itself
  (`Standard · up to 720p · ~30 MB/min`); the frame this window would record
  is in its tooltip.
- **Recording started, saved, cancelled or failed** is a toast (the app's
  `lockon:toast`, which AppShell shows): info, success, or an error that stays
  longer.
- **The caveats** are marks beside the clock with their text on hover: NO FIX
  (amber) while the replay is in a GPS dropout, ⚠ when the archive has no GPS
  times or some access points have no first-heard time, and ⓘ beside the count
  for what the positions are.

The video already showed only what MAP FILTER kept: its frames are the map's
canvas and the DOM markers on it, and both are drawn from the filtered set.
But the count beside the bar and in the video's caption counted every access
point in the archive, so a RISK replay of 140 networks said "981 / 1084 APs
heard" and read as though the filter did nothing. Both now count within the
filter and name it ("3 / 140 RISK APs heard"), from the same rule the dots and
the unplaced circles use (`passesFilter` in `ReportMap.tsx`), read on each
frame so a filter changed mid-recording is followed.

### v2.0.16: The README as an overview, and the docs brought up to date

The README had grown to 450 lines of detail. It is now a page that says what
the program is, what it does, how to start and where to read more; everything
it carried moved, unchanged, to `docs/FEATURES.md`, which `check:docs` reads
like the others. The v1 screenshots and the install illustration are gone, to
be replaced with ones of v2; the Jegan banner stays, cut from 19 MB to 4 MB
(880 px wide, 10 frames a second, 64 colours).

A read of every doc against the code found these out of date, and fixed them:
SECURITY still described the SNMP community strings and default logins that
v2.0.7 removed; the engine commands were 33, not 35; the migrations 33, not 27;
the engine events 56, not 55; ARCHITECTURE still named GPR and an 802.1Q VLAN
discovery that sends no 802.1Q frames; the GPS pipeline left out the settling
gate; and the second Wi-Fi adapter and the replay bar were described nowhere
outside this log (now in PLAYBOOK, INSTALL, GPS_AND_SURVEY and
TROUBLESHOOTING). INSTALL's digest table is newest first throughout.

### v2.0.17: Review of what v2.0.14 to v2.0.16 added

A cold review of everything merged since v2.0.13 found these. Each fix has a
test that fails without it.

- **A second adapter plugged in mid-survey published on its own scale at
  once.** Its readings are held back for up to 30 s while the offset is
  measured, but the 30 s was counted from when the calibrator was made, at
  START. An adapter plugged in a minute or more later skipped the wait, and
  every band went in uncalibrated until 8 pairs had built up. The wait now
  starts at the adapter's first reading on each band. It also starts again,
  for every band not yet calibrated, when the adapter is plugged back in or
  carries on after the first adapter was missing: counted from the first
  reading only, an adapter pulled out ten seconds into its wait came back to a
  wait already over, though it had paired nothing in between.
- **A survey started with no adapter could scan the one plugged in twice.**
  With no first adapter there was no GUID to tell an extra one from, so the
  watch for extra adapters (every 10 s) could start one on the adapter the
  first loop (every 5 s) was about to take. Both then scanned it, every reading
  was published twice, and it was calibrated against itself. The watch now
  waits for a first adapter, and an extra adapter that becomes the first stops
  its own scan.
- **A band published uncalibrated was said nowhere.** The calibrator recorded
  it and nothing read it. It is now a warning in the engine log and a toast
  (`extra_adapter`, state `uncalibrated`), once per band a run (Start or
  Resume to Pause). What has been said is kept by the run's calibrator, not
  by the adapter's loop, which said it again on every replug.
- **A reading on no known band could end the second adapter's scans.** A
  frequency outside 2.4, 5 and 6 GHz has no band. Its reading waited like any
  other, then went in on the adapter's own scale with a band of None, and the
  bands to report could not be sorted with None beside "5G": the adapter's loop
  ended, and the watch started it again every 10 s with a new "Also scanning"
  toast. No offset can ever be measured for such a reading, so it is now held
  back for good.
- **A second adapter's batch could arrive after `scan_stopped`.** Stop joined
  only the first Wi-Fi loop and the GPS loop. An extra adapter's loop that had
  seen its run live could wait on the publish lock and publish afterwards, or,
  after a quick Stop and Start, into the new run's rogue-AP cache.
  `_publish_aps` now checks the run under the lock, and Stop waits for a batch
  being published before it says the survey stopped. Start left such a loop a
  window: it set `scanning` first and gave the new run its number only after
  the GPS port had opened (seconds, for a Bluetooth receiver), so meanwhile the
  stopped run looked current again and its batch went into the caches Start
  had just emptied. The new run is now numbered before `scanning` is set. The
  first test of the ordering called `_wait_for_publishing()` itself, and the
  suite passed with both calls to it and the extra loop's `run=run` removed;
  the tests now go through `_handle_stop_scan`, a Wi-Fi loop that dies, and an
  extra adapter's loop, with another thread holding the publish lock.
- **Evil twin v7 could mark the network a look-alike imitates.** Grouping by
  skeleton compared every name of one reading with every other for all the
  indicators, so the original was the odd one out whenever the copy was the
  secured one or on more common hardware: an open Latin "HOME" beside a WPA2
  copy with a Cyrillic O came out LIKELY as an open clone, and an open
  "Starbucks" on Cisco beside an open look-alike on Espressif went from CLEAR
  to SUSPECTED by its vendor. Version 8 compares only the name written in
  look-alike letters across the names it reads as; every other AP is compared
  with those that display as its own name does, as in version 6.
- **The H.264 level was chosen by frame size alone.** A level also caps
  macroblocks a second and the bitrate. At 30 fps, Sharpest on a 1200x700 map
  at 125 % (a 3000x1750 frame) was tagged 5.0 and is over 5.0's rate; a
  2560x1440 map at 150 % was tagged 5.1 and is over 5.1's; and a small
  Sharpest frame was tagged 3.1, whose bitrate cap is 14 Mbps, at 20 Mbps.
  `h264Codec` now takes the frame rate and bitrate into account, with levels
  4.1, 4.2 and 5.2 added. Whether this WebView2's encoder refused the lower
  tags was never seen; a stream over its level is what an encoder may refuse.

Left as they are: the extra adapters share one calibrator a run. With three
or more adapters their offsets mix, and one starting makes the others'
uncalibrated bands wait again. An adapter swapped mid-run for a different
model starts from the offset measured for the first, until its own pairs make
up most of the latest 150 (Pause and Resume measures afresh). One calibrator
per adapter would answer both; two extra adapters, or a swap mid-drive, are
rare enough not to.
### v2.0.17: A weekly dependency audit, and what the docs still had wrong

Every dependency advisory fixed so far (#89, #96) was found by someone running
`cargo audit` or `npm audit` by hand during a review. CI runs on a push or a
pull request, so an advisory published between two changes waited for the next
review. `.github/workflows/audit.yml` now runs `npm audit`, `cargo audit` and
`pip-audit` against the lock files every Monday and on any pull request that
changes one, and a failed scheduled run emails the maintainer.

- Each job reads lock files only and builds nothing; the Python lock files pin
  by hash, so `pip-audit --no-deps --disable-pip` audits the Windows packages
  on Linux without installing them.
- It fails on a known vulnerability. cargo audit's notices (unmaintained,
  unsound, yanked) are printed but do not fail it: several have no newer
  version to move to and would fail every week.
- RUSTSEC-2026-0235 (rkyv 0.7.46) is ignored by name. It is in `Cargo.lock`
  through an optional `rust_decimal` feature nothing enables, and
  `cargo tree --target all -i rkyv` prints nothing. The ignore is guarded: a
  step runs that same `cargo tree` and fails the job if rkyv ever appears.

A read of the docs against the code found four more claims out of date:
TROUBLESHOOTING called Linux support experimental, though there is no Linux
build and the engine reads Wi-Fi through the Windows WLAN API; `wifi.py`'s
scanner said the same; FEATURES still said an accepted default login is
reported, which only an archive from before v2.0.7 can show; and CI's step
names said 27 suites and 43 engine files where there were 31 and 44. The step
names no longer carry a count; `docs/TESTING.md` holds the checked ones.

The LAN audit screenshot in the README showed the simulator's default position
in the top bar, a real place in Bangkok. That text is now `[redacted]`, like the
addresses beside it.
### v2.0.17: A check of position accuracy on a real drive

Every accuracy figure in the docs comes from the simulator, whose radio model
is the estimator's own inverse. `scripts/field-accuracy.mjs` measures the
estimator against the real world instead: drive past access points whose
positions you know, end the mission, write their positions in a CSV, and run
it. It adds nothing to the app or to the survey. How to use it is in
[AP_LOCATION_METHODS §4g](AP_LOCATION_METHODS.md#4g-measuring-accuracy-on-a-real-drive).

- **It reads the database, not an export.** An archive keeps each access
  point's final position and drops the readings behind it
  (`archivedAccessPoint`), so nothing exported can be estimated again. The
  readings are in `scan_logs`.
- **It runs the app's own replay.** `getMissionData`, which opens a mission
  from Past Surveys, is bundled with esbuild the way the test scripts bundle
  `src/`, with its `./database` import swapped for a read-only connection. The
  readings reach `estimateLocation` exactly as in the app: positioned readings
  only, merged into cells and capped, through the baseline and
  moving-transmitter gates and the device pooling. The script re-implements
  none of it.
- **It does not open the database the app's way**, because that writes:
  `getDb` turns on WAL, closes interrupted missions and may VACUUM. With no
  `-wal` file beside the database, it opens the file as immutable, because a
  plain read-only connection to a WAL database leaves `-wal` and `-shm` files
  in the app's folder. With one, the app may be open and rows may still be in
  the WAL, so it uses SQLite's read-only connection, which reads them.
- **The replay leaves an old position in place.** An access point heard in a
  mission only without a GPS fix keeps the position on its shared row, which
  another mission may have stored. The script counts the readings itself and
  refuses that access point, rather than score a position this drive did not
  produce.
- **It prints no coordinates.** Output like this gets pasted into issues, so
  each access point is named by its note and the last two octets of its BSSID.
  `--reveal` prints the rest.

`tests/fieldAccuracy.test.mjs` writes a drive through the app's own writers,
in open ocean, and holds the script to the replay's positions, its refusals,
its summary and its silence about coordinates. No field figures have been
recorded yet.

Writing it found one fault in the report. Trilateration ends a fix it
converged on with its own description, "Least-squares fit of modelled ranges;
converged.", and that note was missing from the ones that qualify nothing
(`BENIGN` in `src/lib/report/positionCodes.ts`), so every such fix carried
the caveat code N, "Other note", in the PDF and the CSV. The grid's description
was on the list from the start, so only trilateration chosen in Settings showed
it. A test now takes the notes from the real estimator, for both solvers, so a
change to their wording fails there rather than in a report.
### v2.0.17: A database backup in one click

Keeping a copy of the surveys meant finding `ewac.db` under AppData and copying
it by hand, with its `-wal` file or with the app closed, or the copy could miss
the latest writes. And an uninstall answered Yes deletes that folder, with any
copy kept in it. Settings → Local Data now has a **Database backup** row with
one button, BACK UP NOW.

- **Where.** Downloads, where every export already lands. Not Documents, which
  is often synced to OneDrive, while the app promises the data stays on the
  machine. Not the app's own folders, which the uninstaller can delete.
- **The name.** `LOCKON-EWAC-backup-2026-12-18-143005.db`, local time. A taken
  name gets `-2`, `-3` and so on. The copy is written into a new
  `….db.partial` file and renamed when it is complete, by a rename that
  refuses to replace a file, so a file already there is never written over.
  SQLite says an interrupted `VACUUM INTO` can leave a corrupt file. If the
  app is closed during a backup, which the uninstaller does when it closes the
  app, what is left is a `.partial`, never a file named like a finished backup.
- **How.** `VACUUM INTO`, by the host on the SQL plugin's own pool. It copies
  from one read transaction, so the copy is consistent, and a survey keeps
  writing meanwhile: a test holds a write open during a backup, and the backup
  neither waits for it nor contains it. Freed pages are not copied, so rows a
  delete removed are not in the copy even before the space is reclaimed. The
  copy is flushed to disk before the size is reported.
- **The guard still holds.** `sql_guard.rs` refuses `VACUUM INTO` on every
  connection, because the page must never write a file. The backup takes a
  connection out of the pool for good, tells only that connection's guard the
  one file name, and closes it. The page still cannot write that file, or any
  other, during a backup or after it, and the backup's connection cannot write
  any other file. The commands take no argument: the host picks the folder and
  the name, and remembers the file for SHOW IN FOLDER.
- **What the row shows.** While it runs, the button is disabled and reads
  "Backing up…". Then the size, the name, the full path and SHOW IN FOLDER, or
  the error in plain words, such as no free space. Only this session's last
  result is kept, and nothing is persisted.
- **Restore stays manual** (docs/TROUBLESHOOTING.md): close the app, move
  `ewac.db` and its `-wal` and `-shm` files aside, copy the backup in as
  `ewac.db`, and start the app.
- **Explorer** is opened by one helper (`src-tauri/src/explorer.rs`), which
  OPEN FOLDER for the basemap now uses too.

Not yet tried in the built app: the button itself, SHOW IN FOLDER on a path
with spaces, and how long a 250 MB database takes. A full `VACUUM` of a 255 MB
test database took 7.7 s; a copy should take about as long, without holding up
the survey's writes.
### v2.0.17: The web exposure check, reviewed

A review of the web exposure check found that it could miss a whole server,
asked for one URL that changes the server, and called runs complete that were
not. Changed:

- **The scheme is read from the server.** A TLS port asked in plain HTTP
  answers a 400 ("The plain HTTP request was sent to HTTPS port") or resets
  the connection. Every path got that answer, so nothing could be found. The
  check now runs over HTTPS when the first answer says so, and over HTTP when
  an HTTPS handshake is answered in plain text. A port that redirects every
  path to HTTPS on the same address is checked there, and each finding names
  the port it was found on. The result carries `scheme`, `url` and
  `scheme_note`, and the panel shows them. A scheme the caller chose is kept.
  The vulnerability scan's header check (Server, X-Powered-By, clickjacking)
  asks a port in the scheme this check found it speaking, where it went by the
  port number and skipped a TLS service on 9090 without a word.
- **The same answer to every path is not a result.** One redirect, 400, 421 or
  5xx for every path, including those that cannot exist, read as a clean run.
  It is now incomplete, and the caveat names the status and the redirect
  target.
- **No request to `/actuator/heapdump`.** A GET there makes a Spring Boot
  process write a dump of its memory: a side effect, and a large download. The
  check reads `/actuator` instead and grades what its index lists: a heap dump
  CRITICAL, env, configprops and jolokia HIGH, the rest MEDIUM. Nothing listed
  is called. A test fails if any request goes to the heap dump.
- **Incomplete when any path went unanswered.** It meant "nothing answered",
  so a run with one path timed out was complete and its empty table read as
  clean. The vulnerability scan lists such web ports in `ports_incomplete`,
  not among the ports examined. The drawer names them, and the PDF lists them
  under WHAT THIS REPORT CANNOT TELL YOU.
- **One deadline per request.** Each request has 10 s from connecting to its
  last byte. One thread watches them and shuts a socket down when its time is
  up or STOP is pressed. Before, the timeout was per read, so a server that
  sent its headers a byte at a time held a worker as long as it liked, and
  STOP waited for every request in flight.
- **Validators.** A byte order mark or UTF-16 no longer hides a file. A body
  cut at the 8 KiB read limit is judged on its whole lines. Secret key names
  match whole parts of the name: `author` and `passiveMode` are not secrets,
  `db_pass` and `AWS_SECRET_ACCESS_KEY` are. A JSON config that names no
  secret is LOW, not MEDIUM. A fourth baseline ends in `.json`, because
  servers route that shape apart.
- **Ranges.** Every request asks for its first 8 KiB (`Range: bytes=0-8191`),
  and a 206 is read like a 200. A database dump, SQLite file or archive states
  its size and date from the headers.
- **New checks, each with a strict signature.** Directory listings on `/`,
  `/.git/`, `/backup/` and `/uploads/` (entries counted, names withheld). The
  debug pages of Django, Rails, ASP.NET and IIS, read from the answer to a
  path that does not exist. The Werkzeug console at `/console`: HIGH, and
  CRITICAL when its page says it asks for no PIN; nothing is entered. The
  Symfony profiler. `.git-credentials` (host names only), ed25519 and ECDSA
  keys, and SQLite files. 58 paths now, from 46.
- **A remedy per file.** The rule set printed one remedy per grade, so an
  `.env` and an SSH key said the same thing. A web finding now keeps the
  engine's remedy for its file. Rule set 11 (`METHODOLOGY_VERSION` 10 to 11)
  adds `web_debug_console` (HIGH, 80) and `web_debug_console_open` (CRITICAL,
  95). No earlier score changes.
- **Port 3000** (Grafana, and Node and Rails development servers) is in DEEP:
  37 TCP ports.
- **Wording.** A finding said a file was "publicly readable". It now says
  readable without logging in, from this network: nothing showed the internet
  can reach it.

Left out: a retry with the host name for virtual hosts, reading an OpenAPI
index, and a per-host guess at whether HTTPS is available. Each adds requests
or guesses for little gain.
### v2.0.18: BACK UP NOW, reviewed

A review of the database backup found nothing wrong with the copy itself: it
is a consistent snapshot, the write permit stays on one connection, and no
file is overwritten. It found these around it:

- **The wipes did not mention the copies.** The uninstall prompt told someone
  passing the machine on to answer Yes, and PURGE said it deleted every row,
  while full copies of the database sat in Downloads. The prompt, PURGE's
  review and its result, and the Local Data card now say that
  `LOCKON-EWAC-backup-*.db` in Downloads is not deleted, and to delete it by
  hand. `check:installer` fails if the prompt stops naming that pattern, which
  it reads from `src-tauri/src/backup.rs`.
- **SHOW IN FOLDER on a path with a space opened Documents.** Rust quotes an
  argument with a space in it as a whole, so Explorer was given
  `"/select,C:\Users\John Smith\…"`, which is not its `/select` switch. Now the
  argument goes to Explorer as written, with only the path in quotes
  (`src-tauri/src/explorer.rs`). A test passes the argument through `cmd.exe`
  and compares what arrives, for a path with a space, an apostrophe, a comma
  and Thai letters. OPEN FOLDER gives Explorer a folder, not `/select`, and was
  not affected.
- **A damaged database read as a failed copy.** SQLITE_CORRUPT and
  SQLITE_NOTADB from `ewac.db` itself said "SQLite could not write the copy",
  which points at Downloads at the moment a backup matters most. They now say
  that `ewac.db` is damaged, that no backup was made, and to copy `ewac.db`,
  `ewac.db-wal` and `ewac.db-shm` out by hand. Tests damage a database's pages,
  and give the backup a file that is not a database; nothing is left in
  Downloads either way.
- **A moment's lock threw the finished copy away.** Antivirus, the search
  indexer or a sync client can hold a new file briefly. The final rename
  failed, and the complete copy was deleted. A sharing or access-denied error
  is now retried five times over about 1.5 s first. A test holds the file
  with no sharing for 300 ms, and the copy still gets its name; with the
  retries taken out, it fails.
- **The restore steps are on the card.** It pointed at
  `docs/TROUBLESHOOTING.md`, which the installer does not install, so an
  offline laptop had nowhere to read them.
- **Docs.** A copy cut short can also leave SQLite's `.partial-journal` beside
  its `.partial`; delete both. The copy goes wherever Windows says Downloads
  is, which can be redirected, synced to OneDrive, or cleaned by Storage Sense.
- **A test for a folder named `O'Brien ณัฐ, x`.** The permit is an exact match
  on the name SQLite hands the guard, and that works today; the test keeps it
  so.

Not changed: the sweep comparison the same review found (port 3000 shown as
opened between a v2.0.16 and a v2.0.17 DEEP sweep) is another change's.
SHOW IN FOLDER has still not been pressed in the built app; the test checks the
argument Explorer is given, not Explorer.
### v2.0.18: A copy of the database before an update changes it

An update that adds a migration rewrites the database in place, once, when it
first starts. If that went wrong, the only copy from before it was one the
operator had made. Now the app makes one itself, with nothing to set up.

- **Only when a migration is pending.** The copy is made when the database on
  disk lacks one of the migrations this version brings: a version missing from
  `_sqlx_migrations`, or tables with no `_sqlx_migrations` at all. No database
  (a first start), one that is up to date and one from a newer version are
  left alone. The list is the one `lib.rs` gives the SQL plugin, so a new
  migration needs nothing else.
- **Before the SQL plugin migrates.** tauri-plugin-sql 2.7.0 migrates in its
  setup, inside `Builder::build`, and tauri 2.13.0 sets plugins up in the order
  they are registered. The copy is a plugin registered after single-instance,
  so a second copy of the app, which exits there, copies nothing, and before
  the SQL plugin. A test reads `lib.rs` and fails if the order changes.
- **The same way as BACK UP NOW.** `VACUUM INTO` a new `.partial` file, then a
  rename that never replaces a file, on a read-only connection of its own that
  the SQL guard lets write that one file and no other. A database left with a
  `-wal` by a crash is copied whole, and a test shows that neither file
  changes by a byte.
- **The name.** `LOCKON-EWAC-backup-2026-12-19-091500-before-v2.0.18.db`: the
  BACK UP NOW pattern, so the uninstall prompt and the notes on PURGE cover it
  too, and the version about to change it.
- **The newest three are kept.** After a copy is made, older copies named
  exactly that way are deleted. A BACK UP NOW copy, a renamed copy, a
  `.partial` and anything else are never touched; a test puts each of them
  beside the copies.
- **A failure never stops the update.** No Downloads folder, a full disk or a
  damaged database: the update goes ahead, the reason is printed to the host's
  stderr like its other messages, and Settings → Local Data shows it where the
  copy's name would be. If a copy was made and the update then fails, the
  startup error names the copy.
- **What it costs.** Start waits for the copy, about as long as BACK UP NOW
  takes (a full `VACUUM` of a 255 MB test database took 7.7 s), and only once
  per update that brings a migration.

Not tried in the built app: an update over a real database. The Rust tests
run each case against SQLite files in a temporary folder.
### v2.0.18: The field accuracy check, reviewed

A review of `scripts/field-accuracy.mjs` found that its summary could count
one access point several times, and that it took some impossible truth files
at their word. No field figures had been recorded with it, so none changes.

- **Devices, not BSSIDs.** The app places all the networks of one device
  together (`resolveDevices`), so a truth file that listed an access point's
  2.4 GHz, 5 GHz and guest BSSIDs weighed it three times in the median, the
  90th percentile and the coverage count. A probe with four BSSIDs of one
  access point and one other printed "5 of 5 placed". Rows the replay put on
  one device (its `device_id`) are now counted once (`foldDevices`), and the
  output says which rows those are, and how far apart the truth file puts them
  when that is over 10 m. Which rows are one device is the app's call, not a
  second rule in the script. §4g says to list one BSSID per access point.
- **The mission.** The default was the newest mission that heard any of the
  truth's access points, so a short survey after the drive that caught one of
  them once was the one scored. It is now the mission that heard the most of
  them, the newer on a tie.
- **Impossible rows.** A decimal comma (`47,5`) parsed as latitude 47 with the
  rest in the note, `0x10` read as 16, and a swapped latitude and longitude was
  scored as an error of some 12,900 km. Whole degrees and anything not written
  as a plain decimal are refused, and so is a row more than 10 km from every
  reading of its BSSID in the mission, each with how the columns go.
- **Files as Windows writes them.** A UTF-16 file, which Windows PowerShell
  5.1's `>` writes, failed every line; rows of commas under an Excel table
  refused the file; a quoted BSSID was refused. All three read now, and a
  UTF-16 file without a byte order mark is named as that.
- **A crash fit to paste.** An unexpected error printed the whole error
  object, about 66 KB: the bundled app code as a `data:` URL, and file paths
  with the user's name in them. It now prints the message and the first frame
  in `scripts/` or `src/`, with the user's folders said as `%USERPROFILE%` and
  the like (`describeCrash`).
- **Which code made the figures.** The header and the JSON name the app
  version and the commit, and say when `src` or `scripts` differ from it.
- **Smaller.** Each method is named as Settings names it as well as by its id.
  `--help` wins over a bad flag. `--list --json` is refused rather than
  ignored. The look for a `-wal` file is taken again after the immutable open,
  in case the app started in between.

§4g also says how to take the true positions: indoors a GPS receiver is often
10 to 50 m off, as large as the errors being measured, so take them outdoors at
the nearest wall or from a plan.

### v2.0.18: Real data out of the repository, and the README shots checked

A review of what the public repository holds found real data in it. Three test
fixtures held an ISP-default SSID and a university's, the BSSIDs of a home mesh
and of an office router with its extender, and the development laptop's
`ipconfig /all`: its adapter MACs, private and Tailscale addresses, tailnet name
and host name. The simulator named its estate after a real university's acronym,
including the planted rogue's "open clone of" it, and its neighbours after three
ISPs. Two tests used a real road and district as names, and this log listed the
laptop's virtual adapter addresses. All of it is made up now, keeping what each
test exercises: netsh's layout, two TP-Link OUIs and the locally administered
bit, the hypervisor prefixes that mark an adapter virtual, Tailscale's
100.64.0.0/10. Other MACs are RFC 7042 documentation addresses. Earlier commits
still hold the old values; rewriting history is a separate decision.

The README screenshot tools (`scripts/readme-shots/`) could let this machine
into an image four ways, and the preview engine used the real CVE data:

- **netsh's code page.** The joined network's name came from netsh in the
  console's code page, so a Thai or accented name read as `?` and matched
  nothing. netsh now runs in PowerShell with the console in UTF-8 for that one
  call, and the text comes back as Base64. If that fails, no shot is taken.
- **Matching.** Names were matched in one case only. They are matched in any
  case, inside Thai text, but not inside a longer English word. IPv6 addresses
  and MACs with dots or no separator are found too.
- **A shot after a render.** A redact step came before the shot, and a render
  in between put the real text back. A shot now redacts, lets the page render,
  looks again and looks after the capture, and writes no file if it finds
  anything.
- **The report.** `report_spread.py` now checks the text of the pages it
  renders (`check-text.mjs`) and renders nothing if one of these is there.
- **CVE data.** A preview engine read the real CVE snapshot, and UPDATE NOW in
  it replaced that snapshot. Its data folder is in `.readme-shots/` now, as its
  log already was.

`tests/readmeShots.test.mjs` (14) and `test_readme_shots_build.py` (3) hold
these; taking out any one fix turns its test red. Not covered: text drawn as
pixels, such as the map, and the time zone the report prints. The tools' README
says so. A run against the preview app is still to be done by hand.

### v2.0.18: The web exposure check, reviewed again

A second review of the check found that a throttled or failing server read as
a clean run, that one malformed header ended the check and could leave the
vulnerability scan on SCANNING for good, and that the catch-all comparison
could take minutes a port. Changed:

- **429 and 5xx are not answers.** A path answered 429 (a rate limit) or 5xx
  was counted as tested, so a server refusing half the paths was complete
  with nothing exposed. Such a path is now not tested: the run is incomplete,
  `paths_refused` counts them, and the caveat names the statuses ("the server
  refused or failed: HTTP 503"). Nothing is retried. 429 for every path is one
  uniform answer, like a 5xx.
- **A header the check cannot read is passed over.** A Location with an
  unclosed IPv6 bracket made `urlsplit` raise ValueError, and a Last-Modified
  with a twenty-digit year raised OverflowError. Either ended the run; in the
  vulnerability scan the thread died, `vuln_scan_completed` was never sent, and
  the drawer stayed on SCANNING and refused another scan. Both are guarded,
  each port's checks are caught on their own (a web port that raises is listed
  incomplete with the error), and the completion is sent from a `finally`.
- **The comparison takes linear time.** difflib's ratio grows with the square
  of the bodies' length: a catch-all whose rows came in a new order every time
  took two seconds a comparison and minutes a port, and STOP waited for each.
  Two bodies are now the same page when they share 90% of their
  four-character pieces (a Dice coefficient over the two multisets); for a few
  characters changed, the two measures agree to a hundredth or so. STOP is
  read between comparisons. Tokens (20 or more characters of base64's
  alphabet, letters and digits both) are flattened like hex ids, so an API
  that stamps a base64 request id on every answer is a catch-all, not a
  readable `/config.json`.
- **Validators.** A quoted `.env` value may run over several lines (a PEM
  key), and those lines no longer count against the rule that most lines are
  assignments. htpasswd accepts `$1$`, yescrypt (`$y$`), `{SSHA}` and nginx's
  `{PLAIN}`, still on every line; `{PLAIN}` is CRITICAL, the passwords
  withheld. A secret is told by its value's shape as well as its name (a URL
  with a password in it, so `DATABASE_URL` counts; a PEM key; Laravel's
  `base64:` key), and a key made for the browser is not one: a Firebase web
  config's `apiKey`, a Stripe `pk_` key, fetch's `credentials: "include"`.
  Every `url`, `pushurl`, `[url]` rewrite and `http.extraheader` of a git
  config is read, where only the first `url =` was, and a remote is shown
  without its user information (cut at its last `@`) or its query.
- **The vulnerability scan has a STOP.** Its button refused every click while
  it ran, and a slow server could hold it for minutes. It now stops the scan,
  like the trace's button: between ports, and in a web exposure check's
  requests. The completion carries `halted`, which the drawer states, and a
  web port never reached is listed incomplete with `reached: false`. STOP on
  one port's web exposure button stopped every port of the host; it now names
  its port.
- **STOP edge cases.** Nothing is asked once STOP is pressed (the plain-HTTP
  root page was). A STOP after the last path no longer says "stopped before
  every path was requested" beside 58 of 58; a path being judged when STOP
  comes is not counted as tested; a STOP during the HTTPS follow-up is
  reported as a stop, not as "the server did not answer".
- **The drawer and the report.** An incomplete run with no finding read
  NOTHING EXPOSED, even at 0 of 58; it now reads NO FINDING (INCOMPLETE), and
  the count is PATHS TESTED out of every path in the check. A second start's
  "already running" was read as the running check's error, which turned
  SCANNING into ERROR and took its STOP away; the run now stays. A port is told
  the host serves HTTPS only when another port does (8443 in plain HTTP was
  told so by itself). A meta refresh to HTTPS counts as a redirect. The
  report's appendix counts the web ports the vulnerability scan checked (it
  called application-layer testing out of scope when only the scan had run
  the check), the limits line names refusals and a stop, and a later scan that
  examined a port settles an incomplete drawer run there. The CRITICAL
  rationale no longer says a memory dump was returned: the heap dump endpoint
  is read from the actuator's index and never called. Only the wording
  changed, so `METHODOLOGY_VERSION` stays 11.
- **One service, one run.** A vulnerability scan of 80 and 443, with 80
  redirecting to 443, sent 443's 62 requests twice; a complete HTTPS run is
  now reused. A caveat about a redirect that names each path quotes what the
  targets share, not a baseline's path that cannot exist.

Left out: the rule that every path must get the same answer before the run is
called uniform stays all or nothing. A port that answers dot-files 403 and
redirects the rest to HTTPS still reads complete, and that run does not ask
its HTTPS side; deciding by the majority of paths is a design change. A 401 with
Basic authentication over plain HTTP raises nothing: that needs a new rule and
a new rule set version.

### v2.0.18: Network names, a second adapter's few pairs, and COMPARE, reviewed

A review of the survey path, evil-twin grouping and the LAN sweep comparison in
v2.0.17 found these. Each fix has a test that fails without it.

- **A name not written in UTF-8 lost its octets.** The WLAN API path decoded
  SSIDs with `errors="replace"`, so every octet run UTF-8 cannot read became
  U+FFFD. Two made-up Thai names in TIS-620, "ร้านข้าว" and "ร้านซ่อม", came
  out as one name, and so did two Chinese ones in GBK; an open network beside
  an unrelated secured one was flagged as its evil twin. PyWiFi's path kept
  such a name one character per octet, so one network had two names, by path.
  `wlan_api.ssid_name` now names octets for every path: as UTF-8 where they
  are UTF-8, one character per octet where they are not, marked
  `_ssid_not_utf8`. Such a name is trimmed of ASCII whitespace only (0x85 and
  0xA0 are letters or trail bytes in those code pages), and the rogue-AP
  scorer compares it only with the same octets: folding it would fold octets
  (TIS-620 ญ is the soft hyphen in Latin-1, and ณ a superscript three).
- **Only format characters were invisible.** The scorer dropped category Cf
  alone, so "CORP-GUEST" with a variation selector, the combining grapheme
  joiner or a Hangul filler added was a name of its own and compared with
  nothing, where with a zero-width space it was marked. Unicode's 4,174
  default-ignorable code points are dropped now, listed rather than taken by
  category (Thai vowel and tone marks are Mn, as the variation selectors are),
  and the Braille blank reads as a space. Evil twin methodology version 9.
- **A band with a few pairs went in on its own scale.** After the 30 s wait, a
  band short of 8 pairs was published unadjusted: seven pairs showing the
  second adapter 17 dB hotter were thrown away, and the band went in 17 dB hot
  until the eighth came. It now goes in on the median of the pairs it has,
  refined by each later one, and unadjusted only with none. The toast gives the
  number ("only 3 times") where it said the adapters had heard nothing in
  common.
- **COMPARE called port 3000 opened across the upgrade.** The ports were
  narrowed only when two sweeps used different modes, and taken from the
  running version's lists, so a DEEP sweep from v2.0.16 against one from
  v2.0.17 listed Grafana on 3000 under PORTS OPENED with nothing said. A sweep
  now records the ports it probed (migration 034, `scan_sessions.probed_ports`)
  and only the ports both probed are compared, in one mode too. A sweep
  recorded before that is taken to have probed what every version did in its
  mode (DEEP has not changed since v1.0.0 but for 3000), and the result names
  the ports left out.
- **A missing first adapter looked back while it was read again.**
  `_netsh_enrichment` cleared `adapter_missing` before asking the WLAN API, and
  a second adapter's loop reads the flag from its own thread, so for as long as
  the call took it scanned and published while the survey said nothing was
  being recorded. The flag is now set once the call has answered.
- **A second adapter's reading with no receive time was published every
  cycle.** It pairs with nothing and is never the same reading read again, so
  after the wait one cached reading went in each cycle on the adapter's own
  scale. Its PyWiFi readings were already refused for that reason; its WLAN API
  ones now are too.
- **A survey started with no adapter heard every adapter's scans.** Its scan
  notifier was opened with no GUID and kept so once an adapter was found, so
  with a second adapter beside it the first loop's wait ended on the other's
  scans and counted the other's failed scans as its own. It now listens to the
  adapter found.

Left as they are: an adapter plugged back in under a new GUID still counts as
another adapter, the review's minor items, and the leaks in pywifi itself.
netsh hands over names Windows has already decoded, and they never name an AP
in grouping, so the netsh fallback is unchanged.

### v2.0.18: The retest delta reads what each sweep probed

COMPARE was made to read the ports a sweep records (migration 034, above). The
retest delta asks the same question of a baseline and a retest, and still read
the answer from the lists of the version making the PDF. Each fix has a test
that fails without it; no migration.

- **A finding on a port the baseline's sweep never probed was NEWLY FOUND.**
  A DEEP retest from v2.0.17 that found a service on port 3000, against a DEEP
  baseline from v2.0.16 that never asked about 3000, printed it as new since
  the baseline; so did a DEEP-only port, a UDP port or an OS-inferred advisory
  against a QUICK or STEALTH baseline. The baseline's session id names its
  sweep's row, and such a finding now goes to a group of its own, NOT CHECKED
  IN THE BASELINE: a fifth count beside NEWLY FOUND and a list after it, with
  one line on why it is apart (nobody looked for it then). The row's list is
  read, else what every version probed in its mode, in which DEEP's 3000 is
  only "maybe" and does not count. With no session, its row gone, or a mode
  with no list, the finding is NEWLY FOUND as it was.
- **A DEEP retest from before v2.0.17 was taken to have re-checked 3000.**
  The retest's sweeps were read by mode through this version's lists, so a
  baseline finding on 3000 was NO LONGER SEEN after a sweep that never probed
  it. Each LAN archive's session id now leads to its sweep's row, read the same
  way, and the finding is NOT RE-CHECKED. An archive whose row is gone, or that
  was imported (its id names a sweep on the computer that recorded it), is read
  from the mode it records, through the same frozen list.

The frozen list stays in `sweepCompare.ts`, kept by protocol now, since
`udp/161` and TCP 161 are different services; the retest reads it through
`portsProbedBy`, and COMPARE's results are unchanged. findingsDB's own copy of
the port lists is gone, and the drift check holds what a sweep records against
the engine instead.

Left as they are: a host the baseline's sweep did not reach (another subnet, a
stopped sweep) is still NEWLY FOUND, and web exposure, WPS and inspection
findings are untouched.

### v2.0.18: Web exposure answers in bulk, and Basic authentication over plain HTTP

The two items the second review of the check left out. Each change has a test
that fails without it; both review cases run against loopback servers.

- **A server can answer in bulk.** "Every path got the same answer" was all or
  nothing. A port 80 that answered dot-files 403 and redirected everything
  else 301 to HTTPS on the same address gave two answers, so the run read
  complete, 58 of 58 tested, nothing found, and the HTTPS side was never asked.
  So did a device that sent every path 302 to its login page but answered the
  paths ending in a slash 301. Bulk is now judged by the answers to paths that
  are not dot-files (no part starts with a dot), the two such baselines among
  them; a request with no answer has no vote. When more than half of them are
  a redirect, 400, 421, 429 or 5xx, every such answer tested nothing about its
  path, a dot-file's too, and is counted as asked, not tested. Half or fewer
  changes nothing: a directory's trailing-slash 301 is an answer. A stopped run
  is not judged.
- **Most paths sent to HTTPS are followed there**, to the port most of the
  redirects name, as when every path was. The result keeps what the first port
  served itself (a real `.env` it answered 200, its login page in plain HTTP)
  beside what HTTPS served. The HTTPS run was returned alone, which would now
  drop them: the panel, the `findings` table and the archive all take the
  completed list, though each had been shown as found. In the panel such a
  finding carries its port, "(PORT 80)", since it is not at the URL the panel
  names. An HTTPS port that redirected every path to itself was followed to
  itself, every path asked twice; it is not followed now. The vulnerability
  scan still asks 443 once.
- **The caveat counts what it says.** A bulk run that does not move to HTTPS is
  incomplete and says how many requests got which answer and where they were
  sent: "55 of 58 request(s) got 302 to http://10.0.0.5/login.html and 3 got
  301 to http://10.0.0.5/...; those paths were not tested." When every request
  got one answer the wording stays, and PATHS TESTED reads 0/58 beside it,
  where it read 58/58. The report's limits line gives the new reason.
- **HTTP Basic authentication over plain HTTP** is `web_cleartext_basic_auth`,
  MEDIUM (50), CONFIRMED, rule set 12: a 401 whose `WWW-Authenticate` offers
  Basic, at the root or on the one same-host page the root redirects to. The
  header is split at the commas outside quoted strings, so Basic is found in
  any case, after a Digest challenge or in a second header, and a Digest realm
  that mentions Basic is not it. One finding per port, so the fingerprint is
  `<port>:web_cleartext_basic_auth`; the evidence names the status and the
  scheme, not the realm, which is the device's own text. No request is added.
  No earlier score changes; the archive list recounts its HIGH RISK counts once
  under the new version, and they come out the same.

The CRITERIA panel lists the rules that rate an access point, and the report's
method appendix lists no rules at all. Neither has a LAN service rule, so the
new one is in neither, like `web_cleartext_login`, and both stay as they are.
The appendix did say the rule set was "listed in full" in the CRITERIA panel,
which was true of the access-point rules only. It now says the panel lists
those, and that a rule for a host or service is stated with the issues it
raised, under FINDINGS: each one's group gives its score, why and fix.

Left out: a Basic challenge on any other path is not looked for, and a 429 is
not retried.

### v2.1.0: The copy before an update, reviewed

A review of v2.0.18 found five ways the copy made before an update could be
lost, or fail with nobody told. Each is fixed here, with a test that fails
without the fix.

- **A retry keeps the copy from before the update.** sqlx runs each migration
  in a transaction of its own and stops at the first that fails, so the next
  start finds one still pending and copies a database the earlier migrations
  have changed. With the newest three kept, the fourth start deleted the only
  copy from before the update. The first copy made for the running version,
  the oldest by the time in its name, is now kept whatever its age; the newest
  three are kept as before. From the second start on, the startup error and
  Settings → Local Data name that first copy as the one from before the
  update, and the new one as a copy made at this start, which may already hold
  some of the update. A test runs five starts against one database, the second
  migration failing, and finds the first copy still there without its table.
- **A copy renamed to keep is never pruned.** Pruning read any name that began
  with a time and `-before-v`, so `…-before-v2.0.18-KEEP.db`, `…_keep.db` and
  `….pre-incident.db` counted as the app's own. Only a name the host writes is
  read now: a version of three numbers, then nothing or `-2` to `-99`, then
  `.db`.
- **A finished copy is kept when another program holds it.** The rename at the
  end was retried for about 1.5 s, and then the complete copy was deleted: a
  virus scanner or a sync client that held it longer lost it, and before an
  update the update went ahead without one. The rename now waits as long as
  the copy took, at least 1.5 s and at most 30 s, with pauses that grow to a
  second. If it still fails, the copy stays under its `.partial` name and the
  message says where, and to remove `.partial` to use it: BACK UP NOW shows
  SAVED with that note, and the copy before an update is named with it. Only a
  copy that could not be written is deleted.
- **What a copy cut short left is deleted, and named.** The copy runs before
  any window exists, so a slow one looks like a start that hangs, and ending it
  left a `.partial` and a `.partial-journal`, up to the database's size, that
  nothing deleted or named. Before the next copy before an update the host
  deletes those it named itself: a `.partial` only when it is empty or its
  journal is still beside it, since SQLite deletes the journal when the copy
  commits, and a journal once its `.partial` is gone. A test puts BACK UP NOW's
  leftovers, renamed copies, a folder and a finished copy beside them, and all
  of those stay. INSTALL.md says no window appears until the copy is finished,
  which on a slow disk can take minutes. The uninstall prompt and the Local
  Data note name `LOCKON-EWAC-backup-*.db.partial`, and `check:installer` now
  fails if the prompt stops naming it.
- **A failed copy is a warning when the window opens.** It was in Settings →
  Local Data only, until the app closed, and the next start has nothing to copy
  and says nothing. The window now opens with a warning that says why, and that
  BACK UP NOW makes a copy. It sits above the toast and stays until it is
  dismissed, once per window, because the engine's own warnings at start take
  the toast within seconds. The host writes no log of its own, so no log line
  was added. The startup error after a failed migration also says when no copy
  was made.

Not tried in the built app: a real update, a copy held by a real virus
scanner, or a copy cut short by ending the app. The Rust tests hold the file
open themselves and run against SQLite files in a temporary folder; the warning
is tested in the real AppShell under jsdom.

### v2.1.0: A quoted git remote, an unclosed `.env` quote, htpasswd comments, and STOP

A review of the engine code v2.0.18 changed found these in the web exposure
check and in what the vulnerability scan reports after STOP. Each fix has a
test that fails without it.

- **A quoted git remote gave its password away.** git writes a value with a
  `;` or `#` in it in double quotes, so a remote whose password had one read
  `url = "https://deploy:...@host/app.git"`. The value was taken with its
  opening quote and no user information was found: the remote went into the
  evidence and the description whole, password and all, and so to the
  drawer, the archive and the PDF, graded HIGH where an embedded credential
  is CRITICAL. A value is now read as git reads it: what stands in double
  quotes as it is, `\"` and `\\` as escapes, and a `;` or `#` comment after
  it outside quotes. One difference: a `;` or `#` inside an unquoted word is
  kept, where git starts a comment, since git never writes such a line and
  a password typed into one would be cut in half, its first half shown. User
  information is also taken out of every URL a shown remote holds, not only
  at its start. `[url]` rewrites and `http.extraheader` are read as before.
- **An `.env` with a quote that never closes was not reported.** A quoted
  value may run over several lines since v2.0.18, and a quote no later line
  closed made the whole file rejected: a password that starts with a quote
  (`DB_PASSWORD='...`) or a Windows path whose last backslash escapes the
  closing quote (`LOG_DIR="C:\logs\"`) hid an `.env` holding `DB_PASSWORD`
  and `AWS_SECRET_ACCESS_KEY`. v2.0.17 reported both. That line is now a
  value on its own, as v2.0.17 read every line, and reading goes on from the
  next, so a PEM value after it is still one value. Prose with a stray quote
  is still rejected, by the rule that most lines are assignments. Where each
  quote closes is worked out in one pass, so a file of unclosed quotes is
  not read again for each of them.
- **One commented htpasswd line hid the file.** nginx documents
  `name:password:comment`, and Apache reads the password up to the next
  colon. The comment was taken after `{PLAIN}` only, and every line has to
  be an account, so one commented apr1 or bcrypt line meant no finding at
  all, in v2.0.17 too. It is taken after every hash format now; every line
  must still be an account with a hash.
- **STOP misreported which web ports were checked.** A web port can be
  checked before its turn, through another port's redirect (80 to 443), and
  that run is kept. STOP during port 80's header check listed 443 "stopped
  before this port was checked" (`reached: false`) beside the `/.env` found
  on it; the PDF's limits line named 443 among the web checks that did not
  test every path, and the appendix did not count it. STOP after a port's
  own exposure check had answered every path, before its header check, left
  the port in no list at all: its findings were reported, and with no other
  web run the appendix called application-layer testing out of scope beside
  them. Both are now listed incomplete with `reached: true` and
  `exposure_complete: true`, "Every path was tested for exposed files; the
  scan was stopped before the header check.", and the kept run stands, with
  nothing asked again. The drawer says the port's response headers were not
  checked, where it said it was not fully checked for exposed files; the
  limits line leaves the port out, and the port settles an incomplete
  drawer run there, as an examined port does; the appendix counts it.

Found while fixing these, and not among the review's findings: six line
patterns began `^\s*` under multiline matching, and `\s` runs on across
newlines, so a `/.git/config` or `/.htaccess` of 8 KiB of blank lines took
1.5 to 2 seconds of CPU to read, with the GIL held, and the
`http.extraheader` pattern read the spaces after its `=` as two runs around
an optional quote, which took the same spaces in turn: one `extraheader=`
and 8 KiB of spaces took over 0.3 seconds. A line's indent is now spaces and
tabs, the second run starts only after a quote, and a test times every
validator on these bodies.

These change what is detected and how a stop is reported, not a rule:
`METHODOLOGY_VERSION` stays 12.

Left out: a port whose paths were only partly asked through another port's
redirect when STOP came is still "not reached" on its own turn; the partial
run is reported as the first port's, incomplete.

### v2.1.0: Text from devices: a KMZ, half a surrogate pair, an accent, and names not in UTF-8

A review of v2.0.18 that fed the app hostile names and banners found the first
four of these; a review of the engine changes found the accent. Each fix has a
test that fails without it.

- **One SSID could make a KMZ unreadable.** XML 1.0 refuses U+FFFE, U+FFFF and
  half a surrogate pair, and the KML's two escapes removed only the C0
  controls, so one beacon whose name ended in the octets EF BF BF left a
  document a strict parser refuses whole. `visibleText` now marks every code
  point that is not a character as it marks the invisible ones
  (`Depot⟨U+FFFF⟩`), wherever it marked those (lists, map popups, the CSV, the
  KML), so two names differing only there stay two. `xmlEscape` and
  `escapeHtml` then take out anything XML 1.0 still refuses (`NOT_XML_CHAR`).
  The C0 controls are removed as before, not marked. A test reads the KML with
  a strict XML parser.
- **A device's banner could keep a host out of the database.** The engine
  writes an undecodable byte in a banner as `\udc80`, `JSON.parse` makes that
  half a surrogate pair, and the Tauri IPC refuses any command that carries one
  (serde_json). An Elasticsearch answering with such a version was listed live,
  and its host, ports and findings were never written: Scan History and Sweep
  Comparison did not have it. Every string in an engine message is now made
  well-formed where the message arrives (`parseEngineLine`), half a pair
  becoming U+FFFD. The banner quoted in a CVE finding was cut at 120 UTF-16
  units and an event's detail at 500, which can split an emoji the same way;
  both are cut by code point. The rule set is not bumped: no score, severity or
  wording changes. The test stubs for SQLite and `invoke` now refuse what the IPC
  refuses, so a test can fail where the app did.
- **A name not in UTF-8 was joined as another network.** Such a name is listed
  one character per octet, and CONNECT & AUDIT wrote the profile for that
  string's UTF-8: TIS-620 octets B7 B4 CA CD BA became ten octets nothing
  broadcasts, the join timed out, and the operator was told a wrong passphrase
  looks like this. A name of more than 16 such octets was refused as longer
  than 32. The scanner now publishes the octets with the access point
  (`ssid_hex`, absent for a UTF-8 name), the join sends them, and `wlan_join`
  writes the profile, checks the length and names the profile by them,
  refusing octets that are not the listed name's. The join is confirmed by the
  octets the WLAN API reads; connected under a name only netsh could read, it is
  kept and called unverified, not a wrong passphrase. A UTF-8 name is joined as
  before. In an archive the field is the only change.
- **An invisible character between a letter and its accent hid a copy.** NFKC
  ran before the invisible characters were removed, so "Café-STAFF" written
  "e", the combining grapheme joiner (or VS16, or a zero-width joiner), then
  U+0301 kept "e" + U+0301 after the joiner went, where the real name has "é":
  an open copy beside the secured network was CLEAR, score 0, where without the
  joiner it is CONFIRMED, 90. The name is now folded again once they are out; a
  name without one is folded as before, Thai names included. Evil twin
  methodology version 10.
- **A command piped with a byte-order mark was refused.** The app never writes
  one, but four lines in an engine log began with U+FEFF, from commands piped
  by hand, and each was answered "Invalid JSON". A leading U+FEFF is now
  skipped (`parse_command`).

Left as they are: a saved Windows profile for a name not in UTF-8 is still
looked up by its listed name, which is not how Windows names it, so such a
network is joined with its passphrase; and an access point replayed from a past
mission has no octets, because the database does not store them (that would
need a migration), so it is joined by its listed name as before.

### v2.1.0: STOP, the weak cipher families, the CVE data's age and the sweep docs

From the review of v2.0.18 (LAN core: findings 3, 4, 6 and 8, and idea 3).
Each fix has a test that fails without it; no migration. The rule set stays at
12: no rule or score changes.

- **STOP left the stopped run's queued port probes running.** QUICK and DEEP
  hand every port of every host to the shared pool of 128 at once, and STOP
  stopped only new hosts. In the review's simulation 2,932 probes of a stopped
  run started in the 11 s after STOP, and the next sweep's first probe waited
  behind them. A queued probe now checks its run first (`_probe_port_for_run`)
  and returns at once when the run is no longer current, so the old queue
  drains in milliseconds. A probe already connecting runs out its timeout.
- **The TLS card graded A+ on families it never tested.** The engine's OpenSSL
  3 cannot offer RC4, 3DES, DES or EXPORT, so the cipher audit listed those
  four in `families_not_tested` on every host, and the card still drew A+ over
  an all-green bar: a printer that accepts 3DES looked spotless. While any
  family is untested the card now grades no better than A, greys that share of
  the bar and names the families (NOT TESTED, each reason in the tooltip). The
  report's WHAT THIS REPORT CANNOT TELL YOU names each service and its untested
  families, the sweep's checks as well as the drawer's; the drawer's had a
  callout under SUBNET SWEEP COVERAGE, the sweep's had nothing.
- **Those four families are now tested.** For each, the engine builds a
  ClientHello offering only that family's suites (`HELLO_FAMILIES`), sends it
  on a connection of its own, and reads the suite the ServerHello chose, or
  the alert. Nothing is sent after the hello, so no key exchange is made; the
  PLAYBOOK (§20) lists the bytes. NULL and anonymous are still offered through
  OpenSSL (`_offer_only`). Only a `handshake_failure`, `protocol_version` or
  `insufficient_security` alert, or a close, is a refusal; any other answer
  leaves the family untested with the reason, and the card and the report say
  so. An accepted family raises `tls_weak_cipher` (MEDIUM), as a weak suite
  always did.
- **The report misstated how old the CVE data was.** The engine works the age
  out when the page asks, once per connection, and that figure was archived:
  data 9 days old when the app connected and 34 days old when the sweep was
  saved went into the archive as 9 days old and fresh, and the appendix said
  9 days "when this report was generated". An archive saved now records
  `age_at: 'saved'`; its age and stale flag are worked out from `generated_at`
  and the archive's own timestamp, as the engine works them out, and printed
  as "when the sweep was saved". They are worked out on reading rather than
  stored, so SAVE pressed again the next day still finds the archive. An older
  archive reads as it did, wording included.
- **The DEEP sweep's TLS check read whichever HTTPS port answered first.** With
  443 and 8443 open, the port whose probe finished first was inspected, so the
  findings could change from one run to the next. It now reads the first open
  one of `TLS_PORTS` (443, 8443, 9443, 5986, 6443), the order the
  PLAYBOOK and the sweep dialog give.
- **The docs promised more than the sweep does.** STEALTH was "a slow,
  spread-out sweep" and "far less bursty than a normal sweep": its port probes
  are, but discovery is the same burst of one UDP datagram per address in every
  mode. The 128-socket cap was said of every probe; it holds for the TCP port
  probes only, and a simulated DEEP /24 where every address had an open port
  peaked at 930 threads and 700 UDP sockets. FEATURES and the PLAYBOOK now say
  so. STEALTH's pacing is unchanged.

Left as they are: a probe already connecting when STOP is pressed runs out its
timeout; DEEP's UDP, TLS and SMB checks still run outside the pool; and a
document over archives on different CVE data sets still states the oldest set,
so a newer set that was stale when its sweep was saved is not flagged.

### v2.1.0: LAN CVE matches, read with the rest of the host

From the v2.0.18 review of the LAN sweep: five findings and two ideas. Each fix
has a test that fails without it; no migration. The rule set is 13 (below).

- **ProFTPD 1.3.5e was reported for the flaw 1.3.5a fixed.** The FTP version
  parse kept digits and dots, so "ProFTPD 1.3.5e" was read as 1.3.5 and
  reported HIGH for CVE-2015-3306 (mod_copy), four releases after the fix. A
  release letter, or `rcN`, stays on the version now; `proftpd` joins
  `_LETTER_RELEASE_PRODUCTS`, so the seed key 1.3.5 names its letter releases,
  and the seed entry has `fixed_in: 1.3.5a`. For those products a snapshot
  keeps a letter or candidate NVD files in the CPE update field
  (`proftpd:1.3.5:e` was keyed `1.3.5`). OpenSSH's portable numbers and
  OpenSSL's letters match as before.
- **An untagged banner stayed LIKELY beside one that names Debian.** Debian
  11's nginx sends `nginx/1.18.0` alone while its sshd says
  `Debian-5+deb11u3`, so CVE-2021-23017, which Debian had backported before
  Debian 11 shipped, was LIKELY. Once a host's ports are read,
  `qualify_host_matches` looks for a distribution in every banner and Server
  header the host gave, and marks the matches no banner of their own qualified
  as possibly backported, naming the port it read the distribution from:
  SUSPECTED. Nothing is sent, and a host with no such evidence is unchanged.
- **A Server header sent after the status line was lost.** The HTTP and HTTPS
  reads were one `recv(2048)`, which returns what the first segment held, so a
  server that wrote "HTTP/1.1 200 OK" before its headers gave no product, no
  version and no CVE. `_recv_http_head` reads to the blank line, 2048 bytes or
  the deadline the read already had.
- **Reverse DNS asked twice.** A `getfqdn` fallback repeated `gethostbyaddr`,
  so an address with no PTR record waited for the resolver to fail twice, on
  every live host. It asks once.
- **vsftpd 2.3.4 was LIKELY.** Only a copy of the 2.3.4 archive tampered with
  on the download site, for a few days in 2011, has the backdoor. The seed
  entry is an inference with that as its basis: SUSPECTED.
- **An OpenSSL named over plain HTTP was reported where there is no TLS.**
  "Apache/2.2.15 (Unix) OpenSSL/1.0.1e-fips" on port 80 put Heartbleed on 80,
  and with 443 open the library was counted twice. Its advisories move to the
  host's first TLS port that names no other OpenSSL, once per host; with none,
  they stay on the plain port as an inference whose basis says no TLS was seen
  there. A moved advisory's rationale names the port whose header it came from.
- **The inferred group blamed an operating system.** Its rationale began "on a
  host whose operating system is affected by", which was already wrong for
  Redis 5.0. An inference from a banner (no `inferred_from`) now reads as the
  version the port reported, with its basis, and its remedy asks for a check
  on the host. The wording moves no score, confidence or fingerprint; it is
  part of rule set 13.
- **A range spanning version lines was matched in its first line only.** A
  downloaded range is keyed to the line of its lower bound and a key is
  matched as a line, so regreSSHion, which NVD gives for OpenSSH as 8.5p1 and
  as 8.6 up to and including 9.8, was keyed at 8.5 and 8.6 and missed every
  host from 8.7 to 9.7p1. A range with both bounds is now also matched by
  comparing versions, through an index built once per matrix (`_range_index`),
  and such a match is labelled `version_range`. Exact entries stay exact,
  `fixed_in` is still the first release not affected, the distribution
  qualification still applies, and a version that cannot be placed (`2.4`,
  `1.3.5rc3`, `2.4.49b`) is not matched across lines.
  Against a made-up snapshot of 40,000 ranges, 5,000 per product, walking a
  product's ranges added 0.7 to 1.5 ms to a lookup that matched none (three
  runs on a busy machine); the rest of the cost grows with the matches found.
- **An upper bound NVD states inclusively flagged the release that fixed the
  flaw.** NVD gives regreSSHion for OpenSSH as 8.6 up to and including 9.8.
  `fixed_in` is exclusive, so that became 9.9, and comparing across lines put
  9.8p1, the release that fixed it, inside the range. The bound NVD states is
  now kept as `affected_to` beside `fixed_in`, and a release that adds a
  letter or a portable number to it (9.8p1 against 9.8, OpenSSL 1.0.2k against
  1.0.2) is not placed against it. A version below the bound's release, and
  the bound's own release (9.8), still match, and a bound with no suffix in
  question (nginx up to and including 1.20.1) is read as it was. A test runs
  NVD's cpeMatch entries for the CVE, recorded: 8.5p1, and 8.6p1 to 9.7p1,
  match; 8.4p1, 9.8p1 and 9.9p1 do not; and the range below 4.4, which has no
  lower bound, stays unmatched.
- **Only data that keeps that bound is compared across lines.** A snapshot
  downloaded with v2.0.3 to v2.0.18 keeps lower bounds but reads `<= 9.8` and
  `< 9.9` alike, so it would still report 9.8p1. Snapshots are written in
  format 3 now (`schema`, `cve_feed.compares_ranges`); in older data each range
  stays in its own line, as it was matched when the data was written, until
  UPDATE NOW replaces it. `coverage_note` said every snapshot's ranges were
  compared. It now says what the loaded data is: compared ranges in format 3;
  ranges matched only in their own line in older data, and in all of that line
  when the data predates v2.0.3 and keeps no lower bound; and for older data
  that UPDATE NOW (Settings, Local Data, CVE intelligence) replaces it.
- **Checked against real data.** A copy of an installed snapshot (generated
  2026-12-10, format 2, 34,690 entries) holds no lower bound at all, and 4,550
  of its entries have `fixed_in`, so range matching changes nothing for it:
  regreSSHion matched 8.5p1 and none of 8.4p1, 8.7p1, 8.9p1, 9.2p1, 9.6p1,
  9.7p1 and 9.8p1, on main and on this branch, and reaching 8.7 to 9.7p1 needs
  one UPDATE NOW. Lookups against it, main then this branch as first written,
  before the format check: OpenSSH 8.9p1 0.25 then 0.50 ms, Apache 2.4.52
  (58 CVEs) 1.81 then 2.35 ms, OpenSSL 1.1.1k (52 CVEs) 1.48 then 3.05 ms,
  nginx 1.18.0 0.78 then 1.04 ms. ProFTPD 1.3.5 drew 2 CVEs and 1.3.5b none,
  on both. Data in the older format is no longer walked at all: the made-up
  snapshot above, written as format 2, took 0.8 to 1.1 ms a lookup, about what
  it took before ranges were compared.
- **A sweep reported neither SMB signing nor SMBv1.** Only the on-demand SMB
  check read either, and the sweep asked about SMBv1 only when the Windows
  version was old enough to raise EternalBlue, so a file server that accepts
  SMBv1 or does not require signing came back clean unless opened by hand. A
  DEEP sweep reads SecurityMode from the negotiate its NTLM read already sends
  (`_ntlm_info_and_signing`, through the parser the on-demand check uses,
  `_smb2_signing_required_of`) and asks every host with 445 open about SMBv1
  with one more negotiate. The answers go out as the host's `smb`, which
  `assessHost` scores through `smbObservations`: the codes, scores and
  fingerprints of the on-demand check, so the two dedupe. An archive without
  `smb` scores as before. A test runs a real DEEP `scan_host` and the
  on-demand check against the same loopback servers and holds them to the same
  answers. The helper that decided whether to ask about SMBv1 is gone.

The Sweep Configurator's DEEP explanation and the report's method appendix say
the sweep reads signing and asks about SMBv1, the appendix "from v2.1.0".

The rule set moves to 13 (`METHODOLOGY_VERSION` 12 to 13) for the sweep's SMB
record and the banner wording, as it moved to 6 when the DEEP sweep's TLS check
(`host.ssl_cert`) began to be scored like the on-demand inspection. No score of
an earlier observation changes: the record was not sent before, and the
wording moves no score. The archive list recounts its HIGH RISK counts once
under the new version, and they come out the same.

A retest against a baseline from before this version moves once. vsftpd 2.3.4,
a match another port qualifies and an OpenSSL moved off a plain port change
fingerprint (`21` to `21:inferred`, `80` to `80:backport`, `80` to `443` or
`80:inferred`), so each reads NO LONGER SEEN beside a NEWLY FOUND; and an SMB
finding a DEEP retest raises against a DEEP baseline that did not ask reads
NEWLY FOUND. The retest needed one change for this: it counted every
`:inferred` fingerprint as re-checked only by a DEEP sweep, which would have
made vsftpd 2.3.4, now `21:inferred`, NOT RE-CHECKED after a QUICK retest that
found it again (Redis 5.0, the one earlier inference from a banner, is on 6379,
which only DEEP probes). Only 445 and 3389 need DEEP now, where the
Windows-version inferences are filed (`OS_INFERRED_PORTS`, held to
`OS_INFERRED_CVES` by the drift test); a banner inference needs its port.

Left out: the HTTPS read is covered through the helper it shares with HTTP,
not by a TLS server on loopback, and a range with no upper bound is still
matched only in its first line. NVD also files regreSSHion against OpenSSH
`4.4:-`, and an OpenSSH CPE's update field is dropped, so 4.4p1, which the flaw
does not affect, matches it exactly, as it did before this version.

### v2.1.0: A receiver on a new COM number, parked radii, large missions, and one address heard too far apart

The three MEDIUM findings and the one idea of the v2.0.18 review of survey,
map and scale. Each change has a test that fails without it.

- **A receiver on a new COM number was never found.** Windows can give a
  receiver another COM number when it is plugged into another socket. The
  engine looked on the saved port and on ports that appeared after Start, so a
  receiver already on COM7 when Start was pressed with COM4 saved was never
  found, and Settings showed COM7 as if it were chosen while Start still sent
  COM4. When the saved port is not listed at Start, or the receiver is lost,
  and no USB serial number identifies it, the ports already listed are now
  looked at once each: opened with DTR and RTS low, never written to, and
  taken only when exactly one sends at least two checksummed NMEA sentences.
  Two that do are left for the operator. The serial-number step and the
  same-port step still come first. The port it is found on becomes the GPS
  port in Settings, and the notice says so. Settings shows a saved port the
  scan did not list as "COM4 — NOT CONNECTED" with a note, and the
  placeholder's value is empty, so a real COM3 is no longer taken for it. The
  start and lost messages say what the engine does. Two older tests in
  `test_gps_staleness.py` ran the search with the machine's own port list,
  and on a machine with Bluetooth serial links they tried to open them, which
  held the GPS loop past its join; they now list no port and open none. A
  Bluetooth serial link is a port like any other to the search, and Windows
  can take several seconds to give up on one whose device is away.
- **A parked radius left out the receiver.** The radius was the distance the
  strongest reading implies. The mark is the mean of the fixes, and averaging
  removes their scatter, not the bias they share, so near an access point it
  claimed 1 to 5 m at a confidence of 99. In 3,000 simulated parked cases, a
  stated radius under 5 m covered the truth 33% of the time and one of 5 to
  10 m 64%. `estimateUnresolved` and `estimatePeak` now add the receiver's own
  95% error in quadrature (`receiverError95M`: 2.448 x 5 m x HDOP, 12.2 m at
  HDOP 1). The HDOP is the middle one of the fixes that placed the readings,
  taken only where a reading names its fix (`fix_at`), live and in a replay
  alike, and 1 otherwise. The parked radius also adds the strongest reading's
  distance from the mark, since the radius is drawn round the mark: one more
  term than the review asked for. The same 3,000 cases are now covered 99% of
  the time, every radius 10 m or more, at a median of 28 m against a median
  error of 9 m. Two sightings 30 m apart counted as "0.0 m of travel" with a
  1.6 to 10 m radius round their midpoint, 15 m from the stronger one; their
  span is now measured, and two places 25 m or more apart are "heard from only
  two places", too few to locate from. Position method version 3
  (`LOCALIZATION_VERSION`).
- **Large missions opened slowly.** With no `sqlite_stat1` the planner reads a
  whole mission through `idx_scan_mission_bssid`, one network at a time, in
  random order across the file. Opening a mission, the coverage figures and the
  replay's first-heard times now read through `idx_scan_mission_time`, the
  readings `ORDER BY timestamp, id` with no sort, and the coverage's record
  times as DISTINCT seconds. The 2 m cell merge in `historyFromReadings`
  compared each reading with every cell so far; it now looks in the 3 x 3
  cells of a 4 m grid around it and gives the same cells, in the same order,
  as the old scan. On made-up data the shape of the review's largest mission
  (338,460 readings of 75 networks, 19,758 scan seconds), the median time to
  read the readings went from 1,713 ms to 656 ms, the HDOP figures from
  1,376 ms to 138 ms, the channels from 752 ms to 169 ms, the first-heard times
  from 1,305 ms to 435 ms, and the histories of every network from 2,713 ms to
  736 ms (the busiest network from 528 ms to 18 ms). Every result was the
  same.
- **One address heard at places too far apart was placed between them.** An
  address heard at ordinary strength on two drive-bys 2 km apart was placed by
  every method about 1 km from both, as resolved, with a radius that covered
  neither. `detectHeardApart` gives each sighting the farthest a fixed
  transmitter 6 dB above the reference power could be at 95%, with the
  receiver's error, and groups sightings whose ranges overlap. Two groups of at
  least two places and three readings each that no fixed transmitter could
  reach from both mark the access point **heard too far apart**: no position,
  like a hotspot in the car (`moving: true`, `apart: true`), but named
  differently in the popup, the archive table, END MISSION, the maps' counts,
  the field accuracy check and the report (code F). A strong access point
  along a 2 km road, a parked receiver, a drive-by, two streets past one
  access point and a GPS jump of a reading or two are not marked.

The CSV, KML and GeoJSON take the radius from the estimate and give no
position to anything `isMovingWithRig` covers, so both changes reach them with
no change of their own; the CSV row of one heard too far apart carries code F
and says HEARD TOO FAR APART.

Left out: the readings are read in time order and then by row, which is the
old per-network order unless the computer's clock was set back during a
survey; the cell merge then follows the readings as they come, as it always
did. An address heard at moderate strength along one long drive is still one
group however it moved, since nothing in its readings says it did.

### v2.1.1: CVE matches an sshd banner cannot carry, and a fix NVD's range leaves out

Items 4, 5 and 16 of the review of v2.1.0 (engine findings 2, 3 and 6): false
positives that comparing ranges across version lines exposed. Each fix has a
test that fails without it; no migration, and the rule set stays 13 (below).

- **A client flaw was reported on nearly every sshd.** CVE-2025-26465 is ssh,
  the client, accepting a server's key when its VerifyHostKeyDNS option is on.
  Its description has none of the wording the client-side rule knew, so once
  ranges were compared across lines it matched every sshd from 6.9 to 9.8,
  MEDIUM at LIKELY. The rule now reads the client's own configuration as the
  client (`VerifyHostKeyDNS`, `ssh_config`), "ssh in OpenSSH" wherever it
  stands, not only after "In", and `ssh-keysign`. Every OpenSSH entry in a copy
  of a real snapshot (generated 2026-12-20, format 3, 34,770 entries, 80
  OpenSSH CVEs) was read: the rule dropped 12 and drops 22 now. The ten it
  missed are CVE-2025-26465; CVE-2026-35386, a user name on the ssh command
  line expanded through "%" in ssh_config, which matched every sshd from 10.0
  to 10.2; CVE-2007-4752 ("ssh in OpenSSH before 4.7") and CVE-2011-4327
  (`ssh-keysign`), by the new wording too; and six from 2000 to 2006 that no
  safe pattern reads (scp writing where a malicious server tells it to, or
  expanding a file name twice; the client's X11 default; its known_hosts in
  plain text; its `-D` option), named by id in `_CLIENT_SIDE_CVES`.
  "Malicious servers" is not a pattern, because CVE-2002-0083 is open to
  "local users or remote malicious servers"; it stays, as do CVE-2019-16905
  ("a client or server"), CVE-2008-1483 (sshd's X11 display, worded "causing
  ssh to set DISPLAY") and every sshd flaw.
- **A vendor's sshd build was a plain match.** Red Hat Enterprise Linux 9, 8
  and 7, and the distributions built from them, send `OpenSSH_8.7`,
  `OpenSSH_8.0` and `OpenSSH_7.4`, with no portable number and no distribution
  tag; OpenBSD's own sshd sends its release the same way, and Windows sends
  `OpenSSH_for_Windows_9.5`. Their vendors fix flaws without changing the
  version, but each match was plain, at LIKELY, and told to update to a
  version outside the range: regreSSHion was HIGH at LIKELY on every RHEL
  9-family host. `vendor_build` names such a build, and its matches are
  qualified as a distribution's are (`possibly_backported`, SUSPECTED, the
  `22:backport` fingerprint), with a basis that is true whoever built it: a
  bare release names OpenBSD and Red Hat as builders that leave the number out,
  and the Windows one says the version names the release Microsoft's port is
  based on, not its patch level. A banner that names a distribution keeps the
  distribution's reason, a host's other port naming one does not qualify the
  match again, and a bare release is no evidence of a distribution for the
  host's other ports, since it may be OpenBSD.
- **OpenBSD's 9.8, the release that fixed regreSSHion, was reported.** NVD's
  "up to and including 9.8" took in the bare 9.8, and qualified it would still
  be HIGH. A bare OpenSSH release on an inclusive bound is not placed against
  it now, as 9.8p1 has not been since v2.1.0: it may be a vendor's 9.8p1 with
  the number left out. That costs three true matches, the same ones the p1
  releases lost in v2.1.0: CVE-2002-0639 on a bare 3.3, CVE-2018-15919 on 7.8
  and CVE-2019-16905 on 7.9, the snapshot's other OpenSSH inclusive bounds
  besides CVE-2025-26465's. The matcher errs toward missing.
- **The advice sent a vendor's build out of the range.** A possibly backported
  match told the reader to check "the installed package against the
  distribution's security tracker". It names the installed build and its
  vendor's security advisories now, the distribution's tracker for a Linux
  package, and the method appendix says that an OpenSSH banner with no portable
  number, and OpenSSH for Windows, are SUSPECTED in sweeps from v2.1.1.
- **A range matched across lines repeated what NVD's range leaves out.** NVD
  gives CVE-2018-16845 for nginx as 1.1.3 up to 1.15.6, and its own text says
  "before versions 1.15.6, 1.14.1": 1.14.1 fixed the 1.14 branch, and 1.14.1
  and 1.14.2 were reported. A range matched in another line is skipped now when
  the entry's description names a release in the version's line, at or below
  it, as fixed (`_named_fixes`, `_fixed_in_line_by_description`). The line is
  the first two numbers, or the whole release for OpenSSL and ProFTPD, whose
  1.0.1t says nothing of 1.0.2g. NVD's wording that only looks like a fix is
  left out, each shape found in the snapshot: a release that begins the next
  clause ("1.0.1 before 1.0.1t"), another vendor's package ("Percona Server
  before 5.5.51-38.2" in a MySQL advisory), what follows "from before"
  (Tomcat's affected versions), a two-number release, which is as often a line
  ("before 2.0.59, and 2.2, when RewriteEngine is enabled"), and a release a
  description ends on where the snapshot cut it at 300 characters ("prior to
  6.0." was 6.0.19, `cve_feed.DESCRIPTION_KEPT`). Leaving a fix out keeps the
  match, as before.

**Checked against the snapshot copy**, main against this branch (products,
versions and CVE ids only). Every range the matcher compares across lines was
read (4,556; 703 name a fix in their text), and each of the 602 fixes named
below a range's end was tried at the release and the next ones (841 versions),
besides 4,362 versions on a grid of every key and bound the snapshot names: the
description rule takes out three advisories and nothing else, each fixed in
that line by its own text. nginx 1.14.1 and 1.14.2 lose CVE-2018-16845; Exim
4.92.1 to 4.92.3 lose CVE-2019-13917 ("fixed in 4.92.1", where NVD's "through
4.92" became a `fixed_in` of 4.93 and took in 4.92.1); Elasticsearch 7.11.0
loses CVE-2021-22134 ("before 7.11.0", which NVD's range includes). With the
rule, the only versions above an inclusive bound that still match are Tomcat
9.0.35 with a packager's tail (9.0.35-3.39.1), which is 9.0.35. Banner by
banner: OpenSSH 9.7p1 and 9.9p2 lose CVE-2025-26465, and so does every
distribution build that had it; 10.0p2 and 10.2p1 lose CVE-2026-35386, their
only match; 4.3p2 and 4.4p1 lose CVE-2007-4752 and CVE-2011-4327. A bare 8.7
goes from 4 LIKELY to 3 SUSPECTED, regreSSHion among them; 8.0 and 7.4 from 4
LIKELY to 3 SUSPECTED; 9.8 from 4 LIKELY to 2 SUSPECTED, without regreSSHion;
OpenSSH for Windows 9.5 from 4 LIKELY to 3 SUSPECTED, 8.1 from 3 to 2. The
Apache, OpenSSL, ProFTPD, vsftpd and Exim banners tried match as before.

The rule set stays 13 (`METHODOLOGY_VERSION`). The engine decides which
matches are made and how they are qualified, as in v2.1.0; the rule set's part
is wording, the backport group's rationale and remedy and the method appendix,
which moves no score, confidence or fingerprint. An archive keeps the matches
its sweep stored, and reads as before until it is swept again. A retest against
a baseline from before this version moves once: a bare OpenSSH or OpenSSH for
Windows finding changes fingerprint (`22` to `22:backport`), so it reads NO
LONGER SEEN beside a NEWLY FOUND, and a port whose only match was a client flaw
or a fixed line reads NO LONGER SEEN.

Left out: CVE-2000-0999 ("format string vulnerabilities in OpenBSD ssh
program", which NVD keys to OpenSSH 4.5 alone) stays, since its text does not
say which side. The description rule applies across lines only; within the
line a range is keyed to, its own bound decides, as before. There the same
reading would take out 24 more matches over 11 advisories: 20 the text names as
fixed (PostgreSQL 7.3.13 to 7.3.17 for CVE-2007-0555, "7.3 before 7.3.13"),
and 4 misread, because two MySQL advisories name MariaDB's releases too
(CVE-2016-2047 and CVE-2016-6662 give MariaDB 5.5.47 and 5.5.51 as fixed, and
MySQL 5.5.48 and 5.5.52 as affected). Across lines a release of another product
in the version's line would be misread the same way; none in the snapshot is.

### v2.1.1: The GPS port search: a found receiver's backlog, two receivers, STOP, and a port that sends nothing

Findings 1, 4 and 5 and ideas 1 and 2 of the v2.1.0 review of the engine.
Each change has a test that fails without it. Every test runs against fake
ports on a fake clock, under a guard that blocks and records any real serial
open: none was opened.

- **A receiver found by the search started from what it had sent during the
  search.** The search keeps a port that sends NMEA open while it reads the
  others, so that two such ports are seen as two; on a laptop with an AMT port
  and Bluetooth links that took 23 s. The backlog was then read as current: the
  clock offset that dates a fix (`_fix_is_current`) is learned from a survey's
  first fix, so nothing refused it, and at 50 km/h the first 22 fixes were
  292 m to 0 m behind the rig, and a reading heard just before them was placed
  278 m off. What the port holds is now thrown away when it is taken
  (`reset_input_buffer`), however it was found, so the first fix read is one
  the receiver sent after that.
- **The live fixes after such a burst were refused as jumps.** Fixes judged
  less than 0.1 s apart were accepted unchecked and did not move the jump
  check's reference, so after a burst the reference was its oldest fix and each
  live fix implied an impossible speed from there: 7 refused after 23 s of
  backlog, under a message blaming a moved rig or a simulated survey. Such fixes
  are now judged as 1 s apart (`READ_TOGETHER_SECONDS`,
  `READ_TOGETHER_AS_SECONDS`), and the one accepted becomes the reference. In
  the review's arithmetic none is refused now, and a 5 km jump read in the same
  instant as a good fix is still refused.
- **Two ports sending NMEA were said in the log only, and never read again.**
  Neither is taken, as before: a USB receiver beside a laptop's own GNSS gives
  no telling which is meant. The operator now hears it, once for each set of
  ports, as a warning naming them: choose the receiver's port in Settings, then
  PAUSE and RESUME, or unplug the other one. They are no longer kept in
  `_probed`, so they are read again at each search, and once only one still
  sends NMEA it is taken. In the review's repro the one left had been opened no
  more times in two minutes; it is now taken at the next search. The cost: while
  both send, both are opened again at each search, up to every 5 s.
- **STOP did not end a search.** Stop waits two seconds for the GPS thread, and
  the candidates after the one being read were still opened afterwards,
  Bluetooth links among them: 16.5 s of search after STOP in the repro. The
  search now ends at the port it is reading once the survey it was started for
  is stopped, or stopped and started again (`_search_wanted`), and `_probe`
  opens nothing after that.
- **A port that opens and sends nothing was never looked past.** COM3, the
  default in Settings, is often a laptop's own Intel AMT serial-over-LAN or
  modem port, and a survey on it ran with no positions and nothing said. When
  the open port has sent no checksummed NMEA for 10 s (`SILENT_PORT_SECONDS`),
  the operator is told, and the engine looks for the receiver as it does for a
  missing one (`search_if_silent`): each other listed port once, quietly, any
  port connected later as it appears, and one taken only when no other sends
  NMEA too. The port found becomes the GPS port in Settings, as before, and the
  silent port is closed. With none found the silent port is kept and still
  read, in case the receiver is on it after all; if it starts sending, that is
  said and the search ends. The USB identity taken when the silent port opened
  is set aside for the search: kept, an Arduino's serial number would have
  ended it before any port was read, and its model would have narrowed it to
  its own.
- **The ports were read in name order,** COM10 before COM3. Likely receivers
  now come first: u-blox, and the Prolific, FTDI and Silicon Labs USB-serial
  chips (`LIKELY_RECEIVER_VIDS`), then other USB devices, then ports with no USB
  identity, and Bluetooth links last, each group by COM number
  (`_probe_order`).

The two warnings that ask for something to be done or waited for, two ports
and a silent port, stay on screen 15 s rather than 5. One test of the
hardware check passed COM250 to it with no stub and tried to open that port on
the machine it ran on; it now opens none.

Left out: the review expected the new order to shorten the search and the
hold. It does neither while every candidate is read, which is what lets two
receivers be seen as two. Ending the search at the first likely receiver would
shorten both, and would also take a USB receiver beside a laptop's own GNSS,
which the search leaves to the operator: that is the owner's decision. The hold
no longer reaches the fixes, since what was sent during it is thrown away.
Nothing here has met a real AMT port, Bluetooth link or second receiver; the
search was checked against fakes only.

### v2.1.1: The copy from before a failed update, found by what it holds

From the review of v2.1.0 (host and new UI: finding 2, MEDIUM, latent: no
update has failed this way). Each fix has a test that fails without it; no
migration, and nothing new for the operator to set or answer.

- **A version that fixed a failed update named its own copy.** sqlx keeps the
  migrations before the one that fails, so after an update whose second
  migration failed, the copy made at its first start was the only one without
  the first migration. The copy named as the one from before the update was
  the first made for the running version, found by its name, so the version
  that fixed the update named its own first copy, which holds that migration,
  "a copy of the database as it was before this update". Keeping the newest
  three, its first start had also deleted the copy it should have named.
- **Which copy that is, read from the copies.** `_sqlx_migrations` records
  which migrations ran, not whether a start succeeded, and a copy records the
  same of the database it copied. The host reads it in each earlier copy,
  newest first, and walks back while a copy cannot have come from a start that
  succeeded: one the same version made, which found a migration still to run
  again, or one that records exactly what the next does, since a start that
  succeeds applies at least one. It stops at a copy that records a migration
  the next lacks (the database was put back past it) and at one another
  version made that records less (that start may have succeeded). The oldest
  copy walked holds the database from before the update. If this start's
  database records the same, none of the update was applied and this start's
  copy is named; otherwise the newest copy that records what the oldest does.
  After a restore and work under the previous version, that is the copy with
  the work in it, not the first. A copy is opened read-only for its record of
  migrations; one only in the cloud (OneDrive Files On-Demand) is not opened,
  since that would download it with no window open to say why the start is
  slow.
- **Found under the name it was given.** Renaming the copy with `-KEEP` keeps
  it from pruning, and the next start then named the copy after it. For naming,
  a copy is now read by the time, `-before-v` and a version of three numbers,
  with anything after them, ending in `.db` or a finished `.db.partial` (one
  another program kept from its name). Pruning still reads only the names the
  host writes.
- **What is kept.** The first copy made by each of the last three versions to
  make one, the newest, the copy from before the update this start continues,
  and the copies on the way back to it where the version changes, which is how
  the next start finds it again. A version that started at once made one copy,
  so after updates that start three are kept, as before. Retries of one version
  keep its first copy and its newest, and the copies a failed update kept go as
  later updates start, so Downloads does not collect one per release. A test
  runs four versions that fail the same way: every start names the first copy,
  and once one starts, the next update leaves three.
- **The Local Data card** said "Before this version updated the database, it
  saved a copy as …" of the copy from before the update; it now says "Before
  this update changed the database, a copy was saved as …", since an earlier
  version may have made it. Its note states the new rule.

Left out: a version that applied part of its migrations at its only start and
failed, followed by another version, looks the same in the database and in
Downloads as one that applied them all, started and was used, so the newer
version names its own copy: naming the earlier one could send the operator back
past work recorded since. That copy, which the failed start's own error named,
is kept until three newer versions have each made one. Telling the two apart
would take a record of each start, which the database does not keep.

Not tried in the built app: a real failed update, a version that fixes it, or a
copy only in the cloud. The Rust tests run sqlx's own migrator against SQLite
files in a temporary folder, and set the offline attribute on a copy
themselves; the card is tested under jsdom.

### v2.1.1: The map offline and back by itself, and what leaves the machine

From the review of v2.1.0 (application security, and the docs read as an
operator): two MEDIUM findings, four LOW and two ideas. Each fix has a test
that fails without it; no migration.

- **The map stayed on the online basemap when the connection went.** The
  installed offline basemap was used only when the app started with no network
  or the style never loaded. Once the map had loaded, lost tiles raised
  "imagery may be incomplete" and the archive stood idle; once on the archive,
  only RETRY went back. As the owner asked, `attachBasemapFallback` now
  switches both ways by itself, with no setting. Windows reporting the
  connection lost for 2 s, or basemap tiles failing at least six times over at
  least 4 s with none loading in between, puts the map on the archive (the grid
  when none is installed) with the data layers on top. One bad tile, one burst,
  a drop shorter than 2 s while roaming, and a failing data source do not.
  Windows reporting a connection again is not trusted alone, because a hotspot
  with no internet is "connected" to Windows: the map sends one HEAD request,
  with no cookies, cache or referrer, for the online style or its world tile,
  and goes back only once that answers. The 8 s watchdog still catches a
  captive portal that answers that and nothing else. It first asks 3 s after
  Windows reports the connection; unanswered, it asks again after twice as
  long each time, up to every two minutes, and a return lost again within a
  minute doubles the wait before the next one. RETRY still tries at once. The
  Reports map does the same. The report figure starts on the archive at once
  with no connection, stops waiting for the online style when the connection
  drops, and its note then says there was no connection rather than that the
  online map could not be fetched.
- **What leaves the machine was written down wrong.** README and FEATURES said
  that with an offline basemap installed the map needs no tile provider; it was
  used only when the online map failed. SECURITY.md now lists every request
  the app makes and what each tells the other side: map tiles from CARTO, Esri
  and Amazon S3 while online (the area viewed, when, from which public IP), the
  connection check while on the offline basemap (no area), the NVD on UPDATE
  NOW, reverse DNS to the configured DNS server, and the WebView2 runtime's own
  requests. It says disconnecting keeps the map offline by itself. README,
  FEATURES, INSTALL, TROUBLESHOOTING, About and the Settings texts say the same.
- **CVE data from before v2.1.0 looked current.** After an upgrade, data
  downloaded before ranges were compared across version lines got one grey
  sentence under CVE intelligence and a green badge: an OpenSSH 9.2p1 raised
  no CVE-2024-6387, and nothing louder said why until the data passed 30 days
  and the stale message came. The engine's description of the data now says
  whether it compares ranges (`compares_ranges`). When it does not, the row is
  UPDATE NEEDED in the warn tone, with a note saying what is missed and to
  press Update now once, and the app says the same in a message when it
  starts. INSTALL and TROUBLESHOOTING say to press UPDATE NOW once after an
  update.
- **PURGE left the map tiles.** WebView2's HTTP cache holds a tile of every
  area viewed online: the streets around each site surveyed. PURGE now ends by
  asking the host to empty that cache and nothing else. `clear_web_cache`
  (`src-tauri/src/web_cache.rs`) calls WebView2's `ClearBrowsingData` with the
  disk-cache kind alone, so the local storage the settings live in stays; a
  Rust test holds that kind apart from every storage kind. If WebView2 cannot
  do it (an old runtime lacks the call), PURGE says so and names the folder to
  delete. The uninstaller is unchanged.
- **A join cut off could leave the passphrase in a file.** CONNECT & AUDIT
  writes the Wi-Fi profile, passphrase included, to
  `%TEMP%\lockon-join-*\profile.xml` and deletes it once netsh has read it; an
  engine killed in between left it there. The engine now deletes such folders
  when it starts, before it reads a command: only one named exactly as
  `mkdtemp` names them, not a link, and holding that one file or nothing. The
  test kills a real child process between the two steps, in a temp folder of
  its own.
- **UPDATE NOW's requests had no overall bound.** Each read waited up to 60 s
  and the answer was read whole into memory, so a server sending a byte at a
  time could hold the update for hours. Each request now has 180 s from start
  to its last byte, still 60 s for any one read, and a 64 MiB limit on the
  answer, checked against its stated length and as it arrives. The request is
  still `urlopen` with its default certificate checks; the tests use plain HTTP
  on 127.0.0.1.
- **WebView2's own background requests.** wry starts WebView2 with
  `--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection`, and
  `additionalBrowserArgs` in `tauri.conf.json` replaces wry's arguments, so
  those are repeated there and `--disable-background-networking
  --disable-component-update` added. A Rust test reads the config and the wry
  version in Cargo.lock (0.58.2), so a wry update fails it until its defaults
  are read again.
- **Supported versions and a count.** SECURITY.md lists 2.1.x as supported and
  tells 2.0.x to upgrade, which keeps the data. FEATURES said seven rogue-AP
  indicators; `WEIGHTS` has eleven.

Left as they are: with no archive installed, a connection lost mid-session
puts the grid where the online tiles already loaded were, as the design asks,
until the connection answers again. The connection check is itself a request
to CARTO or Esri, made only while on the offline basemap with Windows
reporting a network; it names no area, and SECURITY.md lists it.

Not tried in the built app, which was not launched, because it would open the
owner's database: a real loss of connection with a map open, a captive portal,
PURGE emptying the real cache, and what WebView2 sends with the new arguments.
MapLibre's events are faked in the component tests; the Rust tests hold what
the host asks WebView2 for, not that WebView2 does it.

### v2.1.1: Heard too far apart, decided by physics, and the middle of two places

Items 6, 8 and 11 of the v2.1.0 review. Each change has a test that fails
without it.

- **A loud fixed access point was called a carried radio.** `detectHeardApart`
  decided "too far apart" with the position model's own range (-40 dBm at 1 m,
  exponent 2.5, 6 dB to spare), which is an ordinary access point's among
  walls. A fixed one heard across open ground with a clear line of sight, as
  on an airfield, is heard much farther, so the places either side of it fell
  into two groups, and it was called "a radio carried from one to another, or
  more than one radio with this address" and given no position. Simulated, a
  fixed 5 GHz access point heard in free space from roads 100 m and 480 m
  either side of it was flagged in 199 to 200 runs of 200 at 14 to 30 dBm
  EIRP, a 20 dBm router beside a road in 2,718 of 5,626 runs over 32
  settings, and one 10 m up over open ground (two-ray) in 169 of 192 runs at
  2.4 GHz and 147 of 200 at 5 GHz. The model still forms the groups, chain and
  all, but two groups now count only when two places of each are out of reach
  of both places of the other. A reading's reach (`maximumReachM`) is free
  space from 30 dBm (1 W) with 6 dB to spare for the receiving antenna and a
  ground reflection, from the reading less `repeatBiasDb(k)`, plus the
  receiver's 95% error in full: at 2.4 GHz and HDOP 1, 74 m for -40 dBm,
  630 m for -60 dBm and 2.0 km for -70 dBm, against 13, 35 and 84 m by the
  model. The same runs are now flagged in none at 14 to 26 dBm and 2 of 200
  at 30 dBm, and none of the routers or of the one 10 m up. Position method
  version 4 (`LOCALIZATION_VERSION`).
- **One heard too far apart still gets no position, from evidence.** #119
  gave it none because the estimators put a carried radio on ground where it
  was never heard. On #119's own case, one address on two drive-bys 2 km
  apart, the new rule fires in 46 of the 90 runs whose strongest reading is
  about -56, -53 or -50 dBm (moving with the rig takes 32 more), and the grid
  would have put it a median 570 to 900 m from the nearer place in every one,
  with a radius that covered neither. On the development database (15
  missions, 8,805 network histories) v2.1.0 flagged 7 networks; the new rule
  keeps 4 and adds none. All 4 have randomised (locally administered)
  addresses read at -23 to -44 dBm at places 94 to 214 m apart, where a 1 W
  access point could have been no more than 27 to 52 m from each, and the
  grid's 16 to 29 m radius covered at most one of the two places that decided
  each. Of the 3 dropped, one is the 5 GHz network with a vendor address that
  the review took for a fixed long-range access point; the other two have
  randomised addresses and were heard more weakly. The rule took about 20 ms
  over all 8,805 histories and under 2 ms for any one. The note now gives the
  two readings that decided it, how far apart they were and how far each
  could reach, and says the readings do not fit one fixed transmitter: a
  radio carried between the places, two radios with this address, or a
  long-range or elevated access point radiating more than that would explain
  them. Code F, the caveat, the popup, the archive table, END MISSION, the
  maps' counts and the method appendix say the same.
- **The PDF left F out of the networks with no position.** WHAT THIS REPORT
  CANNOT TELL YOU added U and R, so a network heard too far apart was counted
  nowhere in that line. It now counts every network with any of the three,
  once, so a record carrying both R and F is not counted twice.
- **The caveat on a position from two places contradicted its note.** Every
  unresolved position carried the caveat that the receiver did not move far
  enough and the coordinate is where the sightings were taken, above a note
  saying the network was heard from two places so many metres apart and is
  marked at the middle of them. On the development database 972 of 5,950
  unresolved networks are such pairs, a median 45 m apart and up to 1.2 km.
  `positionCaveats` now picks the caveat by the note (`isHeardFromTwoPlaces`,
  `TWO_PLACES_CAVEAT`), and so do the GeoJSON's `position_caveat` and the
  popup. The texts that speak of all the unresolved at once (the KML cards and
  folder, the map's group title and legend, the Reports map, END MISSION, the
  survey coverage section and code S) name both reasons.

Left out: what the bound costs. A fixed access point radiating about 30 dBm or
more towards the receiver can still be flagged: at 5 GHz in 2 and 17 runs of
200 at 30 dBm on two layouts of road, and in 132 and 14 at 33 dBm, where the
grid would have covered it in all but 6. An address carried between two
places but heard only weakly there is placed between them again, as v2.0
placed it, because one 1 W access point could reach both: at 2.4 GHz two
places 2 km apart rule that out only at about -64 dBm or stronger at both. The
rule that marks a network as moving with the rig rests on the same model and
was not changed (see Known gaps).

### v2.1.1: What the TLS card, an archive and a retest can say was checked

From the review of v2.1.0 (docs-operator: findings 3, 4 and 5, and the upgrade
question with its two ideas; host-ui-new: findings 3 and 5, and idea 1). Each
fix has a test that fails without it; no migration. No rule or score changes,
so the rule set stays at 13, and nothing here moves a position.

- **The TLS card graded A+ on checks that did not complete.** A TLS 1.0 or 1.1
  probe that was reset or timed out lands in `deprecated_tls.untested`, and an
  HSTS request with no answer leaves `hsts.enabled` null; the engine lists both
  under `inconclusive`. The card read neither: it drew A+, and "✗ HSTS" in
  amber, which says the header is missing. It now grades no better than A, the
  badge is a grey "? HSTS" with the error in its title, and a NOT ESTABLISHED
  line names the checks with their reasons. The sweep's card in the host drawer
  is this card. The report's WHAT THIS REPORT CANNOT TELL YOU names the service
  and the checks, unless another record of that service, an inspection from
  the drawer, answered them.
- **An archive did not say what made it.** The appendix printed this build's
  "Position method version 3" under every survey, positions frozen by version
  2 included, and an application version that said nothing about which build
  ran a sweep. From v2.1.1 an archive records `savedBy`: the application
  version, and on a survey `LOCALIZATION_VERSION`, read from the constant so a
  bump moves it. There is no time in it, so SAVE pressed again still finds the
  archive it made. The appendix prints a row of the builds that saved the
  archives and a Position method row of what each survey recorded, grouped
  when they differ, "not recorded (saved before v2.1.1)" for an older archive,
  and says the method it describes is this build's when a survey's is not. An
  imported archive keeps its stamp; a malformed one is repaired like any other
  field. Two versions are not stamped. Every finding is assessed at export by
  the rule set the appendix names, so that row was already right; the rogue-AP
  verdicts are frozen by the engine while the survey runs, not at the save, so
  a version read then could be wrong for a replayed older survey.
- **The appendix said every DEEP sweep read SMB signing and SMBv1.** "...and
  from v2.1.0 also read ... whether signing is required ... whether SMBv1 is
  accepted" was printed for a v2.0.18 sweep, which read neither, so a host with
  445 open and no SMB finding read as checked and passed. The sentence now
  counts the hosts with TCP 445 open and the hosts whose sweep record read each,
  once per sweep (a sweep archived twice is counted once), and says it did not
  record SMB signing or SMBv1 where none was read. The summary's limits name
  each host with 445 open that no record (the sweep's, or the drawer's SMB
  check) read signing or SMBv1 on.
- **The first retest against an older baseline called findings new that the
  baseline never looked for.** A DEEP baseline from v2.0.18 holds no SMB
  reading, and that build could not offer RC4, 3DES, DES or EXPORT; against it
  SMB signing, SMBv1 and a 3DES-only server were NEWLY FOUND. The retest now
  reads the baseline's own archives (every archive of its sweep, by session
  id) through `src/lib/sweepChecks.ts`. An SMB finding on a host the baseline
  lists with TCP 445 open and no reading of that field, and a weak cipher whose
  every weak suite is in a family the baseline marked not tested and no record
  of it settled, are NOT CHECKED IN THE BASELINE. Only on that evidence: a weak
  suite seen only as the negotiated one has no family and stays NEWLY FOUND, as
  does everything when the baseline's sweep row or its archive is gone. The
  CVE matches v2.1.0 keys differently (vsftpd 2.3.4, a match another port's
  distribution qualifies, an OpenSSL on the TLS port) still show once under
  both NO LONGER SEEN and NEWLY FOUND; nothing in the baseline tells those
  apart from a real change, so TROUBLESHOOTING and the PLAYBOOK (§19, item 7)
  say so and say to record a new baseline.
- **A DEEP retest never settled the sweep's own SMB and TLS findings.**
  `sweepCovers` is false for every `service_config` finding, so an SMBv1 the
  owner turned off was NOT RE-CHECKED however clearly the retest's sweep had
  read it refused. It is NO LONGER SEEN now when the DEEP sweep's own check ran
  on that host and port at the baseline (its record settled the check, or
  raised the finding) and completed at the retest: a true or false reading, a
  cipher audit with no family untested, an HSTS request answered. A check that
  did not complete, a finding the drawer raised rather than the sweep, or a
  baseline whose archive was deleted leaves it NOT RE-CHECKED.
- **The DEEP card said the TLS check "reads the certificate".** It makes about
  11 TLS connections to the port: the certificate, TLS 1.0, TLS 1.1, the
  negotiated suite, one per weak family and the HSTS request, some of them
  offering only weak ciphers. The card names the checks, gives the count
  (`TLS_CONNECTIONS`) and says an IDS may log it as a TLS scan; the test reads
  the families, the versions and the order of the checks out of
  `ssl_check.py`.

Left as they are: a baseline's other checks that did not complete (TLS 1.0 and
1.1, HSTS, the certificate's dates) still leave a new finding there NEWLY
FOUND, since no version boundary explains them; an inspection run from the
drawer at the retest settles no finding, only the sweep's own check does; and
an archive saved before v2.1.1 stays unstamped.

### v2.1.2: SPREAD drew the rings in a column

Reported by the owner, with screenshots. Both survey maps draw SPREAD with the
same element, so both did this. With SPREAD on, the first group's ring sat
where its access points were heard and every other ring sat below it, one
under another. The column kept its spacing at every zoom, so
zoomed out it ran hundreds of kilometres from the survey.

`spreadGroupElement` set `position: relative` on the ring's root. MapLibre
places a marker with its class, `.maplibregl-marker { position: absolute;
top: 0; left: 0 }`, and a transform from there. The inline style won, so each
ring was laid out in the page flow below the rings before it, and the
transform moved it from that spot instead of from the top of the map. The
counted circles set no position, which is why REGROUP looked right.

The root now sets no position. The spokes, the dots and the count sit in an
inner box that does, so they still have something to be placed against
wherever the ring is drawn, the replay video included. Measured in Edge with
MapLibre's own stylesheet: three rings were 0, 88 and 272 px off their spots
before, the heights of the rings above them added up, and 0, 0 and 0 after.
jsdom has no layout, so the component test pins the cause instead: no
position on the root, and a positioned box holding the rest.

### v2.1.2: The CSV, filed as the KMZ files it

From the same report. The owner found the KMZ easy to read, every access
point filed under its level and then its issue, and the CSV of the same
survey hard to read beside it. The CSV listed the access points in the order
the archive held them. SEVERITY was column 29 and there was no issue column,
so nothing said which rows belonged together. Its metres were written as the
estimator returned them, 37.48291 for a 95% radius.

The level, the issue and the order now come from one module, `apFolders.ts`,
which the KMZ and the CSV both read. The order is the KMZ's: worst level
first; within a level, the issue with the most access points first; within an
issue, by name, then BSSID. `headlineOf`, `displayName` and the level names
moved there from `kml.ts`. A KML built from a test survey before and after the
move differs only in its export time.

The CSV's first columns are SEVERITY, ISSUE, SSID, BSSID, ENCRYPTION and
POSITION, so a spreadsheet opened at column A shows where each row is filed
and which network it is. Three columns are new:

- ISSUE: the headline finding's issue, which names the KMZ folder.
- POSITION: the access point's position in the KMZ's words. That is placed,
  "1 of 2 possible positions" or "Heard, not placed", or the reason it has
  none: moves with the rig, heard too far apart, or no position.
- WHAT_TO_DO: the fix the KMZ card puts in its box.

CONFIDENCE is now the confidence of the finding ISSUE names; it was the worst
finding's, which can be a different one at the same level. FINDINGS lists each
finding as its level and issue, worst first. Before, each title repeated the
SSID and BSSID that already have columns of their own. Metres are rounded as the
PDF and the KMZ print them: whole from 10 m, one decimal below. The long text
(WHAT_TO_DO, FINDINGS, POSITION_CODES, POSITION_NOTES) is last, so it does not
push the short columns off the screen.

No column was dropped and none was renamed, so a reader that finds its
columns by name still works. A reader that counts columns by position has to
be updated. The LAN CSV is as it was.

A CSV cannot carry column widths, colours or folders. A spreadsheet with a
sheet per level would need an XLSX writer, which was not added for this.

### v2.1.3: A retest that read a service check, a sweep with no TLS check and a closed port as change

From the review of v2.1.2 (deliverables: M1 and L7; host-ui-diff: findings 5
and 6). Each fix has a test that fails without it; no migration. No rule or
score changes, so the rule set stays at 13, and nothing here moves a position.

- **A service check's proof and the port it proved were two issues.** A
  port-only Telnet, Redis or MySQL finding and the service check's finding that
  demonstrates the problem on that port (`telnet_cleartext` on 23,
  `redis_no_auth` on 6379, `mysql_exposed` on 3306) are one exposure, and
  `dedupeFindings` keeps the demonstrated one. Their fingerprints differ, and
  the check runs only on the hosts the operator inspects, so a retest that
  inspected a host the baseline had not called the exposure NO LONGER SEEN and
  the proof NEWLY FOUND with nothing changed; the reverse called the exposure
  NEWLY FOUND and the proof NOT RE-CHECKED. `compareToBaseline` now compares
  the two as one issue on the same host and port, reading
  `SUPERSEDES_EXPOSED_PORT`, which `riskEngine.ts` exports rather than a copy
  being kept: seen on both visits, it is STILL OPEN, listed as the export holds
  it. A proof on another host, or a code on a port it does not demonstrate, is
  not paired.
- **A service check's finding on a port the baseline's sweep never probed was
  new.** Only an exposed service or a CVE on such a port was NOT CHECKED IN
  THE BASELINE, so a Redis or MySQL proof after a QUICK baseline, which probes
  neither port, was NEWLY FOUND. A service check examines only ports a sweep
  found open, so any service check's finding on a port the baseline's sweep
  did not probe is now NOT CHECKED IN THE BASELINE (`lookedThen`), as the
  section's key already said.
- **After a QUICK or STEALTH baseline, every TLS finding of a DEEP retest was
  NEWLY FOUND.** Neither mode inspects TLS, and DEEP inspects only the first
  HTTPS port a host has open. A TLS finding on a host and port the baseline's
  archive lists open but holds no TLS record for, the sweep's or the drawer's,
  is now NOT CHECKED IN THE BASELINE (`tcpOpen` in `sweepChecks.ts`, read
  beside `families`). One on a port the baseline probed and found closed stays
  NEWLY FOUND, as an SMB finding does on a 445 that was closed, and so does
  everything when the baseline's archive is gone. The empty group's sentence
  says "on a port it lists open", so it stays true.
- **A service check's finding on a port the retest found closed was NOT
  RE-CHECKED.** When the fix was closing the port, the port's exposure read NO
  LONGER SEEN while the SMB or TLS finding on it stayed NOT RE-CHECKED,
  "nothing looked again", though the retest's sweep had probed the port. A
  baseline service check's finding is now NO LONGER SEEN when a retest sweep
  that saw the host probed its port and no archive in the export lists it open.
  Everything else keeps the safe direction: a port the retest did not probe
  (8443 by QUICK), a host it did not see, a port still open with no reading, or
  a port another archive in the export lists open leaves it NOT RE-CHECKED. The
  engine drops a host whose port probe STOP interrupted, so the ports of a host
  an archive lists were all probed.
- **The section dated the baseline by when it was recorded.** "Compared
  against baseline ..., taken" printed the baseline row's `created_at`, so a
  sweep four weeks old, recorded on the day of the retest, read as taken that
  day. It now prints when the data was gathered: when the baseline's sweep
  ended (`scan_sessions.completed_at`, written at the end and at HALT), or with
  no such time (the app was closed during the sweep, its row is gone, or the
  baseline is a survey's) when the earliest archive of that sweep or survey on
  this computer was saved. "Recorded as a baseline" and its time follow where
  they print differently, and with neither the section says the time cannot be
  told. An archive is matched after parsing, so one whose text merely mentions
  the session id is not taken for it.

Left as they are: when the retest's own check no longer proves the problem (a
Redis that now asks for a password) on a port still open, the pair is STILL
OPEN as the port-only finding the retest holds, and the section does not say
the password part was fixed; a baseline TLS record that did not complete on a
port still leaves a new finding there NEWLY FOUND, as v2.1.1 left it; and an
imported archive is dated by the time it carries.

### v2.1.3: What the KMZ leaves off the map, a likely rogue's folder, and SEVERITY's words

Items 5, 13, 14 and 15 of the review of v2.1.2 (deliverables: findings M4,
L4, L5 and L6). Each fix has a test that fails without it; no migration. No
rule or score changes, so the rule set stays at 13, and nothing here moves a
position.

- **The KMZ counted only what it drew.** It draws no access point without a
  position, which is right: one that moved with the receiver carries the
  receiver's coordinate, one heard too far apart has none that fits, and one
  heard with no GPS fix has none at all. But the summary's headline and the
  line under the document's name counted the drawn ones only, so a 60-network
  survey read "55 access points" beside a PDF of 60 and a CSV of 60 rows, and
  the two CRITICAL open networks among the five left out were mentioned
  nowhere in the KMZ. Both now count every access point, the line under the
  name adds "5 with no position", and one line under WHAT IS ON THE MAP says
  how many were left off the map, how many for each reason, how many of them
  are CRITICAL or HIGH, and that all of them are in the CSV, with each one
  that has a finding at MEDIUM or above under FINDINGS in the PDF. With
  nothing left off there is no such line.
- **The PDF said the CSV holds each lower-severity finding's reason and
  remedy.** The CSV names each one on its network's or host's row (FINDINGS).
  It holds no reason, and a remedy only for the finding a survey row is filed
  under (WHAT_TO_DO); the LAN CSV has no remedy column. The sentence under
  LOWER SEVERITY now says the CSV lists each with its network or host, and
  that the reason and remedy are shown on screen. No column was added.
- **An open copy with a LIKELY rogue verdict was filed as an unencrypted
  network.** Its open network scores 95 (CRITICAL) and the LIKELY verdict 75
  (HIGH), so `headlineOf` chose the open network. The KMZ filed the copy under
  "Unencrypted network", and its card and the CSV's WHAT_TO_DO said to enable
  WPA2-Enterprise or WPA3 on a radio that may not be the reader's. A CONFIRMED
  copy (90) won the tie as a rogue, so LIKELY and CONFIRMED copies landed in
  different folders. A rogue verdict of LIKELY or CONFIRMED is now the
  headline whatever else the access point has: the folder's issue, the card's
  band and WHAT TO DO, and the CSV's ISSUE, CONFIDENCE and WHAT_TO_DO. The
  open network goes under ALSO FOUND and stays in FINDINGS. A SUSPECTED
  verdict still leads only where it is the worst finding. The level, and so
  the colour, is still the worst severity.
- **The CSV's SEVERITY said INFO for no finding.** It wrote the level
  `worstOf` gives an empty list: 43 INFO rows in that survey, beside a PDF
  that counted no INFO finding and a KMZ that said "No finding". The LAN CSV
  graded the computer that ran the sweep the same way, which the PDF marks
  "THIS MACHINE: ran the sweep, not assessed". SEVERITY now says "No finding",
  and "not assessed" for that computer unless a check raised a finding about
  it. A real INFO finding still prints INFO; no rule raises one today.

Left as they are: the mark's shape. On every map it is the kind of the worst
finding (`markOfFindings`): the live map, the report's map, the PDF figure and
the KMZ draw it so, and the report map's key, the PDF figure's caption, the
CRITERIA panel and the KMZ's key say so in words. Drawing a likely rogue as a
diamond whatever else it has would change that rule in each of them. So the
open copy is still a red triangle, now in the folder
"Possible rogue access point (LIKELY)", and the KMZ's summary says why when
such a mark is in the file. The GeoJSON is unchanged: its `severity` is still
INFO for no finding, beside a null `confidence`.

### v2.1.3: Tables above the footer, the surest issue first, and two limits said where they are read

From the review of v2.1.2 (deliverables: findings M3, L1, L2 and L3). Each
fix has a test that fails without it; no migration. No rule, score, label or
count changes, so the rule set stays at 13, and nothing here moves a position.

- **Tables ran under the footer.** `TABLE_MARGIN` set no `bottom`, so
  autotable kept its own 14.1 mm, and a table that reached the foot of a page
  ran to 282.9 mm: past the last body line at 272 and across the footer rule
  at 280. The review found the last TOP ACTIONS row of a combined report under
  the rule, and a row under it at page breaks of a 71-host audit's tables.
  Tables now stop at `CONTENT_BOTTOM_GAP`, where the body does. The review
  counted 24 tables on `TABLE_MARGIN`; there are 20, and four of them set only
  their sides: SUBNET SWEEP COVERAGE's subnet table, a traceroute path's hops
  and its analysis, and the segmentation table. Those also began a
  continuation page at 14.1 mm, over the running head, and use
  `TABLE_MARGIN` now. The test draws a 48-network survey and a 90-host audit,
  with four 30-hop paths and a 40-subnet segmentation table, in one document,
  and checks every line of text, every cell and every rule on every page
  against the body's top and bottom: 224 fell outside on 16 pages before,
  none now.
- **TOP ACTIONS put two CVE guesses before a proven Redis.** Within a severity
  the groups were ordered by top score, count and then the issue's name, so
  the CRITICAL rows ran: a LIKELY CVE match, two SUSPECTED ones, then the
  unauthenticated Redis and the served `.env`, only because "C" sorts before
  "R" and "S". After severity a group now ranks by its surest finding:
  CONFIRMED, then LIKELY, then SUSPECTED. A finding with no confidence ranks
  as CONFIRMED, which is what the findings table stores for it and how the
  headline counts it. Score, count and name order the rest as before. FINDINGS
  reads the same order, and so does the choice of which MEDIUM issues fill
  TOP ACTIONS's ten rows.
- **The appendix said nothing was limited by the adapter, under "6 GHz
  UNKNOWN".** It decided that from the 802.11 features and never read the
  bands. A band is a limit of its own: the appendix now names a band the
  adapter at export cannot tune ("a network on 6 GHz would not have been
  heard") and one whose support is unknown ("may not have been heard"), after
  whatever it says about the features. An engine that reports no bands leaves
  all three unknown. The sentence that nothing is limited is printed only when
  every feature was available and all three bands are supported.
- **Only the appendix said a QUICK sweep asks each host nine ports.** A reader
  who stopped at the summary read "19 of 254 addresses probed" as a full look
  at each of the 19. WHAT THIS REPORT CANNOT TELL YOU now has a line for each
  QUICK or STEALTH archive: each host was asked only the QUICK ports, nothing
  is said about a service on any other port, and a DEEP sweep asks 37 TCP and
  7 UDP. The appendix printed the word "nine"; both now print the length of
  the Sweep Configurator's QUICK list, which a component test holds to the
  engine's `TARGET_PORTS`, so the two cannot disagree.

### v2.1.3: A style that will not load is not tried every two minutes, and the figure sees its tiles

From the review of v2.1.2 (host-ui-diff: findings 3 and 4). Each fix has a
test that fails without it; no migration, and no new setting.

- **The map went back and forth for as long as it was open.** Before a
  return the map asks whether the online basemap's server answers, and any
  answer counts, an error page included. Behind a web filter that blocks the
  provider with a 403 page, or with a style that moved (404), the server
  answers, the map goes back, the style fails, and the map goes offline
  again. The review's run counted 29 style swaps, 14 checks and the
  "Connection back" banner 14 times in 20 minutes, with the data layers
  rebuilt each time. A return that fails at once on the style or its sources
  now ends the returns until the window next reports a connection, or RETRY
  builds a new map. A return lost to the watchdog still backs off as before,
  and a first load that fails still gets its one return, since it may have
  met a passing fault. The message says why the map stays: "Its server
  answers, but the online basemap does not load, so the map keeps this one
  until the connection changes." The Reports map leaves out its own line
  that the online map comes back by itself while that is so
  (`returnsByItself`). The other way offered, asking with CORS and requiring
  a 2xx answer, would catch the 403 page but not a style whose sources fail,
  and it would make every return depend on each provider answering a CORS
  HEAD request, which could not be checked without the internet.
- **The PDF's survey figure could be the online map with the survey blank.**
  The capture watched the style's own failure only until it loaded, at zoom
  2; after framing the survey it waited for `idle` and never looked at the
  tiles. It now counts the framed view's basemap tiles, failed and loaded, by
  the rule the maps on screen use (`isBasemapSource`). When more failed than
  loaded, the figure is redrawn as for a style that will not load: on the
  installed archive, or on the grid with none, with the BASEMAP note under
  it. Once a map has loaded a style MapLibre no longer fires `load`, so this
  swap waits for `style.load` (read from MapLibre 6.23's source). The tests
  run on the recording stub; a real WebView2 losing its tiles mid-capture has
  not been seen.

### v2.1.3: The GPS port search: a receiver slow to start, STOP during a take, and baud rates

Findings 1, 2 and 4 of the review of v2.1.2's engine changes. Each code change
has a test that fails without it. Every test runs against fake ports on a fake
clock, under a guard that blocks and records any real serial open: none was
opened.

- **A receiver on the port in Settings that was slow to start lost its port.**
  The search past a silent port reads the other ports, and the silent one is
  not read while it runs. In the review's repro the receiver on COM5 first sent
  12 s after its port opened. The search had begun at 10 s, took about 20 s
  past an AMT port and two Bluetooth links whose devices were away, and found
  one other port sending NMEA, a WWAN modem's GNSS. "Taken only when no other
  port sends NMEA" did not count the port being looked past, so the modem's
  port was taken and COM5 closed, the feed said COM5 "sent no GPS data", and
  Settings was moved to the modem's port. Before a port found is taken, what
  the silent port received meanwhile is now read without waiting
  (`_holds_nmea`: only what `in_waiting` says is there, at most 64 KiB). If it
  holds a whole checksummed sentence, the port in Settings is kept, the port
  found is closed, and the feed says the receiver is on the port in Settings
  after all; Settings is not changed. A silent port still silent loses to the
  port found, as before.
- **A STOP as the search took a receiver left its port open.** The take checked
  once that the survey was running, then threw away the found port's backlog,
  closed the silent port, and put the handle in place. A STOP in between, from
  the IPC thread, found nothing left to close, and the port taken stayed open
  after Stop: RESUME on it said the port was "already open by another program"
  until the dropped handle was collected. `start()`, `stop()` and the take now
  share a lock (`_port_lock`), and the take checks the survey again inside it.
  A STOP before that makes the take close its handle; one during it waits the
  moment the take lasts, then closes the port taken. The backlog is thrown away
  before the lock is taken, since a flush can block and STOP must not wait for
  it.
- **The GPS guide said `9600` was what most NMEA modules ship with,** beside the
  GlobalSat BU-353-S4. The standard rate of NMEA 0183 is 4800, and receivers
  ship at 4800 or 9600. The table of recommended modules gives each one's rate
  now: the u-blox NEO-6M and NEO-M8N at 9600, the BU-353-S4 (SiRF Star IV) at
  4800. The guide, INSTALL and TROUBLESHOOTING also say that the search reads
  every port at the rate in Settings, so it cannot find a receiver at another
  rate. The default stays 9600, and the app's silent-port message, which names
  no rate, is unchanged.

Left out: when the search finds two or more other ports sending NMEA, it names
them before the silent port is read, so a receiver slow to start beside two
such ports is named in that warning about a second before it is said to be the
receiver after all. Its port is kept either way. The BU-353-S4's rate is from
its datasheet as remembered; it was not checked against the datasheet for this
release. Nothing here has met a real receiver slow to start or a real WWAN
modem.

### v2.1.3: UPDATE NOW cut off, and three client-only advisories named before they match

Finding 3 and idea 1 of the same review. Each change has a test that fails
without it.

- **An NVD answer cut off before its end read as a parse error.** A body that
  stops short of its Content-Length ends with an empty read, as a whole one
  does, so `_read_capped` handed what it had to the JSON parser. In the
  review's repro the operator read "Update failed: NVD request failed for
  'nginx:nginx': Unterminated string starting at: line 1 column 227 (char
  226)" for a dropped connection, and for a chunked answer cut off,
  "IncompleteRead(0 bytes read)". Both now say "the answer was cut off after
  N of M bytes", or "after N bytes" when it was chunked, with the figures, and
  the data in force stays as it was, as it did before. A Content-Length beside a
  chunked encoding is ignored, as HTTP says it must be. Tested against a
  server on 127.0.0.1, through UPDATE NOW's own call, with the snapshot in
  force compared byte for byte afterwards.
- **Three client-only OpenSSH advisories are named by id before they match.**
  CVE-2024-39894 (the client's ObscureKeystrokeTiming), CVE-2019-6110 (the scp
  client showing a malicious server's stderr as sent) and CVE-2021-36368 (a
  client forwarding its agent cannot tell what FIDO authentication will
  confirm) are the client's, and nothing in their wording says so to the rule.
  None is in the snapshot the review read (generated 2026-12-20), so none is
  reported today. Built with a lower bound, each matched every sshd banner
  tried in its range: 9.6p1, 9.7p1 and OpenSSH for Windows 9.5 for the first,
  7.4 and 7.4p1 for the second, 8.4p1 and 8.7 for the third.
  `_CLIENT_SIDE_CVES` names nine now. The test builds each beside the same
  range and wording under another id, which is matched, and a server advisory
  that names agent forwarding too, which still is.

The rule set stays 13 (`METHODOLOGY_VERSION`), as in v2.1.1: the engine decides
which matches are made, and nothing here moves a score, confidence or
fingerprint of a match already stored.

Left out: an answer with neither a Content-Length nor a chunked encoding ends
where the connection closes, cannot be told from a whole one, and still goes to
the parser when cut. The three advisories' descriptions in the test are close
to NVD's, from memory; they were not checked against NVD for this release.
CVE-2019-6109 (the scp client's progress display), which the review also looked
for and did not find in the snapshot, reads as remembered much as CVE-2019-6110
does, and no rule would read it as the client's either. It was not part of what
was approved, and is not named.

### v2.1.3: Room in the bound for the recommended antennas, and moves with the rig held to it

Item 2 of the v2.1.2 review. Each change has a test that fails without it.

- **Through the antennas INSTALL recommends, a fixed access point lost its
  position.** `maximumReachM` left 6 dB (`APART_ALLOWANCE_DB`) for the
  receiving antenna and a ground reflection together, which covers a 0 dBi
  antenna, and INSTALL recommends 5 to 9 dBi omnis. The review simulated a
  fixed access point in free space heard from roads either side of it (100 m
  and 480 m, or 30 m and 700 m) at 20 dBm on 2.4 and 5 GHz and 27 dBm on
  5.8 GHz: through 9 dBi it was heard too far apart in up to 101 runs of 200.
  The allowance is now 15 dB, a receiving antenna of up to 9 dBi
  (`RECEIVE_ANTENNA_MAX_DBI`) and a ground reflection of up to 6 dB
  (`GROUND_REFLECTION_MAX_DB`). At 2.4 GHz and HDOP 1 a -40 dBm reading
  reaches 186 m, -60 dBm 1.75 km and -70 dBm 5.5 km (74 m, 630 m and 2.0 km
  before).
- **"Moves with the rig" was not bounded at all.** `detectMovingWithRig` took
  -60 dBm or stronger at places more than 300 m apart as proof of travel, which
  holds for a transmitter radiating about 6 dBm. Through 5 to 9 dBi an ordinary
  20 dBm access point is read that strongly up to 170 to 280 m away at
  2.4 GHz, from places up to 560 m apart. On the 30 m and 700 m roads it moved
  with the rig in 189 runs of 200 through 5 dBi and in all 200 through 9 dBi.
  Two strong readings now count as far apart only when they are farther apart
  than their two reaches together, by the same bound, as well as more than
  300 m, which still stops a GPS jump beside a parked receiver from counting.
  The note names the two readings and how far a 1 W access point could be
  heard that strongly from each. On the review's runs neither rule fires
  through 0, 5 or 9 dBi, at any of the three settings, on either pair of
  roads. Through 0 dBi nothing is flagged at 14 to 33 dBm on 2.4 or 5 GHz,
  where a loud access point in the open had read as moving with the rig (the
  known gap of that name, closed). A carried radio still moves with the rig:
  the 5 GHz tether at -41 dBm in all 20 runs, as before. Position method
  version 5 (`LOCALIZATION_VERSION`).
- **The report says what R and F assume.** WHAT THIS REPORT CANNOT TELL YOU
  adds a line wherever a network is marked R or F: both rules assume a
  receiving antenna of up to 9 dBi, and through one of more gain a fixed access
  point can be marked so. The method appendix states the 15 dB and its two
  parts in the rule and in the limits of the positions, and INSTALL says it
  beside the antennas it recommends.

Left out: what the room costs. With a ground reflection drawn onto every
reading as well, 27 dBm on 5.8 GHz through 9 dBi is still flagged, in 5 and 47
runs of 200 on the two pairs of roads (2 of them heard too far apart): that is
3 dB under the bound, and the simulation's 3 dB of fading takes some readings
over it. 30 dBm through 9 dBi is flagged in 7 and 39. The test holds the first
at those counts. Clearing them would take 3 to 4 dB more, and every dB costs
the case F was made for: one address on two drive-bys 2 km apart, heard
through 0 dBi, now gets no position in 9 of 90 runs, where v2.1.2 refused it
in 78. At 2.4 GHz places 2 km apart are out of each other's reach only at about
-55 dBm or stronger at both (-64 dBm before). Through 9 dBi the same radio
reads 9 dB louder and gets none in 82 of 90, and on drive-bys 6 km apart at
about -53 dBm it is heard too far apart again, in 20 runs of 30. On the
development database (15 missions, 8,805 network histories) the change keeps
all 6 networks that move with the rig and 2 of the 4 heard too far apart, and
adds none. The 2 now placed have randomised addresses read at -29 to -46 dBm;
the grid gives them a 28 and a 29 m radius, and their readings were taken up
to 151 and 91 m from its point. Through a 9 dBi antenna one 1 W access point
could have been heard that strongly at every place, so the rule cannot say
otherwise. An antenna of more gain than 9 dBi, a directional one above all,
can still cost a fixed access point its position to either rule (see Known
gaps).

### v2.1.3: The copy a retry after a restore named is kept

From the review of v2.1.2 (host and UI: finding 1, MEDIUM; item 6), latent:
no update has failed this way. The fix has a test that fails without it; no
migration, and nothing new for the operator to set or answer.

An update failed part-way. The operator did what the restore steps say: put
back the copy its error named, went back to the previous version, worked on,
and tried the update again. It failed the same way, and its error named that
start's own copy, the only one with the new work and none of the update. A
version that fixes the update cannot tell such a start from one that succeeded,
the limit v2.1.1 left, so it names its own copy. Pruning kept each version's
first copy and not its newest, so that version's first start deleted the copy
the last error named. Had it failed too, no copy could take the operator back to
the previous version with the work. TROUBLESHOOTING said the failed version's
copy "is still kept until three newer versions have each made one"; it was gone
after one.

- **What is kept.** The first and the newest copy of each of the last three
  versions to make one. A version's newest copy is the one its last start made,
  which its error named when it named its own. A version that started at once
  made one copy, so after updates that start three are kept, as before. After
  retries, the version's newest is one copy more, until that version is no
  longer among the last three: a test that runs four versions failing the same
  way now leaves four copies after the next update, not three.
- **The test** runs the review's sequence with sqlx's own migrator: the update
  fails, the copy is put back, a week's work is done, the update fails the same
  way, and the next version fails too. The copy with the week and none of the
  update is still in Downloads, and goes only when three newer versions have
  each made a copy. The review's model of the pruning and its fuzzer (3,000
  histories of broken migrations, fixes, and an operator who follows the error)
  agree: a copy lost before three newer versions had made one, in 726 histories
  before and 18 after.

Left out: those 18. In each, a version failed at its only start, and its error
named an earlier copy, found by walking back, not the one that start made. The
next version cannot tell that start failed, so it keeps that copy only if it is
the first or the newest of one of the last three versions. In 12 it was neither,
made at a retry in between; in 6 the version that made it had left the last
three. Keeping it would mean walking back at the next start from the failed
start's copy too, to find what its error named. TROUBLESHOOTING says so: such a
copy can go sooner, so rename it to keep it.

### v2.1.3: A log of the app's own

From the review of v2.1.2 (idea C). The engine keeps a log, and Settings
loads it. The host and the page kept none, and the built app has no console,
so what they printed went nowhere. When the engine would not start, the
banner said so and the engine's log held nothing, because the engine had not
run: whether Windows refused the program, or it started and exited at once,
and with what code, was written nowhere. Nor was what the copy before an
update did, a start the database stopped beyond the dialog that said so once,
a panic in the host, or an error that stopped the page, which went to the
WebView's console.

The host now writes `lockon-ewac.log` beside the engine's log, in
`%LOCALAPPDATA%\LOCKON-EWAC\logs`, in the engine's layout, with who wrote the
line where the engine names its thread:
`2026-12-29T22:40:01 INFO     [host] engine: the engine started, process 4120`.

- **From the host:** the app's start with its version, and its close; each
  engine start with its process number, each stop with who asked (the page, a
  new engine starting in its place, or the app closing), and each exit with
  its code, in hex too when it is negative, as a crash's status is, and
  whether the stop was asked for; an engine that had not stopped 4 s after it
  was asked, and was ended; an engine that could not be started, with the
  Windows error number; what the copy before an update did, with its size, and
  each copy it deleted or could not; and a start that failed, by kind: a
  migration that differs from the one the database applied, another copy of
  the app creating the database, or anything else, whose error was shown on
  screen and is not written here. And a panic, by file and line.
- **From the page,** through one command, `app_log`: an error nothing caught,
  a rejection nothing handled, and an error an error boundary caught, by kind,
  name and message.

**What it never holds.** The log must never hold an SSID, BSSID, MAC, IP
address, host name, coordinate, passphrase or password. The host writes fixed
words and numbers: no path and no error text from Windows or a library, either
of which can name a user's folder; no panic message, which can carry whatever
the code that panicked held; and of a panic's place, the file's name and not
its path, which for a dependency names the user of the machine that built it.
The page sends an error's name and message, never its stack, a component's
props or state, or an argument. A name is written if it is a plain one of up
to 40 characters, as `TypeError` is, and as `Error` if not. The message is
masked by the page and again by the host, whatever the page sent:

- every control character and every kind of space becomes a space, so a
  message is one line and cannot write a line of its own;
- the value after passphrase, password, secret or key and a `:` or `=` is
  withheld, as the engine withholds it from a line it could not read;
- text in double quotes or backquotes becomes `…`: a JSON parse error quotes
  what it could not parse, and that is a survey's data. Text in single quotes
  too, unless it is one character or a plain name, as the property in
  `reading 'map'` is;
- a URL, a Windows path, a MAC address, an IPv4 or IPv6 address, and a number
  with four or more decimals, as a coordinate has, become `<url>`, `<path>`,
  `<mac>`, `<ip>` and `<num>`;
- then it is cut to 300 characters.

One list of 29 cases, `tests/app-log-cases.json`, tests both masks.

**How much.** No more than 10 page errors a minute and 100 a run are written.
The next one written after a refusal says how many were refused, and the
hundredth says it is the last. The page holds itself to the same 10, and 100
a page load. The file rotates as the engine's does: 2 MB, then three older
files, about 8 MB in all. There is nothing to set.

**Reading it.** In a text editor. While the engine is offline, Settings →
Engine Log shows the engine log's path, and now this one's under it. PURGE
leaves the logs folder, as before; the uninstaller's Yes deletes it with the
rest of `%LOCALAPPDATA%\LOCKON-EWAC`, and its prompt now says the folder holds
both logs. As for the other host commands, registering `app_log` is all the
permission it takes: the capability is unchanged.

**The tests.** Twelve in Rust, each writing to a folder of its own in the
temp folder: the log rotates as the engine's `RotatingFileHandler` does, and a
line that would take the file to the limit starts a new one, as Python's
does; however much is written, the four files stay under four times the
limit; the 29 cases; a secret's value; the cut; one line; a name; the limits;
the layout; a panic by place; and the start written after single-instance, so
a second copy of the app, which only brings the window forward, writes no
start without a close. Eight component tests hold the page's side, and the
Settings card test checks the new path.

**Left out.**

- The masking does not recognise a network's or a host's name written plainly
  in a message, outside quotes and URLs, or as one word in single quotes, the
  way JavaScript quotes a property's name. None of the app's own errors writes
  one; reading a property named by an SSID on something undefined would.
- A handler for an engine event that throws is caught where it runs
  (`src/lib/ipc.ts`) and still goes to the console only: it is not uncaught,
  so it is not this log's.
- The app does not show the file. A command to read it back would be one more
  way for the page to read a file, for a file a text editor opens.

### v2.1.4: A retest that read a check run only at the retest, a moved host and a stopped sweep as change

From the review of v2.1.3 (items 1, 2, 4, 5 and 6, and idea C). Each fix has a
test that fails without it; no migration. No rule or score changes, so the
rule set stays at 13, and nothing here moves a position. The five groups and
the delta's fields keep their names; three fields are added.

- **A check the operator ran by hand only at the retest raised NEWLY FOUND.**
  INSPECT, WEB EXPOSURE and the SMB drawer run only where the operator runs
  them, so anonymous FTP, a readable `/.git/config` and an open share on a host
  nothing had changed on were NEWLY FOUND when only the retest had run the
  check. `archiveChecks` now records where each ran: INSPECT by the ports it
  examined (`ports_examined`, with a web port whose check ran in part, not one
  a stopped scan never reached, and each finding's own port), the web exposure
  check by host, as a run follows a redirect to HTTPS on the same address to
  another port and the archive keeps the finding's port, not the run's, and the
  share check where its question was answered (`shares` a list; `[]` is an
  answer, `null` is not). A finding of one of these on a host and port the
  baseline's archive lists open, with no record of that check there, is NOT
  CHECKED IN THE BASELINE. A record from before `ports_examined` is read as
  having looked everywhere, so an older baseline moves nothing; a port closed
  at the baseline, a sweep with no row, or no archive leaves the finding NEWLY
  FOUND, as for the SMB and TLS checks.
- **A host DHCP moved read NO LONGER SEEN at its old address.** Hosts are
  matched by address, so the RDP machine moved from .41 to .42 had its finding
  NO LONGER SEEN, evidence of remediation, because the device now at .41 has no
  RDP. Where the baseline's archive and the export each record a MAC address
  for the address (the engine's reading of the ARP table) and none is the same,
  the address's baseline findings are NOT RE-CHECKED, on every route, the DEEP
  sweep's own SMB and TLS checks included. Only towards NOT RE-CHECKED: a MAC
  missing on either side changes nothing, and a case or separator difference
  is the same MAC. At its new address the host is NEWLY FOUND, and the section's
  key says hosts are matched by address.
- **A baseline did not say which archive it was recorded from.** A baseline
  recorded from a host report (EXPORT NODE REPORT) names no sweep or survey, so
  the section said its data could not be dated "as this computer holds neither
  its archive nor the time its sweep ended" while it held the archive, and a
  survey's baseline whose archive was deleted spoke of a sweep. BASELINE now
  keeps its archive's id, time and kind (`sweep`, `host` or `survey`) in
  `assessment_baselines.notes`, a column written as null and read nowhere
  until now, as `{"v":1,"source":{...}}`. The section dates the baseline by that
  time where its sweep's row records no end, whether or not the archive is
  still here, and reads the baseline's checks from that archive rather than
  every archive of its sweep, so a sweep saved before the SMB drawer ran and
  again after is the one the baseline holds the findings of. An older baseline
  is read as before, and when it cannot be dated the section says why for what
  it names: a sweep's archive and end gone, a survey's archive gone, or no
  sweep or survey named. A host report's baseline still has no sweep row, so
  nothing it lacks moves to NOT CHECKED IN THE BASELINE.
- **A stopped baseline sweep was not said to be stopped.** A baseline from a
  sweep HALT stopped holds nothing about the addresses it never reached, so a
  finding on one is NEWLY FOUND though nobody looked there then. The section
  now says so in an amber box before the counts, with how many of the planned
  addresses the sweep had reached (summed from `sweepScopes`; "not recorded"
  where a stopped subnet does not record its figures). A host the sweep names
  as not probed (`failedHosts`, a probe that failed) is NOT CHECKED IN THE
  BASELINE; the other addresses it never reached are only counted, so their
  findings stay NEWLY FOUND, and the box says why.
- **One baseline issue was STILL OPEN twice.** An export that holds the retest
  sweep saved before INSPECT and again after holds the port-only Redis finding
  and its proof from different archives, and `dedupeFindings` works within one
  archive. The port-only finding is now dropped where the export holds its
  proof, before comparing.

In-app COMPARE (`compareSweeps`) was checked against these and differs on
purpose: it compares two sweeps' ports by address and claims no fix, so a moved
host reads as ports closed at one address and a new host at another, and it
reads sweep rows, so a sweep stopped by HALT, which writes `completed_at`, is
not called incomplete; it has no findings, so neither the checks run by hand
nor the doubled proof reach it.

Left as they are: a host given a new address is NEWLY FOUND there and its old
findings are NOT RE-CHECKED only where both visits recorded a MAC for the old
address; a WEB EXPOSURE run on one port counts as the web check having looked
on the host's other web ports; and an address a stopped sweep never reached,
which the archive only counts, keeps its findings NEWLY FOUND, as the section
says.

### v2.1.4: Tiles refused behind a block page, a figure left waiting, empty tables, and every retest row

From the review of v2.1.3 (positions-map-engine: findings 1 and 4;
retest-report: LOW 1 and 5, and idea 2). Each fix has a test that fails
without it; no migration, no dependency and no new setting.

- **SATELLITE still went back and forth behind a block page, and so did DARK
  with its style read from the cache.** v2.1.3 ended the returns when a return
  failed at once on its style. SATELLITE's style is written out in the code,
  and DARK's can come from the WebView's cache, so behind a filter that
  answers the check and refuses the tiles, the style loads, every tile fails,
  and the map went offline on its tiles 4 s or more later, as for a lost
  connection. The review's driver counted 13 returns in 20 minutes. A tile
  error cannot tell a filter from a dead spot: MapLibre reports a network
  failure, a CORS refusal and a 403 page sent without CORS headers alike, as
  status 0. So a return that draws no basemap tile before its tiles fail now
  asks the server once more, at once, with the same HEAD request, which names
  no area. An answer means the server is there and its tiles are not: the
  returns end, as for a style, until the window reports a connection or RETRY
  builds a new map. No answer means a dead spot began after the return, and
  the returns go on, the hold-off doubling as before. A return whose tiles
  drew is a return that worked, and a later run of failures is a connection
  lost, as before. On the stub, over 20 minutes, each basemap now makes one
  return, two checks and no more. The style path is unchanged.
- **A parked rig's map stayed blank.** Tiles count as stopped only after 6
  failures spread over at least 4 s (`lostAfterMs`), so that a burst of bad
  tiles is never enough. MapLibre does not ask again for a failed tile while
  it is in view, so a map that does not move fails in one burst: parked where
  the tiles cannot load, it never went offline and said only that the imagery
  might be incomplete. A map that has drawn no basemap tile since its style
  was set now gives a burst `lostAfterMs` for one to load, and goes offline if
  none has. One that has drawn a tile keeps the online map, as before.
- **The message kept saying the map waits for the connection to change after
  it had changed.** After a refused return, a new connection set the returns
  going again but left the text, so the dashboard still read "…keeps this one
  until the connection changes" and the Reports map still left out that the
  online map comes back by itself. Both now go back to the plain offline text
  when the window reports a connection.
- **The report figure kept an online map whose tiles never arrived.** v2.1.3
  swapped the backdrop when more tiles failed than loaded once the view
  settled. A request that hangs holds back MapLibre's `idle`, and a SYN that
  gets no answer fails on Windows after about 21 s, past the figure's 20 s
  wait: the wait ran out with nothing failed, and the figure was the online
  map with the survey blank. A wait that runs out now swaps the backdrop too.
  An online figure that draws reaches `idle` well inside the wait.
- **"No offline basemap archive could be read" under a grid drawn because the
  installed archive would not load.** The note now says the archive was read
  but would not load, on each of the three ways to the grid.
- **An empty sweep printed a HOSTS table with its header and no rows.** It now
  says "No host answered in this sweep (see SUBNET SWEEP COVERAGE)", with the
  passive capture under it as before. A survey that heard no network says "No
  network was heard in this survey." in place of a bare NETWORKS table and the
  key under it.
- **The PDF printed 60 rows a retest group and the rest nowhere:** in the
  review's run, 60 of 318 STILL OPEN. **RETEST CSV**, in the EXPORT menu under
  DATA once a baseline is chosen, writes every finding of the comparison, one
  row each: RETEST (the group), SEVERITY, SUBJECT, FINDING, RISK_SCORE,
  SUBJECT_TYPE, CATEGORY, FINGERPRINT, BASELINE and BASELINE_RECORDED, in the
  PDF's order, through the cell writer the other CSVs use. The comparison is
  the one a PDF of the archive holds (`ReportData.retest`), so the two cannot
  disagree about a group. It is a file of its own: rows for the retest in the
  archive's CSV would break its one row per access point or host, and a
  second file from the same click would meet WebView2's prompt for more than
  one download. The sentence under a cut group now says where the rest are.

**Left out.**

- A return that meets a passing failure of its style still ends the returns
  until the connection changes or RETRY, as v2.1.3 designed it (the review's
  scenario D). The tile path has the same edge, narrower: the link must drop
  for the 4 s the tiles take to fail and be back for the check at once.
- A merged PDF's retest has no CSV of its own. The RETEST CSV is made from one
  archive and compares that archive alone with the baseline; the merged PDF's
  sentence says so.
- The second check and the tile rules are tested on the recording stub. A real
  block page has not been met in WebView2.

### v2.1.4: STOP as a failing receiver's port is dropped, and one full stop after a reason

Items 12 and 13 of the review of v2.1.3 (positions, map and engine: findings 5
and 6), both LOW, and both from before v2.1.3. Each change has a test that
fails without it. The GPS tests run against fake ports on a fake clock, under a
guard that blocks and records any real serial open or port listing: it
recorded none.

- **STOP could fail as the port of an unplugged receiver was dropped.** STOP
  looked at `serial` twice under `_port_lock`, to see that it was open and then
  to close it. The GPS thread closes a port whose third read in a row has
  failed, and it set `serial` to None without that lock. A drop between STOP's
  two looks left STOP closing None, and the engine answered "Command
  'stop_scan' failed: 'NoneType' object has no attribute 'close'", shown as an
  engine error. That came before the GPS thread was joined, before the engine
  log recorded the stop and before `scan_stopped` was sent; the port was
  closed anyway, by the drop. STOP now takes the handle out of `serial`, then
  closes it, and the drop takes it out and closes it under the same lock, so
  the two can no longer close one handle at once either. No code that holds
  the lock takes it again or waits for another thread while it does (pyserial's
  close cancels a pending read and does not wait for it), and the drop lists
  the ports after it lets go.
- **The port read twice where once would do.** `is_connected()` read `serial`
  twice (`serial is not None and serial.is_open`), and `update()` once more for
  the line. A STOP or a drop between two reads raised "'NoneType' object has no
  attribute 'is_open'": on the GPS thread at STOP, ending a loop that was ending
  anyway, and in the hardware test, which asks from a thread of its own whether
  the survey holds the port, and went no further. Each reads it once now. Once
  the reader is made, `serial` is set only under `_port_lock`.
- **"…keeping the existing snapshot.. Still using data…"** Settings says a
  failed UPDATE NOW as "Update failed: <reason>. Still using data generated …",
  and the reason the engine gives when NVD sends nothing it can use ends with a
  full stop of its own. Of the engine's own reasons only that one does, but the
  Windows and library text the others carry can. Four more Settings messages
  put a full stop after the host's reason the same way: an offline basemap that
  could not be checked, an OPEN FOLDER or a SHOW IN FOLDER that fails, and a
  purge that fails ("Purge failed: <reason>. Nothing is guaranteed…"). The
  host's "Opening the folder is only supported on Windows." is one such
  reason. Five messages outside Settings did the same: passive capture, and the
  LAN audit's segmentation check and TLS scan, when they cannot start; Reports'
  stored baselines when they cannot be read; and the banner when the engine
  fails to start. All ten now end the reason with one full stop, whoever wrote
  it, through one helper, `withFullStop` in `src/lib/sentence.ts`; the
  engine's and the host's words are unchanged.

**The tests.** Three in `test_gps_recovery.py`. The review's interleaving, with
the third failed read let fail from the port's `is_open` as STOP reads it:
STOP returns, no port is open, and RESUME opens the port; before, STOP failed
with the review's error. The other order, STOP sent while the drop closes the
port: STOP waits for the close, finds no port, and the port is closed once;
before, STOP closed it inside the drop's close. STOP right after one read of
`serial`: neither `is_connected()` nor `update()` raises. Six component tests
and one router test, each failing before: a failed CVE update, with the
engine's own reason and with one that has no data left to name; the basemap
check, whose host reason has no full stop, then OPEN FOLDER, whose reason has
one; SHOW IN FOLDER; a purge that fails, which goes no further; passive capture
and the TLS scan refused by the engine; and an engine that fails to start.
Each reason ends with a single full stop.
The review's threaded race, 150 runs each of STOP and of STOP then RESUME at
random moments around a search, still leaves no port open, no loop exception
and no RESUME refused.

Left out: the window is a few bytecodes. 3,000 runs of STOP at random moments
around a drop, on real threads, found no failure on the old code either, so
only the forced tests show it. The drop closes the port the reader holds when
it gets the lock, and does not check that it is the one whose reads failed: a
RESUME that opened a port in between would see that port closed as lost. The
engine runs one command at a time, STOP waits up to 2 s for the GPS thread,
and a read in progress ends when STOP closes the port, so that needs the GPS
thread held up past STOP's wait; nothing guards against it. The segmentation
check's message and the stored baselines' have no test that reaches them, and
none was built for a line each. After a purge, an engine whose memory could
not be cleared gives its reason in brackets, "(<reason>). Restart the
engine…": no full stop is put straight after the reason, so that message is
left as it is.

### v2.1.4: Back to an update that failed, what the log's mask let through, and the user's name in the engine's log

From the review of v2.1.3 (host, Rust and log: findings 1 to 3, all LOW;
items 14 to 16) and its idea E. None of it has been seen in the field. No
migration, and nothing new for the operator to set or answer.

**The copy a second try named, after going back to that update (item 14).**
v2.1.3 kept the copy a retry after a restore named. The review found a longer
history that still lost it. An update fails; its copy is put back and a week's
work is done under the previous version; the update, tried again, fails the
same way, and its error names that start's own copy, the only one with the week
in it and none of the update. Then the version meant to fix it fails too, and
the operator goes back to the update, which makes a newer copy of its own and
fails once more. The copy the second try named was then neither that version's
first copy nor its newest, and that start deleted it after only one newer
version had made a copy. TROUBLESHOOTING promised three.

The walk back from each start (in `backup.rs`) stops at a copy another version
made that records less than the next copy: that start may have succeeded. The
copy it stops at is now kept as well (`FromBefore::stopped_at`).
After an update that started, it is the previous version's newest, kept anyway;
after a return like this one, it is the copy the second try named.

- **The test** runs the review's sequence with sqlx's own migrator: the copy is
  still in Downloads after the return and after the next version, and goes when
  the third newer version makes a copy.
- **The model.** The review's model of the pruning and its fuzzers, with the
  change: no history loses a copy it did not lose before. In 3,000 histories of
  60 starts, a copy that a failed start made and named was deleted before three
  newer versions had each made one, with no other copy holding its work, 352
  times before and 178 after; after only one newer version, 211 times before
  and 23 after. The copies stay bounded: with sqlx's rule that a migration once
  applied cannot change, the most any of 1,000 histories of 200 starts held at
  once went from 8 to 10 (in one history; 9 in ten more), and histories of 600
  starts hold no more.

Left out: those 178. In each the operator went back to the failed version, and
then a newer version applied part of its update and failed, or a copy the update
had already partly changed was restored; either moves the walk's stop past the
copy. TROUBLESHOOTING now says so.

**What the log's mask let through (item 15).** The page and the host mask a
page error's message by the same rules before `lockon-ewac.log` holds it. The
review fed both hostile messages and found values that went through whole: an
IPv6 address after a word and a colon (`host:2001:db8::1`); a MAC with no
separators or in short form; a position with three decimals or fewer, or in
degrees and minutes; a passphrase after `password` and a space, or in single
quotes; the values after `psk`, `pwd`, `pass`, `token` and
`Authorization: Basic`; what a Wi-Fi profile holds in `<keyMaterial>`; and a
profile folder with a space in its name, `C:\Users\<first> <last>`, of which the
mask kept the second name. Each is masked now, in both twins:

- the value after `psk`, `pwd`, `pass`, `token` and `authorization` as after
  `passphrase`, `password`, `secret` and `key`; after `passphrase`, `password`
  or `authorization` a space does not end it, and a value in single quotes after
  them, or what follows `passphrase` or `password` and a space with no `:` or
  `=`, withholds the rest of the message; so does `<keyMaterial>`;
- degrees with minutes, and seconds, or with decimals become `<num>`; so does
  each of two numbers joined by a comma that fit a latitude and a longitude,
  with one to three digits before the point and two or more after it, three in
  one of them at least;
- a MAC as twelve hex digits with a letter among them and no letter or digit
  either side, and in short form, `0:0:5e:0:53:1`. After a word that ends in
  two hex letters, `MAC:00:00:5E:00:53:01`, the address is now the last six
  pairs: the mask had taken `AC` and five of them, and left the last pair;
- an IPv6 address after a word and a colon;
- a path through folder names with spaces in a user's profile folder or
  `OneDrive - <organisation>`, to the end of the name.

The rest stays as written: negative cases hold versions, durations, sizes,
ports, error numbers, a temperature in degrees and a message about passwords.
`tests/app-log-cases.json` went from 29 cases to 50, and both twins pass every
one. A port of the Rust rules to Python, run beside the page's bundled
TypeScript on 301,500 random messages built from the characters and words the
rules key on, found none the two mask differently. Masking a masked message
again changes about 7 of 10,000 of them, always by masking more (a number glued
to a drive letter, quotes the second pass pairs); the old rules did so about 9
times in 10,000.

Left out: what the mask still does not recognise, which SECURITY's "Data at
rest" row lists: an SSID or a host name written plainly, an e-mail address, an
IPv6 address or a MAC glued to a word, a position given as two separate values
or with two decimals, a path with no drive letter, and a few rarer kinds.

**The user's name in the engine's log (item 16).** The bug template asks for the
last 30 lines of `ewac-engine.log` in a public issue. Every engine start wrote
the log's own path and the build's `bundle_dir`, both under the folder Windows
names after the user: the review counted the account's name in 186 of a real
log's 357 lines, all from those two lines. The log's formatter now writes a
folder of the profile as the variable that names it, longest first
(`logging_setup.shown_paths`), so a start writes
`Engine starting (log: %LOCALAPPDATA%\LOCKON-EWAC\logs\ewac-engine.log)`. It
does so for every line and traceback, so an OSError that quotes a folder in
`%TEMP%` is covered too. The UI
still gets the real path: `ready` and `engine_error` carry it, and so does the
tail the Engine Log card shows. `test_log_paths.py` holds it, end to end through
`configure()` with `%LOCALAPPDATA%` in a temp folder. The bug template now asks
for IP addresses and the Windows user name to be taken out as well, of the
reporter's own networks too, and SECURITY says what the engine's log holds.

**Idea E.**

- The page's own limit dropped errors the host never heard of, so the host's
  "N page errors were not recorded" line counted only its own refusals. The
  next error the page sends now says how many it dropped, and the host adds
  them to its count.
- The host wrote each log line and the panic line to stderr with `eprint!`,
  which panics when stderr cannot be written. Each line now goes to the file
  first, then to stderr, and an error writing stderr is ignored.
- The host read a page error's whole message into memory before cutting it to
  2,000 characters; it now reads 2,001 at most.

**The tests.** In Rust, the backup test above, two app_log tests (the page's
dropped count with the host's, held to a limit; no `eprint!`, and the file
before stderr) and the 50 cases; a component test for the dropped count; and
`test_log_paths.py`, nine.

### v2.1.4: Two radios with one address, placed as one, and what R and F allowed for in older surveys

From the review of v2.1.3 (positions: findings 2 and 3, items 10 and 11, and
ideas 1 and 2, the user's ideas A and B). Each change has a test that fails
without it.

- **A clone across a base was placed as an ordinary fixed access point.** The
  bound of v2.1.3 gives an address no position only when physics rules out one
  fixed transmitter, and at base scale that takes very strong readings: at
  2.4 GHz about -43 dBm at both places 500 m apart, -46 dBm 700 m apart,
  -49 dBm 1 km apart. Two radios with one address, each passed 30 m away,
  read about -50 dBm, so through 0 to 5 dBi they were given no position only
  from about 0.3 to 1.5 km apart; nearer, every method placed them between
  the two, as resolved (500 m apart, 2.4 GHz, 0 dBi: 60 runs of 60, the
  radius covering either radio in 7). `detectTwoGroups` now compares how the
  readings of two groups of places heard at -60 dBm or stronger fall off:
  each fitted alone with its own position, power and exponent, then both from
  one position. When one position fits so much worse that one transmitter
  would leave the misfit less than once in 100,000 (an F test, times the
  pairs of groups compared), the estimate keeps its position and radius and
  is marked **heard at two groups of places**, code G, said to be in doubt as
  a mirror-ambiguous one is: the POSITIONS legend and each row, the limits,
  the CSV's POSITION and codes, the KMZ's pill, line and count, the GeoJSON,
  the popups, the archive table and the drawer, and out of the "well
  constrained" figures. Simulated with 3 dB of fading, it marked one fixed
  access point in none of 60 runs in any of the review's 36 settings or 137
  more with two roads within 300 m of it (8,220 runs), and two radios 300 m
  to 1.5 km apart that the bound left placed in 1,647 of 3,250 runs: 98% at
  15 m from each road, 76% at 30 m and 18% at 60 m. Position method version
  6 (`LOCALIZATION_VERSION`); no position, radius or other code changes.
- **The docs gave only the 2 km case.** FEATURES, the location methods
  (§4e) and the appendix's limits now give the base-scale figures beside it,
  what G catches and misses, and the reach of "moves with the rig": a radio
  read at -45 to -55 dBm is recognised as moving only over about 0.6 to
  2.0 km of route.
- **The limits said "up to 9 dBi" for surveys whose codes allowed for
  0 dBi.** R and F are frozen when a survey is saved, and before position
  method 5 F allowed 6 dB, a 0 dBi antenna and a reflection, and R rested on
  300 m alone. WHAT THIS REPORT CANNOT TELL YOU now reads each survey's
  method from its `savedBy` and says which: the 9 dBi sentence only for codes
  from method 5 on, the 0 dBi one for the rest (a survey that recorded no
  method was saved before v2.1.1, so by method 3 or earlier), and both, with
  their counts, when a document holds both. A line also counts the placed
  networks of surveys placed before method 6, which were never checked for
  G. The appendix names each survey's method as before.

Left out, measured: a steadiness test for "moves with the rig" (idea B). A
hotspot in the car reads about the same all along the route, and the test
asked how much worse the readings fit the best fixed transmitter the bound
allows than one steady level. At its most sensitive setting that marked no
fixed access point in any of 52 simulated settings, 60 runs each, it marked a
hotspot carried round a 250 m loop in 23 runs of 60 (v2.1.3: 1) and round a
400 m loop in 17 (2), and no more than v2.1.3 on straight drives of 500 m,
1 km and 1.5 km (3, 39 and 28 of 60). A looser setting caught 37 of 60 on
both loops but marked a fixed access point inside a walked loop. The review
asked for most runs with no new R on a fixed access point; neither setting
gives both, so it was not shipped.

What G costs: shadowing that stays alike for 50 to 100 m along a road (6 to
8 dB) bends a road's readings as a transmitter elsewhere would. One fixed
access point heard strongly from two roads in such shade was marked in 17 of
1,237 simulated runs that compared the two (up to 3 of 60 in one setting),
and two radios in it were caught in only 101 of 790. A survey placed before
v2.1.4 was not checked. On the development database (13 missions with fixes,
446,663 readings, 8,805 network histories) version 6 marks no network and
changes nothing against version 5, before and after the device pass: no
placed network there was heard at -60 dBm or stronger in two groups of
places, and all 6 that move with the rig and both heard too far apart are as
they were.

### v2.1.5: LAN hosts whose maker was guessed from 78 prefixes, a gzipped login page called an archive, and headers read from the page

From the review of v2.1.4 (lan-survey: findings 2, 5, 6, 7 and 8). Each fix has
a test that fails without it; no migration, no dependency and no new setting.

- **A LAN host's maker came from a list of 78 prefixes typed by hand.** The
  survey reads Scapy's `manufdb`. Of the 35,127 prefixes there, the LAN side
  answered 274 (none of Dell's 166, none of Hikvision's 69), and 13 of its 78
  named a company the IEEE list does not (`a8:5b:78`, Apple's, was "LG
  Electronics"). It also cleared the locally administered bit and looked
  again, so a phone's random address could be given a real company's name.
  Both sides call `scanner.oui.lookup_vendor` now, and a locally administered
  address is `Randomized (Local)` there before the table is asked: `manufdb`
  lists 199 prefixes in that space itself. For the survey that changes a BSSID
  only if it is under one of those 199, and the evil twin rules already said
  such a BSSID names no vendor. Four prefixes are kept by hand, for virtual
  machines the table hides: Hyper-V's (Microsoft), VirtualBox's (PCS
  Systemtechnik), its host-only adapter's and QEMU's (both locally
  administered).
- **The device guess believed the maker before the ports.** A PC with 135, 139,
  445 and 3389 open was a "Network Printer" by HP, a "Network Router" by ASUS
  and an "Android Device" by Samsung. That was rare only because the maker was
  rarely known. The order is now: a Windows version the SMB service
  volunteered, the services' own words, the host's name, ports that name a
  device or Windows, the maker, the other ports, the TTL. HP has no maker rule.
  445 alone does not decide against a TTL of 64 or against Apple and Raspberry
  Pi, whose machines share files over it too. A phone maker's device with a
  web, SSH or DNS port open is not a phone (Huawei's and Xiaomi's routers), an
  ASUS address is a router's only where a web or DNS port answers, and a
  random address is a phone's only while no port says otherwise. For hosts with
  no known maker, 60,000 made-up combinations of ports, name and TTL give the
  answer they gave, but for two rules: 135 alone now says Windows, and a
  printing port beside 135, 3389 or WinRM no longer says printer.
- **445 still said Windows for a maker with no rule.** A Synology or a Brother
  printer that shares files, with a TTL of 64, was passed over by the maker
  rules and then given the Windows label the TTL had ruled out (review of the
  v2.1.5 candidate). `_os_from_ports` reads the TTL too: with one Windows does
  not send, 445 says Windows only beside 135, 3389 or WinRM. Without another
  clue such a host is Linux/Unix or a router, by its TTL. Synology and QNAP have
  a maker rule, "Storage / NAS". 5000 beside 445 no longer says Apple, since it
  is a NAS's own page, and a random address with 445 open is not a phone.
- **The maker rules matched parts of words.** "LG", "HTC" and "Amazon" were
  looked for anywhere in the name, which was safe for 78 short names. In
  `manufdb` they stand in ALGOSYSTEM, BHTC and Digitron da Amazonia. Each rule
  names the company as whole words now.
- **A compressed page was judged by its compressed bytes.** An embedded server
  that gzips whatever it sends, and answers every path with a login page
  holding a new token, gave three HIGH, CONFIRMED findings, "gzip archive is
  downloadable"; its login form over plain HTTP went unreported, and an exposed
  `.env` sent that way was missed by a run that read complete. gzip and deflate
  are undone before the baseline comparison and the validators, to 8 KiB of
  output from the 8 KiB read, so a bomb costs under a millisecond. A stream
  that breaks, and `br` or `zstd`, for which the engine has no decoder, leave
  the path not tested (`paths_unread`) and the run incomplete. What was read
  before the break can still prove a file.
- **The Server header was searched for in the whole answer.**
  `X-Backend-Server: Apache/2.4.49` in front of `Server: nginx/1.28.0`, or a
  page that prints "Server: Apache/2.4.49", gave the host CVE-2021-41773; an
  empty `Server:` gave it the next header line. One reader now takes the header
  of that name from the headers alone, for HTTP, HTTPS and SSDP. The other
  places that read headers use the HTTP library's parsed ones.
- **A page's title was read only when it came with the headers.** A camera that
  writes the two apart was "HTTP/1.1 200 OK", and its host had no name. The
  read goes on to the title inside the same 2,048 bytes and 3 s, for 1 s at
  most, and stops when none can come: a stated length reached, the last chunk,
  `</head>`, a type that is not HTML, a compressed body, or the server closing.
  On the loopback, those answers cost what they did. One that sends an HTML
  type, states no length and is left open costs 1.0 s on that port, where it
  cost nothing; QUICK and DEEP probe a host's ports side by side, so there that
  is once a host.

What this does not do: a maker with a small IEEE block (a prefix shared by
several companies) is still Unknown, on both sides. QUICK probes no printing
port, so a printer there is told by its own words or not at all. And a sweep
saved before v2.1.5 keeps the makers and guesses it was saved with. No finding,
severity or retest fingerprint reads either field; but a false archive finding
in a baseline will read NO LONGER SEEN once the check runs again, and an Apache
CVE taken from another header line likewise.

### v2.1.5: A mark the device pass dropped, a nearly loaded report map, elevation taken for the basemap, and the copy a mistaken restore cost

From the review of v2.1.4: positions-host findings 1 to 4 (items 4, 18 and 19)
and retest-report LOW 2 and LOW 5 (items 12 and 17).

**Code G lost in the device pass (item 4).** A router's cloned network was
marked heard at two groups of places, then pooled with the router's other
networks. Pooled readings seldom read as two radios, so it took the device's
position and lost the mark, live before an archive, on replay, and in every
export (224 of 287 runs in the review). `resolveDevices` now leaves a marked
network's readings out of the pool and gives it the position of the device's
other networks wherever they resolve, with its mark and note first. Two other
rules were tried. Keeping its own estimate keeps the mark on a position between
the two radios: of 590 marked runs its radius covered the genuine radio in 80,
at a median 227 m, against 578 at 9 m for the rule shipped, and v2.1.4's 471 at
41 m with the mark lost in 470. Taking the device's only where the two agree and
it is tighter, as other networks do, covered it about half as often as always
taking it, because a marked network's own position is the one in doubt.

The siblings were touched too: one with no position of its own was placed from
readings that were partly the copy's. Where siblings were barely heard (480
runs), v2.1.4 placed 447, with 125 of their transmitters inside the radius and
58 siblings marked G for the copy; now 312 are placed, 105 inside, none marked,
and the rest have no position. Position method version 7
(`LOCALIZATION_VERSION`): only devices with a marked network change. On the
development database (13 missions with fixes, 446,663 readings, 8,805 network
histories) no network is marked, and no position, radius or code changed. The
limits count the networks method 6 placed with their device, which may have
lost the mark; the archive cannot say which did.

**What G misses and marks wrongly (item 18).** The figures in the docs were for
500 m past each radio, driven once, and did not say so. At 30 m from the road
76% of clones are marked after 500 m, 42% after 400 m, 3% after 300 m and none
after 200 m, with a scan every 25 m. Walked or repeated routes mark one fixed
access point more often: places closer together than a shadow is long are not
independent readings of it, and the F test takes them for such. With shadowing
alike for 10 to 50 m, one was marked in none of 2,577
runs driven once, but 4% walked once and 7% walked three times, up to 52 of 243
in one setting. The appendix's limits, FEATURES and the location methods (§4e)
say so. The figures for copies, shaded roads and walked routes were measured
again on the shipped code; the two rows of settings with no false mark are
v2.1.4's. The rule itself did not change: a correction for correlated places would need the length of the
shadows, which the readings do not give.

**A nearly loaded report map replaced by the grid (item 12).** v2.1.4 swapped
any figure whose wait ran out, because tiles that hang never fail. With no
archive installed, eleven tiles loaded and one on its way became a grid whose
note said the map could not be fetched. The figure now follows each tile from
its request to its answer. With no archive to swap to, a wait that ran out keeps
the online map when more tiles loaded than failed or hang, and the note says
BASEMAP MAY BE INCOMPLETE and how many of how many had not arrived. All tiles
hanging, or one loaded and the rest hanging, still gives the grid; an installed
archive is still used.

**Elevation counted as the basemap (item 17).** `isBasemapSource` took every
source but GeoJSON for the basemap, and the 3D ground's elevation comes from
another host. With 3D on behind a filter that blocks the imagery, each elevation
tile that loaded ended the run of failures and the map stayed blank online; with
the elevation blocked, its failures could take a good basemap away. Elevation
sources (`raster-dem`) no longer count, and their failure has its own words. The
report figure shares the rule, though it draws no 3D ground.

**A mistaken restore cost the newer copy (item 19).** An update failed, its copy
was put back and used for a week, and the update failed again, naming that
start's own copy. Put the first back by mistake, both being named for the same
version, and the next start made a third copy: the one with the week was neither
the version's first nor its newest, and was deleted. Migrations cannot tell this
from a retry, since all three record the same ones, so the copies are compared:
`src-tauri/src/backup.rs` keeps a copy when no kept one of its version both has
the last row of each of its tables and records no migration it lacks, at most
two a version, for each of the last three. The queries of one comparison took
14 ms on a database of 148 MB. Without a restore there is never such a copy, so
updates that start keep three as before. In a model of 3,000 random histories of 60 starts, v2.1.4
deleted 178 copies before three other versions had made one with no other copy
standing for them, and now none; with restores of any copy at random, 1,000
histories of 200 starts still lose 7 (226 before) to the limit of two. The most
copies held at once in any history went from 9 or 10 to 11 or 12. TROUBLESHOOTING's
restore paragraph says what is kept and that limit.

The review of the v2.1.5 candidate found two holes in it. An update that
rewrites a table's last row and fails at a later migration makes the retry's
copy differ from the one before it, so the retry's took the second place and an
earlier week's only copy went: both places are now filled from the copies that
record the fewest migrations first. And a copy an antivirus or a sync client
held for the 1.4 s SQLite tries was read as holding nothing, and deleted if the
program had let go by then: only one SQLite calls no database, or a damaged one,
is passed over now, and any other that will not open is kept, as one only in
the cloud is. The figures above were measured before this. In a second model, on
the tables of the real migrations, where updates rewrite rows and any copy may be
put back, 150 histories of 60 starts lost 26 copies instead of 36; where only the
running version's first or newest copy is, 1 or none either way.

**The tests.** Devices: the mark, its note and the position across 18 simulated
copies, one sibling, and siblings that cannot be placed; the same drive through
the store into an archive and through a replay from SQLite. The figure and the
live map: a nearly loaded figure, two that did not load, one with an archive,
and elevation tiles loading and failing. Five in Rust: the mistaken restore,
the limit of two, the comparison itself, the rewritten row and the held copy. Each fix's tests fail without it.

### v2.1.5: A retest that called an issue gone without reading what it rests on

From the review of v2.1.4 (items 2, 3, 13, 14, 15 and 16, and idea B), then
from the review of the v2.1.5 candidate (items 1, 10, 13 and 14, and idea A;
the second list below). The rule throughout: when nothing shows a fix, the
answer is NOT RE-CHECKED, and when the baseline did not read what a finding
rests on, it is not called new. Each fix has
a test that fails without it; no migration. No rule or score changes, so the
rule set stays at 13. The five groups keep their names. The rules are in
`src/lib/retestEvidence.ts`; the PDF and the RETEST CSV read one comparison.

- **A service CVE was NO LONGER SEEN because its port had been probed.** A
  retest whose SMB read timed out, an FTP greeting slower than the engine
  waits, a version the service now hides, and CVE data older than the
  baseline's each matched no CVE on an unchanged host, and read as remediation.
  A CVE finding is now NO LONGER SEEN when a retest sweep found its port
  closed, or read every product the finding rests on again with another
  version, against CVE data known on both sides that covers the baseline's
  (below). A version that only says less ("2.4" after "2.4.49")
  is not another version. EternalBlue and BlueKeep need the sweep to have read
  the Windows version over SMB. An OpenSSL a header names is not gone while
  another port of the host names that version, as its advisories move between
  ports.
- **A rogue access point heard without the network it copies was NO LONGER
  SEEN.** It is scored against its neighbours of the same name, so alone it
  raises nothing. It is now NO LONGER SEEN only where one survey scored it
  again, heard within 30 seconds of an access point it was compared with, under
  one name, with the security of both read. Where every access point of the
  name was marked, none is known to be the genuine one, so all have to be heard
  again. A verdict that only uptime, signal or channel indicators lifted over
  the threshold is never shown gone: those change by themselves.
- **An access point whose security was not read was NO LONGER SEEN.** Its mode
  has to be read, and for TKIP and WPA3 transition its ciphers and key
  management.
- **One unchanged CVE was under both NO LONGER SEEN and NEWLY FOUND** when
  another port of the host named a distribution on one visit only (a DEEP
  baseline and a QUICK retest), which files the match as possibly backported.
  Two CVE findings on one host and port with a CVE in common are one issue,
  STILL OPEN. Where one side does not name its CVEs, the port decides.
- **The RETEST CSV did not say when the baseline was gathered or that its
  sweep was stopped**, so its reader took old data as gathered the day it was
  recorded. Three columns at the end say what the PDF says.
- **The rule for another device at an address had two holes.** Deleting the
  baseline's archive deleted its MAC addresses, and an export of several
  archives pooled them, so with the baseline's device in one and another device
  in the next, the other's closed ports settled the finding. Each archive is
  asked by itself now.
- **A baseline keeps what a retest reads of its archive** (idea B), as `kept`
  beside `source` in `assessment_baselines.notes`, with a version of its own.
  v2.1.4 still reads the source of such a baseline; a `kept` that is missing,
  malformed or of a later version is read as none, and the baseline as an older
  one. MAC addresses are kept only for hosts with a finding. Host records stop
  at 256 KB, hosts with findings first, and a baseline finding on a host left
  out is NOT RE-CHECKED. SECURITY.md says what stays when the archive is deleted.
- **A host report did not name the CVE data its sweep used**, so no retest
  could have shown a CVE of its baseline gone. EXPORT NODE REPORT records it.

Not counted as a re-check: an INSPECT that ran again and found nothing. Each of
its checks returns None for a service that passed and for one that did not
answer, and the web check's `complete` can describe the server it was
redirected to. The report's key said nothing had looked again; it now says the
record does not tell the two apart, and to confirm the fix by hand.

What the rules cost: a fix that keeps the version string, a service that stops
stating one, and a network that is really gone beside its copy are NOT
RE-CHECKED where they were NO LONGER SEEN. An access point copying a name with
look-alike letters is compared by the engine but not paired by name here, so it
is NOT RE-CHECKED too.

The second review found the same error mirrored: what only the retest had read
was called new.

- **An unchanged CVE was NEWLY FOUND** when the baseline had the port open but
  read no version there, or when its CVE data was older, which is every retest
  after an UPDATE NOW. The rule for a CVE that is gone is now asked of the
  baseline too (`cveUnreadThen`): on a port it lists open, it has to have read
  another version of every product the finding rests on, against data that
  covers the retest's, or for EternalBlue and BlueKeep the Windows version.
  Otherwise the finding is NOT CHECKED IN THE BASELINE. A port or a host the
  baseline did not have is still new. `kept` gained the products and versions
  read on each open port, and whether the Windows version was. The evidence is
  the baseline's own, so this also works for one recorded from a host report.
- **Deleting the archive of a very large baseline changed its comparison.** Its
  archive was read while it was there, and `kept`, cut at 256 KB, after that: a
  TLS finding went from NOT CHECKED IN THE BASELINE to NEWLY FOUND. `kept` is
  read first now, and the archive only for a baseline without one; and nothing
  is called new on a host that `kept` left out. The cost is that a sweep of
  more than some 1,500 hosts says less about the hosts with no finding, even
  while its archive is there.
- **A sweep recorded the CVE data in force at SAVE, not at the sweep.** UPDATE
  NOW between the two gave it newer data than it was matched against, which the
  rule above trusts. The store takes `cveInfo` when the sweep starts, so data
  that changes during the sweep is recorded as the older. An update that
  finished with Settings closed was not noticed until the next start, and is
  now.
- **"No smaller" was the wrong test for CVE data.** An update asks NVD for
  every product again and fails whole, so newer data is never a part of an
  answer. But the count is of claims: the download of 2026-12-20 held 34,770
  for 3,161 advisories, 284 of them for one, which NVD can rewrite as a single
  range; and MySQL was cut at the newest 1,000 of 1,328 records, so old ones
  drop out as new ones come. The same data also had two counts, 34,770 right
  after the update and 34,782 from the next start, as `cve_update_complete`
  left out the built-in list; it no longer does. One entry fewer left every
  upgraded service NOT RE-CHECKED. The data now has to be no older and hold at
  least 95% as many entries, which still tells the 22 built-in entries from a
  download. Growth was never evidence that nothing had dropped out, so nothing
  that could be trusted is lost.
- **Wi-Fi findings were NEWLY FOUND whatever the baseline had read.** `kept`
  now holds, for each access point a survey did not read in full, which part it
  did not: the mode, the ciphers, the key management, the WPS, or the
  comparison a rogue verdict comes from, with a hash of the name it was heard
  alone under. A new finding that rests on that part is NOT CHECKED IN THE
  BASELINE. A radio that took the copied network's name since is still new,
  which is what the hash is for. An access point the baseline never heard stays
  NEWLY FOUND, and the key says that this does not mean it was absent. Where
  the baseline's coverage records Wi-Fi outages, a box above the counts says
  for how long, and apart from that for how long it is not known whether the
  Wi-Fi was scanning.
- **The section shows both sides' CVE data** (idea A), date and entries, with a
  sentence where one does not cover the other. The RETEST CSV has the two dates
  in two more columns at the end.

### v2.1.5: Route driven with the Wi-Fi not scanning, and a survey that resumes by itself

From the review of v2.1.4 (survey engine: findings 1, 3, 4 and 9 and the small
items; items 1, 6, 7, 8 and 20, and the user's idea A).

- **An outage of the Wi-Fi was reported as surveyed.** Coverage calls a
  stretch unrecorded when it holds neither a fix nor a reading, so with the
  GPS working, an adapter that was gone for 20 minutes of a 30-minute drive
  left no trace: "Time recorded: all of it", and the 13 km driven meanwhile in
  "Distance surveyed". `wifiOutages.ts` now takes the time from each logged
  fault to its recovery, and never from readings being absent, since an empty
  road has none either. Readings only take time out of an outage (a second
  adapter went on hearing). What is left over 30 seconds is listed with its
  reason and metres, and is out of the distance and the area. A pause, an
  aborted scan and the mission's end close an outage, a sleep suspends it, and
  no second is in both an outage and an unrecorded stretch.
- **What was not being logged.** A radio that stopped scanning (`scan_stalled`)
  was a toast and a badge; it is now a SCAN_ERROR dated from its first bad
  scan. Faults overlap, so SCAN_RECOVERED is written when the last open one is
  over (`wifiFaults.ts`). The engine says again, in each run, a fault that
  outlasted a PAUSE, and says when it has found an adapter: the app used to
  wait for the first network heard, which an empty road never gives.
- **No migration.** The outages are the last entry of the JSON in
  `unrecorded_spans`, with no `from`, which older versions skip. When this
  database was first opened by a version that logs every stop is a row in
  `maintenance_flags`; a survey from before it, and an archive with no such
  entry, says that whether the Wi-Fi scanned throughout is not known.
- **A working fallback adapter was a fault with no recovery**, and explained
  the next stretch without data. It is a warning now and not an event, and
  older missions' rows of it are recognised and left out.
- **RESUME with the engine offline** showed SCANNING and wrote RESUMED. The
  button and Ctrl+S had a copy each of start, pause and resume;
  `surveyControl.ts` is the one now, and says SCANNING only once the engine has
  the command. Ctrl+S held down counted every key repeat. Missions were named
  for the UTC date, the day before until 07:00 in Bangkok.
- **A survey resumes after the engine dies** (idea A), once the replacement has
  said `ready`, with what it was started with; RESUMED is written when the
  engine says the scan started. Only if the operator's last word was to scan,
  and at most three times in ten minutes. A gap that short is under the
  30-second threshold, so every scan that stopped by itself is in the notes.
- **A clock set back mid-drive** left fixes in the history whose times came
  round again: 167 m off for a 30 s step at 40 km/h. A fix more than 2 s older
  than the newest one held empties the history.
- **Leaving town became an outage** (this and the four below are from the
  review of the v2.1.5 candidate). With a driver that sends no scan-complete
  notices, a list of access points none of which is re-heard was a bad cycle,
  so an empty road was a stall until the next network. An empty list was no
  evidence at all, so a radio that died silently went in as surveyed. Both are
  now `unsure`, by the same threshold: `scan_stalled` with `certain: false`, a
  SCAN_ERROR whose text says it is not known, and a stretch counted neither as
  surveyed nor as an outage, and said. A refused request is still certain, and
  replaces an unsure run; accepted requests with nothing heard turn it back.
- **A stalled first adapter was an outage while a second one was scanning.**
  Only networks heard took time out of an outage. The engine now says when an
  extra adapter is completing scans (`extra_adapter`, `state: cover`), dated
  from its last good scan when it stops, and `wifiFaults.ts` writes a fault only
  when nothing covers. It covers only once its readings are being recorded, not
  while a band is held back for calibration.
- **A clock set back hid an outage or invented one.** Events were sorted by
  their stamps, so a RESUMED stamped before its PAUSED left the survey paused
  for good. They are read by row id. The step is measured against
  `performance.now()` on the 2 s poll and at each event, and written as a
  SCAN_RECOVERED row with its own text, since the table's CHECK allows no new
  kind without a migration. Where the step is known, an outage has its real
  length and the mission too. Where it is not, the notes give the outage with
  its length not known. Readings stamped in a repeated stretch take nothing out
  of an outage.
- **Automatic resume used the interval the survey began with.** Moving the
  slider now changes what a restarted engine is sent, also while it is
  restarting. RESUME already read the setting. The GPS port the engine finds is
  the only other thing that changes in a running survey, and was already kept.
- **PAUSE and RESUME before the engine had answered** showed PAUSED over a
  running scan, and an engine that then died was neither resumed nor written
  down. The engine answers in order, so `surveyControl.ts` keeps what it was
  sent, and an answer to a stop is old news while a start sent after it is
  still to come. The 2 s status is treated the same way.
- **Beacons from before START.** With a scripted scan, a newly started engine
  published every row it was given, however old. A row heard more than 3 s
  before START is now left out of the first results. How long Windows itself
  keeps such rows was not measured.

Left as they are: the maps and the KMZ draw an outage's route like the rest,
and until the first fix after a clock step a reading can still be misplaced or
get no position. With a driver that sends no notices every long quiet road is
listed as not known, since nothing on that computer can tell. Near a clock step
the route and its distance are approximate. The new events have been run only
against scripted adapters and a stub engine, not on a drive.

### v2.1.5: Wi-Fi texts that follow the ciphers read, a security not read left unknown, and control characters in names

From the review of the v2.1.5 candidate (items 3, 4, 17, 20 and 21). Every
wrong text and label below came out of the released code when it was given the
case; the counts are of the development database, 5,641 access points.

**A finding named TKIP where there was none (item 3).** The rule for a network
that still accepts WPA1 beside WPA2 said its clients could join "with the
deprecated cipher", and the WPA1 rule was titled "WPA1/TKIP" and told of the
attacks on TKIP. 498 access points of the first kind offer only AES, and 10 of
the second. `encryptionRuleText` now adds to the rule's own text what the beacon
showed: TKIP offered, WPA1 accepted with AES and no TKIP, or a cipher that was
not read. The sentence on group traffic is gone, since the group cipher is not
read. The score, the severity, the remedy and the fingerprint are the rule's,
as they were, so a baseline or an older archive matches the reworded finding.
A report gathers findings by their title, so the two kinds are now two groups,
each with a reason that is true of all in it. `METHODOLOGY_VERSION` stays 13:
only the words changed.

**WEP read into a beacon that was not read (item 4).** With no RSN or WPA
element the privacy bit was taken to mean WEP, and its absence to mean open. A
WPA2 network whose elements Windows returned empty or cut came out as WEP,
CRITICAL. The security is now unknown (`security_from_ies` returns nothing) when
the elements are empty or end in the middle of one, when WAPI, OSEN or an RSN
Override element stands alone, and when the privacy bit is set beside an
802.11n, ac, ax or be element, none of which the standard allows with WEP.
Unknown raises no finding and replaces no stored value; the rogue-AP scorer's
cache now keeps the reading before it as well, and the scorer no longer counts
an unread security as the weaker side of a split.

What that costs: a WEP access point sold with 802.11n, against the standard,
now reads unknown, and so does one whose every beacon ends in a broken element.
A set of elements cut exactly between two of them looks whole and is still read
as WEP or open. The absence of the mandatory rates element was considered as a
sign of a cut and left out: a driver that omits it would lose every true WEP
and open network. The one WEP access point in the database is 802.11a and is
reported as before.

**Control characters in names (item 17).** An open "KESTREL" plus U+0001 beside
the secured one was CLEAR, and the popup, the CSV and the KMZ dropped the
character, so the copy also read as the network it copied. The scorer now
ignores control characters as it does the other invisible ones, and reads a tab
or a line break as a space. `visibleText` marks every character the scorer
ignores (`⟨U+0001⟩`, `⟨U+3164⟩`), on the screens, in the CSV and in the KMZ; the
test reads the scorer's list from its source and compares the two over all of
Unicode. A joiner or selector is left where the name is spelled with it: in an
emoji, a keycap, and between letters of Arabic, the Indic scripts, Khmer and
Mongolian. A variation selector after a Chinese character, which picks a form of
it, is marked. The GeoJSON keeps the names as they were heard.

**An estate being renewed (item 20).** WPA beside WPA2, and WPA2 beside WPA3,
were accepted; the three together gave the WPA2 access points 15 points and the
WPA ones 20, and with the 10 of a locally administered address each was
SUSPECTED. The three together are now accepted. A WPA access point there on
another vendor's hardware is still marked `encryption_downgrade`, and WPA beside
WPA3 with no WPA2 is a downgrade as before. A WPA copy on the same vendor's
address, or on one that names no vendor, is no longer marked by its encryption
alone in such an estate; a fresh radio, a stronger signal and the rest still
count. The evil twin methodology is version 11.

**Labels (item 21).** 802.1X with SHA-256 alone was called WPA3-Enterprise
whatever it said of management frame protection, and with SHA-384 alone
WPA2-Enterprise; both are WPA3-Enterprise when protection is required and
WPA2-Enterprise when it is not. A pre-shared key with SHA-384 (AKM 19 and 20) is
Personal. WPA3 compatibility mode, where the RSN element says WPA2-PSK and an
RSN Override element offers SAE, reads as WPA3 transition; it read as WPA2. A
transition network that also has a WPA1 element is "WPA/WPA2/WPA3-Personal
(transition)": the rule for WPA1 still accepted knows it by that, so a new scan
of one offering only AES raises that MEDIUM finding, which it did not before.

**Checked.** On a copy of the database, version 11 gives every access point the
verdict and score version 10 does, in each of 15 surveys and over all together,
and no finding changed its score, severity or fingerprint. The database stores
what was read and not the elements, so it cannot say how often the cases of
items 4 and 21 occur, and none of this was tried against a real access point.

### v2.1.5: A stopped sweep called complete, a purge that could not be finished, and reads that failed as "no data"

From the review of the v2.1.5 candidate (items 2, 16, 18, 19 and 22). No
migration, no rule or score change, and no position moves.

- **COMPARE listed hosts a stopped sweep never reached as gone.** STOP SWEEP,
  the engine's aborted end and a disconnect all write `completed_at`, and that
  was all SCAN HISTORY and COMPARE read: a sweep stopped after 8 of 40 hosts
  was COMPLETE, and the other 32 were GONE with nothing said. How a sweep ended
  is now kept with its row, as `end` in the JSON of `probed_ports`:
  `{"stopped":true,"finished":["192.0.2.0/24"],"unfinished":[]}`, where a
  finished subnet is one the engine says probed its whole plan. The readers of
  the ports take `tcp` and `udp` alone, so an older version reads the row as
  before, and `completed_at` still means when the sweep ended, by which the
  retest dates its baseline. COMPARE calls a host gone only where the later
  sweep had finished; the others are under NOT SEEN, PERHAPS NOT REACHED. The
  history says STOPPED, for a subnet that stopped early in a sweep that ran on
  too.
- **An older sweep says what can be known of it.** Where its row records no
  end, an archive of it saved on this computer may: one that says it was
  stopped, or whose every subnet had finished. Otherwise it reads ENDED, not
  COMPLETE, and COMPARE says, where a host differs, that if the sweep was
  stopped a host it never reached reads as gone (or new).
- **PURGE INCOMPLETE asked for something the app refused.** After a rewrite
  that failed the card said to purge once more, and EXECUTE PURGE is refused
  with every table empty; nothing asked the next start to rewrite the file, so
  the deleted rows could stay readable in it. The purge now sets
  `reclaim_pending` in the transaction that deletes, and only a rewrite that
  finished clears it, so the next start does it, and the one after if that
  fails. The card says that, and REVIEW & PURGE says when a rewrite is waiting.
- **Deleting the survey on replay left the replay with no way out.** EXIT
  PLAYBACK was on the deleted row. The delete now ends the replay.
- **A failed read looked like no data.** Past Surveys said Archive Empty, the
  archive list "No reports generated yet.", a sweep's host list did not open,
  and a host's sighting history said "First time this MAC has been recorded".
  Each now says it could not be read, with the reason and TRY AGAIN. A replay,
  a survey or archive delete and opening SCAN HISTORY that fail say so; an
  archive whose delete failed stays listed and selected.
- **Two controls needed a mouse.** A past sweep's host list opens from a button
  that says whether it is open and which list it controls, and an access
  point's name in the archive table is a button that shows it on the map. A
  click elsewhere on the row still does.

Left as they are: a stopped sweep's row does not list the addresses it reached
on an unfinished subnet, so a host that really left one is NOT SEEN; a host
whose own probe failed on a finished subnet reads as gone; and an app closed
mid-sweep leaves no end at all, which COMPARE says did not complete.

### Known gaps, stated plainly

- **Most of the interactive install and uninstall has not been clicked through.**
  Both silent paths have run on a real machine (see *Closing the gaps the tests
  could not reach*). The interactive uninstall has run once, in December 2026,
  answered Yes: it deleted all three data directories as designed, the database
  included. The wizard pages, the No answer and the per-user install have not
  been exercised.
- **The PDF prints Latin (accents included), Vietnamese and Thai, and nothing
  else.** Those are drawn in the bundled Sarabun (see *Thai in the report* and
  *Accented names in the report*); Cyrillic, Greek, CJK, Arabic and emoji
  print as code points (`<U+1F337>`), because no font in the document can draw
  them: names that differ only there can be told apart, but not read. Thai is placed by a few rules rather
  than a shaper: a tone mark over a vowel on ป ฝ ฟ sits a little right of where
  a shaping renderer puts it, and it has been checked by eye in one PDF viewer
  (MuPDF), not in Acrobat or on paper.
- **The installer's running-copy prompt has not been exercised end to end.**
  The .iss compiles and `check:installer` / `check:ci` pass. The tightened
  release workflow has since built the published v2.0.1, v2.0.2 and v2.0.3
  assets.
- **The on-screen map figures are one machine's.** `check:map:onscreen` measured
  10,000 access points at 60 fps on a recent laptop's integrated graphics (Intel
  Arc 140T); an older or low-power field laptop has not been measured.
- **The silent-install guard for a machine without WebView2 has never been
  reached** — test 3 of the manual install steps passes on any machine that
  already has the runtime.
- **CVE coverage is a curated set**, keyed to the services the scanner
  fingerprints. Absence of a CVE is not evidence a host is unaffected. Which
  OpenSSH advisories are the client's, and which release an advisory's text
  names as fixed, are read from NVD's English: a client flaw worded another
  way is matched on an sshd until the rule learns its wording.
- **The localization accuracy figures come from the simulator**, whose radio
  model is the estimator's own inverse. A field check now exists
  (`scripts/field-accuracy.mjs`), but no field figures have been recorded with
  it yet.
- **Codes R and F assume a receiving antenna of up to 9 dBi.** Both decide by
  free space from 1 W with 15 dB to spare, a 9 dBi antenna and a 6 dB ground
  reflection (v2.1.3). Through an antenna of more gain, a directional one above
  all, or from an access point radiating about 30 dBm or more towards the
  receiver, a fixed access point can be marked moving with the rig or heard too
  far apart, and is given no position. Simulated at 5.8 GHz from roads either
  side of it, 27 dBm through 9 dBi with a ground reflection on every reading
  was flagged in 5 and 47 runs of 200, and 30 dBm through 9 dBi in 7 and 39.
  The report's summary says so wherever either code is in it. Codes from a
  survey placed before position method 5 (v2.1.3) allowed at most for a 0 dBi
  antenna, and the summary says that for them instead.
- **Two radios with one address are placed between them unless physics rules
  one out, or code G catches them.** At base scale the bound rules out one
  fixed transmitter only at about -43 dBm or stronger at both places 500 m
  apart (2.4 GHz). G compares the shapes of two groups of strong readings and
  keeps the position, marked in doubt; simulated, it caught 76% of clones 30 m
  from each road and 21% at 60 m after 500 m past each, but 3% and none after
  300 m. It marked one fixed access point under shadowing alike along each road
  in 40 of 2,251 runs that compared two groups, and in 4 to 7% on walked
  routes. A survey placed before v2.1.4 was not checked, one placed by v2.1.4
  may have lost the mark on a network placed with its device, and a radio read
  at -45 to -55 dBm is recognised as moving only over about 0.6 to 2.0 km of
  route.
- **The LAN sweep probes what answers ARP**, capped at 1,024 addresses per
  subnet. When the ARP table cannot be read, DEEP probes the whole range and
  QUICK a fallback sample. A typed range off this machine's segment is probed
  whole, with no ping discovery. What was probed is reported per subnet.
- **A retest matches hosts by address, not by device.** A host given a new
  address since the baseline (a DHCP lease) is NEWLY FOUND at the new one. Its
  findings at the old one are NOT RE-CHECKED only where both visits recorded a
  MAC address there and the two differ, and the ARP table holds none for a
  host on a routed subnet. A baseline recorded before v2.1.5 whose archive is
  gone has no MAC address to compare. A baseline recorded from a host report,
  or one whose sweep's row is gone, moves nothing to NOT CHECKED IN THE
  BASELINE (v2.1.4) but a CVE it shows it could not have matched (v2.1.5).
- **NEWLY FOUND is not proof that an issue is new.** An access point the
  baseline never heard may have been there; nothing records where it could have
  been heard. A rogue one heard then with another access point of the copied
  name, but not the genuine one, is called new too. And a baseline from before
  v2.1.5 whose archive is gone does not say what it read (v2.1.5).
- **A CVE that is new on a service that was already there is called new only
  against comparable CVE data.** After an UPDATE NOW between the visits it is
  NOT CHECKED IN THE BASELINE even where the service really changed to a
  vulnerable version, as the older data cannot show that it had not been
  vulnerable before (v2.1.5).
- **A fix that only a check run by hand can show stays NOT RE-CHECKED while
  its port is open** (anonymous FTP, a readable `.git/config`, an open share).
  INSPECT's checks answer the same for a service that passed and one that did
  not answer, so the archive cannot tell them apart (v2.1.5).
- **A retest shows a service CVE gone only from a version or a closed port.** A
  fix that keeps the version string (a distribution's backport), or a service
  that no longer states one, is NOT RE-CHECKED (v2.1.5).
- **Whether two access points were heard together is read from when each was
  first and last heard.** That shows the engine could have compared them, not
  that it did (v2.1.5).
- **A host given up on keeps its socket until its probe returns.** A thread
  cannot be killed in Python, so an additional subnet that the sweep stopped
  waiting for finishes the host it is on before it stops. Nothing it finds is
  sent, but the probe's own traffic still goes out. After STOP, likewise, a
  port probe already connecting runs out its timeout; one still queued never
  starts.
- **The null-session share enumeration's success path** has been exercised
  against a scripted server, not a real one that accepts anonymous sessions.
- **Nothing checks where things appear on screen.** jsdom has no layout engine.
- **What the WebView2 runtime sends has not been watched.** The app asks it to
  make no background requests (`--disable-background-networking`,
  `--disable-component-update`); whether it makes none has not been measured on
  the wire, and Microsoft Edge Update keeps the runtime current outside the app.
- **The installer is unsigned**, so SmartScreen warns on first run.
