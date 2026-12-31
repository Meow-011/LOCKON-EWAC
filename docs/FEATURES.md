# Features in detail

> **[← Back to the README](../README.md)** ·
> [Features](FEATURES.md) · [Install](INSTALL.md) · [Architecture](ARCHITECTURE.md) · [Testing](TESTING.md) · [Troubleshooting](TROUBLESHOOTING.md) ·
> [Engineering log](ENGINEERING_LOG.md) · [Playbook](PLAYBOOK.md) · [AP location methods](AP_LOCATION_METHODS.md) · [GPS & survey](GPS_AND_SURVEY.md)

Everything the application does, and why each part works the way it does. The [README](../README.md) is the short version.

## Wardriving Module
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
- **Rogue AP / Evil Twin Scoring:** each access point is scored against the others broadcasting its SSID on eleven weighted indicators (an open clone of a secured SSID, a vendor mismatch, an encryption downgrade, and others), and the reasons reach the report. WPA2/WPA3 transition mode is recognised as legitimate. Described under "Rogue AP / Evil Twin Detection" below.

---

## LAN Audit Module
- **CONNECT & AUDIT:** join the network an access point belongs to straight from the target drawer, instead of leaving the app for Windows. OPEN, WPA2-Personal and WPA3-Personal; Enterprise (802.1X), WEP, WPA1 and hidden networks are refused with the reason. It adds a temporary `LOCKON-AUDIT-` profile set to connect manually (for a name not written in UTF-8, such as an older Thai or Chinese code page, the profile carries the name's own octets), hands the passphrase to Windows once through a file deleted immediately (never logged, echoed or stored by the app), and **reports which radio Windows actually joined** — it joins by SSID, so with several access points on one network it may pick another, which for a suspected evil twin is the whole question. The LAN AUDIT page lists any temporary profile left in Windows with a FORGET button; Windows then rejoins its usual network.
- **Choose what is swept:** the Sweep Configurator lists this machine's subnets with their adapters. The network in use is ticked, VMware, Hyper-V/WSL and VPN adapters are marked virtual and left unticked, and a range behind a router can be typed in.
- **ARP-Based Host Validation:** Pre-filters alive hosts via ARP cache before port scanning - eliminates false positives from NAT/ICS ghost responses.
- **Smart Port Scanning:** three modes — `QUICK` (9 ports), `DEEP` (37 TCP + 7 UDP, plus SSL analysis, one SNMPv3 discovery request on UDP 161 that carries no community string or password, and, on every host with 445 open, whether SMB signing is required and SMBv1 accepted, reported as the on-demand SMB check reports them), `STEALTH` (QUICK's 9 ports, each host's in random order and one at a time, with random gaps between ports and between hosts, 10 hosts at a time — useful for checking whether your own IDS notices slow, spread-out port probing; discovery is not slowed: every mode starts with the same burst of one UDP datagram per address). QUICK's and DEEP's TCP port probes go through a shared pool capped at 128 concurrent sockets. The rest runs outside it: each live host's TTL ping and reverse DNS lookup, and in DEEP its TLS and SMB checks, in the host's own thread, and DEEP's UDP probes (the SNMPv3 request among them) in a thread and socket each. So a DEEP sweep can hold far more than 128 sockets at once: a simulated DEEP sweep of a /24 where every address had an open port peaked at 930 threads and 700 UDP sockets. Its TLS check is about 11 TLS connections to a host's first open HTTPS port, some offering only weak ciphers, which an IDS may log as a TLS scan; the DEEP card says so. The sweep reports how much of the range it actually probed: the ARP pre-filter can reduce a /24 to a handful of addresses, and `intrusion_scope` states `addresses_in_range` against `addresses_probed` so a narrow sweep is never read as a clean result.
- **TTL-Based OS Fingerprinting:** Analyzes ICMP TTL values to classify hosts as Windows / Linux / Router without admin privileges.
- **Web Title Grabbing:** Extracts HTML `<title>` from HTTP/HTTPS services for intelligent device identification (routers, NVRs, IoT gear).
- **MAC Address & Hardware Vendor Resolution:** Retrieves MAC via `ipconfig /all` (local NICs) and ARP cache (remote hosts), and the maker from the same `manufdb` table the Wi-Fi survey reads. A locally administered address is reported as `Randomized (Local)`, never as a company's, and the prefixes of Hyper-V, VirtualBox and QEMU are named as virtual machines. The device guess believes a Windows version read over SMB first (DEEP), then what the services and the host's name say, then ports that name a device (135, 445 or 3389, a printing port, RTSP), and the maker after those.
- **Scan History Diff Detection:** Compares current vs. previous scan results to detect newly appeared and disappeared devices in real-time.
- **Context-Aware Vulnerability Matrix:** Port-to-CVE mapping that factors in OS version and service banner. EternalBlue (445) and BlueKeep (3389) are flagged only as suspected, and only when a DEEP sweep reads a Windows version of 7 / Server 2008 R2 or earlier from the host's SMB service — a patched host, or for BlueKeep one enforcing NLA, is not affected, and that cannot be told from outside.
- **Offline CVE Intelligence Engine:** A localized, high-speed vulnerability lookup engine that maps raw service banners (e.g., Apache 2.4.49, vsftpd 2.3.4) against a curated matrix of high-impact Common Vulnerabilities and Exposures (CVEs) without requiring internet access. A downloaded NVD range is matched in every version line it spans (data downloaded before v2.1.0 keeps each range in its own line until UPDATE NOW replaces it, and the report's coverage note says which), and a banner match is qualified by what the host's other ports show: a distribution another service names, or where an OpenSSL named over plain HTTP can be reached. An OpenSSH build its vendor patches without changing the version (a release with no portable number, such as Red Hat's `OpenSSH_8.7` or OpenBSD's own, and OpenSSH for Windows) is reported at SUSPECTED and sent to the vendor's advisories, a flaw in the OpenSSH client is not reported against a server, and a range matched across version lines stops at the release its own advisory names as the fix for that line.
- **Intelligent Risk Scoring:** Dynamically styles UI elements (IP colors, port badges) based on the calculated threat level from the CVE database rather than generic open ports.
- **VPN/Overlay Filtering:** VMware, Hyper-V/WSL, Tailscale and other VPN adapters are offered marked VIRTUAL and left unticked, judged by the adapter (its name, description and MAC), not its address range, so a real network on 172.31.x or 100.64/10 can be swept. Two adapters on one range are one row that says which adapter the sweep goes through, and when the other is a different network, that it is not swept.
- **No password guessing:** no sweep tries a login or an SNMP community string (removed in v2.0.7: on a client's network such attempts can lock accounts and go past an audit). An archive recorded by an older build still shows the factory logins and community strings it found accepted.
- **Web Exposure Check:** 58 paths a web server should never hand out — `.env`, `.git/config` and `.git-credentials`, database dumps and SQLite files, private keys, directory listings, a debugger console and profiler, Spring Boot actuator endpoints, `phpinfo()` — plus the debug error pages of four frameworks, read from the answer to a path that does not exist. Each is proven from the body it returned, never from a status code. One GET per path, for its first 8 KiB, a gzip or deflate body read as what it holds, and nothing that changes the server: the actuator's heap dump endpoint is never called. A server that answers 200 for every URL is detected and discounted, the scheme is read from the server's answers (a TLS port asked in plain HTTP is checked over HTTPS, and so is a port that redirects most paths to HTTPS on the same address, with what that port served itself kept), and a run where a path went unanswered, was refused (429) or failed (5xx), or came in an encoding that could not be read, or most paths got a redirect or an error that says nothing about them, says it is incomplete and does not count those paths as tested. On plain HTTP, a login form or a request for HTTP Basic authentication, at the root or on the page it redirects to, is a finding. A secret is recognised by its name or by the shape of its value (a database URL with a password in it), and a key made for the browser, such as a Firebase web `apiKey`, is not called one. Secret values are never copied into a finding. Each port's check, and the vulnerability scan, has its own STOP.
- **SSL/TLS Deep Scan:** inspection of the server's own certificate (the chain is not validated) covering expiry, self-signed detection, weak cipher audit, deprecated TLS 1.0/1.1 probing, and HSTS verification. The RC4, 3DES, DES and EXPORT families, which the engine's OpenSSL cannot offer, are each offered in a ClientHello the engine builds itself, and the server's choice is read from its ServerHello with no key exchange. A family that still could not be tested is named on the card and in the report, and keeps the card from grading A+. So does a TLS 1.0/1.1 probe or an HSTS request that got no answer: the card lists it under NOT ESTABLISHED, shows a grey "? HSTS" rather than "✗ HSTS", and the report's limits name the service.
- **Visual Traceroute:** hop-by-hop path to a host via the platform's `tracert`, with per-hop latency, reverse DNS, and an analysis pass that flags a NAT boundary, a run of filtered hops, a latency spike, and whether the target answered at all. It carries into the report as a *Network Path Context* section rather than as findings — a NAT boundary describes the route, not a weakness in it. There is no TTL readout and no geolocation; both were claimed here and neither exists.
- **Segmentation check:** for each subnet the sweep covered, whether its gateway answers and whether two DHCP servers answer one request. The VLAN id is inferred from the address range and says so; no tagged frames are sent.

---

## Reports & Archive
- **Exports are one grouped menu.** PDF, CSV, the retest CSV, JSON, KMZ and GeoJSON live under a single `EXPORT` menu grouped by what the reader of the file will do with it. The map export is a KMZ rather than a KML because the two placemark icons travel inside it: as hrefs they were fetched from Google over plain HTTP, which meant a cleartext request leaving the client's machine at the moment they opened the assessment. A survey's CSV is filed the way the KMZ's folders are: worst severity first, then by issue, then by name, and its first columns are SEVERITY, ISSUE, SSID, BSSID, ENCRYPTION and POSITION, with what to do about the finding in WHAT_TO_DO. SEVERITY says "No finding" where nothing was raised, and "not assessed" for the computer that ran a LAN sweep. An access point with a likely or confirmed rogue verdict is filed under that verdict in both, even when another of its findings is worse, because the first thing to find out is whose radio it is; its colour and shape stay those of its worst finding. The KMZ draws only access points with a position, but its summary counts every one in the survey and says how many it left off the map, why (moved with the receiver, heard too far apart, or no GPS fix), and how many of those are CRITICAL or HIGH. **RETEST CSV**, under DATA once a baseline is chosen under COMPARE AGAINST, writes every finding of that comparison, one row each with its group (STILL OPEN, NEWLY FOUND, NOT CHECKED IN THE BASELINE, NO LONGER SEEN, NOT RE-CHECKED), in the PDF's order: the PDF prints at most 60 rows a group and says where the rest are. Each row also says when the baseline was recorded, when its data was gathered, and whether its sweep was stopped. It is a file of its own, so the archive's CSV stays one row per access point or host, and each click writes one file. `PURGE` sits outside the menu, behind a divider, because it is irreversible. Spatial exports are disabled with the reason shown for a LAN sweep, which has no coordinates in it, rather than accepting the click and answering with a toast.
- **Persistent Asset Database:** Native SQLite persistence layer (`ewac.db`) for all intel reports, findings, and host discovery state. Prevents `QuotaExceededError` from local storage limitations and ensures enterprise-scale data integrity.
- **Database backup in one click:** BACK UP NOW in Settings → Local Data saves a copy of `ewac.db` in your Downloads folder, named for the date and time. It is safe during a survey, never overwrites a file, and neither PURGE nor the uninstaller deletes it. Restoring is by hand, with the steps on the card and in docs/TROUBLESHOOTING.md.
- **A copy before every update that changes the database:** a new version that is about to change the database saves a copy in Downloads first, named `…-before-v` plus the version, and keeps the first and the newest one made by each of the last three versions, with up to two more of each that hold work those do not (an older copy put back by mistake used to cost the newer one). After a failed update it also keeps the copy from before it, and a few made since, whether you start the same version again or a newer one that fixes the update. Nothing to set up; Settings → Local Data names the last one. If it could not be made, a warning says why when the window opens. A failed copy never stops the app from starting.
- **Comprehensive Intelligence Reports:** Select multiple archives across both wardriving surveys and LAN audits to combine them into a single PDF, complete with an **Interactive Clickable Table of Contents**. The PDF is written for the people who own the networks: a two-page executive summary with the top actions and what the report cannot tell you, then findings grouped by issue with one row per affected network or host. Its length follows the findings, not the number of networks heard; the per-network detail is in the CSV and KMZ.
- **Archive import:** IMPORT on the Archive page loads an archive from a JSON file. It is marked as imported on screen ("IMPORTED — NOT FROM THIS TOOL") and in the PDF, because this installation cannot vouch for where it came from.
- **An archive says what saved it.** From v2.1.1 every archive records the application version that saved it, and a survey the version of the position method that placed its access points. The PDF's appendix prints what each archive recorded, or "not recorded (saved before v2.1.1)", rather than this build's version for all of them, and an imported archive keeps the stamp it came with. What a DEEP sweep read on port 445 is counted from its hosts: the appendix says how many had 445 open and on how many SMB signing and SMBv1 were read, and a sweep that read neither (one from before v2.1.0) says so.
- **Replay as video:** SAVE VIDEO on a survey map's replay bar plays the route once at the chosen speed and saves it as a video (MP4 where Windows' WebView can write one, WebM otherwise), with the vehicle, the counted circles and a caption giving the survey, the time and how many access points had been heard. The video shows what the map shows: under MAP FILTER its count is of those access points, and the caption names the filter. It records in real time, so the window stays open until it finishes. A quality beside the button sets how sharp, and so how big, the file is: Standard (720p, up to about 30 MB a minute), High (the map as on screen, the default) or Sharpest (the map drawn at up to twice the screen's detail, up to about 150 MB a minute); the choice is remembered.
- **In-App PDF Viewer:** Exported PDF reports can be previewed immediately within the app via a full-screen modal overlay, providing seamless intelligence review without relying on external PDF viewers.
- **Dynamic Network Context:** Automatically captures and appends Wi-Fi SSID context to subnet archives in the background, making historical analysis significantly easier.
- **Scan History (LAN AUDIT):** a drawer listing every recorded sweep, with inline details, a filter, a RE-SCAN button that reopens the sweep setup on that subnet and mode, and empty sweeps dimmed. It says which sweeps were stopped before they finished, and COMPARE keeps the hosts such a sweep may never have reached apart from the ones that are gone.
- **Mission Debriefing:** Structured report generation with risk scoring, remediation guidance, and a PREPARED BY line taken from Settings → Report.
- **Offline-First Privacy:** All recon data, GPS logs, and network footprints are stored strictly on the local SQLite database, and nothing about a survey or an audit is sent anywhere — no telemetry, no account. The map reaches the internet whenever there is a connection: it loads its tiles from CARTO, Esri and Amazon S3, which see the area being viewed, when, and from which public IP address. With no connection the dashboard map, the Reports map and the report figure use the installed offline basemap by themselves, and the two maps go back to the online one by themselves when the connection answers again. If it answers but the online map does not load, as behind a web filter's block page, they try once and then keep the offline one until the connection changes or RETRY is pressed. Disconnecting is how to keep the map from asking. A CVE refresh asks the NVD, only when the operator presses the button. [SECURITY.md](../SECURITY.md#what-leaves-the-machine) lists everything that leaves the machine, the reverse DNS lookups included.

---

## Passive LAN Discovery
- **Zero emission:** maps active hosts on the joined network without sending a packet.
- **LAN Host Discovery:** Analyzes ARP, DHCP, and mDNS broadcast packets to identify hosts, IP addresses, and hostnames.
- **No device tracking.** v1 also recorded nearby phones' Wi-Fi probe requests (MAC and SSID history). That is personal data an infrastructure audit does not need, and it was removed in v2.0.

---

## Report Integrity

The output of this tool is a report someone acts on, so the data behind it has to be traceable:

- **Simulator runs are flagged.** `is_simulated` is recorded on missions, access points, scan logs, sessions and reports. The PDF marks it on the cover, in the executive summary and its table of archives, and in every page footer, and a mixed export names which operations were which. On screen, the top bar reads SIMULATED SURVEY while one runs, and SIMULATION ON while the override is set.
- **No fabricated measurements.** The dashboard's satellite count and every position, coverage and signal figure are read from real sources. Where a value is unavailable the UI shows a dash instead of a placeholder.
- **No secrets in a finding.** The web exposure check reports that an `.env` is readable by naming its keys, never its values. No sweep tries a login since v2.0.7; an archive made before then may still show an accepted default login, by account name and service only.
- **The exported report carries a digest.** A digest cannot appear inside the bytes it measures, so there are two. Every page of the PDF prints the first 16 characters of the SHA-256 of the document as built, before that stamp was added. The SHA-256 of the file as saved is stored on the report row with who exported it and when.

---

## Risk Methodology

Severity comes from one rule set (`src/lib/riskEngine.ts`) and every finding records **why**.

This replaced five separate rule sets that disagreed with each other — badly enough that one PDF could count a WPA1 network in its headline "vulnerable" figure while printing that same network as `[LOW]` in the table below it. `vulnerability_results`, `RISK_THRESHOLDS` and `risk_score` all existed in the schema and were never written, so the Reports page's LAN vulnerable count filtered on an always-null column and was permanently zero.

- **Five levels** (CRITICAL/HIGH/MEDIUM/LOW/INFO) from a 0-100 score, with the bands printed in the report so a label can be checked.
- **The criteria on screen.** CRITERIA beside either survey map's key, and "Why this rating?" on an access point, open the rules the rating came from: every Wi-Fi security, WPS and rogue-AP rule with its score, level, reason and fix, read from the tables the rule set scores with rather than restated.
- **Confidence is separate from severity.** A suspected rogue AP is a high-severity finding at low confidence, not a low-severity one — a reader needs both facts. `CONFIRMED` means directly observed; `LIKELY` means inferred from strong evidence such as a version banner but not exercised; `SUSPECTED` means indicators present but insufficient to assert.
- **Findings persist with a stable fingerprint**, so a retest recognises the same issue instead of reporting everything as new. A baseline keeps the findings of the archive it was recorded from, which archive that was, and what a retest reads of it, so deleting the archive changes no comparison; the PDF's retest section sorts them into STILL OPEN, NEWLY FOUND, NOT CHECKED IN THE BASELINE (on a port the baseline's sweep did not probe, by a check the baseline did not run there, or resting on something it did not read, so not called new), NO LONGER SEEN (what the finding rests on was read again, and the issue is absent) and NOT RE-CHECKED — and never calls anything fixed on the strength of not having seen it. A service CVE is NO LONGER SEEN when its port is closed or the product was read again with another version, against CVE data that covers the baseline's; one inferred from the Windows version, when that version was read again. The same is asked of the baseline: a CVE on a port it had open, where it read no other version or its CVE data is older than the retest's, is NOT CHECKED IN THE BASELINE, not new. The section shows the date of both sides' CVE data side by side, and each sweep records the data in force when it started. A rogue access point has to be heard together with the network it was compared with, and an access point's security has to be read; what the baseline heard without reading that is not called new either. An access point it never heard is NEWLY FOUND, which the section says does not mean it was absent, naming the baseline's Wi-Fi outages where it recorded any. One CVE on one host and port is one issue, whichever kind of evidence each visit filed it under. A fix of something only a check run by hand can find, on a port still open, has to be confirmed by hand. What each LAN sweep probed is read from that sweep's own record, the baseline's and the retest's, not from the lists of the version making the PDF. The SMB and TLS checks a DEEP sweep runs itself are read from the archives: a fixed SMB signing, SMBv1 or TLS finding is NO LONGER SEEN when the retest's own check completed on that host and port, and an SMB or weak-cipher finding the baseline's archive shows it never read is NOT CHECKED IN THE BASELINE rather than new. So is a TLS finding on a port the baseline's archive lists open but holds no TLS record for: QUICK and STEALTH inspect no TLS, and DEEP inspects only a host's first HTTPS port. So is the finding of a check the operator runs by hand (INSPECT, WEB EXPOSURE, the SMB drawer's share check) on a host and port the baseline's archive lists open but holds no record of that check for, and any finding on a host the baseline's sweep names as not probed (its probe failed). A service check's finding on a port a retest sweep that saw the host probed and found closed is NO LONGER SEEN, as the port is. Hosts are matched by address: a host finding at an address that answered with a different MAC address on each visit is NOT RE-CHECKED rather than NO LONGER SEEN, as another device may hold the address now, and a host given a new address (a DHCP lease) appears there as NEWLY FOUND. A port-only Telnet, Redis or MySQL finding and the service check's finding that proved the problem on the same host and port are one issue, so it is STILL OPEN whichever visit ran the check, and once when the export holds the sweep saved both before and after INSPECT. The section dates the baseline by when its data was gathered (when its sweep ended, or the time of the archive it was recorded from, which a baseline recorded from v2.1.4 keeps even after that archive is deleted, a host report's too), with when it was recorded where that differs, and says when the baseline's sweep was stopped before it finished, after how many of its addresses. It prints at most 60 rows a group; every row of every group is in the **RETEST CSV** (EXPORT, under DATA), made from one archive at a time.
- **CVE findings say they were banner-matched, not exploited**, and carry the age of the CVE data they came from.

---

## Rogue AP / Evil Twin Detection

Indicator scoring (`engine/scanner/evil_twin.py`), not a single rule, because the single rule was wrong in the environments this tool is pointed at.

The previous heuristic was "same SSID with two encryption types → both are evil twins", which meant **every organisation running WPA2/WPA3 transition mode would have been reported as operating evil twins** — a false accusation aimed at a correct modern configuration. It also flagged the legitimate AP and the impostor identically, and could not see the attack it was named after (a clone that matches the encryption and differs only in hardware).

- Eleven weighted indicators: open clone of a secured SSID, a shared-password copy of an 802.1X (Enterprise) SSID, vendor/OUI mismatch, a look-alike name (one that displays or reads as another AP's: invisible or control characters, other Unicode forms, or Cyrillic and Greek letters that look Latin), encryption downgrade, unexpected encryption split, a radio up for minutes beside an estate up for days (beacon TSF), other beacon elements than the same vendor's other APs, channel conflict, signal outlier, locally administered MAC. The last five, and vendor mismatch, cannot tell a clone from an extender or a restarted AP, and a look-alike name can be one name stored in two spellings, so without an encryption indicator the verdict stops at SUSPECTED.
- Group-level indicators attach to the **deviating** AP, not to every AP sharing the SSID, so the victim is not accused alongside the rogue.
- Peers are the access points heard within the last 30 seconds (`PEER_WINDOW_S`), and signal is compared only within one scan cycle, so on a drive a chain's SSID heard kilometres apart is not scored as a clone of itself.
- WPA2/WPA3 transition and legacy mixed mode are recognised as legitimate and score nothing.
- Verdicts are `CLEAR / SUSPECTED / LIKELY / CONFIRMED`; only LIKELY and above set the flag that reaches the report. `describe_methodology()` ships the weights, thresholds and stated limitations into the report appendix.

---

## Localization Accuracy

Measured, not asserted. `tests/localization.test.mjs` runs a simulated drive — transmitter 40 m off a road, 300 m pass, 6 dB shadowing — and assert on the error in metres, so a regression shows up as a number.

Every figure in this section comes from simulation. To measure the error on a real drive, against access points whose positions you know, use `scripts/field-accuracy.mjs` ([how](AP_LOCATION_METHODS.md#4g-measuring-accuracy-on-a-real-drive)). No field figures have been recorded with it yet.

**What the estimators scored before this was tested:**

| method | error | what was actually wrong |
|---|---|---|
| peak RSSI (baseline) | 40.7 m | — the number every method has to beat |
| weighted centroid | 40.6 m | off-track displacement **0.0 m in every trial**: a convex combination of collinear points is mathematically stuck on the line |
| trilateration | 38.6 m | solver ran 10 fixed gradient steps and stopped at **~65% convergence**; it also seeded from a hash of the BSSID, so part of every coordinate came from the MAC address |
| bayesian grid | 16.7 m | but picked the **wrong side of the road in 2 runs out of 5** and reported no uncertainty |
| GPR "sub-metre" | **225.4 m** | prior mean of 0 dBm (stronger than any real reading) plus a grid padded 55 m past the data, so the peak escaped outside the surveyed area — while reporting 69% confidence |

**After:** multilateration **66–79% better** where geometry allows; GPR **225 m → 40 m**, and later removed, since its peak can never leave the driven path; 5 GHz APs no longer placed 1.80x too far away (6 GHz 2.13x); every estimate now carries an error radius that was verified to cover the real error.

### The transmitter's power is unknown, and that was not accounted for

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

### Route geometry decides what is possible

With every sighting on one straight line the likelihood is symmetric about that line, so **which side the transmitter is on cannot be determined**. Measured in simulation, not in the field, over five noise seeds per route:

| route | median error | wrong side |
|---|---|---|
| single straight pass | 31 m | 2 of 5 |
| **same street driven twice** | 25 m | **5 of 5** |
| two parallel streets | 13 m | 0 of 5 |
| **route with one turn** | **5 m** | **0 of 5** |
| loop around the block | 14 m | 0 of 5 |

**Driving the same street again makes it worse, not better** — a second pass only reinforces the symmetry. One turn resolves it. The app detects this geometry, records it per AP, and the report names both candidate positions and their separation rather than showing one dot for a coin flip.

### What the three selectable methods score today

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

### Shape is not enough; scale is also checked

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

### And below the baseline, nothing is estimated at all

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

Since v2.1.0 the radius also carries the receiver's own error. The mark is the
mean of the fixes, and averaging removes their scatter, not the bias they
share, so near an access point the radius claimed 1 to 5 m at a confidence of
99 and missed two times in three. The receiver's 95% error, 2.448 × 5 m × the
HDOP of the fixes (12.2 m at HDOP 1), is now added in quadrature, and the
strongest reading's distance from the mark is added to the distance it
implies. Two sightings are measured as far apart as they are: two places 25 m
or more apart are "heard from only two places", too few to locate from, not
"0.0 m of travel". Since v2.1.1 the caveat in front of such a position says
so too, and that its mark is the middle of the two places, not where the
receiver stood.

On the map these group into **one numbered marker per place the operator
stood** — every unresolved estimate lands on the receiver, measured at 1.6 m
apart across twelve transmitters 30 to 300 m away, so individual dots would
stack into a pile that still implied twelve positions. Moving resolves it, and
the marker says so.

### The peak fallback no longer understates itself

When there are too few sightings for anything better the estimate falls back to
the strongest reading, and it reported the modelled distance to the AP *as* its
error radius: 14 m of claimed uncertainty against 42 m of measured error,
printed in the report as a confidence bound. A distance derived from one reading
carries that reading's shadowing spread, so the radius is multiplied by
`SINGLE_READING_DISTANCE_FACTOR_95 = 10^(2 sigma / (10 n))` — about 3.0x — which
is derived from the model rather than written down, so it follows if sigma or
the exponent changes. Measured agreement after: 42/44, 64/69, 39/36 m. Since
v2.1.0 the receiver's own 95% error is added in quadrature, as for a parked
receiver.

### Heard at places too far apart

An address heard on two drive-bys 2 km apart (a travel router, a phone carried
by someone else, or two radios with one address) was placed by every method
about 1 km from both, on ground where it was never heard, as resolved. Since
v2.1.0 such an access point is marked **heard too far apart** (code F in the
report) and given no position, as a hotspot in the car is. Its findings stand.

v2.1.0 decided it with the position model's own range, which is an ordinary
access point's among walls, so a loud fixed access point heard across open
ground was called a carried radio and lost its position: in 199 to 200 of 200
simulated runs at 14 to 30 dBm. Since v2.1.1 the sightings are still grouped
by the model (a strong access point heard all along a road is one group
however long the road, and a GPS jump of a reading or two is not a second
group), but two groups count only when physics rules out one fixed
transmitter. Two places of each must be farther from both places of the other
than an access point radiating 30 dBm (1 W), with 6 dB to spare, could be
heard from in free space at the strengths read there. The same simulated
access point was then flagged in none of 200 runs at 14 to 26 dBm and 2 of 200
at 30 dBm. The note gives the two readings that decided it, how far apart they
were and how far each could reach, and says the readings do not fit one fixed
transmitter: a radio carried between the places, two radios with this address,
or a long-range or elevated access point radiating more than that would
explain them.

Those 6 dB were meant for a ground reflection and the receiving antenna
together, which covers a 0 dBi antenna. The antennas [INSTALL](INSTALL.md)
recommends are 5 to 9 dBi, and through one an ordinary fixed access point read
louder than that. Simulated in free space from roads either side of it (100 m
and 480 m, or 30 m and 700 m), at 20 dBm on 2.4 and 5 GHz and 27 dBm on
5.8 GHz, it was heard too far apart in up to 101 of 200 runs through a 9 dBi
antenna. "Moves with the rig" was not bounded at all: -60 dBm or stronger at
places more than 300 m apart was proof of travel, and the same access point
lost its position that way in up to 200 of 200 runs, and in 189 of 200 through
a 5 dBi antenna on the 30 m and 700 m roads. Since v2.1.3 the bound has 15 dB
to spare, **a receiving antenna of up to 9 dBi** and a ground reflection of up
to 6 dB, and strong readings prove travel only when they were taken farther
apart than one fixed access point could be heard from by that bound (and more
than 300 m apart, so a GPS jump beside a parked receiver still does not
count). On those runs neither rule fires through 0, 5 or 9 dBi: 0 of 200 in
every case. Through 0 dBi, from the 100 m and 480 m roads, neither fires on
2.4 or 5 GHz at 14 to 33 dBm either, nor where the roads are 1.8 km long; in
v2.1.2 they took up to all 200 runs from 26 dBm. With a ground reflection
drawn onto every reading as well, 27 dBm on 5.8 GHz through 9 dBi still does,
in 5 and 47 runs of 200 on the two pairs of roads: that is 3 dB under the
bound, and the 3 dB of fading on every reading takes some over it. Through an
antenna of more gain, a directional one above all, a fixed access point can
still be marked either way, and the report says so wherever R or F is in it.

It still gets no position. Where the rule fires on one address heard on two
drive-bys 4 to 8 km apart, the grid would have put it 1.5 to 2.7 km from the
nearer with a radius covering neither, in all 106 simulated runs. In v2.1.1 on
the development database 4 of the 7 networks v2.1.0 flagged still were, all
with randomised addresses, and none was added; v2.1.3 keeps 2 of those 4 and
all 6 that move with the rig, and adds none. The cost is the other way
round: an address carried between two places but heard there only weakly is
placed between them again, because one access point could reach both. At
2.4 GHz, places 2 km apart rule that out only when it was read at about
-55 dBm or stronger at both (-64 dBm with 6 dB to spare), and an address read
that strongly at both is mostly marked "moves with the rig" instead.
Simulated through a 0 dBi antenna, one address on two drive-bys 2 km apart now
gets no position in 9 of 90 runs, where v2.1.2 refused it in 78. Through the
9 dBi antenna the bound makes room for, it reads 9 dB stronger, and gets none
in 82 of 90.

The same holds at the scale of one site, where it matters more. At 2.4 GHz the
bound rules out one access point between two places only when it was read at
about -43 dBm or stronger at both 500 m apart, -46 dBm 700 m apart and
-49 dBm 1 km apart. Two radios with one address (a copy of an access point
across a base), each passed 30 m away on a drive-by, read about -50 dBm at
both places, which is strong, and through a 0 to 5 dBi antenna they are given
no position only from about 0.3 to 1.5 km apart, by band and antenna. Nearer,
every method placed them between the two, as resolved: 500 m apart, at
2.4 GHz through 0 dBi, in 60 of 60 simulated runs, with a radius that covered
either radio in 7. "Moves with the rig" has the same reach: a radio read at
-45 to -55 dBm is recognised as moving only once it has been read that strongly
at places about 0.6 to 2.0 km apart, so a hotspot read at -45 dBm, carried
round a 250 m loop or 500 m along a road, was marked R in only 1 and 3 of 60
simulated runs.

### Heard at two groups of places

Since v2.1.4 a placed access point that may be two radios is said to be in
doubt, as a mirror-ambiguous one is: **heard at two groups of places** (code G
in the report). Where the bound cannot rule out one transmitter, the shape of
the readings can still point to two. Along a road driven past a radio the
readings rise towards the point nearest it and fall away, and how they do says
where it is. So each group of places heard at -60 dBm or stronger (5 places or
more; places 100 m apart or less are always one group, so one drive-by is
never compared with itself) is fitted alone, with its own position, power and
path loss exponent (2 to 4), and then both from one position, each group
keeping its own power and exponent, so a radio heard through a wall from one
road and across open ground from the other is not taken for two. When one
position fits so much worse that one transmitter would leave such a misfit
less than once in 100,000 (an F test, times the pairs of groups compared), the
network is marked G. Its note gives how far apart the two groups were, the
strongest reading of each, and how far apart their own fits put a transmitter.
It keeps the estimator's position and radius, which may be neither radio's,
because one fixed access point could still have been heard at both. If other
networks of the same device can be placed, it takes their position instead, and
from v2.1.5 its own readings are left out of that position and the mark stays;
in v2.1.4 it was pooled with them and usually lost the mark (470 of 590
simulated runs).

Simulated with 3 dB of fading, one fixed access point heard from roads either
side of it was marked in none of 60 runs in any of the 36 settings the v2.1.3
review tried (2.4, 5 and 5.8 GHz, 0, 5 or 9 dBi, with or without a ground
reflection), nor in any of 8,220 runs on two roads within 300 m of it. Two
radios 300 m to 1.5 km apart that the bound left placed were marked in 1,699
of 3,253 runs: 99% with each radio 15 m from its road, 76% at 30 m, and 21% at
60 m, where the readings fall off too gently along a road to show where they
point. Those are 500 m drives past each radio with a scan every 25 m. A shorter
pass gives the test too few places: at 30 m, 42% were marked after 400 m past
each, 3% after 300 m and none after 200 m, so after passes of 300 m or less a
network without G may still be two radios. A slower pass finds more: with a
scan every 8 m, 41% after 200 m and 99% after 300 m. Buildings shape the
readings too. Where they shade a road alike for 50
to 100 m (6 to 8 dB), one fixed access point heard strongly from two roads was
marked in 40 of 2,251 simulated runs that compared the two (up to 3 of 26 in
one setting), and two radios in that shade in only 101 of 1,575. Walking a
route, or driving it again, marks a fixed one more often, because places close
together share one shadow: with shadowing alike for 10 to 50 m (4 to 6 dB), in
none of 2,577 runs driven once and 1% driven three times, but 4% walked once
and 7% walked three times, up to 52 of 243 in one setting. On the development
database version 6 marks no network and changes no other code or position, and
neither does version 7 (v2.1.5): no placed network there was heard at -60 dBm
or stronger in two groups of places.
A survey placed before v2.1.4 was not checked, and the report's limits say how
many of its placed networks that leaves.

A steadiness test for "moves with the rig" was tried with it and not shipped.
A hotspot in the car reads about the same all along the route, where a fixed
access point's readings rise and fall with range. At its most sensitive
setting that marked no fixed access point in any of 52 simulated settings, the
test caught a hotspot carried round a 250 m loop in 23 of 60 runs (1 before)
and round a 400 m loop in 17 (2 before), and no more than before on straight
drives of 0.5 to 1.5 km. That is not most of them, so R still rests on the
bound alone.

### The radio model

Reference power is corrected for frequency: 5 GHz reads about 6.5 dB weaker and 6 GHz about 7.8 dB weaker than 2.4 GHz at the same range, and using one reference for all three placed the higher bands far too distant. The absolute 2.4 GHz reference (-40 dBm at 1 m) is a rule of thumb, **not a calibration against measured hardware** — distances scale with it, so systematic error is possible. The relative band correction is physics and is reliable. All of this, including the confidence-to-metres mapping, is printed in the report's method appendix.

### Cost

The grid search was 40 ms per AP, which is nine seconds of frozen UI to open a 200-AP archive. It is now ~6 ms: squared-distance arithmetic (no square root in the inner loop), typed arrays, the posterior reusing the search grid instead of a third pass, and a capped diverse subset of sightings. Live scanning is additionally bounded by a per-second estimation budget so a dense city block cannot saturate the render thread, and archive post-processing yields to the event loop as it goes. The check for two groups of places costs nothing measurable on an ordinary drive-by; where an access point was heard strongly at two groups it took 2 to 6 ms when one position fits both (the search stops at the first that does), and 20 to 75 ms for one it marks, on 40 to 100 places.

---

## Survey Coverage

The report states what was surveyed, not only what was found — so "no vulnerable APs on the north side" can be told apart from "never drove the north side".

Recorded per mission (`mission_coverage`): distance travelled, duration, GPS fix count, bounding box, average/worst HDOP, average satellites, **GPS dropout count and longest gap**, and per-band AP counts. Distance deliberately excludes legs across a dropout, because a straight line drawn over a four-minute outage is not ground that was surveyed. HDOP and satellite count are now written to `scan_logs`; the engine always reported them and the UI always displayed them, but nothing stored them, so fix quality was unrecoverable after a drive.

**Route driven while the Wi-Fi was not scanning is not counted as surveyed** (v2.1.5). When the adapter is lost or its radio stops and the GPS carries on, that time and route are listed apart as a Wi-Fi outage with the reason, taken from the faults the engine reported and never from an absence of networks. Time a second adapter was completing scans is surveyed. Where a driver does not say when a scan has finished, a stretch with nothing heard is listed as not known, neither surveyed nor an outage. A survey from before v2.1.5, which did not log every such stop, is said to be unknown on this point rather than recorded throughout.

**A survey resumes by itself after an engine restart** (v2.1.5), in the same mission, at the scan interval now set, unless it was paused; at most three times in ten minutes. The gap is in the coverage notes.

**A mission that was never ended is closed honestly.** One left ACTIVE — the app closed mid-survey, a start that failed — is closed the next time the app opens, with its last recorded observation as its end rather than "now", marked INTERRUPTED in the mission archive, and its coverage says so. The database this was found on had 13 of 29 missions stuck ACTIVE.

---

## Hardware Readiness

`check_capabilities` probes Npcap, raw layer-2 capture, elevation and the Wi-Fi interface, and Settings shows the result per feature with the reason anything is blocked. A feature is READY or BLOCKED; a feature that could start but whose precondition was never verified would show **UNCONFIRMED**, and that is never summed into ALL AVAILABLE, on screen or in the report. A band is a limit of its own: the report's method appendix names a band the adapter cannot tune, where a network would not have been heard, and one whose support is unknown, where it may not have been, and says no finding is limited by the adapter only when every feature was available and all three bands are supported.

This is the gap most likely to produce a *wrong* report. A passive capture with no Npcap returns nothing, and nothing is indistinguishable from a clean result. The only precondition anything used to check was whether scapy could be imported, which succeeds on a machine with no Npcap at all.

**WPS needs no special hardware.** It is read from each access point's beacon elements on every survey scan, through the ordinary Wi-Fi interface, so there is no monitor-mode check and no WPS row in Settings. The separate monitor-mode WPS scan that once needed one has been removed.

**Antenna Benchmarking:** a multi-pass scan that compares adapters and antennas — 2.4/5/6 GHz channel coverage and the RSSI distribution — so the hardware choice is made on measurements. Its 0-100 score is drawn as the four parts it is made of, from the same table that computes it.

---

## Offline Field Operation

The map falls back to a bundled offline style when the basemap cannot load, and **keeps the AP markers and the GPS track**.

Previously every source and layer was registered inside MapLibre's `load` event, which never fires when the style request fails — so with no network the operator got a blank panel with no markers, no track and no error message, while the scan ran correctly behind it. There is now an `error` handler, an automatic fallback, a watchdog for the captive-portal case, and a visible banner stating that scanning and recording are unaffected.

**Back online by itself, and only once.**
- When the connection answers again, the dashboard and Reports maps return to the online basemap without being asked.
- If the server answers but the online map does not load at once, the map keeps the offline one and says why, until the connection changes or RETRY is pressed. This happens behind a web filter's block page, or when a style has moved. Before v2.1.3 the map went back and forth, every two minutes at most, for as long as it was open.
- The same holds for a basemap whose style loads while its tiles do not: SATELLITE, whose style is built in, or DARK with its style read from the WebView's cache. A return that draws no tile before its tiles fail asks the server once more, at once. An answer keeps the offline map, as above. No answer is taken for a dead spot, so the map tries again later. Until v2.1.4 these two went back and forth behind a block page.
- Once the connection changes, the message stops saying the map is waiting for it.
- A map that has drawn no online tile, such as on a rig parked where the tiles cannot load, moves to the offline one once its tiles have kept failing for 4 seconds. Until v2.1.4 it waited for more failures, which a map that does not move never makes, and stayed blank.
- With 3D on, the ground's elevation tiles come from another server and say nothing about the basemap. Until v2.1.5 each one that loaded kept a map whose imagery was blocked online and blank, and a blocked elevation server could take a good basemap away.
- The report's survey figure counts its tiles once the survey is framed. When more failed than loaded, or tiles were still loading when its wait ran out, the figure is drawn on the offline archive, or on the grid, with the BASEMAP note under it. From v2.1.5, with no archive installed, a wait that ran out with most of the tiles loaded keeps the online map, and the note says it may be incomplete and how many tiles had not arrived. Before, it could be an online map with the survey area blank. Under a grid, the note says whether no archive could be read or the installed one was read but would not load.

**Nothing is fetched at startup any more.** The four interface typefaces are carried in the build rather than requested from Google: a security tool that opens a connection to a third party every time it starts is making a request somebody eventually has to explain, and the tool used to look like one application on a desk and a different one in the field. The shipped policy now names no font host at all.

**Cartography can be carried too.** Install a PMTiles archive and the offline map is a real map — coastline, roads and place names, read straight off the disk with no tile server. It is not shipped, because the right extract depends on where the work is: the planet is tens of gigabytes and a city is a few. **Settings → Local Data → Offline basemap** shows the path, whether the file was readable, what it covers, and which map this machine would draw offline; [INSTALL.md](INSTALL.md#the-offline-basemap-optional-and-worth-it) has the one command that produces one. Without an archive the offline style is still a plain backdrop with your markers and track on it.

---

## System Hardening & UX
- **Zero-Error TypeScript Build:** 100% type-safe compilation with strict mode enabled. All IPC commands are mapped to the `EngineCommand` union **and `engineIPC.send()` is typed against it**, so a mistyped command name is a compile error rather than a silent "Unknown command" at runtime.
- **Auto-Reconnect Engine:** Exponential backoff reconnection mechanism for the Python sidecar with real-time UI feedback (reconnecting/reconnected/failed toast notifications).
- **The host owns the engine.** The Rust host starts the Python sidecar with a fixed working directory and stops it cleanly before the app exits; the page only asks. The renderer holds no shell permission at all, cannot navigate the window off the application, and a reload replaces the engine instead of leaving the old one running.
- **A log of the app's own.** Beside the engine's log, the app writes `lockon-ewac.log` in `%LOCALAPPDATA%\LOCKON-EWAC\logs`.
  - It records the app's start and close; each engine start, stop and exit, with the exit code; what the copy before an update did; a start that failed; where a crash happened; and errors the page did not catch, by name and a masked message.
  - It matters most when the engine will not start. The engine's own log is empty then, and this one says whether Windows refused to start the engine, or whether it started and exited at once.
  - It is written to hold no SSID, BSSID, MAC, IP address, host name, coordinate, passphrase or password. The masking cannot catch a network's or a host's name written plainly in an error, an e-mail address, a position written as two separate values or with two decimals or fewer, or a path with no drive letter; [SECURITY.md](../SECURITY.md) lists every kind.
  - It keeps 2 MB and three older files. Open it in a text editor; Settings → Engine Log shows its path while the engine is offline.
  - From v2.1.4 the engine's log writes a folder in your Windows profile as the variable that names it, such as `%LOCALAPPDATA%`, so its lines do not hold your Windows user name.
- **Configuration Persistence:** Engine settings (COM port, baud rate, map style, location method, 3D/heatmap toggles) persist across app restarts via Zustand middleware.
- **Tactical Confirm Modal:** Destructive actions (purge history, delete a mission or sweep) use a branded modal instead of native browser dialogs.
- **Global Keyboard Shortcuts:** `Ctrl+1-4` page navigation, `Esc` close drawers/modals, `Ctrl+B` toggle sidebar, `Ctrl+,` settings, `F11` fullscreen, and **`Ctrl+S` start, pause or resume a survey** — that last one creates a mission row, so it is worth knowing before you press it.
- **Error Boundary:** React ErrorBoundary wrapper catches fatal component crashes and displays a recovery UI instead of a white screen. It writes the error's name and a masked message to the app's own log.
- **Non-Blocking Toasts:** All user feedback uses professional, color-coded toast notifications instead of blocking `alert()` dialogs.
- **One instance per machine.** Two copies of LOCKON open one SQLite file through two sqlx pools and two sidecars, and all three consequences are bad: on a fresh profile both run the migrations and race `_sqlx_migrations`, so one loses with a checksum error nobody caused by editing anything; two engines send commands to one adapter, so a capture started in one window cannot be stopped from the other; and both write `access_points` and `scan_logs` for the same mission, so the rows interleave and a report built afterwards cannot tell which sighting came from which drive. The second launch focuses the existing window instead of exiting silently — an operator who double-clicks the icon wants the app, and a launcher that appears to do nothing is the reason they click again.
- **The engine says which build it is.** `ready` carries a build stamp — compiled-or-source, build time, `git describe`, Python version — and Settings shows it, flagged amber when it was built from a dirty working tree. This existed because a `UnicodeDecodeError` already fixed in the source went on being reported from the field for two days: the engine reported a hardcoded `"0.1.0"` that has never changed, the frontend store's `engineVersion` field was declared and never written, and nothing anywhere could say the running `.exe` predated the fix. The stamp is also what an exported report's provenance records, because a severity traced to a rule set is only auditable if the software that applied it can be named. **Rebuild the sidecar after every change to `engine/`** — the badge in Settings is how you check.
