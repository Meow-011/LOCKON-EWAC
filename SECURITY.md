# Security policy

## Reporting a vulnerability

Please report security issues **privately**, through GitHub's private
vulnerability reporting: open the repository's **Security** tab and choose
**Report a vulnerability**. That creates a private advisory visible only to the
maintainers.

> If that option is not visible, private reporting has not been enabled yet.
> A maintainer can turn it on under **Settings → Advanced Security → Private
> vulnerability reporting**. That section was called *Code security* until
> GitHub renamed it, and this file said so for long enough that the path sent a
> maintainer looking for a menu entry that no longer exists. Until then, open an issue that says only *"security
> issue, requesting a private channel"* and nothing else — do not put the
> details in a public issue.

Please do not open a public issue, a pull request, or a discussion with the
details first. This tool is used to produce reports people act on, so a flaw
that makes it misreport is as serious as one that makes it exploitable.

**What helps:** the version (Settings shows the app and engine build stamps),
what you did, what happened, and what you expected. A minimal reproduction is
worth more than a long description. If it only reproduces with particular
hardware, say which.

**What to expect:** an acknowledgement, and an honest answer about whether it is
being fixed, when, and what the workaround is in the meantime. If it is a known
limitation rather than a defect, you will be told that and pointed at where it
is already written down.

## Scope

This policy is about defects in LOCKON EWAC itself. It is **not** a channel for
vulnerabilities you discovered in a third party's network while using it —
report those to the network's owner.

Anything that causes the tool to **state something it did not measure** is in
scope and is treated as a security issue, not a cosmetic one. A position drawn
with no uncertainty, a finding that survives a failed scan, a coverage figure
that counts what was never probed — this project's output is used as evidence,
and a confident wrong answer does more damage than a crash.

## What this tool is for

LOCKON EWAC is for surveying networks **you own or are permitted to assess** —
typically an organisation auditing its own Wi-Fi and LAN. Since v2.0 it contains
no attack capability: deauthentication, interception, brute force, spraying,
handshake capture and cracking were removed from the engine, not hidden in the
interface. What it still does actively is ordinary audit traffic — a port sweep,
banner reads, TLS handshakes, requests for files a web server should not serve,
and, on a DEEP sweep, one SNMPv3 discovery request that carries no community
string. No login or community string is tried (both were removed in v2.0.7).

Even that is unwelcome on a network that is not yours, and may be unlawful
where you are.

## Known security posture

These are stated so you can judge the tool rather than discover them yourself.
None of them is secret, and all are documented in more detail in
[`docs/ENGINEERING_LOG.md`](docs/ENGINEERING_LOG.md).

| Area | Position |
|---|---|
| **Secrets** | v2.0 stores none. The credential vault and the tables it guarded are dropped by migration 020, and the free pages they occupied are reclaimed once (VACUUM plus a WAL checkpoint) so the old rows do not survive in the file. An archive made before v2.0.7 may still hold an accepted default login, recorded by account name and service; the web exposure check names an `.env`'s keys, never its values. |
| **Renderer privileges** | The renderer holds `sql:allow-select` and `sql:allow-execute` on `ewac.db` only, and **no shell permission**. It cannot open another database (the host preloads the one it uses and `sql:allow-load` is withheld), and an authorizer on every SQLite connection (`src-tauri/src/sql_guard.rs`) refuses `ATTACH`, `VACUUM INTO` and loading an extension, so SQL from the page cannot write a file outside the database; `cargo test` proves both. The database backups are the one exception, and they are not the page's: the host picks the file, in Downloads, and writes it on a connection it closes afterwards, out of the pool for BACK UP NOW and a read-only one of its own for the copy made before an update. Only that connection may write that one file, and the page sends no path. The engine is started, fed and stopped by the Rust host (`src-tauri/src/engine.rs`) with a fixed working directory, so the page cannot launch a process or choose what the engine runs with. A navigation guard keeps the window on the application, and the Content-Security-Policy covers exactly the origins the app uses, with `form-action 'none'` and `worker-src 'self'` (MapLibre v6 loads its worker as a same-origin file, so `blob:` is no longer allowed); `npm run test:csp:release` exercises the shipped policy over the DevTools Protocol. There is no `dangerouslySetInnerHTML`, `innerHTML`, `eval` or `new Function` anywhere in `src/`. The one place markup is built from strings is the map popups, which MapLibre's `setHTML` renders; every value in them goes through `escapeHtml` (`src/lib/html.ts`). |
| **Joining a network** | CONNECT & AUDIT takes the network's passphrase from the operator. It is sent to the engine once, written into a Windows Wi-Fi profile through a file in a private temp directory (`%TEMP%\lockon-join-*`) that is deleted as soon as Windows has read it, or, if the engine was killed in between, when the engine next starts, and then held by Windows (DPAPI-protected) under a `LOCKON-AUDIT-` profile set to connect manually. It is not stored by the app, logged, or echoed in any event or error -- an engine exception reports only its type, and a malformed input line has secret-looking values withheld before it is shown. FORGET deletes only profiles with that prefix. |
| **Child processes** | The engine runs Windows tools (`netsh`, `arp`, `ipconfig`, `route`, `tracert`, `ping`, `sc`) by their System32 path, never by bare name, and sets `NoDefaultCurrentDirectoryInExePath`, so a file planted in the working directory is not run in their place. |
| **Installer signing** | The installer is **not signed**. SmartScreen will warn "Unknown publisher". The only fix is a code-signing certificate; the directives are staged in `installer/lockon-ewac.iss` ready to enable. |
| **Attacker-controlled input** | SSIDs, hostnames and service banners are attacker-chosen strings and are rendered throughout. They are treated as data: `xmlEscape` for KML, RFC 4180 quoting plus formula-injection neutralisation for CSV. |
| **Dependencies** | `.github/workflows/audit.yml` checks the locked npm, Rust and Python dependencies against the public advisory databases every Monday, and on any pull request that changes a lock file; a failed run emails the maintainer. No advisory is ignored. |
| **Data at rest** | Survey database: `%APPDATA%\com.lockon.ewac\ewac.db`. A retest baseline in it keeps its findings and, from v2.1.5, what a retest reads of the archive it was recorded from: host addresses, open ports with the products and versions read on them, which checks ran, CVE matches with the versions they rest on, the MAC addresses of hosts with a finding, the BSSIDs of rogue access points and of those they were compared with, and the BSSID of each access point whose security, WPS or comparison was not read in full, with a short hash of its network's name (not the name, though a guessed name can be tested against it). Deleting that archive alone leaves them; deleting its sweep or survey, or PURGE, removes them with the baseline, and a baseline recorded from a host report goes only with PURGE. Logs and the CVE snapshot: `%LOCALAPPDATA%\LOCKON-EWAC\`. The engine's log (`ewac-engine.log`) can name the hosts an audit probed, by address. From v2.1.4 it writes a folder in your Windows profile as the variable that names it, such as `%LOCALAPPDATA%`, so its lines do not hold your Windows user name; lines an older version wrote do, at every engine start, so take the name out before you paste them anywhere. The app's own (`lockon-ewac.log`, from v2.1.3) is written to hold no SSID, BSSID, MAC, IP address, host name, coordinate, passphrase or password: the host writes fixed words and numbers, and an error the page did not catch goes in by its name and a masked message. The masking does not recognise a network's or a host's name written plainly in such a message, outside quotes and URLs, or as one word in single quotes, the way JavaScript quotes a property's name; none of the app's own errors writes one. Nor does it recognise an e-mail address; an IPv6 address written straight after a letter or `_`, or a MAC straight after a digit or one of the letters a to f, or after a colon in short form; a MAC with spaces between its parts, or either of them URL-encoded; a position written as two separate values with three decimals or fewer (`lat=19.842 lon=-141.237`), as a pair with two decimals or fewer, with decimal commas, or in metres; a path with no drive letter, or a network path written with forward slashes; a profile folder's name with a space before a word in small letters, from that word on (`de <last>` in `C:\Users\<first> de <last>`); the part of a URL after a space in it; `user:password@host` with no scheme before it; a secret after a full-width colon; or any of these with an invisible character inside it. The WebView2 profile, which holds cached map tiles of the areas surveyed: `%LOCALAPPDATA%\com.lockon.ewac\`. PURGE empties that tile cache (`EBWebView\Default\Cache`) along with the database, and keeps the rest of the profile, where the settings are; if WebView2 cannot empty it, PURGE says so and names the folder. PURGE also rewrites the database file, so that deleted rows cannot be read back from it; from v2.1.5, if that fails, the app says so and does it at its next start, and at each start after until it succeeds. None of it is sent anywhere — there is no telemetry and no cloud component; what does leave the machine is listed below. **An uninstall keeps all of it by default**, and says so. It then asks whether to delete it; Yes removes all three folders, the database included. A silent uninstall keeps everything. Backups made with BACK UP NOW, and the copies the app makes by itself before an update changes the database (it keeps the first and the newest one made by each of the last three versions, up to two more of each that hold work those do not, and after a failed update the copy from before it, a few made since and the one made just before those), are full, unencrypted copies of the database in your Downloads folder, wherever Windows keeps that folder, which may be synced to OneDrive. Neither PURGE nor the uninstaller deletes them, so delete `LOCKON-EWAC-backup-*.db` there yourself before passing the machine on, and any `LOCKON-EWAC-backup-*.db.partial` a copy cut short left beside them. |

## What leaves the machine

There is no telemetry, no account and no update check. Besides the audit
traffic itself, which goes to the network you are auditing, these are the
only requests the app makes, and what each one tells the other side:

- **Map tiles, while online.** The online basemaps come from CARTO
  (`basemaps.cartocdn.com`: the dark map, and the report figure's light one)
  and Esri (`server.arcgisonline.com`: the satellite map), and 3D terrain
  from Amazon S3 (`s3.amazonaws.com/elevation-tiles-prod`). Every tile
  request tells that provider the area viewed, at what zoom, when, and from
  which public IP address: so it learns where you survey.
  **Disconnecting keeps the map offline by itself:** with no connection the
  maps and the report figure use the installed offline basemap (or a plain
  grid when none is installed) and ask for nothing. While a map is on the
  offline basemap and Windows reports a network, it asks the online map's
  server whether it answers again, every few seconds at first and every two
  minutes at most: one HEAD request for the style document or for the tile
  that shows the whole world, which names no area. If the server answers but
  the online map then fails to load at once, as behind a web filter's block
  page, the map stops asking until the connection changes or RETRY is pressed.
- **CVE data, when you press UPDATE NOW.** Requests to the NVD
  (`services.nvd.nist.gov`) name products from the matcher's own list
  (OpenSSH, nginx and the like), never anything found on your network. The
  NVD sees the time, your public IP address and the User-Agent
  `LOCKON-EWAC/0.1`. Each request has a deadline and a size limit.
- **Reverse DNS, during a LAN sweep or a traceroute.** The name of each live
  host and each hop is asked for (a PTR query) from the DNS server Windows is
  set to use, which sees the addresses asked about; for an address outside
  your network it may ask the internet's DNS servers in turn.
- **The WebView2 runtime's own requests.** Microsoft's runtime, which draws
  the window, has background requests of its own: component and
  configuration updates and the like. The app starts it with
  `--disable-background-networking --disable-component-update`, which tells
  it not to make them. That has not been checked on the wire, and it does not
  cover Microsoft Edge Update keeping the runtime itself current: that is a
  Windows service, outside the app.

## Supported versions

| Version | Supported |
|---|---|
| 2.1.x | Yes |
| 2.0.x | No — upgrade. Installing 2.1.x over it keeps your surveys and settings |
| 1.0.x | No — upgrade. It contains the removed offensive modules, and its renderer can spawn processes |
| < 1.0 | No — upgrade |
