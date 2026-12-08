# Testing

> **[← Back to the README](../README.md)** ·
> [Install](INSTALL.md) · [Architecture](ARCHITECTURE.md) · [Testing](TESTING.md) · [Troubleshooting](TROUBLESHOOTING.md) ·
> [Engineering log](ENGINEERING_LOG.md) · [Playbook](PLAYBOOK.md) · [AP location methods](AP_LOCATION_METHODS.md) · [GPS & survey](GPS_AND_SURVEY.md)


Every check this project runs, and what each test file is actually holding
in place. Most rows name a defect that reached a document before the test
existed — that is the point of writing them down rather than counting them.

## Running the checks

```bash
npx tsc --noEmit                   # frontend type check (must be 0 errors)
npm test                           # 26 frontend suites (652 tests)
npm run test:components            # component tests under jsdom (22 files, 227 tests)
python -m compileall -q engine     # engine syntax check
python engine/tests/run_all.py     # full engine suite (34 files, 690 tests)
cargo test --locked                # in src-tauri: the host compiles, and the page's SQL cannot write a file outside ewac.db
npm run test:csp                   # launches the DEV app and checks devCsp blocked nothing (Windows)
npm run test:csp:release           # launches the BUILT app and checks the SHIPPED csp (Windows)
npm run test:export                # drives the real app, exports every pinned archive, compares each (Windows)
#                                  exit 0 identical, 1 differs, 3 baseline written (nothing compared)
npm run test:pdfdiff               # proves the PDF comparator can both agree and disagree
npm run build && npm run check:severity-css   # every severity/signal class has a rule in the built CSS
npm run check:margins              # nothing in the report PDF is drawn off the page
npm run check:docs                 # the docs still describe this repository
npm run check:ci                   # a fresh clone holds every source file; CI's shell can read $?
npm run check:migrations           # migrations are LF and registered; a CRLF one breaks startup
npm run check:fonts                # every declared face has a file, and no font CDN is referenced
npm run check:cleartext            # nothing exported points at a third party over plain HTTP
npm run check:kmz                  # every icon the KMZ names is packed and present on disk
npm run check:installer            # the .iss ships what Tauri ships, at the same version
npm run check:icons                # every Settings card heading carries an icon
| `npm run check:glow` | That no zero-offset shadow comes back. Sixty-four of them had accumulated across thirteen files, plus three CSS tokens, a keyframe, two blurred MapLibre line layers and a `drop-shadow` filter under the vehicle — none of it in one change. It is what a dark theme turns into when each new control is given a halo because the one beside it has one, and nothing says whether that is the convention or an accident. A glow renders correctly, type-checks and looks deliberate on its own; it is only wrong next to the ninety controls without one, which is a comparison nothing makes. The discriminator is the zero offset: `0_0_` in a Tailwind arbitrary value or `0 0` in a CSS `box-shadow` means the light comes from the element itself and spreads evenly, which is a glow. `shadow-lg` and `drop-shadow-md` are **not** flagged — a shadow with an offset is depth, and keeping a label legible over a map was never the complaint. Block comments are tracked so the prose explaining a removed glow is not read as one, which the first version got wrong and failed on its own rationale. |
| `npm run check:map` | That the two MapLibre maps draw the same things the same way. There are two — the live tactical map in `MapView.tsx` and the interactive survey map on the archive page (`src/components/reports/ReportMap.tsx`) — sharing most of their layers by name while being separate implementations three thousand lines apart, which is a shape in which a fix reaches one and not the other. It has done so twice: the heatmap weighted an access point with **no reading** at the top of its scale (`interpolate` clamps outside its domain, so a null `rssi` became the brightest thing on a map of signal strength), and the same heatmap was inserted *over* the uncertainty rings so switching it on erased the overlay. Both were fixed on the live map and neither reached the report’s. A third difference appeared **while the two files were being edited in the same change**: the track line ended up `line-opacity` 0.9 on one and 0.8 on the other. The check compares every layer defined under the same id in both files with comments and layout normalised away, and fails on any difference not declared in `ALLOWED` with a reason — an entry there is a claim that the two maps answer different questions, which is true of the uncertainty overlay (the live map draws every ring at once and limits the widest; the report has an OFF/HOVER/ALL control and can afford a fill) and of nothing else so far. Removing the `hasReading` filter again turns it red, naming the layer and saying which map filters. |
| `npm run check:risk-claims` | That only the rule set decides how bad something is. `access_points.is_vulnerable` is a boolean the engine sets from its own checks, and reading it to decide **high risk** answers a different question from `assessAccessPoint` — a WEP network is CRITICAL to the rule set whether or not that flag was set. The divergence was fixed **four separate times in four phases**: the report’s survey map, the live tactical map (green on the screen the operator surveys from, red in the document made from the same data), the scan feed (whose HIGH RISK filter *excluded* radios the map was drawing in red), and the target drawer (status dot green, warning paragraph absent, AUDIT button **disabled** for a radio the rest of the application treated as critical). Three of the four were found by measuring for a refactor rather than by anyone noticing the screen was wrong, and the fourth turned up in a file that had been fixed ten minutes earlier and still had three more. The check flags a read of `is_vulnerable` or `wps_enabled` landing in an expression that picks a risk colour, assigns a severity, disables a control or answers "is this high risk"; `riskEngine.ts`, `apRisk.ts` and the modules that *write* the columns are exempt. Reintroducing all four historical defects produces four failures, each naming what the read was being used to decide. Its first version also flagged `rogue_verdict` and `rogue_score` and both hits were correct code — a verdict the engine computed and the document prints is a measurement, not a judgement made at the call site — so the field list narrowed to the two booleans that invite `flag ? red : grey`. |
npm run check:sidecar              # after `tauri build`: the bundle is the sidecar that was built
npm run benchmark                 # what the built app costs a machine, by phase
npm run previews                  # retake the README screenshots from the running app
npm run check:fonts:runtime        # after `tauri build`: which family the shipped WebView2 uses
npm run test:basemap:runtime       # after `tauri build`: blocks the tile hosts, reads the archive
npm run check:map:onscreen         # after `tauri build`: the offline basemap and 10,000 APs, on screen
```

The seven between `check:docs` and `check:sidecar` need nothing but the source
tree and run in under a second each. They exist because every one of them covers
a fault that is **silent**: a migration checked out with the wrong line endings
refuses to open a database the other spelling created; a font face whose file is
missing falls back and says nothing; an `http://` in an exported KMZ is a
cleartext request from the client's machine when they open it; an icon path
that drifted renders as a default pin; and a card heading with no icon renders,
type-checks and reads fine on its own, and only looks wrong beside the twelve
that have one — a comparison no reviewer makes either, because they are five
hundred lines apart in the same file.

The last two need a built application, like `check:sidecar`.

`check:sidecar` is the one to run between `npm run tauri build` and compiling
the installer. See below for the engine that would not start.

### Nothing in the report may be drawn off the page

`npm run check:margins` reads the `re` (rectangle) operators out of every pinned
baseline PDF and measures each against its own page box, so an overflowing table
is provable from the file rather than argued about from a screenshot. Currently
**52 pages across two documents**.

"Every pinned baseline" is recent and fixed two faults at once. The check defaulted
to the single `scripts/baseline-report.pdf`, which the export harness stopped
writing when baselines became one-per-shape --- so it went on *passing* while
measuring a frozen file no build could change, which from the outside looks exactly
like a real pass. And the wireless report was the only shape it had ever measured:
the LAN document's subnet coverage and host tables, 16 pages of them, had nothing
looking at their column widths. Both documents measure clean. A pin with no
recorded PDF exits 2 rather than passing, and a document with no content streams
is a failure rather than the quietest pass available.

It exists because the WiFi telemetry table was given eleven columns summing to
202 mm on a 178 mm content column and nothing objected. The table was drawn to
**216.1 mm on a 210 mm sheet**: its last column - the severity verdict - began at
198.1 mm and printed entirely off the paper, on eleven pages, for as long as that
table existed. A column width is a number somebody types, and it was checkable
all along.

The check was verified in both directions: it fails on the pre-fix document
naming 372 items across 11 pages, and passes on the current ones. Both new refusals
were verified the same way --- an index naming an unrecorded pin exits 2, and a
two-line PDF with no content streams fails rather than passing.

What it cannot see is a line of text that *starts* inside the margin and runs
past it — jsPDF has already wrapped by then and the file records no width.
`layout.paragraph` wrapping to the content column is the control that covers
that, which is why page geometry is derived in one place
(`src/lib/report/geometry.ts`) rather than typed out per section. It had been
typed out per section: `14`, `182`, `196`, `287`, `292` and `25` appeared by hand
across four files with nothing connecting them.

Note the WiFi telemetry annexe is **landscape**. Eleven columns of measurements
do not fit a portrait page, and shrinking them to fit would have cost the BSSID
column, which already could not hold a 17-character MAC at 6.5 pt. The header and
footer read the page they are on for the same reason — the previous hardcoded
footer would have landed 77 mm below a landscape sheet.

### The bundled sidecar must be the sidecar that was built

`npm run check:sidecar` compares `src-tauri/binaries/ewac-engine/_internal`
against `src-tauri/target/release/_internal` file by file **and byte by byte**,
and fails on a file present in the bundle that the sidecar did not build, a file
the sidecar built that did not reach the bundle, or a file that is in both under
the same name with different contents.

That last one was added after the check spent some time reporting a stale copy as
an exact match. It diffed the two sets of *relative paths* and printed "matches
the sidecar exactly" --- names, not bytes, and a stale copy has exactly the same
names as a fresh one, which is the only way for it to be stale. Rebuilding the
sidecar without rebuilding the app produces precisely that state, because Tauri
does not re-copy when its build script is fingerprint-clean. The first run after
the change found `base_library.zip` differing at identical size and the staging
executable **1,254 bytes smaller than the one just built** --- which was the
pre-fix engine, driving both release harnesses while a passing check said
otherwise. The executable is compared too; it had been outside the comparison
entirely, despite being the one file whose staleness changes behaviour on its
own.

`tauri build` copies into that directory **without clearing it**, so anything a
previous sidecar build put there survives every later build and ships. One
rebuild left 244 orphans behind. The fatal one was `_internal/yaml/` holding a
single file --- `_yaml.cp313-win_amd64.pyd`, PyYAML's optional C accelerator ---
and no `__init__.py`, left over from before PyYAML was removed from the
virtualenv.

A directory without an `__init__.py` is a **namespace package**, so
`import yaml` succeeded and returned an empty module. paramiko guards that
import with `except ImportError`; the guard never fired, and the engine died at
startup on `AttributeError: module 'yaml' has no attribute 'error'`. The orphan
converted an absence the code handled into a crash it could not.

Nothing else can see this. The engine suite passes, because it runs against
source in a virtualenv where a missing dependency is a clean `ImportError` and a
half-collected package cannot exist. So the check does two things: it **starts
the frozen engine** and requires its `ready` event --- the only place in this
project that runs the frozen engine at all --- and it compares the two trees,
naming an entirely-orphaned package explicitly, because that is the shape that
shadows rather than merely wasting space.

**What that directory governs.** It is the staging copy used when
`target/release/lockon-ewac.exe` is run directly, which is what
`test:csp:release` and `test:export:release` do. `lockon-ewac.iss` reads the
sidecar from `binaries/ewac-engine/` instead, so the installer does not depend on
it. (Tauri's MSI and NSIS bundles did the same; they are switched off now, since
the Inno installer is the only one that ships the licence.)

**Deleting it is not the fix.** Tauri does not re-copy resources when its build
script is fingerprint-clean, so a rebuild after deleting them leaves
`target/release` with no engine at all. Restore it by copying:

```bash
cp -r src-tauri/binaries/ewac-engine/_internal src-tauri/target/release/_internal
cp src-tauri/binaries/ewac-engine/ewac-engine-x86_64-pc-windows-msvc.exe src-tauri/target/release/ewac-engine.exe
```

### One PDF baseline per document shape

`scripts/baselines/` holds one PDF per pinned archive and an index of the pins,
and a comparison run exports every one of them in a single app launch.

**Pinned, because "the first archived report" is only stable while the archive
is.** Running a scan put a newer survey on top, the next run exported a different
document, and it reported 77 differences that had nothing to do with the code. A
regression net that cannot distinguish "the build changed the document" from "a
different document" is worse than none, because every real difference after that
gets read as noise. A missing pin fails loudly rather than falling back.

**More than one, because a wireless survey and a LAN sweep draw different halves
of the document.** The survey figure, the rogue assessment, WPS exposure and
position quality render only for the first; the subnet sweep coverage and the host
tables only for the second. A single pinned archive therefore checked about half
the builder, and which half depended on which archive was pinned — eleven PDF
sections were extracted against a pinned `INTRUSION` report, so six of those moves
had `tsc` behind them and nothing else. Measured once both existed: the wireless
document holds **1,455 strings the LAN one does not**.

The launch and the sidecar wait are the expensive parts, not the export, so the
second shape costs about a minute rather than doubling the run. A pin with no
recorded baseline is **not** a pass — it reports `NO BASELINE RECORDED` and exits
3, the same code used for "nothing to compare against", because a release script
reading exit 0 for a comparison that never happened is the worst outcome available
here.

    node scripts/export-smoke-test.mjs                                    # compare every pin
    node scripts/export-smoke-test.mjs --write-baseline                   # re-record them all
    node scripts/export-smoke-test.mjs --write-baseline --report <id>     # pin another

`--report` requires `--write-baseline`: on its own it meant "compare against a
different survey", which is the outcome the pin exists to prevent.

### The CSP has two policies, and only one of them ships

Tauri injects **`app.security.devCsp`** under `tauri dev` and **`app.security.csp`**
in a build. For a long time `devCsp` was unset, which does not mean "same policy"
— it means *no policy at all* in development. `npm run test:csp` runs under
`tauri dev`, so every PASS it printed said nothing whatsoever about the policy
that ships.

Two real defects hid behind that, both invisible on any developer machine and
present in every installed copy:

- **The basemap.** `csp` allowed `https://basemaps.cartocdn.com`, but the style
  served from there loads its tiles, glyphs and sprite from
  `tiles.basemaps.cartocdn.com`, and CSP host matching is exact without a
  wildcard. The style document fetched; everything it referenced was blocked; the
  map fell back to the offline grid. Fixed with `https://*.basemaps.cartocdn.com`.
- **The webfonts.** `index.html` loaded the Google Fonts stylesheet with
  `media="print"` so it would not block the first paint, and flipped it to `all`
  with an `onload` attribute. An inline event handler is governed by
  `script-src-attr`, which falls back to `script-src`, which allows nothing
  inline — so the flip never ran, the sheet stayed print-only, and the fonts never
  applied. The app rendered on the fallback stack with nothing reporting a
  problem. The flip now happens in `src/main.tsx`, which needs no inline script.

Three guards exist now, and they are layered because no single one is enough:

1. **`devCsp` is set** to the production policy plus the dev server's own
   origins, so a dev run exercises something close to what ships.
2. **`checkPolicyDrift()`** runs before the app launches and refuses to continue
   if `devCsp` is missing, or allows any source `csp` does not. It exits 2 and
   names the offending directive and source. Verified against all three states,
   including the one that shipped the basemap bug.
3. **`npm run test:csp:release`** drives `src-tauri/target/release/lockon-ewac.exe`
   instead of the dev server. This is the only check that exercises the real
   policy, and it is the one that found the webfont bug.

The dev policy legitimately needs `'unsafe-inline'` for scripts — Vite injects
them — so inline-script problems *cannot* be caught by `test:csp` by
construction. That is precisely what the release mode is for. **Check a webview
policy against the built binary, never the dev server.**

A note on the harness itself, because it cost a wasted quarter of an hour:
`launchApp()` spawns `npm` through a shell because npm is a `.cmd`, but doing the
same to the built `.exe` broke it — the relative path uses forward slashes, `cmd`
did not launch it, and the harness waited out its entire fifteen-minute attach
timeout with nothing to attach to. It looked exactly like WebView2 refusing the
debugging port. The release binary is now spawned directly, with an absolute
path and no shell, and attaches in about a second.

### The PDF regression net

`buildAndSavePDF` is the one product path `npm test` cannot reach: `tsc` passes
over it, every unit suite stops short of it, and the report is what this project
exists to produce. A rewrite of `ReportsPage.tsx` once landed with ~2,700
insertions while the newest PDF the app had actually produced was older than the
code that would produce the next one.

`npm run test:export` closes that. It launches the real app, waits for
**"Engine: ONLINE"** (the sidecar takes 7-23 seconds to start, and exporting
early produces a document that correctly reports the engine as unreachable --- one
page shorter, which reads as a code change when the invariant was working),
selects the first archived report via `data-report-row`, exports a PDF, and
compares it against a baseline through `scripts/pdfdiff.mjs`.

A byte or hash comparison would be useless: the document carries its own creation
date and two SHA-256 stamps, so two runs of identical code differ in every one of
those places. `pdfdiff.mjs` extracts the literal strings from each content
stream, blanks the values expected to change (digests, dates, times, the CVE
vintage), and reports the first difference per stream.

**Validate the comparator before trusting an IDENTICAL from it.**
`npm run test:pdfdiff` does that: it compares a file with itself, requires
IDENTICAL, then flips one character in one string and requires that to be caught.
A diff tool that always says IDENTICAL is worse than none, because it turns an
unchecked change into a checked one in the reader's mind.

It reports up to eight differences **per stream** and then counts the rest. It
used to stop at the first, which was worse than it sounds: refreshing the CVE data
legitimately changed one line of the method appendix, the tool reported that one
line, and adopting the result as a new baseline would have accepted whatever else
in that stream had changed unseen. In the event it was six further lines of the
same re-wrapped paragraph and nothing more --- but a review has to be able to see
what it is approving.

One limit is inherent: jsPDF wraps paragraphs before any normalisation runs, so a
value that gains a digit --- the CVE age going from 9 to 10 days --- re-wraps its
callout and every line after it is reported as changed. Normalisation removes the
common case; when it happens, re-baseline.

**A version bump invalidates the baseline, and that is correct.** The report
prints the app version and the engine identity (`<version> - <git describe> -
built <iso>`) in its provenance, because a severity traced to a rule set is only
auditable if the software that applied it can be named. So bumping the version,
or rebuilding the sidecar, legitimately changes the document: expect a diff,
check that it is only those lines, then re-run with `--write-baseline`. A shorter
stamp also re-wraps the method appendix and can push a table row onto the next
page, which looks alarming and is not — the rows themselves are unchanged.

Two limits, both deliberate. The baselines (`scripts/baselines/`) are **not
tracked**, and the reason is not their size: the two of them come to 2.3 MB, not
the ~17 MB this paragraph claimed for the single one it replaced. The reason is
that a baseline *is* survey data. It is the document produced from one archived
scan on one machine, it changes whenever the report legitimately changes, and
committing it would be committing somebody's radio measurements of somebody's
street to the repository. So the net catches a regression *between runs on one
machine*, which is what a refactor needs, and a fresh clone records its own
baselines on the first run rather than comparing against someone else's data.

And an empty report archive is reported as a **failure to test**, not as a pass
--- there is nothing to export, and a harness that passes on no data is the
failure mode this whole file exists to avoid.

`scripts/cdp.mjs` holds the Chrome DevTools Protocol plumbing both app harnesses
share --- attaching past WebView2's `about:blank` target, refusing to start when
the app or its engine is already running, stopping only the process tree the
harness itself launched (never every `lockon-ewac.exe` on the machine), and polling in short
evaluates rather than one long one. It is shared so a fix to one harness cannot
leave the other with the bug.

`npm test` runs, in order: `localization` (41), `ipc` (12), `vault` (24),
`numbers` (11), `risk` (106), `csv` (19), `db` (123), `archive` (73),
`assemble` (25), `severity` (15), `signal` (9), `router` (16), `mission` (17),
`stores` (25), `csp-reporter` (13), `kmz` (12), `basemap` (14), `cidr` (9). Each is also runnable on its own as
`npm run test:<name>`.

`npm run check:severity-css` is kept out of `npm test` because it needs a build:
it reads the shipped stylesheet and fails if a class named in `severityStyle.ts`
or `signalStyle.ts` has no rule. Tailwind finds classes by scanning source for
complete strings, so a class assembled at run time renders with **no colour at
all** — which reads as a rendering glitch rather than as a severity. That
shipped once, for MEDIUM, and `tsc`, the unit tests and the CSP smoke test all
passed while it was broken.
The suite needs no third-party packages, so it runs on a machine that has not
installed the engine's requirements. Individual files also run standalone and
the suite is pytest-compatible (`python -m pytest engine/tests`).

`npm run check:docs` reads the README and all seven files under `docs/` and fails on a claim the repository does not support: a test file that does not exist, a suite count that has drifted, an `npm run` command that is gone, a path in the project tree that was deleted, or a deleted identifier still described as live code. Three more checks were added after the split, because splitting one document into eight created a class of rot the original five could not see. **Links and anchors**: every markdown link to another document, and every heading fragment after its `#`, must resolve — a link to a reworded heading silently lands the reader at the top of the right file and looks like it worked. **Backticked paths**: any backticked string shaped like a source path must name a real file, which caught nine paths written without their `engine/` or `src/` prefix in a document that spells the prefix out elsewhere. **Backticked identifiers**: a name presented as code must appear in some source file — this one found four engine events that were never emitted, including a `passive_probe` whose 802.11 work actually lives in another module under another name, and a wrong event name fails as silence rather than as an error. It checks only what can be checked mechanically — prose has to be read — but those are exactly the claims that rot silently, and a stale line in a README reads the same as a true one. Every one of those categories had rotted at least once before this existed.

`npm run test:db` is the one suite with an environment requirement: it runs the
database modules against **real SQLite** via Node's built-in `node:sqlite`, so it
needs Node 22 or later. It applies the project's own migration files to an
in-memory database, which means the schema under test is the schema that ships —
and it is the only check that would catch a new migration written against a
table that does not exist. Two things it deliberately cannot test, because a
single connection cannot: anything that depends on which connection in a pool
served a statement (`PRAGMA secure_delete` is the live example), and real WAL
behaviour.

## The installer's runtime paths are tested by hand, and have now been run

Everything in `installer/lockon-ewac.iss` outside `[Code]` is checked by
compiling it. The `[Code]` procedures are not: they run only during a real
install, several need elevation, and two of them exist precisely to handle
situations a normal install never reaches.

**All eight were run on 2026-10-03** by the maintainer, against the v1.0.0
installer --- sha256 `7527db67af61fca95726e2db8258b1de0d5177c1ae836c1963657fc4d2fc6a78`, the
same build the release carries --- and all eight behaved as the table says. This
section said "not tested yet" for the whole of v1.0.0's development, which was
accurate at the time and is the reason it was worth saying.

**Rows 1, 2 and 4 changed after that run and have not been re-run.** `[Code]`
now asks before closing a running copy (and the uninstaller asks before it
starts), kills only the current session's processes, treats an empty or
`0.0.0.0` WebView2 `pv` as missing, and deletes the WebView2 profile on Yes.
The script compiles under Inno Setup 7; the behaviour has not been exercised.

Run these from an elevated prompt, against `dist-installer\lockon-ewac-setup.exe`.
Re-run them whenever anything inside `[Code]` changes, because nothing automatic
reaches that code: `ISCC.exe` proves it parses and nothing else.

| # | What to run | What must happen | Which code it covers |
|---|---|---|---|
| 1 | Launch the app, leave it running, then run setup and install over it | Setup **asks** before closing it, naming that a survey in progress will stop. **No** (the default) ends setup with nothing changed and the app still running. **Yes**: setup does not fail on a locked file, the running window closes, and no `lockon-ewac.exe` or `ewac-engine.exe` in your session survives into the copy step | `AppRunningConfirmed()` and `StopLockon()` via `PrepareToInstall` |
| 2 | Same as 1, but close the window first and leave only the engine running (kill the window in Task Manager) | Setup still asks; on Yes the orphaned `ewac-engine.exe` is killed | `StopLockon()` second `taskkill` |
| 3 | `lockon-ewac-setup.exe /VERYSILENT /SUPPRESSMSGBOXES` | Installs with no window and **no prompt of any kind**. A prompt here hangs an unattended deployment forever | `WizardSilent()` guard in `WebView2Confirmed()` |
| 4 | Uninstall from Programs and Features | Asks whether to delete the data, naming `%APPDATA%\com.lockon.ewac` (database, basemap), `%LOCALAPPDATA%\LOCKON-EWAC` (logs, CVE snapshot) and `%LOCALAPPDATA%\com.lockon.ewac` (the WebView2 profile and its map tile cache). Answering no leaves all three intact; answering yes removes all three | `CurUninstallStepChanged` |
| 5 | `unins000.exe /VERYSILENT` | Uninstalls with no prompt, and **keeps** the data --- silence must never be read as consent to delete evidence | `UninstallSilent()` guard |
| 6 | Finish the wizard with "Launch LOCKON EWAC" ticked, on a per-machine install, then check the process in Task Manager | The app runs as **you**, not as the elevated account. Confirm the user name on its process in Task Manager's Details tab: its `%LOCALAPPDATA%` must be yours, or it will write its database somewhere you cannot find it | `runasoriginaluser` flag |
| 7 | Run setup, and in its first dialog choose **Install for me only** (the default is all users, which asks for UAC) | Installs per-user into `%LOCALAPPDATA%\Programs` with no UAC prompt, and the app still runs | `PrivilegesRequiredOverridesAllowed=dialog`, with `PrivilegesRequired` at its default (admin) |
| 8 | Install v1.0.0 over the existing v1.0.0 | Recognised as an upgrade --- one entry in Programs and Features, not two | `AppId` stability |

Test 6 is the one most worth doing. `runasoriginaluser` is a single flag whose
absence produces an application that works perfectly in the wizard and then
writes its database into the elevated account's profile, so the operator's own
archive appears empty and nothing reports an error.

### What the run did not establish

**Test 3 cannot reach the guard it is listed against, on a machine like this
one.** `WebView2Confirmed()` returns true and exits the moment
`WebView2Installed()` is true; `WizardSilent()` is only consulted on the path
where the runtime is *absent*. The test machine renders the application, so it
has WebView2, so the silent install completed without the guard ever being
consulted. What test 3 proved is that a silent install finishes with no prompt
on a machine that already has the runtime --- worth knowing, and not what the
right-hand column claims.

Exercising that guard needs a Windows image with no WebView2, which is the one
situation where a prompt would hang an unattended deployment for ever. It is
listed in the known gaps rather than quietly carried as covered.

Two smaller limits, for the same reason: test 8 installed v1.0.0 over v1.0.0, so
`AppId` stability is shown across identical versions and not across a version
change; and all eight ran on one Windows 11 build under one account.

## What each component suite holds in place

The node suites below drive pure modules, stores and real SQLite. These run under
jsdom against the real components, with only the Tauri boundary and **MapLibre**
stubbed — WebGL is the other thing a browser provides and jsdom does not, and
until the stub existed every page holding a map threw on construction. The stub
records calls and draws nothing, so these prove what a surface *says*, never where
it appears.

| Suite | What it holds |
|---|---|
| `tests/components/mapPopups.test.tsx` (12) | What the live map tells an operator about a mark. Six popup builders had **no assertion between them** — the only mention of `setHTML` under `tests/` was a sentence in a comment. A reading that does not exist is `n/r` and never a blank before " dBm"; a position with no radius says so; an ambiguous one states how far apart the candidates are; an SSID cannot close a tag; an unresolved access point is not plotted as a position; the dot carries the rule set's verdict; `0, 0` is an absent column. A later batch reaches the map as a diff and leaves it holding exactly every radio. SPREAD fans a group into one dashed, clickable dot per radio and folds it back, and is not offered when nothing is unlocated. |
| `tests/components/basemapFallback.test.tsx` (9) | The four paths into a degraded basemap, with a fake clock: no network at start (and, once the archive has been read, the swap from the grid to it — a cold offline launch used to stay on the grid for the whole session), a style-level failure, a source-level failure with a 1.5 s grace, and an 8 s watchdog for a request that hangs instead of failing. The two easiest to get wrong in opposite directions are both pinned — one bad tile must **not** drop a working basemap, and a style that will never load must **not** be given a grace period. The property asserted most deliberately is the banner's second line: a degraded basemap is a broken picture, not a broken scan. |
| `tests/components/reportMap.test.tsx` (9) | The same data path on the report's map, which `check:map` cannot see: which access points reach the source and with what properties. Includes the `hasReading` filter this map carried the defect on for six phases after the live one was fixed, and one test that pins a **difference** — this map draws every radius however wide, because it has an OFF / HOVER / ALL control. |
| `tests/components/scanFeed.test.tsx` (8) | The contact list an operator reads while driving. The HIGH RISK filter asks the rule set, not `is_vulnerable` — a WEP network was a red dot on the map, a red row in the document and **absent from this list**. Writing it found `rssi: ap.rssi \|\| -90`, which put a fabricated reading on every unmeasured row *and sorted the list by it*. Assertions use the feed's own `N entries` count, because `AnimatePresence` keeps a filtered-out row in the document and jsdom never finishes the animation. |
| `tests/components/lanAudit.test.tsx` (21) | The LAN audit page end to end, written against the single 2,700-line page before it was split, so the split had something to answer to. DEEP with the default-credential check sends both, and switching back to QUICK drops it; a new sweep drops the previous sweep's results. The web exposure check is offered per web port and says when a run was incomplete; the route trace streams hops and analysis, a trace that did not run says why, and clicking it while it runs stops it; an engine refusal of the vulnerability scan is not a clean result, and an empty one names the ports it checked and the ones it could not. SAVE INTEL freezes the inspection results into the archive, a failed archive says nothing was stored, and a node report holds that host alone. The scan history filters, and RE-SCAN reopens the configurator on that mode. The host filter counts what it shows, and a host gets the icon its OS string names. |
| `tests/components/localData.test.tsx` (6) | The LOCAL DATA card in Settings. The offline basemap's badge is its state, not its size: an archive of another city is OUT OF AREA and says none of the recent surveys lies inside it, a partial one says how many, and with no survey on record it is READY and claims nothing more. OPEN FOLDER asks the host and sends it no path. The notes under a row share the facts column. The CVE count reads `40,631` and the date `29 Nov 2026`, not the machine locale's `11/29/2026`. |
| `tests/components/mapFilter.test.tsx` (8) | The MAP FILTER buttons print how many access points each would show, and a count that disagrees with the dots beside it is worse than none: every button is clicked and its number compared with what the component actually pushed into the map source. A radio heard before the first fix has no mark and is not counted. The pressed button carries `aria-pressed`. An empty map says what puts something on it (not while a scan runs), and the crosshair appears only while the map follows a vehicle with a fix, when the centre of the map is the vehicle. |
| `tests/components/targetDrawer.test.tsx` (19) | The dial someone reads before walking towards a radio. An unresolved access point is told as **NOT A BEARING** — its stored position is the receiver's own, so the arrow pointed at the operator's feet. An ambiguous one says which of two directions. "No GPS fix" and "no position for this radio" are different problems. LAN AUDIT is offered only for the network this machine is joined to, and says which network a sweep would reach otherwise; the security text is worded per encryption family (an OPEN network is never "decrypted"). CONNECT & AUDIT: the passphrase is sent once, cleared at once and kept in no store; a join that landed on this radio goes on to the audit, one that landed on a different radio stops and names it; Enterprise and hidden networks are refused with the reason. A network Windows already remembers is announced when the panel opens and joins with an empty field (nothing is added, and the panel stops saying a temporary profile is); one it does not remember cannot be sent without a passphrase; a check that could not tell blocks nothing. |
| `tests/components/topBar.test.tsx` (22) | The coordinate readout, which printed `-13.7563°N` until Phase 22 — a minus sign and a hemisphere letter contradicting each other. `degreesWithHemisphere` had tests; that this bar *calls one* did not. Sydney and New York cover both axes. Also the three engine states and the scan controls: pausing sends `stop_scan` and not a fresh start. And Start Scan with the engine down writes no mission row: the send used to throw only after `createMission` had run, so every failed start left a mission ACTIVE for ever. A simulated survey is labelled as one on the live screen, which only the report used to do. The WPS button is disabled, with the driver's reason, when the adapter has no monitor mode. |
| `tests/components/exportMenu.test.tsx` (6) | The menu that decides what the **next** document claims. The retest baseline is a setting rather than an action, so the choice in force is marked and choosing one leaves the menu open while taking an export closes it. An unavailable row states *why*: an empty list and an unreadable one look identical, and the difference decides whether "No comparison" means "you have not taken a baseline" or "this export may be missing one you did". |
| `tests/components/tlsCertificatePanel.test.tsx` (11) | The certificate card's grade bands A+ to D, pinned because nothing else states them and a summary a reader trusts without opening the findings underneath must not drift. An **empty findings list is not a clean certificate**; an absent expiry renders no badge rather than a zero; an absent cipher audit renders nothing rather than an empty bar reading as clean. |
| `tests/components/tlsPanel.test.tsx` (8) | The TLS *inspection* panel — the button, the NEGOTIATING state, and the separation of "nothing was wrong" from "nothing was established". A different block three hundred lines from the card above, which is how a move once claimed a net it did not have. |
| `tests/components/vlanPanel.test.tsx` (16) | The segmentation panel's collapsed summary and its per-VLAN host counts. A result on screen is still there after the page is closed and opened again, and a check that was running comes back as not run. |
| `tests/components/settingsPage.test.tsx` (11) | The Settings page's long-running work, written against the single 2,000-line page before it was split into cards. The CVE update says where it is and how much it loaded, and a failed one names the data still in force; the engine log is fetched on request and an error line reads as one; the hardware test sends the configured ports and streams its log, an engine that dies mid-run says so, and a disconnect with nothing running does not; a benchmark result is stored with unknown channels counted apart from 6 GHz, and a failure says why; the purge deletes only after the phrase is typed and clears the engine too, and cancel deletes nothing; a chosen vehicle is stored and drawn from `public/map/vehicles`, and a config change says it is saving, then that it saved. |
| `tests/components/settingsCards.test.tsx` (9) | That the offline-basemap card states its coverage in hemispheres and kilometres, not four bare floats; and that PREPARED BY writes the name the report cover prints — nothing set it before the field existed, so every cover said NOT RECORDED. And the readiness headline counts a feature that can start but cannot be confirmed (the WPS scan without confirmed monitor mode) as UNCONFIRMED, not as available. An unplugged saved adapter is shown as NOT CONNECTED rather than as the first adapter in the list, choosing an adapter re-runs the readiness check for it, and the hardware-test terminal scrolls itself, never the page. The monitor-mode card shows the modes the driver reported. |
| `tests/components/rfTuning.test.tsx` (11) | That the RF tuning card leads with the likelihood grid and folds the two cheaper methods under "low-spec machine" (open when one is in use), that the scan interval says it trades readings for probe requests, that the archive note no longer claims GPR replaces the estimate, and that saved settings on the old `weighted_centroid` default move to the grid once and a later choice is kept. One survey was run on the track-position baseline by mistake. |
| `tests/components/resultOwner.test.tsx` (8) | That a deep-scan result is rendered under the host it is about, and a late answer for a previously selected target is discarded rather than relabelled. |
| `tests/components/passiveSigint.test.tsx` (5) · `passiveSummary.test.tsx` (6) | The capture start guard (ACTIVE only if the engine took the command, with the selected interface), and the authoritative passive summary — the feed is rate limited per host, so the summary can say the segment is busier than the list looks. |
| `tests/components/importProvenance.test.tsx` (5) | The imported-archive provenance stamp. |
| `tests/components/reportsPage.test.tsx` (13) | The archive page, written against the single 1,775-line page before it was split into components, and passed there first. The first archive is selected and a click selects another, with its source line; multi-select names a mixed selection before the merge; a file that is not an archive is refused with a reason; rename on Enter, Escape leaves the name alone; PURGE removes the archive and selects the next; KMZ is disabled for a LAN sweep with the reason; CSV is handed to the download handler and says so; JSON goes to the clipboard unmodified; a baseline is recorded and not selected; the notice closes on its X; a LAN sweep counts nodes, searches and sorts its hosts; a wireless row opens the map on that access point; and the data view stays put when another archive is selected. |
| `tests/components/pdfBlobLifecycle.test.tsx` (4) | That one preview object URL is outstanding at a time. Writing it found a latent hang: the cover artwork awaited `onload` or `onerror` and nothing else, so a load settling neither left the export pending for ever at RENDERING. |

## What each test file holds in place

Read the second column, not the number. Most rows name a defect that reached a document before the test existed, which is the only reason the row is worth its length — a count tells you nothing about what would break if it went away.

| File | Covers |
|---|---|
| `test_evil_twin.py` (17) | Rogue-AP scoring. The false-positive cases are first: a WPA3 transition deployment must never be reported as an evil twin, and the legitimate AP must never be accused alongside the impostor. |
| `test_cve_provenance.py` (26) | CVE snapshot staleness failing safe, the coverage note every report prints, and the NVD import keeping only the products asked for. When NVD holds more records for a CPE than the cap, the newest are kept and the oldest dropped: NVD pages oldest first, and reading from the start had left the MySQL snapshot with nothing published after 2021. The note says how many of how many were loaded and from what date, names the product as people know it (MySQL, not `oracle:mysql`), and a snapshot written before this says it is missing the newest. Every request is paced. |
| `test_fail_open_claims.py` (23) | Two checks that stated a verdict they had not measured, both of which reached the strongest claims in the document. `_try_http_creds` sent `Authorization: Basic admin:admin` and accepted any status under 400 as proof the login worked -- but a server with no password on `/` answers 200 without ever reading that header, so the first pair in `DEFAULT_CREDS` came back as a recovered credential for essentially every web server a DEEP sweep touched, and `archive.ts` publishes that as risk 100, CRITICAL, CONFIRMED, "demonstrated access, not a theoretical weakness". The tests pin both halves of the demonstration: the server refused the anonymous request **and** accepted the credentialed one, with 403, a redirect, a 500 and a refused connection each asserted as *not* a challenge -- plus one test that no password is offered at all when the baseline comes back open, because these are real login attempts against somebody else's host. The second is the SMBv1 signing bitmask, which used the SMB2 bit positions one bit low: the byte offset was right so it looked correct, and it inverted the verdict for the only configuration the finding exists to catch -- a Windows host at its default `SecurityMode = 0x07`, signing enabled but not required, which is the ntlmrelayx-exploitable state and raised nothing at all. Each bit is asserted separately, including that the encrypt-passwords bit is not mistaken for signing enabled. No network: `urlopen` and the socket are replaced. |
| `test_web_exposure.py` (26) | The web exposure check that replaced the directory scanner. A finding needs a body that proves the file (an SPA catch-all raises nothing; a real `.env` is reported by its key names only); git remotes have credentials stripped; a redirect is not exposure; and a run where nothing answered is never `complete`. |
| `test_wlan_join.py` (26) | Joining a network before an audit, with netsh faked. The passphrase never comes back out -- not in a result, an event, an error or a file left on disk; profiles made here have their own prefix and only that prefix can be deleted; a failed attempt leaves nothing behind; and the radio actually joined is stated, because Windows joins by SSID. A saved profile is found on a Windows that does not speak English: the check asks netsh by name and reads only the exit code (it used to keep lines whose label said "profile", which on a Thai or German Windows is none, and then asked for a passphrase the machine already had), and the stored key is never requested. The profile list behind `list_audit_profiles` is read by layout for the same reason, so a LOCKON-AUDIT- profile can still be removed there. |
| `test_migrations.py` (7) | That every migration applies, and that the credential, cracking and client tables migration 020 drops leave the file: the premise (a DROP alone leaves the rows readable) and the guarantee (DROP plus the one-time VACUUM does not). |
| `test_third_party_safety.py` (13) | The one part of a sweep that authenticates to somebody else's machine: the default-credential check. Off by default, DEEP only, and only on a real JSON `true` — a truthy string is not consent. The factory list stays short so it cannot trip a lockout policy. |
| `test_rf.py` (20) | Frequency/channel maths, including the kHz-vs-MHz regression that recorded channel 481210. |
| `test_gpr.py` (10) | That the GPR peak stays inside the surveyed area, never predicts a signal stronger than anything measured, and states an uncertainty that covers its real error. Skips cleanly without scikit-learn. |
| `tests/localization.test.mjs` (48) | Position accuracy against simulated ground truth: that multilateration converges and beats the peak baseline, that a straight route is flagged mirror-ambiguous, that a bimodal posterior widens the stated uncertainty rather than claiming false precision, that no coordinate depends on the BSSID, that a stationary receiver's GPS scatter is not accepted as a surveyed route, that the peak fallback's error radius covers the error it actually makes, and that a receiver which never moved reports its position as **unresolved** rather than solving anyway. That last group is five tests, because the refusal has to hold three ways at once: the position must not wander between runs (the raw solver on the same input moves far more, which the test asserts, so the first assertion cannot quietly become vacuous), the stated radius must still contain the transmitter, a survey with a real baseline must pass through the gate unchanged to the metre, and the radius must be **useful as well as covering** -- any radius covers if it is large enough, and the first version applied the single-reading spread on top of the order-statistic correction, double-counting to 100% coverage at a median radius 4.2x the error it covered. The max-of-N spread gives 99.5% coverage at 2.3x. Six of them are about the one thing the rest of the file could not see: the simulator there uses exactly the power the estimator assumes, which makes it a test of the search rather than of the model. Real access points differ by well over 10 dB of EIRP before antenna gain, and a power error does not merely widen the answer — every modelled distance scales by the same factor, so the fit slides the transmitter toward or away from the road to compensate. Measured on a route with one turn, the stated 95% radius covered the truth 98% of the time when the power happened to be right, **52% at 6 dB of spread and 43% at 10 dB**, while the report printed it as "roughly 95% of the posterior". Run with `npm test`. |
| `tests/html.test.mjs` (12) | The escaping between an SSID and a map popup. MapLibre's `Popup.setHTML` assigns to `innerHTML`, and five popup builders -- three on the report map, two on the live dashboard -- interpolated SSID, BSSID, vendor and encryption straight into a template. An SSID is 32 bytes chosen by whoever owns the access point, which on a survey includes the one under investigation, and every other consumer already treats it that way with a comment saying why: KML through `xmlEscape`, CSV through the formula neutralisation in `csv.ts`, the PDF through `ascii()`. The floor on the damage is not script execution -- the shipped CSP refuses that -- it is a report-grade falsehood: an access point named `</div><div hidden>` can suppress or rewrite the BSSID, encryption, severity and radius lines of its own popup, and that popup is what gets screenshotted into a document. A control that is only correct because a second control is working is what these tests exist to stop. Pinned: all five significant characters, that `&` is escaped once rather than twice, that a value cannot close its element or break out of a quoted attribute, that control characters are stripped while a newline and tab survive, that null renders as nothing rather than the word "undefined", and that a plain SSID -- including a Thai one -- is returned untouched. Also that `HIDDEN_SSID_LABEL` is text: it was written inline as `'<Hidden SSID>'`, which an HTML parser reads as a tag named `hidden` with an attribute `ssid`, so a hidden network's popup title rendered as nothing at all. |
| `tests/ipc.test.mjs` (22) | The engine lifecycle, now owned by the Rust host: that a failed start is reported and retried rather than leaving the UI to think the engine is up, that StrictMode's double mount leaves exactly one engine, that a start replaces rather than adds, and that output from an engine this page did not start is ignored. A start that dies before `ready` backs off (the counter used to reset on spawn, so a damaged bundle restarted every second for ever), and commands reach the engine in the order they were sent. |
| `test_simulator.py` (23) | The rehearsal scenario. That the route keeps its turn (a straight route is mirror-ambiguous, so a scenario that lost the turn would quietly rehearse the localizer at its worst), that the simulated RSSI stays the exact inverse of `rssiToDistanceM`, that the planted rogue is caught by `evil_twin.analyze` rather than pre-labelled, and that the legitimate WPA2/WPA3 transition pair is never accused. |
| `test_incomplete_claims.py` (8) | Two checks that reported a finished measurement after measuring nothing: SMB share enumeration that could never answer, and a CVE version key that claimed a whole release line. |
| `test_netsh_wlan.py` (21) | The Windows `netsh wlan` parser, which is where encryption actually comes from: that per-SSID security never leaks into the next network, that WPA3 is distinguished from WPA2 (PyWiFi calls it WPA2), that an absent BSS Load stays `None` rather than becoming a reported zero, and that localized netsh output yields nothing rather than a half-filled record. Uses fixtures, so it runs with no wireless adapter. |
| `test_wlan_api.py` (16) | The WLAN API reader, which now comes before netsh because it does not depend on the language Windows is set to: netsh's labels are translated, and on a Thai or German Windows it yielded nothing, so WPA3 was reported as WPA2 and Personal/Enterprise was lost with no sign. Pins that the beacon's RSN suites become the strings netsh would have printed (WPA2-Personal, WPA2-Enterprise, WPA3-Personal, transition mode, WEP as Open + WEP), that an unrecognised suite stays unknown rather than guessed, that a truncated element is not read past, that the `WLAN_BSS_ENTRY` layout is the SDK's 360 bytes, and that the scanner falls back to netsh and then to nothing. |
| `test_reading_freshness.py` (11) | That a reading is published once, at the position it was heard. Windows hands back each access point's last beacon, unchanged, every time it is asked; on one driven survey half the logged readings repeated the previous one exactly, many after the car had moved on, each stamped at the new position. These hold that a reading whose OS receive timestamp has not moved is skipped, that a reading is placed between the GPS fixes either side of when it was heard (or given no position when none is close) -- a fresh one included, which used to take the cycle's fix and so, for the first eight seconds of a GPS dropout, the last point before it -- and that the simulator and the netsh fallback, which have no receive time, are stamped as before. |
| `test_stdio_encoding.py` (8) | That the IPC pipes carry non-ASCII intact. Tauri writes stdin as UTF-8 while Python opened it with the Windows ANSI codepage, so an em-dash in an engagement name reached the engine as `a€"` and a Thai operator name became mojibake — both on their way into the audit trail. Includes a test that the corruption is real, so the premise cannot rot. |
| `test_cve_matching.py` (38) | That a CVE is never asserted from a substring of a version string. `"5.0" in "6.5.0"` is true, so a current Redis 6.5.0 was reported CRITICAL for a CVE keyed to 5.0 — along with Samba 4.6.16, MySQL 5.5.62 and Elasticsearch 6.1.4, each at LIKELY confidence in the headline figure, each with a rationale that tells the reader a version matched. Matching is now exact or component-aware line prefix only, entries can declare the release that fixed them (so a patched host inside a keyed line is excluded, with a distribution suffix like `4.6.16-Debian` handled), every result records whether the match was exact or a line match, and a generic test derived from the live matrix asserts that no version merely *containing* a key ever matches — so the defect cannot return as the seed list grows. Also that **a downloaded snapshot is merged over the seed, never substituted for it** — a real NVD pull returned none of 14 of the seed’s 23 entries (Heartbleed, the Apache 2.4.49/2.4.50 traversals, both IIS WebDAV RCEs, the Redis Lua sandbox escape), so replacing the seed turned those findings off while reporting `age_days: 0` and `stale: false`; and that every product in the seed is one an update can actually cover, which `openssl` and `iis` were not. |
| `test_lan_scanner_shape.py` (8) | Written against the single 2,050-line `engine/scanner/lan.py` before it was split into mixins by subject, and passed there first. The pure decisions give the same answers (the OS guess, the TTL hint, banner parsing, the OUI lookup ignoring the locally-administered bit, the SNMP request bytes), every method and class attribute is still on `LANScanner`, and every constant is still importable from `scanner.lan`. |
| `test_udp_sweep.py` (41) | The ARP-populating UDP sweep, which used to take the first three octets of the target and fire at 1-254 regardless of the prefix length. On a `/25` that sent datagrams to 128 addresses **outside** the range it was given; on a `/16` it touched 254 of 65,534, so the ARP pre-filter could only find hosts inside that one slice while the result read as covering the subnet. An `except Exception: pass` around the whole body hid failures and leaked the socket. These assert the sweep stays inside its CIDR for `/24`, `/25`, `/25` upper half and `/28`, never touches the network or broadcast address, caps a `/16` while still reporting the true range size, reports a malformed range and a total send failure instead of looking quiet, closes the socket on both paths, skips the local address without that counting as a coverage gap, and honours `stop()` before anything reaches the wire. No packets are sent — the socket is replaced with one that records destinations. |
| `test_vlan_detect.py` (25) | The two checks in this module that could not work. The rogue-DHCP probe's payload began with fourteen bytes of *Ethernet* header inside a UDP datagram, so every BOOTP field was misaligned and no server could ever reply; the socket was also never bound to UDP/68, where DHCP replies are sent; and an outer `except Exception: pass` meant "clean" was the only outcome the check had, on every network including one with a live rogue server. These assert the payload structure byte by byte (magic cookie at offset 236, BOOTREQUEST, transaction id, broadcast flag) and that an unbindable port 68 is reported as inconclusive rather than as a pass. Also that `_ping_host` reads the TTL instead of trusting `returncode == 0` — Windows `ping.exe` exits 0 on a Destination Unreachable, which was inventing gateways and producing "inter-VLAN routing detected" findings about devices that do not exist. No networking; canned outputs only. |
| `tests/cidr.test.mjs` (9) | Which range an address belongs to. `IntrusionPage` decided this by comparing the first three octets as text, which is right for a /24 and wrong for everything else **in both directions**: a /16 drops every host outside one arbitrary third octet, and a /25 accepts the half of the range that belongs to the other segment — two segments merged into one. It had not been noticed because the sweep's own subnet list is almost always /24, and the segmentation map, which now counts hosts per range, is not. Pinned: each of those two failures by name; a /8; a /0, where a mask computed by shifting is wrong because `1 << 32` is 1 in JavaScript and not 0; a bare address read as a range of one; host bits in the given range ignored, so a segment is not dropped over how it was spelled; malformed input returning false rather than a coincidence, since `Number('')` is 0 and `Number('1e2')` is 100; and the two prefixes where the usable-address formula gives a negative answer, /31 and /32. Restoring the octet comparison turns five of them red. |
| `tests/basemap.test.mjs` (18) | The MapLibre style for the offline basemap, whose single most important property is a negative one: **no host appears anywhere in it.** A style is a JSON document full of URLs — tiles, glyphs, sprites — and one of them left pointing at a CDN produces a map that is perfect on a desk and missing its labels, or missing entirely, in the field, with nothing in the application saying so. That check runs over the serialised document rather than over the fields this project knows about, because the layers come from `protomaps-themes-base` and a future version of it could introduce a URL somewhere nothing here enumerates. Also covered: tiles come from the `pmtiles://` protocol rather than a TileJSON URL nobody is there to serve; the source `maxzoom` is the archive's own rather than a guess, since a style claiming more detail than the extract holds goes blank on zoom-in; every glyph block the style can request is committed and large enough to be one; and no layer depends on a sprite, which is not shipped. Six of the fourteen cover `describeBounds`, which exists because the Settings card printed the archive's coverage as `11.22, 43.75, 11.29, 43.79` — four bare floats in the order PMTiles stores them, with nothing saying which was which. The question that figure answers is "does this cover where I am working", and displayed that way it could not be read at all. Pinned: hemispheres rather than minus signs, since a careless formatter prints "-0.13°E"; an extent in kilometres labelled "about", because it is the equirectangular approximation and not a measurement; longitude scaled by the cosine of the latitude, without which a small northern extract reads as continental; a zero-area box having no extent rather than "0 × 0 km"; and NaN saying "not reported" rather than rendering as a reading. The font list is read from disk and from the theme rather than written here — a hand-written one was wrong on its first attempt, naming a stack the theme does not ask for and missing one it does, which is how `fetch-basemap-glyphs.mjs` came to derive its list from the theme as well. Whether the archive covers the surveys: an archive of Florence on a machine that surveys Bangkok is OUT OF AREA, some of them PARTIAL, all of them READY, and with no survey on record nothing is claimed. |
| `tests/kmz.test.mjs` (12) | The zip writer behind the KMZ export, which exists so a document handed to a client carries its own pin artwork instead of fetching it from Google at the moment the client opens it. Written here rather than taken as a dependency, which moves the risk somewhere specific — so the assertions hand the bytes to **Python's `zipfile`**, a separate implementation that verifies every CRC on read. A writer this project's own code can parse proves nothing, because the bug and the check would share an assumption. Covered: a valid single entry; a deflated document beside a stored image, since method 0 and method 8 are different code paths in every unzip; incompressible input stored rather than grown; non-ASCII surviving the round trip, because an SSID routinely is not ASCII and the length field is in bytes rather than characters; `kmz()` putting the document first, which some readers depend on; byte-identical output from identical input, because the export harness compares against a committed baseline and a clock-derived timestamp would make every run differ; and a refusal to write an empty archive, which would open as a document showing nothing rather than as a failure. The eighth was added after the others failed to catch something: corrupting the local header's size left all seven green, because every ordinary unzip reads the central directory instead. It compares the two copies, and now that corruption turns it red. |
| `tests/riskEngine.test.mjs` (113) | The one rule set that decides every severity in every report, which had no coverage at all until now. Band boundaries and clamping; that WPA1 is HIGH rather than the LOW/vulnerable contradiction that motivated the single rule set; that an acceptable configuration (WPA2, WPA3) and an unread one both raise *nothing*, so no label is manufactured from absence; that severity and confidence stay separate axes; that a fingerprint is stable across runs and independent of score and BSSID case, so a retest matches instead of re-reporting; and that `describeMethodology()` publishes the same numbers the assessor actually applies, for every encryption mode, WPS state, rogue verdict, exposed service and CVE severity — so the methodology printed in a document cannot drift from the code that produced the labels. Both behaviours that were once recorded here as "asserted but not endorsed" have since been resolved: `summarise([])` now reports `worst: null`, because "we assessed this and the worst thing present was informational" and "there was nothing to rank" are different statements; and the rogue ladder's use of severity to carry uncertainty is now documented in the module as the one deliberate exception to its own contract. The deep-inspection adapters are covered too: that an SMB check which could not answer produces no finding *and* no clean result, that each responding path from a directory enumeration gets its own fingerprint under one host subject, and that `hostOfUrl` derives that subject one way only — two call sites disagreeing would make a retest report every path as simultaneously fixed and new.; and that the TLS adapter reads the engine's structured fields rather than its finding text, so a reworded sentence cannot silently stop raising a finding, that a null `expired`, `self_signed` or `hsts.enabled` raises nothing at all, and that several deprecated versions on one port are one finding rather than three. |
| `tests/csv.test.mjs` (19) | CSV cells, against both hazards at once. RFC 4180 quoting (an SSID containing `"` used to shift every following column), and spreadsheet formula injection: an SSID is chosen by whoever owns the access point, so `=HYPERLINK(...)` in a network name would execute when management opens the export. The hard case is that the same file legitimately carries negative numbers — RSSI, latitude, longitude — so the tests pin that `-72` stays numeric while `-2+3` and `-2+3+cmd\|'/c calc'!A1` are neutralised. |
| `tests/database.test.mjs` (88) | The database modules, against real SQLite with the project's own migrations applied — because a mock proves only that a function is called. Includes the v2.0 schema (020 drops the secret-bearing tables), and that a host and its ports are written in one transaction or not at all. A mission left ACTIVE is closed at its last observation, not at "now", and its coverage says it was interrupted. A survey's centre is the mean of its track, and simulated or trackless missions do not count as places the rig surveys. |
| `test_ssl_check.py` (35) | The TLS inspector's claims, all four of which could be made about a host it never reached. `check_hsts` returned "not enabled" for a refused connection, a timeout or a nonexistent host, and the scan turned that into a MEDIUM remediation task — a job invented from a failed measurement. Deprecated-TLS probing used `except OSError: pass  # Good — server refused`, which covers connection refused, timeout, reset and unreachable, so a host that was down was credited with refusing TLS 1.0 and 1.1; on a modern OpenSSL the *client* usually cannot offer those protocols at all, giving the same false pass on most installs. SHA-1 was detected by searching the whole DER for eleven OID bytes, which can sit in a modulus or an extension and say nothing about the signature algorithm — the same shape as reading a PMKID off the tail of an information element — while missing SHA-1 with ECDSA or DSA entirely; the field is now read from `Certificate.signatureAlgorithm` by walking the structure. And `expired`/`self_signed` defaulted to `False`, so an unreachable host looked like one with a valid CA-issued certificate. Certificates are built byte by byte in the test; no networking. |
| `test_traceroute.py` (27) | Traceroute parsing and path analysis, now that both reach the report. A trace that never ran still emitted `traceroute_completed` — after the error event, with no hops and an analysis reading "Target was not reached" — and because the frontend's completion handler set DONE it won, so `tracert` missing from PATH looked exactly like a firewalled host. "Target is N hops away" counted *answering* hops, placing the target closer than it is whenever a router in the middle is filtered. `is_target` compared a dotted quad to the caller's argument verbatim, so every trace to a hostname reported the target unreachable. And "<1 ms" was recorded as `0.5` — while the RTT pattern also matched the `1 ms` inside it, yielding a confident average of 1.0. Both are figures no measurement produced. |
| `test_result_targets.py` (8) | That a result event names the host it is about. `smb_enum_completed` carried no `target`, so the listener that persists SMB findings returned early on every event — dead code from the day it was written — while the report page labelled the result with whichever host was selected at the time. Enumerate one machine, click another, export: the document reports SMBv1 on the wrong one. The web exposure check that replaced the directory scanner names its target and port the same way (held in `test_web_exposure.py`). |
| `test_capability_and_paths.py` (26) | The capability probe: monitor mode is never reported as supported, nothing reports itself ready as a constant, and the raw-socket test answers about the adapter the capture will actually use. And a feature whose precondition cannot be verified is listed as unconfirmed, never summed into "all available". An unplugged adapter is reported as not connected, by name, rather than as scapy's "Interface not found". And monitor mode is what the adapter's driver reports through WlanHelper: managed-only blocks the WPS scan with the reason, a listed monitor mode makes it ready, and a driver that cannot be asked leaves it unconfirmed. |
| `test_handler_routing.py` (6) | Written against the single 1,385-line `engine/ipc/handler.py` before its commands were split into mixins by subject, and passed there first. Every one of the 34 commands still reaches the method it always did and nothing else; an unknown command is answered, not dropped; a handler that raises is reported and the loop survives; every `_handle_` method is routed to; and every method and class attribute is still on `IPCHandler`, with the static helpers callable on the class. |
| `test_handler.py` (60) | The IPC boundary — the only door into the engine, and when these tests were written the largest untested file in the project, at 1,300 lines. It grew to 1,726, and is now split by subject into mixins beside it (`engine/ipc/network.py`, `lan_audit.py`, `hardware.py`, `survey.py`, `gps_track.py`); these tests reach them through `IPCHandler` as before. `_bounded_int` existed for exactly this reason (its docstring names `max_hops` of 10,000: an eight-hour blocking subprocess nothing can interrupt), and then ten more numeric parameters were found still going straight through. The worst was `count` on `start_strike` — frames per deauthentication burst, unbounded, on the most disruptive capability the tool has; ten million at the module's 0.05 s interval is a flood that only killing the process ends. Also `threads` (one OS thread each), `grid_resolution` (O(n²): 10,000 would have been a hundred million cells), a PMKID `timeout` that holds the adapter indefinitely, and `scan_interval`, which goes into `time.sleep()` — where a negative value raises on the scan thread and `inf` is a loop that never ticks again, both of which survive `float()`. Two *required* ports were passed through as whatever arrived, and `dirbuster` interpolates its port into the URL it requests, so `80/..%2fadmin` was a caller-chosen request path; those are validated and refused rather than clamped, because clamping a target silently attacks a different one. Plus: a handler that raises does not end the command loop; the hashcat export refuses a non-`.hc22000` path and refuses to overwrite; `verify_evidence` refuses a traversal and a sibling directory sharing a prefix (the check was a `startswith`); GPS validation rejects an impossible jump without letting the rejected fix become the new reference; and concurrent emission from twelve threads never splices two JSON records, which is the silent, non-deterministic defect that makes a discovered host simply never appear. No adapter, socket or subprocess is touched. Joining a network is refused during a sweep or a capture, an Enterprise network before anything runs, and an unexpected failure reports its type, never its message. A benchmark of an unplugged adapter is refused rather than run on another adapter and filed under the first one's name, and the hardware test says when it is testing a different adapter. |
| `test_adapter_and_path_claims.py` (24) | Claims that joined two separately measured facts. `netsh wlan show interfaces` prints one block per wireless adapter and was parsed into one flat dict, with "Name" treated as just another field -- while a disconnected block carries State and *no* SSID or AP BSSID lines. So a disconnected adapter arriving after the connected one set `connected: false` while ssid, bssid, band, channel, auth and cipher persisted from the connected one, and `net_context.describe()` then emitted "Not associated with any access point" beside a populated BSSID. Both orderings are asserted, because a fix that works only when the connected block comes first is an accident. `default_route()` took the first textually matching row and never read the Metric column, though its docstring claims the routing table says which route traffic takes -- and it had no section awareness, so with no active default route it fell through to a **Persistent Routes** row (metric "Default") and published a configured gateway as the live one; this machine has exactly that stale row. `describe()` combined the Wi-Fi BSSID with the default-route gateway with no check they share an adapter, asserting the rig reaches an Ethernet or VPN gateway "through" a Wi-Fi BSSID. The AKM test reads `pywifi.const` itself: it stops at `AKM_TYPE_UNKNOWN = 5`, so SAE (6) and OWE (8) never matched and the only literal that ever did was the UNKNOWN sentinel -- published as WPA3, not vulnerable. And MITM IP forwarding is refcounted, because `Set-NetIPInterface -Forwarding Disabled` is machine-wide and tearing down one session blackholed the other victim's traffic while that session kept poisoning. |
| `test_build_stamp.py` (14) | That the engine can say which build it is — the gap that cost a real debugging session. A `UnicodeDecodeError: 'charmap' codec can't decode byte 0x90` was arriving from the field every half-minute. Every `subprocess` call in the source already passed `encoding="utf-8"`; the traceback had no engine frames in it at all, because the failure is inside `communicate()`'s own reader thread; and grep across the engine found nothing wrong. The code was correct — the compiled sidecar was two days old and predated the fix, and the engine reported a hardcoded `"0.1.0"` that has never changed, so nothing anywhere said so. These hold that a frozen build reports the time it was *built* rather than the time it was run (a filesystem scan would describe whatever source tree it is sitting next to, and on an installed copy there is none), that a build older than the stamp says `unknown` rather than inventing a plausible time, that a revision is never guessed, and that describing the build cannot raise — it runs before `ready`, so an exception there means the app never connects at all. |
| `test_smb2_wire_format.py` (49) | The SMB2 packets this engine puts on the wire, against MS-SMB2 and MS-NLMP field by field. Three of the four exchanges in `smb_enum.py` could not work and none of the faults was visible by reading the code. `_enumerate_shares` packed the SESSION_SETUP fixed body as `<HBBIHH` -- 12 bytes where the structure is 24, with `Channel` as an `H` so `SecurityBufferOffset` landed inside it -- then discarded the response carrying the `SessionId` and sent TREE_CONNECT with `PathOffset = 0` instead of 72, so `nt_status` could never be 0 or 0xC0000022 and `shares: []` went out as a clean result for every host swept. `_check_smb_signing` and `_get_ntlm_info` shared a hand-assembled NEGOTIATE whose NetBIOS header declared 104 bytes over a 96-byte payload with a 32-byte body where 36 plus two per dialect is required, so the server waited for eight bytes that never came: `signing_required` -- one of the two inputs the SMB relay finding depends on -- was None for every host, always, and `computer_name`, `domain_name` and `os_version` were "Unknown". Asserted here: that every NetBIOS length matches its payload, that each body is the size the structure defines, that `SecurityBufferOffset` and `PathOffset` actually address the data they claim to, and that the NTLMSSP messages are well-formed anonymous ones -- including the Version block, which no reading of MS-NLMP would have required and which a live server turns out to insist on: without it the answer is STATUS_INVALID_PARAMETER rather than a verdict. The three outcomes of a share probe are driven from a scripted server: a refused anonymous session is `[]` with a reason (a result -- this host exposes nothing without credentials), an established session reports what it reached, and anything else is None. The live server used while this was written refuses anonymous sessions, which is the Windows default, so the refusal path is verified end to end and the enumeration path is verified structurally only -- stated here because the difference matters. The SMBv1 probe is here too, and it was the third copy of the same framing defect: its NetBIOS header declared 45 bytes over a 47-byte payload, so the server waited for two that never came and reset -- every call landed in the exception handler and `smbv1_enabled` was None for every host, which also meant the EternalBlue finding, whose condition is `smbv1_enabled == True`, could never fire. Even with the frame right, the response parse read offsets 36:38 of the framed packet -- `WordCount` and the low byte of `DialectIndex` -- so the number compared against 0xFFFF was not the dialect index. Both are asserted. The verdict is three-state now, and the test that matters most is the guard that makes `false` safe to report: a reset only reads as a refusal when the same host answered an **SMB2** negotiate, because without that a firewall, a dropped route and a hardened server are indistinguishable -- which is the clean-posture claim the old code's comment was right to refuse. Verified live for the refusal (this machine answers SMB2 and resets SMBv1); the ENABLED path is driven from planted bytes, because turning SMBv1 on to test it is not a reasonable thing to do to a machine. |
| `test_ssid_encoding.py` (11) | That a non-ASCII network name survives the scanner. A Thai network called `ฟุฟุฟ` reached the report as `à¸Ÿà¸¸à¸Ÿà¸¸à¸Ÿ`. An 802.11 SSID is 32 raw octets with no declared encoding and is UTF-8 in practice, but pywifi builds the string a byte at a time with `"%c" % ucSSID[j]` — `chr(n)`, which is Latin-1 — so the three octets of `ฟ` arrive as three separate characters and **every** non-ASCII SSID is mangled: Thai, Chinese, Japanese, Cyrillic, any accented Latin name. Not cosmetic: the SSID is how the report names the network, it is what the CSV and audit trail record, and a scope can authorise an access point **by SSID** — so an allowlist entry typed in Thai never matches the access point it was written for, and the gate refuses authorised work. These pin the recovery across nine scripts, and equally what it must *not* do: an SSID whose octets are not UTF-8 is left as pywifi produced it rather than guessed at from another codepage, a truncated multi-byte character (32 octets is the limit, so the radio itself can cut one in half) never throws, and a second pass over an already-repaired name changes nothing. The last test is the one that matters most: it shows a Thai scope entry failing to match the mangled name and matching the repaired one. |
| `tests/archive.test.mjs` (85) | The archive-reading layer, written **before** anything else was moved out of the Reports page. Mostly null and empty cases, because nearly every function here encodes a distinction this project has already shipped a defect against: a NULL mirror coordinate read as `0, 0` drew 189 access points into the Gulf of Guinea; a `wps_enabled` column default read as an observation printed a beacon parse that never ran; a missing error radius printed as `+/- 0 m`, a perfect fix. Each was a one-character coercion that reached a document. Also that an SSID cannot close a KML tag, that a localization confidence of `1` is the *worst* case rather than 100%, that a credential the sweep itself demonstrated is not dropped because it was not also in the vault snapshot, and that the survey figure draws each archive's GPS track on its own, broken at the coverage code's 30 s dropout rule, so two stationary surveys 3 km apart are not printed as a 3 km drive. |
| `tests/gpsAccepted.test.mjs` (11) | That standing still is not travelling. A consumer receiver scatters a few metres while parked; the track already refused to record that as travel, and `docs/TROUBLESHOOTING.md` said the vehicle marker had been fixed in v1.0.0 along with it. It had not. `setGpsFix` wrote the raw pair into the store on every fix and the marker was drawn straight from it, so parked the car crawled around the map, span on the spot -- course over ground at zero speed is the direction of the receiver's own noise -- and with auto-follow on dragged the whole map with it. Three symptoms, one cause, and a documented fix that covered the track and nothing else, which is worse than no note because it closes the question. The gate now lives in the store and the tests pin the **split**: everything that draws a position reads the accepted fix, everything that reports on the fix reads the raw one. Collapsing it either way is an easy and invisible change -- all raw and the drift returns, all accepted and the satellite readout starts describing a fix the receiver is no longer reporting. One archived survey held 280 fixes spanning 9.9 m end to end, which is the fixture. The last test is the trap in gating against the last *accepted* position rather than the last raw one: six 1 m steps in the same direction are a real walk and must be let through, where gating against the previous fix would reject every step of it for ever. Five more were added after the drift came back. The floor was a flat `GPS_STEP_M = 5` while the engine accepts any fix up to **HDOP 5.0** (`_validate_gps`), and at HDOP 5 the horizontal error is about `5 x 5 = 25 m` at one sigma — two numbers that had never been put side by side, so a parked receiver on a mediocre fix produced jumps several times the floor and every one was accepted as travel. `gpsStepFloorM` derives the floor from the fix's own HDOP, which leaves a good fix (HDOP near 1) behaving exactly as before. Pinned: the floor is monotone in HDOP and never drops below the constant; an unreported quality falls back to that constant rather than to no gate at all, because `engine/gps/reader.py` writes `hdop` only in the GGA branch and an absence must not become a licence; 12 m of scatter at HDOP 4 does not move the marker, while **the same 12 m at HDOP 1 does** — the floor must not simply be raised, or the tool stops following a vehicle that is really moving; and the floor comes from the fix in hand, so a receiver that recovers from a bad patch starts tracking again immediately. Reverting to the flat floor turns three of them red. |
| `tests/exports.test.mjs` (15) | The CSV, the KML and the GeoJSON — what a client receives alongside the PDF, and until now the only one with any coverage was the zip container the KML travels inside (`kmz.test.mjs` packs the literal `<kml>hello</kml>`). Nothing had asserted a placemark, a coordinate, an escape, or which access points were in the file. **The first thing it found is why it was worth writing:** each export decided separately whether an access point had a position and they did not agree — KML filtered on `coordinatePair`, GeoJSON on `typeof === 'number' && Number.isFinite` and the CSV not at all, so a row with a NULL latitude read as 0 was dropped from one document and placed in the Gulf of Guinea by the other two. One archive, three documents, three different sets of located transmitters. Pinned: `0, 0` is an absence in all three while a single zero component stays a real place; an out-of-range pair is not a position; an archive with nothing placed produces **null** rather than an empty document, because an empty map reads as "nothing was there"; an SSID carrying `]]></name><Placemark>` cannot inject a second placemark; coordinates are longitude-first in both geospatial formats, which is the one ordering mistake that yields a plausible map in the wrong hemisphere; an ambiguous access point is two `<Point>`s joined by one `<LineString>` while a mirror *flag* with no stored coordinates is one point and no line; and the CSV neither shifts columns on a quoted SSID nor hands a spreadsheet `=cmd|...` as a program. Restoring the old GeoJSON filter turns two of them red. |
| `tests/apRisk.test.mjs` (6) | One question with one answer: is this access point the one to look at first? A red dot on a map answers it, and there were two answers. The report map derived it from the rule set — `assessAccessPoint` then `worstOf`, HIGH or above — under a comment reading "so a marker's colour and its row's severity cannot disagree". The live map asked `is_vulnerable || encryption === 'OPEN'`, which is a different question, and the gap is not a corner case: it is every access point the rule set judges on evidence the engine never set a boolean for. A WEP network was **green on the screen the operator surveys from and red in the document made from the same data**, and MAP FILTER → RISK kept different sets on the two maps. The tests are built from rows where the two definitions *disagree*, because a fixture of rows where they agree would have passed throughout; one of them asserts the identity directly, so a future shortcut fails rather than quietly reintroducing a parallel threshold. |
| `tests/liveMap.test.mjs` (26) | The uncertainty the tactical map was not drawing. Every access point on it was a 5 or 7 pixel dot, and a dot is an assertion: `location_error_m`, `geometry_ambiguous` and `location_mirror_lat`/`lon` reached `MapView` on every feature and were never read, while the PDF, CSV and KML made from the same mission all printed them. A transmitter known to +/- 90 m that could equally well be across the street looked exactly like one pinned to five metres -- on the screen the operator uses to decide where to drive next. Mostly tests about absences, because that is where this goes wrong: a radius too wide to draw (`RING_LIMIT_M`, shared with the report figure so the two omit the same radii), a position with no radius at all, and an access point flagged ambiguous whose second candidate was never stored are three different states, and all three render as a clean dot unless something counts them and says so. Pinned: the ring is closed, centred on its own dot and scaled by the cosine of the latitude; the limit is inclusive and what falls outside it is counted into the caveat line rather than dropped; a mirror candidate is joined to its access point by a line, because an unlabelled ring 90 m away reads as another radio on the next street when it is the same one; `geometry_ambiguous` and the stored coordinates are ORed, since a row can carry either without the other; a mirror at exactly `0, 0` is an absent column rather than the Atlantic; and nothing outstanding renders **no** caveat rather than a reassuring "0 omitted", which is a line an operator stops seeing. Three more cover who the absence belongs to. TRACK POSITION publishes no radius for anything — `estimateTrackPosition` returns `errorRadiusM: null` by construction, and `assessGeometry` still calls a straight route ambiguous while that estimator has no second candidate to offer — so on a straight survey using it *every* access point lands in both counts, and "47 with no stated radius" described the method the operator chose rather than damage to the data. The caveat now names the estimator when one accounts for all of it, says nothing of the kind when the set is mixed, and refuses to name `locationMethodLabel(null)` = "not recorded" as the explanation, which would have offered a missing field as the reason for itself. And the ledger that sends the map only what changed: nothing when nothing did, the one radio that moved, a full replacement past half or for a recreated source. SPREAD lays every unlocated radio on pixel rings from the top, with no two dots overlapping at any count. |
| `tests/assemble.test.mjs` (25) | Every figure a manager reads. That one access point surveyed twice is one access point and one finding - this was a plain `flatMap`, so two archives of one estate doubled the headline risk figure, the CRITICAL+HIGH count, and the findings table, which printed the identical row twice. That the better-informed rogue verdict wins by *score* rather than by recency, since a later scan that happened to see fewer peers is less informed. That a mixed export is flagged mixed. That an unreachable engine leaves the method appendix empty rather than guessed. Runs against real SQLite with the project's migrations. |
| `tests/severityStyle.test.mjs` (15) | One colour per severity, for screen and for print. The headline assertion is that **no two levels share a colour** - HIGH used to be CRITICAL's red at a lower opacity in the archive tables, collapsing two levels the document spends a page explaining. Also that an unrecognised level falls back to INFO and never to a warning colour; that CRITICAL prints *darker* than HIGH, the opposite of the screen palette and deliberate for paper; that a security mode's badge asks the rule set rather than a second table; and that an unreported mode is grey, never green. The last test reads this module's own source and asserts every class appears there **verbatim** - Tailwind finds classes by scanning for complete strings, and a class built at run time renders with no colour at all. That shipped once, for MEDIUM, while `tsc`, the unit tests and the CSP smoke test all passed. |
| `tests/signalStyle.test.mjs` (9) | One set of RSSI bands. Five surfaces banded it independently and no two agreed; the two that mattered were offset by a whole band, so an access point at -65 dBm was "fair" in the live feed and "good" in the archive built from that same reading. Two invariants matter more than the thresholds: a reading that does not exist is **not** the bottom of the scale (the display-side counterpart of the `rssi ?? -90` write bug), and **reception is not risk** - a test asserts this module can never reference the risk palette, because a weak access point is not a safer one, it is one that was further from the car. |
| `tests/keyManagement.test.mjs` (5) | Personal or Enterprise, which the rule set does not score and an organisation's audit is often about: one shared passphrase against per-user logins. That the WLAN API's and netsh's strings read the same way, that an unread value is `not read` and never guessed, that open and WEP are known from the encryption alone, and the report's count of protected networks. |
| `tests/routeAdvice.test.mjs` (5) | The survey map's live read on the route: stationary, a straight line, or shaped, judged on the last minute of fixes so an old corner does not excuse a straight road now, and how many positions so far could be on either side of it. Silence when every position is resolved: a banner that is always there is one nobody reads. |
| `tests/dbOpen.test.mjs` (3) | That the database is opened once and nobody gets it half-open. `getDb` stored the handle as soon as `Database.load` resolved, before the WAL switch, the post-migration VACUUM and `closeInterruptedMissions` had run, so a caller in that window could create a mission the close then ended as INTERRUPTED, and callers that arrived before the load each loaded it again. Against a stub that records the order of the calls, since the module has to start unopened: a caller arriving mid-open writes after the close, concurrent callers share one load, and a failed open is retried rather than cached. Fails on the old `getDb`. |
| `tests/time.test.mjs` (6) | That a database timestamp is read as the UTC it is. SQLite's `datetime('now')` writes UTC with no zone, and `new Date()` reads that form as local time, so every such stamp on screen and in the exports was shifted by the machine's offset — seven hours in Bangkok. Also that printed dates are Gregorian and 24-hour whatever the locale: `toLocaleString()` on a Thai-locale Windows printed the Buddhist year on a report's cover and the Gregorian one in its appendix. The assertions compare instants, so they hold in any zone. |
| `tests/engineRouter.test.mjs` (22) | The engine's contract with the application, driven end to end: the real `ipc.ts`, a stub child process, a line of JSON on its stdout, the real handlers, real stores, real SQLite. This is the boundary where a field renamed on one side and not the other stops being stored silently - `cipher` and `auth_type` were declared in the schema, the types and the table and never once populated; `radio_type` reached the live feed with no column - so the previously-lost fields are asserted by name. Also that the sonar pings once per *new* access point, that a measured `connected_stations: 0` survives, that malformed engine output does not take the router down, that a saved-profile answer is kept per SSID with anything unclear left unknown, and that the returned cleanup detaches every handler. The router's 44 subscriptions are listed by name and counted on `engineIPC`'s own listener table — each answered once, all taken away by the cleanup — a test written and passed against the single `registerEngineHandlers` before it was split into one registrar per subject under `src/lib/engineEvents/`. |
| `tests/missionStore.test.mjs` (21) | What happens when the engine reports an access point twice. The merge mirrors the `access_points` table's own `ON CONFLICT` clause, so each test names the SQL behaviour it holds the store to - the point is not that either is right alone, it is that they cannot disagree. The original defect: both callers re-applied ten fields and dropped everything else on the incoming record, including all three rogue fields, while the engine scores rogues across the whole session cache and therefore *upgrades* a verdict on a later cycle. An access point first seen CLEAR stayed CLEAR forever - and SQLite held the correct verdict, so the database was right and the exported report was wrong. |
| `tests/stores.test.mjs` (28) | The four stores that had none. That a duplicate archive id **rejects** rather than being swallowed (it used to fail the INSERT and still show a success toast); that a failed *read* leaves the previous list alone, because an empty archive index reads as "no survey was ever done" and that is a different claim from "the database could not be read"; that a passive session stays bounded over hours; that an update for a deauth target which never started does not invent a strike record, in the one store whose contents are an admission; and that the dashboard cannot hide the map *and* the feed at once. A reload no longer empties the LAN audit: a finished sweep comes back finished, one running at the reload comes back marked cut short, and a check still running is not kept. |
| `tests/cspReporter.test.mjs` (13) | What makes a blocked request say so - and what `npm run test:csp` asks through `window.__lockonCspViolations()`, so if its dedup or cap dropped the wrong thing the smoke test would report a clean run over a broken policy. That one bad origin logs once however many tiles it blocks, while **every** violation is still recorded; that `eval` and inline sources do not break the dedup; and that the record is handed out as a copy, so a reader cannot edit the evidence. |
| `test_service_banners.py` (11) | The versions the sweep reads from services that do not greet with one. MySQL's handshake, Redis's `INFO server` and Elasticsearch's root document each yield a version the CVE matcher can use, as does an Exim or Sendmail greeting; a refusal or a password prompt yields none; and MariaDB's `5.5.5-` replication prefix is not mistaken for MySQL 5.5.5. Fake servers on the loopback, reached through the same `scan_port` a sweep uses. |
| `test_os_inferred_cves.py` (18) | The advisories that cannot be matched from a banner. SMB and RDP publish no patch level, so EternalBlue and BlueKeep can only be inferred from the Windows version the host's SMB service reports in its NTLM challenge, plus an open port - a weaker claim than a version match, and one a fully patched host looks identical under. This knowledge used to live in the frontend, where it could never reach the report at all. These hold it narrow: an undetermined OS is never a match (guessing would put a CRITICAL against every host whose SMB service did not answer), only Windows 7 / Server 2008 R2 and older match, DEEP mode asks port 445 for the challenge and passes it through, a UDP port is not inferred against, a real banner match is never duplicated by an inference, and every hit carries `inferred: true` with a basis the reader can judge. |
| `test_gps_fix_quality.py` (13) | That a fix the receiver does not stand behind is not treated as a position. `update()` accepted any sentence whose latitude was not exactly 0.0, and both sentence types carry their own verdict that was never read: GGA's `gps_qual` is 0 when there is no fix, and RMC's `status` is 'V' for void. Both still carry a latitude - the last one believed, or a partial solution - so a cold start was plotted as a real position and the vehicle sat somewhere it had never been. The tests that matter most are the two that plant a good fix and then a bad one: before this, a receiver losing lock mid-survey overwrote its last good position on every sentence, which is how a parked rig acquired both a moving track and a heading. Driven with planted serial lines, so no GPS hardware is needed. |
| `test_gps_staleness.py` (11) | That a fix which stopped arriving stops being reported. A receiver that loses lock keeps its last position in memory, and a survey that carries on attributing new sightings to it is drawing access points at a place the car has left. Age is measured from the fix's own timestamp, not from when the UI happened to read it. |
| `test_query_plans.py` (10) | That the indexes migration 016 adds are the ones the planner actually chooses. An index nothing selects is dead weight that still costs a write on every insert, and these run `EXPLAIN QUERY PLAN` against the real schema for the queries the archive and the report use - so a future index, or a future query, has to justify itself against the planner rather than against an assumption. |
| `tests/numbers.test.mjs` (16) | That an absent numeric column never becomes a zero. `Number(null)` is `0` and `0` is finite, so the report's old helper turned a NULL `location_mirror_lat`/`lon` into the coordinate 0, 0 and drew a dashed line from Thailand to the Gulf of Guinea for 189 of 196 access points, labelled as the second equally good position. The first test asserts the premise, so it cannot rot.  Five of the sixteen cover the hemisphere formatter, which exists because the top bar printed `${latitude.toFixed(4)}°N ${longitude.toFixed(4)}°E` with the letters written in — so a fix south of the equator or west of Greenwich read as "-13.7563°N", a minus sign and a hemisphere letter contradicting each other, in the readout an operator checks most often. The offline-basemap card had been fixed for exactly this and the fix did not reach the live readout, because each surface had its own formatter; there is now one, and `describeBounds` uses it too. Pinned: no `-` survives in any output on either axis; 0° is `0.0000°N` and `0.0000°E` rather than an absence or a `-0`; a value that is not a reading returns **null** so the caller decides what absence looks like instead of being handed "NaN°N"; out-of-range is rejected per axis, since 91 is a longitude and not a latitude; and `formatFix` defers to `coordinatePair` so the readout and the map cannot disagree about which pairs are positions. |

The scope, evil-twin and localization tests matter most. The first is the
difference between a tool that stays inside its authorization and one that does
not. The second is the difference between a report that is believed and one that
makes a false accusation. The third exists because reading the estimator code
did not reveal that the weighted centroid could never leave the road or that GPR
was 225 m out — only measuring against a known answer did. Run all of them
before shipping a build.
