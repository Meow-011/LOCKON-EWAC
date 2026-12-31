# Installing and building LOCKON EWAC

> **[← Back to the README](../README.md)** ·
> [Features](FEATURES.md) · [Install](INSTALL.md) · [Architecture](ARCHITECTURE.md) · [Testing](TESTING.md) · [Troubleshooting](TROUBLESHOOTING.md) ·
> [Engineering log](ENGINEERING_LOG.md) · [Playbook](PLAYBOOK.md) · [AP location methods](AP_LOCATION_METHODS.md) · [GPS & survey](GPS_AND_SURVEY.md)

Everything needed to get from a clone to a running build, and the hardware
that decides what the tool can actually do on your machine.

## Installing a released build

If you just want to run it, this is the whole procedure: download
`lockon-ewac-setup.exe` from **[the Releases page](https://github.com/Meow-011/LOCKON-EWAC/releases/latest)** and
run it. Nothing else is required on the machine — no Python, no Node, no runtime,
no account.

### Before you run it

- **64-bit Windows 10 or 11.** The installer refuses anything older rather than
  letting you find out from a blank window: WebView2 is a hard requirement and
  nothing here is tested below Windows 10.
- **It installs for all users by default, which asks for administrator rights.**
  Setup opens by asking **Install for all users** (the default: `%ProgramFiles%`,
  a UAC prompt) or **Install for me only** (`%LOCALAPPDATA%\Programs`, no
  elevation). The application itself runs as a normal user either way, and no
  feature of v2 needs administrator rights.
- **Do not run a per-user install elevated.** Its folder is writable by your
  account without elevation, so anything running as you could put a program
  beside the engine, and an elevated app would then run it with administrator
  rights. Under `%ProgramFiles%`, the all-users default, only an administrator
  can change those files.
- **SmartScreen will warn you.** The installer is not signed, so you will
  need **More info → Run anyway**. See [the note below](#known-gap-the-installer-is-not-signed);
  the fix is a certificate, not something an installer should talk you past.
- **Uninstalling keeps your surveys** and asks before removing them. See
  [What an uninstall keeps](#what-an-uninstall-keeps).
- **Before you uninstall or reinstall, press BACK UP NOW** in Settings → Local
  Data. It saves a copy of the database in your Downloads folder, which the
  uninstaller never touches.
- **An update copies the database first.** When a new version is about to
  change the database, it saves a copy in Downloads before it starts, named
  `LOCKON-EWAC-backup-` plus the date, the time and `-before-v` plus the new
  version. No window appears until the copy is finished. That takes about as
  long as BACK UP NOW: a few seconds on a solid-state disk, but for a large
  database on a slow disk it can take minutes, so give it time. A copy cut short
  leaves a file ending in `.partial`, often with one ending in
  `.partial-journal`, and the next start deletes them before it copies again.
  The first and the newest such copy made by each of the last three versions
  are kept, with up to two more of each that hold work those do not. If the update fails, the copy from before it is kept too, whether
  you start the same version again or a newer one that fixes it, and so are a
  few made since, which the app reads to tell which copy that is. If the
  copy cannot be made, the update goes ahead, a warning says why when the window
  opens, and Settings → Local Data says so too.
- **After an update, press UPDATE NOW once** in Settings → Local Data → CVE
  intelligence, with a connection, if that row says **UPDATE NEEDED**. CVE data
  downloaded by a version before v2.1.0 matches each range only in the version
  line it starts in, so findings miss affected releases on later lines: no
  CVE-2024-6387 for OpenSSH 8.7 to 9.7p1, for example. The app also says so in
  a message when it starts.

### Check what you downloaded

The installer carries a Wi-Fi scanner, a LAN scanner and a packet capture path.
Nobody should run one of those from a file they have not identified,
and this one is **not code-signed** (see [the note below](#known-gap-the-installer-is-not-signed)),
so a signature cannot do the identifying for you. The digest can:

```powershell
Get-FileHash .\lockon-ewac-setup.exe -Algorithm SHA256
```

| Release | Size | SHA-256 |
|---|---|---|
| v2.1.5 | 49,372,976 bytes (47.1 MiB) | `44b0a7909f8447b304b22e5db107a0cfc356f5c6e2cc60de83c748b7bc16aef8` |
| v2.1.4 | 49,300,419 bytes (47.0 MiB) | `41d75bcdff53762f92751b8401309ecfd57ba3642cceaeb15fff864b6aa7456f` |
| v2.1.3 | 49,307,679 bytes (47.0 MiB) | `f856bc9dd7a9ac692fa30beec1f2dacb24bf64354152546177fe772a8145940d` |
| v2.1.2 | 49,281,062 bytes (47.0 MiB) | `d64fd098d54864e09cd05f871b3ced8f01a04341c786bf008586dbb16d9c5ca2` |
| v2.1.1 | 49,281,328 bytes (47.0 MiB) | `7b9cf911080d2b5061e7632cf5e7d68ec33f73df0dc039596fc8b0c73833c5ad` |
| v2.1.0 | 49,250,024 bytes (47.0 MiB) | `e3cc6a033a7254260df5c8b47eb5a90b45da3836c4fd55aaea74ac0623136ac3` |
| v2.0.18 | 49,214,274 bytes (46.9 MiB) | `a7502afbb91c88b75a30647885e0a1e5bca09cf61a45a4cb162079fb755d411f` |
| v2.0.17 | 49,212,301 bytes (46.9 MiB) | `23ef12b1060cbfa2ff0b97f4a2f7e7e775766c273c9fc167ff6e0793917df256` |
| v2.0.16 | 49,172,207 bytes (46.9 MiB) | `422e5c7f93c0c326c63f18c250ed07ee91db9c283407af6548d2aeda0c854e44` |
| v2.0.15 | 49,170,203 bytes (46.9 MiB) | `2bcd3ac3b6c49b461e9edf1254f627d389313a90f8cc1ab16dad9d181fd3a741` |
| v2.0.14 | 49,104,759 bytes (46.8 MiB) | `b4048456f96a723415309b8e1ffe6bd832bf5a53a51cef4eed9eebf2996fecaf` |
| v2.0.13 | 49,100,878 bytes (46.8 MiB) | `0f2801b5ea2ba26b5717966fe6175b0ca4dbbc8f4bb9ce35e0a745d552615015` |
| v2.0.11 | 49,068,926 bytes (46.8 MiB) | `9934a2bb02c7c6ace3ceb2a1764230cc2a8ff137d795c3b014ae70f3334aee0f` |
| v2.0.10 | 49,044,003 bytes (46.8 MiB) | `efbbb3005c39e8fa1ffe244b5591db976a4a9d720866c6bbe05dd1c413d3be1b` |
| v2.0.9 | 49,035,795 bytes (46.8 MiB) | `0456e39fc46408152e4ee2c9c8cfa492fb1102accc659447637c0f555a0516d0` |
| v2.0.8 | 49,033,622 bytes (46.8 MiB) | `b16ff82ec8412cb8a6bae207efbca918470cc93845987ab3a2b1222f35274a04` |
| v2.0.7 | 48,972,388 bytes (46.7 MiB) | `c488d2a7fcb56b4d603e6e809754e8ecad2a8f5efcf5ffc72e77eb8eadf11ac2` |
| v2.0.4 | 82,145,702 bytes (78.3 MiB) | `9b104227f393b3ead8e4f379fbcc593cc0f350d5c6cb1bf07d46a24319fb1966` |
| v2.0.3 | 82,140,945 bytes (78.3 MiB) | `2db050c8c647b74663478eb50816e7727ed52f16153f7e07414a81107bc4317a` |
| v2.0.2 | 82,103,322 bytes (78.3 MiB) | `6593b7256be7ed8fb9b8e85d177e2dbe83174b9778c3abb4d6060e0d5933f88e` |
| v2.0.1 | 82,003,957 bytes (78.2 MiB) | `75a1fe0cb76676bcb2314168c2abd864484959a5d0b9e76e917d6d749eaf1aad` |
| v2.0.0 | 81,897,949 bytes (78.1 MiB) | `fb6668b07ad79c6379aff2c62febbe63d3bfdde42b355362a6fec3426a7d5226` |
| v1.0.0 | 119,685,790 bytes (114.1 MiB) | `7527db67af61fca95726e2db8258b1de0d5177c1ae836c1963657fc4d2fc6a78` |

If it does not match, do not run it. v1.0.0 is listed only so a copy already
downloaded can be identified; it still contains the offensive modules v2.0
removed, and is not supported.

**The digest identifies the published file, not the source.** Rebuilding the
same commit gives a different SHA-256, and this page used to claim otherwise.
The v2.0.0 asset (`fb6668b0…`) was built by a manual run of the release
workflow on `main` at commit `11d1b5d`; the run started by the `v2.0.0` tag, on
the same commit with the same Node, Python and Rust versions, produced
`4cc4b3aa…`, which was not published. The v2.0.1 asset is the artifact of the run its tag started (run 48128138727, on commit de3242f), so the workflow ties the tag, the commit and the published file together. The v2.0.2 asset was built the same way (run 48145418452, on commit e9df291), and so were v2.0.3 (run 48311387135, on commit aef8c5a), v2.0.4 (run 48505355742, on commit 88e10fb), v2.0.7 (run 48963954029, on commit 56207d5), v2.0.8 (run 49076750878, on commit 5062e09), v2.0.9 (run 49102160603, on commit 65d2775), v2.0.10 (run 49125170720, on commit cc311e2), v2.0.11 (run 49368517082, on commit ce6c663), v2.0.13 (run 49620979928, on commit 3c863ce), v2.0.14 (run 49705440047, on commit 927e5d0), v2.0.15 (run 49866058997, on commit 7135558), v2.0.16 (run 49886218896, on commit b1f4db0), v2.0.17 (run 50413810415, on commit d68971c), v2.0.18 (run 50494906191, on commit 368f16f), v2.1.0 (run 50597382892, on commit 321872e), v2.1.1 (run 51134287829, on commit 7bd0f98), v2.1.2 (run 51156285204, on commit 87aec43), v2.1.3 (run 52576087038, on commit fca9e87), v2.1.4 (run 52898105300, on commit fdc7ff3) and v2.1.5 (run 52953943453, on commit 45f18ff). v2.0.5, v2.0.6 and v2.0.12 were built from their tags but never published, so they have no row. The difference is in what each build
stamps into its output rather than in the code: the engine recorded its own
build time, and other tools in the chain record times too (Inno Setup, for
one, stores each file's modification time, and every file was just built). Compiling
`installer/lockon-ewac.iss` twice from the *same* application and sidecar did
give the same digest; building those inputs again does not.

The release build now stamps the engine with the commit's time instead of the
clock, pins Node, Python and Rust to exact versions, installs every Python
package by hash and every crate by `Cargo.lock`, and leaves UPX off. That
removes the differences that were cheap to remove. It has **not** been shown to
make two builds byte-identical, so treat a published digest as the identity of
that one file, and compare against this table rather than against a build of
your own.

### Why the binary is not in the git repository

v1.0.0 was 114.1 MiB, over the 100 MiB GitHub accepts for a single file, so
committing it was not even possible. v2.0.0 is 78.1 MiB and would fit, but the
reason that matters never depended on the size: git keeps every version of every file for ever,
and an installer that is rebuilt for each release would add its whole size to the
clone every time, permanently. A release asset is downloaded by the people who want
it and costs nothing to everybody who clones to read the source.

## What it needs from the machine

Measured, not estimated. `npm run benchmark` drives the built application through
launch, an archive list, a survey report, the tactical map and a full PDF export
while sampling every process in the app's own tree twice a second. The figures
below are the worst case it found, twice, on the largest survey available.

| | Minimum | Comfortable |
|---|---|---|
| **RAM** | 8 GB | 16 GB |
| **CPU** | any x64 dual-core | 4 cores |
| **Disk** | 500 MB, plus about 3 MB per scan session | 5 GB free |
| **Graphics** | anything WebGL-capable, including integrated | — |
| **OS** | 64-bit Windows 10 | Windows 11 |

### Where those numbers come from

Peak, during a PDF export of a 183-access-point survey: **1.63 GB working set,
1.10 GB private**. Idle with the window open: **1.0 GB working set, 0.78 GB
private**. Two runs agreed to within 0.3%.

Both figures are given because they answer different questions. Working set is
what Task Manager shows, so it is what you will see; private bytes is memory that
belongs to this application and nothing else, so it is the honest answer to "how
much RAM does this need". The gap between them is WebView2's processes sharing one
browser runtime.

Where it goes, at peak:

| Process | MB |
|---|---|
| `msedgewebview2.exe` (several, the interface) | 1,451 |
| `ewac-engine.exe` (Python) | 141 |
| `lockon-ewac.exe` (the Tauri shell) | 39 |

The engine sat at exactly 141 MB in every phase of every run, and does not grow
with the size of the survey; the interface does. That run predates v2.0.6, which
removed scipy, numpy and scikit-learn with GPR. Those were only loaded when GPR
ran, so memory barely moved: started on its own, the engine settles at about
100 MB working set before the removal and 97 MB after.

**It is not CPU-bound.** The highest sustained figure was **1.13 cores** during
launch and **0.3–0.7 cores** during the PDF export, on a 16-core machine — so
roughly 7% of it. Idle costs 0.21 cores. The dual-core minimum is about not
contending with the export rather than about throughput; four cores is comfortable
because nothing here will use more.

**Disk.** The installation is 84.0 MB: 140 files in `C:\Program Files\LOCKON EWAC`,
measured for v2.0.17 on 2026-12-19. `lockon-ewac.exe` is 42.1 MB of it, the engine
(`ewac-engine.exe` and `_internal\`) 36.5 MB and the uninstaller 5.3 MB. This page
used to say 270 MB, measured in v1, when the engine alone was 205 MB. Most of the
drop is the engine: v2.0.6 removed GPR, and with it scipy, numpy and scikit-learn,
104 MB of the 151 MB the engine had by then (see
[below](#why-the-engine-ships-as-a-directory-and-not-a-single-file)).

The database on the machine this was measured on is 121.6 MB after **39 scan
sessions across five months** — about
3.1 MB per session — and it is dominated by 414,867 `scan_logs` rows rather than by
the surveys themselves, so it grows with how long you scan rather than with how
much you find. An offline basemap, if you install one, is separate and sized by the
extract you choose: a city is a few megabytes, a continent is gigabytes.

**Start-up** was 2.2 seconds from launching the executable to `Engine: ONLINE`,
consistently. Read that as a warm figure: the machine had WebView2 already resident
for other applications, which is the common case on Windows and not the first-boot
case.

### What these numbers do not cover

* **A live scan.** Every phase replays recorded survey data. Measuring capture
  needs radio hardware, Npcap and somewhere to drive to, so the memory and CPU
  cost of the capture path is **not** in the table above and is not claimed to be.
* **One machine, one configuration** — an Intel Core Ultra 7 255H with 16 logical
  cores, 31.5 GB of RAM, Intel Arc 140T integrated graphics, Windows 11 build
  26200. A slower disk or a machine under memory pressure will behave differently.
* **Software rendering.** The map draws through WebGL. Integrated graphics was
  enough; a machine with no GPU acceleration at all was never tested.

### A caution about reading memory figures on Windows

WebView2 is the operating system's web runtime, not this application's. Office,
Teams, Widgets and a good deal else each run their own `msedgewebview2.exe`
processes — thirty of them were already resident on the machine this was measured
on, holding **1,063 MB** between them before the benchmark started.

The first version of `scripts/benchmark.mjs` selected processes by name and
therefore added all of that to its answer, reporting 2.6 GB where the truth was
1.6 GB. It now walks `ParentProcessId` down from the executable it launched and
prints how much it excluded. If you measure this yourself in Task Manager, the
same trap is waiting: group by the LOCKON EWAC entry rather than counting every
WebView2 process on the machine.

Everything below this point is for building from source.

## Why the engine ships as a directory and not a single file

Worth knowing before the build steps, because it explains the size.

PyInstaller's `--onefile` appends a compressed archive to the executable and
unpacks the whole thing into `%TEMP%` **on every launch**. Measured on this
machine, three runs each: onefile reached its `ready` event in a median of
**20.4 s**, onedir in **2.5 s**. Those twenty seconds are exactly what an
operator sees as "Engine: OFFLINE" after opening the app, and they are paid
again every single time.

The trade is disk. The engine's onedir output was **205 MB** at v2.0.0 and
**151 MB** at v2.0.5, three quarters of it scipy, numpy and scikit-learn, which
only GPR used. v2.0.6 removed GPR and them with it: the output is now **36 MB**
(148 files, down from 681). Disk is not the resource you are short of while
sitting in a car waiting for a scan to start, but a smaller download is still a
smaller download.

This is why `_internal\` exists beside the executable, and why the two must stay
siblings.

## Quick start

```bash
# 1. Clone the repository
git clone https://github.com/Meow-011/LOCKON-EWAC.git
cd LOCKON-EWAC

# 2. Install frontend dependencies
npm install

# 3. Set up Python engine (exact pins with hashes; requirements.txt holds the ranges;
#    the second lock is PyInstaller, which builds the sidecar)
cd engine
python -m venv .venv
.venv\Scripts\activate         # Windows
pip install --require-hashes -r requirements.lock.txt -r requirements-build.lock.txt

# 4. Build the sidecar binary
.venv\Scripts\pyinstaller.exe ewac-engine-x86_64-pc-windows-msvc.spec --distpath ..\src-tauri\binaries --noconfirm

# Produces src-tauri\binaries\ewac-engine\ containing the executable and
# _internal\. Those two must stay siblings: the PyInstaller bootloader
# resolves _internal relative to the executable, and separating them fails
# with "Failed to load Python DLL".
cd ..

# 5. Launch!
npm run tauri dev
```

> **Tip:** Enable **Simulation Override** in Settings to test without GPS/WiFi hardware attached.

## Development setup

**Prerequisites:**

- Node.js 22.13 or later on the 22 line, 24, or 26 and later (CI and releases
  use 22). 23 and 25 are outside the range. That is a floor, not a preference:
  Vite 8 needs 20.19+, vitest 5 and jsdom need 22.12+ or 22.13+, and
  `npm run test:db` uses `node:sqlite`, which needs no flag only from 22.13.
  `package.json` states the range under `engines`.
- Rust & Cargo, stable (release builds pin the version in `release.yml`)
- Python 3.12 or later (CI and releases use 3.13). The lock file was generated
  with Python 3.12.
- (Optional) USB GPS Receiver (NMEA 0183)
- (Optional) [Npcap](https://npcap.com/) — passive LAN discovery and VLAN detection only
### 1. Install Dependencies

```bash
# Frontend
npm install

# Python Engine — the lock file is what CI tests and a release is built from
cd engine
python -m venv .venv
.venv\Scripts\activate   # Windows
pip install --require-hashes -r requirements.lock.txt -r requirements-build.lock.txt
```

### 2. Build the Python Sidecar

The Python engine must be compiled into a standalone `.exe` before Tauri can use it:

```bash
cd engine
.venv\Scripts\pyinstaller.exe ewac-engine-x86_64-pc-windows-msvc.spec --distpath ..\src-tauri\binaries --noconfirm

# Produces src-tauri\binaries\ewac-engine\ containing the executable and
# _internal\. Those two must stay siblings: the PyInstaller bootloader
# resolves _internal relative to the executable, and separating them fails
# with "Failed to load Python DLL".
```

> **Important:** You must rebuild the sidecar every time you modify Python code in the `engine/` directory.

### 3. Launch in Tactical Mode (Dev)

```bash
npm run tauri dev
```

_Note: **Simulation Override** in Settings drives a full scenario instead of the radio — 11 access points at known positions, a vehicle moving along a route with a turn in it, and RSSI from the same path-loss model the localizer inverts. It exists so a report can be rehearsed before the field: localization, rogue-AP scoring and coverage all run for real against it. Every row it produces is stamped `simulated`, and the report refuses to present it as field evidence._

### 4. Compile for Production

```bash
npm run tauri build
```

This builds the application, `src-tauri/target/release/lockon-ewac.exe`, and
stops there: Tauri's own MSI and NSIS bundlers are switched off
(`bundle.active` is `false` in `tauri.conf.json`). The installer is built from
that with Inno Setup — see [Building the installer](#building-the-installer).

## Recommended hardware

LOCKON EWAC runs on any standard Windows laptop. A survey is better with the
hardware below, and none of it is required.

### 1. The Wi-Fi Adapter

The built-in adapter (e.g. Intel AX200) does the Wi-Fi survey and the LAN audit.
An external adapter adds **range and sensitivity**: a better antenna hears more
access points from the road. Nothing in LOCKON needs monitor mode; WPS is read
from the beacon elements Windows returns with every survey scan.

**Two adapters scan more than one.** Plug a USB adapter in beside the built-in
one, before or during a survey, and the survey scans with both, with nothing to
set up. Windows lets one adapter scan only about every three seconds, so a
second one adds its own readings: on the bench, 37 readings a minute with one
adapter and 199 with two. The adapter chosen in Settings stays the reference,
and the other's signal readings are put on its scale, band by band.

**Recommended Chipsets:**

- **Realtek RTL8812AU / RTL8814AU** (Excellent dual-band 2.4/5GHz performance)
- **Atheros AR9271** (Legendary 2.4GHz stability, out-of-the-box support)
- **MediaTek MT7921AU** (Modern Wi-Fi 6 / 6E support)

**Tested Tactical Adapters:**

- **Alfa AWUS036ACH** (Dual-Band 2.4/5GHz - Highly Recommended)
- **Alfa AWUS036NHA** (2.4GHz only - Bulletproof reliability)
- **Panda PAU09** (Dual-Band, compact)

### 2. Antenna Selection & Tactics

Your Wi-Fi adapter is only as good as the antenna attached to it. Choose based on your mission profile:

- **Omni-Directional (Rubber Duckies):** Best for **Wardriving** in vehicles. They capture signals in a 360-degree donut shape. Recommended: 5dBi to 9dBi gain. The position rules that mark a network "moves with the rig" (R) or "heard too far apart" (F) assume a receiving antenna of up to 9dBi: survey through one of more gain and a fixed access point may lose its position to either.
- **Directional (Yagi / Panel):** Best for confirming where one radio is from a fixed spot — the TARGET drawer's direction card and a slow sweep of the antenna. Focuses reception into a narrow beam, multiplying range significantly but requiring physical aiming.

### 3. The GPS Receiver (For Wardriving)

A hardware GPS module that outputs **NMEA 0183** over a USB serial (COM) port.
There is no software fallback: an access point seen without a position is
recorded, but it cannot be placed on a map or in the report's position tables,
and nothing recovers that afterwards.

**Recommended modules:** **GlobalSat BU-353-S4** (USB puck, weatherproof,
magnetic -- built for exactly this); **u-blox NEO-6M** or **NEO-M8N** (cheap,
reliable, well supported). Baud defaults to `9600`, the u-blox modules' rate;
the BU-353-S4 ships at `4800`, the NMEA 0183 standard rate. Set the receiver's
rate and the COM port in Settings. A port that is missing, or that opens and sends no GPS data for 10
seconds, is looked past: the engine finds the receiver on the other ports and
saves the port it answers on ([GPS and survey](GPS_AND_SURVEY.md#if-the-receiver-stops-sending)).

> **Which module you buy matters less than where you put its antenna and how you
> drive.** Both decide whether positions can be computed **at all**, not merely
> how precise they are --- a receiver that cannot hold HDOP under 5 records no
> coordinates rather than poor ones. See
> **[GPS and survey technique](GPS_AND_SURVEY.md)** before the first real survey.

### 4. USB Power & Virtual Machines

- **Power Draw:** High-end adapters (like the Alfa AWUS036ACH) may need a dual-USB Y-cable or a powered USB hub to avoid brownouts and disconnects on a long survey.
- **VM Passthrough:** If running LOCKON inside VMware or VirtualBox, you _must_ use a USB Wi-Fi adapter. Built-in PCI-E laptop Wi-Fi cards generally cannot be passed through to guest operating systems.

### 5. RF Interference & Cable Shielding

- **USB 3 noise:** USB 3 ports and cables radiate in the 2.4 GHz band and measurably raise the noise floor of an adapter plugged in beside them.
- **The Fix:** Use **shielded USB cables** with **ferrite chokes**, or a short extension that moves the adapter away from the laptop's ports.

### 6. Npcap Driver (Windows Only)

For passive LAN discovery and VLAN detection, install [Npcap](https://npcap.com/) (the successor to WinPcap). In its installer:

- **Restrict Npcap driver's access to Administrators only** — leave it **off**. LOCKON runs as a standard user; with this on, every capture feature reports BLOCKED unless the app is run as Administrator.
- **Support raw 802.11 traffic (and monitor mode)** — not needed. Nothing in LOCKON captures raw 802.11 frames; WPS is read from the beacon elements Windows returns with every scan.
- **WinPcap API-compatible mode** — not needed. The engine's scapy loads Npcap from `System32\Npcap` directly; this mode only copies the DLLs into `System32` for older programs.

The Wi-Fi survey (WPS included) and the LAN audit do not need Npcap at all.

## The offline basemap (optional, and worth it)

With no network the map is a flat grid: your markers and your track draw on it,
but there is no coastline, no roads and no place names to locate them against.
This is a tool that is carried into buildings and vehicles, so that is the normal
case rather than the degraded one.

The fix is a **PMTiles archive** — one file holding every tile, which the
application reads straight off the disk. There is no tile server to run and
nothing to unpack.

It is **not shipped**, because the right extract depends on where you work: the
whole planet is tens of gigabytes, and a country or a city is a few megabytes to
a few hundred. **Settings -> Local Data -> Offline basemap** shows the exact path to put one at
and whether the one you put there was readable.

### Getting an archive

The planet builds and the extract tool both come from [Protomaps](https://protomaps.com/),
whose schema the bundled style matches.

```bash
# The pmtiles CLI: https://github.com/protomaps/go-pmtiles/releases
# An extract is pulled from the public planet build over range requests, so you
# download roughly the size of the area you ask for rather than the planet.

pmtiles extract https://build.protomaps.com/20260101.pmtiles bangkok.pmtiles     --bbox=100.33,13.49,100.94,13.96 --maxzoom=14
```

Then press **Open folder** in Settings -> Local Data, copy the file there named
exactly `basemap.pmtiles`, and press **Re-check**. The badge then says whether
the archive covers your recent surveys: **READY**, **PARTIAL**, or **OUT OF
AREA** when none of them lies inside it.

### What to expect

- **When it is drawn.** Whenever the online map cannot be reached: at startup,
  or later when Windows reports the connection lost or the online tiles keep
  failing. The dashboard map, the Reports map and the report figure switch to it
  by themselves, and the two maps go back to the online one by themselves once
  the connection answers. If it answers but the online map does not load, they
  try once, then keep this one until the connection changes or RETRY is
  pressed. While online, the online map is used, and its
  providers see the area viewed ([SECURITY.md](../SECURITY.md#what-leaves-the-machine)).
- **Zoom.** `--maxzoom=14` is streets and building outlines, which is what a
  survey needs; 15 and 16 add detail and multiply the size.
- **Edges.** Outside the extract's bounding box the map is plain background. That
  is the edge of your data, not a failure — Settings prints the bounds the archive
  reports so you can see where they are.
- **Labels.** Latin, Latin Extended, Thai and Devanagari are carried in the
  application. A label in a script outside those — Cyrillic, Arabic, CJK — is
  dropped by MapLibre with no mark on the map. Adding a script is a line in
  `scripts/fetch-basemap-glyphs.mjs` and a re-run.
- **Nothing leaves the machine.** The style names no host: tiles come from the
  file and glyphs from the application's own bundle. `npm run test:basemap`
  fails the build if a URL ever appears in it.

## Building the installer

`installer/lockon-ewac.iss`, built with
[Inno Setup](https://jrsoftware.org/isinfo.php) 7, is the only supported way to
distribute LOCKON EWAC. Tauri can also make an MSI and an NSIS `setup.exe`, and
this project used to let it, but those are not equivalent and are switched off
(`bundle.active: false`):

- **They ship no licence.** The engine bundles scapy (GPL-2.0-only), so every
  copy of the binary has to be accompanied by `LICENSE` and the third-party
  notices; the Inno installer installs both, Tauri's bundles install neither.
- **They have no data-retention prompt.** Uninstalling them leaves the survey
  database, the engine's data and the WebView2 profile without a word; the Inno
  uninstaller names each and asks.
- **They have no readiness page** telling the operator what this machine is
  missing before they find out mid-survey, and no question before closing a
  running copy.

```bash
# The sidecar first (step 2 above): the installer takes the engine from
# src-tauri\binaries\ewac-engine\, where PyInstaller writes it.
npm run tauri build
npm run check:sidecar     # do not skip this; see below
# Inno Setup 7. A machine-wide install puts ISCC.exe under Program Files,
#   C:\Program Files\Inno Setup 7\
# and a per-user one under %LOCALAPPDATA%\Programs\.
ISCC.exe installer\lockon-ewac.iss
# -> dist-installer\lockon-ewac-setup.exe
```

The same build runs on GitHub without any of this on your machine: **Actions →
Release build → Run workflow**, or push a tag such as `v2.0.0`. It leaves
`lockon-ewac-setup.exe` and its SHA-256 as a workflow artifact and publishes
nothing; attaching them to a release is a separate, deliberate step. Attach the
artifact of the **tag** run: only that run checks that the tag names the version
all eight version files state. Every run, by hand or by tag, runs the type check
and the unit, component, engine and host test suites before it builds anything.

### Why `check:sidecar` is in that sequence

It starts the **frozen** engine and requires its `ready` event. Nothing else in
the project does: `python engine/tests/run_all.py` imports source inside a
virtualenv, where a missing dependency is a clean `ImportError` the code handles
and a half-collected package cannot exist at all. The only symptom of a bad
freeze is an engine that refuses to start after installing, which the app
reports as "Engine: OFFLINE" without saying why.

That is not hypothetical. `tauri build` copies the sidecar into
`src-tauri/target/release/_internal` **without clearing it**, so a file from a
previous sidecar survives every later build. One rebuild left 244 orphans
behind, and one of them was fatal: `_internal\yaml\` holding a single file —
PyInstaller's optional C accelerator — and no `__init__.py`, left from before
PyYAML was removed from the virtualenv. Python reads a directory with no
`__init__.py` as a _namespace package_, so paramiko's guarded `import yaml`
succeeded and returned an empty module, its `except ImportError` never fired,
and the engine died on `AttributeError: module 'yaml' has no attribute 'error'`.
The orphan did not break something that worked — it turned an absence the code
already handled into a crash it could not.

The installer itself is now immune (it sources the engine from
`src-tauri/binaries/`, where PyInstaller writes it, and clears `{app}\_internal`
before writing), so this check is guarding the other consumer: running
`target/release/lockon-ewac.exe` directly, which is what every release-mode
harness does.

**Note that deleting the stale directory is not the fix on its own.** Tauri does
not re-copy resources when its build script is fingerprint-clean, so a plain
rebuild after deleting them leaves `target/release` with no engine at all. Copy
them back instead — `check:sidecar` prints the two commands when it fails.

It **detects and reports; it does not download or install anything**. That is a
deliberate choice, and the reasons are worth keeping:

- Npcap's free edition restricts redistribution, so bundling it is a licence
  question rather than an engineering one.
- An installer that has to reach the network to finish is one that fails in the
  field, which is where this tool is used.
- Silently installing a network driver is precisely what antivirus heuristics
  exist to stop.
- A hardcoded download URL rots; a link on a page somebody reads does not.

The checks mirror `engine/capability.py`, deliberately — if the installer and
the engine disagreed about what is missing, the installer's verdict would be
worse than no verdict. And the engine probes again on every start, so
installing Npcap tomorrow needs no reinstall.

WebView2 is the one exception to "report, do not block": it is confirmed rather
than merely listed. Everything else on the readiness page degrades a feature,
while without WebView2 the window opens blank — no error, no explanation — which
is the hardest thing to diagnose in the field. The install still proceeds if you
say yes, because the runtime can be added afterwards without reinstalling.

### What the installer puts on disk

Beside the application, the engine and its `_internal` directory:

| File | Why |
|---|---|
| `LICENSE.txt` | The engine statically bundles scapy, which is GPL-2.0-only, so what the installer distributes is a combined GPLv2 work and section 1 of that licence asks for a copy to accompany every copy of the binary. It did not ship for the whole of v1.0.0's development: the file was in the repository, nothing put it in the install, and an operator handed this on a USB stick had no way to learn what their rights to it were. Renamed to `.txt` so a double-click opens it. |
| `THIRD-PARTY-NOTICES.md` | The only thing that names scapy's GPL-2.0-only and Npcap's separate proprietary terms. An installed copy has no other source for any of it. |

The wizard does **not** gate the install on accepting the licence. Inno's
`LicenseFile=` page is accept-or-quit, and section 5 of the GPL says the opposite
--- that nothing requires you to accept it, since it governs copying and
distribution rather than use. Shipping the file is the obligation; gating on it
would misstate what the file says. `AppPublisherURL` names the repository instead,
so the Programs-and-Features entry points at the corresponding source.

### What the installer does about a running copy

If LOCKON EWAC is running in your session, setup **asks first**: the message
says that a survey or LAN audit in progress will be stopped (what it has
recorded is already in the database and is kept), and **No**, the default,
cancels the install without changing anything. **Yes** closes the app and its
engine forcibly — the engine is a console child the app spawned, Restart
Manager does not reliably see it, and it holds DLLs open inside `_internal\`,
so a survivor would make the install fail on a locked file or defer to a reboot.
The uninstaller asks the same question before it starts.

Only your own session is touched. On a per-machine install another user's
running copy is left alone; if it holds files, Restart Manager lists it on the
next page and offers to close it, and failing that the files are replaced at the
next restart.

**A silent install or uninstall does not ask** (`/SILENT` or `/VERYSILENT`).
An unattended upgrade has nobody to answer, so it
closes the running copy in its session as before, **ending any survey in
progress**. Schedule unattended upgrades for when nobody is surveying.

**The window is stopped before the sidecar**, always. `src/lib/ipc.ts` keeps a
reconnect loop, so stopping the engine while the window is still open simply
makes the app ask the host for a new one and lock the files again. The uninstaller does the
same thing, for the same reason — without it, uninstalling with the app open left
the executable and most of `_internal\` behind _and reported success_.

### What an uninstall keeps

None of your data lives under the install directory, so an uninstall leaves all
of it:

| Path                                   | Contents                                                                                                      |
| -------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| `%APPDATA%\com.lockon.ewac\ewac.db`    | Access points, LAN hosts, findings, archived reports and retest baselines |
| `%LOCALAPPDATA%\LOCKON-EWAC\data`      | The downloaded CVE snapshot                             |
| `%LOCALAPPDATA%\LOCKON-EWAC\logs`      | The engine's log (`ewac-engine.log`) and the app's own (`lockon-ewac.log`) |
| `%LOCALAPPDATA%\com.lockon.ewac`       | The interface's WebView2 profile (`EBWebView`): the HTTP cache of every map tile fetched, so the streets around each site you surveyed, plus the page's local and session storage. PURGE in Settings empties the tile cache and keeps the storage, where the settings are |

A machine that ran v1 may also have `evidence` and `wordlists` folders there.
v2.0 no longer uses them; the uninstaller removes them with the rest if asked.

Keeping it is the default and the right one: this tool produces evidence, and an
uninstall is not a request to destroy a survey. The uninstaller now _says_ so and
offers to remove it, because the database is a map of the networks surveyed and
their weaknesses, and anyone passing the machine on needs telling. **Yes** removes
all four rows above, and everything else in those folders: the offline basemap
(`basemap.pmtiles`, beside `ewac.db`) and any backup you made there. To keep a
copy, press **BACK UP NOW** in Settings → Local Data before you uninstall or
reinstall: the copy goes to your Downloads folder, which the uninstaller never
touches. Or copy `ewac.db` somewhere else before answering; the prompt waits, and says so. The WebView2 profile was not among them until this was
fixed: it is a separate directory from the database's (local rather than roaming
app data), and its tile cache shows where the surveys were done.

A silent uninstall (`/SILENT` or `/VERYSILENT`) does not ask, and keeps all of
it.

A backup made with BACK UP NOW is not removed by **Yes** either, and nor is the
copy the app makes before an update: they are in your Downloads folder, outside
every folder above, named `LOCKON-EWAC-backup-*.db`. Each is a full copy of the
database, so delete them yourself before passing the machine on. The prompt
says so.

Note those paths resolve for whoever runs the uninstaller. On a per-machine
install removed by a different account, that account's data is what the prompt
would delete — which is why it asks rather than assuming.

### Known gap: the installer is not signed

Windows SmartScreen will warn "Unknown publisher" and require **More info → Run
anyway** every time. Nothing in the installer can work around this, and an
installer that told you to ignore a security warning would be teaching exactly
the wrong habit — particularly for a tool whose output is meant to be trusted as
evidence.

The only fix is a code-signing certificate. Everything else is already in place:
`signtool.exe` ships with the Windows SDK and is present at
`C:\Program Files (x86)\Windows Kits\10\bin\`, and `installer\lockon-ewac.iss`
carries the `SignTool` and `SignedUninstaller` directives commented out directly
above `[Languages]`, with the command line to configure. Once you hold a
certificate it is: define the sign tool in Inno Setup (**Tools → Configure Sign
Tools…**, name it `signtool`), uncomment those two lines, recompile.

Two things worth knowing before buying one. Use an **OV or EV** certificate from
a CA in the Windows trusted root program — a self-signed certificate changes the
warning's wording and nothing else, because no machine but the one that issued it
trusts the chain. And keep the `/tr` RFC-3161 timestamp in the command line: a
signature made without one stops validating the day the certificate expires,
including on copies that were installed years earlier.

Note that OV clears the "Unknown publisher" wording but SmartScreen reputation
still accrues per-publisher over downloads and time, so early installs may
continue to see a warning. EV establishes reputation immediately.

## Supported hardware

- **GPS Modules:** Fully compatible with **NMEA 0183** serial GPS trackers (e.g., U-blox 7/8/9 USB dongles). Configurable COM port and baud rate. Supports **GGA** (fix quality, satellites, HDOP, altitude) and **RMC** (speed, heading) sentences, with the GPS-only `$GP` or the multi-constellation `$GN` talker ID.
- **Wi-Fi Adapters:** Supports standard Windows native wireless cards for the survey (WPS included) and the LAN audit. No monitor-mode adapter is needed; an external one (e.g., Alfa AWUS036ACH) adds range.
