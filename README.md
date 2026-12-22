<div align="center">
  <img src="public/brand/LOCKON_logo.svg" alt="LOCKON EWAC Logo" width="250" />

  <h1>LOCKON EWAC</h1>

  <p><b>Survey your own Wi-Fi and LAN, see what is exposed, and hand over a report that holds up.</b></p>

  <p>
    <a href="https://github.com/Meow-011/LOCKON-EWAC/releases/latest"><img src="https://img.shields.io/github/v/release/Meow-011/LOCKON-EWAC?color=8b5cf6&label=download" alt="Latest release" /></a>
    <a href="https://github.com/Meow-011/LOCKON-EWAC/actions/workflows/ci.yml"><img src="https://github.com/Meow-011/LOCKON-EWAC/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <img src="https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4.svg" alt="Windows 10 | 11" />
    <img src="https://img.shields.io/badge/licence-GPL--2.0--only-blue.svg" alt="GPL-2.0-only" />
  </p>

  <p>
    <a href="https://github.com/Meow-011/LOCKON-EWAC/releases/latest"><b>Download</b></a> ·
    <a href="docs/FEATURES.md">Features</a> ·
    <a href="docs/INSTALL.md">Install &amp; build</a> ·
    <a href="docs/PLAYBOOK.md">How it works</a>
  </p>
</div>

<p align="center">
  <img src="img/for-readme/survey-live.png" alt="A survey in progress: the route and the access points placed so far on the map, with the scan feed beside it" width="100%" />
  <br />
  <sub>The survey in these screenshots is simulated, in a made-up town; its networks are made up too. The LAN audit screenshot has its addresses and position redacted.</sub>
</p>

LOCKON EWAC (Early Warning And Control) is a Windows desktop application for
auditing networks you own or are permitted to assess. Drive or walk a site to
map its Wi-Fi, sweep its LAN, and export a report for the people who will fix
what it finds. One installer, nothing else to set up, no account and no cloud.

## What it does

### 📡 Wi-Fi survey
- Hears every access point nearby and rates its security (open, WEP, WPA, WPS, WPA3).
- Places each one on the map from where it was heard, with an error radius, and says when a position cannot be worked out.
- Flags rogue access points and evil twins, with the reasons.
- A second USB Wi-Fi adapter, if plugged in, scans too, with nothing to set up.
- Replay the drive afterwards and save it as a video.

<p align="center">
  <img src="img/for-readme/replay.png" alt="A saved survey in the Archive, replaying the drive on its map, with the bar for saving it as a video" width="100%" />
</p>

### 🖧 LAN audit
- Sweeps a subnet for live hosts, open ports, services and their known CVEs.
- Checks web servers for files they should never serve (`.env`, `.git`, backups), and checks TLS certificates.
- Joins a surveyed access point's network to audit it (CONNECT &amp; AUDIT), and can forget the profile afterwards.
- Never guesses passwords and has no attack features.

<p align="center">
  <img src="img/for-readme/lan-audit.png" alt="The sweep settings for a LAN audit: the networks to sweep, the three sweep modes, and the ports a deep scan probes" width="100%" />
</p>

### 📄 Reports
- A PDF written for the network's owner: an executive summary, top actions, and findings grouped by issue.
- Exports to CSV, JSON, KMZ (Google Earth) and GeoJSON.
- Every finding shows the rule and evidence behind it, and a retest shows what is still open.

<p align="center">
  <img src="img/for-readme/report.png" alt="Three pages of a PDF report: the executive summary, the survey map and the findings" width="100%" />
</p>

## Built to be trusted

- **States what it does not know.** Positions carry an error radius, coverage says what was never surveyed, and a missing value is shown as a dash, not a guess.
- **Simulated runs are marked** on screen and on every page of the report.
- **Works offline.** Data stays on your machine, with no telemetry. Online, the map loads tiles from CARTO, Esri and Amazon, which see the area you view; with no connection an installed offline basemap takes over by itself until the connection returns. A CVE refresh reaches the internet only when you ask for one. [What leaves the machine](SECURITY.md#what-leaves-the-machine).
- **Audit only.** v2.0 removed every attack feature: deauthentication, interception, brute force and cracking.

## Get started

1. Download `lockon-ewac-setup.exe` from **[Releases](https://github.com/Meow-011/LOCKON-EWAC/releases/latest)** and run it. SmartScreen will warn, because the installer is not signed; check its SHA-256 against [the table in INSTALL](docs/INSTALL.md#check-what-you-downloaded).
2. Plug in a GPS receiver for surveys. It is not needed for LAN audits.
3. Press **START SCAN** at the top of the Dashboard to survey, or open **LAN AUDIT** to sweep a network. Finished surveys and sweeps are in **Archive**, ready to export.

How to drive a survey so the positions can be worked out at all: [GPS and survey technique](docs/GPS_AND_SURVEY.md).

## Lore & Origin

The name **EWAC** comes from the reconnaissance mobile suits of *Mobile Suit
Gundam*: the Earth Federation's **RGM-79EW EWAC GM** and **EWAC Jegan**, and
Zeon's **MS-06E Zaku Reconnaissance Type**. With their large radomes and passive
sensors, they gather intelligence without giving away their own position.
LOCKON does the same for a network: it listens for what is there, so that the
weaknesses can be found and fixed.

<div align="center">
  <img src="img/for-readme/Jegan_banner.gif" alt="EWAC Jegan" />
</div>

## Documentation

| | |
|---|---|
| **[Features in detail](docs/FEATURES.md)** | Everything the application does, and why it works that way |
| **[Install and build](docs/INSTALL.md)** | Requirements, checking the download, building from source, hardware |
| **[GPS and survey technique](docs/GPS_AND_SURVEY.md)** | Which receiver to use, where to put the antenna, and how to drive |
| **[Operational playbook](docs/PLAYBOOK.md)** | What SCAN, LAN AUDIT and the other tools do, step by step |
| **[AP location methods](docs/AP_LOCATION_METHODS.md)** | How access point positions are estimated, and how accurate they are |
| **[Troubleshooting](docs/TROUBLESHOOTING.md)** | Symptoms, causes, and fixes |
| **[Architecture](docs/ARCHITECTURE.md)** · **[Testing](docs/TESTING.md)** · **[Engineering log](docs/ENGINEERING_LOG.md)** | For developers |
| **[Contributing](CONTRIBUTING.md)** · **[Security policy](SECURITY.md)** | Taking part, and reporting a vulnerability |

## Licence and use

**GPL-2.0-only**, because the engine bundles scapy, which is GPL-2.0-only. See
[`LICENSE`](LICENSE) and [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md).

Use LOCKON EWAC only on networks you own or are permitted to assess. Scanning a
network that is not yours may be unlawful where you are, and the developers hold
no liability for misuse.

Built with [Tauri](https://tauri.app/), [React](https://react.dev/),
[MapLibre GL JS](https://maplibre.org/), [Scapy](https://scapy.net/),
[PyWiFi](https://github.com/awkman/pywifi) and
[PyNMEA2](https://github.com/Knio/pynmea2).
