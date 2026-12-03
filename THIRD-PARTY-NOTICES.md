# Third-party notices

LOCKON EWAC is distributed under **GPL-2.0-only** (see `LICENSE`). This file
records what it is built from and why that licence was chosen rather than a
permissive one.

Every version and licence below was read from the installed package metadata,
not from memory. Re-generate it after changing a dependency; a notices file that
has drifted from the lockfile is worse than none.

## Why GPL-2.0-only

The Python engine imports **scapy** in 17 places (802.11 frame handling, EAPOL
capture, passive sniffing, WPS beacon parsing) and PyInstaller bundles it into
the single `ewac-engine` executable that ships with the installer.

scapy is **`GPL-2.0-only`** — version 2, with no "or later" clause. So:

* the distributed binary is a combined work containing scapy, and recipients
  must receive GPLv2 rights to that combined work;
* **GPLv3 is not available**, because a v2-only work cannot be upgraded;
* licensing the source permissively would not change the binary's obligations,
  and would leave the project stating one thing while shipping another.

GPL-2.0-only is therefore the licence that matches what is actually being
distributed. It also happens to suit the tool: copyleft means anyone who builds
on a security auditing tool has to publish their changes, which is the right
default for software whose output people rely on as evidence.

## A tension that is gone: `requests`

Up to v1.x the engine bundled `requests`, which is **Apache-2.0**. The Free
Software Foundation's position is that Apache-2.0 is incompatible with GPLv2, so
that tension existed in the distributed binary and was recorded here. v2.0
removed the module that needed it (the directory brute forcer); the remaining
HTTP checks use `urllib.request` from the standard library, and `requests` is no
longer a dependency.

**This is not legal advice.** If this project is going to be distributed
publicly, have the combination reviewed by someone qualified.

## Python engine dependencies

| Package | Version | Licence |
|---|---|---|
| scapy | 2.8.0 | **GPL-2.0-only** — the reason for this project's licence |
| paramiko | 5.1.0 | LGPL-2.1 |
| numpy | 2.5.5 | BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0 |
| scipy | 1.18.1 | BSD-3-Clause |
| scikit-learn | 1.9.1 | BSD-3-Clause |
| pyserial | 3.5 | BSD |
| IPy | 1.2 | BSD |
| pydantic | 2.14.4 | MIT |
| pywifi | 1.1.12 | MIT |
| pynmea2 | 1.19.0 | MIT |
| comtypes | 1.5.0 | MIT |

Versions are the pins in `engine/requirements.lock.txt`, which is what a release
is built from.

`paramiko` is LGPL-2.1. Bundling it statically (which is what PyInstaller does)
carries the LGPL's relinking obligation: recipients must be able to replace it
with their own build. Shipping the engine's source, which GPLv2 already
requires, satisfies that.

## Rust / Tauri dependencies

Declared in `src-tauri/Cargo.toml`; the full resolved tree with licences is in
`src-tauri/Cargo.lock`. The direct ones:

| Crate | Licence |
|---|---|
| tauri, tauri-plugin-{sql,shell,single-instance} | MIT OR Apache-2.0 |
| sqlx | MIT OR Apache-2.0 |
| tokio | MIT |
| serde, serde_json | MIT OR Apache-2.0 |
| sysinfo | MIT |
| windows | MIT OR Apache-2.0 |

All are permissive and can be combined into a GPLv2 work.

## Frontend dependencies

Declared in `package.json`, resolved in `package-lock.json`. The notable ones:

| Package | Licence |
|---|---|
| react, react-dom | MIT |
| react-router-dom | MIT |
| @tauri-apps/api | Apache-2.0 OR MIT |
| @tauri-apps/plugin-sql | Apache-2.0 OR MIT |
| maplibre-gl | BSD-3-Clause |
| pmtiles | BSD-3-Clause |
| protomaps-themes-base | BSD-3-Clause |
| jspdf, jspdf-autotable | MIT |
| zustand | MIT |
| framer-motion | MIT |
| tailwindcss | MIT |
| vite, typescript, esbuild | MIT / Apache-2.0 |

The `@tauri-apps/*` packages are listed separately from the Rust crates above
even though they carry the same licence. They are a different artifact: the
crates are linked into the executable, these are JavaScript shipped inside the
bundle, and a reader checking what was distributed should not have to infer one
from the other.

**`react-router-dom` and the `@tauri-apps/*` packages were missing from this
table** until 2026-10-02, found by diffing it against `package.json` rather than
re-reading it. That is the drift this file's own header warns about, and it is
why the check below exists.

## Keeping this file honest

Re-generate after changing a dependency. The two checks that caught real drift:

```bash
# Python: every requirement appears in this file
engine/.venv/Scripts/python.exe -m pip list

# Frontend: every runtime dependency appears in this file
node -e "const p=require('./package.json'),fs=require('fs');const n=fs.readFileSync('THIRD-PARTY-NOTICES.md','utf8').toLowerCase();const m=Object.keys(p.dependencies).filter(d=>!n.includes(d.split('/').pop().toLowerCase()));console.log(m.length?m:'none missing')"
```

A version here that no longer matches the lockfile is a licence statement about
software nobody is shipping.

## Runtime tools that are *not* bundled

These are invoked if present and are never redistributed, so their licences do
not affect this project's:

* **Npcap** — required for passive discovery, VLAN detection and the WPS scan. Proprietary, with its own
  redistribution terms. Installed separately by the operator.
* **Windows `netsh`, `arp`, `ipconfig`, `ping`, `route`, `tracert`, `sc`** — operating-system components, run by their System32 path.

## Bundled data

v1.x shipped eight credential, passphrase and directory wordlists under
`engine/wordlists/`, whose per-entry provenance could not be fully established.
v2.0 ships none. The default credential check carries its own short list of
factory logins in `engine/scanner/lan.py`, and the web exposure check its own
list of about forty paths in `engine/scanner/web_exposure.py`; both are written
by this project.
