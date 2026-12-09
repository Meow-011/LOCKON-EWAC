# Third-party notices

LOCKON EWAC is distributed under **GPL-2.0-only** (see `LICENSE`). This file
records what it is built from and why that licence was chosen rather than a
permissive one.

Every version and licence below was read from the installed package metadata,
not from memory. Re-generate it after changing a dependency; a notices file that
has drifted from the lockfile is worse than none.

## Why GPL-2.0-only

The Python engine imports **scapy** in four modules (passive LAN discovery, WPS
beacon parsing, the OUI vendor lookup and the hardware capability probe) and
PyInstaller bundles it into the `ewac-engine` executable that ships with the
installer.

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

The same question is still open for two packages that come in with paramiko:
**bcrypt** and **PyNaCl** are Apache-2.0 only, and both are in the built engine.
(**cryptography** is Apache-2.0 *or* BSD-3-Clause, so it can be taken under the
BSD licence.) They are listed below rather than left out of the table.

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

The lock also pins what those packages depend on, and PyInstaller bundles these
too:

| Package | Version | Licence | Comes with |
|---|---|---|---|
| bcrypt | 5.1.0 | **Apache-2.0** | paramiko |
| PyNaCl | 1.6.2 | **Apache-2.0** | paramiko |
| cryptography | 51.0.1 | Apache-2.0 OR BSD-3-Clause | paramiko |
| cffi | 2.1.1 | MIT-0 | paramiko |
| pycparser | 3.12 | BSD-3-Clause | paramiko |
| invoke | 3.0.3 | BSD-2-Clause | paramiko |
| joblib | 1.6.0 | BSD-3-Clause | scikit-learn |
| threadpoolctl | 3.8.0 | BSD-3-Clause | scikit-learn |
| narwhals | 2.30.0 | MIT | scikit-learn |
| cloudpickle | 3.1.3 | BSD-3-Clause | joblib |
| typing_extensions | 4.16.0 | PSF-2.0 | several of the above |

Two entries in the lock are not in the built engine, because nothing the engine
runs imports them. `pyflakes` is there only for CI. **pydantic** is declared in
`engine/requirements.txt`, but the one module that uses it,
`engine/models/schemas.py`, is imported by nothing, so PyInstaller leaves out
pydantic and its own dependencies (pydantic_core, annotated-types,
typing-inspection) and copies only its version metadata. The build itself also carries the CPython 3.13 runtime
(PSF-2.0), the OpenSSL 3 libraries its `ssl` module uses (Apache-2.0) and
PyInstaller's bootloader (GPL-2.0-or-later, with an exception that allows
distributing what it builds).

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
| libsqlite3-sys | MIT; it compiles in the SQLite library itself, which is public domain |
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

## Bundled fonts

The PDF report draws Thai in **Sarabun** (Regular and Bold), by Cadson Demak,
under the **SIL Open Font License 1.1**. The two files are carried unmodified
in `src/assets/fonts/` and are bundled into the application; a report that
contains Thai embeds the glyphs it uses, which the licence permits ("The Font
Software ... may be bundled, embedded, redistributed and/or sold with any
software"). The OFL governs the font files only, not the application they are
bundled with, so it does not interact with the GPL above.

| File | SHA-256 |
|---|---|
| `Sarabun-Regular.ttf` | `226d4f368fbc0457990ddef2692679badfd2c1a4e89e5ac4d43c10ba7743b2f1` |
| `Sarabun-Bold.ttf` | `d38308ca27d067b9a1b79006337c1f9a66c29aa016d96a9d88d3801da7fa83b9` |

Source: <https://github.com/google/fonts/tree/main/ofl/sarabun> (version
1.000; upstream <https://github.com/cadsondemak/Sarabun>). The licence, as
distributed with the font:

```text
Copyright 2018 The Sarabun Project Authors (https://github.com/cadsondemak/Sarabun)

This Font Software is licensed under the SIL Open Font License, Version 1.1.
This license is copied below, and is also available with a FAQ at:
http://scripts.sil.org/OFL


-----------------------------------------------------------
SIL OPEN FONT LICENSE Version 1.1 - 26 February 2007
-----------------------------------------------------------

PREAMBLE
The goals of the Open Font License (OFL) are to stimulate worldwide
development of collaborative font projects, to support the font creation
efforts of academic and linguistic communities, and to provide a free and
open framework in which fonts may be shared and improved in partnership
with others.

The OFL allows the licensed fonts to be used, studied, modified and
redistributed freely as long as they are not sold by themselves. The
fonts, including any derivative works, can be bundled, embedded, 
redistributed and/or sold with any software provided that any reserved
names are not used by derivative works. The fonts and derivatives,
however, cannot be released under any other type of license. The
requirement for fonts to remain under this license does not apply
to any document created using the fonts or their derivatives.

DEFINITIONS
"Font Software" refers to the set of files released by the Copyright
Holder(s) under this license and clearly marked as such. This may
include source files, build scripts and documentation.

"Reserved Font Name" refers to any names specified as such after the
copyright statement(s).

"Original Version" refers to the collection of Font Software components as
distributed by the Copyright Holder(s).

"Modified Version" refers to any derivative made by adding to, deleting,
or substituting -- in part or in whole -- any of the components of the
Original Version, by changing formats or by porting the Font Software to a
new environment.

"Author" refers to any designer, engineer, programmer, technical
writer or other person who contributed to the Font Software.

PERMISSION & CONDITIONS
Permission is hereby granted, free of charge, to any person obtaining
a copy of the Font Software, to use, study, copy, merge, embed, modify,
redistribute, and sell modified and unmodified copies of the Font
Software, subject to the following conditions:

1) Neither the Font Software nor any of its individual components,
in Original or Modified Versions, may be sold by itself.

2) Original or Modified Versions of the Font Software may be bundled,
redistributed and/or sold with any software, provided that each copy
contains the above copyright notice and this license. These can be
included either as stand-alone text files, human-readable headers or
in the appropriate machine-readable metadata fields within text or
binary files as long as those fields can be easily viewed by the user.

3) No Modified Version of the Font Software may use the Reserved Font
Name(s) unless explicit written permission is granted by the corresponding
Copyright Holder. This restriction only applies to the primary font name as
presented to the users.

4) The name(s) of the Copyright Holder(s) or the Author(s) of the Font
Software shall not be used to promote, endorse or advertise any
Modified Version, except to acknowledge the contribution(s) of the
Copyright Holder(s) and the Author(s) or with their explicit written
permission.

5) The Font Software, modified or unmodified, in part or in whole,
must be distributed entirely under this license, and must not be
distributed under any other license. The requirement for fonts to
remain under this license does not apply to any document created
using the Font Software.

TERMINATION
This license becomes null and void if any of the above conditions are
not met.

DISCLAIMER
THE FONT SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT
OF COPYRIGHT, PATENT, TRADEMARK, OR OTHER RIGHT. IN NO EVENT SHALL THE
COPYRIGHT HOLDER BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
INCLUDING ANY GENERAL, SPECIAL, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL
DAMAGES, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
FROM, OUT OF THE USE OR INABILITY TO USE THE FONT SOFTWARE OR FROM
OTHER DEALINGS IN THE FONT SOFTWARE.
```

The interface typefaces are bundled too, as the `latin` and `latin-ext` subsets
Google Fonts serves (`npm run fonts:refresh` fetches them into
`src/assets/fonts/`). Each file names the SIL Open Font License in its own
metadata, and the licence text above applies to each:

| Family | Files | Copyright |
|---|---|---|
| Inter | `inter-latin*.woff2` | 2016 The Inter Project Authors |
| JetBrains Mono | `jetbrains-mono-latin*.woff2` | 2020 The JetBrains Mono Project Authors |
| Rajdhani (500, 600, 700) | `rajdhani-*-latin*.woff2` | 2014 Indian Type Foundry |
| Share Tech Mono | `share-tech-mono-latin.woff2` | 2012 Carrois Type Design, Ralph du Carrois, with Reserved Font Name "Share" |

The offline basemap's labels are drawn from glyph files in `public/map/glyphs/`,
rendered from **Noto Sans** and **Noto Sans Devanagari** (SIL Open Font License
1.1) and fetched from Protomaps' basemaps-assets by `npm run basemap:glyphs`.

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
factory logins in `engine/scanner/lan_credentials.py`, and the web exposure check its own
list of about forty-five paths in `engine/scanner/web_exposure.py`; both are written
by this project.
