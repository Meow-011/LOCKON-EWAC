#!/usr/bin/env node
/**
 * Add PyPI's SHA-256 digests to a pinned requirements file.
 *
 *     node scripts/pin-python-hashes.mjs engine/requirements.lock.txt [more files...]
 *
 * Why. A `name==version` pin says which release to install, not which bytes: a
 * file swapped on the index, or served by a mirror or proxy in between, installs
 * just as quietly. With a `--hash` on every line pip refuses any file whose digest
 * is not listed (and with one on any line it requires them on all, so a dependency
 * missing from the lock fails loudly instead of resolving to whatever is newest).
 *
 * The digests are every file PyPI holds for the pinned release -- each wheel and
 * the sdist -- which is what `pip-compile --generate-hashes` writes, so the same
 * lock installs on any Python version and platform the release supports. They are
 * read from PyPI's JSON API (`/pypi/<name>/<version>/json`), which reports the
 * sha256 of each file it serves.
 *
 * Run it after regenerating a lock (see engine/requirements.txt). It rewrites the
 * file in place, keeps comments, replaces any hashes already there, and fails if a
 * line is not an exact `==` pin or PyPI does not know the release.
 */
import { readFileSync, writeFileSync } from 'node:fs';

const files = process.argv.slice(2);
if (files.length === 0) {
  console.error('usage: node scripts/pin-python-hashes.mjs <requirements file>...');
  process.exit(2);
}

async function digests(name, version) {
  const url = `https://pypi.org/pypi/${encodeURIComponent(name)}/${encodeURIComponent(version)}/json`;
  const res = await fetch(url, { headers: { Accept: 'application/json' } });
  if (!res.ok) throw new Error(`${name}==${version}: PyPI answered ${res.status}`);
  const body = await res.json();
  const all = [...new Set((body.urls ?? []).map(u => u.digests?.sha256).filter(Boolean))].sort();
  if (all.length === 0) throw new Error(`${name}==${version}: PyPI lists no files`);
  return { all, requiresPython: body.info?.requires_python ?? null };
}

for (const file of files) {
  const text = readFileSync(file, 'utf8');
  const eol = text.includes('\r\n') ? '\r\n' : '\n';
  // Drop hash continuations from an earlier run; keep comments and blanks.
  const lines = text.split(/\r?\n/).filter(l => !/^\s+--hash=/.test(l)).map(l => l.replace(/\s*\\$/, ''));
  const out = [];
  let pins = 0;
  for (const line of lines) {
    const t = line.trim();
    if (t === '' || t.startsWith('#')) { out.push(line); continue; }
    const m = t.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;#]+)$/);
    if (!m) throw new Error(`${file}: not an exact pin: ${t}`);
    const { all, requiresPython } = await digests(m[1], m[2]);
    out.push(`${m[1]}==${m[2]} \\`);
    all.forEach((h, i) => out.push(`    --hash=sha256:${h}${i < all.length - 1 ? ' \\' : ''}`));
    pins++;
    console.log(`${file}: ${m[1]}==${m[2]} ${all.length} file(s)${requiresPython ? `, Requires-Python ${requiresPython}` : ''}`);
  }
  while (out.length && out[out.length - 1] === '') out.pop();
  writeFileSync(file, out.join(eol) + eol);
  console.log(`${file}: ${pins} pin(s) hashed`);
}
