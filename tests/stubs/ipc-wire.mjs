/**
 * What the Tauri IPC refuses, for the stubs that stand in for it.
 *
 * The page sends every invoke as JSON. `JSON.stringify` writes half a surrogate
 * pair with no other half as an escape (`\udc80`), and serde_json on the Rust
 * side refuses the whole body ("lone leading surrogate in hex escape"), so the
 * invoke rejects and nothing is written. node:sqlite would store U+FFFD instead,
 * without a word, and a test would pass where the app loses the row: a host
 * found on the LAN never reached Scan History that way. So the stubs refuse it.
 */
const LONE_SURROGATE = /\p{Cs}/u;

/** Where in `value` a lone surrogate is, as a path, or null when there is none. */
function loneSurrogateIn(value, path, seen) {
  if (typeof value === 'string') return LONE_SURROGATE.test(value) ? path || '(value)' : null;
  if (value === null || typeof value !== 'object' || ArrayBuffer.isView(value) || value instanceof ArrayBuffer) return null;
  if (seen.has(value)) return null;
  seen.add(value);
  for (const [key, inner] of Object.entries(value)) {
    if (LONE_SURROGATE.test(key)) return `${path}[key ${JSON.stringify(key)}]`;
    const found = loneSurrogateIn(inner, `${path}.${key}`, seen);
    if (found !== null) return found;
  }
  return null;
}

/** Throw as the real invoke rejects, when `args` could not cross the IPC. */
export function refuseWhatTheIpcRefuses(cmd, args) {
  const where = loneSurrogateIn(args, '', new WeakSet());
  if (where !== null) {
    throw new Error(`${cmd}: lone surrogate in hex escape at ${where} (serde_json refuses the body)`);
  }
}
