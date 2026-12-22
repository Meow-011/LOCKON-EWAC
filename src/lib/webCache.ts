/**
 * The WebView2 HTTP cache, which PURGE empties (review of v2.1.0, item 17).
 *
 * WebView2 caches what the page fetches, and what this page fetches online is
 * map tiles: the streets around every area viewed, each survey site among them.
 * PURGE deleted the database and left those. The host now empties that cache,
 * and only that (`src-tauri/src/web_cache.rs`, WebView2's `ClearBrowsingData`
 * with the disk-cache kind alone): local and session storage, where the
 * settings are, stay as they were. Tauri's own call clears them all.
 */
import { invoke } from '@tauri-apps/api/core';

/** Where WebView2 keeps the cache, for an operator to delete by hand if emptying it fails. */
export const WEB_CACHE_FOLDER = '%LOCALAPPDATA%\\com.lockon.ewac\\EBWebView\\Default\\Cache';

/** Empty the cache. Resolves once WebView2 says it has; rejects with the reason it gave. */
export function clearWebCache(): Promise<void> {
  return invoke<void>('clear_web_cache');
}
