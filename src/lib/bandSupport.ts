/**
 * Whether the Wi-Fi adapter could tune 6 GHz, said beside the 6 GHz count.
 *
 * Every survey so far counted zero access points on 6 GHz, printed as "0 on
 * 6 GHz" with nothing beside it -- and zero means one thing from an adapter
 * that can tune 6 GHz and another from one that cannot. The capability probe
 * now states each band as supported, not supported or unknown, with its source
 * (`engine/scanner/wifi_bands.py`); 802.11ax alone is never read as 6 GHz.
 *
 * The probe describes the adapter at the time of the probe. It is not stored
 * with the mission, so a report states the adapter present at export -- which
 * is the survey's adapter unless the rig changed in between -- and says so.
 */
import type { EngineCapabilities, WifiBands } from '../types/engine';

const BANDS = ['2.4 GHz', '5 GHz', '6 GHz'] as const;

/** Every band's state in one line, for the method appendix's capability table. */
export function describeWifiBands(wb: WifiBands | null | undefined): string {
  if (!wb?.bands) return 'UNKNOWN - not reported by this engine';
  const word = (s: string | undefined) =>
    s === 'supported' ? 'supported' : s === 'not_supported' ? 'NOT SUPPORTED' : 'UNKNOWN';
  const parts = BANDS.map(b => `${b} ${word(wb.bands[b]?.state)}`).join(', ');
  return `${parts} (source: ${wb.source || 'none'}${wb.adapter ? `; adapter ${wb.adapter}` : ''})`;
}

/** The 6 GHz qualifier for the coverage line, e.g. "adapter at export: 6 GHz not supported". */
export function sixGhzSupportNote(caps: Pick<EngineCapabilities, 'wifi_bands'> | null | undefined): string {
  const state = caps?.wifi_bands?.bands?.['6 GHz']?.state;
  if (state === 'supported') return 'adapter at export: 6 GHz supported';
  if (state === 'not_supported') return 'adapter at export: 6 GHz not supported';
  return 'adapter 6 GHz support unknown';
}
