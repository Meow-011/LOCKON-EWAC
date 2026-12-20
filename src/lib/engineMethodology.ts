/**
 * Asking the engine for its own methodology: version, CVE vintage, rogue-AP
 * weights and thresholds, capability probe.
 *
 * Its own module because two surfaces ask. The report's method appendix always
 * did; the CRITERIA panel, which the live map opens too, prints the rogue-AP
 * weights when the engine answers. `report/archive.ts` reaches the report
 * store, and the dashboard should not import it to send one message.
 */
import { engineIPC } from './ipc';

/**
 * The engine's `methodology` payload, best-effort.
 *
 * The method appendix is what makes a severity auditable, so it is worth asking
 * the engine directly for its own version, CVE vintage, evil-twin rules and
 * capability probe. When the engine is not running the appendix still prints,
 * from the store's last known values, and says which parts are missing.
 */
export interface EngineMethodology {
  engine_version?: string;
  platform?: string;
  cve_data?: {
    origin?: string; source?: string; generated_at?: string | null; age_days?: number | null;
    stale?: boolean; entry_count?: number; coverage_note?: string;
    /** On data a sweep archive recorded since v2.0.19: the age is as of the save (`cveDataAsSaved`). */
    age_at?: 'saved';
    stale_after_days?: number;
  };
  evil_twin?: {
    name?: string; version?: number;
    weights?: Record<string, number>;
    thresholds?: Record<string, number>;
    reported_as_evil_twin_at?: string;
    capped_at_suspected_without?: string[];
    peer_window_s?: number;
    legitimate_encryption_pairs?: string[][];
    limitations?: string[];
  };
  capabilities?: Record<string, any>;
  /**
   * The engine's own view of the scope at export time, from
   * `ScopePolicy.describe()`. `gated_commands` is the authoritative list of
   * commands the gate actually covers.
   *
   * The report must generate its claim about refusals from this list rather
   * than asserting a blanket one. It previously printed "the engine refused
   * every targeted offensive command against anything not listed here", which
   * is only true if every targeted command is gated — and the gated set is
   * deliberately narrower than that, covering the commands that can disrupt,
   * authenticate or intercept rather than every command that emits a packet.
   */
  scope?: {
    loaded?: boolean;
    mode?: string;
    gated_commands?: string[];
  };
}

export function fetchEngineMethodology(timeoutMs = 2500): Promise<EngineMethodology | null> {
  if (!engineIPC.connected) return Promise.resolve(null);
  return new Promise(resolve => {
    let settled = false;
    const finish = (value: EngineMethodology | null) => {
      if (settled) return;
      settled = true;
      unsubscribe();
      clearTimeout(timer);
      resolve(value);
    };
    const unsubscribe = engineIPC.on('methodology', msg => {
      finish((msg.data ?? null) as EngineMethodology | null);
    });
    const timer = setTimeout(() => finish(null), timeoutMs);
    engineIPC.send('get_methodology').catch(() => finish(null));
  });
}
