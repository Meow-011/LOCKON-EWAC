/** Engine IPC message types */

export interface EngineConfig {
  emulateHardware: boolean;
  comPort: string;
  baudRate: number;
  interfaceName: string | null;
  scanInterval: number;
}

export interface EngineMessage {
  event: string;
  data: Record<string, unknown>;
  ts: string;
}

export type EngineCommand =
  // Core
  | 'ping'
  | 'start_scan'
  | 'stop_scan'
  | 'set_scan_interval'
  | 'get_status'
  | 'get_interfaces'
  | 'purge_data'
  // LAN audit
  | 'start_intrusion'
  | 'stop_intrusion'
  | 'list_sweep_targets'
  | 'start_smb_enum'
  | 'start_vuln_scan'
  | 'stop_vuln_scan'
  | 'start_web_exposure'
  | 'stop_web_exposure'
  | 'start_traceroute'
  | 'stop_traceroute'
  | 'start_vlan_detect'
  | 'start_deep_ssl_scan'
  // Hardware
  | 'test_hardware'
  | 'run_benchmark'
  // Passive LAN discovery
  | 'start_passive'
  | 'stop_passive'
  | 'get_passive_summary'
  // Capability, provenance, diagnostics
  | 'check_capabilities'
  | 'get_net_context'
  // Joining the network to be audited (temporary profile, removed afterwards)
  | 'join_network'
  | 'forget_network'
  | 'list_audit_profiles'
  | 'check_saved_profile'
  | 'get_cve_info'
  | 'update_cve_db'
  | 'get_engine_log'
  | 'get_methodology';

/**
 * Where each access point's WPA3 / Personal-Enterprise / cipher came from.
 *
 * `wlanapi` reads the beacon's own security element and works whatever
 * language Windows is set to; `netsh` is English-only; `none` means access
 * points were seen and neither could describe them, so WPA3 reads as WPA2 and
 * Personal/Enterprise is unknown. `null` until a real scan has run.
 */
export type SecurityDetailSource = 'wlanapi' | 'netsh' | 'none';

export interface EngineStatus {
  scanning: boolean;
  gpsLocked: boolean;
  wifiReady: boolean;
  securityDetail: SecurityDetailSource | null;
}

/**
 * Raw `status` payload as the engine sends it.
 *
 * The engine speaks snake_case on the wire; the store uses camelCase. These
 * were spread into each other directly, so `wifiReady` was never set by
 * anything and the UI showed "WIFI ADAPTER: SEARCHING" forever. Convert with
 * `mapEngineStatus` instead of spreading.
 */
export interface RawEngineStatus {
  scanning?: boolean;
  gps_locked?: boolean;
  wifi_ready?: boolean;
  security_detail?: SecurityDetailSource | null;
}

export function mapEngineStatus(raw: RawEngineStatus): Partial<EngineStatus> {
  const mapped: Partial<EngineStatus> = {};
  if (typeof raw.scanning === 'boolean') mapped.scanning = raw.scanning;
  if (typeof raw.gps_locked === 'boolean') mapped.gpsLocked = raw.gps_locked;
  if (typeof raw.wifi_ready === 'boolean') mapped.wifiReady = raw.wifi_ready;
  if (raw.security_detail === null || raw.security_detail === 'wlanapi'
      || raw.security_detail === 'netsh' || raw.security_detail === 'none') {
    mapped.securityDetail = raw.security_detail;
  }
  return mapped;
}

/**
 * What this rig can actually do (`capabilities` event).
 *
 * Each value is measured, never assumed: a confident wrong answer here is what
 * makes an empty capture look like a clean result.
 */
export interface FeatureCapability {
  ready: boolean;
  /**
   * Whether the feature's precondition was verified, not merely not ruled out.
   * A feature that could start but see nothing is ready and unconfirmed.
   * Absent from engines older than v2.0; read as confirmed.
   */
  confirmed?: boolean;
  /** Why it cannot run, when the hardware has said so. */
  blocked_by?: string;
  requires: string;
  note?: string;
  caveat?: string;
}

export interface EngineCapabilities {
  platform: string;
  platform_release?: string;
  python?: string;
  elevated: boolean;
  scapy: { available: boolean; version?: string; error?: string; hint?: string };
  npcap: {
    available: boolean | null;
    driver_files?: string[];
    service_present?: boolean;
    service_state?: string | null;
    hint?: string;
    note?: string;
  };
  raw_socket: { available: boolean; error?: string; hint?: string };
  interfaces: { name: string; description?: string | null; mac?: string | null }[];
  features: Record<string, FeatureCapability>;
  unavailable_features: string[];
  /** Ready but not confirmed. Absent from engines older than v2.0. */
  unconfirmed_features?: string[];
  /** Which bands the Wi-Fi adapter can tune. Absent from older engines: read as unknown. */
  wifi_bands?: WifiBands;
  summary: string;
}

/** Whether the adapter can tune a band, as the driver states it. */
export type BandSupportState = 'supported' | 'not_supported' | 'unknown';

export interface BandSupport {
  state: BandSupportState;
  /** What said so: the driver's band list, its radio types, or "none". */
  source: string;
  note?: string;
}

/**
 * The capability probe's per-band answer (`capabilities.wifi_bands`).
 *
 * 802.11ax is never read as 6 GHz: most Wi-Fi 6 adapters are not 6E. Only the
 * driver's own band list can make 6 GHz "supported".
 */
export interface WifiBands {
  adapter: string | null;
  source: string;
  bands: Partial<Record<'2.4 GHz' | '5 GHz' | '6 GHz', BandSupport>>;
  error?: string;
}

/**
 * A radio that has stopped scanning mid-survey (`scan_stalled`), until
 * `scan_resumed`. Recording carries on; what is missing is anything to record.
 */
export interface ScanStall {
  reason: string;
  message: string;
  /** WlanScan's refusal code as hex, when Windows refused the request. */
  error_code: string | null;
  cycles: number;
  seconds: number;
  /** The engine cannot tell whether the radio is scanning; an empty road looks the same. */
  unsure?: boolean;
}

/**
 * The scenario behind a simulated survey (`simulation_started` event).
 *
 * `route_has_turn` is here because it decides whether the rehearsal is worth
 * anything: a straight route is mirror-ambiguous, so the localizer cannot tell
 * which side of the road an access point is on, and a scenario that lost its
 * turn would quietly rehearse the estimator at its worst.
 */
export interface SimulationScenario {
  simulated: true;
  origin: { latitude: number; longitude: number };
  route_m: [number, number][];
  route_length_m: number;
  route_has_turn: boolean;
  speed_kmh: number;
  ap_count: number;
  radio_model: {
    reference_dbm_at_1m: number;
    reference_frequency_mhz: number;
    path_loss_exponent: number;
    shadowing_sigma_db: number;
    note: string;
  };
  aps: { bssid: string; ssid: string; encryption: string; frequency: number; note: string }[];
}

/**
 * Which network this machine is actually on (`net_context` event).
 *
 * This is the only place an IP can honestly be attached to an access point. A
 * beacon frame is layer 2 and carries no address, so for every AP except the
 * associated one there is nothing to show.
 *
 * `gateway_is_ap` is deliberately nullable and has three meanings:
 *   true  — the gateway answers on the BSSID we are associated with, so this
 *           access point *is* the gateway.
 *   false — we reach the gateway through this AP, but it answers on a different
 *           MAC. Normal for a bridged router or an enterprise deployment.
 *   null  — it could not be determined; nothing is claimed.
 */
export interface NetContext {
  connected: boolean;
  ssid: string | null;
  bssid: string | null;
  auth_type: string | null;
  cipher: string | null;
  radio_type: string | null;
  channel: number | null;
  rssi: number | null;
  rx_mbps: string | null;
  tx_mbps: string | null;
  interface: string | null;
  local_ip: string | null;
  subnet: string | null;
  gateway_ip: string | null;
  gateway_mac: string | null;
  gateway_is_ap: boolean | null;
  /** The wireless adapter and the default route are one path; null when not known. */
  same_adapter?: boolean | null;
  note: string;
  /**
   * Every wireless adapter, connected or not, with its own network. Absent from
   * an engine that predates it. `interface`/`ssid` above describe the one the
   * default route leaves from when one does.
   */
  wireless_adapters?: WirelessAdapter[];
  error?: string;
}

/** One wireless adapter, as `net_context.wireless_adapters` reports it. */
export interface WirelessAdapter {
  /** The name netsh knows it by, e.g. "Wi-Fi 2"; null when it could not be read. */
  interface: string | null;
  guid: string | null;
  description: string | null;
  connected: boolean;
  ssid: string | null;
  bssid: string | null;
  local_ip: string | null;
  /** Its network as Windows configured it, e.g. "10.20.0.0/22". */
  cidr: string | null;
  /** The default route leaves from this adapter: the network this machine is using. */
  default_route: boolean;
}

/**
 * A subnet this machine could sweep (`sweep_targets` event), with the adapter
 * it is on. `virtual` marks the host side of a hypervisor or VPN (VMware,
 * Hyper-V, WSL, a TUN/TAP driver): this machine's own networks, not the one
 * being audited, so the Sweep Configurator leaves them unticked.
 */
export interface SweepTarget {
  cidr: string;
  /** This machine's address on it. */
  address: string;
  /** The adapter's heading as `ipconfig` prints it, e.g. "Wireless LAN adapter Wi-Fi". */
  adapter: string | null;
  virtual: boolean;
  /** Carries the default route: the network this machine is using. */
  primary: boolean;
  /** The adapter's real network when it is wider than one sweep covers. */
  narrowed_from: string | null;
  /** An active default route's gateway is on it. Absent from an older engine. */
  has_gateway?: boolean;
  /**
   * Other adapters with an address in this range. Windows sends the sweep
   * through one adapter, the one `address` and `adapter` name; these are not
   * swept through. Absent from an older engine, which listed only the first.
   */
  also_on?: SharedRangeAdapter[];
}

/** An adapter on the same range as a sweep target, which the sweep does not go through. */
export interface SharedRangeAdapter {
  adapter: string | null;
  address: string;
  /** Its SSID, when it is a connected wireless adapter. */
  ssid: string | null;
  virtual: boolean;
  /**
   * A different network that uses the same range: its default route's gateway
   * or its SSID differs, or one adapter is virtual and the other is not. False
   * when nothing says so, which claims only that the range is swept once.
   */
  other_network: boolean;
}

/** Provenance and age of the CVE data (`cve_info` / `cve_update_complete`). */
/** What `join_network_completed` reports. Never carries the passphrase. */
export interface JoinResult {
  ok: boolean;
  ssid: string;
  family: string;
  bssid_requested: string | null;
  /** The radio Windows actually joined. It joins by SSID, so it may differ. */
  bssid_joined: string | null;
  bssid_matches: boolean | null;
  interface: string | null;
  ip: string | null;
  /** A `LOCKON-AUDIT-` profile this tool created, or the operator's own when reused. */
  profile_name: string | null;
  profile_created: boolean;
  reason: string | null;
  previous_ssid?: string | null;
}

export type JoinStage = 'profile' | 'connecting' | 'address';

export interface JoinState {
  status: 'idle' | 'joining' | 'done' | 'failed';
  ssid: string | null;
  stage: JoinStage | null;
  result: JoinResult | null;
  error: string | null;
}

export interface CveInfo {
  /**
   * `snapshot+seed` is the normal state after an update: a downloaded snapshot is
   * merged *over* the built-in seed rather than replacing it, because replacing
   * it dropped 14 of the seed's 23 entries — Heartbleed among them — while
   * reporting the data as current.
   */
  origin: 'snapshot+seed' | 'snapshot' | 'builtin';
  source: string;
  generated_at: string | null;
  age_days: number | null;
  stale: boolean;
  entry_count: number;
  product_count?: number;
  tracked_products?: string[];
  stale_after_days?: number;
  /**
   * What the update could not establish. A product that came back empty is
   * indistinguishable, from the matrix alone, from one with nothing known
   * against it — so these are stated rather than inferred, and `coverage_note`
   * names them.
   */
  empty_products?: string[];
  truncated_cpes?: string[];
  /** Per cut CPE: NVD's total, how many (the newest) were loaded, and how far back they reach. */
  truncation?: { cpe: string; total: number; loaded: number; oldest_loaded: string | null }[];
  unmapped_products?: string[];
  /**
   * Whether the downloaded ranges are compared across version lines. `false` is
   * data an earlier version downloaded: until UPDATE NOW replaces it, a range is
   * matched only in the version line it starts in, and Settings says so.
   * `null` (or absent, from an older engine) with no download.
   */
  compares_ranges?: boolean | null;
  coverage_note: string;
}

export interface ComPort {
  device: string;
  description: string;
}
