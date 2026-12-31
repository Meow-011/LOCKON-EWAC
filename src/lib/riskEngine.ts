/**
 * LOCKON EWAC — Risk assessment: one rule set, stated reasons
 *
 * This replaces five separate, disagreeing rule sets:
 *
 *   1. `engine/scanner/wifi.py` set a binary `is_vulnerable` (WPA1 = vulnerable).
 *   2. `missionStore` passed that straight through as `highRiskCount`, which
 *      became the report's headline "VULNERABLE APs" number.
 *   3. The PDF's per-AP table recomputed severity as
 *      `encryption === 'WEP' || encryption === 'OPEN'`, so a WPA1 network was
 *      counted in the headline figure and printed as `[LOW]` in the table on the
 *      same page.
 *   4. The PDF's per-host severity string-matched its own note text.
 *   5. `IntrusionPage.getPortIntel` had yet another port/CVE scale that never
 *      reached the PDF at all.
 *
 * Plus `vulnerability_results`, `RISK_THRESHOLDS` and `risk_score` all existed
 * and were never written, so the Reports page's LAN "vulnerable" count filtered
 * on a column that is always null and was therefore permanently zero.
 *
 * The contract here:
 *   - One function decides severity, for every subject type.
 *   - Every finding carries a `rationale` a reader can audit and a `methodology`
 *     id + version, so a label in a document can always be traced to a rule.
 *   - Findings carry a stable `fingerprint`, so a retest recognises the same
 *     issue rather than reporting it as new.
 *   - `confidence` is reported beside `severity`, never folded into it, so a
 *     reader gets both facts. For most rules severity is genuinely independent
 *     of confidence: an exposed Telnet port is scored the same whether it was
 *     found by one probe or ten.
 *
 *     The rogue-AP rule is the documented exception. Its verdict
 *     (SUSPECTED/LIKELY/CONFIRMED) comes from indicator scoring in
 *     `engine/scanner/evil_twin.py` and it scales the score as well as the
 *     confidence, so a SUSPECTED rogue lands at MEDIUM and a CONFIRMED one at
 *     CRITICAL. That is deliberate rather than an oversight. The headline
 *     figure became confidence-aware in version 7 (SUSPECTED is held out of
 *     it), but the per-row labels, map colours and the severity tables are
 *     still read by severity alone, and a red marker on an access point that
 *     is merely suspected costs more credibility than the finding is worth.
 *     So the ladder stays.
 *
 *     Both the ladder and the bands are published by `describeMethodology()`
 *     and printed in the report's method appendix, so a reader can audit this
 *     rather than take it on trust.
 *
 * Scores are 0-100 and map to levels through SEVERITY_BANDS. The bands are
 * exported so the report can print the scale it used.
 */

export type Severity = 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type Confidence = 'SUSPECTED' | 'LIKELY' | 'CONFIRMED';
export type SubjectType = 'AP' | 'HOST' | 'CLIENT' | 'NETWORK';

export const METHODOLOGY_ID = 'lockon-risk';

/**
 * Bump this whenever a change here would make the same archive produce a
 * different label, score or count.
 *
 * The report prints this version as the rule set in force, and every finding
 * records it in `methodology`. Two documents that disagree while claiming the
 * same version are worse than the defect that caused the disagreement, so the
 * number has to move with the behaviour. `fingerprint()` deliberately excludes
 * it, so a retest still matches findings recorded under an earlier version.
 *
 * Version history:
 *
 *  1. Initial single rule set, replacing five disagreeing ones.
 *  2. `summarise()` returns `worst: null` for an empty finding set instead of
 *     `'INFO'`. An archive with nothing to assess printed "Highest severity
 *     present: INFO" — a verdict where none was possible, indistinguishable from
 *     a real assessment whose worst finding was informational.
 *     `severityForSubject()` is nullable for the same reason. No score, band or
 *     rule changed, so a non-empty archive produces identical labels to v1.
 *
 *     Shipped alongside three report-side corrections that do not affect this
 *     rule set but do change the document: WPS is reported as "not measured"
 *     rather than "not advertised" (the scan that produces it is unreachable, so
 *     the old wording asserted an observation that never happened); the cover no
 *     longer prints a hardcoded `OP-LOCKON [AUTHORIZED]`; and localization
 *     confidence is no longer rescaled, which had printed the least certain
 *     estimate the tool can produce as "100%".
 *  3. Counts are deduplicated, and two sources of findings changed. No band,
 *     rule or score in this file moved, but the same archives now produce
 *     different totals, so the version has to move with them:
 *
 *       - Findings, access-point and host totals, the WPS and rogue-AP tables and
 *         POSITIONS are deduplicated by `fingerprint` / BSSID / IP across
 *         the archives in one export. A multi-archive export previously counted a
 *         device once per archive, so two surveys of one estate doubled the
 *         headline risk figure.
 *       - CVE matching no longer accepts a substring of a version string, and
 *         entries can declare the release that fixed them, so a patched host in a
 *         keyed line is no longer asserted vulnerable. Expect fewer, better
 *         founded CRITICAL and HIGH findings.
 *       - Rogue-AP verdicts now survive into the archive instead of being
 *         discarded after first sighting, so rogue findings that were previously
 *         missing appear. Expect more of them.
 *  4. A `service_config` category, so the deep inspection modules reach the
 *     document at all. Their results previously lived in component state and
 *     were never written to `findings` or into an archive, so an operator could
 *     watch an unauthenticated Redis appear on screen at CRITICAL while the PDF
 *     for that host raised nothing.
 *
 *     Severity for these is decided here rather than taken from the engine,
 *     which hardcodes its own per check and puts CWE identifiers and the string
 *     "N/A" in a field named `cve`. Checks that demonstrate access are
 *     CONFIRMED; checks that read a version banner are SUSPECTED and say so. An
 *     observation this rule set does not recognise is still reported, at the
 *     lowest reportable score with its severity explicitly unassessed, so it can
 *     never reach the headline figure on a label nothing here produced.
 *
 *     Extended in the same pass to cover SMB and directory enumeration:
 *     `smb_v1_enabled` (85, CONFIRMED — the dialect was negotiated, so it is
 *     observed rather than inferred, but it is a reachable configuration and not
 *     a demonstrated compromise, which is why it sits below the CRITICAL floor)
 *     and `http_enumerated_path` (20, SUSPECTED — an image directory and an
 *     unauthenticated admin console look identical from here).
 *
 *     `ServiceObservation.detail` also joins the fingerprint, so one rule can
 *     fire more than once against the same host and port. Only directory
 *     enumeration uses it; no fingerprint produced by an earlier version
 *     changes, because no earlier observation carried a detail.
 *  5. v2.0: the tool stops attacking, and two sources of findings change.
 *
 *       - The web exposure check proves each file from its content before
 *         reporting it, so its findings are CONFIRMED and graded per file
 *         (`web_exposure_critical|high|medium|low`) instead of one LIKELY
 *         score for any path that answered 200. The old `http_exposed_secret`
 *         and `http_enumerated_path` rules stay, for archives written before.
 *       - A factory default login accepted during an opt-in DEEP sweep is
 *         reported once per service. The engine has always sent these as a
 *         list and the frontend read a single object, so they never reached
 *         the document; expect them to appear. Recovered credentials from the
 *         removed vault are no longer an input.
 *  6. LAN results that were measured and never scored. Expect more findings;
 *     none produced by version 5 changes its fingerprint or its score.
 *
 *       - The DEEP sweep's TLS check (`host.ssl_cert`) is scored like the
 *         on-demand inspection, and the two dedupe by fingerprint.
 *       - `tls_signature_sha1`, `tls_certificate_expiring` (under 30 days) and
 *         `tls_certificate_not_yet_valid`.
 *       - Shares an anonymous SMB session reached, one finding per share.
 *       - Rogue DHCP (SUSPECTED) and the flat-network inference (LOW,
 *         SUSPECTED), as NETWORK findings against the swept range.
 *       - UDP ports by UDP rules (`EXPOSED_UDP_RULES`); a TCP rule no longer
 *         matches a UDP port of the same number.
 *       - `web_cleartext_login` and `web_http_no_https_redirect`.
 *       - Every SMB, TLS and trace result of a sweep is archived, not the last.
 *  7. Counts that a reviewer can defend. Expect a much smaller headline figure
 *     on the same archives.
 *
 *       - The headline (`summarise().significant`) counts CRITICAL and HIGH
 *         findings that are not SUSPECTED. SUSPECTED ones are counted apart
 *         (`toVerify`) and printed as needing verification, so the rogue-AP
 *         ladder above is no longer the only thing keeping a guess out of it.
 *       - The headline counts an access-point issue once per network: twelve
 *         radios broadcasting one open guest SSID are one issue to fix. The
 *         per-severity table still lists every access point.
 *       - CVEs are one finding per port (and per kind of evidence) instead of
 *         one per CVE, listing every CVE in the rationale with the banner they
 *         were matched from. A single old web server produced thirty-five
 *         HIGH/CRITICAL rows; it is one finding now. Fingerprints change to
 *         `service_cve|<port>`, so a retest against a baseline taken under an
 *         earlier version lists the old per-CVE rows as gone once.
 *       - A banner match the engine marks `possibly_backported` (the banner names
 *         a distribution, which patches without changing the version) stays
 *         SUSPECTED, as before, but is its own finding with the distribution's
 *         reason, rather than being worded as an operating-system inference.
 *       - Port-only rules claim only what a port probe shows. Redis, MongoDB,
 *         Elasticsearch and VNC were HIGH on the strength of "often has no
 *         password", which nothing tested; they are MEDIUM and say so. When a
 *         service check later demonstrates the problem on the same port
 *         (`redis_no_auth`, `telnet_cleartext`, `mysql_exposed`), the port-only
 *         finding is dropped instead of counting the same exposure twice.
 *  8. The security mode is read from the cipher and key management as well as
 *     the family, because the family alone hid three weaker configurations that
 *     a review of real survey data found in quantity:
 *
 *       - A WPA2 network whose pairwise ciphers include TKIP, or that still
 *         offers WPA1 beside WPA2 (`auth_type` "WPA/WPA2-…"), is its own rule,
 *         `WPA2TKIP` (55, MEDIUM, CONFIRMED from the beacon). It was scored as
 *         plain WPA2 and raised nothing; one real survey had 548 of them.
 *       - A WPA2 network offering TKIP alone is scored by the WPA1/TKIP rule.
 *       - WPA3 transition mode is scored as WPA2 (`WPA3TRANSITION`, 10, no
 *         finding): it still accepts a WPA2-PSK client, so "resists offline
 *         dictionary attack" was not true of it.
 *       - Enhanced Open (`OWE`, 30, LOW): traffic is encrypted per client, but
 *         anyone in range can join. It was "not assessed" or counted as WPA2.
 *
 *     Every other mode keeps its rule key, so its fingerprint does not change.
 *  9. WPS is scored by the version the beacon advertises. Since v2.0.7 WPS is
 *     read from every beacon, and a real 64-minute drive found 118 access
 *     points advertising it, 115 of them not locked. Every one of those was
 *     HIGH under a rationale saying the PIN was "effectively recoverable", and
 *     they were 115 of that report's 163 CRITICAL and HIGH findings. The beacon
 *     does not support that: AP Setup Locked says only whether the access point
 *     is locked at the moment it was heard, not that it has no lockout, and it
 *     does not show whether the PIN method is enabled at all.
 *
 *       - WPS 2.0 or later, not locked: 55, MEDIUM, CONFIRMED (WPS being
 *         advertised is what is confirmed). Wi-Fi Simple Configuration 2.0
 *         makes a PIN brute-force lockout mandatory; firmware varies and some
 *         chipsets are open to offline PIN recovery, which the rationale says.
 *       - WPS 1.0, or no version (an archive from before the beacon parser
 *         read the WFA Version2 subelement), not locked: 75, HIGH as before,
 *         with a rationale that claims no more than the beacon shows.
 *       - Locked: 35, LOW, unchanged.
 *
 *     The fingerprint is still `AP|<bssid>|wps`, so a retest matches a finding
 *     recorded under an earlier version and reports its severity change rather
 *     than a new finding.
 * 10. The open half of an Enhanced Open transition pair is its own rule,
 *     `OWE_TRANSITION_OPEN` (60, MEDIUM, CONFIRMED from the beacon). Transition
 *     mode runs an open BSS beside an OWE one under one name, and each beacon
 *     carries the Wi-Fi Alliance's OWE Transition Mode element naming the other;
 *     the engine reads it into `owe_transition_bssid`. A client that can do OWE
 *     is moved to the encrypted half, so the open half carries only the clients
 *     that cannot -- whose traffic is readable, which is why it is not zero --
 *     but it was scored 95, CRITICAL, as though nobody on the network could have
 *     been encrypted. On a real drive every one of the 12 OWE BSSIDs sat on an
 *     access point that also had a hidden open BSSID, and all 22 hidden open
 *     ones were scored CRITICAL; that archive predates the element being read.
 *
 *     The open half is recognised from its own element or from the OWE half's
 *     element naming it (`pairOweTransitions`). An archive written before the
 *     element was read carries neither and is scored OPEN, as before. The
 *     fingerprint keeps the OPEN key (`AP|<bssid>|encryption|OPEN`), so a
 *     retest matches the finding recorded under an earlier version and reports
 *     its severity change rather than a new finding.
 * 11. The web exposure check's debugger consoles, and its own remedies. No
 *     score of an earlier observation changes: the new codes were not sent
 *     before.
 *
 *       - `web_debug_console` (80, HIGH, CONFIRMED): a Werkzeug debugger
 *         console served at /console, which runs code once its PIN is entered.
 *       - `web_debug_console_open` (95, CRITICAL, CONFIRMED): one whose page
 *         says it trusts the visitor without a PIN, so anyone who reaches it
 *         can run code.
 *       - A web finding keeps the remedy the engine wrote for that file (rotate
 *         the keys in an .env, revoke an SSH key) instead of the rule's general
 *         one. The rule's remedy stands when the engine sent none.
 * 12. HTTP Basic authentication over plain HTTP, `web_cleartext_basic_auth`
 *     (50, MEDIUM, CONFIRMED). The web exposure check reads the root of a
 *     plain-HTTP service, and the one page on the same host it redirects to;
 *     a 401 there whose WWW-Authenticate offers Basic means a browser that logs
 *     in sends the user name and password with every request, base64-encoded.
 *     One finding per port, fingerprinted `<port>:web_cleartext_basic_auth`.
 *     No score of an earlier observation changes: the code was not sent before.
 * 13. SMB results a DEEP sweep read, and the wording of an advisory inferred
 *     from a banner. No score of an earlier observation changes: the record was
 *     not sent before, and the wording moves no score, confidence or fingerprint.
 *
 *       - The DEEP sweep's SMB read (`host.smb`: whether signing is required,
 *         whether SMBv1 is accepted) is scored like the on-demand SMB check,
 *         and the two dedupe by fingerprint. Before, only that check read
 *         either, so a sweep never reported them.
 *       - An advisory inferred from a banner (vsftpd 2.3.4, Redis 5.0, an
 *         OpenSSL named over plain HTTP; no `inferred_from`) is worded as the
 *         version the port reported, with the engine's basis, rather than as an
 *         inference from the operating system; one reported on another port
 *         than the one it was read on says where it was read.
 */
export const METHODOLOGY_VERSION = 13;

/** Score -> level. Printed in the report so a severity label can be checked. */
export const SEVERITY_BANDS: { min: number; level: Severity }[] = [
  { min: 90, level: 'CRITICAL' },
  { min: 70, level: 'HIGH' },
  { min: 40, level: 'MEDIUM' },
  { min: 15, level: 'LOW' },
  { min: 0, level: 'INFO' },
];

export function scoreToSeverity(score: number): Severity {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  return (SEVERITY_BANDS.find(b => clamped >= b.min)?.level) ?? 'INFO';
}

export const SEVERITY_ORDER: Record<Severity, number> = {
  CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0,
};

export interface Finding {
  subject_type: SubjectType;
  subject_id: string;
  category: string;
  title: string;
  severity: Severity;
  risk_score: number;
  confidence: Confidence;
  /** Why this was assessed the way it was. Never empty. */
  rationale: string;
  methodology: string;
  remediation?: string;
  fingerprint: string;
  is_simulated?: boolean;
  /**
   * The network (SSID) an access-point finding belongs to, when it has one.
   * Not stored: it only lets `summarise()` count one issue per network rather
   * than one per radio. Absent for hidden networks, which are counted per
   * access point because nothing says two of them are the same network.
   */
  network?: string;
}

function fingerprint(subjectType: SubjectType, subjectId: string, category: string, key = ''): string {
  // Stable across runs: identity is the subject plus what the issue is, never a
  // timestamp or a score, so a retest matches the same row.
  return [subjectType, subjectId.toUpperCase(), category, key].filter(Boolean).join('|');
}

function methodologyTag(rule: string) {
  return `${METHODOLOGY_ID}@${METHODOLOGY_VERSION}/${rule}`;
}

// ── Access points ───────────────────────────────────────────────────────────

/**
 * Encryption scoring. Single source for both the headline count and the per-row
 * severity, which is what stops the PDF contradicting itself.
 *
 * Exported so the CRITERIA panel can print these rows rather than a copy of
 * them; nothing outside this file may score with it.
 *
 * WPA, WPAPSK and WPA2TKIP each cover networks that offer TKIP and networks
 * that do not. What is written here is true of all of them; a finding adds what
 * its own beacon showed (`encryptionRuleText`).
 */
export const ENCRYPTION_RULES: Record<string, { score: number; title: string; rationale: string; remediation: string }> = {
  OPEN: {
    score: 95,
    title: 'Unencrypted network',
    rationale: 'The network broadcasts with no encryption, so all traffic is readable by anyone in radio range and no credential is needed to join.',
    remediation: 'Enable WPA2-Enterprise or WPA3. If an open network is required for guests, isolate it from internal networks and force a captive portal with client isolation.',
  },
  WEP: {
    score: 92,
    title: 'WEP encryption (broken)',
    rationale: 'WEP is cryptographically broken; the key can be recovered from passively captured traffic in minutes regardless of its length or complexity.',
    remediation: 'Replace with WPA2-AES or WPA3 immediately. WEP-only hardware should be retired.',
  },
  WPA: {
    score: 72,
    title: 'WPA1 or TKIP-only encryption (deprecated)',
    rationale: 'WPA1, and TKIP, the cipher it was made for, are deprecated and no longer considered adequate. Both fall short of WPA2 with AES.',
    remediation: 'Reconfigure for WPA2-AES at minimum; prefer WPA3 where the hardware supports it.',
  },
  WPAPSK: {
    score: 72,
    title: 'WPA1 or TKIP-only encryption (deprecated)',
    rationale: 'WPA1, and TKIP, the cipher it was made for, are deprecated and no longer considered adequate. Both fall short of WPA2 with AES.',
    remediation: 'Reconfigure for WPA2-AES at minimum; prefer WPA3 where supported.',
  },
  WPA2: {
    score: 10,
    title: 'WPA2 encryption',
    rationale: 'WPA2-AES is currently acceptable. It remains exposed to offline dictionary attack on a captured handshake, so passphrase strength is what carries the risk.',
    remediation: 'Ensure a long random passphrase, or move to WPA3 / WPA2-Enterprise to remove the offline-cracking exposure.',
  },
  WPA2PSK: {
    score: 10,
    title: 'WPA2-PSK encryption',
    rationale: 'WPA2-AES is currently acceptable. A pre-shared key remains exposed to offline dictionary attack on a captured handshake.',
    remediation: 'Ensure a long random passphrase, or move to WPA3 / WPA2-Enterprise.',
  },
  WPA3: {
    score: 0,
    title: 'WPA3 encryption',
    rationale: 'WPA3 with SAE is the current standard and is not vulnerable to offline dictionary attack on a captured handshake.',
    remediation: 'No action required.',
  },
  WPA3SAE: {
    score: 0,
    title: 'WPA3-SAE encryption',
    rationale: 'WPA3 with SAE is the current standard and resists offline dictionary attack.',
    remediation: 'No action required.',
  },
  WPA2TKIP: {
    score: 55,
    title: 'Legacy TKIP or WPA1 still accepted',
    rationale: 'Current clients join this network with WPA2 or WPA3, but it keeps a deprecated path open beside them, and a client can still join through it.',
    remediation: 'Set the network to WPA2-AES (CCMP) only, or WPA3. Retire any client that needs WPA1 or TKIP.',
  },
  WPA3TRANSITION: {
    score: 10,
    title: 'WPA3 transition mode',
    rationale: 'WPA3 transition mode still accepts WPA2-PSK clients, so a handshake captured from one of them remains exposed to offline dictionary attack. It is as strong as its WPA2 side, which is acceptable with a long random passphrase.',
    remediation: 'Switch to WPA3-only once every client supports it; until then keep a long random passphrase.',
  },
  OWE: {
    score: 30,
    title: 'Enhanced Open (OWE), no authentication',
    rationale: 'Traffic is encrypted per client, so it cannot be read passively, but the network asks for no credential: anyone in radio range can join it.',
    remediation: 'Treat it as a guest network: isolate it from internal networks and enable client isolation.',
  },
  /*
    Between OWE (30) and OPEN (95). A client that supports Enhanced Open is
    moved to the encrypted half, so most traffic on a modern estate is
    encrypted; a client that does not -- older phones and laptops, most IoT --
    joins this half and is sent in cleartext. That is a weaker path kept open
    beside a sound one, the shape of WPA2TKIP (55), and worse than it, since the
    weak path here has no encryption at all; but not the network-wide exposure
    WPA1 (72) or OPEN (95) is.
  */
  OWE_TRANSITION_OPEN: {
    score: 60,
    title: 'Open half of an Enhanced Open (OWE) transition pair',
    rationale: 'The beacon pairs this open network with an Enhanced Open (OWE) one under transition mode, so a client that supports OWE is moved to the encrypted network. A client that does not support it joins this open half, where its traffic is readable by anyone in radio range and no credential is asked.',
    remediation: 'Switch to OWE only once the clients that use the network support it. Until then treat it as a guest network: isolate it from internal networks and enable client isolation.',
  },
};

/**
 * An encryption rule scoring below this raises no finding: the mode is
 * acceptable, and a row saying so under every WPA2 network would bury the rest.
 */
export const ENCRYPTION_FINDING_MIN_SCORE = 15;

/**
 * A security mode the adapter reported and no rule above covers. Reported
 * rather than dropped, at the lowest reportable score, and SUSPECTED because
 * nothing about it was assessed.
 */
export const UNRECOGNISED_ENCRYPTION_RULE = {
  score: 20,
  confidence: 'SUSPECTED' as Confidence,
  title: 'Unrecognised security configuration',
  remediation: 'Confirm the AP configuration by hand.',
};

export function unrecognisedEncryptionRationale(mode: unknown): string {
  return `The adapter reported a security mode ('${mode}') this tool does not have a rule for, so it could not be assessed. Verify manually.`;
}

/**
 * How `encryptionRuleKey` picks a rule, in the order it checks, each with an
 * input that takes that branch. The CRITERIA panel prints these; the risk tests
 * run every example through `encryptionRuleKey`, so a branch that changes
 * without its sentence fails there.
 *
 * `check` is the same branch in a few words, for the decision boxes of the
 * panel's flowchart, and `reads` names what in the beacon it looks at. Neither
 * decides anything: `encryptionRuleKey` does, and the last step is the one that
 * applies when no other changed the family's own answer.
 */
export const ENCRYPTION_RULE_SELECTION: {
  when: string;
  check: string;
  reads: readonly ('family' | 'key management' | 'cipher' | 'OWE pair')[];
  example: { encryption: string; auth_type?: string; cipher?: string; owe_transition_bssid?: string };
  rule: string;
}[] = [
  {
    when: 'The key management is OWE (or the family is), whatever family another source guessed.',
    check: 'Key management (or family) is OWE',
    reads: ['family', 'key management'],
    example: { encryption: 'WPA2', auth_type: 'OWE', cipher: 'CCMP' },
    rule: 'OWE',
  },
  {
    when: 'A WPA2 family whose pairwise ciphers include TKIP and no AES cipher (CCMP or GCMP) is scored as WPA1/TKIP.',
    check: 'WPA2 family, TKIP and no AES cipher',
    reads: ['family', 'cipher'],
    example: { encryption: 'WPA2', auth_type: 'WPA2-Personal', cipher: 'TKIP' },
    rule: 'WPA',
  },
  {
    when: 'A WPA2 or WPA3 family that still lists TKIP beside AES, or whose key management offers WPA1 beside WPA2 ("WPA/WPA2-..."), whatever the cipher, is a legacy path still accepted.',
    check: 'TKIP beside AES, or WPA/WPA2 key management',
    reads: ['family', 'cipher', 'key management'],
    example: { encryption: 'WPA2', auth_type: 'WPA/WPA2-Personal', cipher: 'CCMP+TKIP' },
    rule: 'WPA2TKIP',
  },
  {
    when: 'A WPA3 family whose key management says transition is scored as its WPA2 side.',
    check: 'WPA3 family, transition key management',
    reads: ['family', 'key management'],
    example: { encryption: 'WPA3', auth_type: 'WPA3-Personal (WPA2 transition)', cipher: 'CCMP' },
    rule: 'WPA3TRANSITION',
  },
  {
    when: 'An open network that the OWE Transition Mode element pairs with an OWE network, from its own beacon or from the OWE network\'s naming it, is the open half of a transition pair.',
    check: 'Open, and paired with an OWE network',
    reads: ['family', 'OWE pair'],
    example: { encryption: 'OPEN', auth_type: 'Open', cipher: 'None', owe_transition_bssid: '00:11:22:33:44:56' },
    rule: 'OWE_TRANSITION_OPEN',
  },
  {
    when: 'Otherwise the family alone decides, upper-cased with dashes, underscores and spaces removed, whatever the key management: a WPA2-Enterprise network is scored by the WPA2 rule. An archive without key management or cipher is always scored this way.',
    check: 'Otherwise: the family name alone',
    reads: ['family'],
    example: { encryption: 'WPA2', auth_type: 'WPA2-Enterprise', cipher: 'CCMP' },
    rule: 'WPA2',
  },
];

const hasCipher = (cipher: string, name: string) =>
  cipher.split('+').some(c => c.trim() === name);

const hasAes = (cipher: string) => ['CCMP', 'CCMP-256', 'GCMP', 'GCMP-256'].some(c => hasCipher(cipher, c));

/**
 * What a finding under an encryption rule says: the rule's own text, and for
 * the three rules that cover networks with and without TKIP, what this beacon
 * showed. Only words: the score, the remedy and the fingerprint are the rule's
 * whatever the ciphers.
 *
 * Every network accepting WPA1 was told that a client can join with TKIP: in one
 * real database, 498 access points that offered only AES (review of the v2.1.5
 * candidate). The sentence on group traffic went
 * with it: the group cipher is never read.
 *
 * The titles are what the report groups access points by, so there is one for
 * each thing that can be said, and within one a longer reason starts with the
 * shorter one (`groupFindings`).
 */
export function encryptionRuleText(
  key: string, encryption?: string | null, authType?: string | null, cipher?: string | null,
): { title: string; rationale: string } {
  const { title, rationale } = ENCRYPTION_RULES[key];
  const ciphers = (cipher ?? '').toUpperCase();
  const tkip = hasCipher(ciphers, 'TKIP');
  const aes = hasAes(ciphers);
  const notRead = 'Neither TKIP nor AES was read as its cipher, so whether it offers TKIP is not known.';
  if (key === 'WPA' || key === 'WPAPSK') {
    if (normEnc(encryption ?? undefined).startsWith('WPA2')) {
      return {
        title: 'WPA2 with TKIP only (deprecated)',
        rationale: `${rationale} This is a WPA2 network whose beacon offers TKIP, which has known practical attacks, and no AES.`,
      };
    }
    if (tkip) {
      return {
        title: 'WPA1/TKIP encryption (deprecated)',
        rationale: `${rationale} The beacon offers TKIP, which has known practical attacks.${aes ? ' AES is offered beside it.' : ''}`,
      };
    }
    return aes
      ? {
        title: 'WPA1 encryption, AES only (deprecated)',
        rationale: `${rationale} The beacon offers AES and no TKIP, so the attacks on TKIP do not apply, but the network still runs WPA1, which WPA2 replaced.`,
      }
      : { title: 'WPA1 encryption (deprecated)', rationale: `${rationale} ${notRead}` };
  }
  if (key === 'WPA2TKIP') {
    if (tkip) {
      const wpa1 = (authType ?? '').toUpperCase().startsWith('WPA/WPA2');
      return {
        title: 'Legacy TKIP still accepted',
        rationale: `${rationale} The beacon offers TKIP, a deprecated cipher with known practical attacks.${wpa1 ? ' It accepts WPA1 as well, which WPA2 replaced.' : ''}`,
      };
    }
    return aes
      ? {
        title: 'WPA1 still accepted, with AES',
        rationale: `${rationale} WPA1, which WPA2 replaced, is still accepted, with AES: the beacon offers no TKIP, so the attacks on TKIP do not apply.`,
      }
      : {
        title: 'WPA1 still accepted, cipher not read',
        rationale: `${rationale} WPA1, which WPA2 replaced, is still accepted. ${notRead}`,
      };
  }
  return { title, rationale };
}

/**
 * The rule a security mode is scored by, from the family and, when the engine
 * sent them, the key management and pairwise ciphers read from the beacon.
 *
 * Without `auth_type` and `cipher` (an older archive, a fallback scan) the
 * family alone decides, exactly as before version 8.
 *
 * `oweTransitionBssid` is the OWE network an open one is paired with in
 * Enhanced Open transition mode (`owe_transition_bssid`, see
 * `pairOweTransitions`); it decides only for an open network.
 */
export function encryptionRuleKey(
  encryption?: string | null, authType?: string | null, cipher?: string | null, oweTransitionBssid?: string | null,
): string {
  const enc = normEnc(encryption ?? undefined);
  const auth = (authType ?? '').toUpperCase();
  const ciphers = (cipher ?? '').toUpperCase();
  // The key management decides: an archive written before OWE had a family
  // carries another source's guess (WPA2) beside auth_type "OWE".
  if (enc === 'OWE' || auth.trim() === 'OWE') return 'OWE';
  const wpa2 = enc === 'WPA2' || enc === 'WPA2PSK';
  const wpa3 = enc === 'WPA3' || enc === 'WPA3SAE';
  if (wpa2 || wpa3) {
    const tkip = hasCipher(ciphers, 'TKIP');
    const aes = hasAes(ciphers);
    if (wpa2 && tkip && !aes) return 'WPA';
    if (tkip || auth.startsWith('WPA/WPA2')) return 'WPA2TKIP';
    if (wpa3 && auth.includes('TRANSITION')) return 'WPA3TRANSITION';
  }
  if (enc === 'OPEN' && typeof oweTransitionBssid === 'string' && oweTransitionBssid.trim()) return 'OWE_TRANSITION_OPEN';
  return enc;
}

function normEnc(value?: string): string {
  return (value || '').toUpperCase().replace(/[-_\s]/g, '');
}

/**
 * Rules whose finding keeps an earlier rule's fingerprint key, because it is
 * the same issue re-rated: an open half of an OWE transition pair was scored
 * as OPEN before rule set 10, and a retest has to match that finding.
 */
const FINGERPRINT_KEY: Record<string, string> = { OWE_TRANSITION_OPEN: 'OPEN' };

/**
 * The access points with each open half of an OWE transition pair marked.
 *
 * Both halves of a pair carry the OWE Transition Mode element naming the other,
 * and the engine stores it as `owe_transition_bssid`. Normally the open half
 * names its OWE twin itself; where only the OWE half's element was read, the
 * open half it names gets `owe_transition_bssid` from it here, so either
 * direction reaches `encryptionRuleKey`. Only an open record lacking the field
 * is changed, and only as a copy; with nothing to pair, the same array comes back.
 */
export function pairOweTransitions<T>(aps: readonly T[]): T[] {
  const named = new Map<string, string>();
  for (const ap of aps as any[]) {
    const target = typeof ap?.owe_transition_bssid === 'string' ? ap.owe_transition_bssid.trim().toUpperCase() : '';
    if (target && encryptionRuleKey(ap?.encryption, ap?.auth_type) === 'OWE' && typeof ap?.bssid === 'string') {
      named.set(target, ap.bssid);
    }
  }
  if (!named.size) return aps as T[];
  let changed = false;
  const out = (aps as any[]).map(ap => {
    const owe = typeof ap?.bssid === 'string' ? named.get(ap.bssid.trim().toUpperCase()) : undefined;
    if (!owe || normEnc(ap?.encryption) !== 'OPEN' || (typeof ap?.owe_transition_bssid === 'string' && ap.owe_transition_bssid.trim())) {
      return ap;
    }
    changed = true;
    return { ...ap, owe_transition_bssid: owe };
  });
  return changed ? out : aps as T[];
}

/**
 * The severity this rule set gives a security mode, for a badge on screen.
 *
 * The UI used to keep its own encryption table, and it disagreed with this one.
 * `ScanFeed` drew WEP in HIGH's orange while the rules score it 92 — CRITICAL —
 * and gave WPA1 the same neutral grey as WPA2, though it scores 72 and is
 * reported as HIGH. `TargetDrawer`, in a panel headed THREAT ASSESSMENT, painted
 * everything that was not OPEN or WEP green, so a WPA1 network read as safe on
 * screen and as HIGH in the report built from the same row.
 *
 * That is the defect this module was consolidated to end: five rule sets that
 * agreed on severity and disagreed on everything else, one of which produced a
 * PDF calling a WPA1 network vulnerable in its headline and LOW in its table.
 * A second table in the UI is the same mistake in a different surface, so there
 * is no second table — the badge asks the rules.
 *
 * Returns **null when the mode could not be read or is not recognised**, which
 * the caller must render as "not assessed" rather than as safe. An adapter that
 * reported nothing and a network that is genuinely fine are different findings,
 * and green is a claim.
 */
export function severityForEncryption(
  value?: string | null, authType?: string | null, cipher?: string | null, oweTransitionBssid?: string | null,
): Severity | null {
  const enc = encryptionRuleKey(value, authType, cipher, oweTransitionBssid);
  if (!enc || enc === 'UNKNOWN') return null;
  const rule = ENCRYPTION_RULES[enc];
  if (rule) return scoreToSeverity(rule.score);
  // An unrecognised mode is reported by `assessAccessPoint` at 20 / SUSPECTED
  // rather than dropped, and the badge has to match that rather than fall
  // through to a neutral colour.
  return scoreToSeverity(UNRECOGNISED_ENCRYPTION_RULE.score);
}

export interface ApInput {
  bssid: string;
  ssid?: string;
  encryption?: string;
  /** Key management as the engine names it, e.g. "WPA3-Personal (WPA2 transition)". */
  auth_type?: string;
  /** Pairwise ciphers, strongest first, e.g. "CCMP+TKIP". */
  cipher?: string;
  /**
   * The OWE network an open one is paired with in Enhanced Open transition
   * mode, from the OWE Transition Mode element (rule set 10). See
   * `pairOweTransitions`.
   */
  owe_transition_bssid?: string;
  vendor?: string;
  channel?: number;
  band?: string;
  wps_enabled?: boolean;
  wps_locked?: boolean;
  /**
   * The WPS version the beacon advertises, e.g. "2.0". The beacon parser
   * reports "1.0" when there is no WFA Version2 subelement; absent means an
   * archive written before the version was read. See `wpsVersion2OrLater`.
   */
  wps_version?: string | null;
  is_evil_twin?: boolean;
  /** From the engine's rogue-AP scoring: CLEAR | SUSPECTED | LIKELY | CONFIRMED */
  rogue_verdict?: string;
  rogue_score?: number;
  rogue_indicators?: { code: string; weight: number; detail: string }[];
  /**
   * Stations associated with this AP, from the BSS Load information element.
   *
   * `undefined` means the adapter published no count, which is not the same as
   * zero and must never be reported as one. Most adapters and most scans do not
   * report it at all.
   */
  connected_stations?: number;
  simulated?: boolean;
  is_simulated?: number;
}

/**
 * Exposure evidence for a network whose traffic is readable: whether anything
 * was actually on it.
 *
 * Why this is here rather than in the report layer. Every OPEN network scores 95
 * and lands on CRITICAL, so a survey of a campus produces a page of identical
 * CRITICAL rows — measured on this rig, 72 of them in one archive, all at score
 * 95 — and the findings table sorts by score, which cannot separate them. A
 * reader is handed a list and no order to work in. Whether devices were
 * associated is the one observation that distinguishes "a door is unlocked" from
 * "a door is unlocked and people are walking through it", so it belongs in the
 * rationale, which is the field a reader audits.
 *
 * **It deliberately does not change the score.** An unlocked network is equally
 * misconfigured whether or not anyone is on it, and scoring a busy one higher
 * would mean scoring a quiet one lower — which is not true, and would move the
 * severity of an existing finding without the rule set changing. It changes what
 * a reader does first, not what the tool asserts.
 *
 * Returns '' when no count was published. "This AP does not report a station
 * count" and "no devices are on this AP" are different observations, and
 * stating the second from the first is exactly the class of untruth this rule
 * set exists to prevent.
 */
function exposureEvidence(stations?: number): string {
  if (typeof stations !== 'number' || !Number.isFinite(stations) || stations < 0) return '';
  if (stations === 0) {
    return ' No device was associated with it while the survey was within radio range.'
      + ' A survey is a short pass, so this is not evidence the network is unused —'
      + ' it does mean nobody was observed relying on it at the time.';
  }
  const devices = stations === 1 ? '1 device was' : `${stations} devices were`;
  return ` ${devices} associated with it during the survey, so this is an exposure`
    + ' in use rather than a latent misconfiguration.';
}

/**
 * Whether an advertised WPS version is 2.0 or later.
 *
 * The beacon parser states the version from the WFA Version2 subelement and
 * falls back to the frozen 0x104A attribute, which reads "1.0", when there is
 * none. Absent or unreadable is treated as 1.0: nothing shows the access point
 * implements the 2.0 lockout requirement.
 */
export function wpsVersion2OrLater(version?: string | null): boolean {
  const v = wpsVersionText(version);
  return v !== null && Number(v.split('.')[0]) >= 2;
}

/** The advertised version as "major.minor", or null when absent or unreadable. */
function wpsVersionText(version?: string | null): string | null {
  const m = /^\s*(\d+)(?:\.(\d+))?\s*$/.exec(String(version ?? ''));
  return m ? `${Number(m[1])}.${Number(m[2] ?? 0)}` : null;
}

/**
 * WPS scoring, by what the beacon shows (rule set 9).
 *
 * The beacon says that WPS is advertised, which version, and whether the AP
 * Setup Locked attribute was set at the moment it was heard. It does not say
 * whether the access point has a lockout it has not yet triggered, nor whether
 * the PIN method is enabled or only the push button. Each rationale says which
 * of those it rests on.
 *
 * Exported for the CRITERIA panel, which prints these rows rather than a copy
 * of them; `wpsRuleKey` says which one an access point is scored by.
 */
export const WPS_RULES = {
  enabled_unlocked_v2: {
    score: 55,
    when: 'WPS 2.0 or later advertised, not locked when heard',
    rationale: 'The access point advertises WPS 2.0 or later and was not locked when heard. Wi-Fi Simple Configuration 2.0 requires an access point to lock out repeated PIN failures, which slows an online PIN brute force, but firmware implementations vary and some chipsets are open to offline PIN recovery (Pixie Dust), which yields the passphrase however strong it is. Whether the PIN method is enabled, rather than only the push button, cannot be seen from the beacon.',
  },
  enabled_unlocked_v1_or_unstated: {
    score: 75,
    when: 'WPS 1.0, or no version stated, advertised and not locked when heard',
    rationale: 'The access point advertises WPS 1.0 (or states no later version) and was not locked when heard. WPS 1.0 has no mandated PIN lockout, so a brute force of the 8-digit PIN, which is checked in two halves, is likely to succeed unless the vendor added one, and recovering the PIN yields the passphrase however strong it is. Whether the PIN method is enabled, rather than only the push button, cannot be seen from the beacon.',
  },
  enabled_locked: {
    score: 35,
    when: 'WPS advertised and locked (AP Setup Locked) when heard, whatever the version',
    rationale: 'WPS is enabled but the AP is rate-limiting PIN attempts. The attack surface remains present and lockout behaviour varies between firmware versions.',
  },
} as const;

export type WpsRuleKey = keyof typeof WPS_RULES;

export const WPS_REMEDIATION = 'Disable WPS on the access point. It provides no benefit that offsets this exposure.';

/**
 * Which WPS rule an access point is scored by, or null when it raises none.
 * `assessAccessPoint` scores with this, so the CRITERIA panel's "Why this
 * rating?" and the finding cannot name different rules.
 */
export function wpsRuleKey(ap: Pick<ApInput, 'wps_enabled' | 'wps_locked' | 'wps_version'>): WpsRuleKey | null {
  if (!ap.wps_enabled) return null;
  if (ap.wps_locked) return 'enabled_locked';
  return wpsVersion2OrLater(ap.wps_version) ? 'enabled_unlocked_v2' : 'enabled_unlocked_v1_or_unstated';
}

/**
 * The rogue-AP ladder: the engine's verdict decides the score as well as the
 * confidence (see the header of this file for why). Worst first.
 */
export const ROGUE_RULES: Record<'CONFIRMED' | 'LIKELY' | 'SUSPECTED', { score: number; confidence: Confidence }> = {
  CONFIRMED: { score: 90, confidence: 'CONFIRMED' },
  LIKELY: { score: 75, confidence: 'LIKELY' },
  SUSPECTED: { score: 45, confidence: 'SUSPECTED' },
};

export const ROGUE_REMEDIATION = 'Physically locate the device and confirm whether it is authorised. If it is not, remove it and review how it was able to broadcast this SSID.';

export function assessAccessPoint(ap: ApInput): Finding[] {
  const findings: Finding[] = [];
  const simulated = !!(ap.simulated || ap.is_simulated);
  const label = ap.ssid ? `${ap.ssid} (${ap.bssid})` : ap.bssid;
  const network = typeof ap.ssid === 'string' && ap.ssid.trim() ? ap.ssid.trim() : undefined;

  // 1. Encryption
  const enc = encryptionRuleKey(ap.encryption, ap.auth_type, ap.cipher, ap.owe_transition_bssid);
  const rule = ENCRYPTION_RULES[enc];
  if (rule) {
    if (rule.score >= ENCRYPTION_FINDING_MIN_SCORE) {
      /*
        Station counts are appended only where the risk *is* traffic exposure.

        For OPEN and WEP the traffic is readable, so who is on the network
        changes how urgent the finding is. So it is for the open half of an OWE
        transition pair: the stations its BSS Load counts are the ones on the
        unencrypted half. For WPA/WPA2 the finding is about key
        strength and offline attack on a captured handshake; a client count does
        not change what to do about it, and printing "no device was associated"
        under every WPA2 row would be noise in a document that has to stay
        readable.
      */
      const text = encryptionRuleText(enc, ap.encryption, ap.auth_type, ap.cipher);
      const exposesTraffic = enc === 'OPEN' || enc === 'WEP' || enc === 'OWE_TRANSITION_OPEN';
      findings.push({
        subject_type: 'AP', subject_id: ap.bssid,
        category: 'encryption',
        title: `${text.title} — ${label}`,
        risk_score: rule.score,
        severity: scoreToSeverity(rule.score),
        confidence: 'CONFIRMED',
        rationale: text.rationale
          + (exposesTraffic ? exposureEvidence(ap.connected_stations) : ''),
        methodology: methodologyTag('encryption'),
        remediation: rule.remediation,
        fingerprint: fingerprint('AP', ap.bssid, 'encryption', FINGERPRINT_KEY[enc] ?? enc),
        is_simulated: simulated,
      });
    }
  } else if (enc && enc !== 'UNKNOWN') {
    findings.push({
      subject_type: 'AP', subject_id: ap.bssid,
      category: 'encryption',
      title: `${UNRECOGNISED_ENCRYPTION_RULE.title} — ${label}`,
      risk_score: UNRECOGNISED_ENCRYPTION_RULE.score,
      severity: scoreToSeverity(UNRECOGNISED_ENCRYPTION_RULE.score),
      confidence: UNRECOGNISED_ENCRYPTION_RULE.confidence,
      rationale: unrecognisedEncryptionRationale(ap.encryption),
      methodology: methodologyTag('encryption'),
      remediation: UNRECOGNISED_ENCRYPTION_RULE.remediation,
      fingerprint: fingerprint('AP', ap.bssid, 'encryption', enc),
      is_simulated: simulated,
    });
  }

  // 2. WPS — a recoverable WPS PIN undermines an otherwise sound WPA2 setup,
  //    which is exactly why a binary encryption-only verdict was not enough.
  //    Scored by version since rule set 9: see `WPS_RULES`.
  const wpsKey = wpsRuleKey(ap);
  if (wpsKey) {
    const locked = wpsKey === 'enabled_locked';
    const rule = WPS_RULES[wpsKey];
    // The version in the title, so a reader can tell the rows apart.
    const version = wpsVersionText(ap.wps_version);
    const what = version ? `WPS ${version}` : 'WPS (version not stated)';
    findings.push({
      subject_type: 'AP', subject_id: ap.bssid,
      category: 'wps',
      title: `${what} ${locked ? 'enabled (rate-limited)' : 'advertised, not locked'} — ${label}`,
      risk_score: rule.score,
      severity: scoreToSeverity(rule.score),
      confidence: 'CONFIRMED',
      rationale: rule.rationale,
      methodology: methodologyTag('wps'),
      remediation: WPS_REMEDIATION,
      fingerprint: fingerprint('AP', ap.bssid, 'wps'),
      is_simulated: simulated,
    });
  }

  // 3. Rogue AP / evil twin. Severity stays high while confidence carries the
  //    uncertainty — a suspected rogue is not a low-risk finding, it is an
  //    unconfirmed high-risk one, and a reader needs both facts.
  const verdict = (ap.rogue_verdict || '').toUpperCase();
  if (verdict === 'SUSPECTED' || verdict === 'LIKELY' || verdict === 'CONFIRMED') {
    const { score, confidence } = ROGUE_RULES[verdict];
    const reasons = (ap.rogue_indicators || []).map(i => i.detail).join(' ');
    findings.push({
      subject_type: 'AP', subject_id: ap.bssid,
      category: 'rogue_ap',
      title: `Possible rogue access point (${verdict}) — ${label}`,
      risk_score: score,
      severity: scoreToSeverity(score),
      confidence,
      rationale: reasons
        ? `Indicators observed: ${reasons}`
        : 'Rogue-AP indicators were scored above the reporting threshold.',
      methodology: methodologyTag('rogue_ap'),
      remediation: ROGUE_REMEDIATION,
      fingerprint: fingerprint('AP', ap.bssid, 'rogue_ap'),
      is_simulated: simulated,
    });
  }

  // The network each finding belongs to, for counting once per SSID. A rogue
  // AP is about the radio, not the network it imitates, so it keeps its own.
  if (network) {
    for (const f of findings) {
      if (f.category === 'encryption' || f.category === 'wps') f.network = network;
    }
  }
  return findings;
}

// ── Hosts ───────────────────────────────────────────────────────────────────

export interface HostPort {
  port: number;
  /** 'UDP' for the DEEP sweep's UDP probes; absent means TCP. */
  protocol?: string;
  service?: string;
  banner?: string;
  cves?: {
    cve: string;
    severity?: string;
    description?: string;
    /**
     * True when the advisory follows from the host's operating system rather
     * than from a version the service reported about itself.
     *
     * SMB and RDP do not publish a patch level, so EternalBlue and BlueKeep can
     * only be inferred from an OS fingerprint plus an open port. A patched host
     * looks identical, so the finding is reported at SUSPECTED, not LIKELY.
     */
    inferred?: boolean;
    /**
     * Whoever built the service fixes flaws without changing the version
     * string, so the version in the range does not show the host is
     * unpatched: the banner names a distribution (Ubuntu, Debian, Red Hat
     * ...), or, in sweeps from v2.1.1, shows a vendor's OpenSSH build (a
     * release with no portable number, "OpenSSH_8.7", or
     * "OpenSSH_for_Windows_9.5"). `basis` names which. Reported at SUSPECTED.
     */
    possibly_backported?: boolean;
    /** What the inference rests on, printed as the rationale when set. */
    basis?: string;
    /**
     * The Windows version an OS-inferred advisory rests on. Only those carry
     * it; an inference from a banner (vsftpd 2.3.4, Redis 5.0, an OpenSSL
     * named over plain HTTP) says why in `basis` instead.
     */
    inferred_from?: string;
    /**
     * The port whose Server header named this library, when the engine
     * reported it on this one: an OpenSSL named over plain HTTP, reported on
     * the host's TLS port.
     */
    matched_on_port?: number;
  }[];
}

export interface HostInput {
  ip: string;
  hostname?: string;
  os?: string;
  open_ports?: HostPort[];
  /** Factory logins a DEEP sweep (opt-in) found accepted, one per service. */
  default_creds?: DefaultCredential[];
  snmp_communities?: unknown[];
  /**
   * The TLS inspection a DEEP sweep ran on the host's first HTTPS port: the
   * same `deep_ssl_scan` payload the on-demand inspection returns. It was shown
   * in the host drawer and raised nothing, so an expired certificate the sweep
   * had already measured reached the report only if the operator ran the
   * inspection again by hand.
   */
  ssl_cert?: Record<string, any> | null;
  /**
   * SMB signing and SMBv1 as the DEEP sweep read them for a host with 445 open,
   * in the shape of the on-demand SMB check's result (`smbObservations`). Only
   * sweeps from v2.1.0 carry it; before that the sweep did not ask.
   */
  smb?: Record<string, any> | null;
  simulated?: boolean;
  /**
   * The computer that ran the sweep (the engine's `isSelf`). Not assessed: it
   * is the auditor's machine, not part of the network under audit, and a real
   * sweep reported a laptop's own 135/139/445 as findings about the client.
   */
  isSelf?: boolean;
}

export interface DefaultCredential {
  username: string;
  password?: string;
  port?: number;
  service?: string;
}

/** Services whose exposure is itself the finding, with why. */
const EXPOSED_SERVICE_RULES: Record<number, { score: number; name: string; rationale: string; remediation: string }> = {
  23: { score: 85, name: 'Telnet', rationale: 'Telnet transmits credentials and session data in cleartext and has no integrity protection.', remediation: 'Disable Telnet and use SSH.' },
  21: { score: 60, name: 'FTP', rationale: 'FTP transmits credentials in cleartext unless explicitly wrapped in TLS.', remediation: 'Replace with SFTP/FTPS, or restrict to an isolated segment.' },
  445: { score: 65, name: 'SMB', rationale: 'SMB exposed on the network is a primary lateral-movement path and a frequent target for relay and remote-execution attacks.', remediation: 'Restrict SMB to required hosts, enforce signing, and disable SMBv1.' },
  3389: { score: 65, name: 'RDP', rationale: 'Exposed RDP is routinely brute-forced and is a common initial-access vector.', remediation: 'Place RDP behind a VPN or gateway, enforce NLA and MFA.' },
  /*
    The four below were HIGH on the strength of what these services *often*
    ship with -- no password -- which a port probe does not test. They claim
    reachability now, at MEDIUM, and say what was not tested. A check that does
    demonstrate the weakness (`redis_no_auth`) raises its own finding, which
    then replaces this one: see `SUPERSEDES_EXPOSED_PORT`.
  */
  5900: { score: 55, name: 'VNC', rationale: 'A VNC remote-desktop service is reachable from the network. VNC is frequently deployed with a weak or no password and without transport encryption; whether this one requires a password was not tested.', remediation: 'Disable VNC or tunnel it over SSH/VPN with strong authentication.' },
  1433: { score: 55, name: 'MSSQL', rationale: 'A database engine reachable from the general network broadens its attack surface well beyond its application tier.', remediation: 'Bind to the application subnet only and require TLS.' },
  3306: { score: 55, name: 'MySQL', rationale: 'A database engine reachable from the general network broadens its attack surface well beyond its application tier.', remediation: 'Bind to localhost or the application subnet and require TLS.' },
  6379: { score: 55, name: 'Redis', rationale: 'A Redis server is reachable from the network. Redis has historically shipped without authentication, and an unauthenticated instance commonly permits arbitrary file write; whether this one requires a password was not tested by the port check.', remediation: 'Enable requirepass, bind to localhost, and enable protected-mode.' },
  27017: { score: 55, name: 'MongoDB', rationale: 'A MongoDB server is reachable from the network. Without authentication it permits full read/write access to every database; whether this one requires authentication was not tested.', remediation: 'Enable authentication and bind to the application subnet.' },
  9200: { score: 55, name: 'Elasticsearch', rationale: 'An Elasticsearch server is reachable from the network. Without its security features it permits reading and deleting every index; whether they are enabled here was not tested.', remediation: 'Enable security features and restrict network access.' },
};

/**
 * Service checks that demonstrate what a port-only rule could only suspect,
 * keyed by check code, with the port-only rule's port. When both fire on the
 * same host and port, `dedupeFindings` keeps the demonstrated one: an exposed
 * Redis and an unauthenticated Redis on 6379 are one exposure, not two. The
 * retest reads it too (`compareToBaseline`), so a visit that ran the check and
 * one that did not still compare as one issue.
 */
export const SUPERSEDES_EXPOSED_PORT: Readonly<Record<string, number>> = {
  telnet_cleartext: 23,
  redis_no_auth: 6379,
  mysql_exposed: 3306,
};

/**
 * UDP services whose answering is itself worth reporting on a LAN.
 *
 * Keyed separately from the TCP rules because a port number names a different
 * service on each protocol, and the TCP table was matched on the number alone.
 * The DEEP sweep also probes 53, 123 and 5353, which are absent on purpose:
 * DNS, time and mDNS answering inside an office network is how it is supposed
 * to work, and a finding for each would fill the table with the network
 * functioning. 161 is absent because SNMP is judged by the community strings it
 * accepts, which has its own rule below.
 */
const EXPOSED_UDP_RULES: Record<number, { score: number; name: string; rationale: string; remediation: string }> = {
  1900: { score: 45, name: 'UPnP (SSDP)', rationale: 'The host answered an SSDP discovery. UPnP on a router or gateway lets any device on the network ask it to open inbound port forwards without authentication, and SSDP responders are a common reflection source.', remediation: 'Disable UPnP on gateways and on devices that do not need it; where it is needed, restrict it to the segment that uses it.' },
  500: { score: 30, name: 'IKE (VPN)', rationale: 'The host answered on the IKE port, so it terminates IPsec VPNs. That is expected of a VPN gateway and unexpected of anything else; an IKE responder that accepts aggressive mode or pre-shared keys widens what can be attempted against it.', remediation: 'Confirm this host is meant to be a VPN endpoint. If it is, disable aggressive mode and prefer certificate authentication; if not, disable the service.' },
  137: { score: 20, name: 'NetBIOS name service', rationale: 'The host answered a NetBIOS name query, disclosing its name and workgroup to anyone on the segment. NetBIOS name resolution is also what spoofing tools answer to intercept authentication.', remediation: 'Disable NetBIOS over TCP/IP where it is not needed, and LLMNR alongside it.' },
};

const CVE_SEVERITY_SCORE: Record<string, number> = {
  CRITICAL: 95, HIGH: 80, MEDIUM: 50, LOW: 25, UNKNOWN: 40,
};

export function assessHost(host: HostInput): Finding[] {
  if (host.isSelf === true) return [];
  const findings: Finding[] = [];
  const simulated = !!host.simulated;
  const label = host.hostname ? `${host.hostname} (${host.ip})` : host.ip;

  // 1. A factory login that was accepted — demonstrated access, one per service.
  for (const cred of host.default_creds ?? []) {
    if (!cred?.username) continue;
    const service = cred.service || 'service';
    const where = cred.port ? `${service} (port ${cred.port})` : service;
    findings.push({
      subject_type: 'HOST', subject_id: host.ip,
      category: 'credentials',
      title: `Factory default login accepted — ${where} on ${label}`,
      risk_score: 100, severity: 'CRITICAL', confidence: 'CONFIRMED',
      rationale: `${where} accepted the factory default login for account '${cred.username}'. The default credential check logged in with it, so this is demonstrated access, not a theoretical weakness.`,
      methodology: methodologyTag('credentials'),
      remediation: 'Change the default password (or disable the account) on this device now, review its access logs for prior use, and add default-credential checks to the device provisioning process.',
      fingerprint: fingerprint('HOST', host.ip, 'credentials', `${service}:${cred.port ?? ''}:${cred.username}`),
      is_simulated: simulated,
    });
  }

  // 2. CVEs: one finding per port and kind of evidence, not one per CVE.
  for (const port of host.open_ports || []) {
    findings.push(...cveFindingsForPort(host.ip, label, port, simulated));
  }

  // 3. Exposed services. TCP rules for TCP ports only: the table is keyed by
  // number, and the same number is a different service over UDP.
  for (const port of host.open_ports || []) {
    const udp = String(port.protocol ?? '').toUpperCase() === 'UDP';
    if (udp) {
      const urule = EXPOSED_UDP_RULES[port.port];
      if (!urule) continue;
      findings.push({
        subject_type: 'HOST', subject_id: host.ip,
        category: 'exposed_service',
        title: `${urule.name} answering on UDP ${port.port} — ${label}`,
        risk_score: urule.score, severity: scoreToSeverity(urule.score),
        confidence: 'CONFIRMED',
        rationale: `${urule.rationale} The host answered a probe during this assessment.`,
        methodology: methodologyTag('exposed_service'),
        remediation: urule.remediation,
        fingerprint: fingerprint('HOST', host.ip, 'exposed_service', `udp/${port.port}`),
        is_simulated: simulated,
      });
      continue;
    }
    const rule = EXPOSED_SERVICE_RULES[port.port];
    if (!rule) continue;
    findings.push({
      subject_type: 'HOST', subject_id: host.ip,
      category: 'exposed_service',
      title: `${rule.name} exposed on port ${port.port} — ${label}`,
      risk_score: rule.score, severity: scoreToSeverity(rule.score),
      confidence: 'CONFIRMED',
      rationale: `${rule.rationale} Confirmed reachable during this assessment.`,
      methodology: methodologyTag('exposed_service'),
      remediation: rule.remediation,
      fingerprint: fingerprint('HOST', host.ip, 'exposed_service', String(port.port)),
      is_simulated: simulated,
    });
  }

  // 4. SNMP with a guessable community string.
  if (host.snmp_communities?.length) {
    findings.push({
      subject_type: 'HOST', subject_id: host.ip,
      category: 'snmp',
      title: `SNMP responds to a default community string — ${label}`,
      risk_score: 70, severity: scoreToSeverity(70), confidence: 'CONFIRMED',
      rationale: `The host answered SNMP queries using ${host.snmp_communities.length} well-known community string(s), disclosing device and network configuration to any unauthenticated caller.`,
      methodology: methodologyTag('snmp'),
      remediation: 'Change the community strings, or move to SNMPv3 with authentication and encryption.',
      fingerprint: fingerprint('HOST', host.ip, 'snmp'),
      is_simulated: simulated,
    });
  }

  // 5. The TLS inspection the DEEP sweep already ran, through the same rules as
  // the on-demand one. Same fingerprints, so the two never count twice once
  // `dedupeFindings` has run.
  if (host.ssl_cert && typeof host.ssl_cert === 'object') {
    findings.push(...assessServiceObservations(host.ip, tlsObservations(host.ssl_cert), { simulated }));
  }

  // 6. SMB signing and SMBv1 as the DEEP sweep read them, through the rules the
  // on-demand SMB check uses, with the same fingerprints. The rules are not
  // new: only the sweep asking is, so a host no longer needs opening by hand.
  if (host.smb && typeof host.smb === 'object' && !Array.isArray(host.smb)) {
    findings.push(...assessServiceObservations(host.ip, smbObservations(host.smb), { simulated }));
  }

  return findings;
}

type HostCve = NonNullable<HostPort['cves']>[number];

/** CVE ids listed in a rationale before "and N more". */
const CVE_LIST_LIMIT = 10;

/**
 * The CVE findings for one port.
 *
 * One finding per kind of evidence rather than one per CVE. A web server whose
 * banner falls in the range of thirty-five advisories has one problem -- it is
 * out of date -- and one fix; thirty-five rows put thirty-five HIGH and
 * CRITICAL entries in the headline for it, which is the first thing a reviewer
 * strikes out. Every CVE is still named, in the rationale, with the banner it
 * was matched from so a reader can check the match.
 *
 * Three kinds of evidence, kept apart because a reader acts on them differently:
 *
 *   - a banner match (LIKELY): the version this service reported falls inside
 *     the affected range;
 *   - a banner match the engine marked `possibly_backported` (SUSPECTED): the
 *     banner names a distribution, or shows a vendor's OpenSSH build, and that
 *     vendor patches without changing the version, so the version alone does
 *     not show the host is unpatched. The advice is the vendor's advisories,
 *     not a version outside the range, which a patched build never reaches;
 *   - an OS-inferred advisory (SUSPECTED): SMB and RDP publish no patch level,
 *     so the claim rests on the operating system's era and a patched host looks
 *     identical.
 *
 * The severity is the worst CVE's in each group, because the flaw is as bad as
 * it is; the confidence is what differs between the groups.
 */
function cveFindingsForPort(ip: string, label: string, port: HostPort, simulated: boolean): Finding[] {
  const all = (port.cves || []).filter(c => c && typeof c.cve === 'string' && c.cve.trim());
  if (!all.length) return [];
  const groups: { kind: 'banner' | 'backport' | 'inferred'; cves: HostCve[] }[] = [
    { kind: 'banner', cves: all.filter(c => c.inferred !== true && c.possibly_backported !== true) },
    { kind: 'backport', cves: all.filter(c => c.possibly_backported === true) },
    { kind: 'inferred', cves: all.filter(c => c.inferred === true && c.possibly_backported !== true) },
  ];
  const scoreOf = (c: HostCve) => CVE_SEVERITY_SCORE[(c.severity || 'UNKNOWN').toUpperCase()] ?? 40;
  const svc = port.service ? ` (${port.service})` : '';
  // Cut by code point, not UTF-16 unit: an emoji across the 120th unit left half
  // a surrogate pair in the rationale, and the database write of the finding was
  // refused by the Tauri IPC (serde_json rejects a lone surrogate).
  const banner = Array.from(String(port.banner ?? '').replace(/\s+/g, ' ').trim()).slice(0, 120).join('');
  const out: Finding[] = [];

  for (const { kind, cves } of groups) {
    // One entry per id, the first kept: the engine can match an advisory twice.
    const byId = new Map<string, HostCve>();
    for (const c of cves) {
      const id = c.cve.trim().toUpperCase();
      if (!byId.has(id)) byId.set(id, c);
    }
    const unique = [...byId.values()]
      .sort((a, b) => scoreOf(b) - scoreOf(a) || a.cve.localeCompare(b.cve));
    if (!unique.length) continue;
    const worst = unique[0];
    const score = scoreOf(worst);
    const n = unique.length;
    const listed = unique.slice(0, CVE_LIST_LIMIT)
      .map(c => `${c.cve} (${(c.severity || 'UNKNOWN').toUpperCase()})`).join(', ')
      + (n > CVE_LIST_LIMIT ? `, and ${n - CVE_LIST_LIMIT} more` : '');
    const worstText = worst.description ? ` Most severe, ${worst.cve}: ${worst.description}` : '';
    const title = n === 1
      ? `${worst.cve} on port ${port.port} — ${label}`
      : `${n} known CVEs on port ${port.port}${svc}, worst ${worst.cve} — ${label}`;
    const matched = n === 1 ? 'is affected by' : `falls inside the affected range of ${n} published CVEs:`;
    const evidence = banner ? ` Banner: "${banner}".` : '';
    // Read on another port and reported on this one: an OpenSSL a plain-HTTP
    // Server header names, on the host's TLS port.
    const movedFrom = unique.find(c => typeof c.matched_on_port === 'number')?.matched_on_port;
    const moved = movedFrom === undefined ? ''
      : ` The version was read from the Server header on port ${movedFrom}, and is reported on this port because this one speaks TLS.`;
    // An inference rests on the Windows version (`inferred_from`), or on a
    // banner whose version cannot settle the question alone, which `basis`
    // explains. This read "a host whose operating system" for both, so the
    // vsftpd 2.3.4 and Redis 5.0 advisories blamed an operating system.
    const fromBanner = kind === 'inferred' && !worst.inferred_from && !!worst.basis;

    let rationale: string;
    let remediation: string;
    if (fromBanner) {
      rationale = `The version reported on port ${port.port}${svc} ${matched} ${listed}.${worstText}${evidence}${moved} `
        + `${worst.basis} Not exploited during this assessment.`;
      remediation = 'Check on the host what the version alone cannot show, as the rationale describes, and update the service if these advisories apply. Verify by hand before treating this as a live vulnerability.';
    } else if (kind === 'inferred') {
      rationale = `Port ${port.port}${svc} on a host whose operating system ${matched} ${listed}.${worstText} `
        + `${worst.basis || 'Inferred from the Windows version the host reported, not from a version the service reported.'} `
        + 'Not exploited during this assessment, and a patched host cannot be told apart from an unpatched one by this check.';
      remediation = 'Confirm the host has the vendor patch for these advisories, and restrict the port to the networks that need it. Verify by hand before treating this as a live vulnerability.';
    } else if (kind === 'backport') {
      rationale = `The version reported on port ${port.port}${svc} ${matched} ${listed}.${worstText}${evidence}${moved} `
        + `${worst.basis || 'The banner names a Linux distribution, which backports security fixes without changing the version number.'} `
        + 'So the version alone does not show these are unpatched; check the installed build against its vendor\'s security advisories (for a Linux package, the distribution\'s security tracker). Not exploited during this assessment.';
      remediation = 'Check the installed build against its vendor\'s security advisories for these CVEs (for a Linux package, the distribution\'s), and update it if it predates the fix.';
    } else {
      rationale = `The version reported on port ${port.port}${svc} ${matched} ${listed}.${worstText}${evidence}${moved} `
        + 'Matched from the service banner; not exploited during this assessment.';
      remediation = 'Update the service to a version outside the affected range, and confirm the banner no longer matches.';
    }

    out.push({
      subject_type: 'HOST', subject_id: ip,
      category: 'service_cve',
      title,
      risk_score: score, severity: scoreToSeverity(score),
      confidence: kind === 'banner' ? 'LIKELY' : 'SUSPECTED',
      rationale,
      methodology: methodologyTag('service_cve'),
      remediation,
      fingerprint: fingerprint('HOST', ip, 'service_cve', kind === 'banner' ? String(port.port) : `${port.port}:${kind}`),
      is_simulated: simulated,
    });
  }
  return out;
}

/**
 * One finding per fingerprint, the first kept, and no port-only finding where a
 * check demonstrated the same exposure.
 *
 * A fingerprint is what makes a finding the same finding, and two sources can
 * now measure the same thing: the DEEP sweep's TLS check and the on-demand TLS
 * inspection of the same port. Counted twice, one expired certificate would be
 * two rows and two in every headline figure. The same goes for an exposed
 * Redis port and the check that found it answering without a password.
 */
export function dedupeFindings(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  const unique = findings.filter(f => {
    if (seen.has(f.fingerprint)) return false;
    seen.add(f.fingerprint);
    return true;
  });

  // `HOST|<id>|service_config|<port>:<code>[:detail]` -> `<id>|<port>`
  const demonstrated = new Set<string>();
  for (const f of unique) {
    if (f.category !== 'service_config') continue;
    const [, id, , key = ''] = f.fingerprint.split('|');
    const [port, code] = key.split(':');
    if (code && SUPERSEDES_EXPOSED_PORT[code] === Number(port)) demonstrated.add(`${id}|${port}`);
  }
  if (!demonstrated.size) return unique;
  return unique.filter(f => {
    if (f.category !== 'exposed_service') return true;
    const [, id, , port = ''] = f.fingerprint.split('|');
    return !demonstrated.has(`${id}|${port}`);
  });
}

// ── Service-level observations from the deep inspection modules ─────────────

/**
 * One observation as `engine/scanner/vuln_engine.py` emits it.
 *
 * `severity` and `cve` are deliberately absent from this interface even though
 * the engine sends them. The engine hardcodes a severity per check, and its
 * `cve` field carries CWE identifiers and the literal string "N/A" — neither is
 * a CVE and neither went through any rule set. Letting those into the document
 * would reintroduce exactly the problem this module was written to end: two
 * severity scales disagreeing inside one report.
 *
 * `code` is what this rule set keys on. It is a stable identifier added to each
 * check for this purpose, rather than the `vuln` label, which is an f-string
 * with a banner interpolated into it.
 */
export interface ServiceObservation {
  code?: string;
  vuln?: string;
  port?: number;
  description?: string;
  /**
   * What this observation is *about* within the host, when one rule can fire
   * more than once against the same host and port.
   *
   * The fingerprint is what makes a finding the same finding across two scans,
   * and it is built from (subject, category, port, code). For most rules that
   * is already unique — a host either accepts anonymous FTP or it does not.
   * Directory enumeration is the exception: twenty responding paths on one web
   * server are twenty separate things to look at, and without a discriminator
   * they all collapse into a single row, each upsert overwriting the last.
   *
   * The alternative — making the URL the subject — was worse: it puts a URL in
   * a column labelled "host", and then the same server appears as twenty hosts
   * in every count the report prints.
   */
  detail?: string;
  /**
   * The engine's remedy for this one observation. The web exposure check
   * writes one per file; a web rule prints it instead of its general one.
   */
  remediation?: string;
}

/**
 * Scores for what the service checks actually observe.
 *
 * Assigned here, not by the engine. Where a check demonstrates access
 * (anonymous FTP, an unauthenticated database) the score reflects that; where it
 * observes a configuration weakness inferred from a banner, the confidence is
 * lower and the score is not allowed to imply a demonstration.
 */
const SERVICE_RULES: Record<string, {
  score: number;
  confidence: Confidence;
  title: string;
  rationale: string;
  remediation: string;
}> = {
  ftp_anonymous: {
    score: 85, confidence: 'CONFIRMED',
    title: 'Anonymous FTP login accepted',
    rationale: 'The FTP service accepted an anonymous login during this assessment. This is demonstrated unauthenticated access to the file service, not an inference from a banner.',
    remediation: 'Disable the anonymous account, or restrict it to a read-only directory that holds nothing sensitive and cannot be written to.',
  },
  redis_no_auth: {
    score: 95, confidence: 'CONFIRMED',
    title: 'Redis accepts unauthenticated commands',
    rationale: 'The Redis instance answered an INFO command without authentication. An unauthenticated Redis commonly permits arbitrary file write, which on many deployments is a direct path to code execution.',
    remediation: 'Set requirepass, bind the service to localhost or the application subnet, and enable protected-mode.',
  },
  ssh_protocol_v1: {
    score: 88, confidence: 'CONFIRMED',
    title: 'SSH protocol version 1 offered',
    rationale: 'The SSH service advertised protocol version 1, which has structural weaknesses in its integrity checking and is not repairable by configuration.',
    remediation: 'Restrict the daemon to protocol 2 only.',
  },
  telnet_cleartext: {
    score: 85, confidence: 'CONFIRMED',
    title: 'Telnet service reachable',
    rationale: 'A Telnet service answered. Telnet carries credentials and session content in cleartext with no integrity protection, so anyone able to observe the path can read both.',
    remediation: 'Disable Telnet and use SSH.',
  },
  /*
    TLS inspection rules.

    `deep_ssl_scan` has produced these measurements since before this rule set
    existed, and nothing consumed them: the command had no caller, so the
    question of what its findings were worth had never come up.

    Every one of these reads a structured field rather than the engine's own
    finding text. The engine writes a sentence for the operator's screen; parsing
    that sentence here would make the report's findings depend on wording, and a
    reworded string would silently stop raising a finding with every test still
    green.
  */
  tls_certificate_expired: {
    score: 60, confidence: 'CONFIRMED',
    title: 'TLS certificate has expired',
    rationale: 'The certificate presented by this service is past its notAfter date. Clients that check expiry refuse the connection, and the usual response in the field is for people to click through the warning — which trains them past the one signal that would show them an interception.',
    remediation: 'Reissue and deploy a current certificate, and put renewal on a timer rather than a calendar reminder.',
  },
  tls_certificate_self_signed: {
    score: 45, confidence: 'CONFIRMED',
    title: 'TLS certificate is self-signed',
    rationale: 'Issuer and subject are the same, so the certificate vouches only for itself. It encrypts the channel but establishes nothing about who is at the other end, which is the half that stops an interception.',
    remediation: 'Issue the certificate from a CA the clients already trust — an internal CA is enough, provided its root is actually distributed.',
  },
  tls_deprecated_version: {
    score: 65, confidence: 'CONFIRMED',
    title: 'Deprecated TLS version accepted',
    rationale: 'The service completed a handshake using a TLS version that is no longer considered sound. PCI-DSS and NIST both require TLS 1.2 as a minimum, and the weaknesses here are structural rather than configuration faults.',
    remediation: 'Disable TLS 1.0 and 1.1 at the server and confirm no client still depends on them before the change window closes.',
  },
  tls_weak_cipher: {
    score: 60, confidence: 'CONFIRMED',
    title: 'Weak cipher suite accepted',
    rationale: 'The service negotiated a cipher suite from the weak set — in practice RC4, 3DES, NULL, EXPORT or anonymous key exchange. The protocol version alone does not protect a session that then agrees on one of these.',
    remediation: 'Restrict the cipher list to AEAD suites with forward secrecy, and verify by re-running this check rather than by reading the configuration.',
  },
  tls_no_hsts: {
    score: 25, confidence: 'CONFIRMED',
    title: 'HSTS not enabled',
    rationale: 'The service answered without a Strict-Transport-Security header, so a client that first arrives over plain HTTP can be held there and never redirected. The TLS configuration below this is irrelevant to a session that never reaches it.',
    remediation: 'Send Strict-Transport-Security with a max-age of at least six months once the certificate chain is known good on every hostname served.',
  },
  smb_signing: {
    score: 65, confidence: 'CONFIRMED',
    title: 'SMB signing not required',
    rationale: 'The SMB service does not require message signing, which is what makes relay attacks against it practical.',
    remediation: 'Require SMB signing on both servers and clients.',
  },
  http_exposed_secret: {
    score: 80, confidence: 'LIKELY',
    title: 'Sensitive file served by the web server',
    rationale: 'A request for a path that normally holds configuration or credentials returned a success response. The content was not retrieved or inspected, so confirm what is actually served before treating the secret as disclosed.',
    remediation: 'Block the path at the web server and rotate anything it may have exposed.',
  },
  /*
    The web exposure check (engine/scanner/web_exposure.py) reports a file only
    after its body proves what the path claims, with every secret value withheld.
    That is direct observation, so these are CONFIRMED; the grade is the file's.
  */
  /*
    The rationale said a memory dump was returned. The check never asks for
    one: a Spring Boot actuator index that lists the heap dump endpoint is the
    CRITICAL there, read from the index, and the endpoint is not called.
  */
  web_exposure_critical: {
    score: 95, confidence: 'CONFIRMED',
    title: 'Secret-bearing file served by the web server',
    rationale: 'The web server returned a file whose content was verified to be the secret-bearing file its path names (an environment file, a password or credentials file, a private key), which anyone who can reach the server can read; or a Spring Boot actuator index that lists the heap dump endpoint, which hands a dump of the application\'s memory, secrets included, to anyone who asks (the endpoint itself was not called). The secret values were not copied into this report.',
    remediation: 'Remove the file from the web root or block the path, then treat every secret it held as disclosed and rotate it.',
  },
  web_exposure_high: {
    score: 80, confidence: 'CONFIRMED',
    title: 'Sensitive file served by the web server',
    rationale: 'The web server returned a file or page whose content was verified (for example source-control metadata, a database dump, a configuration file naming secrets or a debug profiler). It discloses internal structure or data that should not be readable without logging in.',
    remediation: 'Block the path at the web server and remove the file from the deployment; rotate anything it names.',
  },
  web_exposure_medium: {
    score: 55, confidence: 'CONFIRMED',
    title: 'Configuration or diagnostic page served by the web server',
    rationale: 'The web server exposes a configuration file, a diagnostic page or a framework\'s debug error page whose content was verified. It does not hand over a secret by itself but tells an attacker a great deal about the system.',
    remediation: 'Restrict diagnostic pages to administrators and keep configuration files out of the web root.',
  },
  web_exposure_low: {
    score: 25, confidence: 'CONFIRMED',
    title: 'Minor information exposure from the web server',
    rationale: 'The web server returns a directory listing, a server rules file or a configuration file that names no secret. Low impact on its own.',
    remediation: 'Remove the file from the deployment or deny access to dot-files.',
  },
  /*
    A Werkzeug debugger console (Flask in debug mode). The page is read, and
    whether it asks for a PIN is what the page itself says; nothing is run.
  */
  web_debug_console: {
    score: 80, confidence: 'CONFIRMED',
    title: 'Debugger console served by the web server',
    rationale: 'The server answered /console with the Werkzeug debugger console, which is served only when the application runs in debug mode. Once its PIN is entered it runs Python code inside the application, so the PIN is all that stands between anyone on this network and the server. Debug mode also shows source code and variables on every error. The page was read; nothing was entered or run.',
    remediation: 'Turn debug mode off in production, and do not serve the development server on the network.',
  },
  web_debug_console_open: {
    score: 95, confidence: 'CONFIRMED',
    title: 'Debugger console that runs code without a PIN',
    rationale: 'The server answered /console with the Werkzeug debugger console, and the page says it trusts this visitor without a PIN: the PIN is switched off. Anyone who can reach the server can run Python code inside the application. The page was read; nothing was run.',
    remediation: 'Turn debug mode off in production, and do not serve the development server on the network.',
  },
  ssh_openssh_outdated: {
    score: 45, confidence: 'SUSPECTED',
    title: 'OpenSSH banner reports an outdated version',
    rationale: 'The version in the SSH banner falls below the threshold this tool treats as current. This is a banner reading only: no vulnerability was tested, the banner may be inaccurate or deliberately altered, and distributions routinely backport fixes without changing it.',
    remediation: 'Confirm the running version and its patch level against the vendor advisory before acting on this.',
  },
  ssh_openssh_aging: {
    score: 25, confidence: 'SUSPECTED',
    title: 'OpenSSH banner reports an ageing version',
    rationale: 'The SSH banner reports a version that is no longer current. Nothing was tested against it; this is a maintenance observation rather than a demonstrated weakness.',
    remediation: 'Bring the service onto a supported version as part of normal patching.',
  },
  ssh_dropbear: {
    score: 20, confidence: 'SUSPECTED',
    title: 'Dropbear SSH in use',
    rationale: 'Dropbear is typical of embedded and appliance devices, which as a class are more likely to carry vendor default credentials. That is a reason to check this device, not a finding about it.',
    remediation: 'Confirm the device is inventoried and that its credentials were changed from the vendor default.',
  },
  mysql_exposed: {
    score: 55, confidence: 'CONFIRMED',
    title: 'MySQL reachable from the network',
    rationale: 'The database answered its handshake on the network. Reachability alone broadens the attack surface well past the application tier; no authentication attempt was made.',
    remediation: 'Bind to localhost or the application subnet and require TLS.',
  },
  http_server_version: {
    score: 15, confidence: 'CONFIRMED',
    title: 'Web server discloses its version',
    rationale: 'The Server header names the software and its version. On its own this is an information leak that assists an attacker in selecting an exploit; it is not itself a weakness.',
    remediation: 'Suppress the version in the Server header.',
  },
  http_powered_by: {
    score: 15, confidence: 'CONFIRMED',
    title: 'X-Powered-By header discloses the application stack',
    rationale: 'The response names the application framework and often its version. An information leak rather than a weakness.',
    remediation: 'Remove the X-Powered-By header.',
  },
  smb_v1_enabled: {
    score: 85, confidence: 'CONFIRMED',
    title: 'SMBv1 is enabled',
    rationale: 'The host accepted an SMBv1 dialect negotiation. SMBv1 has no pre-authentication integrity, is the protocol the large 2017 worm families spread over, and is deprecated by its vendor. This was measured, not inferred from a version string.',
    remediation: 'Disable SMBv1 on this host. Windows exposes it as an optional feature; on a NAS or an appliance it is usually a single setting.',
  },
  http_enumerated_path: {
    // Deliberately low. Directory enumeration finds paths; whether a path
    // matters depends entirely on what is behind it, and this tool does not
    // look. Scoring it higher would fill the headline figure with results that
    // need triage before they mean anything.
    score: 20, confidence: 'SUSPECTED',
    title: 'Path responded to directory enumeration',
    rationale: 'A request for this path returned a response rather than a 404, so something is served there. The content was not retrieved or examined, so this is a lead to follow rather than a finding in itself — an image directory and an unauthenticated admin console look identical from here.',
    remediation: 'Look at what the path actually serves. If it should not be reachable, block it at the web server.',
  },
  tls_signature_sha1: {
    score: 55, confidence: 'CONFIRMED',
    title: 'TLS certificate signed with SHA-1',
    rationale: 'The certificate signature uses SHA-1, which is not collision resistant: certificates with forged SHA-1 signatures have been produced in practice, and current browsers refuse them.',
    remediation: 'Reissue the certificate with a SHA-256 signature.',
  },
  tls_certificate_expiring: {
    score: 30, confidence: 'CONFIRMED',
    title: 'TLS certificate expires within 30 days',
    rationale: 'The certificate is still valid but expires within 30 days of this assessment. Nothing is wrong yet; it is reported because an expiry nobody planned for becomes an outage, and then a habit of clicking through warnings.',
    remediation: 'Renew and deploy the certificate now, and put renewal on a timer rather than a calendar reminder.',
  },
  tls_certificate_not_yet_valid: {
    score: 45, confidence: 'CONFIRMED',
    title: 'TLS certificate is not valid yet',
    rationale: 'The certificate start date is in the future, so clients that check it refuse the connection. Usually a certificate deployed ahead of its date, or a clock that is wrong on the server or on this machine.',
    remediation: 'Check the server clock and the certificate dates; deploy a certificate that is valid now.',
  },
  smb_null_session_admin_share: {
    score: 95, confidence: 'CONFIRMED',
    title: 'Administrative share open to an anonymous session',
    rationale: 'An anonymous (null) SMB session was allowed to connect to an administrative share, which exposes the drive or the Windows directory to anyone on the network with no credentials. The connection was opened and closed; no file was read.',
    remediation: 'Disable anonymous access (RestrictAnonymous / RestrictNullSessAccess), remove the share from NullSessionShares, and investigate how the setting came to be.',
  },
  smb_null_session_share: {
    score: 75, confidence: 'CONFIRMED',
    title: 'File share open to an anonymous session',
    rationale: 'An anonymous (null) SMB session was allowed to connect to this share, so anyone on the network can reach it without credentials. The connection was opened and closed; no file was listed or read.',
    remediation: 'Require authentication for the share, or remove it if it is not in use. Review what it holds as if it had been read.',
  },
  smb_null_session_ipc: {
    score: 40, confidence: 'CONFIRMED',
    title: 'IPC$ reachable by an anonymous session',
    rationale: 'An anonymous (null) SMB session was allowed to connect to IPC$. Depending on the host policy that can let an unauthenticated caller enumerate users, groups and shares.',
    remediation: 'Set RestrictAnonymous and RestrictNullSessAccess, and confirm that anonymous enumeration of accounts and shares is refused.',
  },
  web_cleartext_login: {
    score: 70, confidence: 'CONFIRMED',
    title: 'Login form served over plain HTTP',
    rationale: 'The page carries a password field and was served over unencrypted HTTP, so whatever is typed into it crosses the network in cleartext and can be read by anyone able to observe the path. The page was read; nothing was submitted.',
    remediation: 'Serve the login over HTTPS only, and redirect plain HTTP to it.',
  },
  web_cleartext_basic_auth: {
    score: 50, confidence: 'CONFIRMED',
    title: 'HTTP Basic authentication over plain HTTP',
    rationale: 'The service answered 401 and asked for HTTP Basic authentication over unencrypted HTTP. A browser that logs in sends the user name and password with every request, base64-encoded rather than encrypted, so anyone able to observe the path can read them. The challenge was read; nothing was sent.',
    remediation: 'Serve the pages behind the login over HTTPS only, and redirect plain HTTP to them.',
  },
  web_http_no_https_redirect: {
    score: 20, confidence: 'CONFIRMED',
    title: 'Plain HTTP not redirected to HTTPS',
    rationale: 'This host serves HTTPS, but its plain-HTTP service answered without redirecting there, so a user who types the address without https:// stays on the unencrypted service.',
    remediation: 'Redirect every plain-HTTP request to the HTTPS service, then enable HSTS on it.',
  },
  http_missing_frame_options: {
    score: 20, confidence: 'CONFIRMED',
    title: 'No clickjacking protection sent',
    rationale: 'The response carries neither X-Frame-Options nor a frame-ancestors directive, so the page can be framed by a third-party site.',
    remediation: 'Send Content-Security-Policy with frame-ancestors, or X-Frame-Options, on HTML responses.',
  },
};

/**
 * The engine's own remedy for a web observation, when it sent one.
 *
 * The web exposure check writes a remedy per file -- rotate every value an
 * .env held, revoke an SSH key, turn directory listing off -- and the rule for
 * its grade printed one general sentence for all of them.
 */
function engineRemedy(code: string, obs: ServiceObservation): string | null {
  if (!code.startsWith('web_')) return null;
  const text = typeof obs?.remediation === 'string' ? obs.remediation.trim() : '';
  return text || null;
}

/**
 * Turn the deep inspection modules' output into findings this report can carry.
 *
 * These results used to reach no further than React component state. `findings`
 * was written from two places only — access-point assessment and host discovery
 * — so an operator could watch an unauthenticated Redis appear on screen at
 * CRITICAL while the exported PDF printed "no findings were raised" for that
 * host. Every `vuln_engine` result was invisible to the deliverable.
 *
 * An observation whose `code` this rule set does not recognise is still
 * reported, at a score that cannot reach the headline figure and at SUSPECTED
 * confidence, and its rationale says plainly that the severity was not
 * independently assessed. Dropping it would hide a real observation; trusting
 * the engine's own severity label would put a number in the report that no rule
 * set produced.
 */
export function assessServiceObservations(
  target: string,
  observations: ServiceObservation[],
  opts: { simulated?: boolean } = {}
): Finding[] {
  const findings: Finding[] = [];
  const simulated = !!opts.simulated;
  const subject = String(target ?? '').trim();
  if (!subject) return findings;

  for (const obs of observations || []) {
    const code = String(obs?.code ?? '').trim();
    const port = typeof obs?.port === 'number' ? obs.port : null;
    const portSuffix = port === null ? '' : ` on port ${port}`;
    const detail = String(obs?.detail ?? '').trim();
    const rule = code ? SERVICE_RULES[code] : undefined;

    if (rule) {
      findings.push({
        subject_type: 'HOST', subject_id: subject,
        category: 'service_config',
        title: `${rule.title}${detail ? ` (${detail})` : ''}${portSuffix} — ${subject}`,
        risk_score: rule.score,
        severity: scoreToSeverity(rule.score),
        confidence: rule.confidence,
        rationale: obs.description
          ? `${rule.rationale} Engine detail: ${obs.description}`
          : rule.rationale,
        methodology: methodologyTag(`service_config/${code}`),
        remediation: engineRemedy(code, obs) ?? rule.remediation,
        fingerprint: fingerprint('HOST', subject, 'service_config', `${port ?? '-'}:${code}${detail ? `:${detail}` : ''}`),
        is_simulated: simulated,
      });
      continue;
    }

    // Unrecognised check. Reported, but never allowed to carry a severity this
    // rule set did not decide.
    const label = String(obs?.vuln ?? code ?? 'unnamed service observation');
    findings.push({
      subject_type: 'HOST', subject_id: subject,
      category: 'service_config',
      title: `Unassessed service observation${portSuffix} — ${subject}`,
      risk_score: 20,
      severity: scoreToSeverity(20),
      confidence: 'SUSPECTED',
      rationale: `The service inspection reported "${label}"${obs.description ? `: ${obs.description}` : ''}. This rule set has no entry for it, so no severity was independently assessed and it is recorded at the lowest reportable score. Verify it by hand before relying on it or dismissing it.`,
      methodology: methodologyTag('service_config/unassessed'),
      remediation: 'Verify the observation manually and, if it matters, add a rule for it so it can be scored consistently.',
      fingerprint: fingerprint('HOST', subject, 'service_config', `${port ?? '-'}:${code || label}${detail ? `:${detail}` : ''}`),
      is_simulated: simulated,
    });
  }

  return findings;
}

/**
 * An `smb_enum_completed` payload as a set of service observations.
 *
 * The engine reports three states per check — true, false, and `None` for
 * "could not answer" — and only the first is a finding. `signing_required`
 * false is a finding; `signing_required` null means the check never reached the
 * host, and treating that as "signing is required" would report a clean
 * security posture for a machine that was merely firewalled. That was the bug
 * the tri-state was introduced to fix, so this must not undo it at the next
 * boundary.
 */
/**
 * `deep_ssl_scan_completed` payloads as service observations.
 *
 * Read from the structured fields, never from the engine's finding text. The
 * engine writes those sentences for the operator's screen and is free to reword
 * them; a rule set that matched on them would stop raising findings the day
 * somebody fixed a typo, with every test still green.
 *
 * Three-state fields are treated as three-state. `expired` and `self_signed` are
 * `null` when the certificate could not be parsed far enough to tell, and
 * `hsts.enabled` is `null` when the HTTPS request did not complete at all --
 * which is precisely the case `ssl_check.py` built its `inconclusive` list for:
 * "a check that did not run produces an entry in `inconclusive`, never a
 * finding". A `null` here must raise nothing, and the report says separately
 * that it could not be established.
 *
 * The port travels with each observation because a host can serve TLS on several
 * and the findings have to be distinguishable. It falls back to 443 only when
 * the payload carries no port at all.
 */
export function tlsObservations(payload: Record<string, any>): ServiceObservation[] {
  const out: ServiceObservation[] = [];
  const port = typeof payload?.port === 'number' ? payload.port : 443;
  const subject = typeof payload?.cn === 'string' && payload.cn ? `Certificate subject: ${payload.cn}.` : undefined;

  if (payload?.expired === true) {
    out.push({
      code: 'tls_certificate_expired', port,
      description: [subject, typeof payload?.expires === 'string' ? `Expired ${payload.expires}.` : undefined]
        .filter(Boolean).join(' ') || undefined,
    });
  }
  if (payload?.self_signed === true) {
    out.push({ code: 'tls_certificate_self_signed', port, description: subject });
  }

  // One finding, not one per version. Three deprecated versions on one port is
  // one thing to fix and one change window; three rows would inflate the count
  // the report leads with without adding an action.
  const accepted = Array.isArray(payload?.deprecated_tls?.accepted) ? payload.deprecated_tls.accepted : [];
  const versions = accepted
    .map((a: any) => (typeof a?.version === 'string' ? a.version : null))
    .filter((v: string | null): v is string => !!v);
  if (versions.length > 0) {
    out.push({
      code: 'tls_deprecated_version', port,
      description: `Accepted: ${versions.join(', ')}.`,
    });
  }

  const weak = Array.isArray(payload?.cipher_audit?.weak) ? payload.cipher_audit.weak : [];
  const weakNames = weak
    .map((w: any) => (typeof w?.name === 'string' ? w.name : typeof w === 'string' ? w : null))
    .filter((v: string | null): v is string => !!v);
  if (weakNames.length > 0) {
    out.push({
      code: 'tls_weak_cipher', port,
      // The caveat is carried into the finding because it changes what the
      // finding means: when only the negotiated suite could be observed, these
      // are the suites seen, not the complete set the server would accept.
      description: [
        `Weak suite(s): ${weakNames.join(', ')}.`,
        typeof payload?.cipher_audit?.caveat === 'string' ? payload.cipher_audit.caveat : undefined,
      ].filter(Boolean).join(' '),
    });
  }

  if (payload?.hsts?.enabled === false) {
    out.push({ code: 'tls_no_hsts', port });
  }

  // The signature algorithm is a name when it was read and SHA-1, the OID when
  // it was read and anything else, and null when it could not be read.
  const sigName = typeof payload?.signature_algorithm === 'string' ? payload.signature_algorithm : '';
  if (/sha-?1/i.test(sigName)) {
    out.push({ code: 'tls_signature_sha1', port, description: [subject, `Signature: ${sigName}.`].filter(Boolean).join(' ') });
  }
  // Only for a certificate that is not already expired: that has its own rule.
  const days = payload?.days_until_expiry;
  if (payload?.expired === false && typeof days === 'number' && days >= 0 && days < 30) {
    out.push({
      code: 'tls_certificate_expiring', port,
      description: [subject, `Expires in ${days} day(s)${typeof payload?.expires === 'string' ? `, on ${payload.expires}` : ''}.`].filter(Boolean).join(' '),
    });
  }
  if (payload?.not_yet_valid === true) {
    out.push({
      code: 'tls_certificate_not_yet_valid', port,
      description: [subject, typeof payload?.valid_from === 'string' ? `Valid from ${payload.valid_from}.` : undefined].filter(Boolean).join(' ') || undefined,
    });
  }

  return out;
}

/**
 * The weak suite families a TLS check's cipher audit could not test
 * (`cipher_audit.families_not_tested`), by name, with why where the engine said.
 *
 * Not a finding and not scored: a family that was not offered was not refused
 * either, so the absence of a weak-cipher finding says nothing about it. The
 * DEEP sweep's card and the report's limits read it from here. Empty for a
 * payload from before the field existed.
 */
export function untestedCipherFamilies(payload: Record<string, any> | null | undefined): { family: string; reason: string | null }[] {
  const raw = payload?.cipher_audit?.families_not_tested;
  return (Array.isArray(raw) ? raw : [])
    .map((f: any) => (f && typeof f === 'object'
      ? { family: String(f.family ?? '').trim(), reason: typeof f.reason === 'string' ? f.reason : null }
      : { family: String(f ?? '').trim(), reason: null }))
    .filter(f => f.family);
}

export function smbObservations(payload: Record<string, any>): ServiceObservation[] {
  const out: ServiceObservation[] = [];
  const detail = [payload?.computer_name, payload?.os_version]
    .filter(v => v && v !== 'Unknown').join(', ');

  if (payload?.smbv1_enabled === true) {
    out.push({
      code: 'smb_v1_enabled', port: 445,
      description: detail ? `Host reported: ${detail}.` : undefined,
    });
  }
  if (payload?.signing_required === false) {
    out.push({
      code: 'smb_signing', port: 445,
      description: detail ? `Host reported: ${detail}.` : undefined,
    });
  }

  /*
    Shares an anonymous session reached. Only `access: 'OPEN'` is a finding:
    DENIED means the share exists and the null session was refused, which is
    the correct answer. `shares` is null when the question was not answered,
    and that raises nothing -- the report names the check as inconclusive.
    One finding per share, so two open shares are two things to close.
  */
  const shares = Array.isArray(payload?.shares) ? payload.shares : [];
  for (const share of shares) {
    if (share?.access !== 'OPEN' || typeof share?.name !== 'string') continue;
    const name = share.name;
    const upper = name.toUpperCase();
    const code = upper === 'IPC$' ? 'smb_null_session_ipc'
      : ['C$', 'D$', 'ADMIN$'].includes(upper) ? 'smb_null_session_admin_share'
      : 'smb_null_session_share';
    out.push({
      code, port: typeof payload?.port === 'number' ? payload.port : 445, detail: name,
      description: detail ? `Host reported: ${detail}.` : undefined,
    });
  }
  return out;
}

/**
 * Network segmentation results that are measurements, as findings.
 *
 * Most of the segmentation check is inferred from address ranges and stays
 * context (see `segmentationOf`). Two parts are different:
 *
 *   * **Rogue DHCP** is measured: more than one server answered this machine's
 *     own Discover. It is SUSPECTED, not CONFIRMED, because relays, redundant
 *     pairs and virtualisation hosts produce the same answer, and the caveat
 *     the engine attaches says so. An inconclusive probe raises nothing.
 *   * **A flat network** is inferred -- three or more swept subnets in one /16
 *     -- and may be a deliberate design. It is reported LOW and SUSPECTED, with
 *     that said in the rationale, so it is on the list to look at and cannot
 *     move a headline figure.
 *
 * Filed against the swept range, as a NETWORK subject, not against a host.
 */
export function assessSegmentation(
  subject: string,
  seg: Record<string, any> | null | undefined,
  opts: { simulated?: boolean } = {},
): Finding[] {
  const out: Finding[] = [];
  const id = String(subject ?? '').trim() || 'network';
  const simulated = !!opts.simulated;
  for (const f of Array.isArray(seg?.findings) ? seg!.findings : []) {
    if (f?.type === 'rogue_dhcp' && f?.inconclusive === false) {
      const servers: string[] = Array.isArray(f?.detail?.servers) ? f.detail.servers.map(String) : [];
      if (servers.length < 2) continue;
      out.push({
        subject_type: 'NETWORK', subject_id: id,
        category: 'segmentation',
        title: `${servers.length} DHCP servers answered on one link — ${id}`,
        risk_score: 60, severity: scoreToSeverity(60), confidence: 'SUSPECTED',
        rationale: `One DHCP Discover from this machine was answered by ${servers.join(', ')}. A server nobody sanctioned can hand clients a gateway and DNS server of its choosing. ${String(f?.detail?.caveat ?? 'Relays and redundant pairs produce the same answer.')}`,
        methodology: methodologyTag('segmentation/rogue_dhcp'),
        remediation: 'Identify each address. Keep the sanctioned servers, remove any other, and enable DHCP snooping on the access switches so only trusted ports can answer.',
        fingerprint: fingerprint('NETWORK', id, 'segmentation', `rogue_dhcp:${servers.slice().sort().join(',')}`),
        is_simulated: simulated,
      });
    } else if (f?.type === 'flat_network') {
      const range = String(f?.detail?.range ?? '');
      const nets: string[] = Array.isArray(f?.detail?.subnets) ? f.detail.subnets.map(String) : [];
      out.push({
        subject_type: 'NETWORK', subject_id: id,
        category: 'segmentation',
        title: `${nets.length || 'Several'} swept subnets share one address block${range ? ` (${range}.x.x)` : ''} — ${id}`,
        risk_score: 20, severity: scoreToSeverity(20), confidence: 'SUSPECTED',
        rationale: `${nets.length ? `${nets.join(', ')} sit` : 'The swept subnets sit'} in one /16. That is consistent with a flat network in which segments are separated by addressing rather than by filtering, and also with a deliberate design; this check reads address ranges only and cannot tell them apart.`,
        methodology: methodologyTag('segmentation/flat_network'),
        remediation: 'Confirm against the switch and firewall configuration that traffic between these subnets is filtered, and that trunk ports carry only the VLANs they need.',
        fingerprint: fingerprint('NETWORK', id, 'segmentation', `flat:${range}`),
        is_simulated: simulated,
      });
    }
  }
  return out;
}

/**
 * The rule set's rating for one segmentation finding as the engine sent it, or
 * `null` for a type (or an inconclusive probe) the rule set does not score.
 *
 * The engine labels its own findings -- rogue DHCP arrives as HIGH -- and the
 * screen and the report's context section printed that label while the findings
 * table printed the rule set's MEDIUM / SUSPECTED for the same thing. Read
 * through `assessSegmentation`, so the two cannot drift apart.
 */
export function segmentationFindingRating(
  finding: unknown,
): { severity: Severity; confidence: Confidence } | null {
  const [scored] = assessSegmentation('network', { findings: [finding] });
  return scored ? { severity: scored.severity, confidence: scored.confidence } : null;
}

/**
 * `dirbuster_finding` events as service observations.
 *
 * One per responding path. The status code travels in the rationale because it
 * is what tells a reader whether to look: a 200 and a 403 are both "something
 * is there", but they need different follow-up.
 */
/**
 * Host part of a URL, or `null` when it cannot be read.
 *
 * Lives here, beside the rule that consumes it, because it decides the
 * `subject_id` a dirbuster finding is filed under. Two call sites deriving the
 * host by slightly different means would file the live scan and the archived
 * one under different subjects, and the retest delta would then report every
 * path as both fixed and new.
 */
export function hostOfUrl(url: unknown): string | null {
  if (typeof url !== 'string' || !url.trim()) return null;
  try {
    return new URL(url).host || null;
  } catch {
    return null;
  }
}

export function dirbusterObservations(
  findings: { path?: string; status?: number; size?: number }[]
): ServiceObservation[] {
  return (findings || [])
    .filter(f => f && f.path)
    .map(f => ({
      code: 'http_enumerated_path',
      // The path is the discriminator, not part of the subject: one web server
      // with twenty responding paths is one host with twenty observations.
      detail: f.path,
      description: `Path ${f.path} returned HTTP ${f.status ?? '?'}`
        + (typeof f.size === 'number' ? ` (${f.size} bytes)` : '')
        + '.',
    }));
}

// ── Aggregation ─────────────────────────────────────────────────────────────

export interface RiskSummary {
  total: number;
  bySeverity: Record<Severity, number>;
  byConfidence: Record<Confidence, number>;
  /**
   * Highest severity present, or `null` when there is nothing to rank.
   *
   * This used to be `'INFO'` for an empty set, which is a verdict where none was
   * possible: the report printed "Highest severity present: INFO" for an archive
   * that contained no access points at all, and a reader could not tell that
   * from "we assessed this and the worst thing present was informational".
   *
   * Same class of defect as reading an absent numeric column as a hard zero.
   * `null` forces the caller to say which of the two it is.
   */
  worst: Severity | null;
  /**
   * The headline: issues at HIGH or above that are not SUSPECTED, with an
   * access-point issue counted once per network (see `issueKey`).
   *
   * It counted every CRITICAL and HIGH row, so a guess carried the same weight
   * as a demonstration and one open guest SSID on twelve radios was twelve. A
   * reviewer strikes those out first, and then doubts the rest.
   */
  significant: number;
  /** CRITICAL and HIGH issues held out of `significant` because they are SUSPECTED. */
  toVerify: number;
}

/** Whether a finding counts toward the headline figure. */
export function countsInHeadline(f: Finding): boolean {
  return SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER.HIGH && f.confidence !== 'SUSPECTED';
}

/**
 * What makes two findings one issue for counting.
 *
 * An encryption or WPS finding is about the network's configuration, which is
 * set once and broadcast by every radio carrying that SSID, so those count
 * once per (network, kind). Everything else is its own issue, keyed by its
 * position: the caller has already decided which rows are distinct (a report
 * keeps one host at two sites as two rows that share a fingerprint).
 */
function issueKey(f: Finding, index: number): string {
  if (f.subject_type === 'AP' && f.network && (f.category === 'encryption' || f.category === 'wps')) {
    const kind = f.fingerprint.split('|').slice(2).join('|');
    return `NETWORK|${f.network}|${kind}`;
  }
  return `ROW|${index}`;
}

export function summarise(findings: Finding[]): RiskSummary {
  const bySeverity: Record<Severity, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  const byConfidence: Record<Confidence, number> = { CONFIRMED: 0, LIKELY: 0, SUSPECTED: 0 };
  let worst: Severity | null = null;
  const headline = new Set<string>();
  const unverified = new Set<string>();

  findings.forEach((f, i) => {
    bySeverity[f.severity]++;
    byConfidence[f.confidence]++;
    if (worst === null || SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[worst]) worst = f.severity;
    if (countsInHeadline(f)) headline.add(issueKey(f, i));
    else if (SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER.HIGH) unverified.add(issueKey(f, i));
  });

  return {
    total: findings.length,
    bySeverity,
    byConfidence,
    worst,
    significant: headline.size,
    toVerify: unverified.size,
  };
}

/**
 * Worst severity for one subject — used for a per-row label in a table.
 *
 * `null` when this subject raised no findings, which is not the same as having
 * been assessed and found informational.
 */
export function severityForSubject(findings: Finding[], subjectId: string): Severity | null {
  const mine = findings.filter(f => f.subject_id.toUpperCase() === subjectId.toUpperCase());
  return summarise(mine).worst;
}

/** What each confidence level claims. Printed by the report and the CRITERIA panel. */
export const CONFIDENCE_MEANING: Record<Confidence, string> = {
  CONFIRMED: 'Directly observed by this tool during the assessment.',
  LIKELY: 'Inferred from strong evidence such as a version banner, but not exercised.',
  SUSPECTED: 'Indicators present but insufficient to assert. Requires manual verification.',
};

/** What the headline CRITICAL + HIGH figure counts: the rule `summarise()` applies. */
export const HEADLINE_COUNT_RULE = 'The headline CRITICAL + HIGH figure counts issues the tool observed or inferred from strong evidence. CRITICAL and HIGH findings at SUSPECTED confidence are counted separately, as needing verification, and an access-point configuration issue is counted once per network name however many access points broadcast it. The severity tables list every finding.';

/**
 * The methodology block the report prints. A severity a reader cannot audit is
 * not evidence, so the scale and the rules travel with the document.
 */
export function describeMethodology() {
  return {
    id: METHODOLOGY_ID,
    version: METHODOLOGY_VERSION,
    bands: SEVERITY_BANDS,
    rules: {
      encryption: Object.fromEntries(
        Object.entries(ENCRYPTION_RULES).map(([k, v]) => [k, { score: v.score, level: scoreToSeverity(v.score) }])
      ),
      wps: Object.fromEntries(Object.entries(WPS_RULES).map(([k, v]) => [k, v.score])) as Record<WpsRuleKey, number>,
      rogue_ap: Object.fromEntries(Object.entries(ROGUE_RULES).map(([k, v]) => [k, v.score])) as Record<keyof typeof ROGUE_RULES, number>,
      exposed_service: Object.fromEntries(
        Object.entries(EXPOSED_SERVICE_RULES).map(([k, v]) => [k, { name: v.name, score: v.score }])
      ),
      service_cve: CVE_SEVERITY_SCORE,
      credentials: { default_login_accepted: 100 },
      snmp: { default_community: 70 },
      service_config: Object.fromEntries(
        Object.entries(SERVICE_RULES).map(([k, v]) => [k, {
          score: v.score, level: scoreToSeverity(v.score), confidence: v.confidence,
        }])
      ),
      service_config_unassessed: { score: 20, level: scoreToSeverity(20), confidence: 'SUSPECTED' },
    },
    confidence_meaning: CONFIDENCE_MEANING,
    limitations: [
      'Severity is assessed from network-observable properties only; it does not account for the business value of the asset or compensating controls that are not visible over the network.',
      HEADLINE_COUNT_RULE,
      'CVE findings are matched from service banners and were not exploited. A banner can be inaccurate or deliberately altered. They are reported as one finding per port, naming every matched CVE, and a banner that names a Linux distribution is reported at SUSPECTED confidence because distributions backport fixes without changing the version. In sweeps from v2.1.1 so is an OpenSSH banner with no portable number such as p1 (OpenBSD\'s own sshd, or a vendor\'s build such as Red Hat\'s), and OpenSSH for Windows: neither version shows the patch level either.',
      'A small number of advisories cannot be matched from a banner at all, because the service does not publish a patch level — SMB and RDP are the cases here. Those are inferred from the Windows version in the NTLM challenge the host\'s SMB service sends to an unauthenticated session setup (DEEP sweeps only), together with the open port, are reported at SUSPECTED confidence with the basis stated in the finding, and must be confirmed by hand: a patched host is indistinguishable from an unpatched one by this method, and their absence is not evidence that a host is patched.',
      'Service-configuration findings state their own basis in each rationale. Some are demonstrated (an anonymous login that was accepted, a database that answered without authentication); others are read from a banner and are recorded at SUSPECTED confidence because no vulnerability was tested. An observation the rule set does not recognise is reported at the lowest reportable score with its severity explicitly unassessed, rather than being dropped or given the scanning module\'s own label.',
      'Absence of a finding is not proof of security: coverage depends on adapter capability, scan duration and the area and address ranges surveyed.',
      'Where an access point published a station count in its BSS Load element, the rationale for an open or WEP network states how many devices were associated. That count is a snapshot taken while the survey was in radio range, not a measure of how much the network is used, and it does not affect the score: an unlocked network is equally misconfigured whether or not anyone is on it. Most adapters do not publish the element at all, and a network whose count is absent is reported without one rather than as having none.',
    ],
  };
}
