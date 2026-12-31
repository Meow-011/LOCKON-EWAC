/**
 * Tests for the one rule set that decides every severity in every report.
 *
 *     npm run test:risk
 *
 * Why this exists.
 *
 * `riskEngine.ts` is 440 lines with no test coverage, and it is the single
 * origin of every severity label, every risk score and every headline count the
 * tool prints. README defers the published methodology to it. An audit of this
 * repository found that the modules carrying tests were essentially clean while
 * every defect found sat in an untested one — this file closes the most
 * expensive gap in that list.
 *
 * What these tests are for: the next round of work deliberately changes numbers
 * that come out of this module (CVE matching, rogue verdicts, deduplication,
 * fabricated defaults). Without a recorded baseline there is no way to tell an
 * intended change from a regression.
 *
 * So this file records CURRENT behaviour, which is not the same as endorsing it.
 * Where the recorded behaviour is arguably wrong, the test says so in a comment
 * and still asserts what the code does today. Changing one of those is a
 * deliberate act that should show up as a failing test and a methodology
 * version bump, not as a silent drift in a document someone already signed.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  assessAccessPoint,
  assessHost,
  assessServiceObservations,
  summarise,
  severityForSubject,
  scoreToSeverity,
  describeMethodology,
  SEVERITY_BANDS,
  SEVERITY_ORDER,
  METHODOLOGY_ID,
  METHODOLOGY_VERSION,
  smbObservations,
  tlsObservations,
  dirbusterObservations,
  hostOfUrl,
  assessSegmentation,
  segmentationFindingRating,
  dedupeFindings,
  encryptionRuleKey,
  severityForEncryption,
  ENCRYPTION_RULES,
  ENCRYPTION_FINDING_MIN_SCORE,
  ENCRYPTION_RULE_SELECTION,
  WPS_RULES,
  ROGUE_RULES,
  wpsRuleKey,
  pairOweTransitions,
} from '../.test-build/riskEngine.mjs';

const ap = (over = {}) => ({ bssid: 'AA:BB:CC:DD:EE:FF', ...over });
const host = (over = {}) => ({ ip: '10.0.0.5', ...over });
const only = (findings, category) => findings.filter(f => f.category === category);
const one = (findings, category) => {
  const hits = only(findings, category);
  assert.equal(hits.length, 1, `expected exactly one '${category}' finding, got ${hits.length}`);
  return hits[0];
};
/**
 * An input scored by the encryption rule `key`: the family of that name, or for
 * a rule no family reaches (the open half of an OWE pair) the example of the
 * selection step that picks it.
 */
const ruleInput = key => encryptionRuleKey(key) === key
  ? { encryption: key }
  : ENCRYPTION_RULE_SELECTION.find(s => s.rule === key).example;

// ── The score → level scale ─────────────────────────────────────────────────

test('every band boundary lands on the level the report prints', () => {
  // Inclusive lower bounds. An off-by-one here silently relabels a whole class
  // of finding in every document.
  assert.equal(scoreToSeverity(100), 'CRITICAL');
  assert.equal(scoreToSeverity(90), 'CRITICAL');
  assert.equal(scoreToSeverity(89), 'HIGH');
  assert.equal(scoreToSeverity(70), 'HIGH');
  assert.equal(scoreToSeverity(69), 'MEDIUM');
  assert.equal(scoreToSeverity(40), 'MEDIUM');
  assert.equal(scoreToSeverity(39), 'LOW');
  assert.equal(scoreToSeverity(15), 'LOW');
  assert.equal(scoreToSeverity(14), 'INFO');
  assert.equal(scoreToSeverity(0), 'INFO');
});

test('a score outside 0-100 is clamped rather than falling through the bands', () => {
  assert.equal(scoreToSeverity(1000), 'CRITICAL');
  assert.equal(scoreToSeverity(-50), 'INFO');
});

test('a fractional score rounds before it is banded', () => {
  assert.equal(scoreToSeverity(89.5), 'CRITICAL'); // rounds to 90
  assert.equal(scoreToSeverity(89.4), 'HIGH');
  assert.equal(scoreToSeverity(14.5), 'LOW');      // rounds to 15
});

test('the bands are ordered high to low, which is what find() relies on', () => {
  for (let i = 1; i < SEVERITY_BANDS.length; i++) {
    assert.ok(
      SEVERITY_BANDS[i - 1].min > SEVERITY_BANDS[i].min,
      'SEVERITY_BANDS must descend, or scoreToSeverity returns the wrong level'
    );
  }
});

// ── The contradiction this module was written to end ────────────────────────

test('WPA1 is HIGH, not LOW — the exact disagreement that produced a self-contradicting PDF', () => {
  // The headline counted WPA1 as vulnerable while the per-row rule
  // (`encryption === 'WEP' || 'OPEN'`) printed the same network as LOW on the
  // same page. One rule set now answers both.
  const f = one(assessAccessPoint(ap({ encryption: 'WPA' })), 'encryption');
  assert.equal(f.risk_score, 72);
  assert.equal(f.severity, 'HIGH');
  assert.equal(f.confidence, 'CONFIRMED');
});

test('the headline count and the per-row label come from the same finding', () => {
  const findings = assessAccessPoint(ap({ encryption: 'WPA' }));
  const summary = summarise(findings);
  assert.equal(summary.worst, 'HIGH');
  assert.equal(summary.significant, 1, 'a HIGH finding must reach the headline figure');
  assert.equal(severityForSubject(findings, 'AA:BB:CC:DD:EE:FF'), 'HIGH');
});

test('open and WEP outrank deprecated WPA1, and all three are reportable', () => {
  const score = enc => one(assessAccessPoint(ap({ encryption: enc })), 'encryption').risk_score;
  assert.equal(score('OPEN'), 95);
  assert.equal(score('WEP'), 92);
  assert.ok(score('OPEN') > score('WEP'), 'no encryption is worse than broken encryption');
  assert.ok(score('WEP') > score('WPA'), 'broken is worse than deprecated');
  assert.equal(scoreToSeverity(score('OPEN')), 'CRITICAL');
  assert.equal(scoreToSeverity(score('WEP')), 'CRITICAL');
});

// ── Encryption strings arrive in several shapes ─────────────────────────────

test('separators and case do not change which rule fires', () => {
  const variants = ['WPA2PSK', 'WPA2-PSK', 'wpa2_psk', 'WPA2 PSK', 'wpa2-PSK'];
  const fingerprints = new Set();
  for (const v of variants) {
    // WPA2 scores below the reporting threshold, so nothing is emitted; the
    // point is that every spelling resolves to the same rule rather than
    // falling through to "unrecognised".
    assert.equal(
      only(assessAccessPoint(ap({ encryption: v })), 'encryption').length, 0,
      `'${v}' should resolve to the WPA2-PSK rule, not be treated as unknown`
    );
  }
  // And for a spelling that IS reportable, the fingerprint is stable across forms.
  for (const v of ['WPAPSK', 'WPA-PSK', 'wpa_psk']) {
    fingerprints.add(one(assessAccessPoint(ap({ encryption: v })), 'encryption').fingerprint);
  }
  assert.equal(fingerprints.size, 1, 'one issue on one AP must have one fingerprint');
});

// ── Station counts as exposure evidence ─────────────────────────────────────
//
// Every OPEN network scores 95 and lands on CRITICAL, so a survey produces a
// page of identical CRITICAL rows — 72 of them at score 95 in one real archive
// on this rig — and the findings table sorts by score, which cannot separate
// them. The BSS Load station count is the observation that can, so it is
// appended to the rationale. These tests exist to keep it evidence rather than
// letting it become a claim.

test('an open network with devices on it says so, and says how many', () => {
  const f = one(assessAccessPoint(ap({ encryption: 'OPEN', connected_stations: 12 })), 'encryption');
  assert.match(f.rationale, /12 devices were associated with it during the survey/);
  assert.match(f.rationale, /exposure\s+in use/, 'the reader needs the conclusion, not only the number');
});

test('one device is not "1 devices"', () => {
  // A report goes to somebody outside the team; the grammar is part of whether
  // it reads as a measurement or as output.
  const f = one(assessAccessPoint(ap({ encryption: 'OPEN', connected_stations: 1 })), 'encryption');
  assert.match(f.rationale, /1 device was associated/);
});

test('a measured zero is reported, and explicitly is not evidence the network is unused', () => {
  // This is the branch that demotes 58 of 72 open networks in a real archive, so
  // it has to be honest about what a short pass can show. Claiming disuse from a
  // 45-second drive-by would be the tool overstating its own observation.
  const f = one(assessAccessPoint(ap({ encryption: 'OPEN', connected_stations: 0 })), 'encryption');
  assert.match(f.rationale, /No device was associated/);
  assert.match(f.rationale, /not evidence the network is unused/);
});

test('an absent station count is not reported as zero devices', () => {
  // "This AP does not publish a count" and "no devices are on this AP" are
  // different observations. Most adapters do not publish the element at all, so
  // this is the common case, not the edge one.
  const silent = one(assessAccessPoint(ap({ encryption: 'OPEN' })), 'encryption');
  assert.doesNotMatch(silent.rationale, /device/i,
    'saying nothing is the only honest option when nothing was measured');

  for (const junk of [null, undefined, '', '3', NaN, Infinity, -1, false, []]) {
    const f = one(assessAccessPoint(ap({ encryption: 'OPEN', connected_stations: junk })), 'encryption');
    assert.equal(f.rationale, silent.rationale,
      `a station count of ${JSON.stringify(junk)} must be treated as unmeasured, not coerced`);
  }
});

test('the station count never moves the score, the severity or the fingerprint', () => {
  // An unlocked network is equally misconfigured whether or not anyone is on it.
  // Scoring a busy one higher would mean scoring a quiet one lower, and would
  // change the severity of an existing finding without the rule set changing —
  // which is what the methodology version is for. The count changes what a
  // reader does first, not what the tool asserts.
  const base = one(assessAccessPoint(ap({ encryption: 'OPEN' })), 'encryption');
  for (const n of [0, 1, 12, 500]) {
    const f = one(assessAccessPoint(ap({ encryption: 'OPEN', connected_stations: n })), 'encryption');
    assert.equal(f.risk_score, base.risk_score);
    assert.equal(f.severity, base.severity);
    assert.equal(f.confidence, base.confidence);
    assert.equal(f.fingerprint, base.fingerprint,
      'a retest must match the same row, so the count cannot be part of identity');
    assert.equal(f.remediation, base.remediation);
  }
});

test('WEP carries the evidence too — its traffic is readable as well', () => {
  const f = one(assessAccessPoint(ap({ encryption: 'WEP', connected_stations: 3 })), 'encryption');
  assert.match(f.rationale, /3 devices were associated/);
});

test('a WPA finding is not padded with a station count', () => {
  // WPA/WPA2 findings are about key strength and offline attack on a captured
  // handshake. Who is associated does not change what to do about them, and
  // printing "no device was associated" under every row would be noise in a
  // document that has to stay readable.
  for (const enc of ['WPA', 'WPA-PSK']) {
    for (const n of [0, 7, undefined]) {
      const f = one(assessAccessPoint(ap({ encryption: enc, connected_stations: n })), 'encryption');
      assert.doesNotMatch(f.rationale, /associated/,
        `${enc} must not carry exposure evidence`);
    }
  }
});

test('the published methodology states what a station count is and is not', () => {
  // The invariant: the appendix a reader audits has to describe the code that
  // ran. The rationale gained a sentence, so the methodology has to account for
  // it — otherwise the document asserts something its own method section does
  // not cover.
  const m = describeMethodology();
  const text = m.limitations.join(' ');
  assert.match(text, /BSS Load/);
  assert.match(text, /does not affect the score/);
  assert.match(text, /reported without one rather than as having none/);
});

// ── An acceptable configuration must not manufacture a finding ──────────────

test('WPA3 raises nothing, because there is nothing to report', () => {
  assert.deepEqual(assessAccessPoint(ap({ encryption: 'WPA3' })), []);
  assert.deepEqual(assessAccessPoint(ap({ encryption: 'WPA3-SAE' })), []);
});

test('WPA2 raises nothing — it scores below the reporting threshold', () => {
  assert.deepEqual(assessAccessPoint(ap({ encryption: 'WPA2' })), []);
  assert.equal(scoreToSeverity(10), 'INFO');
});

test('an absent encryption field is not a finding, and not a clean bill of health either', () => {
  // The engine reports nothing when it could not read the security mode. The
  // rule set must stay silent rather than invent either verdict; saying
  // "no findings" about an unread AP is the report layer's job to caveat.
  assert.deepEqual(assessAccessPoint(ap()), []);
  assert.deepEqual(assessAccessPoint(ap({ encryption: '' })), []);
  assert.deepEqual(assessAccessPoint(ap({ encryption: 'UNKNOWN' })), []);
  assert.deepEqual(assessAccessPoint(ap({ encryption: 'unknown' })), []);
});

test('a security mode with no rule is surfaced as unassessed, not as safe', () => {
  const f = one(assessAccessPoint(ap({ encryption: 'WPA4-QUANTUM' })), 'encryption');
  assert.equal(f.risk_score, 20);
  assert.equal(f.severity, 'LOW');
  assert.equal(f.confidence, 'SUSPECTED');
  assert.match(f.rationale, /does not have a rule for/);
  assert.match(f.rationale, /WPA4-QUANTUM/, 'the unrecognised value itself must be quoted for the reader');
});

// ── WPS ─────────────────────────────────────────────────────────────────────

test('an unknown WPS state raises nothing, so no report may claim WPS was measured', () => {
  // `wps_enabled` is only an observation when the beacon was read for WPS
  // (`wps_measured`). This module correctly stays silent when it is absent. Any "no WPS observed" wording
  // downstream is therefore a claim this rule set never made.
  assert.equal(only(assessAccessPoint(ap({ encryption: 'WPA2' })), 'wps').length, 0);
  assert.equal(only(assessAccessPoint(ap({ wps_enabled: undefined })), 'wps').length, 0);
  assert.equal(only(assessAccessPoint(ap({ wps_enabled: false })), 'wps').length, 0);
});

test('unlocked WPS with no stated version is HIGH and defeats an otherwise sound WPA2 setup', () => {
  // No version is an archive from before the beacon parser read it, scored as
  // WPS 1.0 (rule set 9).
  const findings = assessAccessPoint(ap({ encryption: 'WPA2', wps_enabled: true }));
  const f = one(findings, 'wps');
  assert.equal(f.risk_score, 75);
  assert.equal(f.severity, 'HIGH');
  assert.equal(f.confidence, 'CONFIRMED');
  // The whole reason a binary encryption verdict was not enough.
  assert.equal(summarise(findings).significant, 1);
  assert.equal(only(findings, 'encryption').length, 0, 'WPA2 itself is still not a finding');
});

test('rate-limited WPS drops to LOW, below the MEDIUM floor', () => {
  // 35 sits below the MEDIUM floor of 40, so a locked WPS AP is reported at
  // LOW whatever version it advertises, and `describeMethodology` publishes
  // the number.
  const f = one(assessAccessPoint(ap({ wps_enabled: true, wps_locked: true })), 'wps');
  assert.equal(f.risk_score, 35);
  assert.equal(f.severity, 'LOW');
  assert.match(f.rationale, /rate-limiting/);
  assert.match(f.title, /rate-limited/);
});

test('rule set 9: unlocked WPS 2.0 is MEDIUM, CONFIRMED as advertised, and says what the beacon cannot show', () => {
  const findings = assessAccessPoint(ap({ ssid: 'LAB', encryption: 'WPA2', wps_enabled: true, wps_locked: false, wps_version: '2.0' }));
  const f = one(findings, 'wps');
  assert.equal(f.risk_score, 55);
  assert.equal(f.severity, 'MEDIUM');
  assert.equal(f.confidence, 'CONFIRMED');
  assert.match(f.title, /^WPS 2\.0 advertised, not locked — LAB/);
  assert.match(f.rationale, /not locked when heard/);
  assert.match(f.rationale, /2\.0 requires/);
  assert.match(f.rationale, /Pixie Dust/);
  assert.match(f.rationale, /cannot be seen from the beacon/);
  assert.doesNotMatch(f.rationale, /without lockout|effectively recoverable/);
  assert.match(f.remediation, /Disable WPS/);
  // MEDIUM is out of the headline.
  assert.equal(summarise(findings).significant, 0);
  // Any 2.x and a bare major number are 2.0 or later.
  for (const v of ['2', '2.1', ' 2.0 ']) {
    assert.equal(one(assessAccessPoint(ap({ wps_enabled: true, wps_version: v })), 'wps').severity, 'MEDIUM', v);
  }
});

test('rule set 9: unlocked WPS 1.0 stays HIGH, and claims no more than the beacon shows', () => {
  const f = one(assessAccessPoint(ap({ wps_enabled: true, wps_version: '1.0' })), 'wps');
  assert.equal(f.risk_score, 75);
  assert.equal(f.severity, 'HIGH');
  assert.equal(f.confidence, 'CONFIRMED');
  assert.match(f.title, /^WPS 1\.0 advertised, not locked/);
  assert.match(f.rationale, /no mandated PIN lockout/);
  assert.match(f.rationale, /cannot be seen from the beacon/);
  assert.doesNotMatch(f.rationale, /without lockout|effectively recoverable/);
});

test('rule set 9: a missing or unreadable WPS version is scored as 1.0', () => {
  for (const wps_version of [undefined, null, '', 'n/a', '2.0beta']) {
    const f = one(assessAccessPoint(ap({ wps_enabled: true, wps_version })), 'wps');
    assert.equal(f.risk_score, 75, String(wps_version));
    assert.equal(f.severity, 'HIGH', String(wps_version));
    assert.match(f.title, /^WPS \(version not stated\) advertised, not locked/, String(wps_version));
  }
});

test('rule set 9: a locked access point is LOW whatever version it advertises', () => {
  for (const wps_version of ['2.0', '1.0', undefined]) {
    const f = one(assessAccessPoint(ap({ wps_enabled: true, wps_locked: true, wps_version })), 'wps');
    assert.equal(f.risk_score, 35, String(wps_version));
    assert.equal(f.severity, 'LOW', String(wps_version));
    assert.match(f.title, /rate-limited/);
  }
});

test('rule set 9: the WPS fingerprint does not depend on version or lock state, so a retest still matches', () => {
  const fp = over => one(assessAccessPoint(ap({ wps_enabled: true, ...over })), 'wps').fingerprint;
  assert.equal(fp({ wps_version: '2.0' }), 'AP|AA:BB:CC:DD:EE:FF|wps');
  assert.equal(fp({ wps_version: '1.0' }), 'AP|AA:BB:CC:DD:EE:FF|wps');
  assert.equal(fp({}), 'AP|AA:BB:CC:DD:EE:FF|wps');
  assert.equal(fp({ wps_version: '2.0', wps_locked: true }), 'AP|AA:BB:CC:DD:EE:FF|wps');
});

test('rule set 10: the methodology version moved with the OWE transition rule', () => {
  assert.ok(METHODOLOGY_VERSION >= 10);
  const f = one(assessAccessPoint(ap({ wps_enabled: true, wps_version: '2.0' })), 'wps');
  assert.equal(f.methodology, `${METHODOLOGY_ID}@${METHODOLOGY_VERSION}/wps`);
});

test('rule set 11: the methodology version moved with the debugger console rules', () => {
  assert.ok(METHODOLOGY_VERSION >= 11);
  const [f] = assessServiceObservations('10.0.0.9', [{ code: 'web_debug_console', port: 5000, detail: '/console' }]);
  assert.equal(f.methodology, `${METHODOLOGY_ID}@${METHODOLOGY_VERSION}/service_config/web_debug_console`);
});

test('rule set 12: the methodology version moved with the Basic authentication rule', () => {
  assert.ok(METHODOLOGY_VERSION >= 12);
  const [f] = assessServiceObservations('10.0.0.9', [{ code: 'web_cleartext_basic_auth', port: 80 }]);
  assert.equal(f.methodology, `${METHODOLOGY_ID}@${METHODOLOGY_VERSION}/service_config/web_cleartext_basic_auth`);
});

test('rule set 13: the methodology version moved with the DEEP sweep\'s SMB record', () => {
  assert.equal(METHODOLOGY_VERSION, 13);
  const smb = { port: 445, signing_required: false, smbv1_enabled: false };
  const [f] = only(assessHost(host({ open_ports: [{ port: 445, service: 'smb' }], smb })), 'service_config');
  assert.equal(f.methodology, `${METHODOLOGY_ID}@13/service_config/smb_signing`);
});

// ── Rogue AP: severity and confidence are separate axes ─────────────────────

test('a CLEAR or absent verdict raises no rogue finding', () => {
  assert.equal(only(assessAccessPoint(ap({ rogue_verdict: 'CLEAR' })), 'rogue_ap').length, 0);
  assert.equal(only(assessAccessPoint(ap({ rogue_verdict: '' })), 'rogue_ap').length, 0);
  assert.equal(only(assessAccessPoint(ap()), 'rogue_ap').length, 0);
});

test('each rogue verdict maps to its own score and its own confidence', () => {
  const at = verdict => one(assessAccessPoint(ap({ rogue_verdict: verdict })), 'rogue_ap');

  const confirmed = at('CONFIRMED');
  assert.equal(confirmed.risk_score, 90);
  assert.equal(confirmed.severity, 'CRITICAL');
  assert.equal(confirmed.confidence, 'CONFIRMED');

  const likely = at('LIKELY');
  assert.equal(likely.risk_score, 75);
  assert.equal(likely.severity, 'HIGH');
  assert.equal(likely.confidence, 'LIKELY');

  const suspected = at('SUSPECTED');
  assert.equal(suspected.confidence, 'SUSPECTED');
  // The rogue rule is the one place where verdict strength scales severity too,
  // and that is now stated as an exception in the module docstring and in the
  // report prose rather than contradicted by both. The reason it stays: the
  // headline figure is severity-only, so without this ladder every unconfirmed
  // suspicion would inflate the number a manager reads first.
  assert.equal(suspected.risk_score, 45);
  assert.equal(suspected.severity, 'MEDIUM');
});

test('the rogue ladder is monotonic in the verdict, which is what keeps it defensible', () => {
  const score = v => one(assessAccessPoint(ap({ rogue_verdict: v })), 'rogue_ap').risk_score;
  assert.ok(score('CONFIRMED') > score('LIKELY'), 'a confirmed rogue must outrank a likely one');
  assert.ok(score('LIKELY') > score('SUSPECTED'), 'a likely rogue must outrank a suspected one');
});

test('a low confidence never raises a severity, on any rule', () => {
  // The weaker half of the claim the report makes, and the half that is true:
  // uncertainty may hold a score down but never pushes one up.
  const confirmed = one(assessAccessPoint(ap({ rogue_verdict: 'CONFIRMED' })), 'rogue_ap');
  for (const v of ['LIKELY', 'SUSPECTED']) {
    const weaker = one(assessAccessPoint(ap({ rogue_verdict: v })), 'rogue_ap');
    assert.ok(weaker.risk_score <= confirmed.risk_score, `${v} must not outrank CONFIRMED`);
  }
});

test('a lowercase verdict from the engine is still honoured', () => {
  const f = one(assessAccessPoint(ap({ rogue_verdict: 'confirmed' })), 'rogue_ap');
  assert.equal(f.severity, 'CRITICAL');
});

test('a suspected rogue is never reduced to INFO, whatever its confidence', () => {
  for (const v of ['SUSPECTED', 'LIKELY', 'CONFIRMED']) {
    const f = one(assessAccessPoint(ap({ rogue_verdict: v })), 'rogue_ap');
    assert.ok(SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER.MEDIUM, `${v} must stay reportable`);
  }
});

test('the indicators the engine scored are quoted as the reason', () => {
  const f = one(assessAccessPoint(ap({
    rogue_verdict: 'LIKELY',
    rogue_indicators: [
      { code: 'ssid_encryption_split', weight: 3, detail: 'Same SSID advertised with two encryption types.' },
      { code: 'vendor_mismatch', weight: 2, detail: 'BSSID vendor differs from its peers.' },
    ],
  })), 'rogue_ap');
  assert.match(f.rationale, /Same SSID advertised with two encryption types\./);
  assert.match(f.rationale, /BSSID vendor differs from its peers\./);
});

test('a verdict with no indicators still states why it was raised', () => {
  const f = one(assessAccessPoint(ap({ rogue_verdict: 'LIKELY' })), 'rogue_ap');
  assert.ok(f.rationale.length > 0, 'rationale is never empty — a label a reader cannot audit is not evidence');
  assert.match(f.rationale, /above the reporting threshold/);
});

// ── Every finding carries what makes it auditable ───────────────────────────

test('no finding ever ships without a rationale, a methodology tag and a fingerprint', () => {
  const findings = [
    ...assessAccessPoint(ap({ encryption: 'OPEN', wps_enabled: true, rogue_verdict: 'LIKELY' })),
    ...assessAccessPoint(ap({ encryption: 'MYSTERY-MODE' })),
    ...assessHost(host({
      default_creds: [{ username: 'admin', password: 'admin', port: 22, service: 'SSH' }],
      snmp_communities: ['public'],
      open_ports: [{ port: 23, service: 'telnet', cves: [{ cve: 'CVE-2020-1', severity: 'HIGH' }] }],
    })),
  ];
  assert.ok(findings.length >= 7, 'sanity: the fixture should produce a spread of findings');
  for (const f of findings) {
    assert.ok(f.rationale && f.rationale.trim().length > 0, `${f.category} has no rationale`);
    assert.equal(f.methodology.startsWith(`${METHODOLOGY_ID}@${METHODOLOGY_VERSION}/`), true, f.methodology);
    assert.ok(f.fingerprint && f.fingerprint.length > 0, `${f.category} has no fingerprint`);
    assert.equal(f.severity, scoreToSeverity(f.risk_score), `${f.category}: label disagrees with its own score`);
    assert.ok(['SUSPECTED', 'LIKELY', 'CONFIRMED'].includes(f.confidence), f.confidence);
  }
});

test('a fingerprint is stable across runs, so a retest recognises the same issue', () => {
  const input = ap({ encryption: 'OPEN', wps_enabled: true, rogue_verdict: 'LIKELY' });
  const a = assessAccessPoint(input).map(f => f.fingerprint);
  const b = assessAccessPoint(input).map(f => f.fingerprint);
  assert.deepEqual(a, b);
});

test('a fingerprint ignores BSSID letter case, so one device is not two rows', () => {
  const upper = assessAccessPoint(ap({ bssid: 'AA:BB:CC:DD:EE:FF', encryption: 'OPEN' }))[0].fingerprint;
  const lower = assessAccessPoint(ap({ bssid: 'aa:bb:cc:dd:ee:ff', encryption: 'OPEN' }))[0].fingerprint;
  assert.equal(upper, lower);
});

test('different issues on one device get different fingerprints', () => {
  const findings = assessAccessPoint(ap({ encryption: 'OPEN', wps_enabled: true, rogue_verdict: 'LIKELY' }));
  const prints = findings.map(f => f.fingerprint);
  assert.equal(new Set(prints).size, prints.length, 'three issues must not collapse into one row');
});

test('the fingerprint does not move when the score does', () => {
  // Identity is subject + issue, never a score or a timestamp. If this breaks,
  // every retest reports every finding as newly discovered.
  const locked = assessAccessPoint(ap({ wps_enabled: true, wps_locked: true }))[0];
  const unlocked = assessAccessPoint(ap({ wps_enabled: true, wps_locked: false }))[0];
  assert.notEqual(locked.risk_score, unlocked.risk_score);
  assert.equal(locked.fingerprint, unlocked.fingerprint);
});

test('the simulated flag travels with the finding in both spellings', () => {
  assert.equal(assessAccessPoint(ap({ encryption: 'OPEN', simulated: true }))[0].is_simulated, true);
  assert.equal(assessAccessPoint(ap({ encryption: 'OPEN', is_simulated: 1 }))[0].is_simulated, true);
  assert.equal(assessAccessPoint(ap({ encryption: 'OPEN' }))[0].is_simulated, false);
});

// ── Hosts ───────────────────────────────────────────────────────────────────

test('an empty host produces no findings at all', () => {
  assert.deepEqual(assessHost(host()), []);
  assert.deepEqual(assessHost(host({ open_ports: [] })), []);
});

test('the computer that ran the sweep is not assessed, whatever it has open', () => {
  // It is the auditor's machine, not the client's: a real sweep reported a
  // laptop's own SMB as a finding about the network under audit.
  const smb = { open_ports: [{ port: 445, service: 'SMB' }] };
  assert.ok(assessHost(host(smb)).length > 0);
  assert.deepEqual(assessHost(host({ ...smb, isSelf: true })), []);
});

test('an accepted factory login is the one finding scored at the ceiling', () => {
  const f = one(assessHost(host({
    default_creds: [{ username: 'admin', password: 'admin', port: 22, service: 'SSH' }],
  })), 'credentials');
  assert.equal(f.risk_score, 100);
  assert.equal(f.severity, 'CRITICAL');
  assert.equal(f.confidence, 'CONFIRMED');
  assert.match(f.rationale, /demonstrated access, not a theoretical weakness/);
  assert.match(f.rationale, /admin/);
  assert.match(f.title, /SSH \(port 22\)/);
  assert.doesNotMatch(f.rationale + f.title, /admin\/admin|:admin/, 'the password itself is not repeated in the finding');
});

test('each service that accepted a factory login is its own finding', () => {
  const findings = only(assessHost(host({
    default_creds: [
      { username: 'admin', password: 'admin', port: 22, service: 'SSH' },
      { username: 'admin', password: '', port: 21, service: 'FTP' },
    ],
  })), 'credentials');
  assert.equal(findings.length, 2);
  assert.notEqual(findings[0].fingerprint, findings[1].fingerprint);
});

test('credentials with no username are not a finding', () => {
  assert.equal(only(assessHost(host({ default_creds: [{ username: '' }] })), 'credentials').length, 0);
});

test('a CVE from a banner is LIKELY and says it was not exploited', () => {
  const f = one(assessHost(host({
    open_ports: [{ port: 6379, service: 'redis', cves: [{ cve: 'CVE-2022-0543', severity: 'CRITICAL', description: 'Lua sandbox escape.' }] }],
  })), 'service_cve');
  assert.equal(f.risk_score, 95);
  assert.equal(f.severity, 'CRITICAL');
  // A banner match is never CONFIRMED, however severe the CVE.
  assert.equal(f.confidence, 'LIKELY');
  assert.match(f.rationale, /not exploited during this assessment/);
  assert.match(f.rationale, /port 6379/);
});

test('a CVE whose severity was never established is scored 40 and prints MEDIUM', () => {
  // RECORDED, NOT ENDORSED. `cve_feed.py` emits severity "UNKNOWN" whenever the
  // record carries no CVSS metric, and an unknown severity becomes a MEDIUM
  // with nothing marking that it was never established.
  const noSeverity = one(assessHost(host({
    open_ports: [{ port: 80, cves: [{ cve: 'CVE-2024-0001' }] }],
  })), 'service_cve');
  assert.equal(noSeverity.risk_score, 40);
  assert.equal(noSeverity.severity, 'MEDIUM');

  const explicitUnknown = one(assessHost(host({
    open_ports: [{ port: 80, cves: [{ cve: 'CVE-2024-0002', severity: 'UNKNOWN' }] }],
  })), 'service_cve');
  assert.equal(explicitUnknown.risk_score, 40);

  const nonsense = one(assessHost(host({
    open_ports: [{ port: 80, cves: [{ cve: 'CVE-2024-0003', severity: 'WOBBLY' }] }],
  })), 'service_cve');
  assert.equal(nonsense.risk_score, 40, 'an unrecognised severity must not throw or score 0');
});

test('CVEs are one finding per port, each port with its own fingerprint', () => {
  // v7: one per port, not one per CVE. A single out-of-date web server put
  // thirty-five HIGH and CRITICAL rows in the headline for one fix.
  const findings = only(assessHost(host({
    open_ports: [
      { port: 80, cves: [{ cve: 'CVE-1', severity: 'HIGH' }, { cve: 'CVE-2', severity: 'LOW' }] },
      { port: 443, cves: [{ cve: 'CVE-1', severity: 'HIGH' }] },
    ],
  })), 'service_cve');
  assert.equal(findings.length, 2);
  assert.equal(new Set(findings.map(f => f.fingerprint)).size, 2, 'the same CVE on two ports is two findings');
  const p80 = findings.find(f => /port 80/.test(f.title));
  assert.equal(p80.fingerprint, 'HOST|10.0.0.5|service_cve|80');
  assert.match(p80.rationale, /CVE-1 \(HIGH\), CVE-2 \(LOW\)/, 'every CVE is named, worst first');
});

test('a port matching many CVEs is one finding at the worst one, naming them all', () => {
  const cves = Array.from({ length: 14 }, (_, i) => ({ cve: `CVE-2021-${1000 + i}`, severity: i === 7 ? 'CRITICAL' : 'HIGH' }));
  const f = one(assessHost(host({ open_ports: [{ port: 80, service: 'http', banner: 'Apache/2.4.29', cves }] })), 'service_cve');
  assert.equal(f.risk_score, 95);
  assert.equal(f.severity, 'CRITICAL');
  assert.equal(f.confidence, 'LIKELY');
  assert.match(f.title, /14 known CVEs on port 80 \(http\), worst CVE-2021-1007/);
  assert.match(f.rationale, /^The version reported on port 80 \(http\) falls inside the affected range of 14 published CVEs: CVE-2021-1007 \(CRITICAL\)/);
  assert.match(f.rationale, /and 4 more/, 'the list is cut at ten and says how many it left out');
  assert.match(f.rationale, /Banner: "Apache\/2\.4\.29"/, 'the evidence a reader can check');
});

test('a banner is cut at 120 characters, never through a surrogate pair', () => {
  /*
    It was cut at 120 UTF-16 units, so an emoji across the 120th left its first
    half in the rationale, and the database write of that finding was refused
    by the Tauri IPC (serde_json rejects a lone surrogate).
  */
  const head = '220 (vsFTPd 2.3.4) ' + 'Welcome to the Port Kestrel depot file server, '.repeat(3);
  const greeting = head.slice(0, 119) + '\u{1F69A} ok';            // the emoji is units 119 and 120
  assert.equal(greeting.codePointAt(119), 0x1F69A);
  const f = one(assessHost(host({ open_ports: [{ port: 21, service: 'FTP', banner: greeting,
    cves: [{ cve: 'CVE-2011-2523', severity: 'CRITICAL', description: 'vsftpd 2.3.4 backdoor' }] }] })), 'service_cve');
  assert.ok(!/\p{Cs}/u.test(f.rationale), 'half a surrogate pair reached the rationale');
  assert.ok(f.rationale.includes(`Banner: "${head.slice(0, 119)}\u{1F69A}"`), 'the 120th character is kept whole');
});

test('the same CVE matched twice on one port is listed once', () => {
  const f = one(assessHost(host({ open_ports: [{ port: 80, cves: [
    { cve: 'CVE-1', severity: 'HIGH' }, { cve: 'cve-1', severity: 'HIGH' },
  ] }] })), 'service_cve');
  assert.match(f.title, /^CVE-1 on port 80/);
});

test('a banner naming a distribution is SUSPECTED and says why', () => {
  const findings = only(assessHost(host({ open_ports: [{ port: 22, banner: 'OpenSSH_7.6p1 Ubuntu-4ubuntu0.7', cves: [
    { cve: 'CVE-A', severity: 'HIGH', inferred: true, possibly_backported: true, basis: 'Ubuntu backports fixes without changing the version.' },
    { cve: 'CVE-B', severity: 'MEDIUM' },
  ] }] })), 'service_cve');
  assert.equal(findings.length, 2, 'a clean match and a backport-possible match are kept apart');
  const back = findings.find(f => f.confidence === 'SUSPECTED');
  assert.equal(back.fingerprint, 'HOST|10.0.0.5|service_cve|22:backport');
  assert.match(back.rationale, /Ubuntu backports fixes/);
  assert.match(back.rationale, /security tracker/);
  assert.equal(findings.find(f => f.confidence === 'LIKELY').fingerprint, 'HOST|10.0.0.5|service_cve|22');
});

test('a vendor build is SUSPECTED and sent to its vendor, not to a version outside the range', () => {
  // v2.1.1: the engine qualifies OpenSSH for Windows, and an OpenSSH release
  // with no portable number, as it does a distribution's package. A patched
  // build of either never leaves the range, so "update to a version outside
  // the affected range" was advice it could not follow.
  const f = one(assessHost(host({ open_ports: [{ port: 22, banner: 'SSH-2.0-OpenSSH_for_Windows_9.5', cves: [
    { cve: 'CVE-2024-6387', severity: 'HIGH', inferred: true, possibly_backported: true,
      basis: "The banner reports OpenSSH for Windows 9.5, Microsoft's port of OpenSSH." },
  ] }] })), 'service_cve');
  assert.equal(f.confidence, 'SUSPECTED');
  assert.equal(f.fingerprint, 'HOST|10.0.0.5|service_cve|22:backport');
  assert.match(f.rationale, /Microsoft's port of OpenSSH/);
  assert.match(f.rationale, /check the installed build against its vendor's security advisories/);
  assert.doesNotMatch(f.rationale, /installed package/);
  assert.match(f.remediation, /its vendor's security advisories/);
  assert.doesNotMatch(f.remediation, /outside the affected range/);
  // A plain banner match is still told to leave the range.
  const plain = one(assessHost(host({ open_ports: [{ port: 22, banner: 'SSH-2.0-OpenSSH_9.6p1', cves: [
    { cve: 'CVE-2024-6387', severity: 'HIGH' }] }] })), 'service_cve');
  assert.equal(plain.confidence, 'LIKELY');
  assert.match(plain.remediation, /outside the affected range/);
  // The method appendix says so, for the reader of the report.
  const text = describeMethodology().limitations.join(' ');
  assert.match(text, /OpenSSH banner with no portable number/);
  assert.match(text, /OpenSSH for Windows/);
});

test('an exposed service is CONFIRMED, because reachability was observed', () => {
  const f = one(assessHost(host({ open_ports: [{ port: 23, service: 'telnet' }] })), 'exposed_service');
  assert.equal(f.risk_score, 85);
  assert.equal(f.severity, 'HIGH');
  assert.equal(f.confidence, 'CONFIRMED');
  assert.match(f.rationale, /Confirmed reachable/);
});

test('a port with no exposure rule contributes nothing', () => {
  assert.deepEqual(assessHost(host({ open_ports: [{ port: 8081 }, { port: 49152 }] })), []);
});

test('cleartext protocols outrank database exposure, which outranks nothing at all', () => {
  const score = port => one(assessHost(host({ open_ports: [{ port }] })), 'exposed_service').risk_score;
  assert.ok(score(23) > score(21), 'telnet is worse than FTP');
  assert.equal(scoreToSeverity(score(23)), 'HIGH');
});

test('a port probe claims reachability, not a missing password nobody tested', () => {
  // v7: Redis, MongoDB, Elasticsearch and VNC were HIGH on "often has no
  // password". A port probe does not test that, so they are MEDIUM and say so.
  for (const port of [6379, 27017, 9200, 5900]) {
    const f = one(assessHost(host({ open_ports: [{ port }] })), 'exposed_service');
    assert.equal(f.severity, 'MEDIUM', `port ${port}`);
    assert.match(f.rationale, /not tested/, `port ${port} says what was not tested`);
  }
});

test('a demonstrated weakness replaces the port-only finding for the same port', () => {
  const hostFindings = assessHost(host({ open_ports: [{ port: 6379 }, { port: 23 }, { port: 3306 }, { port: 445 }] }));
  const checks = assessServiceObservations('10.0.0.5', [
    { code: 'redis_no_auth', port: 6379 },
    { code: 'telnet_cleartext', port: 23 },
    { code: 'mysql_exposed', port: 3306 },
  ]);
  const kept = dedupeFindings([...hostFindings, ...checks]);
  assert.deepEqual(only(kept, 'exposed_service').map(f => f.fingerprint), ['HOST|10.0.0.5|exposed_service|445'],
    'only the exposure no check covered is left');
  assert.equal(only(kept, 'service_config').length, 3);
});

test('a check on a different port does not remove a port-only finding', () => {
  const kept = dedupeFindings([
    ...assessHost(host({ open_ports: [{ port: 23 }] })),
    ...assessServiceObservations('10.0.0.5', [{ code: 'telnet_cleartext', port: 2323 }]),
    ...assessServiceObservations('10.0.0.9', [{ code: 'telnet_cleartext', port: 23 }]),
  ]);
  assert.equal(only(kept, 'exposed_service').length, 1);
});

test('a default SNMP community is a confirmed disclosure and counts what answered', () => {
  const f = one(assessHost(host({ snmp_communities: ['public', 'private'] })), 'snmp');
  assert.equal(f.risk_score, 70);
  assert.equal(f.severity, 'HIGH');
  assert.equal(f.confidence, 'CONFIRMED');
  assert.match(f.rationale, /2 well-known community string/);
});

test('an empty SNMP list is not a finding', () => {
  assert.equal(only(assessHost(host({ snmp_communities: [] })), 'snmp').length, 0);
});

test('a hostname is used in the label when present, and the IP alone when not', () => {
  const named = assessHost(host({ hostname: 'nas01', open_ports: [{ port: 23 }] }))[0];
  assert.match(named.title, /nas01 \(10\.0\.0\.5\)/);
  const bare = assessHost(host({ open_ports: [{ port: 23 }] }))[0];
  assert.match(bare.title, /10\.0\.0\.5/);
  assert.doesNotMatch(bare.title, /undefined/, 'a missing hostname must never print as "undefined"');
});

test('an AP label never prints undefined when the SSID is hidden', () => {
  const f = assessAccessPoint(ap({ encryption: 'OPEN' }))[0];
  assert.doesNotMatch(f.title, /undefined/);
  assert.match(f.title, /AA:BB:CC:DD:EE:FF/);
});

// ── Service observations from the deep inspection modules ──────────────────

test('a service observation becomes a finding this report can carry', () => {
  // These reached no further than React state before: `findings` was written
  // from two places only, so an unauthenticated Redis appeared on screen at
  // CRITICAL while the PDF raised nothing for that host.
  const f = assessServiceObservations('10.0.0.5', [
    { code: 'redis_no_auth', port: 6379, description: 'Redis answered INFO without auth.' },
  ]);
  assert.equal(f.length, 1);
  assert.equal(f[0].subject_type, 'HOST');
  assert.equal(f[0].subject_id, '10.0.0.5');
  assert.equal(f[0].category, 'service_config');
  assert.equal(f[0].severity, 'CRITICAL');
  assert.equal(f[0].confidence, 'CONFIRMED');
});

test('the severity comes from this rule set, never from the engine label', () => {
  // `vuln_engine.py` hardcodes its own severity per check and its `cve` field
  // carries CWE ids and the literal string "N/A". Neither may reach a document
  // that claims one rule set decides every severity.
  const f = assessServiceObservations('10.0.0.5', [
    { code: 'mysql_exposed', port: 3306, severity: 'CRITICAL', cve: 'N/A' },
  ]);
  assert.equal(f[0].risk_score, 55, 'the engine said CRITICAL; the rule set decides');
  assert.equal(f[0].severity, 'MEDIUM');
  assert.ok(!('cve' in f[0]), 'a CWE id must not travel as a CVE');
});

test('a demonstrated weakness is CONFIRMED and a banner reading is not', () => {
  const demonstrated = assessServiceObservations('10.0.0.5', [{ code: 'ftp_anonymous', port: 21 }]);
  assert.equal(demonstrated[0].confidence, 'CONFIRMED');
  assert.match(demonstrated[0].rationale, /not an inference from a banner/);

  const inferred = assessServiceObservations('10.0.0.5', [{ code: 'ssh_openssh_outdated', port: 22 }]);
  assert.equal(inferred[0].confidence, 'SUSPECTED');
  assert.match(inferred[0].rationale, /banner reading only/);
  assert.match(inferred[0].rationale, /backport/, 'the reader must be told why a banner can mislead');
});

test('an unrecognised observation is reported, but never at an assessed severity', () => {
  // Dropping it would hide a real observation; trusting the engine's label would
  // put a number in the report that no rule set produced.
  const f = assessServiceObservations('10.0.0.5', [
    { code: 'some_future_check', port: 1234, vuln: 'Mystery Finding', severity: 'CRITICAL' },
  ]);
  assert.equal(f.length, 1);
  assert.equal(f[0].risk_score, 20);
  assert.equal(f[0].severity, 'LOW');
  assert.equal(f[0].confidence, 'SUSPECTED');
  assert.match(f[0].rationale, /no severity was independently assessed/);
  assert.match(f[0].rationale, /Mystery Finding/, 'the original label must survive for the reader');
  assert.equal(summarise(f).significant, 0, 'an unassessed observation must not reach the headline figure');
});

test('an observation with no target is dropped rather than attributed to nothing', () => {
  assert.deepEqual(assessServiceObservations('', [{ code: 'ftp_anonymous' }]), []);
  assert.deepEqual(assessServiceObservations('   ', [{ code: 'ftp_anonymous' }]), []);
});

test('an empty or missing observation list produces nothing', () => {
  assert.deepEqual(assessServiceObservations('10.0.0.5', []), []);
  assert.deepEqual(assessServiceObservations('10.0.0.5', undefined), []);
});

test('two findings on one host keep separate fingerprints, and repeat scans match', () => {
  const obs = [
    { code: 'ftp_anonymous', port: 21 },
    { code: 'telnet_cleartext', port: 23 },
  ];
  const first = assessServiceObservations('10.0.0.5', obs);
  const second = assessServiceObservations('10.0.0.5', obs);
  assert.equal(new Set(first.map(f => f.fingerprint)).size, 2);
  assert.deepEqual(first.map(f => f.fingerprint), second.map(f => f.fingerprint));
});

test('the same check on two ports is two findings', () => {
  const f = assessServiceObservations('10.0.0.5', [
    { code: 'http_server_version', port: 80 },
    { code: 'http_server_version', port: 8080 },
  ]);
  assert.equal(f.length, 2);
  assert.equal(new Set(f.map(x => x.fingerprint)).size, 2);
});

test('every service finding carries the auditable fields', () => {
  const codes = Object.keys(describeMethodology().rules.service_config);
  assert.ok(codes.length >= 10, 'the published rule table should cover the engine checks');
  for (const code of codes) {
    const f = assessServiceObservations('10.0.0.5', [{ code, port: 80 }])[0];
    assert.ok(f.rationale.trim().length > 0, `${code} has no rationale`);
    assert.ok(f.remediation && f.remediation.trim().length > 0, `${code} has no remediation`);
    assert.equal(f.severity, scoreToSeverity(f.risk_score), `${code}: label disagrees with score`);
    assert.match(f.methodology, /service_config\//);
  }
});

test('the published service scores are the scores the assessor applies', () => {
  const published = describeMethodology().rules.service_config;
  for (const [code, rule] of Object.entries(published)) {
    const f = assessServiceObservations('10.0.0.5', [{ code, port: 80 }])[0];
    assert.equal(f.risk_score, rule.score, `published score for ${code} is not the one applied`);
    assert.equal(f.confidence, rule.confidence, `published confidence for ${code} is not the one applied`);
    assert.equal(rule.level, scoreToSeverity(rule.score));
  }
});

test('the engine detail is preserved in the rationale, not replaced by it', () => {
  const f = assessServiceObservations('10.0.0.5', [
    { code: 'ftp_anonymous', port: 21, description: 'Banner said vsFTPd 3.0.3.' },
  ])[0];
  assert.match(f.rationale, /Banner said vsFTPd 3\.0\.3\./);
  assert.match(f.rationale, /accepted an anonymous login/, 'the rule set rationale must still lead');
});

test('the methodology tells the reader what a service finding is based on', () => {
  const limitations = describeMethodology().limitations;
  assert.ok(
    limitations.some(l => /Service-configuration findings/.test(l)),
    'the report must explain that some service findings are demonstrated and some are banner-read'
  );
});

// ── Aggregation ─────────────────────────────────────────────────────────────

test('the headline figure is CRITICAL plus HIGH, and nothing else', () => {
  const findings = [
    ...assessAccessPoint(ap({ bssid: '00:00:00:00:00:01', encryption: 'OPEN' })),   // 95 CRITICAL
    ...assessAccessPoint(ap({ bssid: '00:00:00:00:00:02', encryption: 'WPA' })),    // 72 HIGH
    ...assessAccessPoint(ap({ bssid: '00:00:00:00:00:03', rogue_verdict: 'SUSPECTED' })), // 45 MEDIUM
    ...assessAccessPoint(ap({ bssid: '00:00:00:00:00:04', encryption: 'ODD-MODE' })),     // 20 LOW
  ];
  const s = summarise(findings);
  assert.equal(s.total, 4);
  assert.equal(s.bySeverity.CRITICAL, 1);
  assert.equal(s.bySeverity.HIGH, 1);
  assert.equal(s.bySeverity.MEDIUM, 1);
  assert.equal(s.bySeverity.LOW, 1);
  assert.equal(s.bySeverity.INFO, 0);
  assert.equal(s.significant, 2);
  assert.equal(s.toVerify, 0);
  assert.equal(s.worst, 'CRITICAL');
});

test('a SUSPECTED CRITICAL or HIGH is held out of the headline and counted to verify', () => {
  const findings = [
    ...assessHost(host({ open_ports: [{ port: 445, cves: [{ cve: 'CVE-2017-0144', severity: 'CRITICAL', inferred: true }] }] })),
    ...assessHost(host({ ip: '10.0.0.6', open_ports: [{ port: 80, cves: [{ cve: 'CVE-X', severity: 'HIGH' }] }] })),
  ];
  const s = summarise(findings);
  assert.equal(s.bySeverity.CRITICAL, 1, 'the severity table still lists it');
  assert.equal(s.significant, 1, 'only the LIKELY banner match is in the headline');
  assert.equal(s.toVerify, 1);
});

test('one open SSID on several access points is one headline issue', () => {
  const findings = [
    ...assessAccessPoint(ap({ bssid: '00:00:00:00:00:01', ssid: 'Guest', encryption: 'OPEN' })),
    ...assessAccessPoint(ap({ bssid: '00:00:00:00:00:02', ssid: 'Guest', encryption: 'OPEN' })),
    ...assessAccessPoint(ap({ bssid: '00:00:00:00:00:03', ssid: 'Guest', encryption: 'OPEN' })),
    ...assessAccessPoint(ap({ bssid: '00:00:00:00:00:04', ssid: 'Office', encryption: 'WPA' })),
    // Hidden networks have no name to group by, so each counts on its own.
    ...assessAccessPoint(ap({ bssid: '00:00:00:00:00:05', encryption: 'OPEN' })),
    ...assessAccessPoint(ap({ bssid: '00:00:00:00:00:06', ssid: '  ', encryption: 'OPEN' })),
  ];
  const s = summarise(findings);
  assert.equal(s.bySeverity.CRITICAL, 5, 'every access point is still listed');
  assert.equal(s.significant, 4, 'Guest once, Office once, two hidden ones');
});

test('a rogue access point is about the radio, so it is never folded into its network', () => {
  const findings = [
    ...assessAccessPoint(ap({ bssid: '00:00:00:00:00:01', ssid: 'Corp', rogue_verdict: 'CONFIRMED' })),
    ...assessAccessPoint(ap({ bssid: '00:00:00:00:00:02', ssid: 'Corp', rogue_verdict: 'CONFIRMED' })),
  ];
  assert.equal(summarise(findings).significant, 2);
});

test('confidence is counted separately from severity', () => {
  const findings = [
    ...assessAccessPoint(ap({ bssid: '00:00:00:00:00:01', encryption: 'OPEN' })),        // CONFIRMED
    ...assessAccessPoint(ap({ bssid: '00:00:00:00:00:02', rogue_verdict: 'SUSPECTED' })), // SUSPECTED
    ...assessHost(host({ open_ports: [{ port: 80, cves: [{ cve: 'CVE-X', severity: 'HIGH' }] }] })), // LIKELY
  ];
  const s = summarise(findings);
  assert.equal(s.byConfidence.CONFIRMED, 1);
  assert.equal(s.byConfidence.SUSPECTED, 1);
  assert.equal(s.byConfidence.LIKELY, 1);
  assert.equal(s.total, 3);
});

test('an empty finding set has no worst severity, rather than an INFO verdict', () => {
  // `worst` was 'INFO' here, which the report printed as "Highest severity
  // present: INFO" for an archive containing no access points at all — a verdict
  // where none was possible, and indistinguishable from a real assessment whose
  // worst finding was informational. Same class of defect as reading an absent
  // numeric column as a hard zero, so it is null now and the caller must choose
  // which sentence to print.
  const s = summarise([]);
  assert.equal(s.total, 0);
  assert.equal(s.significant, 0);
  assert.equal(s.worst, null);
  assert.deepEqual(s.bySeverity, { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 });
});

test('a genuine INFO finding is still distinguishable from no findings at all', () => {
  // The distinction only means something if a real INFO result still reads as
  // INFO. No current rule emits one (everything below 15 is suppressed), so this
  // asserts the aggregation rather than the rules.
  const info = {
    subject_type: 'AP', subject_id: 'AA:BB:CC:DD:EE:FF', category: 'test',
    title: 'informational', severity: 'INFO', risk_score: 5,
    confidence: 'CONFIRMED', rationale: 'x', methodology: 'test', fingerprint: 'x',
  };
  const s = summarise([info]);
  assert.equal(s.worst, 'INFO');
  assert.equal(s.total, 1);
  assert.notEqual(s.worst, summarise([]).worst, 'an INFO result must not look like an empty one');
});

test('summarise does not mutate or reorder what it is given', () => {
  const findings = assessAccessPoint(ap({ encryption: 'OPEN', wps_enabled: true }));
  const before = JSON.stringify(findings);
  summarise(findings);
  assert.equal(JSON.stringify(findings), before);
});

test('a per-subject label ignores every other subject, whatever the case', () => {
  const findings = [
    ...assessAccessPoint(ap({ bssid: 'AA:AA:AA:AA:AA:AA', encryption: 'OPEN' })), // CRITICAL
    ...assessAccessPoint(ap({ bssid: 'BB:BB:BB:BB:BB:BB', encryption: 'ODD' })),  // LOW
  ];
  assert.equal(severityForSubject(findings, 'BB:BB:BB:BB:BB:BB'), 'LOW');
  assert.equal(severityForSubject(findings, 'bb:bb:bb:bb:bb:bb'), 'LOW');
  assert.equal(severityForSubject(findings, 'AA:AA:AA:AA:AA:AA'), 'CRITICAL');
});

test('a subject with no findings has no severity, so a table row cannot imply one', () => {
  assert.equal(severityForSubject([], 'AA:AA:AA:AA:AA:AA'), null);
  // And a subject absent from a non-empty set is equally unranked.
  const others = assessAccessPoint(ap({ bssid: 'AA:AA:AA:AA:AA:AA', encryption: 'OPEN' }));
  assert.equal(severityForSubject(others, 'FF:FF:FF:FF:FF:FF'), null);
});

// ── The published methodology must not drift from the code ──────────────────

test('every encryption level the methodology prints matches the banding of its own score', () => {
  const m = describeMethodology();
  for (const [key, rule] of Object.entries(m.rules.encryption)) {
    assert.equal(rule.level, scoreToSeverity(rule.score), `printed level for ${key} disagrees with its score`);
  }
});

test('the methodology block states the same encryption scores the assessor applies', () => {
  const m = describeMethodology();
  for (const [key, rule] of Object.entries(m.rules.encryption)) {
    const findings = only(assessAccessPoint(ap(ruleInput(key))), 'encryption');
    if (rule.score >= 15) {
      assert.equal(findings.length, 1, `${key} is published as reportable but raises nothing`);
      assert.equal(findings[0].risk_score, rule.score, `${key}: published score is not the score used`);
    } else {
      assert.equal(findings.length, 0, `${key} scores below the threshold but still raised a finding`);
    }
  }
});

test('the published WPS scores are the scores the assessor uses', () => {
  const m = describeMethodology();
  assert.deepEqual(Object.keys(m.rules.wps).sort(),
    ['enabled_locked', 'enabled_unlocked_v1_or_unstated', 'enabled_unlocked_v2']);
  assert.equal(
    one(assessAccessPoint(ap({ wps_enabled: true, wps_version: '2.0' })), 'wps').risk_score,
    m.rules.wps.enabled_unlocked_v2
  );
  assert.equal(
    one(assessAccessPoint(ap({ wps_enabled: true, wps_version: '1.0' })), 'wps').risk_score,
    m.rules.wps.enabled_unlocked_v1_or_unstated
  );
  assert.equal(
    one(assessAccessPoint(ap({ wps_enabled: true })), 'wps').risk_score,
    m.rules.wps.enabled_unlocked_v1_or_unstated
  );
  assert.equal(
    one(assessAccessPoint(ap({ wps_enabled: true, wps_locked: true })), 'wps').risk_score,
    m.rules.wps.enabled_locked
  );
});

test('the published rogue-AP scores are the scores the assessor uses', () => {
  const m = describeMethodology();
  for (const verdict of ['CONFIRMED', 'LIKELY', 'SUSPECTED']) {
    assert.equal(
      one(assessAccessPoint(ap({ rogue_verdict: verdict })), 'rogue_ap').risk_score,
      m.rules.rogue_ap[verdict],
      `published rogue score for ${verdict} is not the one applied`
    );
  }
});

test('every published exposed-service score is the score the assessor uses', () => {
  const m = describeMethodology();
  for (const [portStr, rule] of Object.entries(m.rules.exposed_service)) {
    const f = one(assessHost(host({ open_ports: [{ port: Number(portStr) }] })), 'exposed_service');
    assert.equal(f.risk_score, rule.score, `published score for port ${portStr} is not the one applied`);
    assert.match(f.title, new RegExp(rule.name), `published name for port ${portStr} is not the one printed`);
  }
});

test('every published CVE severity score is the score the assessor uses', () => {
  const m = describeMethodology();
  for (const [severity, score] of Object.entries(m.rules.service_cve)) {
    const f = one(assessHost(host({
      open_ports: [{ port: 80, cves: [{ cve: 'CVE-TEST', severity }] }],
    })), 'service_cve');
    assert.equal(f.risk_score, score, `published score for ${severity} is not the one applied`);
  }
});

test('the published credential and SNMP scores are the ones applied', () => {
  const m = describeMethodology();
  assert.equal(
    one(assessHost(host({ default_creds: [{ username: 'root' }] })), 'credentials').risk_score,
    m.rules.credentials.default_login_accepted
  );
  assert.equal(
    one(assessHost(host({ snmp_communities: ['public'] })), 'snmp').risk_score,
    m.rules.snmp.default_community
  );
});

test('the methodology publishes the same bands the banding function uses', () => {
  assert.deepEqual(describeMethodology().bands, SEVERITY_BANDS);
});

test('the methodology names a confidence meaning for every confidence a finding can carry', () => {
  const m = describeMethodology();
  for (const level of ['CONFIRMED', 'LIKELY', 'SUSPECTED']) {
    assert.ok(m.confidence_meaning[level], `no published meaning for ${level}`);
  }
});

test('the methodology states its limitations, including that absence is not proof', () => {
  const m = describeMethodology();
  assert.ok(Array.isArray(m.limitations) && m.limitations.length >= 3);
  assert.ok(
    m.limitations.some(l => /Absence of a finding is not proof/.test(l)),
    'the report must keep carrying the statement that a clean result is not a guarantee'
  );
  assert.ok(
    m.limitations.some(l => /banner/.test(l)),
    'the report must keep stating that CVE findings come from banners and were not exploited'
  );
});

test('the methodology identifies itself, so a label in a document can be traced to a version', () => {
  const m = describeMethodology();
  assert.equal(m.id, METHODOLOGY_ID);
  assert.equal(m.version, METHODOLOGY_VERSION);
  assert.equal(typeof m.version, 'number');
  // A findings row records the tag; the report prints the version. They must agree.
  const f = assessAccessPoint(ap({ encryption: 'OPEN' }))[0];
  assert.equal(f.methodology, `${m.id}@${m.version}/encryption`);
});

// ── Deep-inspection adapters ────────────────────────────────────────────────
//
// These convert an engine payload into observations the rule set can score.
// They are the boundary where the engine's honest tri-state answers used to be
// flattened, so each of the three states gets an explicit test.

test('SMBv1 enabled becomes a CONFIRMED HIGH finding against the host', () => {
  const obs = smbObservations({ target: '10.0.0.7', smbv1_enabled: true, signing_required: true });
  assert.equal(obs.length, 1);
  assert.equal(obs[0].code, 'smb_v1_enabled');
  const [f] = assessServiceObservations('10.0.0.7', obs);
  assert.equal(f.subject_id, '10.0.0.7');
  // CONFIRMED because the protocol was negotiated, not inferred from a banner.
  assert.equal(f.confidence, 'CONFIRMED');
  // HIGH, not CRITICAL, and deliberately so: 85 sits below the CRITICAL floor
  // because the dialect being reachable is a configuration weakness, not a
  // demonstrated compromise of the host. Nothing was exploited to learn this.
  assert.equal(f.risk_score, 85);
  assert.equal(f.severity, 'HIGH');
});

test('a check that could not answer is not a finding — and not a clean result either', () => {
  // The engine sends null for a check that never reached the host. If null were
  // read as false this would report "signing not required" for a machine that
  // was merely firewalled; if it were read as true the report would assert a
  // security control nobody observed. Neither: it produces no observation, and
  // the engine's `inconclusive` list is what tells the reader it was not asked.
  assert.deepEqual(smbObservations({ target: '10.0.0.7', smbv1_enabled: null, signing_required: null }), []);
});

test('SMB signing present is silence, not a finding', () => {
  const obs = smbObservations({ target: '10.0.0.7', smbv1_enabled: false, signing_required: true });
  assert.deepEqual(obs, []);
});

test('SMB signing absent is a finding; SMBv1 absent is not', () => {
  const obs = smbObservations({ target: '10.0.0.7', smbv1_enabled: false, signing_required: false });
  assert.equal(obs.length, 1);
  assert.equal(obs[0].code, 'smb_signing');
});

test('the host detail the engine reported travels into the rationale', () => {
  const [f] = assessServiceObservations(
    '10.0.0.7',
    smbObservations({ target: '10.0.0.7', smbv1_enabled: true, computer_name: 'FILESRV01', os_version: 'Windows Server 2008 R2' })
  );
  assert.match(f.rationale, /FILESRV01/);
  assert.match(f.rationale, /2008 R2/);
});

test('"Unknown" is not host detail and must not be printed as if it were', () => {
  const [f] = assessServiceObservations(
    '10.0.0.7',
    smbObservations({ target: '10.0.0.7', smbv1_enabled: true, computer_name: 'Unknown', os_version: 'Unknown' })
  );
  assert.doesNotMatch(f.rationale, /Unknown/);
});

test('each responding path is its own finding, under one host', () => {
  // The defect this pins: the fingerprint is built from (subject, category,
  // port, code), so without the path as a discriminator twenty hits on one
  // server collapse into a single row and nineteen findings vanish on upsert.
  const hits = [
    { path: '/admin', status: 200, size: 4096 },
    { path: '/backup', status: 403, size: 0 },
    { path: '/.git', status: 200, size: 120 },
  ];
  const findings = assessServiceObservations('10.0.0.9', dirbusterObservations(hits));
  assert.equal(findings.length, 3);
  assert.equal(new Set(findings.map(f => f.fingerprint)).size, 3, 'each path needs its own fingerprint');
  assert.equal(new Set(findings.map(f => f.subject_id)).size, 1, 'and they all belong to one host');
  assert.equal(findings[0].subject_id, '10.0.0.9');
});

test('the same path assessed twice keeps the same fingerprint, so a retest can match it', () => {
  const a = assessServiceObservations('10.0.0.9', dirbusterObservations([{ path: '/admin', status: 200, size: 4096 }]));
  // Size changed between scans; it is detail, not identity.
  const b = assessServiceObservations('10.0.0.9', dirbusterObservations([{ path: '/admin', status: 200, size: 8192 }]));
  assert.equal(a[0].fingerprint, b[0].fingerprint);
});

test('an enumerated path is SUSPECTED and low — it is a thing to look at, not a breach', () => {
  const [f] = assessServiceObservations('10.0.0.9', dirbusterObservations([{ path: '/admin', status: 200 }]));
  assert.equal(f.confidence, 'SUSPECTED');
  assert.equal(f.severity, 'LOW');
  // The status code must survive: a 200 and a 403 need different follow-up.
  assert.match(f.rationale, /HTTP 200/);
});

test('a hit with no path is dropped rather than filed as an unnamed one', () => {
  assert.deepEqual(dirbusterObservations([{ status: 200 }, null, undefined]), []);
  assert.deepEqual(dirbusterObservations(null), []);
});

test('the host of a dirbuster hit is derived one way only', () => {
  // Both the live listener and the archive reader call this. If they disagreed
  // the retest delta would report every path as simultaneously fixed and new.
  assert.equal(hostOfUrl('http://10.0.0.9:8080/admin'), '10.0.0.9:8080');
  assert.equal(hostOfUrl('https://10.0.0.9:443/x'), '10.0.0.9');
  assert.equal(hostOfUrl('not a url'), null);
  assert.equal(hostOfUrl(''), null);
  assert.equal(hostOfUrl(undefined), null);
  assert.equal(hostOfUrl(12345), null);
});

// ── Two kinds of CVE claim, and the confidence that separates them ──────────

test('a banner-matched CVE is LIKELY, and says it was matched from the banner', () => {
  const f = one(assessHost(host({
    open_ports: [{ port: 80, service: 'http', cves: [{ cve: 'CVE-2021-41773', severity: 'CRITICAL', description: 'Path traversal.' }] }],
  })), 'service_cve');
  assert.equal(f.severity, 'CRITICAL');
  assert.equal(f.confidence, 'LIKELY');
  assert.match(f.rationale, /Matched from the service banner/);
  assert.match(f.rationale, /not exploited/);
});

test('an OS-inferred CVE is SUSPECTED, never LIKELY', () => {
  /*
    SMB and RDP do not publish a patch level, so EternalBlue and BlueKeep can
    only be inferred from an operating-system fingerprint plus an open port. A
    fully patched host looks identical. Reporting that at LIKELY would put a
    CRITICAL into the headline count on the strength of a fingerprint.

    The severity is the same either way — the flaw is as bad as it is. Only the
    confidence differs, which is why this rule set keeps them as separate fields.
  */
  const f = one(assessHost(host({
    open_ports: [{
      port: 445, service: 'smb',
      cves: [{
        cve: 'CVE-2017-0144', severity: 'CRITICAL', description: 'EternalBlue.',
        inferred: true, basis: 'SMB does not publish a patch level, so this is inferred from the OS fingerprint.',
        // As the engine has sent it with every OS-inferred advisory since v1.0.0.
        inferred_from: 'Windows 6.1 build 7601 (Windows 7 / Server 2008 R2), reported by the SMB service',
      }],
    }],
  })), 'service_cve');
  assert.equal(f.severity, 'CRITICAL', 'the flaw is as serious as it is');
  assert.equal(f.confidence, 'SUSPECTED');
  assert.doesNotMatch(f.rationale, /Matched from the service banner/,
    'an inference must not claim a banner match');
});

test('an inferred finding carries its basis and admits what it cannot tell apart', () => {
  const f = one(assessHost(host({
    open_ports: [{
      port: 3389,
      cves: [{
        cve: 'CVE-2019-0708', severity: 'CRITICAL', description: 'BlueKeep.',
        inferred: true, basis: 'RDP does not publish a patch level.',
        inferred_from: 'Windows 6.1 build 7601 (Windows 7 / Server 2008 R2), reported by the SMB service',
      }],
    }],
  })), 'service_cve');
  assert.match(f.rationale, /RDP does not publish a patch level/);
  assert.match(f.rationale, /on a host whose operating system/);
  assert.match(f.rationale, /patched host cannot be told apart/);
  assert.match(f.remediation, /Verify by hand/);
});

test('an advisory inferred from a banner is worded as one, not as an operating-system inference', () => {
  /*
    vsftpd 2.3.4 matched by version, where only a build from an archive that
    was tampered with in 2011 has the backdoor. The inferred group read
    "a host whose operating system is affected by", which blamed an operating
    system for a banner match: Redis 5.0 read the same way.
  */
  const f = one(assessHost(host({
    open_ports: [{
      port: 21, service: 'ftp', banner: '220 (vsFTPd 2.3.4)',
      cves: [{
        cve: 'CVE-2011-2523', severity: 'CRITICAL', description: 'vsftpd 2.3.4 backdoor command execution.',
        inferred: true, basis: "The backdoor was never in vsftpd's own code.",
      }],
    }],
  })), 'service_cve');
  assert.equal(f.severity, 'CRITICAL');
  assert.equal(f.confidence, 'SUSPECTED');
  assert.doesNotMatch(f.rationale, /operating system/);
  assert.match(f.rationale, /^The version reported on port 21 \(ftp\) is affected by CVE-2011-2523/);
  assert.match(f.rationale, /Banner: "220 \(vsFTPd 2\.3\.4\)"\./);
  assert.match(f.rationale, /never in vsftpd's own code/);
  assert.match(f.remediation, /Verify by hand/);
  assert.ok(f.fingerprint.endsWith('|21:inferred'), f.fingerprint);
});

test('an advisory read on one port and reported on another says where it was read', () => {
  // An OpenSSL a plain-HTTP Server header named, reported on the host's TLS port.
  const f = one(assessHost(host({
    open_ports: [{ port: 443, service: 'https', cves: [{ cve: 'CVE-2014-0160', severity: 'HIGH', matched_on_port: 80 }] }],
  })), 'service_cve');
  assert.equal(f.confidence, 'LIKELY');
  assert.match(f.rationale, /read from the Server header on port 80/);
  assert.ok(f.fingerprint.endsWith('|443'), f.fingerprint);
});

test('a match qualified by the distribution another port names is SUSPECTED', () => {
  // Debian 11's nginx says only "nginx/1.18.0"; its sshd says Debian.
  const f = one(assessHost(host({
    open_ports: [{
      port: 80, service: 'http',
      cves: [{
        cve: 'CVE-2021-23017', severity: 'HIGH', inferred: true, possibly_backported: true,
        basis: 'The banner reports nginx 1.18.0 without naming a distribution, but the OpenSSH 8.4p1 on port 22 on the same host reports a Debian build.',
      }],
    }],
  })), 'service_cve');
  assert.equal(f.confidence, 'SUSPECTED');
  assert.match(f.rationale, /port 22 on the same host reports a Debian build/);
  assert.ok(f.fingerprint.endsWith('|80:backport'), f.fingerprint);
});

test('only an explicit inferred:true downgrades the confidence', () => {
  // A truthy-ish value arriving from an archive must not silently weaken a real
  // banner match, and a missing flag is a banner match.
  for (const flag of [undefined, null, false, 0, '', 'true', 1]) {
    const f = one(assessHost(host({
      open_ports: [{ port: 80, cves: [{ cve: 'CVE-2021-41773', severity: 'HIGH', inferred: flag }] }],
    })), 'service_cve');
    assert.equal(f.confidence, 'LIKELY', `inferred: ${JSON.stringify(flag)}`);
  }
});

test('an inferred and a matched advisory on one host stay distinguishable', () => {
  const findings = only(assessHost(host({
    open_ports: [
      { port: 80, cves: [{ cve: 'CVE-2021-41773', severity: 'CRITICAL' }] },
      { port: 445, cves: [{ cve: 'CVE-2017-0144', severity: 'CRITICAL', inferred: true }] },
    ],
  })), 'service_cve');
  assert.equal(findings.length, 2);
  const byId = Object.fromEntries(findings.map(f => [f.title.match(/CVE-[\d-]+/)[0], f]));
  assert.equal(byId['CVE-2021-41773'].confidence, 'LIKELY');
  assert.equal(byId['CVE-2017-0144'].confidence, 'SUSPECTED');
  assert.notEqual(byId['CVE-2021-41773'].fingerprint, byId['CVE-2017-0144'].fingerprint);
});

test('the methodology appendix covers advisories that cannot be banner-matched', () => {
  // The invariant: the appendix a reader audits has to describe the code that
  // ran. A SUSPECTED CRITICAL with no explanation in the method section is the
  // kind of row that gets the whole document questioned.
  const text = describeMethodology().limitations.join(' ');
  assert.match(text, /does not publish a patch level/);
  assert.match(text, /SUSPECTED confidence/);
  assert.match(text, /absence is not evidence that a host is patched/);
});

// ── TLS inspection observations ──────────────────────────────────────────────
//
// `deep_ssl_scan` produced these measurements long before anything consumed
// them: `start_deep_ssl_scan` had no caller in the application, so no payload it
// returned ever reached a rule. These tests cover the boundary where it does now.
//
// The same tri-state discipline as SMB applies, and for a sharper reason: a TLS
// check that could not complete looks exactly like one that found nothing wrong,
// and the thing being certified is whether a service is safe to trust.

test('an expired certificate becomes a CONFIRMED finding carrying its port', () => {
  const obs = tlsObservations({ target: '10.0.0.8', port: 8443, expired: true, cn: 'intranet.local', expires: '2024-01-01' });
  assert.equal(obs.length, 1);
  assert.equal(obs[0].code, 'tls_certificate_expired');
  // The port from the payload, not 443. A host can serve TLS on several and the
  // findings have to be distinguishable.
  assert.equal(obs[0].port, 8443);
  const [f] = assessServiceObservations('10.0.0.8', obs);
  assert.equal(f.confidence, 'CONFIRMED');
  assert.equal(f.risk_score, 60);
});

test('null expiry and null self-signed raise nothing at all', () => {
  // `check_certificate` seeds both as None and only fills them once it has
  // parsed far enough to know. Reading either as false would certify a
  // certificate that nobody managed to read.
  assert.deepEqual(tlsObservations({ target: '10.0.0.8', expired: null, self_signed: null }), []);
});

test('a valid certificate is silence, not a finding', () => {
  assert.deepEqual(
    tlsObservations({ target: '10.0.0.8', expired: false, self_signed: false, hsts: { enabled: true } }),
    []
  );
});

test('HSTS unreachable is not HSTS missing', () => {
  /*
    The defect this guards, which `ssl_check.py` records having already fixed
    once on the engine side: "any failure to reach the server used to produce the
    MEDIUM finding above". If `enabled: null` raised `tls_no_hsts`, every
    firewalled host would acquire a finding for a header nobody asked it for.
  */
  assert.deepEqual(tlsObservations({ target: '10.0.0.8', hsts: { enabled: null, error: 'timed out' } }), []);
  const present = tlsObservations({ target: '10.0.0.8', hsts: { enabled: false } });
  assert.equal(present.length, 1);
  assert.equal(present[0].code, 'tls_no_hsts');
});

test('several deprecated versions on one port are one finding, not three', () => {
  // Three rows would inflate the count the report leads with without adding an
  // action: it is one change window either way.
  const obs = tlsObservations({
    target: '10.0.0.8',
    deprecated_tls: { accepted: [{ version: 'TLSv1' }, { version: 'TLSv1.1' }] },
  });
  assert.equal(obs.length, 1);
  assert.equal(obs[0].code, 'tls_deprecated_version');
  // Both versions are named, because "deprecated TLS accepted" without saying
  // which is not something an administrator can act on.
  assert.match(obs[0].description, /TLSv1/);
  assert.match(obs[0].description, /TLSv1\.1/);
});

test('an empty accepted list is not a deprecated-TLS finding', () => {
  // `check_deprecated_tls` returns `accepted: []` with the versions it could not
  // test listed under `untested`. An empty list means none were accepted among
  // those tried — not that the check failed, and not that a finding exists.
  assert.deepEqual(
    tlsObservations({ target: '10.0.0.8', deprecated_tls: { accepted: [], untested: [{ version: 'TLSv1' }] } }),
    []
  );
});

test('a weak cipher finding carries the caveat that bounds it', () => {
  /*
    `check_weak_ciphers` sets `caveat` when it could only observe the suite that
    was actually negotiated. The finding then means "this suite is weak", not
    "these are the only weak suites accepted", and a reader who treats a short
    list as the complete one will under-scope the fix.
  */
  const obs = tlsObservations({
    target: '10.0.0.8',
    cipher_audit: { weak: [{ name: 'TLS_RSA_WITH_3DES_EDE_CBC_SHA' }], caveat: 'only the negotiated suite was observed' },
  });
  assert.equal(obs.length, 1);
  assert.equal(obs[0].code, 'tls_weak_cipher');
  assert.match(obs[0].description, /3DES/);
  assert.match(obs[0].description, /only the negotiated suite was observed/);
});

test('observations are read from fields, not from the engine\'s finding text', () => {
  /*
    The whole payload minus the structured fields, plus findings worded exactly
    as the engine words them. If any rule matched on that text this would produce
    findings; it must produce none.

    This is the test that keeps the rule set from depending on wording. The
    engine writes those sentences for the operator's screen and is free to
    reword them, and a rule set reading them would stop raising findings the day
    somebody fixed a typo — with every other test here still green.
  */
  const obs = tlsObservations({
    target: '10.0.0.8',
    findings: [
      { severity: 'HIGH', finding: 'Deprecated TLSv1 accepted', detail: 'PCI-DSS and NIST require TLS 1.2 as a minimum.' },
      { severity: 'MEDIUM', finding: 'HSTS not enabled', detail: 'a client can be downgraded to plain HTTP' },
    ],
  });
  assert.deepEqual(obs, []);
});

test('a host with several TLS faults raises one finding per fault', () => {
  const obs = tlsObservations({
    target: '10.0.0.8', port: 443,
    expired: true, self_signed: true,
    deprecated_tls: { accepted: [{ version: 'TLSv1' }] },
    cipher_audit: { weak: [{ name: 'RC4-SHA' }] },
    hsts: { enabled: false },
  });
  assert.deepEqual(obs.map(o => o.code).sort(), [
    'tls_certificate_expired',
    'tls_certificate_self_signed',
    'tls_deprecated_version',
    'tls_no_hsts',
    'tls_weak_cipher',
  ]);
  const findings = assessServiceObservations('10.0.0.8', obs);
  assert.equal(findings.length, 5);
  // Every one of them is attributed to the host the payload named.
  assert.ok(findings.every(f => f.subject_id === '10.0.0.8'));
});


// ── LAN results that reached the screen and not the report ──────────────────

test('the TLS check a DEEP sweep ran on a host is scored like the on-demand one', () => {
  const ssl_cert = { port: 443, expired: true, self_signed: false, cn: 'nas.local', expires: 'Jan 1 2026' };
  const f = assessHost(host({ ssl_cert }));
  const tls = f.filter(x => x.title.startsWith('TLS certificate has expired'));
  assert.equal(tls.length, 1);
  // Same fingerprint as the inspection of the same port, so the two dedupe.
  const inspection = assessServiceObservations('10.0.0.5', tlsObservations(ssl_cert));
  assert.equal(inspection[0].fingerprint, tls[0].fingerprint);
  assert.equal(dedupeFindings([...f, ...inspection]).length, f.length);
});

test('SMB signing and SMBv1 a DEEP sweep read are scored like the on-demand check', () => {
  const smb = { port: 445, signing_required: false, smbv1_enabled: true, smbv1_note: 'Accepted.',
                computer_name: 'FILES01', os_version: 'Windows 10.0 build 19041' };
  const f = only(assessHost(host({ open_ports: [{ port: 445, service: 'smb' }], smb })), 'service_config');
  assert.equal(f.length, 2, f.map(x => x.title).join('; '));
  // What the on-demand check reports for the same answers.
  const enumerated = assessServiceObservations('10.0.0.5', smbObservations({
    target: '10.0.0.5', port: 445, signing_required: false, smbv1_enabled: true, shares: null,
    computer_name: 'FILES01', domain_name: 'WORKGROUP', os_version: 'Windows 10.0 build 19041',
  }));
  assert.deepEqual(f.map(x => x.fingerprint).sort(), enumerated.map(x => x.fingerprint).sort());
  assert.deepEqual(f.map(x => [x.risk_score, x.confidence]), enumerated.map(x => [x.risk_score, x.confidence]));
  assert.equal(dedupeFindings([...f, ...enumerated]).length, f.length);
});

test('a sweep SMB record with nothing wrong in it raises nothing, and a malformed one is ignored', () => {
  assert.deepEqual(only(assessHost(host({ smb: { port: 445, signing_required: true, smbv1_enabled: false } })), 'service_config'), []);
  for (const smb of [null, 'signing off', [{ signing_required: false }]]) {
    assert.deepEqual(only(assessHost(host({ smb })), 'service_config'), [], JSON.stringify(smb));
  }
});

test('SHA-1, expiring within 30 days and not-yet-valid each raise their own rule', () => {
  const codes = (p) => tlsObservations(p).map(o => o.code);
  assert.deepEqual(codes({ port: 443, signature_algorithm: 'sha1WithRSAEncryption' }), ['tls_signature_sha1']);
  assert.deepEqual(codes({ port: 443, signature_algorithm: '1.2.840.113549.1.1.11' }), []);
  assert.deepEqual(codes({ port: 443, expired: false, days_until_expiry: 12 }), ['tls_certificate_expiring']);
  assert.deepEqual(codes({ port: 443, expired: false, days_until_expiry: 45 }), []);
  // Expired has its own rule; it is not also "expiring".
  assert.deepEqual(codes({ port: 443, expired: true, days_until_expiry: -3 }), ['tls_certificate_expired']);
  assert.deepEqual(codes({ port: 443, not_yet_valid: true }), ['tls_certificate_not_yet_valid']);
  const f = assessServiceObservations('10.0.0.5', tlsObservations({ port: 443, signature_algorithm: 'ecdsa-with-SHA1' }));
  assert.equal(f[0].severity, 'MEDIUM');
  assert.ok(!f[0].title.startsWith('Unassessed'));
});

test('a share an anonymous session reached is a finding, one per share; DENIED is not', () => {
  const payload = { target: '10.0.0.7', shares: [
    { name: 'IPC$', access: 'OPEN' }, { name: 'C$', access: 'OPEN' },
    { name: 'Public', access: 'OPEN' }, { name: 'ADMIN$', access: 'DENIED' },
  ] };
  const codes = smbObservations(payload).map(o => o.code).sort();
  assert.deepEqual(codes, ['smb_null_session_admin_share', 'smb_null_session_ipc', 'smb_null_session_share']);
  const f = assessServiceObservations('10.0.0.7', smbObservations(payload));
  assert.equal(new Set(f.map(x => x.fingerprint)).size, 3);
  assert.equal(f.find(x => x.title.includes('Administrative')).severity, 'CRITICAL');
  // Not answered is not "no shares".
  assert.deepEqual(smbObservations({ target: 'x', shares: null }), []);
});

test('UDP ports are judged by UDP rules, and a TCP rule never fires on a UDP port', () => {
  const f = assessHost(host({ open_ports: [
    { port: 1900, protocol: 'UDP' }, { port: 500, protocol: 'UDP' },
    { port: 53, protocol: 'UDP' }, { port: 445, protocol: 'UDP' },
  ] }));
  const titles = only(f, 'exposed_service').map(x => x.title).sort();
  assert.equal(titles.length, 2, titles);
  assert.ok(titles.some(t => t.startsWith('UPnP (SSDP) answering on UDP 1900')));
  assert.ok(titles.some(t => t.startsWith('IKE (VPN) answering on UDP 500')));
  // TCP 445 is still SMB, and its fingerprint is not the UDP one.
  const tcp = only(assessHost(host({ open_ports: [{ port: 445 }] })), 'exposed_service');
  assert.equal(tcp.length, 1);
});

test('rogue DHCP is a finding only when measured; a flat network is LOW and SUSPECTED', () => {
  const seg = { findings: [
    { type: 'rogue_dhcp', inconclusive: false, detail: { servers: ['10.0.0.1', '10.0.0.66'], caveat: 'Relays do this.' } },
    { type: 'rogue_dhcp', inconclusive: true, detail: {} },
    { type: 'flat_network', detail: { range: '10.0', subnets: ['10.0.1.0/24', '10.0.2.0/24', '10.0.3.0/24'] } },
    { type: 'inter_vlan', detail: {} },
  ] };
  const f = assessSegmentation('10.0.1.0/24', seg);
  assert.equal(f.length, 2);
  const dhcp = f.find(x => x.title.includes('DHCP'));
  assert.equal(dhcp.subject_type, 'NETWORK');
  assert.equal(dhcp.confidence, 'SUSPECTED');
  assert.match(dhcp.rationale, /Relays do this/);
  const flat = f.find(x => x.title.includes('address block'));
  assert.equal(flat.severity, 'LOW');
  assert.equal(flat.confidence, 'SUSPECTED');
  assert.deepEqual(assessSegmentation('x', null), []);
});

test("a segmentation finding's label is the rule set's, and null where it scores nothing", () => {
  // The engine sends rogue DHCP as HIGH; the screen and the report printed that
  // beside the rule set's MEDIUM for the same finding.
  assert.deepEqual(
    segmentationFindingRating({ type: 'rogue_dhcp', severity: 'HIGH', inconclusive: false, detail: { servers: ['10.0.0.1', '10.0.0.9'] } }),
    { severity: 'MEDIUM', confidence: 'SUSPECTED' });
  assert.deepEqual(
    segmentationFindingRating({ type: 'flat_network', severity: 'LOW', detail: {} }),
    { severity: 'LOW', confidence: 'SUSPECTED' });
  assert.equal(segmentationFindingRating({ type: 'inter_vlan', severity: 'INFO' }), null);
  assert.equal(segmentationFindingRating({ type: 'rogue_dhcp', severity: 'INFO', inconclusive: true }), null);
  assert.equal(segmentationFindingRating(null), null);
});

test('rule set 11: a debugger console is scored, HIGH behind its PIN and CRITICAL without one', () => {
  // These were unassessed observations at the floor score before the rules existed.
  const f = assessServiceObservations('10.0.0.9', [
    { code: 'web_debug_console', port: 5000, detail: '/console' },
    { code: 'web_debug_console_open', port: 5000, detail: '/console' },
  ]);
  assert.deepEqual(f.map(x => [x.severity, x.confidence, x.risk_score]), [['HIGH', 'CONFIRMED', 80], ['CRITICAL', 'CONFIRMED', 95]]);
  assert.ok(f.every(x => !x.title.startsWith('Unassessed')), f.map(x => x.title));
  const published = describeMethodology().rules.service_config;
  assert.equal(published.web_debug_console.score, 80);
  assert.equal(published.web_debug_console_open.score, 95);
});

test('rule set 11: a web finding keeps the remedy the engine wrote for that file', () => {
  /*
    Every exposed file printed its grade's general remedy, so an .env, an SSH
    key and a directory listing at one grade all said the same thing, though
    the engine had sent what to do about each.
  */
  const [env, key, plain] = assessServiceObservations('10.0.0.9', [
    { code: 'web_exposure_critical', port: 80, detail: '/.env', remediation: 'Move the file outside the web root and rotate every value it held.' },
    { code: 'web_exposure_critical', port: 80, detail: '/id_rsa', remediation: 'Remove the key and revoke it wherever it is authorised.' },
    { code: 'web_exposure_critical', port: 80, detail: '/.aws/credentials', remediation: '  ' },
  ]);
  assert.equal(env.remediation, 'Move the file outside the web root and rotate every value it held.');
  assert.equal(key.remediation, 'Remove the key and revoke it wherever it is authorised.');
  // No remedy sent: the rule's own.
  assert.match(plain.remediation, /treat every secret it held as disclosed/);
  // Only the web checks send one; another code keeps its rule's remedy whatever arrives.
  const [ftp] = assessServiceObservations('10.0.0.9', [{ code: 'ftp_anonymous', port: 21, remediation: 'Something else.' }]);
  assert.match(ftp.remediation, /Disable the anonymous account/);
});

test('an exposed heap dump endpoint is not described as a memory dump returned', () => {
  // The check reads the actuator index and never calls /actuator/heapdump.
  const [f] = assessServiceObservations('10.0.0.9', [{ code: 'web_exposure_critical', port: 8080, detail: '/actuator' }]);
  assert.doesNotMatch(f.rationale, /returned a file[^.;]*memory dump/);
  assert.match(f.rationale, /actuator index that lists the heap dump endpoint/);
  assert.match(f.rationale, /the endpoint itself was not called/);
});

test('a login over plain HTTP and a missing HTTPS redirect are scored, not unassessed', () => {
  const f = assessServiceObservations('10.0.0.9', [
    { code: 'web_cleartext_login', port: 80, detail: '/login' },
    { code: 'web_http_no_https_redirect', port: 80 },
  ]);
  assert.deepEqual(f.map(x => x.severity), ['HIGH', 'LOW']);
  assert.ok(f.every(x => !x.title.startsWith('Unassessed')));
});

test('rule set 12: Basic authentication over plain HTTP is MEDIUM, confirmed, once per port', () => {
  // An unassessed observation at the floor score before the rule existed.
  const obs = { code: 'web_cleartext_basic_auth', port: 80, detail: null, severity: 'MEDIUM', path: '/',
    remediation: 'Serve the pages behind the login over HTTPS only, and redirect plain HTTP to them.' };
  const [f] = assessServiceObservations('10.0.0.9', [obs]);
  assert.deepEqual([f.severity, f.confidence, f.risk_score], ['MEDIUM', 'CONFIRMED', 50]);
  assert.equal(f.severity, obs.severity, 'the engine and the rule set agree');
  assert.match(f.title, /^HTTP Basic authentication over plain HTTP on port 80/);
  assert.match(f.rationale, /with every request, base64-encoded rather than encrypted/);
  assert.equal(f.remediation, obs.remediation);
  // No detail: one per port, and the version is not in the fingerprint.
  assert.equal(f.fingerprint, 'HOST|10.0.0.9|service_config|80:web_cleartext_basic_auth');
  const published = describeMethodology().rules.service_config.web_cleartext_basic_auth;
  assert.deepEqual([published.score, published.level, published.confidence], [50, 'MEDIUM', 'CONFIRMED']);
});

// ── Rule set 8: the cipher and key management, not the family alone ─────────

const encFinding = (over) => assessAccessPoint(ap(over)).find(f => f.category === 'encryption');

test('rule set 8: a WPA2 network still accepting TKIP is its own MEDIUM finding', () => {
  // 548 such access points in one real survey raised nothing as plain WPA2.
  const f = encFinding({ encryption: 'WPA2', auth_type: 'WPA2-Personal', cipher: 'CCMP+TKIP' });
  assert.equal(f.risk_score, 55);
  assert.equal(f.severity, 'MEDIUM');
  assert.equal(f.confidence, 'CONFIRMED');
  assert.match(f.title, /Legacy TKIP/);
  assert.equal(f.fingerprint.endsWith('|WPA2TKIP'), true, f.fingerprint);
  // WPA1 offered beside WPA2 is a deprecated path too, whatever the cipher list says.
  assert.equal(encryptionRuleKey('WPA2', 'WPA/WPA2-Personal', 'CCMP'), 'WPA2TKIP');
});

test('rule set 8: WPA2 with TKIP alone is scored as WPA1/TKIP', () => {
  const f = encFinding({ encryption: 'WPA2', auth_type: 'WPA2-Personal', cipher: 'TKIP' });
  assert.equal(f.risk_score, 72);
  assert.equal(f.severity, 'HIGH');
});

test('rule set 8: WPA3 transition mode is scored as its WPA2 side, and raises nothing', () => {
  assert.equal(encryptionRuleKey('WPA3', 'WPA3-Personal (WPA2 transition)', 'CCMP'), 'WPA3TRANSITION');
  assert.equal(encFinding({ encryption: 'WPA3', auth_type: 'WPA3-Personal (WPA2 transition)', cipher: 'CCMP' }), undefined);
  assert.equal(severityForEncryption('WPA3', 'WPA3-Personal (WPA2 transition)', 'CCMP'), 'INFO');
  assert.equal(describeMethodology().rules.encryption.WPA3TRANSITION.score, 10);
});

test('rule set 8: Enhanced Open is LOW, not unassessed and not WPA2', () => {
  const f = encFinding({ encryption: 'OWE', auth_type: 'OWE', cipher: 'CCMP' });
  assert.equal(f.risk_score, 30);
  assert.equal(f.severity, 'LOW');
  assert.match(f.rationale, /anyone in radio range can join/);
  // An older engine left the family empty and said OWE only in auth_type.
  assert.equal(encryptionRuleKey(undefined, 'OWE', 'CCMP'), 'OWE');
  // An archive from before OWE had a family stored another source's WPA2 beside it.
  assert.equal(encryptionRuleKey('WPA2', 'OWE', 'CCMP'), 'OWE');
});

test('rule set 8: without cipher and key management the family decides, as before', () => {
  // Older archives and the fallback scan carry neither; nothing about them moves.
  for (const enc of ['OPEN', 'WEP', 'WPA', 'WPA2', 'WPA3']) {
    assert.equal(encryptionRuleKey(enc), enc);
  }
  const plain = encFinding({ encryption: 'OPEN' });
  assert.equal(plain.fingerprint, encFinding({ encryption: 'OPEN', auth_type: 'Open', cipher: 'None' }).fingerprint);
  assert.equal(encFinding({ encryption: 'WPA2', auth_type: 'WPA2-Personal', cipher: 'CCMP' }), undefined);
});

// ── What a finding says follows the ciphers read ────────────────────────────

/*
  A WPA/WPA2 network offering only AES was told that a client can still join with
  the deprecated cipher, and a WPA1 one offering only AES was titled "WPA1/TKIP"
  and told of the attacks on TKIP: 498 and 10 access points of one real database.
*/
test('no finding says TKIP is offered where the beacon offers only AES, or where the cipher was not read', () => {
  const claimsTkip = /The beacon offers TKIP|offers TKIP, |WPA1\/TKIP|Legacy TKIP|TKIP only/;
  const cases = [
    [{ encryption: 'WPA2', auth_type: 'WPA/WPA2-Personal' }, 55, 'WPA2TKIP'],
    [{ encryption: 'WPA3', auth_type: 'WPA/WPA2/WPA3-Personal (transition)' }, 55, 'WPA2TKIP'],
    [{ encryption: 'WPA', auth_type: 'WPA-Personal' }, 72, 'WPA'],
    [{ encryption: 'WPA-PSK' }, 72, 'WPAPSK'],
  ];
  for (const [over, ...rule] of cases) {
    for (const cipher of ['CCMP', 'GCMP-256+CCMP', null, undefined, 'None', 'CCMP+TKIP', 'TKIP']) {
      const f = encFinding({ ...over, cipher });
      // A WPA2 family offering TKIP and nothing else is scored as WPA1 (rule set 8).
      const [score, key] = over.encryption === 'WPA2' && cipher === 'TKIP' ? [72, 'WPA'] : rule;
      const tkip = !!cipher?.includes('TKIP');
      const said = `${f.title} ${f.rationale}`;
      assert.equal(claimsTkip.test(said), tkip, `${key} ${cipher}: ${said}`);
      assert.equal(/not known/.test(said), !tkip && !cipher?.includes('CCMP'), `${key} ${cipher}: ${said}`);
      assert.equal(/offers no TKIP|AES and no TKIP/.test(said), !tkip && !!cipher?.includes('CCMP'), `${key} ${cipher}: ${said}`);
      assert.doesNotMatch(said, /group/);
      // Only the words: the score, the remedy and what a retest matches are the rule's.
      assert.deepEqual([f.risk_score, f.fingerprint.split('|').pop(), f.remediation, f.confidence],
        [score, key, ENCRYPTION_RULES[key].remediation, 'CONFIRMED']);
    }
  }
  assert.match(encFinding({ encryption: 'WPA2', auth_type: 'WPA2-Personal', cipher: 'TKIP' }).title, /^WPA2 with TKIP only/);
  assert.doesNotMatch(encFinding({ encryption: 'WPA2', auth_type: 'WPA2-Personal', cipher: 'CCMP+TKIP' }).rationale, /WPA1/,
    'WPA1 is named only where the network accepts it');
});

test('a WPA3 transition network that also takes WPA1 is rated as any other that does', () => {
  // Its WPA1 mark was lost, and it raised nothing where a WPA/WPA2 one is MEDIUM.
  assert.equal(encryptionRuleKey('WPA3', 'WPA/WPA2/WPA3-Personal (transition)', 'CCMP'), 'WPA2TKIP');
  assert.equal(encryptionRuleKey('WPA3', 'WPA3-Personal (WPA2 transition)', 'GCMP-256+CCMP'), 'WPA3TRANSITION');
});

// ── Rule set 10: the open half of an Enhanced Open transition pair ──────────

const OWE_BSSID = '00:11:22:33:44:56';
const OPEN_BSSID = '00:11:22:33:44:55';

test('rule set 10: an open network paired with an OWE one is MEDIUM, not CRITICAL', () => {
  assert.equal(encryptionRuleKey('OPEN', 'Open', 'None', OWE_BSSID), 'OWE_TRANSITION_OPEN');
  const f = encFinding({ bssid: OPEN_BSSID, encryption: 'OPEN', auth_type: 'Open', cipher: 'None', owe_transition_bssid: OWE_BSSID });
  assert.equal(f.risk_score, 60);
  assert.equal(f.severity, 'MEDIUM');
  assert.equal(f.confidence, 'CONFIRMED');
  assert.match(f.title, /Open half of an Enhanced Open \(OWE\) transition pair/);
  assert.match(f.rationale, /does not support it joins this open half, where its traffic is readable/);
  assert.equal(severityForEncryption('OPEN', 'Open', 'None', OWE_BSSID), 'MEDIUM');
  // Between the OWE half (30) and a plain open network (95).
  assert.ok(ENCRYPTION_RULES.OWE.score < f.risk_score && f.risk_score < ENCRYPTION_RULES.OPEN.score);
});

test('rule set 10: the finding keeps the OPEN fingerprint, so a retest sees a severity change, not a new issue', () => {
  const before = encFinding({ bssid: OPEN_BSSID, encryption: 'OPEN' });
  const after = encFinding({ bssid: OPEN_BSSID, encryption: 'OPEN', owe_transition_bssid: OWE_BSSID });
  assert.equal(after.fingerprint, before.fingerprint);
  assert.equal(after.fingerprint, `AP|${OPEN_BSSID}|encryption|OPEN`);
  assert.notEqual(after.severity, before.severity);
});

test('rule set 10: the pairing decides only for an open network, and an archive without it is OPEN as before', () => {
  assert.equal(encryptionRuleKey('OPEN'), 'OPEN');
  assert.equal(encryptionRuleKey('OPEN', 'Open', 'None', ''), 'OPEN');
  assert.equal(encryptionRuleKey('OPEN', 'Open', 'None', null), 'OPEN');
  assert.equal(encryptionRuleKey('OWE', 'OWE', 'CCMP', OPEN_BSSID), 'OWE');
  assert.equal(encryptionRuleKey('WPA2', 'WPA2-Personal', 'CCMP', OWE_BSSID), 'WPA2');
  assert.equal(encryptionRuleKey('WEP', 'Open', 'WEP', OWE_BSSID), 'WEP');
});

test('rule set 10: the station count is stated for the open half, whose clients are the unencrypted ones', () => {
  const f = encFinding({ encryption: 'OPEN', owe_transition_bssid: OWE_BSSID, connected_stations: 3 });
  assert.match(f.rationale, /3 devices were associated with it/);
});

test('rule set 10: the open half is found from its own element', () => {
  const aps = [
    { bssid: OPEN_BSSID, ssid: 'Guest', encryption: 'OPEN', auth_type: 'Open', owe_transition_bssid: OWE_BSSID },
    { bssid: OWE_BSSID, ssid: '', encryption: 'OWE', auth_type: 'OWE', owe_transition_bssid: OPEN_BSSID },
  ];
  const paired = pairOweTransitions(aps);
  assert.equal(paired, aps, 'nothing to add: the same array comes back');
  assert.equal(encFinding(paired[0]).risk_score, 60);
  assert.equal(encFinding(paired[1]).risk_score, ENCRYPTION_RULES.OWE.score);
});

test('rule set 10: the open half is found from the OWE half naming it', () => {
  const open = { bssid: OPEN_BSSID.toLowerCase(), ssid: '', encryption: 'OPEN', auth_type: 'Open' };
  const owe = { bssid: OWE_BSSID, ssid: 'Guest', encryption: 'OWE', auth_type: 'OWE', owe_transition_bssid: OPEN_BSSID };
  const other = { bssid: '00:11:22:33:44:57', ssid: 'Cafe', encryption: 'OPEN' };
  const aps = [open, owe, other];
  const paired = pairOweTransitions(aps);
  assert.notEqual(paired, aps);
  assert.equal(paired[0].owe_transition_bssid, OWE_BSSID);
  assert.equal(encFinding(paired[0]).risk_score, 60);
  assert.equal(paired[1], owe);
  assert.equal(paired[2], other, 'an open network nobody names is untouched');
  assert.equal(encFinding(paired[2]).risk_score, ENCRYPTION_RULES.OPEN.score);
  assert.equal(open.owe_transition_bssid, undefined, 'the stored row is not modified');
  // A secured network an element names is not made an open half.
  const psk = { bssid: OPEN_BSSID, encryption: 'WPA2', auth_type: 'WPA2-Personal' };
  assert.equal(pairOweTransitions([psk, owe])[0], psk);
  // Nor is an open network named by another open network's element.
  const liar = { bssid: '00:11:22:33:44:58', encryption: 'OPEN', owe_transition_bssid: '00:11:22:33:44:57' };
  assert.equal(pairOweTransitions([liar, other])[1], other);
});

// ── The tables the CRITERIA panel prints ────────────────────────────────────

/*
  The panel prints ENCRYPTION_RULES, WPS_RULES and ROGUE_RULES rather than a
  copy of them. That is only worth something if the assessor scores with those
  same tables, so every row is run through `assessAccessPoint` here: a score
  edited in the table moves the finding, and a score hard-coded beside the
  table again would fail.
*/
test('every row the CRITERIA panel prints is the score the assessor gives', () => {
  for (const [key, rule] of Object.entries(ENCRYPTION_RULES)) {
    const f = only(assessAccessPoint(ap(ruleInput(key))), 'encryption')[0];
    if (rule.score < ENCRYPTION_FINDING_MIN_SCORE) {
      assert.equal(f, undefined, `${key} scores below the floor and raises nothing`);
    } else {
      assert.equal(f.risk_score, rule.score, key);
      assert.equal(f.rationale.startsWith(rule.rationale), true, key);
      assert.equal(f.remediation, rule.remediation, key);
    }
  }
  for (const [key, rule] of Object.entries(WPS_RULES)) {
    const state = {
      wps_enabled: true,
      wps_locked: key === 'enabled_locked',
      wps_version: key === 'enabled_unlocked_v2' ? '2.0' : '1.0',
    };
    assert.equal(wpsRuleKey(state), key);
    const f = one(assessAccessPoint(ap(state)), 'wps');
    assert.equal(f.risk_score, rule.score, key);
    assert.equal(f.rationale, rule.rationale, key);
  }
  assert.equal(wpsRuleKey({ wps_enabled: false }), null);
  // No version is read as 1.0, as the assessor reads it.
  assert.equal(wpsRuleKey({ wps_enabled: true }), 'enabled_unlocked_v1_or_unstated');
  for (const [verdict, rule] of Object.entries(ROGUE_RULES)) {
    const f = one(assessAccessPoint(ap({ rogue_verdict: verdict })), 'rogue_ap');
    assert.equal(f.risk_score, rule.score, verdict);
    assert.equal(f.confidence, rule.confidence, verdict);
  }
});

test('the published methodology reads the same tables, in the shape the report prints', () => {
  const rules = describeMethodology().rules;
  assert.deepEqual(rules.wps, Object.fromEntries(Object.entries(WPS_RULES).map(([k, v]) => [k, v.score])));
  assert.deepEqual(Object.entries(rules.rogue_ap), Object.entries(ROGUE_RULES).map(([k, v]) => [k, v.score]));
  assert.deepEqual(Object.keys(rules.encryption), Object.keys(ENCRYPTION_RULES));
});
