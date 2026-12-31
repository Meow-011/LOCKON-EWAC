/**
 * Tests for how an access point's clients authenticate.
 *
 *     npm run test:keymgmt
 *
 * Why this exists.
 *
 * The rule set scores the encryption family, so a WPA2-Personal and a
 * WPA2-Enterprise network came out identical in every table and in the report.
 * In an organisation's audit they are different findings: one shared passphrase
 * against per-user logins. This is shown beside the family and counted in the
 * report. Two things matter more than the labels: **an unread value is never
 * guessed** (PyWiFi alone cannot tell the two apart and calls WPA3 "WPA2"), and
 * **an open network is never counted as unread** -- it has no key to read.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { keyManagementOf, countKeyManagement, keyManagementSentence, KEY_MANAGEMENT_SHORT } from '../.test-build/keyManagement.mjs';

test('the strings the WLAN API and netsh write are read the same way', () => {
  assert.equal(keyManagementOf({ encryption: 'WPA2', auth_type: 'WPA2-Personal' }), 'personal');
  assert.equal(keyManagementOf({ encryption: 'WPA2', auth_type: 'WPA2-Enterprise' }), 'enterprise');
  assert.equal(keyManagementOf({ encryption: 'WPA3', auth_type: 'WPA3-Personal' }), 'personal');
  assert.equal(keyManagementOf({ encryption: 'WPA3', auth_type: 'WPA3-Personal (WPA2 transition)' }), 'transition');
  assert.equal(keyManagementOf({ encryption: 'WPA3', auth_type: 'WPA/WPA2/WPA3-Personal (transition)' }), 'transition');
  assert.equal(keyManagementOf({ encryption: 'WPA3', auth_type: 'WPA3-Enterprise 192-bit' }), 'enterprise');
  assert.equal(keyManagementOf({ encryption: 'WPA', auth_type: 'WPA-Personal' }), 'personal');
  assert.equal(keyManagementOf({ encryption: 'OPEN', auth_type: 'OWE' }), 'owe');
});

test('an unread value is unknown, never guessed', () => {
  assert.equal(keyManagementOf({ encryption: 'WPA2', auth_type: null }), 'unknown');
  assert.equal(keyManagementOf({ encryption: 'WPA2' }), 'unknown');
  assert.equal(keyManagementOf({}), 'unknown');
  assert.equal(KEY_MANAGEMENT_SHORT.unknown, 'not read');
});

test('open and WEP are known from the encryption alone', () => {
  assert.equal(keyManagementOf({ encryption: 'OPEN' }), 'open');
  assert.equal(keyManagementOf({ encryption: 'OPEN', auth_type: 'Open' }), 'open');
  assert.equal(keyManagementOf({ encryption: 'WEP', auth_type: 'Open' }), 'personal');
});

test('the report counts protected networks only', () => {
  const aps = [
    { encryption: 'WPA2', auth_type: 'WPA2-Personal' },
    { encryption: 'WPA2', auth_type: 'WPA2-Personal' },
    { encryption: 'WPA2', auth_type: 'WPA2-Enterprise' },
    { encryption: 'WPA3', auth_type: 'WPA3-Personal (WPA2 transition)' },
    { encryption: 'WPA2', auth_type: null },
    { encryption: 'OPEN', auth_type: 'Open' },
  ];
  assert.deepEqual(countKeyManagement(aps), { personal: 2, transition: 1, enterprise: 1, owe: 0, unknown: 1 });
  const s = keyManagementSentence(aps);
  assert.match(s, /of 5 protected access point\(s\), 2 Personal/);
  assert.match(s, /1 Enterprise/);
  assert.match(s, /1 in WPA3 transition mode/);
  assert.match(s, /For 1, Windows did not report/);
});

test('nothing to say when nothing is protected', () => {
  assert.equal(keyManagementSentence([{ encryption: 'OPEN' }]), null);
  assert.equal(keyManagementSentence([]), null);
  assert.doesNotMatch(keyManagementSentence([{ encryption: 'WPA2', auth_type: 'WPA2-Personal' }]), /did not report/);
});
