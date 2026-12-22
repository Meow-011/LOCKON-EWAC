/**
 * The certificate card in the node drawer.
 *
 *     npm run test:components
 *
 * Why this exists, and why it did not before.
 *
 * This panel grades a certificate A+ to D, counts weak ciphers, flags HSTS and
 * counts down to expiry — and it had no coverage at all. The file it lived in has
 * three component tests, and when it was extracted the assumption was that one of
 * them, `tlsPanel.test.tsx`, was already covering it.
 *
 * It is not. That file drives the *TLS inspection* panel — the button, the
 * NEGOTIATING state, the inconclusive checks — which is a different block three
 * hundred lines away in the same drawer. Feeding this panel an empty object left
 * all 76 component tests green, which is how the mistake was found: the extraction
 * was checked by deliberately breaking it, and nothing noticed.
 *
 * So the net claimed for the move did not exist, and this is it. The panel is a
 * function of one object now, which is what makes it testable without the page.
 */
import { describe, expect, test } from 'vitest';
import { render, screen } from '@testing-library/react';

import { TlsCertificatePanel } from '../../src/components/intrusion/TlsCertificatePanel';

const CERT = (over = {}) => ({
  cn: 'web-01.local',
  issuer: 'Internal CA',
  expires: '2027-01-01',
  days_until_expiry: 400,
  findings: [],
  ...over,
});


describe('the grade', () => {
  test('a clean certificate is not graded down', () => {
    render(<TlsCertificatePanel cert={CERT({ findings: [{ severity: 'OK', title: 'clean' }] })} />);
    expect(screen.getByText('A+')).toBeTruthy();
  });

  test("graded by the rule set's severity, not the label the engine attached", () => {
    /*
      ssl_check.py labels an expired certificate HIGH; the rule set, which the
      report uses, scores it 60, MEDIUM. The card graded C from the engine's
      label while the PDF said MEDIUM. One MEDIUM is a B.
    */
    render(<TlsCertificatePanel cert={CERT({
      expired: true,
      findings: [{ severity: 'HIGH', finding: 'Certificate EXPIRED on 2026-01-01' }],
    })} />);
    expect(screen.getByText('B')).toBeTruthy();
    const row = document.querySelector('[data-tls-finding]')!;
    expect(row.textContent).toMatch(/MEDIUM — Certificate EXPIRED/);
    expect(row.textContent).not.toMatch(/HIGH/);
  });

  test('MEDIUM findings degrade the grade in two steps', () => {
    // No TLS rule reaches HIGH, so the C and D bands for HIGH findings cannot
    // be reached from a TLS payload; three MEDIUM findings are a C.
    const { unmount } = render(<TlsCertificatePanel cert={CERT({ expired: true })} />);
    expect(screen.getByText('B')).toBeTruthy();
    unmount();

    render(<TlsCertificatePanel cert={CERT({
      expired: true,
      deprecated_tls: { accepted: [{ version: 'TLSv1.0' }] },
      cipher_audit: { weak: [{ name: 'DES-CBC3-SHA' }], strong: [] },
    })} />);
    expect(screen.getByText('C')).toBeTruthy();
  });

  test('one finding reported in several lines is graded once, and every line is still shown', () => {
    /*
      A TLSv1 server accepting 3DES: "Weak protocol", two "Deprecated ...
      accepted" and two "Weak cipher" lines are two rule-set findings. Graded on
      the lines, four MEDIUM rows made a C; two findings are a B.
    */
    render(<TlsCertificatePanel cert={CERT({
      protocol: 'TLSv1',
      deprecated_tls: { accepted: [{ version: 'TLSv1.0' }, { version: 'TLSv1.1' }] },
      cipher_audit: { weak: [{ name: 'DES-CBC3-SHA' }], strong: [] },
      findings: [
        { severity: 'HIGH', finding: 'Weak protocol: TLSv1' },
        { severity: 'HIGH', finding: 'Deprecated TLSv1.0 accepted' },
        { severity: 'HIGH', finding: 'Deprecated TLSv1.1 accepted' },
        { severity: 'MEDIUM', finding: 'Weak cipher: DES-CBC3-SHA (112-bit)' },
        { severity: 'MEDIUM', finding: 'Weak cipher accepted: DES-CBC3-SHA (112-bit)' },
      ],
    })} />);
    expect(screen.getByText('B')).toBeTruthy();
    expect(screen.queryByText('C')).toBeNull();
    expect(document.querySelectorAll('[data-tls-finding]').length).toBe(5);
  });

  test('a certificate that could not be read is not assessed, not an A', () => {
    /*
      The engine's lines for a failed read match no rule, so they carried no
      severity and no OK, and the grade fell through to a green A.
    */
    const grade = () => document.querySelector('[data-tls-grade]')!;
    const cases = [
      // The handshake failed.
      { findings: [{ severity: 'HIGH', finding: 'SSL Error: [SSL: WRONG_VERSION_NUMBER] wrong version number' }], expires: null },
      // The bytes would not parse.
      { cn: '(Certificate present — could not be parsed)', expires: null,
        findings: [{ severity: 'MEDIUM', finding: 'Self-signed or untrusted certificate (cannot verify)' }] },
      // The engine said so, whatever else is present.
      { inconclusive: [{ check: 'certificate', reason: 'the certificate was not assessed' }] },
      // An SSL error line alone is enough.
      { findings: [{ severity: 'HIGH', finding: 'SSL Error: handshake failure' }] },
    ];
    for (const over of cases) {
      const { unmount } = render(<TlsCertificatePanel cert={CERT(over)} />);
      for (const letter of ['A+', 'A', 'B', 'C', 'D']) expect(screen.queryByText(letter)).toBeNull();
      expect(grade().textContent).toMatch(/not assessed/i);
      expect(grade().className).not.toMatch(/signal-strong|risk-|amber/);
      unmount();
    }
  });

  test('a scan that raised nothing at all is not the same as a clean one', () => {
    /*
      `isClean` requires a single explicit OK finding. An empty list means the
      scan produced nothing, which this tool does not report as a pass — the
      grade drops to A rather than staying at A+.
    */
    render(<TlsCertificatePanel cert={CERT({ findings: [] })} />);
    expect(screen.getByText('A')).toBeTruthy();
    expect(screen.queryByText('A+')).toBeNull();
  });
});

describe('expiry', () => {
  test('an expired certificate says so rather than counting down', () => {
    render(<TlsCertificatePanel cert={CERT({ expired: true, days_until_expiry: -5 })} />);
    expect(screen.getByText('EXPIRED')).toBeTruthy();
    expect(screen.queryByText(/-5d LEFT/)).toBeNull();
  });

  test('a countdown is shown when there is one', () => {
    render(<TlsCertificatePanel cert={CERT({ days_until_expiry: 12 })} />);
    expect(screen.getByText('12d LEFT')).toBeTruthy();
  });

  test('no expiry figure renders no badge rather than a zero', () => {
    // `days_until_expiry` absent is "not reported", and a 0 there would read as
    // "expires today" — the distinction this whole project is built around.
    render(<TlsCertificatePanel cert={CERT({ days_until_expiry: null })} />);
    expect(screen.queryByText(/d LEFT/)).toBeNull();
    expect(screen.queryByText('EXPIRED')).toBeNull();
  });
});

describe('HSTS and ciphers', () => {
  test('HSTS is stated either way, never omitted', () => {
    const { unmount } = render(<TlsCertificatePanel cert={CERT({ hsts: { enabled: true } })} />);
    expect(screen.getByText(/HSTS/)).toBeTruthy();
    unmount();

    render(<TlsCertificatePanel cert={CERT({ hsts: { enabled: false } })} />);
    expect(screen.getAllByText(/HSTS/).length).toBeGreaterThan(0);
  });

  test('a weak cipher is counted and flagged', () => {
    /*
      The panel does not name the weak cipher, only counts it — the badge and the
      bar say "one of these is weak" and the operator opens the engine's own
      output for which. That is a deliberate limit of this card and it is asserted
      so the test does not drift into claiming it names them.
    */
    render(<TlsCertificatePanel cert={CERT({
      cipher_audit: {
        weak: [{ name: 'TLS_RSA_WITH_3DES_EDE_CBC_SHA' }],
        strong: [{ name: 'TLS_AES_256_GCM_SHA384' }],
      },
    })} />);
    expect(screen.getByText(/WEAK CIPHER/)).toBeTruthy();
    expect(screen.getByText(/WEAK: 1/)).toBeTruthy();
    expect(screen.getByText(/STRONG: 1/)).toBeTruthy();
  });

  test('no cipher audit renders no bar, rather than an empty one reading as clean', () => {
    render(<TlsCertificatePanel cert={CERT()} />);
    expect(screen.queryByText(/WEAK CIPHER/)).toBeNull();
    expect(screen.queryByText(/STRONG:/)).toBeNull();
  });
});

describe('weak cipher families the audit could not test', () => {
  const UNTESTED = ['RC4', '3DES', 'DES', 'EXPORT']
    .map(family => ({ family, reason: "this client's OpenSSL build cannot offer them" }));
  const OK = [{ severity: 'OK', finding: 'Certificate appears valid' }];
  const STRONG = [{ name: 'ECDHE-RSA-AES256-GCM-SHA384', bits: 256 }];
  const grade = () => document.querySelector('[data-tls-grade]')!.textContent;

  test('they keep a clean certificate from A+, grey the bar and are named', () => {
    /*
      The review's case (v2.0.18, lan-core finding 4): RC4, 3DES, DES and EXPORT
      were never offered, and the card graded A+ under an all-green bar, so a
      printer that still accepts 3DES looked spotless.
    */
    render(<TlsCertificatePanel cert={CERT({
      findings: OK, cipher_audit: { weak: [], strong: STRONG, families_not_tested: UNTESTED },
    })} />);
    expect(grade()).toBe('A');
    expect(screen.queryByText('A+')).toBeNull();
    expect(document.querySelector('[data-tls-untested-bar]')).toBeTruthy();
    const named = document.querySelector('[data-tls-untested]')!;
    expect(named.textContent).toBe('NOT TESTED: RC4, 3DES, DES, EXPORT');
    expect(named.getAttribute('title')).toMatch(/^RC4: this client's OpenSSL build cannot offer them\n3DES: /);
  });

  test('with every family tested, a clean certificate is still A+ under an all-green bar', () => {
    render(<TlsCertificatePanel cert={CERT({
      findings: OK, cipher_audit: { weak: [], strong: STRONG, families_not_tested: [] },
    })} />);
    expect(grade()).toBe('A+');
    expect(document.querySelector('[data-tls-untested-bar]')).toBeNull();
    expect(document.querySelector('[data-tls-untested]')).toBeNull();
  });

  test('an audit that saw no suite at all still shows what it did not test', () => {
    // The certificate was read, but the cipher audit's own connection failed.
    render(<TlsCertificatePanel cert={CERT({
      findings: OK,
      cipher_audit: { weak: [], strong: [], error: 'TimeoutError: timed out',
        families_not_tested: [{ family: 'NULL', reason: 'the host was not reached' }] },
    })} />);
    expect(screen.getByText(/STRONG: 0/)).toBeTruthy();
    expect(screen.getByText('NOT TESTED: NULL')).toBeTruthy();
    expect(grade()).toBe('A');
  });

  test('a finding grades as before when families were also left untested', () => {
    render(<TlsCertificatePanel cert={CERT({
      expired: true, cipher_audit: { weak: [], strong: STRONG, families_not_tested: UNTESTED },
    })} />);
    expect(grade()).toBe('B');
  });
});

describe('TLS 1.0/1.1 and HSTS checks that did not complete', () => {
  /*
    The review of v2.1.0 (docs-operator finding 3): a DEEP sweep reaches an
    HTTPS appliance whose certificate is fine and which refuses all six weak
    families, but the TLS 1.0/1.1 probes are reset mid-handshake and the HSTS
    request times out. The engine puts all three in `inconclusive` and raises
    nothing, rightly; the card graded A+ and showed "✗ HSTS", which says the
    header is missing.
  */
  const BASE = {
    protocol: 'TLSv1.3', cipher_name: 'TLS_AES_256_GCM_SHA384', cipher_bits: 256, expired: false, self_signed: false,
    findings: [{ severity: 'OK', finding: 'Certificate appears valid' }],
    cipher_audit: { weak: [], strong: [{ name: 'TLS_AES_256_GCM_SHA384', bits: 256 }], families_not_tested: [],
      families_refused: ['RC4', '3DES', 'DES', 'EXPORT', 'NULL', 'anonymous'], error: null },
  };
  const ALL_REFUSED = { accepted: [], refused: [{ version: 'TLSv1.0' }, { version: 'TLSv1.1' }], untested: [] };
  const RESET = 'connection dropped during handshake (ConnectionResetError)';
  const BOTH_UNTESTED = { accepted: [], refused: [], untested: [
    { version: 'TLSv1.0', reason: RESET }, { version: 'TLSv1.1', reason: RESET }] };
  const grade = () => document.querySelector('[data-tls-grade]')!.textContent;
  const hsts = () => document.querySelector('[data-tls-hsts]')!;
  const open = () => document.querySelector('[data-tls-not-established]');

  test('with every check established, a clean certificate is A+ with ✓ HSTS and nothing named', () => {
    render(<TlsCertificatePanel cert={CERT({ ...BASE, deprecated_tls: ALL_REFUSED,
      hsts: { enabled: true, value: 'max-age=31536000', error: null }, inconclusive: [] })} />);
    expect(grade()).toBe('A+');
    expect(hsts().textContent).toBe('✓ HSTS');
    expect(hsts().getAttribute('title')).toBeNull();
    expect(open()).toBeNull();
  });

  test('the review\'s case: no A+, a grey "? HSTS" that says why, and the open checks named', () => {
    render(<TlsCertificatePanel cert={CERT({ ...BASE, deprecated_tls: BOTH_UNTESTED,
      hsts: { enabled: null, value: null, error: 'URLError: timed out' } })} />);
    expect(grade()).toBe('A');
    expect(screen.queryByText('A+')).toBeNull();
    expect(hsts().textContent).toBe('? HSTS');
    expect(screen.queryByText('✗ HSTS')).toBeNull();
    expect(hsts().className).not.toMatch(/amber|signal-strong|risk-/);
    expect(hsts().getAttribute('title')).toBe('The HSTS check did not complete: URLError: timed out');
    expect(open()!.textContent).toBe('NOT ESTABLISHED: TLSv1.0, TLSv1.1, HSTS');
    expect(open()!.getAttribute('title')).toBe(`TLSv1.0: ${RESET}\nTLSv1.1: ${RESET}\nHSTS: URLError: timed out`);
  });

  test('either one alone keeps a clean certificate from A+', () => {
    const { unmount } = render(<TlsCertificatePanel cert={CERT({ ...BASE, deprecated_tls: ALL_REFUSED,
      hsts: { enabled: null, value: null, error: null } })} />);
    expect(grade()).toBe('A');
    expect(hsts().getAttribute('title')).toBe('The HSTS check did not complete.');
    expect(open()!.textContent).toBe('NOT ESTABLISHED: HSTS');
    unmount();

    render(<TlsCertificatePanel cert={CERT({ ...BASE, hsts: { enabled: true, value: 'max-age=1' },
      deprecated_tls: { accepted: [], refused: [{ version: 'TLSv1.1' }], untested: [{ version: 'TLSv1.0', reason: RESET }] } })} />);
    expect(grade()).toBe('A');
    expect(hsts().textContent).toBe('✓ HSTS');
    expect(open()!.textContent).toBe('NOT ESTABLISHED: TLSv1.0');
  });

  test('a missing header is still "✗ HSTS", and a finding grades as before', () => {
    render(<TlsCertificatePanel cert={CERT({ ...BASE, deprecated_tls: BOTH_UNTESTED, findings: [], expired: true,
      hsts: { enabled: false, value: null, error: null } })} />);
    // An expired certificate is MEDIUM (HSTS not enabled is LOW): B, whatever else was open.
    expect(grade()).toBe('B');
    expect(hsts().textContent).toBe('✗ HSTS');
    expect(hsts().className).toMatch(/amber/);
    expect(open()!.textContent).toBe('NOT ESTABLISHED: TLSv1.0, TLSv1.1');
  });

  test('a record from before the HSTS check reads unknown without moving the grade', () => {
    // No `hsts` at all: nothing says the check failed, only that it was not recorded.
    render(<TlsCertificatePanel cert={CERT({ ...BASE, deprecated_tls: ALL_REFUSED })} />);
    expect(grade()).toBe('A+');
    expect(hsts().textContent).toBe('? HSTS');
    expect(hsts().getAttribute('title')).toBe('No HSTS reading was recorded.');
    expect(open()).toBeNull();
  });
});

test('a certificate with almost nothing in it still renders', () => {
  // The panel is handed whatever the engine recorded, and a sweep that reached a
  // service without completing the inspection records very little.
  render(<TlsCertificatePanel cert={{}} />);
  expect(screen.getByText(/SSL\/TLS CERTIFICATE/i)).toBeTruthy();
});
