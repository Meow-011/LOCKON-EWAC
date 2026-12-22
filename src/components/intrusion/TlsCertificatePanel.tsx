/**
 * The TLS certificate panel in the node drawer.
 *
 * A move, not a rewrite: the body below is the IIFE that was nested twenty
 * columns deep inside `IntrusionPage`, unchanged apart from reading `cert` from a
 * prop instead of from `selectedHost.ssl_cert`.
 *
 * It was the cleanest thing in that file to take out first: the grade, the badges,
 * the expiry countdown, the cipher audit and the findings list reference almost
 * nothing from the page around them. They are a function of one object.
 *
 * This comment first said the move already had a net under it, because
 * `tests/components/tlsPanel.test.tsx` renders the page and asserts on TLS. It
 * does not cover this. That file drives the *TLS inspection* panel -- the button,
 * the NEGOTIATING state, the inconclusive checks -- which is a different block
 * three hundred lines away in the same drawer. Feeding this panel an empty object
 * left all 76 component tests green, which is how the claim was caught: the
 * extraction was checked by deliberately breaking it, and nothing noticed.
 *
 * `tests/components/tlsCertificatePanel.test.tsx` is the net now, and it exists
 * because the panel became a function of one prop -- which is the whole return on
 * the move. It pins the grade bands, since nothing else states them and a summary
 * a reader trusts without opening the findings underneath it must not drift
 * silently; that an absent expiry figure renders no badge rather than a zero,
 * because 0 there would read as "expires today"; that an empty cipher audit
 * renders nothing rather than an empty bar that reads as clean; that a weak
 * suite family the audit could not test keeps the grade from A+, greys its share
 * of the bar and is named; and that a TLS 1.0/1.1 probe or an HSTS request that
 * did not complete does the same, with a grey "? HSTS" rather than "✗ HSTS".
 */

import { untestedCipherFamilies } from '../../lib/riskEngine';
import { severityClasses } from '../../lib/severityStyle';
import { tlsFindingCounts, tlsRows } from './tlsRows';

export function TlsCertificatePanel({ cert }: { cert: any }) {

      /*
        Graded and labelled by the rule set, as the report scores the same
        `ssl_cert`. This counted `ssl_check.py`'s own labels, so an expired
        certificate (HIGH there, MEDIUM in the report) graded the card C while
        the PDF called it MEDIUM.
      */
      const rows = tlsRows('host', cert);
    // Counted per rule, not per line: the engine reports one finding in
    // several sentences, and every one of them is still listed below.
    const { high: highCount, medium: medCount } = tlsFindingCounts(rows);
    const isClean = rows.length > 0 && rows.every(r => r.ok);

    /*
      A certificate that was never read is not graded.

      An engine line that matches no rule ("SSL Error: ...", "Self-signed or
      untrusted certificate (cannot verify)") has no severity and is not an OK,
      so a card whose handshake failed fell through to a green A. With no expiry
      read, the engine naming the certificate check inconclusive, or an SSL
      error, none of the certificate checks ran: the card says so instead.
    */
    const inconclusive: any[] = Array.isArray(cert?.inconclusive) ? cert.inconclusive : [];
    const notAssessed = !cert?.expires
      || inconclusive.some(v => (v && typeof v === 'object' ? v.check : v) === 'certificate')
      || (Array.isArray(cert?.findings) && cert.findings.some((f: any) => /^SSL Error/i.test(String(f?.finding ?? ''))));

    /*
      Weak suite families the cipher audit could not test.

      Up to v2.0.18 that was RC4, 3DES, DES and EXPORT on every host, since the
      engine's OpenSSL cannot offer them, and the card still graded A+ under an
      all-green bar: a printer that accepts 3DES looked spotless. The engine now
      offers those four in a ClientHello it builds itself, so a family is left
      here when that offer got no usable answer, or on a sweep recorded before.
      Either way nothing was learnt about it, so the card does not grade A+, the
      bar is not all green, and the families are named.
    */
    const untested = untestedCipherFamilies(cert);

    /*
      TLS 1.0/1.1 and HSTS checks that did not complete.

      The engine leaves a version in `deprecated_tls.untested` when its probe
      could not finish (no connection, a reset mid-handshake, or a version this
      client cannot offer), and sets `hsts.enabled` to null when the HTTPS
      request got no answer. Neither is a pass, and the findings rightly raise
      nothing for them. Up to v2.1.0 the card still graded A+, and showed
      "✗ HSTS" in amber, which says the header is missing. The families' rule
      applies: no A+ while either is open, a grey "? HSTS", and the checks
      named (NOT ESTABLISHED, each reason in the tooltip). A missing `hsts`,
      from an archive older than the check, is shown as unknown but does not
      move the grade.
    */
    const notEstablished: { check: string; reason: string }[] = [];
    for (const v of Array.isArray(cert?.deprecated_tls?.untested) ? cert.deprecated_tls.untested : []) {
      const version = v && typeof v === 'object' ? v.version : v;
      if (version == null || version === '') continue;
      notEstablished.push({ check: String(version), reason: String((v && typeof v === 'object' && v.reason) || 'the probe did not complete') });
    }
    const hstsEnabled = cert?.hsts?.enabled;
    const hstsError = cert?.hsts?.error ? String(cert.hsts.error) : '';
    if (cert?.hsts && typeof cert.hsts === 'object' && hstsEnabled === null) {
      notEstablished.push({ check: 'HSTS', reason: hstsError || 'the HTTPS request did not complete' });
    }

    // Compute SSL Grade
    let grade = 'A+', gradeColor = 'text-signal-strong', gradeBg = 'bg-signal-strong/10 border-signal-strong/30';
    if (notAssessed) { grade = 'NOT ASSESSED'; gradeColor = 'text-gray-400'; gradeBg = 'bg-space-900 border-space-500/30'; }
    else if (highCount >= 2) { grade = 'D'; gradeColor = 'text-risk-critical'; gradeBg = 'bg-risk-critical/10 border-risk-critical/30'; }
    else if (highCount >= 1) { grade = 'C'; gradeColor = 'text-risk-high'; gradeBg = 'bg-risk-high/10 border-risk-high/30'; }
    else if (medCount >= 3) { grade = 'C'; gradeColor = 'text-amber-400'; gradeBg = 'bg-amber-400/10 border-amber-400/30'; }
    else if (medCount >= 1) { grade = 'B'; gradeColor = 'text-amber-300'; gradeBg = 'bg-amber-300/10 border-amber-300/30'; }
    else if (!isClean || untested.length > 0 || notEstablished.length > 0) { grade = 'A'; }

    const hstsKnown = hstsEnabled === true || hstsEnabled === false;
    const weakCiphers: any[] = cert.cipher_audit?.weak || [];
    const strongCiphers: any[] = cert.cipher_audit?.strong || [];
    const cipherTotal = strongCiphers.length + weakCiphers.length + untested.length;
    const daysLeft = cert.days_until_expiry;

    return (
      <div className="bg-space-950/30 border border-space-500/20 rounded-lg overflow-hidden">
        {/* Header with Grade */}
        <div className="flex items-center justify-between p-4 pb-3">
          <h4 className="text-[10px] font-tactical text-gray-400 tracking-wider flex items-center gap-2">
            <svg xmlns="http://www.w3.org/2000/svg" className="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
            SSL/TLS CERTIFICATE
          </h4>
          <div className={`${gradeBg} border rounded-md px-2.5 py-1 flex items-center gap-1.5`}>
            <span data-tls-grade className={`${notAssessed ? 'text-[10px] font-tactical' : 'text-lg font-mono font-bold'} leading-none ${gradeColor}`}>{grade}</span>
            <span className="text-[7px] font-tactical text-gray-500 leading-tight">SSL<br/>GRADE</span>
          </div>
        </div>

        {/* Status Badges Row */}
        <div className="flex flex-wrap gap-1.5 px-4 pb-3">
          <span data-tls-hsts
            title={hstsKnown ? undefined
              : hstsEnabled === null ? `The HSTS check did not complete${hstsError ? `: ${hstsError}` : '.'}`
                : 'No HSTS reading was recorded.'}
            className={`text-[9px] font-tactical px-2 py-0.5 rounded border ${
              hstsEnabled === true ? 'border-signal-strong/40 bg-signal-strong/10 text-signal-strong'
                : hstsEnabled === false ? 'border-amber-500/30 bg-amber-500/10 text-amber-400'
                  : 'border-space-500/30 bg-space-900 text-gray-400'}`}>
            {hstsEnabled === true ? '✓ HSTS' : hstsEnabled === false ? '✗ HSTS' : '? HSTS'}
          </span>
          {cert.protocol && (
            <span className="text-[9px] font-tactical px-2 py-0.5 rounded border border-space-500/30 bg-space-900 text-gray-400">{cert.protocol}</span>
          )}
          {cert.self_signed && (
            <span className="text-[9px] font-tactical px-2 py-0.5 rounded border border-amber-500/30 bg-amber-500/10 text-amber-400">⚠ SELF-SIGNED</span>
          )}
          {weakCiphers.length > 0 && (
            <span className="text-[9px] font-tactical px-2 py-0.5 rounded border border-risk-critical/30 bg-risk-critical/10 text-risk-critical">⚠ WEAK CIPHER</span>
          )}
        </div>
        {notEstablished.length > 0 && (
          <div data-tls-not-established className="flex items-start gap-1 px-4 pb-3 -mt-1 text-[8px] font-mono text-gray-400"
            title={notEstablished.map(c => `${c.check}: ${c.reason}`).join('\n')}>
            <span className="w-1.5 h-1.5 rounded-sm bg-gray-600 mt-0.5 shrink-0" />
            <span>NOT ESTABLISHED: {notEstablished.map(c => c.check).join(', ')}</span>
          </div>
        )}

        {/* Certificate Details */}
        {(cert.issuer || cert.cn) && (
          <div className="px-4 pb-3 text-[10px] font-mono text-gray-400 space-y-1.5">
            {cert.cn && (
              <div className="flex justify-between"><span className="text-gray-500 shrink-0">Subject:</span> <span className="text-gray-300 truncate ml-2">{cert.cn}</span></div>
            )}
            {cert.issuer && (
              <div className="flex justify-between"><span className="text-gray-500 shrink-0">Issuer:</span> <span className="text-gray-300 truncate ml-2">{cert.issuer}</span></div>
            )}
            {cert.protocol && cert.cipher_name && (
              <div className="flex justify-between"><span className="text-gray-500 shrink-0">Cipher:</span> <span className="text-gray-300 truncate ml-2">{cert.cipher_name}{cert.cipher_bits ? ` (${cert.cipher_bits}-bit)` : ''}</span></div>
            )}
            {/* Expiry with countdown badge */}
            {cert.expires && (
              <div className="flex justify-between items-center">
                <span className="text-gray-500 shrink-0">Expires:</span>
                <span className="flex items-center gap-2 ml-2">
                  <span className={cert.expired ? 'text-risk-critical' : 'text-gray-300'}>{cert.expires}</span>
                  {daysLeft != null && (
                    <span className={`text-[8px] font-tactical px-1.5 py-0.5 rounded border ${
                      cert.expired ? 'border-risk-critical/50 bg-risk-critical/10 text-risk-critical animate-pulse' :
                      daysLeft <= 30 ? 'border-risk-critical/50 bg-risk-critical/10 text-risk-critical' :
                      daysLeft <= 90 ? 'border-amber-500/30 bg-amber-500/10 text-amber-400' :
                      'border-signal-strong/30 bg-signal-strong/10 text-signal-strong'
                    }`}>
                      {cert.expired ? 'EXPIRED' : `${daysLeft}d LEFT`}
                    </span>
                  )}
                </span>
              </div>
            )}
          </div>
        )}

        {/* Cipher Audit Bar */}
        {cipherTotal > 0 && (
          <div className="px-4 pb-3">
            <div className="text-[9px] font-mono text-gray-600 mb-1.5 uppercase tracking-wider">Cipher Suite Audit</div>
            <div className="flex h-1.5 rounded-full overflow-hidden bg-space-800 border border-space-500/10">
              {strongCiphers.length > 0 && <div className="bg-signal-strong transition-all" style={{ width: `${(strongCiphers.length / cipherTotal) * 100}%` }} />}
              {weakCiphers.length > 0 && <div className="bg-risk-critical transition-all" style={{ width: `${(weakCiphers.length / cipherTotal) * 100}%` }} />}
              {untested.length > 0 && <div data-tls-untested-bar className="bg-gray-600 transition-all" style={{ width: `${(untested.length / cipherTotal) * 100}%` }} />}
            </div>
            <div className="flex justify-between mt-1 text-[8px] font-mono">
              <span className="flex items-center gap-1"><span className="w-1.5 h-1.5 rounded-sm bg-signal-strong" />STRONG: {strongCiphers.length}</span>
              {weakCiphers.length > 0 && <span className="flex items-center gap-1"><span className="w-1.5 h-1.5 rounded-sm bg-risk-critical" />WEAK: {weakCiphers.length}</span>}
            </div>
            {untested.length > 0 && (
              <div data-tls-untested className="flex items-start gap-1 mt-1 text-[8px] font-mono text-gray-400"
                title={untested.map(f => (f.reason ? `${f.family}: ${f.reason}` : f.family)).join('\n')}>
                <span className="w-1.5 h-1.5 rounded-sm bg-gray-600 mt-0.5 shrink-0" />
                <span>NOT TESTED: {untested.map(f => f.family).join(', ')}</span>
              </div>
            )}
          </div>
        )}

        {/* Security Findings with Detail */}
        {rows.length > 0 && (
          <div className="px-4 pb-4 pt-3 border-t border-space-500/10 space-y-2">
            <div className="text-[9px] font-mono text-gray-600 uppercase tracking-wider">Security Findings</div>
            {rows.map(r => (
              <div key={r.key} data-tls-finding className={`text-[10px] font-mono flex items-start gap-1.5 ${
                r.ok ? 'text-signal-strong'
                  : r.severity ? severityClasses(r.severity).text
                    : 'text-gray-400'
              }`}>
                <span className="mt-0.5 shrink-0">{r.ok ? '✓' : r.severity === 'CRITICAL' || r.severity === 'HIGH' ? '✗' : '•'}</span>
                <div>
                  {r.severity && <><span className="font-bold">{r.severity}</span>{' — '}</>}
                  <span>{r.text}</span>
                  {r.detail && <div className="text-[9px] text-gray-600 mt-0.5 pl-0.5">↳ {r.detail}</div>}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    );
}
