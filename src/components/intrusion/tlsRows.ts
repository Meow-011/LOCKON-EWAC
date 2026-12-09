/**
 * The findings of a TLS check, labelled by the rule set rather than by the
 * engine. Shared by the TLS inspection panel and the DEEP sweep's certificate
 * card, which read the same `ssl_check.py` payload.
 */
import { assessServiceObservations, tlsObservations, type Severity } from '../../lib/riskEngine';

/*
  Which rule each of `ssl_check.py`'s sentences reports.

  Used only to put the rule set's label on the engine's own sentence. What the
  rule set raises is decided from the payload's fields (`tlsObservations`), as
  the report decides it; a sentence matched to no rule here gets no label, and a
  finding the rule set raised whose sentence matched nothing is still shown, in
  the rule set's words. A reworded sentence therefore loses a label at worst,
  never a finding, and never borrows the engine's severity.
*/
const SENTENCE_RULES: [RegExp, string][] = [
  [/^Certificate EXPIRED/i, 'tls_certificate_expired'],
  [/^Certificate expires in/i, 'tls_certificate_expiring'],
  [/not valid yet/i, 'tls_certificate_not_yet_valid'],
  [/^Self-signed certificate$/i, 'tls_certificate_self_signed'],
  [/^Deprecated .* accepted/i, 'tls_deprecated_version'],
  [/^Weak protocol:/i, 'tls_deprecated_version'],
  [/^Weak cipher/i, 'tls_weak_cipher'],
  [/^HSTS not enabled/i, 'tls_no_hsts'],
  [/signed with SHA-1/i, 'tls_signature_sha1'],
];

export interface TlsRow {
  key: string;
  text: string;
  detail?: string;
  /** The rule set's severity, or null where the rule set scores nothing. */
  severity: Severity | null;
  /**
   * The rule the row reports, when the rule set raised it. Several of the
   * engine's lines can report one rule ("Weak protocol: TLSv1" and each
   * "Deprecated ... accepted" are all `tls_deprecated_version`), so anything
   * that counts findings counts distinct codes, not rows.
   */
  code?: string;
  /** The engine reported this check as passed (its own "OK"); not a severity. */
  ok?: boolean;
}

/*
  The panel's findings, labelled by the rule set.

  This printed `f.severity`, the label `ssl_check.py` attaches for its own
  screen, while the report scores the same measurement through the rule set: an
  expired certificate read HIGH here and MEDIUM (60) in the PDF, a deprecated
  protocol HIGH against MEDIUM (65), SHA-1 HIGH against MEDIUM (55), no HSTS
  MEDIUM against LOW (25). The same call the report makes decides the label now.
*/
export function tlsRows(target: string, report: any): TlsRow[] {
  const observations = tlsObservations(report ?? {});
  const scored = assessServiceObservations(target || 'host', observations);
  // One finding per observation, in order.
  const raised = new Map<string, { severity: Severity; title: string }>();
  observations.forEach((o, i) => {
    const f = scored[i];
    if (f && o.code) {
      const cut = f.title.lastIndexOf(' — ');
      raised.set(o.code, { severity: f.severity, title: cut > 0 ? f.title.slice(0, cut) : f.title });
    }
  });

  const shown = new Set<string>();
  const rows: TlsRow[] = [];
  const sentences: any[] = Array.isArray(report?.findings) ? report.findings : [];
  sentences.forEach((f, i) => {
    const text = String(f?.finding ?? '');
    const code = SENTENCE_RULES.find(([re]) => re.test(text))?.[1];
    const rule = code ? raised.get(code) : undefined;
    if (rule && code) shown.add(code);
    rows.push({
      key: `e${i}`, text, detail: f?.detail ? String(f.detail) : undefined,
      severity: rule?.severity ?? null, ok: f?.severity === 'OK' && !rule,
      ...(rule && code ? { code } : {}),
    });
  });
  for (const [code, rule] of raised) {
    if (!shown.has(code)) rows.push({ key: `r-${code}`, text: rule.title, severity: rule.severity, code });
  }
  return rows;
}

/**
 * How many distinct rule-set findings the rows carry at each severity.
 *
 * One TLSv1 server with a 3DES suite produced six MEDIUM lines for three
 * findings, and the card graded on the lines.
 */
export function tlsFindingCounts(rows: TlsRow[]): { high: number; medium: number } {
  const byCode = new Map<string, Severity>();
  for (const r of rows) if (r.code && r.severity) byCode.set(r.code, r.severity);
  const all = [...byCode.values()];
  return {
    high: all.filter(s => s === 'CRITICAL' || s === 'HIGH').length,
    medium: all.filter(s => s === 'MEDIUM').length,
  };
}
