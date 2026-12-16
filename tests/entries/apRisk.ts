/**
 * Bundle entry for the record-to-rule-set bridge.
 *
 * `apRisk.ts` deliberately does not re-export the rule engine -- it is a bridge
 * to it, not a second door into it -- so the test reaches both through here. The
 * assertion that `isHighRiskAp` *is* the rule set's answer rather than a second
 * opinion about it needs `assessAccessPoint` and `SEVERITY_ORDER` directly, and
 * it has to be the same copy the bridge calls, which one bundle guarantees.
 */
export * from '../../src/lib/apRisk';
export { assessAccessPoint, SEVERITY_ORDER, ENCRYPTION_RULES } from '../../src/lib/riskEngine';
// The map marks are the rule set's answer drawn as a shape and a colour; they
// are tested here, against the same copy of the rule set the bridge calls.
export * from '../../src/lib/apMarks';
export { SEVERITY_HEX } from '../../src/lib/severityStyle';
