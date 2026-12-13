/**
 * LOCKON EWAC — the body of the PDF report, in reading order.
 *
 * One function so the order is written down once: the export, the tests and
 * the page-count audit all draw the same document. The cover, the contents
 * page, the footer and the integrity stamp stay with the caller, because they
 * wrap the body rather than being part of it (the contents page is reserved
 * before the body and filled after it, and the stamp measures the finished
 * bytes).
 *
 * The order is the reader's, not the data's:
 *
 *   EXECUTIVE SUMMARY      scope, counts, top actions, what the report cannot tell you
 *   SURVEY COVERAGE / MAP  where the survey went and what it missed (wireless)
 *   SUBNET SWEEP COVERAGE  how much of each range was probed (LAN)
 *   POSITIONS              what a coordinate is worth, and the code legend (wireless)
 *   FINDINGS               every MEDIUM+ issue with its networks or hosts; LOW/INFO counted
 *   NETWORKS / HOSTS       per archive: a small survey's networks, every LAN host
 *   RETEST                 against a baseline, when one was chosen
 *   APPENDIX               method and limitations
 *
 * POSITIONS comes before FINDINGS so the codes printed beside every coordinate
 * have been explained before the first one appears.
 */
import type { ReportData } from './assemble';
import type { PdfLayout } from './layout';
import { renderExecutiveSummary } from './sections/executiveSummary';
import { renderSurveyCoverage, type SurveyCoverageOptions } from './sections/surveyCoverage';
import { renderSweepCoverage } from './sections/sweepCoverage';
import { renderPositions } from './sections/positions';
import { renderFindings } from './sections/findings';
import { renderPerReportDetail } from './sections/perReportDetail';
import { renderRetestDelta } from './sections/retestDelta';
import { renderMethodAppendix } from './sections/methodAppendix';

export interface ReportBodyOptions {
  reportIdStr: string;
  surveyMap: SurveyCoverageOptions['surveyMap'];
  baselineId: number | null;
}

export function renderReportBody(layout: PdfLayout, data: ReportData, { reportIdStr, surveyMap, baselineId }: ReportBodyOptions): void {
  renderExecutiveSummary(layout, data, { reportIdStr });
  renderSurveyCoverage(layout, data, { surveyMap });
  renderSweepCoverage(layout, data);
  renderPositions(layout, data);
  renderFindings(layout, data);
  renderPerReportDetail(layout, data);
  renderRetestDelta(layout, data, { baselineId });
  renderMethodAppendix(layout, data);
}
