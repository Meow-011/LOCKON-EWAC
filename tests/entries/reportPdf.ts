/**
 * Bundle entry for the PDF report tests.
 *
 * The sections draw on a real jsPDF document, in Node, from data assembled by
 * the real `assembleReportData` against the real migrations. What a reader sees
 * is text placed on a page, and the defects this suite holds were all of that
 * kind: a line that ran past the paper, a name the font could not encode, a box
 * drawn empty. A stubbed `doc` would prove the calls were made and nothing about
 * where the words landed.
 */
export { jsPDF } from 'jspdf';
export { createLayout } from '../../src/lib/report/layout';
export { assembleReportData } from '../../src/lib/report/assemble';
export { renderCoverPage } from '../../src/lib/report/sections/coverPage';
export { renderExecutiveSummary } from '../../src/lib/report/sections/executiveSummary';
export { renderSurveyCoverage } from '../../src/lib/report/sections/surveyCoverage';
export { drawPdfMark } from '../../src/lib/report/pdfMarks';
export { renderSweepCoverage } from '../../src/lib/report/sections/sweepCoverage';
export { renderRogueAssessment } from '../../src/lib/report/sections/rogueAssessment';
export { renderWpsExposure } from '../../src/lib/report/sections/wpsExposure';
export { renderPositionQuality } from '../../src/lib/report/sections/positionQuality';
export { renderPerReportDetail } from '../../src/lib/report/sections/perReportDetail';
export { renderPrioritisedFindings } from '../../src/lib/report/sections/prioritisedFindings';
export { renderMethodAppendix, assessmentScopeLines, SNMP_COMMUNITIES } from '../../src/lib/report/sections/methodAppendix';
export { renderPageFooter } from '../../src/lib/report/sections/pageFooter';
export { renderTableOfContents } from '../../src/lib/report/sections/tableOfContents';
export { useEngineStore } from '../../src/stores/engineStore';
export { keyFindingLines } from '../../src/lib/report/keyFindings';
export { installThaiText, plainThai, THAI_FONT } from '../../src/lib/report/thaiFont';
export { sweepReport } from '../../src/lib/report/sweepArchive';
