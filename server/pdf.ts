import { jsPDF } from 'jspdf';
import type { IndicatorSeverity, RiskLevel } from './engine.ts';

export interface PdfReportInput {
  resultId: number;
  jobTitle: string;
  companyName: string | null;
  recruiterName: string | null;
  recruiterEmail: string | null;
  salaryOffered: string | null;
  salaryCurrency: string | null;
  salaryPeriod: string | null;
  applicationUrl: string | null;
  jobLocation: string | null;
  communicationChannel: string | null;
  registrationFeeRequested: boolean;
  registrationFeeAmount: string | null;
  riskScore: number;
  riskLevel: RiskLevel;
  riskLabel: string;
  summaryExplanation: string;
  missingInfoNotes: string[];
  recommendations: string[];
  disclaimer: string;
  analyzedAt: string;
  indicators: Array<{
    ruleCode: string;
    indicatorTitle: string;
    severity: IndicatorSeverity;
    pointsAwarded: number;
    evidenceMatched: string | null;
    explanation: string;
  }>;
}

export function buildAnalysisPdfBuffer(data: PdfReportInput): Buffer {
  const doc = new jsPDF({ unit: 'pt', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const margin = 40;
  const contentWidth = pageWidth - margin * 2;
  let y = 40;

  const ensureSpace = (needed: number) => {
    if (y + needed > pageHeight - 45) {
      doc.addPage();
      y = 44;
    }
  };

  // Navy Header Banner
  doc.setFillColor(11, 31, 58);
  doc.rect(margin, y, contentWidth, 58, 'F');
  doc.setTextColor(255, 255, 255);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(15);
  doc.text('JOBSHIELD — RECRUITMENT SCAM RISK REPORT', margin + 14, y + 24);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  doc.setTextColor(203, 213, 225);
  doc.text(`Report #${data.resultId}   |   Analyzed: ${new Date(data.analyzedAt).toUTCString()}`, margin + 14, y + 42);
  y += 74;

  // Risk Score Summary Card
  const riskRgb: [number, number, number] =
    data.riskLevel === 'HIGH' ? [185, 28, 28] : data.riskLevel === 'MEDIUM' ? [180, 83, 9] : [21, 128, 61];
  doc.setFillColor(riskRgb[0], riskRgb[1], riskRgb[2]);
  doc.rect(margin, y, 130, 68, 'F');
  doc.setTextColor(255, 255, 255);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(22);
  doc.text(`${data.riskScore} / 100`, margin + 65, y + 32, { align: 'center' });
  doc.setFontSize(10);
  doc.text(`${data.riskLevel} RISK`, margin + 65, y + 50, { align: 'center' });

  doc.setFillColor(241, 245, 249);
  doc.rect(margin + 130, y, contentWidth - 130, 68, 'F');
  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(10.5);
  doc.text(data.riskLabel, margin + 142, y + 18);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.8);
  const summaryLines = doc.splitTextToSize(data.summaryExplanation, contentWidth - 154);
  doc.text(summaryLines.slice(0, 4), margin + 142, y + 34);
  y += 84;

  // Section 1: Submitted Details
  ensureSpace(140);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11.5);
  doc.setTextColor(11, 31, 58);
  doc.text('1. Submitted Job & Recruiter Details', margin, y);
  y += 14;

  const salaryStr = data.salaryOffered
    ? `${data.salaryCurrency ? data.salaryCurrency + ' ' : ''}${data.salaryOffered}${data.salaryPeriod ? ' (' + data.salaryPeriod + ')' : ''}`
    : 'Not Provided';
  const rows: Array<[string, string]> = [
    ['Job Title', data.jobTitle],
    ['Company Name', data.companyName || 'Not Provided'],
    ['Recruiter', `${data.recruiterName || 'Not Provided'} (${data.recruiterEmail || 'No email'})`],
    ['Salary Offered', salaryStr],
    ['Location / Channel', `${data.jobLocation || 'Not Provided'} / ${data.communicationChannel || 'Not Provided'}`],
    ['Application URL', data.applicationUrl || 'Not Provided'],
    ['Fee Requested?', data.registrationFeeRequested ? `YES (${data.registrationFeeAmount || 'Specified'})` : 'No'],
  ];

  doc.setFontSize(9);
  for (const [label, value] of rows) {
    ensureSpace(20);
    doc.setDrawColor(226, 232, 240);
    doc.setFillColor(248, 250, 252);
    doc.rect(margin, y, 130, 18, 'FD');
    doc.setFillColor(255, 255, 255);
    doc.rect(margin + 130, y, contentWidth - 130, 18, 'FD');
    doc.setFont('helvetica', 'bold');
    doc.setTextColor(51, 65, 85);
    doc.text(label, margin + 6, y + 12);
    doc.setFont('helvetica', 'normal');
    doc.setTextColor(15, 23, 42);
    const clipped = doc.splitTextToSize(value, contentWidth - 142)[0] || '';
    doc.text(clipped, margin + 136, y + 12);
    y += 18;
  }
  y += 18;

  // Section 2: Detected Warning Signs
  ensureSpace(50);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11.5);
  doc.setTextColor(11, 31, 58);
  doc.text(`2. Detected Warning Signs (${data.indicators.length})`, margin, y);
  y += 14;

  if (data.indicators.length === 0) {
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9.5);
    doc.setTextColor(21, 128, 61);
    doc.text('No fraud warning indicators were triggered by the active rule engine.', margin, y);
    y += 18;
  } else {
    for (const ind of data.indicators) {
      const expLines = doc.splitTextToSize(
        `Evidence: ${ind.evidenceMatched || 'Matched rule criteria'} — ${ind.explanation}`,
        contentWidth - 16
      );
      const boxH = 24 + expLines.length * 11;
      ensureSpace(boxH + 8);
      doc.setDrawColor(226, 232, 240);
      doc.setFillColor(248, 250, 252);
      doc.rect(margin, y, contentWidth, boxH, 'FD');
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(9.5);
      doc.setTextColor(15, 23, 42);
      doc.text(`${ind.indicatorTitle} [${ind.severity} | +${ind.pointsAwarded} pts]`, margin + 8, y + 14);
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(8.5);
      doc.setTextColor(71, 85, 105);
      doc.text(expLines, margin + 8, y + 27);
      y += boxH + 8;
    }
  }

  // Section 3: Missing Info
  if (data.missingInfoNotes.length > 0) {
    ensureSpace(44);
    y += 6;
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(11.5);
    doc.setTextColor(11, 31, 58);
    doc.text('3. Missing Information (Not Penalized as Fraud)', margin, y);
    y += 14;
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9);
    doc.setTextColor(51, 65, 85);
    for (const note of data.missingInfoNotes) {
      const lines = doc.splitTextToSize(`• ${note}`, contentWidth - 10);
      ensureSpace(lines.length * 12 + 4);
      doc.text(lines, margin + 4, y);
      y += lines.length * 12 + 3;
    }
  }

  // Section 4: Safety Recommendations
  ensureSpace(50);
  y += 8;
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11.5);
  doc.setTextColor(11, 31, 58);
  doc.text('4. Recommended Safety Actions', margin, y);
  y += 14;
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  doc.setTextColor(30, 41, 59);
  for (const rec of data.recommendations) {
    const lines = doc.splitTextToSize(`• ${rec}`, contentWidth - 10);
    ensureSpace(lines.length * 12 + 4);
    doc.text(lines, margin + 4, y);
    y += lines.length * 12 + 3;
  }

  // Disclaimer Box
  const discLines = doc.splitTextToSize(data.disclaimer, contentWidth - 16);
  const discH = 14 + discLines.length * 10;
  ensureSpace(discH + 12);
  y += 10;
  doc.setDrawColor(191, 219, 254);
  doc.setFillColor(239, 246, 255);
  doc.rect(margin, y, contentWidth, discH, 'FD');
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8);
  doc.setTextColor(30, 58, 138);
  doc.text(discLines, margin + 8, y + 13);

  const arrayBuffer = doc.output('arraybuffer');
  return Buffer.from(arrayBuffer);
}
