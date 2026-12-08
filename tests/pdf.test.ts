import test from 'node:test';
import assert from 'node:assert/strict';
import { DISCLAIMER_TEXT } from '../server/engine.ts';
import { buildAnalysisPdfBuffer, type PdfReportInput } from '../server/pdf.ts';

test('buildAnalysisPdfBuffer generates a valid PDF document for low-risk report', () => {
  const report: PdfReportInput = {
    resultId: 42,
    jobTitle: 'Backend Developer',
    companyName: 'Infosys Limited',
    recruiterName: 'Ananya Sharma',
    recruiterEmail: 'ananya.sharma@infosys.com',
    salaryOffered: '900000',
    salaryCurrency: 'INR',
    salaryPeriod: 'ANNUAL',
    applicationUrl: 'https://careers.infosys.com/jobs/42',
    jobLocation: 'Bengaluru',
    communicationChannel: 'Official Portal',
    registrationFeeRequested: false,
    registrationFeeAmount: null,
    riskScore: 0,
    riskLevel: 'LOW',
    riskLabel: 'Potentially Legitimate (Low Risk)',
    summaryExplanation: 'No significant scam indicators detected.',
    missingInfoNotes: [],
    recommendations: ['Confirm the job ID on the official careers page.'],
    disclaimer: DISCLAIMER_TEXT,
    analyzedAt: '2026-12-07T01:00:00.000Z',
    indicators: [],
  };

  const pdfBuffer = buildAnalysisPdfBuffer(report);

  assert.ok(Buffer.isBuffer(pdfBuffer));
  assert.ok(pdfBuffer.length > 500);
  assert.equal(pdfBuffer.subarray(0, 5).toString('utf8'), '%PDF-');
});

test('buildAnalysisPdfBuffer handles high-risk reports with multiple indicators and missing info', () => {
  const report: PdfReportInput = {
    resultId: 99,
    jobTitle: 'Remote Data Entry Clerk',
    companyName: null,
    recruiterName: null,
    recruiterEmail: 'recruiter@gmail.com',
    salaryOffered: '5000',
    salaryCurrency: 'INR',
    salaryPeriod: 'DAILY',
    applicationUrl: 'http://bit.ly/fake-apply',
    jobLocation: null,
    communicationChannel: 'Telegram',
    registrationFeeRequested: true,
    registrationFeeAmount: '1500 INR',
    riskScore: 88,
    riskLevel: 'HIGH',
    riskLabel: 'High Risk / Potentially Fraudulent',
    summaryExplanation: 'Multiple critical recruitment fraud indicators triggered.',
    missingInfoNotes: ['Company name was not provided.', 'Job location was not specified.'],
    recommendations: [
      'Do NOT transfer any registration fee or security deposit.',
      'Disengage from further communication immediately.',
    ],
    disclaimer: DISCLAIMER_TEXT,
    analyzedAt: '2026-12-07T01:00:00.000Z',
    indicators: [
      {
        ruleCode: 'FEE_REQUEST',
        indicatorTitle: 'Upfront Registration or Processing Fee',
        severity: 'CRITICAL',
        pointsAwarded: 35,
        evidenceMatched: 'Registration fee explicitly requested (1500 INR)',
        explanation: 'Legitimate employers never ask candidates to pay upfront fees.',
      },
      {
        ruleCode: 'FREE_EMAIL_RECRUITER',
        indicatorTitle: 'Free Webmail Used as Official Contact',
        severity: 'MEDIUM',
        pointsAwarded: 15,
        evidenceMatched: 'Recruiter email domain: @gmail.com',
        explanation: 'Established companies use corporate email domains.',
      },
    ],
  };

  const pdfBuffer = buildAnalysisPdfBuffer(report);

  assert.ok(Buffer.isBuffer(pdfBuffer));
  assert.ok(pdfBuffer.length > 1000);
  assert.equal(pdfBuffer.subarray(0, 5).toString('utf8'), '%PDF-');
});
