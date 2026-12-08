import test from 'node:test';
import assert from 'node:assert/strict';
import {
  evaluateJobSubmission,
  type CompanyRow,
  type DetectionRuleRow,
  type JobSubmissionInput,
  type RecruiterRow,
} from '../server/engine.ts';

const BASE_RULES: DetectionRuleRow[] = [
  {
    id: 1,
    rule_code: 'FEE_REQUEST',
    rule_name: 'Upfront Registration or Processing Fee',
    category: 'Financial Trap',
    description: 'Detects upfront fee requests.',
    weight: 35,
    keywords: 'registration fee,processing fee,security deposit,refundable fee,kit charge',
    severity: 'CRITICAL',
    enabled: 1,
  },
  {
    id: 2,
    rule_code: 'SENSITIVE_DATA_REQUEST',
    rule_name: 'Sensitive Credential or Banking Request',
    category: 'Identity & Financial Theft',
    description: 'Detects OTP/PIN/password requests.',
    weight: 35,
    keywords: 'otp,cvv,atm pin,bank pin,net banking password,upi pin',
    severity: 'CRITICAL',
    enabled: 1,
  },
  {
    id: 3,
    rule_code: 'NO_INTERVIEW',
    rule_name: 'No Interview / Direct Selection Claim',
    category: 'Bypassed Hiring Process',
    description: 'Detects direct selection promises.',
    weight: 20,
    keywords: 'no interview,direct joining,direct selection,instant offer letter',
    severity: 'HIGH',
    enabled: 1,
  },
  {
    id: 4,
    rule_code: 'FREE_EMAIL_RECRUITER',
    rule_name: 'Free Webmail Used as Official Contact',
    category: 'Identity Indicator',
    description: 'Flags free consumer email domains.',
    weight: 15,
    keywords: 'gmail.com,yahoo.com,hotmail.com,outlook.com',
    severity: 'MEDIUM',
    enabled: 1,
  },
  {
    id: 5,
    rule_code: 'SUSPICIOUS_EMAIL_DOMAIN',
    rule_name: 'Suspicious or Lookalike Email Domain',
    category: 'Domain Anomaly',
    description: 'Flags disposable or risky TLDs.',
    weight: 22,
    keywords: '.xyz,.top,.tk,tempmail,mailinator,careers-hr',
    severity: 'HIGH',
    enabled: 1,
  },
  {
    id: 6,
    rule_code: 'SUSPICIOUS_APP_URL',
    rule_name: 'Suspicious Application or Messaging Link',
    category: 'Link & Channel Risk',
    description: 'Flags shorteners or informal channels.',
    weight: 18,
    keywords: 'bit.ly,tinyurl.com,wa.me,t.me,forms.gle',
    severity: 'MEDIUM',
    enabled: 1,
  },
  {
    id: 7,
    rule_code: 'UNREALISTIC_SALARY',
    rule_name: 'Unrealistically High Compensation',
    category: 'Baiting Indicator',
    description: 'Flags abnormal compensation promises.',
    weight: 20,
    keywords: 'per day,daily payout,weekly payout,unlimited earning',
    severity: 'HIGH',
    enabled: 1,
  },
  {
    id: 8,
    rule_code: 'URGENT_PRESSURE',
    rule_name: 'Urgent Pressure & Scarcity Tactics',
    category: 'Social Engineering',
    description: 'Flags artificial urgency.',
    weight: 14,
    keywords: 'urgent hiring,join today,limited seats,within 2 hours',
    severity: 'MEDIUM',
    enabled: 1,
  },
  {
    id: 9,
    rule_code: 'WFH_ADVANCE_PAYMENT',
    rule_name: 'Work-From-Home Advance Payment Trap',
    category: 'Remote Scam Pattern',
    description: 'Flags remote tasks paired with deposits or informal chat.',
    weight: 22,
    keywords: 'work from home,data entry,copy paste job,telegram task',
    severity: 'HIGH',
    enabled: 1,
  },
  {
    id: 10,
    rule_code: 'FAKE_COMPANY_IDENTITY',
    rule_name: 'Flagged or Unverified Company Footprint',
    category: 'Entity Verification',
    description: 'Checks flagged records and generic names.',
    weight: 18,
    keywords: 'global hiring solution,worldwide tech careers',
    severity: 'HIGH',
    enabled: 1,
  },
  {
    id: 11,
    rule_code: 'POOR_JOB_DESCRIPTION',
    rule_name: 'Vague or Poorly Structured Job Description',
    category: 'Content Quality',
    description: 'Flags brief or spam-formatted descriptions.',
    weight: 10,
    keywords: 'dm for details,inbox me,whatsapp me for job',
    severity: 'LOW',
    enabled: 1,
  },
  {
    id: 12,
    rule_code: 'INCONSISTENT_DETAILS',
    rule_name: 'Inconsistent Recruiter & Company Information',
    category: 'Cross-Field Mismatch',
    description: 'Cross-checks email and portal domains.',
    weight: 18,
    keywords: 'mismatch,domain conflict',
    severity: 'HIGH',
    enabled: 1,
  },
];

const VERIFIED_INFOSYS: CompanyRow = {
  id: 1,
  name: 'Infosys Limited',
  normalized_name: 'infosys limited',
  official_domain: 'infosys.com',
  verification_status: 'VERIFIED',
  report_count: 0,
};

test('evaluateJobSubmission returns LOW risk for legitimate corporate job posting', () => {
  const input: JobSubmissionInput = {
    jobTitle: 'Software Engineer — Backend',
    companyName: 'Infosys Limited',
    recruiterName: 'Ananya Sharma',
    recruiterEmail: 'ananya.sharma@infosys.com',
    jobDescription:
      'Design and maintain scalable TypeScript and PostgreSQL microservices. Two technical interviews and one HR discussion are part of the selection process.',
    salaryOffered: '900000',
    salaryCurrency: 'INR',
    salaryPeriod: 'ANNUAL',
    applicationUrl: 'https://careers.infosys.com/jobs/12345',
    jobLocation: 'Bengaluru, India',
    communicationChannel: 'Corporate Email & Official Portal',
    registrationFeeRequested: false,
  };

  const result = evaluateJobSubmission(input, BASE_RULES, VERIFIED_INFOSYS, null);

  assert.equal(result.riskScore, 0);
  assert.equal(result.riskLevel, 'LOW');
  assert.equal(result.indicators.length, 0);
  assert.equal(result.missingInfoNotes.length, 0);
});

test('evaluateJobSubmission detects high-risk scam patterns and caps score at 100', () => {
  const flaggedRecruiter: RecruiterRow = {
    id: 2,
    full_name: 'Vikram',
    email: 'hr.scam@gmail.com',
    verification_status: 'CAUTION_ADVISED',
    reported_count: 3,
  };

  const input: JobSubmissionInput = {
    jobTitle: 'Urgent Data Entry Work From Home',
    companyName: 'Global Hiring Solution',
    recruiterEmail: 'hr.scam@gmail.com',
    jobDescription:
      'JOIN TODAY!! Direct joining with no interview. Earn 5000 per day doing copy paste job. Pay registration fee and share OTP for verification.',
    salaryOffered: '5000',
    salaryPeriod: 'DAILY',
    applicationUrl: 'http://bit.ly/fast-job',
    communicationChannel: 'Telegram',
    registrationFeeRequested: true,
    registrationFeeAmount: '1500 INR',
  };

  const result = evaluateJobSubmission(input, BASE_RULES, null, flaggedRecruiter);
  const codes = new Set(result.indicators.map((i) => i.ruleCode));

  assert.equal(result.riskScore, 100);
  assert.equal(result.riskLevel, 'HIGH');
  assert.ok(codes.has('FEE_REQUEST'));
  assert.ok(codes.has('SENSITIVE_DATA_REQUEST'));
  assert.ok(codes.has('NO_INTERVIEW'));
  assert.ok(codes.has('FREE_EMAIL_RECRUITER'));
  assert.ok(codes.has('SUSPICIOUS_APP_URL'));
  assert.ok(codes.has('WFH_ADVANCE_PAYMENT'));
  assert.ok(codes.has('FAKE_COMPANY_IDENTITY'));
});

test('evaluateJobSubmission respects negation near fee and interview phrases', () => {
  const input: JobSubmissionInput = {
    jobTitle: 'Junior QA Analyst',
    companyName: 'Infosys Limited',
    recruiterEmail: 'talent@infosys.com',
    jobDescription:
      'Structured hiring process with two technical rounds. We charge no registration fee and no interview fee at any stage of hiring.',
    salaryOffered: '600000',
    salaryPeriod: 'ANNUAL',
    applicationUrl: 'https://careers.infosys.com/qa-analyst',
    jobLocation: 'Pune',
    registrationFeeRequested: false,
  };

  const result = evaluateJobSubmission(input, BASE_RULES, VERIFIED_INFOSYS, null);
  const codes = new Set(result.indicators.map((i) => i.ruleCode));

  assert.equal(codes.has('FEE_REQUEST'), false);
  assert.equal(codes.has('NO_INTERVIEW'), false);
  assert.equal(result.riskLevel, 'LOW');
});

test('evaluateJobSubmission flags domain mismatch when impersonating a verified company', () => {
  const input: JobSubmissionInput = {
    jobTitle: 'Cloud Support Associate',
    companyName: 'Infosys Limited',
    recruiterEmail: 'hr@infosys-careers-hr.xyz',
    jobDescription:
      'Full-time cloud support role covering incident triage, monitoring, and escalation management across enterprise Linux environments.',
    salaryOffered: '750000',
    salaryPeriod: 'ANNUAL',
    applicationUrl: 'https://apply-fast-portal.example/submit',
    jobLocation: 'Hyderabad',
    registrationFeeRequested: false,
  };

  const result = evaluateJobSubmission(input, BASE_RULES, VERIFIED_INFOSYS, null);
  const codes = new Set(result.indicators.map((i) => i.ruleCode));

  assert.ok(codes.has('INCONSISTENT_DETAILS'));
  assert.ok(codes.has('SUSPICIOUS_EMAIL_DOMAIN'));
});

test('evaluateJobSubmission reports missing optional fields without increasing risk score', () => {
  const input: JobSubmissionInput = {
    jobTitle: 'Software Intern',
    jobDescription:
      'Six-month software engineering internship focused on backend APIs, automated testing, and code reviews with senior mentors.',
    registrationFeeRequested: false,
  };

  const result = evaluateJobSubmission(input, BASE_RULES, null, null);

  assert.equal(result.riskScore, 0);
  assert.equal(result.riskLevel, 'LOW');
  assert.equal(result.missingInfoNotes.length, 5);
  assert.match(result.summaryExplanation, /did not increase the fraud score/i);
});

test('evaluateJobSubmission skips disabled rules', () => {
  const disabledFeeRules = BASE_RULES.map((r) =>
    r.rule_code === 'FEE_REQUEST' ? { ...r, enabled: 0 } : r
  );

  const input: JobSubmissionInput = {
    jobTitle: 'Operations Associate',
    jobDescription:
      'Standard operations role with multi-stage technical and HR evaluation and corporate onboarding process.',
    registrationFeeRequested: true,
    registrationFeeAmount: '500',
  };

  const result = evaluateJobSubmission(input, disabledFeeRules, null, null);
  assert.equal(result.indicators.some((i) => i.ruleCode === 'FEE_REQUEST'), false);
});
