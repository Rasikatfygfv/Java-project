export type RiskLevel = 'LOW' | 'MEDIUM' | 'HIGH';
export type IndicatorSeverity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface DetectionRuleRow {
  id: number;
  rule_code: string;
  rule_name: string;
  category: string;
  description: string;
  weight: number;
  keywords: string;
  severity: IndicatorSeverity;
  enabled: number;
}

export interface CompanyRow {
  id: number;
  name: string;
  normalized_name: string;
  official_domain: string | null;
  verification_status: string;
  report_count: number;
}

export interface RecruiterRow {
  id: number;
  full_name: string;
  email: string | null;
  verification_status: string;
  reported_count: number;
}

export interface JobSubmissionInput {
  jobTitle: string;
  companyName?: string | null;
  recruiterName?: string | null;
  recruiterEmail?: string | null;
  contactNumber?: string | null;
  jobDescription: string;
  salaryOffered?: string | null;
  salaryCurrency?: string | null;
  salaryPeriod?: string | null;
  applicationUrl?: string | null;
  jobLocation?: string | null;
  communicationChannel?: string | null;
  registrationFeeRequested: boolean;
  registrationFeeAmount?: string | null;
  additionalDetails?: string | null;
}

export interface TriggeredIndicator {
  ruleCode: string;
  indicatorTitle: string;
  severity: IndicatorSeverity;
  pointsAwarded: number;
  evidenceMatched: string;
  explanation: string;
}

export interface DetectionEvaluation {
  riskScore: number;
  riskLevel: RiskLevel;
  riskLabel: string;
  summaryExplanation: string;
  missingInfoNotes: string[];
  recommendations: string[];
  disclaimer: string;
  indicators: TriggeredIndicator[];
}

export const DISCLAIMER_TEXT =
  'IMPORTANT RISK ASSESSMENT DISCLAIMER: This analysis is an automated rule-based risk evaluation intended to highlight potential recruitment scam patterns. It does NOT constitute legal verification, background clearance, or a definitive guarantee that a job posting is genuine or fraudulent. Always verify opportunities directly through official company career portals.';

const IPV4_URL_PATTERN = /https?:\/\/\d{1,3}(?:\.\d{1,3}){3}/i;
const NUMBER_PATTERN = /(\d[\d,]{1,9})/g;

function extractEmailDomain(email?: string | null): string | null {
  if (!email || !email.includes('@')) return null;
  const domain = email.slice(email.indexOf('@') + 1).trim().toLowerCase();
  return domain || null;
}

function extractHost(rawUrl?: string | null): string | null {
  if (!rawUrl || !rawUrl.trim()) return null;
  try {
    let candidate = rawUrl.trim();
    if (!candidate.startsWith('http://') && !candidate.startsWith('https://')) {
      candidate = `https://${candidate}`;
    }
    const url = new URL(candidate);
    const host = url.hostname.toLowerCase();
    return host.startsWith('www.') ? host.slice(4) : host;
  } catch {
    return null;
  }
}

function parseKeywords(raw: string): string[] {
  return raw
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
}

function findMatchingKeywords(rule: DetectionRuleRow, targetLower: string): string[] {
  if (!targetLower) return [];
  return parseKeywords(rule.keywords).filter((kw) => targetLower.includes(kw));
}

function hasNegationNear(textLower: string, keyword: string): boolean {
  const idx = textLower.indexOf(keyword);
  if (idx < 0) return false;
  const prefix = textLower.slice(Math.max(0, idx - 25), idx);
  return (
    prefix.includes('no ') ||
    prefix.includes('zero ') ||
    prefix.includes('never ') ||
    prefix.includes('without any ') ||
    prefix.includes('free of ')
  );
}

function parseHighestNumber(text?: string | null): number | null {
  if (!text) return null;
  const matches = text.match(NUMBER_PATTERN);
  if (!matches) return null;
  let max: number | null = null;
  for (const m of matches) {
    const val = Number.parseInt(m.replace(/,/g, ''), 10);
    if (!Number.isNaN(val) && (max === null || val > max)) {
      max = val;
    }
  }
  return max;
}

function rootDomain(host: string): string {
  const parts = host.split('.');
  return parts.length >= 2 ? `${parts[parts.length - 2]}.${parts[parts.length - 1]}` : host;
}

function isCommonFreeMail(domain: string): boolean {
  return ['gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'rediffmail.com', 'proton.me', 'protonmail.com'].includes(domain);
}

function isKnownJobPortal(host: string): boolean {
  return ['linkedin.com', 'naukri.com', 'indeed.com', 'internshala.com', 'myworkdayjobs.com', 'greenhouse.io', 'lever.co'].some((d) =>
    host.includes(d)
  );
}

export function evaluateJobSubmission(
  sub: JobSubmissionInput,
  rules: DetectionRuleRow[],
  matchedCompany: CompanyRow | null,
  matchedRecruiter: RecruiterRow | null
): DetectionEvaluation {
  const ruleMap = new Map<string, DetectionRuleRow>();
  for (const r of rules) {
    if (r.enabled === 1) {
      ruleMap.set(r.rule_code, r);
    }
  }

  const combinedLower = [
    sub.jobTitle,
    sub.companyName,
    sub.jobDescription,
    sub.salaryOffered,
    sub.communicationChannel,
    sub.registrationFeeAmount,
    sub.additionalDetails,
    sub.applicationUrl,
  ]
    .filter(Boolean)
    .join(' ')
    .toLowerCase();

  const emailDomain = extractEmailDomain(sub.recruiterEmail);
  const appHost = extractHost(sub.applicationUrl);
  const indicators: TriggeredIndicator[] = [];

  // 1. FEE_REQUEST
  const feeRule = ruleMap.get('FEE_REQUEST');
  if (feeRule) {
    const evidence: string[] = [];
    if (sub.registrationFeeRequested) {
      const amt = sub.registrationFeeAmount?.trim() ? ` (${sub.registrationFeeAmount.trim()})` : '';
      evidence.push(`Registration/processing fee explicitly marked as requested${amt}`);
    } else if (
      sub.registrationFeeAmount?.trim() &&
      !['0', 'none', 'nil', 'na'].includes(sub.registrationFeeAmount.trim().toLowerCase())
    ) {
      evidence.push(`Fee amount specified: ${sub.registrationFeeAmount.trim()}`);
    }

    const kwMatches = findMatchingKeywords(feeRule, combinedLower).filter((kw) => !hasNegationNear(combinedLower, kw));
    if (kwMatches.length > 0) {
      evidence.push(`Matched terms: ${kwMatches.join(', ')}`);
    }

    if (evidence.length > 0) {
      indicators.push({
        ruleCode: feeRule.rule_code,
        indicatorTitle: feeRule.rule_name,
        severity: feeRule.severity,
        pointsAwarded: feeRule.weight,
        evidenceMatched: evidence.join('; '),
        explanation:
          'Legitimate employers do not require job seekers to pay registration, training, laptop, or refundable security fees prior to onboarding.',
      });
    }
  }

  // 2. SENSITIVE_DATA_REQUEST
  const sensRule = ruleMap.get('SENSITIVE_DATA_REQUEST');
  if (sensRule) {
    const matches = findMatchingKeywords(sensRule, combinedLower);
    if (matches.length > 0) {
      indicators.push({
        ruleCode: sensRule.rule_code,
        indicatorTitle: sensRule.rule_name,
        severity: sensRule.severity,
        pointsAwarded: sensRule.weight,
        evidenceMatched: `Matched sensitive terms: ${matches.join(', ')}`,
        explanation:
          'The posting references OTPs, PINs, passwords, or sensitive banking credentials. Never share authentication codes or banking secrets during recruitment.',
      });
    }
  }

  // 3. NO_INTERVIEW
  const noIntRule = ruleMap.get('NO_INTERVIEW');
  if (noIntRule) {
    const matches = findMatchingKeywords(noIntRule, combinedLower).filter(
      (kw) => kw !== 'no interview' || !combinedLower.includes('no interview fee')
    );
    if (matches.length > 0) {
      indicators.push({
        ruleCode: noIntRule.rule_code,
        indicatorTitle: noIntRule.rule_name,
        severity: noIntRule.severity,
        pointsAwarded: noIntRule.weight,
        evidenceMatched: `Matched phrases: ${matches.join(', ')}`,
        explanation:
          'Promises of direct joining or instant job offers without technical/HR screening are a common hallmark of recruitment scams.',
      });
    }
  }

  // 4. FREE_EMAIL_RECRUITER
  const freeMailRule = ruleMap.get('FREE_EMAIL_RECRUITER');
  if (freeMailRule && emailDomain) {
    const providers = parseKeywords(freeMailRule.keywords);
    if (providers.includes(emailDomain)) {
      indicators.push({
        ruleCode: freeMailRule.rule_code,
        indicatorTitle: freeMailRule.rule_name,
        severity: freeMailRule.severity,
        pointsAwarded: freeMailRule.weight,
        evidenceMatched: `Recruiter email domain: @${emailDomain}`,
        explanation:
          'Official recruitment communication from established companies generally uses a corporate domain rather than a free consumer webmail service.',
      });
    }
  }

  // 5. SUSPICIOUS_EMAIL_DOMAIN
  const suspDomainRule = ruleMap.get('SUSPICIOUS_EMAIL_DOMAIN');
  if (suspDomainRule && emailDomain) {
    const matches = findMatchingKeywords(suspDomainRule, emailDomain);
    if (matches.length > 0) {
      indicators.push({
        ruleCode: suspDomainRule.rule_code,
        indicatorTitle: suspDomainRule.rule_name,
        severity: suspDomainRule.severity,
        pointsAwarded: suspDomainRule.weight,
        evidenceMatched: `Suspicious domain pattern in @${emailDomain} (${matches.join(', ')})`,
        explanation:
          'The recruiter email domain uses a disposable provider, high-risk TLD, or lookalike HR/career prefix often associated with impersonation.',
      });
    }
  }

  // 6. SUSPICIOUS_APP_URL
  const urlRule = ruleMap.get('SUSPICIOUS_APP_URL');
  if (urlRule) {
    const evidence: string[] = [];
    const urlLower = (sub.applicationUrl ?? '').trim().toLowerCase();
    const channelLower = (sub.communicationChannel ?? '').trim().toLowerCase();

    if (urlLower) {
      if (IPV4_URL_PATTERN.test(urlLower)) {
        evidence.push('Raw IP-address URL used for application');
      }
      if (urlLower.startsWith('http://')) {
        evidence.push('Unencrypted HTTP application link');
      }
      const urlMatches = findMatchingKeywords(urlRule, urlLower);
      if (urlMatches.length > 0) {
        evidence.push(`Link matches risky patterns: ${urlMatches.join(', ')}`);
      }
    }
    if (channelLower.includes('whatsapp') || channelLower.includes('telegram')) {
      evidence.push(`Informal messaging channel specified: ${sub.communicationChannel}`);
    }
    const descMatches = findMatchingKeywords(urlRule, combinedLower);
    if (descMatches.length > 0 && evidence.length === 0) {
      evidence.push(`Risky link/form references in posting: ${descMatches.join(', ')}`);
    }

    if (evidence.length > 0) {
      indicators.push({
        ruleCode: urlRule.rule_code,
        indicatorTitle: urlRule.rule_name,
        severity: urlRule.severity,
        pointsAwarded: urlRule.weight,
        evidenceMatched: evidence.join('; '),
        explanation:
          'Applications routed through URL shorteners, unencrypted HTTP pages, raw IPs, free survey forms, or Telegram/WhatsApp-only channels carry elevated phishing and scam risks.',
      });
    }
  }

  // 7. UNREALISTIC_SALARY
  const salRule = ruleMap.get('UNREALISTIC_SALARY');
  if (salRule) {
    const evidence: string[] = [];
    const kwMatches = findMatchingKeywords(salRule, combinedLower);
    if (kwMatches.length > 0) {
      evidence.push(`Matched bait compensation terms: ${kwMatches.join(', ')}`);
    }
    const numericSalary = parseHighestNumber(sub.salaryOffered);
    const period = (sub.salaryPeriod ?? '').toUpperCase();
    const simpleRole =
      combinedLower.includes('data entry') ||
      combinedLower.includes('typing') ||
      combinedLower.includes('copy paste') ||
      combinedLower.includes('part time') ||
      combinedLower.includes('fresher');

    if (numericSalary !== null) {
      if (period === 'DAILY' && numericSalary >= 4000) {
        evidence.push(`Very high daily payout advertised: ${sub.salaryOffered} / day`);
      } else if (period === 'WEEKLY' && numericSalary >= 25000) {
        evidence.push(`Very high weekly payout advertised: ${sub.salaryOffered} / week`);
      } else if (simpleRole && period === 'MONTHLY' && numericSalary >= 120000) {
        evidence.push(`Disproportionately high monthly pay (${sub.salaryOffered}) for entry/simple-task role`);
      }
    }

    if (evidence.length > 0) {
      indicators.push({
        ruleCode: salRule.rule_code,
        indicatorTitle: salRule.rule_name,
        severity: salRule.severity,
        pointsAwarded: salRule.weight,
        evidenceMatched: evidence.join('; '),
        explanation:
          'Compensation appears disproportionately high compared to market standards or typical entry-level/simple-task requirements.',
      });
    }
  }

  // 8. URGENT_PRESSURE
  const urgRule = ruleMap.get('URGENT_PRESSURE');
  if (urgRule) {
    const matches = findMatchingKeywords(urgRule, combinedLower);
    if (matches.length > 0) {
      indicators.push({
        ruleCode: urgRule.rule_code,
        indicatorTitle: urgRule.rule_name,
        severity: urgRule.severity,
        pointsAwarded: urgRule.weight,
        evidenceMatched: `Urgency triggers: ${matches.join(', ')}`,
        explanation: 'High-pressure deadlines and artificial scarcity are used to discourage job seekers from verifying the employer.',
      });
    }
  }

  // 9. WFH_ADVANCE_PAYMENT
  const wfhRule = ruleMap.get('WFH_ADVANCE_PAYMENT');
  if (wfhRule) {
    const wfhMatches = findMatchingKeywords(wfhRule, combinedLower);
    if (wfhMatches.length > 0) {
      const channelLower = (sub.communicationChannel ?? '').toLowerCase();
      const hasPaymentOrChannelTrap =
        sub.registrationFeeRequested ||
        combinedLower.includes('deposit') ||
        combinedLower.includes('fee') ||
        combinedLower.includes('invest') ||
        combinedLower.includes('recharge') ||
        combinedLower.includes('prepaid task') ||
        channelLower.includes('telegram') ||
        channelLower.includes('whatsapp');

      if (hasPaymentOrChannelTrap) {
        indicators.push({
          ruleCode: wfhRule.rule_code,
          indicatorTitle: wfhRule.rule_name,
          severity: wfhRule.severity,
          pointsAwarded: wfhRule.weight,
          evidenceMatched: `Remote/task pattern (${wfhMatches.join(', ')}) paired with advance payment or informal messaging trap`,
          explanation:
            'Task-based, data-entry, or work-from-home offers paired with deposits, prepaid tasks, or Telegram/WhatsApp onboarding are high-risk scam patterns.',
        });
      }
    }
  }

  // 10. FAKE_COMPANY_IDENTITY
  const fakeCoRule = ruleMap.get('FAKE_COMPANY_IDENTITY');
  if (fakeCoRule) {
    const evidence: string[] = [];
    if (
      matchedCompany &&
      (matchedCompany.verification_status === 'CAUTION_ADVISED' ||
        matchedCompany.verification_status === 'FLAGGED_UNDER_REVIEW')
    ) {
      evidence.push(
        `Company '${matchedCompany.name}' has status ${matchedCompany.verification_status} (${matchedCompany.report_count} community report(s))`
      );
    }
    if (
      matchedRecruiter &&
      (matchedRecruiter.verification_status === 'CAUTION_ADVISED' ||
        matchedRecruiter.verification_status === 'SUSPICIOUS_UNDER_REVIEW')
    ) {
      evidence.push(`Recruiter contact '${matchedRecruiter.email}' is flagged as ${matchedRecruiter.verification_status}`);
    }
    const genericNames = findMatchingKeywords(fakeCoRule, combinedLower);
    if (genericNames.length > 0) {
      evidence.push(`Generic placeholder company phrasing: ${genericNames.join(', ')}`);
    }

    if (evidence.length > 0) {
      indicators.push({
        ruleCode: fakeCoRule.rule_code,
        indicatorTitle: fakeCoRule.rule_name,
        severity: fakeCoRule.severity,
        pointsAwarded: fakeCoRule.weight,
        evidenceMatched: evidence.join('; '),
        explanation:
          'Records indicate prior analyst caution flags, suspicious recruiter history, or generic non-verifiable corporate branding.',
      });
    }
  }

  // 11. POOR_JOB_DESCRIPTION
  const poorRule = ruleMap.get('POOR_JOB_DESCRIPTION');
  if (poorRule && sub.jobDescription) {
    const trimmed = sub.jobDescription.trim();
    const evidence: string[] = [];
    if (trimmed.length < 60) {
      evidence.push(`Very brief job description (${trimmed.length} characters) lacking role responsibilities`);
    }
    const letters = (trimmed.match(/[a-zA-Z]/g) ?? []).length;
    const upperLetters = (trimmed.match(/[A-Z]/g) ?? []).length;
    if (letters >= 20 && upperLetters / letters > 0.4) {
      evidence.push('Excessive uppercase formatting (>40% uppercase)');
    }
    const exclamations = (trimmed.match(/!/g) ?? []).length;
    if (exclamations >= 4) {
      evidence.push(`Excessive exclamation marks (${exclamations})`);
    }
    const spamTerms = findMatchingKeywords(poorRule, trimmed.toLowerCase());
    if (spamTerms.length > 0) {
      evidence.push(`Informal solicitation phrases: ${spamTerms.join(', ')}`);
    }

    if (evidence.length > 0) {
      indicators.push({
        ruleCode: poorRule.rule_code,
        indicatorTitle: poorRule.rule_name,
        severity: poorRule.severity,
        pointsAwarded: poorRule.weight,
        evidenceMatched: evidence.join('; '),
        explanation:
          'Professional job descriptions clearly outline qualifications, responsibilities, and screening stages without spam formatting.',
      });
    }
  }

  // 12. INCONSISTENT_DETAILS
  const incRule = ruleMap.get('INCONSISTENT_DETAILS');
  if (incRule) {
    const evidence: string[] = [];
    if (matchedCompany?.official_domain && emailDomain) {
      const official = matchedCompany.official_domain.toLowerCase();
      if (emailDomain !== official && !emailDomain.endsWith(`.${official}`)) {
        evidence.push(
          `Claims company '${matchedCompany.name}' (official domain: ${official}) but recruiter uses @${emailDomain}`
        );
      }
    }
    if (matchedCompany?.official_domain && appHost) {
      const official = matchedCompany.official_domain.toLowerCase();
      if (appHost !== official && !appHost.endsWith(`.${official}`) && !isKnownJobPortal(appHost)) {
        evidence.push(`Application URL host (${appHost}) does not match company's official domain (${official})`);
      }
    }
    if (emailDomain && appHost && !isCommonFreeMail(emailDomain) && !isKnownJobPortal(appHost)) {
      if (rootDomain(emailDomain) !== rootDomain(appHost)) {
        evidence.push(`Recruiter email domain (${emailDomain}) conflicts with application portal host (${appHost})`);
      }
    }

    if (evidence.length > 0) {
      indicators.push({
        ruleCode: incRule.rule_code,
        indicatorTitle: incRule.rule_name,
        severity: incRule.severity,
        pointsAwarded: incRule.weight,
        evidenceMatched: evidence.join('; '),
        explanation:
          'Cross-field inconsistencies between the claimed employer, recruiter email domain, and application URL may indicate brand impersonation.',
      });
    }
  }

  const rawScore = indicators.reduce((sum, ind) => sum + ind.pointsAwarded, 0);
  const riskScore = Math.min(100, Math.max(0, rawScore));
  const riskLevel: RiskLevel = riskScore >= 60 ? 'HIGH' : riskScore >= 30 ? 'MEDIUM' : 'LOW';
  const riskLabel =
    riskLevel === 'HIGH'
      ? 'High Risk / Potentially Fraudulent'
      : riskLevel === 'MEDIUM'
      ? 'Suspicious Posting (Medium Risk)'
      : 'Potentially Legitimate (Low Risk)';

  const missingInfoNotes: string[] = [];
  if (!sub.companyName?.trim()) {
    missingInfoNotes.push('Company name was not provided; corporate identity cross-checks could not be completed.');
  }
  if (!sub.recruiterEmail?.trim()) {
    missingInfoNotes.push('Recruiter email address was not provided; domain authenticity checks were skipped.');
  }
  if (!sub.applicationUrl?.trim()) {
    missingInfoNotes.push('Application URL was not provided; portal link inspection was skipped.');
  }
  if (!sub.salaryOffered?.trim()) {
    missingInfoNotes.push('Salary details were omitted; compensation anomaly checks were limited.');
  }
  if (!sub.jobLocation?.trim()) {
    missingInfoNotes.push('Job location was not specified.');
  }

  let summaryExplanation =
    riskLevel === 'HIGH'
      ? `Risk Score ${riskScore}/100 (HIGH RISK): Detected ${indicators.length} significant fraud indicator(s). Strong recruitment scam patterns are present; do not share money or sensitive documents.`
      : riskLevel === 'MEDIUM'
      ? `Risk Score ${riskScore}/100 (MEDIUM RISK): Detected ${indicators.length} suspicious indicator(s). Independent verification with the employer's official HR portal is strongly advised.`
      : `Risk Score ${riskScore}/100 (LOW RISK): Detected ${indicators.length} minor or zero scam indicator(s). Appears potentially legitimate based on supplied details, though standard caution still applies.`;

  if (missingInfoNotes.length > 0) {
    summaryExplanation += ` Note: ${missingInfoNotes.length} optional field(s) were not provided; missing information is reported separately and did not increase the fraud score.`;
  }

  const codes = new Set(indicators.map((i) => i.ruleCode));
  const recommendations: string[] = [];
  if (codes.has('FEE_REQUEST') || codes.has('WFH_ADVANCE_PAYMENT')) {
    recommendations.push('Do NOT transfer any registration fee, security deposit, training fee, or UPI/bank payment.');
  }
  if (codes.has('SENSITIVE_DATA_REQUEST')) {
    recommendations.push('Never share OTPs, bank PINs, CVVs, net-banking passwords, or KYC credentials with unverified recruiters.');
  }
  if (codes.has('FREE_EMAIL_RECRUITER') || codes.has('SUSPICIOUS_EMAIL_DOMAIN') || codes.has('INCONSISTENT_DETAILS')) {
    recommendations.push("Verify the recruiter independently using the company's official website career page or corporate directory.");
  }
  if (codes.has('SUSPICIOUS_APP_URL')) {
    recommendations.push('Avoid clicking shortened links, raw IP links, or completing sensitive forms via unverified WhatsApp/Telegram channels.');
  }
  if (riskLevel === 'HIGH') {
    recommendations.push('Disengage from further communication and consider submitting a community scam report with screenshots on this portal.');
  } else if (riskLevel === 'MEDIUM') {
    recommendations.push('Request an official corporate email invitation and a structured multi-round interview before sharing personal documents.');
  } else {
    recommendations.push("Confirm the job ID directly on the employer's official careers portal before attending interviews or sharing ID documents.");
  }

  return {
    riskScore,
    riskLevel,
    riskLabel,
    summaryExplanation,
    missingInfoNotes,
    recommendations,
    disclaimer: DISCLAIMER_TEXT,
    indicators,
  };
}
