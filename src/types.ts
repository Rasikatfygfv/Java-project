export type UserRole = 'ROLE_USER' | 'ROLE_ADMIN';
export type RiskLevel = 'LOW' | 'MEDIUM' | 'HIGH';
export type IndicatorSeverity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type CompanyStatus = 'UNVERIFIED' | 'VERIFIED' | 'FLAGGED_UNDER_REVIEW' | 'CAUTION_ADVISED';
export type RecruiterStatus = 'UNVERIFIED' | 'VERIFIED' | 'SUSPICIOUS_UNDER_REVIEW' | 'CAUTION_ADVISED';
export type ReportStatus = 'PENDING' | 'UNDER_REVIEW' | 'ACTION_TAKEN' | 'DISMISSED';

export interface UserProfile {
  id: number;
  fullName: string;
  email: string;
  phone: string | null;
  collegeOrOrg: string | null;
  role: UserRole;
  enabled: boolean;
  createdAt: string;
}

export interface IndicatorItem {
  ruleCode: string;
  indicatorTitle: string;
  severity: IndicatorSeverity;
  pointsAwarded: number;
  evidenceMatched: string | null;
  explanation: string;
}

export interface JobAnalysisResult {
  resultId: number;
  historyId: number | null;
  submissionId: number;
  jobTitle: string;
  companyName: string | null;
  recruiterName: string | null;
  recruiterEmail: string | null;
  contactNumber: string | null;
  jobDescription: string;
  salaryOffered: string | null;
  salaryCurrency: string | null;
  salaryPeriod: string | null;
  applicationUrl: string | null;
  jobLocation: string | null;
  communicationChannel: string | null;
  registrationFeeRequested: boolean;
  registrationFeeAmount: string | null;
  additionalDetails: string | null;
  riskScore: number;
  riskLevel: RiskLevel;
  riskLabel: string;
  summaryExplanation: string;
  missingInfoNotes: string[];
  recommendations: string[];
  disclaimer: string;
  indicators: IndicatorItem[];
  bookmarked: boolean;
  userNotes: string | null;
  analyzedAt: string;
}

export interface HistoryItem {
  historyId: number;
  resultId: number;
  jobTitle: string;
  companyName: string | null;
  recruiterEmail: string | null;
  riskScore: number;
  riskLevel: RiskLevel;
  indicatorCount: number;
  bookmarked: boolean;
  userNotes: string | null;
  analyzedAt: string;
}

export interface CompanyRecord {
  id: number;
  name: string;
  officialDomain: string | null;
  website: string | null;
  industry: string | null;
  headquarters: string | null;
  verificationStatus: CompanyStatus;
  reportCount: number;
  notes: string | null;
  updatedAt: string;
}

export interface RecruiterRecord {
  id: number;
  fullName: string;
  email: string | null;
  phone: string | null;
  companyId: number | null;
  companyName: string | null;
  reportedCount: number;
  verificationStatus: RecruiterStatus;
  notes: string | null;
  updatedAt: string;
}

export interface UserReportItem {
  id: number;
  userId: number;
  reporterName: string;
  reporterEmail: string;
  jobTitle: string;
  reportedCompanyName: string;
  reportedRecruiterName: string | null;
  reportedRecruiterEmail: string | null;
  jobSourceUrl: string | null;
  description: string;
  evidenceFileName: string | null;
  hasEvidenceFile: boolean;
  status: ReportStatus;
  adminRemarks: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface NotificationItem {
  id: number;
  global: boolean;
  title: string;
  message: string;
  type: 'INFO' | 'WARNING' | 'STATUS_UPDATE' | 'SAFETY_ALERT';
  read: boolean;
  createdAt: string;
}

export interface FeedbackItem {
  id: number;
  userName: string;
  userEmail: string;
  subject: string;
  category: string;
  rating: number;
  message: string;
  adminResponse: string | null;
  status: 'OPEN' | 'REVIEWED';
  createdAt: string;
}

export interface DetectionRuleItem {
  id: number;
  ruleCode: string;
  ruleName: string;
  category: string;
  description: string;
  weight: number;
  keywords: string;
  severity: IndicatorSeverity;
  enabled: boolean;
  updatedAt: string;
}

export interface UserDashboardData {
  totalAnalyses: number;
  lowRiskCount: number;
  mediumRiskCount: number;
  highRiskCount: number;
  bookmarkedCount: number;
  myReportsCount: number;
  unreadNotifications: number;
  topIndicators: Array<{ ruleCode: string; title: string; count: number }>;
  recentAnalyses: HistoryItem[];
}

export interface AdminAnalyticsData {
  totalUsers: number;
  totalAnalyses: number;
  totalReports: number;
  pendingReports: number;
  lowRiskCount: number;
  mediumRiskCount: number;
  highRiskCount: number;
  topWarningSigns: Array<{ ruleCode: string; title: string; count: number }>;
  monthlyActivity: Array<{ month: string; analyses: number; highRiskAnalyses: number }>;
}

export type PageRoute =
  | 'landing'
  | 'about'
  | 'login'
  | 'register'
  | 'companies'
  | 'dashboard'
  | 'analyze'
  | 'result'
  | 'history'
  | 'report'
  | 'profile'
  | 'admin-dashboard'
  | 'admin-users'
  | 'admin-reports'
  | 'admin-rules';
