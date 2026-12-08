import 'dotenv/config';
import express, { type NextFunction, type Request, type Response } from 'express';
import bcrypt from 'bcryptjs';
import crypto from 'crypto';
import fs from 'fs';
import multer from 'multer';
import path from 'path';
import { fileURLToPath } from 'url';
import { createServer as createViteServer } from 'vite';
import { db, initializeDatabase, uploadDir } from './server/db.ts';
import {
  evaluateJobSubmission,
  type CompanyRow,
  type DetectionRuleRow,
  type RecruiterRow,
  type RiskLevel,
} from './server/engine.ts';
import { buildAnalysisPdfBuffer } from './server/pdf.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = 3000;

initializeDatabase();

const app = express();
app.use(express.json({ limit: '2mb' }));

// Multer in-memory upload for strict magic-byte validation before writing to disk
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 },
});

interface AuthUser {
  id: number;
  fullName: string;
  email: string;
  phone: string | null;
  collegeOrOrg: string | null;
  role: 'ROLE_USER' | 'ROLE_ADMIN';
  enabled: boolean;
  createdAt: string;
}

interface AuthenticatedRequest extends Request {
  authUser?: AuthUser;
  authTokenHash?: string;
}

function hashToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

function getUserByToken(rawToken: string): { user: AuthUser; tokenHash: string } | null {
  const tokenHash = hashToken(rawToken);
  const row = db
    .prepare(
      `SELECT u.id, u.full_name, u.email, u.phone, u.college_or_org, r.name AS role_name,
              u.enabled, u.created_at, s.expires_at
       FROM auth_sessions s
       JOIN users u ON u.id = s.user_id
       JOIN roles r ON r.id = u.role_id
       WHERE s.token_hash = ?`
    )
    .get(tokenHash) as
    | {
        id: number;
        full_name: string;
        email: string;
        phone: string | null;
        college_or_org: string | null;
        role_name: 'ROLE_USER' | 'ROLE_ADMIN';
        enabled: number;
        created_at: string;
        expires_at: string;
      }
    | undefined;

  if (!row) return null;
  if (new Date(row.expires_at).getTime() <= Date.now()) {
    db.prepare(`DELETE FROM auth_sessions WHERE token_hash = ?`).run(tokenHash);
    return null;
  }
  if (row.enabled !== 1) return null;

  return {
    tokenHash,
    user: {
      id: row.id,
      fullName: row.full_name,
      email: row.email,
      phone: row.phone,
      collegeOrOrg: row.college_or_org,
      role: row.role_name,
      enabled: row.enabled === 1,
      createdAt: row.created_at,
    },
  };
}

function extractBearer(req: Request): string | null {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return null;
  const token = header.slice(7).trim();
  return token || null;
}

function attachAuth(req: AuthenticatedRequest, _res: Response, next: NextFunction): void {
  const token = extractBearer(req);
  if (token) {
    const resolved = getUserByToken(token);
    if (resolved) {
      req.authUser = resolved.user;
      req.authTokenHash = resolved.tokenHash;
    }
  }
  next();
}

function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  if (!req.authUser) {
    res.status(401).json({ success: false, message: 'Authentication required. Please sign in.' });
    return;
  }
  next();
}

function requireAdmin(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  if (!req.authUser) {
    res.status(401).json({ success: false, message: 'Authentication required.' });
    return;
  }
  if (req.authUser.role !== 'ROLE_ADMIN') {
    res.status(403).json({ success: false, message: 'Administrator privileges required.' });
    return;
  }
  next();
}

app.use(attachAuth);

function createSessionForUser(userId: number): string {
  const rawToken = crypto.randomBytes(32).toString('hex');
  const tokenHash = hashToken(rawToken);
  const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();
  db.prepare(`INSERT INTO auth_sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)`).run(
    tokenHash,
    userId,
    expiresAt
  );
  return rawToken;
}

function trimToNull(val: unknown): string | null {
  if (typeof val !== 'string') return null;
  const t = val.trim();
  return t.length > 0 ? t : null;
}

function isValidEmail(email: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function verifyEvidenceMagicBytes(buffer: Buffer, ext: string): boolean {
  if (buffer.length < 4) return false;
  if (ext === '.png') {
    return buffer[0] === 0x89 && buffer[1] === 0x50 && buffer[2] === 0x4e && buffer[3] === 0x47;
  }
  if (ext === '.jpg' || ext === '.jpeg') {
    return buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff;
  }
  if (ext === '.pdf') {
    return buffer[0] === 0x25 && buffer[1] === 0x50 && buffer[2] === 0x44 && buffer[3] === 0x46;
  }
  return false;
}

// ======================= AUTH ROUTES =======================

app.get('/api/auth/admin-status', (_req, res) => {
  const row = db
    .prepare(
      `SELECT COUNT(*) AS cnt FROM users u JOIN roles r ON r.id = u.role_id WHERE r.name = 'ROLE_ADMIN'`
    )
    .get() as { cnt: number };
  const passcodeConfigured = Boolean(process.env.ADMIN_PASSCODE && process.env.ADMIN_PASSCODE.trim().length > 0);
  res.json({ adminExists: row.cnt > 0, passcodeConfigured });
});

app.post('/api/auth/claim-admin', async (req: Request, res: Response) => {
  const { fullName, email, password, passcode } = req.body ?? {};
  const fieldErrors: Record<string, string> = {};

  if (typeof fullName !== 'string' || fullName.trim().length < 2) {
    fieldErrors.fullName = 'Full name must be at least 2 characters.';
  }
  if (typeof email !== 'string' || !isValidEmail(email.trim())) {
    fieldErrors.email = 'Please enter a valid administrator email address.';
  }
  if (typeof password !== 'string' || password.length < 8 || password.length > 72) {
    fieldErrors.password = 'Password must be between 8 and 72 characters.';
  }

  const configuredPasscode = process.env.ADMIN_PASSCODE?.trim() ?? '';
  if (configuredPasscode.length > 0) {
    const provided = typeof passcode === 'string' ? passcode.trim() : '';
    const a = Buffer.from(configuredPasscode);
    const b = Buffer.from(provided);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      res.status(403).json({ success: false, message: 'Invalid administrator setup passcode.' });
      return;
    }
  }

  if (Object.keys(fieldErrors).length > 0) {
    res.status(400).json({ success: false, message: 'Validation failed.', fieldErrors });
    return;
  }

  const normalizedEmail = email.trim().toLowerCase();
  const passwordHash = await bcrypt.hash(password, 12);

  try {
    const createdUser = db.transaction(() => {
      const existingAdmin = db
        .prepare(`SELECT COUNT(*) AS cnt FROM users u JOIN roles r ON r.id = u.role_id WHERE r.name = 'ROLE_ADMIN'`)
        .get() as { cnt: number };
      if (existingAdmin.cnt > 0) {
        throw new Error('ADMIN_EXISTS');
      }
      const existingEmail = db.prepare(`SELECT id FROM users WHERE email = ?`).get(normalizedEmail);
      if (existingEmail) {
        throw new Error('EMAIL_EXISTS');
      }
      const adminRole = db.prepare(`SELECT id FROM roles WHERE name = 'ROLE_ADMIN'`).get() as { id: number };
      const info = db
        .prepare(
          `INSERT INTO users (full_name, email, password_hash, college_or_org, role_id, enabled)
           VALUES (?, ?, ?, ?, ?, 1)`
        )
        .run(fullName.trim(), normalizedEmail, passwordHash, 'JobShield Security Operations', adminRole.id);
      return Number(info.lastInsertRowid);
    })();

    const token = createSessionForUser(createdUser);
    const resolved = getUserByToken(token);
    res.status(201).json({
      success: true,
      message: 'Administrator account claimed and initialized.',
      token,
      user: resolved?.user,
    });
  } catch (err) {
    if (err instanceof Error && err.message === 'ADMIN_EXISTS') {
      res.status(409).json({ success: false, message: 'An administrator account has already been claimed.' });
      return;
    }
    if (err instanceof Error && err.message === 'EMAIL_EXISTS') {
      res.status(400).json({ success: false, message: 'This email is already registered.' });
      return;
    }
    res.status(500).json({ success: false, message: 'Could not initialize administrator account.' });
  }
});

app.post('/api/auth/register', async (req: Request, res: Response) => {
  const { fullName, email, password, phone, collegeOrOrg } = req.body ?? {};
  const fieldErrors: Record<string, string> = {};

  if (typeof fullName !== 'string' || fullName.trim().length < 2 || fullName.trim().length > 120) {
    fieldErrors.fullName = 'Full name must be between 2 and 120 characters.';
  }
  if (typeof email !== 'string' || !isValidEmail(email.trim()) || email.trim().length > 160) {
    fieldErrors.email = 'Please provide a valid email address.';
  }
  if (typeof password !== 'string' || password.length < 8 || password.length > 72) {
    fieldErrors.password = 'Password must be between 8 and 72 characters.';
  }
  if (Object.keys(fieldErrors).length > 0) {
    res.status(400).json({ success: false, message: 'Validation failed. Please check the form fields.', fieldErrors });
    return;
  }

  const normalizedEmail = email.trim().toLowerCase();
  const existing = db.prepare(`SELECT id FROM users WHERE email = ?`).get(normalizedEmail);
  if (existing) {
    res.status(400).json({ success: false, message: 'An account with this email address already exists.' });
    return;
  }

  const passwordHash = await bcrypt.hash(password, 12);
  const userRole = db.prepare(`SELECT id FROM roles WHERE name = 'ROLE_USER'`).get() as { id: number };

  const userId = db.transaction(() => {
    const info = db
      .prepare(
        `INSERT INTO users (full_name, email, password_hash, phone, college_or_org, role_id, enabled)
         VALUES (?, ?, ?, ?, ?, ?, 1)`
      )
      .run(fullName.trim(), normalizedEmail, passwordHash, trimToNull(phone), trimToNull(collegeOrOrg), userRole.id);
    const id = Number(info.lastInsertRowid);
    db.prepare(
      `INSERT INTO notifications (user_id, is_global, title, message, type, is_read)
       VALUES (?, 0, ?, ?, 'INFO', 0)`
    ).run(
      id,
      'Welcome to JobShield Scam Detection Portal',
      'Your account is active. You can now analyze suspicious job postings, download PDF reports, and report fraudulent recruiters.'
    );
    return id;
  })();

  const userRow = db
    .prepare(
      `SELECT u.id, u.full_name, u.email, u.phone, u.college_or_org, r.name AS role_name, u.enabled, u.created_at
       FROM users u JOIN roles r ON r.id = u.role_id WHERE u.id = ?`
    )
    .get(userId) as {
    id: number;
    full_name: string;
    email: string;
    phone: string | null;
    college_or_org: string | null;
    role_name: 'ROLE_USER' | 'ROLE_ADMIN';
    enabled: number;
    created_at: string;
  };

  res.status(201).json({
    success: true,
    message: 'Registration successful. You can now sign in.',
    user: {
      id: userRow.id,
      fullName: userRow.full_name,
      email: userRow.email,
      phone: userRow.phone,
      collegeOrOrg: userRow.college_or_org,
      role: userRow.role_name,
      enabled: userRow.enabled === 1,
      createdAt: userRow.created_at,
    },
  });
});

app.post('/api/auth/login', async (req: Request, res: Response) => {
  const { email, password } = req.body ?? {};
  if (typeof email !== 'string' || typeof password !== 'string' || !email.trim() || !password) {
    res.status(400).json({ success: false, message: 'Email and password are required.' });
    return;
  }

  const normalizedEmail = email.trim().toLowerCase();
  const userRow = db
    .prepare(
      `SELECT u.id, u.full_name, u.email, u.password_hash, u.phone, u.college_or_org,
              r.name AS role_name, u.enabled, u.created_at
       FROM users u JOIN roles r ON r.id = u.role_id WHERE u.email = ?`
    )
    .get(normalizedEmail) as
    | {
        id: number;
        full_name: string;
        email: string;
        password_hash: string;
        phone: string | null;
        college_or_org: string | null;
        role_name: 'ROLE_USER' | 'ROLE_ADMIN';
        enabled: number;
        created_at: string;
      }
    | undefined;

  if (!userRow) {
    res.status(401).json({ success: false, message: 'Invalid email or password.' });
    return;
  }

  let valid = await bcrypt.compare(password, userRow.password_hash);
  // Configured ADMIN_PASSCODE overrides claimed admin password if set in environment
  const envPasscode = process.env.ADMIN_PASSCODE?.trim();
  if (!valid && userRow.role_name === 'ROLE_ADMIN' && envPasscode && envPasscode.length > 0) {
    const a = Buffer.from(envPasscode);
    const b = Buffer.from(password);
    if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
      valid = true;
    }
  }

  if (!valid) {
    res.status(401).json({ success: false, message: 'Invalid email or password.' });
    return;
  }

  if (userRow.enabled !== 1) {
    res.status(403).json({ success: false, message: 'Your account has been disabled. Contact an administrator.' });
    return;
  }

  const token = createSessionForUser(userRow.id);
  res.json({
    success: true,
    message: 'Login successful.',
    token,
    user: {
      id: userRow.id,
      fullName: userRow.full_name,
      email: userRow.email,
      phone: userRow.phone,
      collegeOrOrg: userRow.college_or_org,
      role: userRow.role_name,
      enabled: true,
      createdAt: userRow.created_at,
    },
  });
});

app.post('/api/auth/logout', (req: AuthenticatedRequest, res: Response) => {
  if (req.authTokenHash) {
    db.prepare(`DELETE FROM auth_sessions WHERE token_hash = ?`).run(req.authTokenHash);
  }
  res.json({ success: true, message: 'Logged out successfully.' });
});

app.get('/api/auth/me', (req: AuthenticatedRequest, res: Response) => {
  if (!req.authUser) {
    res.json({ authenticated: false, user: null });
    return;
  }
  res.json({ authenticated: true, user: req.authUser });
});

// ======================= PROFILE ROUTES =======================

app.get('/api/profile', requireAuth, (req: AuthenticatedRequest, res: Response) => {
  res.json(req.authUser);
});

app.put('/api/profile', requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const { fullName, phone, collegeOrOrg } = req.body ?? {};
  if (typeof fullName !== 'string' || fullName.trim().length < 2 || fullName.trim().length > 120) {
    res.status(400).json({ success: false, message: 'Full name must be between 2 and 120 characters.' });
    return;
  }
  db.prepare(
    `UPDATE users SET full_name = ?, phone = ?, college_or_org = ?, updated_at = datetime('now') WHERE id = ?`
  ).run(fullName.trim(), trimToNull(phone), trimToNull(collegeOrOrg), req.authUser!.id);

  const updated = getUserByToken(extractBearer(req)!)?.user;
  res.json(updated);
});

app.put('/api/profile/password', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const { currentPassword, newPassword } = req.body ?? {};
  if (typeof currentPassword !== 'string' || typeof newPassword !== 'string' || newPassword.length < 8) {
    res.status(400).json({ success: false, message: 'Current password and new password (min 8 chars) are required.' });
    return;
  }
  const row = db.prepare(`SELECT password_hash FROM users WHERE id = ?`).get(req.authUser!.id) as {
    password_hash: string;
  };
  const ok = await bcrypt.compare(currentPassword, row.password_hash);
  if (!ok) {
    res.status(400).json({ success: false, message: 'Current password is incorrect.' });
    return;
  }
  const newHash = await bcrypt.hash(newPassword, 12);
  db.prepare(`UPDATE users SET password_hash = ?, updated_at = datetime('now') WHERE id = ?`).run(
    newHash,
    req.authUser!.id
  );
  res.json({ success: true, message: 'Password updated successfully.' });
});

// ======================= PUBLIC STATS & DIRECTORY =======================

app.get('/api/public/stats', (_req, res) => {
  const totalAnalyses = (db.prepare(`SELECT COUNT(*) AS c FROM detection_results`).get() as { c: number }).c;
  const trackedCompanies = (db.prepare(`SELECT COUNT(*) AS c FROM companies`).get() as { c: number }).c;
  const activeDetectionRules = (
    db.prepare(`SELECT COUNT(*) AS c FROM detection_rules WHERE enabled = 1`).get() as { c: number }
  ).c;
  const communityReports = (db.prepare(`SELECT COUNT(*) AS c FROM user_reports`).get() as { c: number }).c;
  res.json({ totalAnalyses, trackedCompanies, activeDetectionRules, communityReports });
});

app.get(['/api/companies', '/api/companies/search'], (req, res) => {
  const q = typeof req.query.q === 'string' ? req.query.q.trim() : '';
  const rows = q
    ? db
        .prepare(
          `SELECT * FROM companies
           WHERE LOWER(name) LIKE LOWER(?) OR LOWER(COALESCE(official_domain, '')) LIKE LOWER(?)
              OR LOWER(COALESCE(industry, '')) LIKE LOWER(?)
           ORDER BY report_count DESC, name ASC`
        )
        .all(`%${q}%`, `%${q}%`, `%${q}%`)
    : db.prepare(`SELECT * FROM companies ORDER BY report_count DESC, name ASC`).all();

  res.json(
    (rows as Array<Record<string, unknown>>).map((c) => ({
      id: c.id,
      name: c.name,
      officialDomain: c.official_domain,
      website: c.website,
      industry: c.industry,
      headquarters: c.headquarters,
      verificationStatus: c.verification_status,
      reportCount: c.report_count,
      notes: c.notes,
      updatedAt: c.updated_at,
    }))
  );
});

app.get('/api/recruiters/search', (req, res) => {
  const q = typeof req.query.q === 'string' ? req.query.q.trim() : '';
  const rows = q
    ? db
        .prepare(
          `SELECT r.*, c.name AS company_name
           FROM recruiters r LEFT JOIN companies c ON c.id = r.company_id
           WHERE LOWER(r.full_name) LIKE LOWER(?) OR LOWER(COALESCE(r.email, '')) LIKE LOWER(?)
              OR LOWER(COALESCE(c.name, '')) LIKE LOWER(?)
           ORDER BY r.reported_count DESC`
        )
        .all(`%${q}%`, `%${q}%`, `%${q}%`)
    : db
        .prepare(
          `SELECT r.*, c.name AS company_name
           FROM recruiters r LEFT JOIN companies c ON c.id = r.company_id
           ORDER BY r.reported_count DESC, r.updated_at DESC`
        )
        .all();

  res.json(
    (rows as Array<Record<string, unknown>>).map((r) => ({
      id: r.id,
      fullName: r.full_name,
      email: r.email,
      phone: r.phone,
      companyId: r.company_id,
      companyName: r.company_name,
      reportedCount: r.reported_count,
      verificationStatus: r.verification_status,
      notes: r.notes,
      updatedAt: r.updated_at,
    }))
  );
});

// ======================= JOB ANALYSIS & RESULTS =======================

function fetchFullAnalysisResponse(resultId: number) {
  const row = db
    .prepare(
      `SELECT dr.*, js.user_id AS owner_id, js.job_title, js.company_name, js.recruiter_name,
              js.recruiter_email, js.contact_number, js.job_description, js.salary_offered,
              js.salary_currency, js.salary_period, js.application_url, js.job_location,
              js.communication_channel, js.registration_fee_requested, js.registration_fee_amount,
              js.additional_details, ah.id AS history_id, ah.bookmarked, ah.user_notes, ah.deleted_by_user
       FROM detection_results dr
       JOIN job_submissions js ON js.id = dr.job_submission_id
       LEFT JOIN analysis_history ah ON ah.detection_result_id = dr.id
       WHERE dr.id = ?`
    )
    .get(resultId) as Record<string, unknown> | undefined;

  if (!row) return null;

  const indicators = db
    .prepare(`SELECT * FROM detection_indicators WHERE detection_result_id = ? ORDER BY points_awarded DESC`)
    .all(resultId) as Array<Record<string, unknown>>;

  const level = row.risk_level as RiskLevel;
  const riskLabel =
    level === 'HIGH'
      ? 'High Risk / Potentially Fraudulent'
      : level === 'MEDIUM'
      ? 'Suspicious Posting (Medium Risk)'
      : 'Potentially Legitimate (Low Risk)';

  const splitLines = (v: unknown) =>
    typeof v === 'string' && v.trim()
      ? v
          .split(/\r?\n/)
          .map((s) => s.trim())
          .filter(Boolean)
      : [];

  return {
    ownerId: Number(row.owner_id),
    resultId: Number(row.id),
    historyId: row.deleted_by_user === 0 && row.history_id ? Number(row.history_id) : null,
    submissionId: Number(row.job_submission_id),
    jobTitle: String(row.job_title),
    companyName: (row.company_name as string | null) ?? null,
    recruiterName: (row.recruiter_name as string | null) ?? null,
    recruiterEmail: (row.recruiter_email as string | null) ?? null,
    contactNumber: (row.contact_number as string | null) ?? null,
    jobDescription: String(row.job_description),
    salaryOffered: (row.salary_offered as string | null) ?? null,
    salaryCurrency: (row.salary_currency as string | null) ?? null,
    salaryPeriod: (row.salary_period as string | null) ?? null,
    applicationUrl: (row.application_url as string | null) ?? null,
    jobLocation: (row.job_location as string | null) ?? null,
    communicationChannel: (row.communication_channel as string | null) ?? null,
    registrationFeeRequested: row.registration_fee_requested === 1,
    registrationFeeAmount: (row.registration_fee_amount as string | null) ?? null,
    additionalDetails: (row.additional_details as string | null) ?? null,
    riskScore: Number(row.risk_score),
    riskLevel: level,
    riskLabel,
    summaryExplanation: String(row.summary_explanation),
    missingInfoNotes: splitLines(row.missing_info_notes),
    recommendations: splitLines(row.recommendations),
    disclaimer: String(row.disclaimer),
    indicators: indicators.map((i) => ({
      ruleCode: String(i.rule_code),
      indicatorTitle: String(i.indicator_title),
      severity: i.severity as 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL',
      pointsAwarded: Number(i.points_awarded),
      evidenceMatched: (i.evidence_matched as string | null) ?? null,
      explanation: String(i.explanation),
    })),
    bookmarked: row.bookmarked === 1,
    userNotes: (row.user_notes as string | null) ?? null,
    analyzedAt: String(row.analyzed_at),
  };
}

app.post('/api/jobs/analyze', requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const b = req.body ?? {};
  const fieldErrors: Record<string, string> = {};
  if (typeof b.jobTitle !== 'string' || b.jobTitle.trim().length < 2 || b.jobTitle.trim().length > 180) {
    fieldErrors.jobTitle = 'Job title must be between 2 and 180 characters.';
  }
  if (typeof b.jobDescription !== 'string' || b.jobDescription.trim().length < 15) {
    fieldErrors.jobDescription = 'Job description must be at least 15 characters.';
  }
  if (b.recruiterEmail && typeof b.recruiterEmail === 'string' && b.recruiterEmail.trim() && !isValidEmail(b.recruiterEmail.trim())) {
    fieldErrors.recruiterEmail = 'Recruiter email must be a valid email address if provided.';
  }
  if (Object.keys(fieldErrors).length > 0) {
    res.status(400).json({ success: false, message: 'Validation failed. Please review the highlighted fields.', fieldErrors });
    return;
  }

  const companyName = trimToNull(b.companyName);
  const recruiterEmail = trimToNull(b.recruiterEmail);

  const matchedCompany = companyName
    ? ((db.prepare(`SELECT * FROM companies WHERE normalized_name = ?`).get(companyName.toLowerCase()) as CompanyRow | undefined) ?? null)
    : null;
  const matchedRecruiter = recruiterEmail
    ? ((db.prepare(`SELECT * FROM recruiters WHERE LOWER(email) = LOWER(?)`).get(recruiterEmail) as RecruiterRow | undefined) ?? null)
    : null;
  const rules = db.prepare(`SELECT * FROM detection_rules`).all() as DetectionRuleRow[];

  const evaluation = evaluateJobSubmission(
    {
      jobTitle: b.jobTitle.trim(),
      companyName,
      recruiterName: trimToNull(b.recruiterName),
      recruiterEmail,
      contactNumber: trimToNull(b.contactNumber),
      jobDescription: b.jobDescription.trim(),
      salaryOffered: trimToNull(b.salaryOffered),
      salaryCurrency: trimToNull(b.salaryCurrency),
      salaryPeriod: trimToNull(b.salaryPeriod),
      applicationUrl: trimToNull(b.applicationUrl),
      jobLocation: trimToNull(b.jobLocation),
      communicationChannel: trimToNull(b.communicationChannel),
      registrationFeeRequested: Boolean(b.registrationFeeRequested),
      registrationFeeAmount: trimToNull(b.registrationFeeAmount),
      additionalDetails: trimToNull(b.additionalDetails),
    },
    rules,
    matchedCompany,
    matchedRecruiter
  );

  const resultId = db.transaction(() => {
    const subInfo = db
      .prepare(
        `INSERT INTO job_submissions (
          user_id, job_title, company_name, recruiter_name, recruiter_email, contact_number,
          job_description, salary_offered, salary_currency, salary_period, application_url,
          job_location, communication_channel, registration_fee_requested, registration_fee_amount,
          additional_details
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        req.authUser!.id,
        b.jobTitle.trim(),
        companyName,
        trimToNull(b.recruiterName),
        recruiterEmail,
        trimToNull(b.contactNumber),
        b.jobDescription.trim(),
        trimToNull(b.salaryOffered),
        trimToNull(b.salaryCurrency),
        trimToNull(b.salaryPeriod),
        trimToNull(b.applicationUrl),
        trimToNull(b.jobLocation),
        trimToNull(b.communicationChannel),
        b.registrationFeeRequested ? 1 : 0,
        trimToNull(b.registrationFeeAmount),
        trimToNull(b.additionalDetails)
      );
    const submissionId = Number(subInfo.lastInsertRowid);

    const resInfo = db
      .prepare(
        `INSERT INTO detection_results (
          job_submission_id, risk_score, risk_level, summary_explanation,
          missing_info_notes, recommendations, disclaimer
        ) VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        submissionId,
        evaluation.riskScore,
        evaluation.riskLevel,
        evaluation.summaryExplanation,
        evaluation.missingInfoNotes.join('\n'),
        evaluation.recommendations.join('\n'),
        evaluation.disclaimer
      );
    const newResultId = Number(resInfo.lastInsertRowid);

    const insertInd = db.prepare(
      `INSERT INTO detection_indicators (
        detection_result_id, rule_code, indicator_title, severity, points_awarded, evidence_matched, explanation
      ) VALUES (?, ?, ?, ?, ?, ?, ?)`
    );
    for (const ind of evaluation.indicators) {
      insertInd.run(
        newResultId,
        ind.ruleCode,
        ind.indicatorTitle,
        ind.severity,
        ind.pointsAwarded,
        ind.evidenceMatched.slice(0, 490),
        ind.explanation
      );
    }

    db.prepare(`INSERT INTO analysis_history (user_id, detection_result_id) VALUES (?, ?)`).run(
      req.authUser!.id,
      newResultId
    );
    return newResultId;
  })();

  const full = fetchFullAnalysisResponse(resultId);
  res.status(201).json(full);
});

app.get('/api/jobs/results/:resultId', requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const resultId = Number(req.params.resultId);
  const full = fetchFullAnalysisResponse(resultId);
  if (!full) {
    res.status(404).json({ success: false, message: 'Analysis result not found.' });
    return;
  }
  if (req.authUser!.role !== 'ROLE_ADMIN' && full.ownerId !== req.authUser!.id) {
    res.status(403).json({ success: false, message: 'You do not have permission to view this analysis report.' });
    return;
  }
  res.json(full);
});

app.get('/api/jobs/results/:resultId/pdf', requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const resultId = Number(req.params.resultId);
  const full = fetchFullAnalysisResponse(resultId);
  if (!full) {
    res.status(404).json({ success: false, message: 'Analysis result not found.' });
    return;
  }
  if (req.authUser!.role !== 'ROLE_ADMIN' && full.ownerId !== req.authUser!.id) {
    res.status(403).json({ success: false, message: 'You do not have permission to export this report.' });
    return;
  }
  const pdfBuffer = buildAnalysisPdfBuffer(full);
  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Disposition', `attachment; filename="JobShield-Risk-Report-${resultId}.pdf"`);
  res.send(pdfBuffer);
});

// ======================= HISTORY & USER DASHBOARD =======================

app.get('/api/history', requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const q = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
  const riskLevel = typeof req.query.riskLevel === 'string' ? req.query.riskLevel.trim() : '';
  const bookmarkedOnly = req.query.bookmarkedOnly === 'true';

  const rows = db
    .prepare(
      `SELECT ah.id AS history_id, dr.id AS result_id, js.job_title, js.company_name,
              js.recruiter_email, dr.risk_score, dr.risk_level, ah.bookmarked,
              ah.user_notes, dr.analyzed_at,
              (SELECT COUNT(*) FROM detection_indicators di WHERE di.detection_result_id = dr.id) AS indicator_count
       FROM analysis_history ah
       JOIN detection_results dr ON dr.id = ah.detection_result_id
       JOIN job_submissions js ON js.id = dr.job_submission_id
       WHERE ah.user_id = ? AND ah.deleted_by_user = 0
       ORDER BY ah.created_at DESC`
    )
    .all(req.authUser!.id) as Array<Record<string, unknown>>;

  const filtered = rows
    .filter((r) => !riskLevel || r.risk_level === riskLevel)
    .filter((r) => !bookmarkedOnly || r.bookmarked === 1)
    .filter((r) => {
      if (!q) return true;
      return [r.job_title, r.company_name, r.recruiter_email, r.user_notes].some(
        (v) => typeof v === 'string' && v.toLowerCase().includes(q)
      );
    })
    .map((r) => ({
      historyId: Number(r.history_id),
      resultId: Number(r.result_id),
      jobTitle: String(r.job_title),
      companyName: (r.company_name as string | null) ?? null,
      recruiterEmail: (r.recruiter_email as string | null) ?? null,
      riskScore: Number(r.risk_score),
      riskLevel: String(r.risk_level),
      indicatorCount: Number(r.indicator_count),
      bookmarked: r.bookmarked === 1,
      userNotes: (r.user_notes as string | null) ?? null,
      analyzedAt: String(r.analyzed_at),
    }));

  res.json(filtered);
});

app.patch('/api/history/:historyId/bookmark', requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const historyId = Number(req.params.historyId);
  const existing = db
    .prepare(`SELECT id, user_id, bookmarked FROM analysis_history WHERE id = ? AND deleted_by_user = 0`)
    .get(historyId) as { id: number; user_id: number; bookmarked: number } | undefined;
  if (!existing) {
    res.status(404).json({ success: false, message: 'History entry not found.' });
    return;
  }
  if (existing.user_id !== req.authUser!.id) {
    res.status(403).json({ success: false, message: 'Forbidden.' });
    return;
  }
  const nextBm = existing.bookmarked === 1 ? 0 : 1;
  db.prepare(`UPDATE analysis_history SET bookmarked = ? WHERE id = ?`).run(nextBm, historyId);
  res.json({ historyId, bookmarked: nextBm === 1 });
});

app.patch('/api/history/:historyId/notes', requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const historyId = Number(req.params.historyId);
  const existing = db
    .prepare(`SELECT id, user_id FROM analysis_history WHERE id = ? AND deleted_by_user = 0`)
    .get(historyId) as { id: number; user_id: number } | undefined;
  if (!existing) {
    res.status(404).json({ success: false, message: 'History entry not found.' });
    return;
  }
  if (existing.user_id !== req.authUser!.id) {
    res.status(403).json({ success: false, message: 'Forbidden.' });
    return;
  }
  const notes = trimToNull(req.body?.userNotes);
  if (notes && notes.length > 500) {
    res.status(400).json({ success: false, message: 'Notes cannot exceed 500 characters.' });
    return;
  }
  db.prepare(`UPDATE analysis_history SET user_notes = ? WHERE id = ?`).run(notes, historyId);
  res.json({ historyId, userNotes: notes });
});

app.delete('/api/history/:historyId', requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const historyId = Number(req.params.historyId);
  const existing = db
    .prepare(`SELECT id, user_id FROM analysis_history WHERE id = ? AND deleted_by_user = 0`)
    .get(historyId) as { id: number; user_id: number } | undefined;
  if (!existing) {
    res.status(404).json({ success: false, message: 'History entry not found.' });
    return;
  }
  if (existing.user_id !== req.authUser!.id) {
    res.status(403).json({ success: false, message: 'Forbidden.' });
    return;
  }
  db.prepare(`UPDATE analysis_history SET deleted_by_user = 1 WHERE id = ?`).run(historyId);
  res.json({ success: true, message: 'Analysis removed from your personal history.' });
});

app.get('/api/dashboard/user', requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const uid = req.authUser!.id;
  const counts = db
    .prepare(
      `SELECT COUNT(*) AS total,
              SUM(CASE WHEN dr.risk_level = 'LOW' THEN 1 ELSE 0 END) AS low_cnt,
              SUM(CASE WHEN dr.risk_level = 'MEDIUM' THEN 1 ELSE 0 END) AS med_cnt,
              SUM(CASE WHEN dr.risk_level = 'HIGH' THEN 1 ELSE 0 END) AS high_cnt,
              SUM(CASE WHEN ah.bookmarked = 1 THEN 1 ELSE 0 END) AS bm_cnt
       FROM analysis_history ah
       JOIN detection_results dr ON dr.id = ah.detection_result_id
       WHERE ah.user_id = ? AND ah.deleted_by_user = 0`
    )
    .get(uid) as Record<string, number | null>;

  const myReportsCount = (
    db.prepare(`SELECT COUNT(*) AS c FROM user_reports WHERE user_id = ?`).get(uid) as { c: number }
  ).c;

  const unreadNotifications = (
    db
      .prepare(`SELECT COUNT(*) AS c FROM notifications WHERE (user_id = ? OR is_global = 1) AND is_read = 0`)
      .get(uid) as { c: number }
  ).c;

  const topIndicators = (
    db
      .prepare(
        `SELECT di.rule_code, di.indicator_title, COUNT(di.id) AS cnt
         FROM detection_indicators di
         JOIN detection_results dr ON dr.id = di.detection_result_id
         JOIN job_submissions js ON js.id = dr.job_submission_id
         WHERE js.user_id = ?
         GROUP BY di.rule_code, di.indicator_title
         ORDER BY cnt DESC LIMIT 6`
      )
      .all(uid) as Array<{ rule_code: string; indicator_title: string; cnt: number }>
  ).map((r) => ({ ruleCode: r.rule_code, title: r.indicator_title, count: r.cnt }));

  const recentAnalyses = (
    db
      .prepare(
        `SELECT ah.id AS history_id, dr.id AS result_id, js.job_title, js.company_name,
                js.recruiter_email, dr.risk_score, dr.risk_level, ah.bookmarked,
                ah.user_notes, dr.analyzed_at,
                (SELECT COUNT(*) FROM detection_indicators di WHERE di.detection_result_id = dr.id) AS indicator_count
         FROM analysis_history ah
         JOIN detection_results dr ON dr.id = ah.detection_result_id
         JOIN job_submissions js ON js.id = dr.job_submission_id
         WHERE ah.user_id = ? AND ah.deleted_by_user = 0
         ORDER BY ah.created_at DESC LIMIT 6`
      )
      .all(uid) as Array<Record<string, unknown>>
  ).map((r) => ({
    historyId: Number(r.history_id),
    resultId: Number(r.result_id),
    jobTitle: String(r.job_title),
    companyName: (r.company_name as string | null) ?? null,
    recruiterEmail: (r.recruiter_email as string | null) ?? null,
    riskScore: Number(r.risk_score),
    riskLevel: String(r.risk_level),
    indicatorCount: Number(r.indicator_count),
    bookmarked: r.bookmarked === 1,
    userNotes: (r.user_notes as string | null) ?? null,
    analyzedAt: String(r.analyzed_at),
  }));

  res.json({
    totalAnalyses: counts.total ?? 0,
    lowRiskCount: counts.low_cnt ?? 0,
    mediumRiskCount: counts.med_cnt ?? 0,
    highRiskCount: counts.high_cnt ?? 0,
    bookmarkedCount: counts.bm_cnt ?? 0,
    myReportsCount,
    unreadNotifications,
    topIndicators,
    recentAnalyses,
  });
});

// ======================= USER REPORTS & EVIDENCE =======================

app.post('/api/reports', requireAuth, upload.single('evidenceFile'), (req: AuthenticatedRequest, res: Response) => {
  const { jobTitle, companyName, recruiterName, recruiterEmail, jobSourceUrl, description } = req.body ?? {};
  if (
    typeof jobTitle !== 'string' ||
    !jobTitle.trim() ||
    typeof companyName !== 'string' ||
    !companyName.trim() ||
    typeof description !== 'string' ||
    description.trim().length < 15
  ) {
    res.status(400).json({
      success: false,
      message: 'Job title, company name, and a detailed description (min 15 chars) are required.',
    });
    return;
  }

  const uid = req.authUser!.id;
  const recentCount = (
    db
      .prepare(`SELECT COUNT(*) AS c FROM user_reports WHERE user_id = ? AND created_at >= datetime('now', '-1 day')`)
      .get(uid) as { c: number }
  ).c;
  if (recentCount >= 10) {
    res.status(400).json({ success: false, message: 'Daily report submission limit reached. Try again tomorrow.' });
    return;
  }

  const fingerprint = crypto
    .createHash('sha256')
    .update(
      `${jobTitle.trim().toLowerCase()}|${companyName.trim().toLowerCase()}|${(recruiterEmail ?? '').trim().toLowerCase()}|${(jobSourceUrl ?? '').trim().toLowerCase()}`
    )
    .digest('hex');

  const duplicate = db
    .prepare(
      `SELECT id FROM user_reports WHERE user_id = ? AND submission_fingerprint = ? AND created_at >= datetime('now', '-1 day')`
    )
    .get(uid, fingerprint);
  if (duplicate) {
    res.status(409).json({
      success: false,
      message: 'You have already submitted an identical report within the last 24 hours.',
    });
    return;
  }

  let storedOriginalName: string | null = null;
  let storedSafeName: string | null = null;
  let storedMime: string | null = null;

  if (req.file) {
    const allowedMime = new Set(['image/png', 'image/jpeg', 'application/pdf']);
    const ext = path.extname(req.file.originalname || '').toLowerCase();
    const allowedExt = new Set(['.png', '.jpg', '.jpeg', '.pdf']);

    if (!allowedMime.has(req.file.mimetype) || !allowedExt.has(ext)) {
      res.status(400).json({ success: false, message: 'Only PNG, JPG/JPEG, and PDF evidence files are permitted.' });
      return;
    }
    if (!verifyEvidenceMagicBytes(req.file.buffer, ext)) {
      res.status(400).json({ success: false, message: 'File contents do not match the declared image or PDF format.' });
      return;
    }

    storedOriginalName = path.basename(req.file.originalname || `evidence${ext}`);
    storedSafeName = `${crypto.randomUUID()}${ext}`;
    storedMime = req.file.mimetype;
    const targetPath = path.resolve(uploadDir, storedSafeName);
    if (!targetPath.startsWith(uploadDir + path.sep)) {
      res.status(400).json({ success: false, message: 'Invalid upload destination.' });
      return;
    }
    fs.writeFileSync(targetPath, req.file.buffer);
  }

  const reportId = db.transaction(() => {
    const normCompany = companyName.trim().toLowerCase();
    let company = db.prepare(`SELECT id, verification_status, report_count FROM companies WHERE normalized_name = ?`).get(normCompany) as
      | { id: number; verification_status: string; report_count: number }
      | undefined;

    if (!company) {
      const cInfo = db
        .prepare(
          `INSERT INTO companies (name, normalized_name, verification_status, report_count, notes)
           VALUES (?, ?, 'UNVERIFIED', 1, 'Created from community report; awaiting administrator verification.')`
        )
        .run(companyName.trim(), normCompany);
      company = { id: Number(cInfo.lastInsertRowid), verification_status: 'UNVERIFIED', report_count: 1 };
    } else {
      const newCount = company.report_count + 1;
      const nextStatus =
        company.verification_status === 'UNVERIFIED' && newCount >= 2 ? 'FLAGGED_UNDER_REVIEW' : company.verification_status;
      db.prepare(`UPDATE companies SET report_count = ?, verification_status = ?, updated_at = datetime('now') WHERE id = ?`).run(
        newCount,
        nextStatus,
        company.id
      );
    }

    let recruiterId: number | null = null;
    const cleanEmail = trimToNull(recruiterEmail)?.toLowerCase() ?? null;
    if (cleanEmail) {
      const rec = db.prepare(`SELECT id, verification_status, reported_count FROM recruiters WHERE LOWER(email) = ?`).get(cleanEmail) as
        | { id: number; verification_status: string; reported_count: number }
        | undefined;
      if (!rec) {
        const rInfo = db
          .prepare(
            `INSERT INTO recruiters (full_name, email, company_id, reported_count, verification_status, notes)
             VALUES (?, ?, ?, 1, 'UNVERIFIED', 'Submitted via community report; pending verification.')`
          )
          .run(trimToNull(recruiterName) || 'Reported Recruiter', cleanEmail, company.id);
        recruiterId = Number(rInfo.lastInsertRowid);
      } else {
        const newRC = rec.reported_count + 1;
        const nextRStatus =
          rec.verification_status === 'UNVERIFIED' && newRC >= 2 ? 'SUSPICIOUS_UNDER_REVIEW' : rec.verification_status;
        db.prepare(`UPDATE recruiters SET reported_count = ?, verification_status = ?, updated_at = datetime('now') WHERE id = ?`).run(
          newRC,
          nextRStatus,
          rec.id
        );
        recruiterId = rec.id;
      }
    }

    const rInsert = db
      .prepare(
        `INSERT INTO user_reports (
          user_id, company_id, recruiter_id, job_title, reported_company_name,
          reported_recruiter_name, reported_recruiter_email, job_source_url, description,
          evidence_file_name, evidence_file_path, evidence_content_type, submission_fingerprint, status
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING')`
      )
      .run(
        uid,
        company.id,
        recruiterId,
        jobTitle.trim(),
        companyName.trim(),
        trimToNull(recruiterName),
        cleanEmail,
        trimToNull(jobSourceUrl),
        description.trim(),
        storedOriginalName,
        storedSafeName,
        storedMime,
        fingerprint
      );

    return Number(rInsert.lastInsertRowid);
  })();

  const created = db
    .prepare(
      `SELECT r.*, u.full_name AS reporter_name, u.email AS reporter_email
       FROM user_reports r JOIN users u ON u.id = r.user_id WHERE r.id = ?`
    )
    .get(reportId) as Record<string, unknown>;

  res.status(201).json(formatReportRow(created));
});

function formatReportRow(r: Record<string, unknown>) {
  return {
    id: Number(r.id),
    userId: Number(r.user_id),
    reporterName: String(r.reporter_name),
    reporterEmail: String(r.reporter_email),
    jobTitle: String(r.job_title),
    reportedCompanyName: String(r.reported_company_name),
    reportedRecruiterName: (r.reported_recruiter_name as string | null) ?? null,
    reportedRecruiterEmail: (r.reported_recruiter_email as string | null) ?? null,
    jobSourceUrl: (r.job_source_url as string | null) ?? null,
    description: String(r.description),
    evidenceFileName: (r.evidence_file_name as string | null) ?? null,
    hasEvidenceFile: Boolean(r.evidence_file_path),
    status: String(r.status),
    adminRemarks: (r.admin_remarks as string | null) ?? null,
    createdAt: String(r.created_at),
    updatedAt: String(r.updated_at),
  };
}

app.get('/api/reports/my', requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const rows = db
    .prepare(
      `SELECT r.*, u.full_name AS reporter_name, u.email AS reporter_email
       FROM user_reports r JOIN users u ON u.id = r.user_id
       WHERE r.user_id = ? ORDER BY r.created_at DESC`
    )
    .all(req.authUser!.id) as Array<Record<string, unknown>>;
  res.json(rows.map(formatReportRow));
});

app.get('/api/reports/:reportId/evidence', requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const reportId = Number(req.params.reportId);
  const report = db.prepare(`SELECT * FROM user_reports WHERE id = ?`).get(reportId) as Record<string, unknown> | undefined;
  if (!report) {
    res.status(404).json({ success: false, message: 'Report not found.' });
    return;
  }
  if (req.authUser!.role !== 'ROLE_ADMIN' && Number(report.user_id) !== req.authUser!.id) {
    res.status(403).json({ success: false, message: 'You cannot access evidence from another user report.' });
    return;
  }
  if (!report.evidence_file_path) {
    res.status(404).json({ success: false, message: 'No evidence attached to this report.' });
    return;
  }
  const safeName = path.basename(String(report.evidence_file_path));
  const resolved = path.resolve(uploadDir, safeName);
  if (!resolved.startsWith(uploadDir + path.sep) || !fs.existsSync(resolved)) {
    res.status(404).json({ success: false, message: 'Evidence file not found on server.' });
    return;
  }
  res.setHeader('Content-Type', String(report.evidence_content_type || 'application/octet-stream'));
  res.setHeader('Content-Disposition', `attachment; filename="${String(report.evidence_file_name || safeName).replace(/"/g, '')}"`);
  fs.createReadStream(resolved).pipe(res);
});

// ======================= NOTIFICATIONS & FEEDBACK =======================

app.get('/api/notifications', requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const rows = db
    .prepare(`SELECT * FROM notifications WHERE user_id = ? OR is_global = 1 ORDER BY created_at DESC`)
    .all(req.authUser!.id) as Array<Record<string, unknown>>;
  res.json(
    rows.map((n) => ({
      id: Number(n.id),
      global: n.is_global === 1,
      title: String(n.title),
      message: String(n.message),
      type: String(n.type),
      read: n.is_read === 1,
      createdAt: String(n.created_at),
    }))
  );
});

app.get('/api/notifications/unread-count', requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const c = (
    db
      .prepare(`SELECT COUNT(*) AS c FROM notifications WHERE (user_id = ? OR is_global = 1) AND is_read = 0`)
      .get(req.authUser!.id) as { c: number }
  ).c;
  res.json({ unreadCount: c });
});

app.patch('/api/notifications/:id/read', requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const id = Number(req.params.id);
  const n = db.prepare(`SELECT * FROM notifications WHERE id = ?`).get(id) as
    | { id: number; user_id: number | null; is_global: number }
    | undefined;
  if (!n) {
    res.status(404).json({ success: false, message: 'Notification not found.' });
    return;
  }
  if (n.is_global !== 1 && n.user_id !== req.authUser!.id) {
    res.status(403).json({ success: false, message: 'Forbidden.' });
    return;
  }
  db.prepare(`UPDATE notifications SET is_read = 1 WHERE id = ?`).run(id);
  res.json({ success: true, message: 'Notification marked as read.' });
});

app.post('/api/feedback', requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const { subject, category, rating, message } = req.body ?? {};
  const numRating = Number(rating);
  if (
    typeof subject !== 'string' ||
    !subject.trim() ||
    typeof category !== 'string' ||
    !category.trim() ||
    typeof message !== 'string' ||
    !message.trim() ||
    Number.isNaN(numRating) ||
    numRating < 1 ||
    numRating > 5
  ) {
    res.status(400).json({ success: false, message: 'Subject, category, rating (1-5), and message are required.' });
    return;
  }

  const info = db
    .prepare(
      `INSERT INTO feedback (user_id, subject, category, rating, message, status)
       VALUES (?, ?, ?, ?, ?, 'OPEN')`
    )
    .run(req.authUser!.id, subject.trim(), category.trim(), numRating, message.trim());

  const row = db
    .prepare(`SELECT f.*, u.full_name, u.email FROM feedback f JOIN users u ON u.id = f.user_id WHERE f.id = ?`)
    .get(Number(info.lastInsertRowid)) as Record<string, unknown>;

  res.status(201).json(formatFeedbackRow(row));
});

function formatFeedbackRow(f: Record<string, unknown>) {
  return {
    id: Number(f.id),
    userName: String(f.full_name),
    userEmail: String(f.email),
    subject: String(f.subject),
    category: String(f.category),
    rating: Number(f.rating),
    message: String(f.message),
    adminResponse: (f.admin_response as string | null) ?? null,
    status: String(f.status),
    createdAt: String(f.created_at),
  };
}

app.get('/api/feedback/my', requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const rows = db
    .prepare(
      `SELECT f.*, u.full_name, u.email FROM feedback f JOIN users u ON u.id = f.user_id
       WHERE f.user_id = ? ORDER BY f.created_at DESC`
    )
    .all(req.authUser!.id) as Array<Record<string, unknown>>;
  res.json(rows.map(formatFeedbackRow));
});

// ======================= ADMIN ROUTES =======================

app.get('/api/admin/analytics', requireAdmin, (_req, res) => {
  const totalUsers = (db.prepare(`SELECT COUNT(*) AS c FROM users`).get() as { c: number }).c;
  const totalAnalyses = (db.prepare(`SELECT COUNT(*) AS c FROM detection_results`).get() as { c: number }).c;
  const totalReports = (db.prepare(`SELECT COUNT(*) AS c FROM user_reports`).get() as { c: number }).c;
  const pendingReports = (
    db.prepare(`SELECT COUNT(*) AS c FROM user_reports WHERE status = 'PENDING'`).get() as { c: number }
  ).c;

  const riskCounts = db
    .prepare(
      `SELECT SUM(CASE WHEN risk_level = 'LOW' THEN 1 ELSE 0 END) AS low_cnt,
              SUM(CASE WHEN risk_level = 'MEDIUM' THEN 1 ELSE 0 END) AS med_cnt,
              SUM(CASE WHEN risk_level = 'HIGH' THEN 1 ELSE 0 END) AS high_cnt
       FROM detection_results`
    )
    .get() as Record<string, number | null>;

  const topWarningSigns = (
    db
      .prepare(
        `SELECT rule_code, indicator_title, COUNT(*) AS cnt
         FROM detection_indicators GROUP BY rule_code, indicator_title ORDER BY cnt DESC LIMIT 8`
      )
      .all() as Array<{ rule_code: string; indicator_title: string; cnt: number }>
  ).map((r) => ({ ruleCode: r.rule_code, title: r.indicator_title, count: r.cnt }));

  const monthlyRows = db
    .prepare(
      `SELECT strftime('%Y-%m', analyzed_at) AS ym,
              COUNT(*) AS analyses,
              SUM(CASE WHEN risk_level = 'HIGH' THEN 1 ELSE 0 END) AS high_cnt
       FROM detection_results
       WHERE analyzed_at >= datetime('now', '-180 days')
       GROUP BY ym ORDER BY ym ASC`
    )
    .all() as Array<{ ym: string; analyses: number; high_cnt: number }>;

  const monthlyMap = new Map(monthlyRows.map((m) => [m.ym, m]));
  const monthlyActivity: Array<{ month: string; analyses: number; highRiskAnalyses: number }> = [];
  const now = new Date();
  for (let i = 5; i >= 0; i--) {
    const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - i, 1));
    const ym = `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}`;
    const label = d.toLocaleDateString('en-US', { month: 'short', year: 'numeric', timeZone: 'UTC' });
    const entry = monthlyMap.get(ym);
    monthlyActivity.push({
      month: label,
      analyses: entry?.analyses ?? 0,
      highRiskAnalyses: entry?.high_cnt ?? 0,
    });
  }

  res.json({
    totalUsers,
    totalAnalyses,
    totalReports,
    pendingReports,
    lowRiskCount: riskCounts.low_cnt ?? 0,
    mediumRiskCount: riskCounts.med_cnt ?? 0,
    highRiskCount: riskCounts.high_cnt ?? 0,
    topWarningSigns,
    monthlyActivity,
  });
});

app.get('/api/admin/users', requireAdmin, (_req, res) => {
  const rows = db
    .prepare(
      `SELECT u.id, u.full_name, u.email, u.phone, u.college_or_org, r.name AS role_name, u.enabled, u.created_at
       FROM users u JOIN roles r ON r.id = u.role_id ORDER BY u.created_at DESC`
    )
    .all() as Array<Record<string, unknown>>;
  res.json(
    rows.map((u) => ({
      id: Number(u.id),
      fullName: String(u.full_name),
      email: String(u.email),
      phone: (u.phone as string | null) ?? null,
      collegeOrOrg: (u.college_or_org as string | null) ?? null,
      role: String(u.role_name),
      enabled: u.enabled === 1,
      createdAt: String(u.created_at),
    }))
  );
});

app.patch('/api/admin/users/:userId/toggle-status', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
  const targetId = Number(req.params.userId);
  if (targetId === req.authUser!.id) {
    res.status(400).json({ success: false, message: 'Administrators cannot disable their own active account.' });
    return;
  }
  const user = db.prepare(`SELECT id, enabled FROM users WHERE id = ?`).get(targetId) as
    | { id: number; enabled: number }
    | undefined;
  if (!user) {
    res.status(404).json({ success: false, message: 'User not found.' });
    return;
  }
  const next = user.enabled === 1 ? 0 : 1;
  db.prepare(`UPDATE users SET enabled = ?, updated_at = datetime('now') WHERE id = ?`).run(next, targetId);
  if (next === 0) {
    db.prepare(`DELETE FROM auth_sessions WHERE user_id = ?`).run(targetId);
  }
  res.json({ id: targetId, enabled: next === 1 });
});

app.get('/api/admin/reports', requireAdmin, (_req, res) => {
  const rows = db
    .prepare(
      `SELECT r.*, u.full_name AS reporter_name, u.email AS reporter_email
       FROM user_reports r JOIN users u ON u.id = r.user_id ORDER BY r.created_at DESC`
    )
    .all() as Array<Record<string, unknown>>;
  res.json(rows.map(formatReportRow));
});

app.patch('/api/admin/reports/:reportId/status', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
  const reportId = Number(req.params.reportId);
  const { status, adminRemarks } = req.body ?? {};
  const allowed = new Set(['PENDING', 'UNDER_REVIEW', 'ACTION_TAKEN', 'DISMISSED']);
  if (typeof status !== 'string' || !allowed.has(status)) {
    res.status(400).json({ success: false, message: 'Invalid report status.' });
    return;
  }

  const report = db.prepare(`SELECT * FROM user_reports WHERE id = ?`).get(reportId) as Record<string, unknown> | undefined;
  if (!report) {
    res.status(404).json({ success: false, message: 'Report not found.' });
    return;
  }

  const remarksClean = trimToNull(adminRemarks);
  db.transaction(() => {
    db.prepare(
      `UPDATE user_reports SET status = ?, admin_remarks = ?, reviewed_by_admin_id = ?, updated_at = datetime('now') WHERE id = ?`
    ).run(status, remarksClean, req.authUser!.id, reportId);

    if (status === 'ACTION_TAKEN' && report.company_id) {
      db.prepare(
        `UPDATE companies SET verification_status = 'CAUTION_ADVISED', updated_at = datetime('now')
         WHERE id = ? AND verification_status != 'VERIFIED'`
      ).run(report.company_id);
      if (report.recruiter_id) {
        db.prepare(
          `UPDATE recruiters SET verification_status = 'CAUTION_ADVISED', updated_at = datetime('now')
           WHERE id = ? AND verification_status != 'VERIFIED'`
        ).run(report.recruiter_id);
      }
    }

    db.prepare(
      `INSERT INTO notifications (user_id, is_global, title, message, type, is_read)
       VALUES (?, 0, ?, ?, 'STATUS_UPDATE', 0)`
    ).run(
      report.user_id,
      `Report #${reportId} Status Updated: ${status}`,
      `Your report regarding '${report.job_title}' at '${report.reported_company_name}' is now marked as ${status}.${
        remarksClean ? ` Analyst remarks: ${remarksClean}` : ''
      }`
    );
  })();

  const updated = db
    .prepare(
      `SELECT r.*, u.full_name AS reporter_name, u.email AS reporter_email
       FROM user_reports r JOIN users u ON u.id = r.user_id WHERE r.id = ?`
    )
    .get(reportId) as Record<string, unknown>;
  res.json(formatReportRow(updated));
});

app.get('/api/admin/submissions', requireAdmin, (_req, res) => {
  const ids = db
    .prepare(`SELECT id FROM detection_results ORDER BY analyzed_at DESC LIMIT 50`)
    .all() as Array<{ id: number }>;
  res.json(ids.map((row) => fetchFullAnalysisResponse(row.id)).filter(Boolean));
});

app.get('/api/admin/rules', requireAdmin, (_req, res) => {
  const rows = db.prepare(`SELECT * FROM detection_rules ORDER BY rule_code ASC`).all() as Array<
    Record<string, unknown>
  >;
  res.json(
    rows.map((r) => ({
      id: Number(r.id),
      ruleCode: String(r.rule_code),
      ruleName: String(r.rule_name),
      category: String(r.category),
      description: String(r.description),
      weight: Number(r.weight),
      keywords: String(r.keywords ?? ''),
      severity: String(r.severity),
      enabled: r.enabled === 1,
      updatedAt: String(r.updated_at),
    }))
  );
});

app.put('/api/admin/rules/:ruleId', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
  const ruleId = Number(req.params.ruleId);
  const { ruleName, description, weight, keywords, severity, enabled } = req.body ?? {};
  const numWeight = Number(weight);
  const allowedSev = new Set(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']);
  if (
    typeof ruleName !== 'string' ||
    !ruleName.trim() ||
    typeof description !== 'string' ||
    !description.trim() ||
    Number.isNaN(numWeight) ||
    numWeight < 1 ||
    numWeight > 100 ||
    typeof severity !== 'string' ||
    !allowedSev.has(severity)
  ) {
    res.status(400).json({ success: false, message: 'Valid rule name, description, weight (1-100), and severity are required.' });
    return;
  }

  const existing = db.prepare(`SELECT id FROM detection_rules WHERE id = ?`).get(ruleId);
  if (!existing) {
    res.status(404).json({ success: false, message: 'Detection rule not found.' });
    return;
  }

  db.prepare(
    `UPDATE detection_rules
     SET rule_name = ?, description = ?, weight = ?, keywords = ?, severity = ?, enabled = ?, updated_at = datetime('now')
     WHERE id = ?`
  ).run(
    ruleName.trim(),
    description.trim(),
    numWeight,
    typeof keywords === 'string' ? keywords.trim() : '',
    severity,
    enabled ? 1 : 0,
    ruleId
  );

  const updated = db.prepare(`SELECT * FROM detection_rules WHERE id = ?`).get(ruleId) as Record<string, unknown>;
  res.json({
    id: Number(updated.id),
    ruleCode: String(updated.rule_code),
    ruleName: String(updated.rule_name),
    category: String(updated.category),
    description: String(updated.description),
    weight: Number(updated.weight),
    keywords: String(updated.keywords ?? ''),
    severity: String(updated.severity),
    enabled: updated.enabled === 1,
    updatedAt: String(updated.updated_at),
  });
});

app.post('/api/admin/companies', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
  const { name, officialDomain, website, industry, headquarters, verificationStatus, notes } = req.body ?? {};
  if (typeof name !== 'string' || !name.trim() || typeof verificationStatus !== 'string') {
    res.status(400).json({ success: false, message: 'Company name and verification status are required.' });
    return;
  }
  const norm = name.trim().toLowerCase();
  const exists = db.prepare(`SELECT id FROM companies WHERE normalized_name = ?`).get(norm);
  if (exists) {
    res.status(400).json({ success: false, message: 'A company record with this name already exists.' });
    return;
  }
  const info = db
    .prepare(
      `INSERT INTO companies (name, normalized_name, official_domain, website, industry, headquarters, verification_status, notes)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      name.trim(),
      norm,
      trimToNull(officialDomain),
      trimToNull(website),
      trimToNull(industry),
      trimToNull(headquarters),
      verificationStatus,
      trimToNull(notes)
    );
  const created = db.prepare(`SELECT * FROM companies WHERE id = ?`).get(Number(info.lastInsertRowid)) as Record<
    string,
    unknown
  >;
  res.status(201).json({
    id: Number(created.id),
    name: String(created.name),
    officialDomain: (created.official_domain as string | null) ?? null,
    website: (created.website as string | null) ?? null,
    industry: (created.industry as string | null) ?? null,
    headquarters: (created.headquarters as string | null) ?? null,
    verificationStatus: String(created.verification_status),
    reportCount: Number(created.report_count),
    notes: (created.notes as string | null) ?? null,
    updatedAt: String(created.updated_at),
  });
});

app.put('/api/admin/companies/:companyId', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
  const companyId = Number(req.params.companyId);
  const { name, officialDomain, website, industry, headquarters, verificationStatus, notes } = req.body ?? {};
  if (typeof name !== 'string' || !name.trim() || typeof verificationStatus !== 'string') {
    res.status(400).json({ success: false, message: 'Company name and verification status are required.' });
    return;
  }
  const existing = db.prepare(`SELECT id FROM companies WHERE id = ?`).get(companyId);
  if (!existing) {
    res.status(404).json({ success: false, message: 'Company record not found.' });
    return;
  }
  db.prepare(
    `UPDATE companies
     SET name = ?, normalized_name = ?, official_domain = ?, website = ?, industry = ?,
         headquarters = ?, verification_status = ?, notes = ?, updated_at = datetime('now')
     WHERE id = ?`
  ).run(
    name.trim(),
    name.trim().toLowerCase(),
    trimToNull(officialDomain),
    trimToNull(website),
    trimToNull(industry),
    trimToNull(headquarters),
    verificationStatus,
    trimToNull(notes),
    companyId
  );
  const updated = db.prepare(`SELECT * FROM companies WHERE id = ?`).get(companyId) as Record<string, unknown>;
  res.json({
    id: Number(updated.id),
    name: String(updated.name),
    officialDomain: (updated.official_domain as string | null) ?? null,
    website: (updated.website as string | null) ?? null,
    industry: (updated.industry as string | null) ?? null,
    headquarters: (updated.headquarters as string | null) ?? null,
    verificationStatus: String(updated.verification_status),
    reportCount: Number(updated.report_count),
    notes: (updated.notes as string | null) ?? null,
    updatedAt: String(updated.updated_at),
  });
});

app.get('/api/admin/feedback', requireAdmin, (_req, res) => {
  const rows = db
    .prepare(`SELECT f.*, u.full_name, u.email FROM feedback f JOIN users u ON u.id = f.user_id ORDER BY f.created_at DESC`)
    .all() as Array<Record<string, unknown>>;
  res.json(rows.map(formatFeedbackRow));
});

app.patch('/api/admin/feedback/:feedbackId/reply', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
  const feedbackId = Number(req.params.feedbackId);
  const reply = trimToNull(req.body?.adminResponse);
  if (!reply) {
    res.status(400).json({ success: false, message: 'Admin response cannot be empty.' });
    return;
  }
  const existing = db.prepare(`SELECT id FROM feedback WHERE id = ?`).get(feedbackId);
  if (!existing) {
    res.status(404).json({ success: false, message: 'Feedback entry not found.' });
    return;
  }
  db.prepare(`UPDATE feedback SET admin_response = ?, status = 'REVIEWED', updated_at = datetime('now') WHERE id = ?`).run(
    reply,
    feedbackId
  );
  const updated = db
    .prepare(`SELECT f.*, u.full_name, u.email FROM feedback f JOIN users u ON u.id = f.user_id WHERE f.id = ?`)
    .get(feedbackId) as Record<string, unknown>;
  res.json(formatFeedbackRow(updated));
});

app.post('/api/admin/announcements', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
  const { title, message, type } = req.body ?? {};
  const allowedTypes = new Set(['INFO', 'WARNING', 'SAFETY_ALERT']);
  if (
    typeof title !== 'string' ||
    !title.trim() ||
    typeof message !== 'string' ||
    !message.trim() ||
    typeof type !== 'string' ||
    !allowedTypes.has(type)
  ) {
    res.status(400).json({ success: false, message: 'Title, message, and valid notification type are required.' });
    return;
  }
  const info = db
    .prepare(
      `INSERT INTO notifications (user_id, is_global, title, message, type, is_read)
       VALUES (NULL, 1, ?, ?, ?, 0)`
    )
    .run(title.trim(), message.trim(), type);
  const n = db.prepare(`SELECT * FROM notifications WHERE id = ?`).get(Number(info.lastInsertRowid)) as Record<
    string,
    unknown
  >;
  res.status(201).json({
    id: Number(n.id),
    global: true,
    title: String(n.title),
    message: String(n.message),
    type: String(n.type),
    read: false,
    createdAt: String(n.created_at),
  });
});

// Error handler for Multer / unexpected errors
app.use((err: Error, _req: Request, res: Response, _next: NextFunction) => {
  if (err instanceof multer.MulterError && err.code === 'LIMIT_FILE_SIZE') {
    res.status(413).json({ success: false, message: 'Uploaded evidence file exceeds the maximum allowed size of 5 MB.' });
    return;
  }
  res.status(500).json({ success: false, message: 'An unexpected server error occurred.' });
});

async function startServer() {
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`JobShield Portal running on http://localhost:${PORT}`);
  });
}

startServer();
