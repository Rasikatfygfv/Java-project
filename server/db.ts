import Database from 'better-sqlite3';
import fs from 'fs';
import path from 'path';

const dataDir = path.resolve(process.cwd(), 'data');
if (!fs.existsSync(dataDir)) {
  fs.mkdirSync(dataDir, { recursive: true });
}

export const uploadDir = path.resolve(process.cwd(), 'uploads', 'evidence');
if (!fs.existsSync(uploadDir)) {
  fs.mkdirSync(uploadDir, { recursive: true });
}

const dbPath = path.join(dataDir, 'jobshield.db');
export const db = new Database(dbPath);

db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

export function initializeDatabase(): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS roles (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL UNIQUE,
      description TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      full_name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE COLLATE NOCASE,
      password_hash TEXT NOT NULL,
      phone TEXT,
      college_or_org TEXT,
      role_id INTEGER NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (role_id) REFERENCES roles(id)
    );

    CREATE TABLE IF NOT EXISTS auth_sessions (
      token_hash TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS companies (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      normalized_name TEXT NOT NULL UNIQUE,
      official_domain TEXT,
      website TEXT,
      industry TEXT,
      headquarters TEXT,
      verification_status TEXT NOT NULL DEFAULT 'UNVERIFIED',
      report_count INTEGER NOT NULL DEFAULT 0,
      notes TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS recruiters (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      full_name TEXT NOT NULL,
      email TEXT COLLATE NOCASE,
      phone TEXT,
      company_id INTEGER,
      reported_count INTEGER NOT NULL DEFAULT 0,
      verification_status TEXT NOT NULL DEFAULT 'UNVERIFIED',
      notes TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (company_id) REFERENCES companies(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS detection_rules (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      rule_code TEXT NOT NULL UNIQUE,
      rule_name TEXT NOT NULL,
      category TEXT NOT NULL,
      description TEXT NOT NULL,
      weight INTEGER NOT NULL,
      keywords TEXT NOT NULL DEFAULT '',
      severity TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS job_submissions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      job_title TEXT NOT NULL,
      company_name TEXT,
      recruiter_name TEXT,
      recruiter_email TEXT,
      contact_number TEXT,
      job_description TEXT NOT NULL,
      salary_offered TEXT,
      salary_currency TEXT,
      salary_period TEXT,
      application_url TEXT,
      job_location TEXT,
      communication_channel TEXT,
      registration_fee_requested INTEGER NOT NULL DEFAULT 0,
      registration_fee_amount TEXT,
      additional_details TEXT,
      submitted_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS detection_results (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      job_submission_id INTEGER NOT NULL UNIQUE,
      risk_score INTEGER NOT NULL,
      risk_level TEXT NOT NULL,
      summary_explanation TEXT NOT NULL,
      missing_info_notes TEXT,
      recommendations TEXT NOT NULL,
      disclaimer TEXT NOT NULL,
      analyzed_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (job_submission_id) REFERENCES job_submissions(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS detection_indicators (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      detection_result_id INTEGER NOT NULL,
      rule_code TEXT NOT NULL,
      indicator_title TEXT NOT NULL,
      severity TEXT NOT NULL,
      points_awarded INTEGER NOT NULL,
      evidence_matched TEXT,
      explanation TEXT NOT NULL,
      FOREIGN KEY (detection_result_id) REFERENCES detection_results(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS analysis_history (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      detection_result_id INTEGER NOT NULL UNIQUE,
      bookmarked INTEGER NOT NULL DEFAULT 0,
      user_notes TEXT,
      deleted_by_user INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY (detection_result_id) REFERENCES detection_results(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS user_reports (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      company_id INTEGER,
      recruiter_id INTEGER,
      job_title TEXT NOT NULL,
      reported_company_name TEXT NOT NULL,
      reported_recruiter_name TEXT,
      reported_recruiter_email TEXT,
      job_source_url TEXT,
      description TEXT NOT NULL,
      evidence_file_name TEXT,
      evidence_file_path TEXT,
      evidence_content_type TEXT,
      submission_fingerprint TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'PENDING',
      admin_remarks TEXT,
      reviewed_by_admin_id INTEGER,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY (company_id) REFERENCES companies(id) ON DELETE SET NULL,
      FOREIGN KEY (recruiter_id) REFERENCES recruiters(id) ON DELETE SET NULL,
      FOREIGN KEY (reviewed_by_admin_id) REFERENCES users(id) ON DELETE SET NULL
    );

    CREATE INDEX IF NOT EXISTS idx_reports_fingerprint
      ON user_reports (user_id, submission_fingerprint);

    CREATE TABLE IF NOT EXISTS notifications (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      is_global INTEGER NOT NULL DEFAULT 0,
      title TEXT NOT NULL,
      message TEXT NOT NULL,
      type TEXT NOT NULL,
      is_read INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS feedback (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      subject TEXT NOT NULL,
      category TEXT NOT NULL,
      rating INTEGER NOT NULL,
      message TEXT NOT NULL,
      admin_response TEXT,
      status TEXT NOT NULL DEFAULT 'OPEN',
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );
  `);

  seedInitialData();
}

function seedInitialData(): void {
  const seedRoles = db.transaction(() => {
    const insertRole = db.prepare(
      `INSERT OR IGNORE INTO roles (id, name, description) VALUES (?, ?, ?)`
    );
    insertRole.run(1, 'ROLE_USER', 'Standard job seeker or student user');
    insertRole.run(2, 'ROLE_ADMIN', 'Portal administrator and scam analyst');

    const ruleCount = (db.prepare(`SELECT COUNT(*) AS cnt FROM detection_rules`).get() as { cnt: number }).cnt;
    if (ruleCount === 0) {
      const insertRule = db.prepare(`
        INSERT INTO detection_rules (rule_code, rule_name, category, description, weight, keywords, severity, enabled)
        VALUES (?, ?, ?, ?, ?, ?, ?, 1)
      `);
      const rules = [
        [
          'FEE_REQUEST',
          'Upfront Registration or Processing Fee',
          'Financial Trap',
          'Detects requests for registration fees, security deposits, kit charges, training fees, or refundable interview charges.',
          35,
          'registration fee,processing fee,security deposit,refundable fee,kit charge,laptop deposit,id card fee,seat booking,pay before joining,training fee',
          'CRITICAL',
        ],
        [
          'SENSITIVE_DATA_REQUEST',
          'Sensitive Credential or Banking Request',
          'Identity & Financial Theft',
          'Detects requests for OTPs, bank PINs, CVV, net-banking passwords, or premature sensitive identity verification.',
          35,
          'otp,cvv,atm pin,bank pin,net banking password,upi pin,share password,verification code,aadhaar otp,bank login',
          'CRITICAL',
        ],
        [
          'NO_INTERVIEW',
          'No Interview / Direct Selection Claim',
          'Bypassed Hiring Process',
          'Identifies promises of direct offer letters or guaranteed placement without technical or HR interviews.',
          20,
          'no interview,direct joining,direct selection,instant offer letter,spot offer without interview,no test required,guaranteed job',
          'HIGH',
        ],
        [
          'FREE_EMAIL_RECRUITER',
          'Free Webmail Used as Official Contact',
          'Identity Indicator',
          'Flags recruitment contacts using consumer webmail providers instead of a corporate domain.',
          15,
          'gmail.com,yahoo.com,hotmail.com,outlook.com,rediffmail.com,proton.me,protonmail.com,yandex.com',
          'MEDIUM',
        ],
        [
          'SUSPICIOUS_EMAIL_DOMAIN',
          'Suspicious or Lookalike Email Domain',
          'Domain Anomaly',
          'Flags disposable domains, non-standard risky TLDs, or hyphenated career-spoofing domains.',
          22,
          '.xyz,.top,.tk,.ml,.ga,.cf,.click,.buzz,careers-hr,official-hiring,hr-desk,tempmail,mailinator,guerrillamail',
          'HIGH',
        ],
        [
          'SUSPICIOUS_APP_URL',
          'Suspicious Application or Messaging Link',
          'Link & Channel Risk',
          'Flags URL shorteners, raw IP links, insecure HTTP forms, free survey forms, or Telegram/WhatsApp-only channels.',
          18,
          'bit.ly,tinyurl.com,t.co,cutt.ly,wa.me,t.me,forms.gle,docs.google.com/forms,.xyz,.top,.click',
          'MEDIUM',
        ],
        [
          'UNREALISTIC_SALARY',
          'Unrealistically High Compensation',
          'Baiting Indicator',
          'Flags abnormal pay promises for entry-level, part-time, or simple typing/data-entry tasks.',
          20,
          'per day,daily payout,weekly payout,earn 5000 daily,earn 50000 weekly,no experience high salary,unlimited earning',
          'HIGH',
        ],
        [
          'URGENT_PRESSURE',
          'Urgent Pressure & Scarcity Tactics',
          'Social Engineering',
          'Detects artificial countdowns, limited seat threats, and immediate payment/confirmation deadlines.',
          14,
          'urgent hiring,join today,limited seats,offer expires,within 2 hours,only 3 slots left,act fast,immediate confirmation,last chance',
          'MEDIUM',
        ],
        [
          'WFH_ADVANCE_PAYMENT',
          'Work-From-Home Advance Payment Trap',
          'Remote Scam Pattern',
          'Identifies remote/data-entry/task-based offers combined with advance payment or deposit clauses.',
          22,
          'work from home,data entry,copy paste job,form filling,part time typing,telegram task,like and subscribe,hotel review task',
          'HIGH',
        ],
        [
          'FAKE_COMPANY_IDENTITY',
          'Flagged or Unverified Company Footprint',
          'Entity Verification',
          'Checks against flagged/caution-advised company records and generic placeholder brand names.',
          18,
          'global hiring solution,worldwide tech careers,international hr placement,mnc direct recruitment',
          'HIGH',
        ],
        [
          'POOR_JOB_DESCRIPTION',
          'Vague or Poorly Structured Job Description',
          'Content Quality',
          'Detects overly short, vague, ALL-CAPS, or punctuation-heavy descriptions lacking real role responsibilities.',
          10,
          'dm for details,inbox me,whatsapp me for job,click link fast,100% genuine work',
          'LOW',
        ],
        [
          'INCONSISTENT_DETAILS',
          'Inconsistent Recruiter & Company Information',
          'Cross-Field Mismatch',
          'Cross-checks recruiter email domain against claimed company name, official domain, and application URL host.',
          18,
          'mismatch,domain conflict',
          'HIGH',
        ],
      ];
      for (const r of rules) {
        insertRule.run(...r);
      }
    }

    const companyCount = (db.prepare(`SELECT COUNT(*) AS cnt FROM companies`).get() as { cnt: number }).cnt;
    if (companyCount === 0) {
      const insertCompany = db.prepare(`
        INSERT INTO companies (name, normalized_name, official_domain, website, industry, headquarters, verification_status, report_count, notes)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      const c1 = insertCompany.run(
        'Infosys Limited',
        'infosys limited',
        'infosys.com',
        'https://www.infosys.com',
        'IT Services & Consulting',
        'Bengaluru, India',
        'VERIFIED',
        0,
        'Official recruitment uses @infosys.com and careers.infosys.com.'
      ).lastInsertRowid;
      insertCompany.run(
        'Tata Consultancy Services',
        'tata consultancy services',
        'tcs.com',
        'https://www.tcs.com',
        'IT Services & Consulting',
        'Mumbai, India',
        'VERIFIED',
        0,
        'Official hiring through TCS NextStep portal and @tcs.com.'
      );
      insertCompany.run(
        'Wipro Limited',
        'wipro limited',
        'wipro.com',
        'https://www.wipro.com',
        'IT Services & Consulting',
        'Bengaluru, India',
        'VERIFIED',
        0,
        'Official recruitment communicates strictly via @wipro.com.'
      );
      const c4 = insertCompany.run(
        'Apex Global Data Solutions',
        'apex global data solutions',
        null,
        null,
        'Unverified Staffing',
        'Unknown',
        'CAUTION_ADVISED',
        4,
        'Multiple reports of impersonation and upfront laptop deposit requests. Under analyst review.'
      ).lastInsertRowid;
      const c5 = insertCompany.run(
        'SwiftHire Tech Placements',
        'swifthire tech placements',
        'swifthire-careers.xyz',
        'http://swifthire-careers.xyz',
        'Staffing',
        'Unknown',
        'FLAGGED_UNDER_REVIEW',
        2,
        'Reported for demanding registration fees via UPI prior to interviews.'
      ).lastInsertRowid;

      const insertRecruiter = db.prepare(`
        INSERT INTO recruiters (full_name, email, phone, company_id, reported_count, verification_status, notes)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `);
      insertRecruiter.run(
        'Ananya Sharma',
        'ananya.sharma@infosys.com',
        '+91-80-28520261',
        c1,
        0,
        'VERIFIED',
        'Verified corporate talent acquisition contact.'
      );
      insertRecruiter.run(
        'Vikram Malhotra (Claimed)',
        'hr.apexdata.recruiter@gmail.com',
        '+91-9000011223',
        c4,
        3,
        'CAUTION_ADVISED',
        'Reported for using free Gmail address and requesting security deposit.'
      );
      insertRecruiter.run(
        'Rohan Verma (Claimed)',
        'hr@swifthire-careers.xyz',
        '+91-9888877766',
        c5,
        2,
        'SUSPICIOUS_UNDER_REVIEW',
        'Uses lookalike .xyz domain and WhatsApp-only screening.'
      );
    }

    const notifCount = (db.prepare(`SELECT COUNT(*) AS cnt FROM notifications`).get() as { cnt: number }).cnt;
    if (notifCount === 0) {
      db.prepare(`
        INSERT INTO notifications (user_id, is_global, title, message, type, is_read)
        VALUES (NULL, 1, ?, ?, 'SAFETY_ALERT', 0)
      `).run(
        'Campus Recruitment Safety Advisory',
        'Legitimate employers do not charge registration fees, refundable deposits, or ask for OTPs/UPI PINs during hiring. Always verify recruiter email domains.'
      );
    }
  });

  seedRoles();
}
