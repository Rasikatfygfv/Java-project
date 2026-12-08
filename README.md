# JobShield — Fake Job & Recruitment Scam Detection Portal

JobShield is a full-stack web application for analyzing suspicious job postings using a transparent 12-rule weighted risk engine, cross-checking companies and recruiters against a verification directory, submitting community scam reports with evidence uploads, and exporting PDF risk assessment reports.

## Key Features

- **12-Rule Weighted Detection Engine (`server/engine.ts`)**: Evaluates fee requests, OTP/banking credential phishing, no-interview claims, free webmail or lookalike recruiter domains, suspicious application URLs, unrealistic salary bait, urgency tactics, WFH advance-payment traps, flagged entities, poor descriptions, and cross-field domain mismatches.
- **Company & Recruiter Verification Directory**: Searchable directory with verification badges (`VERIFIED`, `UNVERIFIED`, `CAUTION_ADVISED`, `FLAGGED_UNDER_REVIEW`).
- **Community Scam Reporting**: Submit reports with magic-byte validated evidence uploads (`PNG`, `JPG/JPEG`, `PDF`) and duplicate-submission throttling.
- **PDF Risk Reports (`server/pdf.ts`)**: Downloadable A4 risk assessment reports generated via `jsPDF`.
- **Role-Based Dashboard & Admin Console**: Personal analysis history, bookmarks, notes, notifications, feedback, and administrative rule/report moderation.

## Tech Stack

- **Frontend**: React 19, TypeScript, Vite, Tailwind CSS v4, Lucide Icons, Motion, Recharts
- **Backend**: Express, TypeScript (`tsx`), SQLite (`better-sqlite3`), `bcryptjs`, `multer`, `jsPDF`

## Prerequisites

- Node.js 20+
- npm (or bun)
- Git (for repository initialization and pushing)

## Getting Started

1. **Install dependencies**
   ```bash
   npm install
   ```

2. **Configure environment variables**
   ```bash
   cp .env.example .env
   ```
   Review `.env` and configure `GEMINI_API_KEY`, `APP_URL`, `SESSION_SECRET`, and optionally `ADMIN_PASSCODE`.

3. **Run in development mode**
   ```bash
   npm run dev
   ```
   The app and API server run on `http://localhost:3000`.

4. **Build for production**
   ```bash
   npm run build
   npm start
   ```

## Scripts & Testing

- `npm run dev` — Start the Express + Vite development server on port 3000
- `npm run build` — Build the production frontend bundle into `dist/`
- `npm start` — Start the production server (`node server.ts`)
- `npm run lint` — Run TypeScript type-checking (`tsc --noEmit`)
- `npm test` — Execute the unit test suites in `tests/` (`tests/engine.test.ts`, `tests/pdf.test.ts`)
- `npm run git:init` — Run the repository initialization script (`scripts/init-repo.sh`)

## Repository Structure

```text
├── public/                 # Static public assets (favicon)
├── scripts/
│   └── init-repo.sh        # Git init, config, remote origin, initial commit & push script
├── server/
│   ├── db.ts               # SQLite schema initialization & seed data
│   ├── engine.ts           # 12-rule weighted scam detection engine
│   └── pdf.ts              # PDF risk report builder
├── src/                    # React frontend application
├── tests/
│   ├── engine.test.ts      # Detection engine unit tests
│   └── pdf.test.ts         # PDF generation unit tests
├── server.ts               # Express API & Vite dev middleware entry point
├── .env.example            # Environment variable template
└── .gitignore              # Excludes node_modules, dist, .env*, local DB & uploads
```

## Initializing & Pushing to GitHub

Use `scripts/init-repo.sh` to initialize Git, configure your local identity, set the `origin` remote for a new repository, verify TypeScript and tests, commit all project files (including documentation and test suites), and push to GitHub:

```bash
bash scripts/init-repo.sh \
  --remote https://github.com/<your-username>/<your-repo>.git \
  --name "Your Name" \
  --email "you@example.com"
```

### Script Options

- `--remote, -r <url>` — Git remote `origin` URL (HTTPS or SSH)
- `--name, -n <name>` — Local Git `user.name`
- `--email, -e <email>` — Local Git `user.email`
- `--branch, -b <branch>` — Target branch name (default: `main`)
- `--message, -m <msg>` — Initial commit message
- `--skip-checks` — Skip `npm run lint` and `npm test` before committing
- `--dry-run` — Validate files, run checks, and preview Git commands without modifying `.git` or pushing
- `--help, -h` — Display help

You can also run the script interactively without flags (`npm run git:init`), and it will prompt for any missing values.
