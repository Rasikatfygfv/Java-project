#!/usr/bin/env bash
set -euo pipefail

# Repository initialization script for JobShield
# Configures git, sets remote origin, verifies docs/tests, commits all project files, and pushes.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

REMOTE_URL="${GIT_REMOTE_URL:-}"
GIT_NAME="${GIT_USER_NAME:-}"
GIT_EMAIL="${GIT_USER_EMAIL:-}"
BRANCH="${GIT_BRANCH:-main}"
COMMIT_MESSAGE="${GIT_COMMIT_MESSAGE:-Initial commit: JobShield application, documentation, and test suites}"
SKIP_CHECKS=false
DRY_RUN=false

usage() {
  cat <<'EOF'
Usage: scripts/init-repo.sh [OPTIONS]

Initializes a Git repository, configures local user.name/user.email, sets the
remote origin URL, runs verification checks, commits all project files
(including documentation and test suites), and pushes to the remote branch.

Options:
  -r, --remote <url>     Remote origin repository URL (HTTPS or SSH)
  -n, --name <name>      Git user.name to configure for this repository
  -e, --email <email>    Git user.email to configure for this repository
  -b, --branch <branch>  Default branch name (default: main)
  -m, --message <msg>    Initial commit message
      --skip-checks      Skip running 'npm run lint' and 'npm test'
      --dry-run          Preview steps and run checks without modifying git or pushing
  -h, --help             Show this help message

Environment Variables:
  GIT_REMOTE_URL, GIT_USER_NAME, GIT_USER_EMAIL, GIT_BRANCH, GIT_COMMIT_MESSAGE

Examples:
  bash scripts/init-repo.sh -r https://github.com/user/jobshield.git -n "Jane Doe" -e "jane@example.com"
  bash scripts/init-repo.sh --dry-run -r git@github.com:user/jobshield.git
EOF
}

log() {
  printf '[init-repo] %s\n' "$1"
}

err() {
  printf '[init-repo] ERROR: %s\n' "$1" >&2
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -r|--remote)
      [[ $# -ge 2 ]] || err "Missing value for $1"
      REMOTE_URL="$2"
      shift 2
      ;;
    -n|--name)
      [[ $# -ge 2 ]] || err "Missing value for $1"
      GIT_NAME="$2"
      shift 2
      ;;
    -e|--email)
      [[ $# -ge 2 ]] || err "Missing value for $1"
      GIT_EMAIL="$2"
      shift 2
      ;;
    -b|--branch)
      [[ $# -ge 2 ]] || err "Missing value for $1"
      BRANCH="$2"
      shift 2
      ;;
    -m|--message)
      [[ $# -ge 2 ]] || err "Missing value for $1"
      COMMIT_MESSAGE="$2"
      shift 2
      ;;
    --skip-checks)
      SKIP_CHECKS=true
      shift
      ;;
    --dry-run)
      DRY_RUN=true
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      err "Unknown option: $1 (use --help for usage)"
      ;;
  esac
done

cd "$PROJECT_ROOT"

command -v git >/dev/null 2>&1 || err "git is not installed or not in PATH."
command -v npm >/dev/null 2>&1 || err "npm is not installed or not in PATH."

# Verify required documentation and test suite files are present
[[ -f "$PROJECT_ROOT/README.md" ]] || err "Documentation file README.md is missing."
[[ -d "$PROJECT_ROOT/tests" ]] && compgen -G "$PROJECT_ROOT/tests/*.test.ts" >/dev/null || err "Test suite files in tests/*.test.ts are missing."
[[ -f "$PROJECT_ROOT/.gitignore" ]] || err ".gitignore is missing."

# Resolve git user.name and user.email from existing config or prompt interactively
if [[ -z "$GIT_NAME" ]]; then
  GIT_NAME="$(git config --get user.name || true)"
fi
if [[ -z "$GIT_EMAIL" ]]; then
  GIT_EMAIL="$(git config --get user.email || true)"
fi

if [[ -z "$REMOTE_URL" && -d "$PROJECT_ROOT/.git" ]]; then
  REMOTE_URL="$(git remote get-url origin 2>/dev/null || true)"
fi

if [[ -t 0 && "$DRY_RUN" == false ]]; then
  if [[ -z "$GIT_NAME" ]]; then
    read -r -p "Git user.name: " GIT_NAME
  fi
  if [[ -z "$GIT_EMAIL" ]]; then
    read -r -p "Git user.email: " GIT_EMAIL
  fi
  if [[ -z "$REMOTE_URL" ]]; then
    read -r -p "New GitHub repository remote URL (HTTPS or SSH): " REMOTE_URL
  fi
fi

if [[ "$DRY_RUN" == false ]]; then
  [[ -n "$GIT_NAME" ]] || err "Git user.name is required. Pass --name or set GIT_USER_NAME."
  [[ -n "$GIT_EMAIL" ]] || err "Git user.email is required. Pass --email or set GIT_USER_EMAIL."
  [[ -n "$REMOTE_URL" ]] || err "Remote origin URL is required. Pass --remote or set GIT_REMOTE_URL."
fi

if [[ -n "$REMOTE_URL" ]]; then
  if [[ ! "$REMOTE_URL" =~ ^(https?://|ssh://|git@) ]]; then
    err "Remote URL '$REMOTE_URL' does not look like a valid HTTPS or SSH Git URL."
  fi
fi

# Run pre-commit verification checks
if [[ "$SKIP_CHECKS" == false ]]; then
  log "Running TypeScript check (npm run lint)..."
  npm run lint
  log "Running test suites (npm test)..."
  npm test
else
  log "Skipping lint and test checks (--skip-checks)."
fi

if [[ "$DRY_RUN" == true ]]; then
  log "Dry-run mode enabled. No repository state will be modified."
  log "Verified documentation: README.md"
  log "Verified test suites: $(printf '%s ' tests/*.test.ts)"
  log "Would execute:"
  log "  1. Initialize git repository on branch '${BRANCH}'"
  log "  2. Configure local git user.name='${GIT_NAME:-<prompt/existing>}' and user.email='${GIT_EMAIL:-<prompt/existing>}'"
  log "  3. Set remote 'origin' -> '${REMOTE_URL:-<prompt>}'"
  log "  4. Stage all project files (git add -A), excluding .env* and runtime artifacts via .gitignore"
  log "  5. Commit with message: \"${COMMIT_MESSAGE}\""
  log "  6. Push to remote: git push -u origin ${BRANCH}"
  exit 0
fi

# Initialize repository if needed
if [[ ! -d "$PROJECT_ROOT/.git" ]]; then
  log "Initializing new Git repository..."
  if git init -b "$BRANCH" >/dev/null 2>&1; then
    :
  else
    git init
    git symbolic-ref HEAD "refs/heads/${BRANCH}"
  fi
else
  log "Existing .git directory detected."
fi

# Configure repository-local git settings
log "Configuring local Git identity and repository defaults..."
git config user.name "$GIT_NAME"
git config user.email "$GIT_EMAIL"
git config init.defaultBranch "$BRANCH"
git config core.autocrlf input

# Ensure branch matches target branch
current_branch="$(git symbolic-ref --short HEAD 2>/dev/null || true)"
if [[ "$current_branch" != "$BRANCH" ]]; then
  if git rev-parse --verify HEAD >/dev/null 2>&1; then
    git checkout -B "$BRANCH"
  else
    git symbolic-ref HEAD "refs/heads/${BRANCH}"
  fi
fi

# Configure remote origin
if git remote get-url origin >/dev/null 2>&1; then
  existing_remote="$(git remote get-url origin)"
  if [[ "$existing_remote" != "$REMOTE_URL" ]]; then
    log "Updating remote 'origin' URL from '${existing_remote}' to '${REMOTE_URL}'..."
    git remote set-url origin "$REMOTE_URL"
  else
    log "Remote 'origin' already points to '${REMOTE_URL}'."
  fi
else
  log "Adding remote 'origin' -> '${REMOTE_URL}'..."
  git remote add origin "$REMOTE_URL"
fi

# Safety check: ensure local .env is ignored if present
if [[ -f "$PROJECT_ROOT/.env" ]] && ! git check-ignore -q "$PROJECT_ROOT/.env"; then
  err ".env exists and is NOT ignored by .gitignore. Aborting to prevent leaking secrets."
fi

# Stage all project files (source, documentation, test suites, configuration)
log "Staging all project files (including documentation and test suites)..."
git add -A

# Commit staged changes
if git diff --cached --quiet; then
  if git rev-parse --verify HEAD >/dev/null 2>&1; then
    log "Working tree has no new changes to commit; using existing HEAD commit."
  else
    err "No files staged for initial commit."
  fi
else
  staged_count="$(git diff --cached --name-only | wc -l | tr -d ' ')"
  log "Creating commit for ${staged_count} file(s)..."
  git commit -m "$COMMIT_MESSAGE"
fi

# Push to remote origin
log "Pushing branch '${BRANCH}' to 'origin'..."
git push -u origin "$BRANCH"

log "Repository initialization and initial push completed successfully!"
