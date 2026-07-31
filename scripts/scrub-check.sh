#!/usr/bin/env bash
# Pre-push hygiene gate. Run from anywhere inside the repo:
#
#   bash scripts/scrub-check.sh
#
# Fails (exit 1) if:
#   1. any TRACKED file — or the full git history (git log -p --all) or any
#      commit's metadata (author/committer identity, message) — contains a
#      secret-shaped string (bot tokens, cloud keys, private-key blocks, ...);
#   2. any of those corpora matches a pattern from an optional, UNTRACKED
#      `.scrub-patterns` file in the repo root (one extended-regex per line,
#      `#` comments allowed) — use this for site-specific terms you never
#      want to leak: hostnames, internal ticket prefixes, employer names.
#      In CI the file is materialized from the SCRUB_PRIVATE_PATTERNS
#      repository secret, so the list itself never ships;
#   3. any commit's author or committer is not the publishing identity;
#   4. a file that must stay local (real config, env files) is tracked.
#
# Without a `.scrub-patterns` file the gate still runs checks 1, 3 and 4 and
# prints a loud note that the site-specific layer is unset — it degrades, it
# never silently passes.
#
# Wire it up as a pre-push hook:
#   ln -s ../../scripts/scrub-check.sh .git/hooks/pre-push
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

ALLOWED_IDENTITY='Rommy <255708385+cosmic-fire-eng@users.noreply.github.com>'

fail=0
say_fail() { echo "SCRUB FAIL: $1" >&2; fail=1; }

hist="$(mktemp)"; meta="$(mktemp)"
trap 'rm -f "$hist" "$meta"' EXIT
# `--all` covers every ref. CI must check out with fetch-depth: 0, or the
# history corpus is silently shallow.
git log -p --all --full-history -- . ':!scripts/scrub-check.sh' > "$hist" 2>/dev/null || true
{
    git log --all --format='commit %H%nauthor: %an <%ae>%ncommitter: %cn <%ce>%n%B' 2>/dev/null
    git config --get-regexp '^remote\..*\.url' 2>/dev/null
} > "$meta" || true

check() {  # $1 = pattern, $2 = label, $3 = extra grep flags (optional)
    local p="$1" label="$2" flags="${3:-}" rc
    # An uncompilable regex would silently match nothing forever — fail loud.
    printf '' | grep -E ${flags} -e "$p" >/dev/null 2>&1
    rc=$?
    if [ "$rc" -ge 2 ]; then
        say_fail "$label: regex does not compile — refusing a vacuous scan"
        return
    fi
    if git grep -nE ${flags} -e "$p" -- . ':!scripts/scrub-check.sh' >&2; then
        say_fail "$label (tracked files)"
    fi
    if grep -nE ${flags} -e "$p" "$hist" >&2; then
        say_fail "$label (git history)"
    fi
    if grep -nE ${flags} -e "$p" "$meta" >&2; then
        say_fail "$label (commit metadata / remotes)"
    fi
}

# --- 1. generic secret shapes ----------------------------------------------
SECRET_PATTERNS=(
  '[0-9]{8,10}:AA[0-9A-Za-z_-]{33}'                    # Telegram bot token
  'AKIA[0-9A-Z]{16}'                                   # AWS access key id
  'ghp_[0-9A-Za-z]{36}'                                # GitHub classic PAT
  'github_pat_[0-9A-Za-z_]{22,}'                       # GitHub fine-grained PAT
  'sk-[0-9A-Za-z_-]{20,}'                              # generic sk- API key
  'xox[baprs]-[0-9A-Za-z-]{10,}'                       # Slack token
  'AIza[0-9A-Za-z_-]{35}'                              # Google API key
  'BEGIN [A-Z ]*PRIVATE KEY'                           # private key block
)
for p in "${SECRET_PATTERNS[@]}"; do
  check "$p" "secret-shaped string matching /$p/"
done

# --- 2. site-specific denylist (untracked, optional) -----------------------
if git ls-files --error-unmatch .scrub-patterns >/dev/null 2>&1; then
  say_fail ".scrub-patterns is tracked by git — it must never ship"
fi
if [ -f .scrub-patterns ]; then
  n=0
  while IFS= read -r p || [ -n "$p" ]; do
    [ -z "$p" ] && continue
    case "$p" in \#*) continue ;; esac
    n=$((n + 1))
    check "$p" "denylisted term (private pattern #$n)" "-i"
  done < .scrub-patterns
  echo "scrub-check: site-specific denylist: $n pattern(s) checked" >&2
else
  echo "scrub-check: NOTE — no .scrub-patterns file: only generic secret shapes" >&2
  echo "scrub-check: and the commit-identity allowlist were checked. Provide the" >&2
  echo "scrub-check: site-specific list locally (untracked .scrub-patterns) or via" >&2
  echo "scrub-check: the SCRUB_PRIVATE_PATTERNS CI secret before publishing." >&2
fi

# --- 3. commit identity must be the publishing pseudonym --------------------
while IFS='|' read -r h a c; do
  if [ "$a" != "$ALLOWED_IDENTITY" ] || [ "$c" != "$ALLOWED_IDENTITY" ]; then
    say_fail "commit $h identity: author=$a committer=$c (must be $ALLOWED_IDENTITY)"
  fi
done < <(git log --all --format='%h|%an <%ae>|%cn <%ce>' 2>/dev/null)

# --- 4. local-only files must never be tracked ------------------------------
for f in targets.json staleness-manifest.json .env .env.bak .scrub-patterns; do
  if git ls-files --error-unmatch "$f" >/dev/null 2>&1; then
    say_fail "local-only file is tracked: $f"
  fi
done

if [ "$fail" -eq 0 ]; then
  echo "scrub-check: clean"
fi
exit "$fail"
