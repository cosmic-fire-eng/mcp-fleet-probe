#!/usr/bin/env bash
# Pre-push hygiene gate. Run from anywhere inside the repo:
#
#   bash scripts/scrub-check.sh
#
# Fails (exit 1) if:
#   1. any TRACKED file contains a secret-shaped string (bot tokens, cloud
#      keys, private-key blocks, ...);
#   2. any tracked file matches a pattern from an optional, UNTRACKED
#      `.scrub-patterns` file in the repo root (one extended-regex per line,
#      `#` comments allowed) — use this for site-specific terms you never
#      want to leak: hostnames, internal ticket prefixes, employer names;
#   3. a file that must stay local (real config, env files) is tracked.
#
# Wire it up as a pre-push hook:
#   ln -s ../../scripts/scrub-check.sh .git/hooks/pre-push
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"

fail=0
say_fail() { echo "SCRUB FAIL: $1" >&2; fail=1; }

# --- 1. generic secret shapes in tracked files -----------------------------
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
  if git grep -nE "$p" -- . ':!scripts/scrub-check.sh' >&2; then
    say_fail "secret-shaped string matching /$p/"
  fi
done

# --- 2. site-specific denylist (untracked, optional) -----------------------
if [ -f .scrub-patterns ]; then
  while IFS= read -r p; do
    [ -z "$p" ] && continue
    case "$p" in \#*) continue ;; esac
    if git grep -inE "$p" -- . >&2; then
      say_fail "denylisted term matching /$p/"
    fi
  done < .scrub-patterns
else
  echo "note: no .scrub-patterns file — only generic secret shapes checked" >&2
fi

# --- 3. local-only files must never be tracked ------------------------------
for f in targets.json staleness-manifest.json .env .env.bak .scrub-patterns; do
  if git ls-files --error-unmatch "$f" >/dev/null 2>&1; then
    say_fail "local-only file is tracked: $f"
  fi
done

if [ "$fail" -eq 0 ]; then
  echo "scrub-check: clean"
fi
exit "$fail"
