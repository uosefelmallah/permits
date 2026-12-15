#!/usr/bin/env bash
# The only way this repo should be pushed.
#
#   GITHUB_TOKEN_FILE=/path/to/token ROSTER_FILES="/downloads/roster1.txt" tools/safe-push.sh origin main
#
# Runs tools/prepush-check.mjs first. If it finds anything that could be a real
# person's data, nothing is pushed and the hits are printed.
set -euo pipefail

REMOTE="${1:-origin}"
BRANCH="${2:-main}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
cd "$HERE"

node tools/prepush-check.mjs

if [ -z "${GITHUB_TOKEN_FILE:-}" ]; then
  echo "safe-push: GITHUB_TOKEN_FILE is not set; the guard passed but there is no token to push with." >&2
  exit 1
fi

TOKEN="$(cat "$GITHUB_TOKEN_FILE")"
git -c http.extraheader="Authorization: Basic $(printf 'x-access-token:%s' "$TOKEN" | base64 -w0)" push "$REMOTE" "$BRANCH"
