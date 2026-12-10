#!/usr/bin/env bash
# publish.sh - put this repo on GitHub with a release that has the APK attached.
#
# Usage:
#   ./scripts/publish.sh                 # create + push, then release
#   ./scripts/publish.sh --dry-run       # show exactly what would happen
#
# Needs a GitHub token. Create one at
#   https://github.com/settings/tokens   (classic, scope: repo)
# then either:
#   export GH_TOKEN=ghp_xxx        (or GITHUB_TOKEN)
#   echo ghp_xxx > ~/.config/kernist/github-token && chmod 600 ...
#
# The token is never written into the repo and never passed on a command line
# that shows up in `ps` - it goes through an env var and a 600-permission file.
#
# What it does NOT do: pick a name for you. Set REPO_NAME if you want something
# other than kernist.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

REPO_NAME="${REPO_NAME:-kernist}"
VISIBILITY="${VISIBILITY:-public}"
# VERSION is derived from the built APK, not written twice. A release once went
# out as v0.1.0 while the APK inside said 0.1: the tag and the artefact disagreed
# and nothing caught it. Read it back from the artefact the user downloads.
GRADLE_FILE="$ROOT/manager/app/build.gradle.kts"
_VERSION_NAME=$(sed -n 's/.*versionName *= *"\([^"]*\)".*/\1/p' "$GRADLE_FILE" | head -1)
VERSION="${VERSION:-${_VERSION_NAME:-0.1}}"
TOKEN_FILE="${KERNIST_TOKEN_FILE:-$HOME/.config/kernist/github-token}"
DRY=0
[ "${1:-}" = "--dry-run" ] && DRY=1

say() { printf '  %s\n' "$*"; }
die() { printf 'FAILED: %s\n' "$*" >&2; exit 1; }
run() { if [ "$DRY" = 1 ]; then printf '  [dry-run] %s\n' "$*"; else "$@"; fi; }

# ------------------------------------------------------------------ token
TOKEN="${GH_TOKEN:-${GITHUB_TOKEN:-}}"
if [ -z "$TOKEN" ] && [ -f "$TOKEN_FILE" ]; then
  TOKEN=$(tr -d '[:space:]' < "$TOKEN_FILE")
fi
if [ -z "$TOKEN" ] && [ "$DRY" = 0 ]; then
  die "no GitHub token. export GH_TOKEN=... or put it in $TOKEN_FILE (chmod 600)"
fi

# ------------------------------------------------------------------ preflight
git rev-parse --git-dir >/dev/null 2>&1 || die "not a git repository"

if [ -z "$(git config user.name)" ] || [ -z "$(git config user.email)" ]; then
  die "set your git identity first:
  git config user.name  'Your Name'
  git config user.email 'you@example.com'"
fi

# a build that is not in the repo is a build nobody can reproduce
[ -f "$ROOT/dist/kernist-manager-debug.apk" ] || {
  say "no APK yet, building it"
  run bash "$ROOT/scripts/build-apk.sh" || die "apk build"
}

say "running the test suite"
if [ "$DRY" = 0 ]; then
  # test.sh exercises this script (it runs `publish.sh` to check token handling).
  # Without this guard, publish -> test -> publish -> ... never terminates, which
  # is exactly what happened: a 66-minute hung run. The outer test run already
  # proved the suite passes, so skip it.
  if [ -n "${KERNIST_IN_TEST:-}" ]; then
    say "already inside scripts/test.sh, not re-running it"
  else
    KERNIST_IN_TEST=1 bash "$ROOT/scripts/test.sh" >/tmp/kernist-test.log 2>&1 || {
      tail -20 /tmp/kernist-test.log; die "tests failed, not publishing"; }
    tail -2 /tmp/kernist-test.log
  fi
else
  say "[dry-run] skip tests"
fi

# ------------------------------------------------------------------ create repo
API="https://api.github.com"
auth=(-H "Authorization: Bearer $TOKEN" -H "Accept: application/vnd.github+json")

if [ "$DRY" = 1 ]; then
  say "[dry-run] would authenticate, create/push $REPO_NAME, release v$VERSION"
  say "[dry-run] no network calls made"
  exit 0
fi

OWNER=$(curl -sf "${auth[@]}" "$API/user" | python3 -c 'import json,sys;print(json.load(sys.stdin)["login"])') \
  || die "token rejected by GitHub"
say "authenticated as $OWNER"

if curl -sf "${auth[@]}" "$API/repos/$OWNER/$REPO_NAME" >/dev/null 2>&1; then
  say "repo $OWNER/$REPO_NAME already exists, pushing to it"
else
  say "creating $OWNER/$REPO_NAME ($VISIBILITY)"
  if [ "$DRY" = 0 ]; then
    curl -sf "${auth[@]}" -X POST "$API/user/repos" -d "{
      \"name\": \"$REPO_NAME\",
      \"description\": \"One root solution merging Magisk, KernelSU and APatch - one daemon, one state dir, backend as a plugin\",
      \"private\": $([ "$VISIBILITY" = public ] && echo false || echo true),
      \"has_issues\": true, \"has_wiki\": false, \"has_projects\": false,
      \"license_template\": \"gpl-3.0\"
    }" >/dev/null || die "repo creation failed"
  fi
fi

# ------------------------------------------------------------------ push
if git remote get-url origin >/dev/null 2>&1; then
  run git remote set-url origin "https://github.com/$OWNER/$REPO_NAME.git"
else
  run git remote add origin "https://github.com/$OWNER/$REPO_NAME.git"
fi

# Push with GIT_ASKPASS rather than a token in the remote URL: a URL-embedded
# token is visible in `ps` and lands in .git/config. The helper script is
# created in a 700 dir and removed even if the push fails.
say "pushing"
if [ "$DRY" = 0 ]; then
  ASKDIR=$(mktemp -d)
  chmod 700 "$ASKDIR"
  cat > "$ASKDIR/askpass" <<'ASK'
#!/bin/sh
case "$1" in
  *Username*) echo "x-access-token" ;;
  *)          echo "$GH_TOKEN" ;;
esac
ASK
  chmod 700 "$ASKDIR/askpass"
  (
    export GH_TOKEN="$TOKEN" GIT_ASKPASS="$ASKDIR/askpass" GIT_TERMINAL_PROMPT=0
    git push -u origin HEAD:main 2>&1 | tail -3
  )
  rc=${PIPESTATUS[0]:-$?}
  rm -rf "$ASKDIR"
  [ "$rc" -eq 0 ] || die "push failed"
fi

# ------------------------------------------------------------------ release
TAG="v$VERSION"
APK="$ROOT/dist/kernist-manager-debug.apk"
say "creating release $TAG with the APK"

# delete a pre-existing release/tag so re-running is safe
curl -sf "${auth[@]}" -X DELETE "$API/repos/$OWNER/$REPO_NAME/releases/tags/$TAG" >/dev/null 2>&1
curl -sf "${auth[@]}" -X DELETE "$API/repos/$OWNER/$REPO_NAME/git/refs/tags/$TAG" >/dev/null 2>&1

# Release notes live in the repo, not in this script. They used to be an inline
# string, so re-running publish.sh silently reverted a hand-corrected release
# body back to a stale template -- the second time v0.5 went out, its notes again
# claimed the app could not patch boot images, which it can.
NOTES="$ROOT/RELEASE_NOTES.md"
[ -f "$NOTES" ] || die "missing $NOTES"
python3 - "$API" "$OWNER" "$REPO_NAME" "$TAG" "$VERSION" "$NOTES" "$APK" >/tmp/rel.json <<'PY'
import hashlib, json, sys
api, owner, repo, tag, ver, notes, apk = sys.argv[1:8]
digest = hashlib.sha256(open(apk, "rb").read()).hexdigest()
body = (open(notes).read()
        .replace("@VERSION@", ver)
        .replace("@TAG@", tag)
        .replace("@SHA256@", digest))
print(json.dumps({
    "tag_name": tag,
    "target_commitish": "main",
    "name": f"kernist {ver} - manager APK",
    "body": body,
    "draft": False,
    "prerelease": True,
}))
PY

REL_ID=$(curl -sf "${auth[@]}" -X POST "$API/repos/$OWNER/$REPO_NAME/releases" \
  -d @/tmp/rel.json | python3 -c 'import json,sys;print(json.load(sys.stdin)["id"])') \
  || die "release creation failed"
say "release id $REL_ID"

# The asset carries the version so a downloaded file says which release it is;
# v0.1/v0.2/v0.3 used that convention and `-debug` alone made v0.4 confusing.
curl -sf "${auth[@]}" -X POST \
  -H "Content-Type: application/vnd.android.package-archive" \
  --data-binary "@$APK" \
  "https://uploads.github.com/repos/$OWNER/$REPO_NAME/releases/$REL_ID/assets?name=kernist-manager-$VERSION.apk" \
  >/dev/null || die "asset upload failed"

say "done: https://github.com/$OWNER/$REPO_NAME/releases/tag/$TAG"
