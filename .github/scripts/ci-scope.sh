#!/usr/bin/env bash
# Decide whether the Windows job of ci.yml has to run (D92). Prints `code=true|false`.
# Anything that cannot be decided means true.
set -euo pipefail

: "${EVENT:?}"            # github.event_name
REV="${REV:-HEAD}"        # the checked out commit
BEFORE="${BEFORE:-}"      # github.event.before (push only)
CHECK="${CHECK:-windows}" # the job that proves a tree was tested

answer() {
  echo "$2" >&2
  echo "code=$1"
  exit 0
}

case "$EVENT" in
  # the checkout of a pull request is its merge commit: the first parent is the base
  pull_request) base="$REV^1" ;;
  push) base="$BEFORE" ;;
  *) answer true "event $EVENT" ;;
esac
git cat-file -e "$base^{commit}" 2>/dev/null || answer true "no base commit"
# --no-renames: a file moved out of the code is listed under its old name too
files=$(git diff --name-only --no-renames "$base" "$REV") || answer true "diff failed"
[ -n "$files" ] || answer true "no changed files"

# Files no build, lint or test reads.
unrelated='^(docs/|scripts/|[^/]+\.md$|LICENSE$|\.gitignore$)'
grep -qvE "$unrelated" <<<"$files" || answer false "only documents and scripts changed"

# A merge into master whose tree is exactly the tree of the merged head, and that head passed
# the Windows job: the same files were tested minutes ago. Not when dependencies, the toolchain
# or the workflows changed: that push also has to fill the build cache of master.
if [ "$EVENT" = push ] &&
  ! grep -qE '(^|/)Cargo\.(toml|lock)$|^rust-toolchain|^\.cargo/|^\.github/' <<<"$files" &&
  head=$(git rev-parse -q --verify "$REV^2") &&
  [ "$(git rev-parse "$REV^{tree}")" = "$(git rev-parse "$head^{tree}")" ]; then
  passed=$(gh api "repos/${GITHUB_REPOSITORY:?}/commits/$head/check-runs?check_name=$CHECK&filter=latest" \
    --jq '[.check_runs[] | select(.app.slug == "github-actions" and .conclusion == "success")] | length') ||
    passed=0
  [ "$passed" -gt 0 ] && answer false "same tree as $head, which passed $CHECK"
fi

answer true "code changed"
