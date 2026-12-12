#!/usr/bin/env bash
# Fails if a non-merge commit in BASE..HEAD has no "Signed-off-by: Name <email>" trailer.
# Commits authored by GitHub bot accounts (for example Dependabot) are skipped.
set -euo pipefail

base="${1:?usage: check-dco.sh BASE_SHA HEAD_SHA}"
head="${2:?usage: check-dco.sh BASE_SHA HEAD_SHA}"

missing=0
checked=0
while IFS= read -r sha; do
  [ -n "$sha" ] || continue
  author_email="$(git log -1 --format=%ae "$sha")"
  case "$author_email" in
    *"[bot]@users.noreply.github.com")
      echo "skip (bot author): $sha"
      continue
      ;;
  esac
  checked=$((checked + 1))
  if git log -1 --format=%B "$sha" | grep -qE '^Signed-off-by: .+ <[^<>[:space:]]+@[^<>[:space:]]+>[[:space:]]*$'; then
    echo "ok: $sha"
  else
    echo "::error::Commit $sha has no Signed-off-by line. Use 'git commit -s' (see CONTRIBUTING.md section 1)."
    missing=1
  fi
done < <(git rev-list --no-merges "${base}..${head}")

echo "Checked ${checked} commit(s)."
exit "$missing"
