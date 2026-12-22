#!/usr/bin/env bash
set -euo pipefail

# Uses only GitHub's REST API (gh api). Claude Code cloud sessions reject GraphQL,
# which gh pr and gh repo view use, so those subcommands would fail closed there.
gh_bin=${GH_BIN:-gh}
if ! command -v "$gh_bin" >/dev/null 2>&1; then
  echo "GitHub CLI is required for the pre-push incoming-PR check" >&2
  exit 1
fi

# OWNER/REPO from GH_REPO ([HOST/]OWNER/REPO) or the origin remote, in SSH, HTTPS,
# or proxied form: the last two path segments name the repository.
repository_candidate() {
  local source=${GH_REPO:-}
  if [[ -z "$source" ]]; then
    source=$(git remote get-url origin) || return 1
  fi
  source=${source%/}
  source=${source%.git}
  source=${source//:/\/}
  local name=${source##*/}
  source=${source%/*}
  printf '%s/%s\n' "${source##*/}" "$name"
}

candidate=$(repository_candidate || true)
if [[ ! "$candidate" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] ||
  ! repository=$("$gh_bin" api "repos/$candidate" --jq '.full_name') ||
  [[ ! "$repository" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
  echo "unable to resolve the GitHub repository; authenticate gh before pushing" >&2
  exit 1
fi

# Only this repository's own develop -> main integration PR is outgoing; a fork's
# branch that happens to be named develop is still incoming.
if ! incoming=$(
  "$gh_bin" api --paginate "repos/$repository/pulls?state=open&per_page=100" \
    --jq '.[]
      | select(.head.ref != "develop" or .base.ref != "main"
          or .head.repo.full_name != "'"$repository"'")
      | [
          ("#" + (.number | tostring)),
          (.base.ref + " <- " + .head.ref),
          (.user.login // "unknown"),
          .title,
          .html_url
        ]
      | @tsv'
); then
  echo "unable to inspect incoming pull requests; refusing to proceed toward a push" >&2
  exit 1
fi

if [[ -n "$incoming" ]]; then
  echo "incoming pull requests must be processed before pushing:" >&2
  printf '%s\n' "$incoming" >&2
  echo "use the depscan-pr-triage skill, then rerun this check" >&2
  exit 1
fi

printf 'Pre-push PR check passed for %s: no incoming pull requests\n' "$repository"
bash "$(dirname "$0")/check-dependency-freshness.sh"
