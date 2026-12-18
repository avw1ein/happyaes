#!/bin/bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Andy van Wezel
#
# The record of a passed run of a workflow (TESTING.md section 7). A run of build.yml or
# constant-time.yml that passes leaves an artifact named after the workflow and the fingerprint of the
# code it tested; a later run for the same code (a merge of a branch that passed, a commit that changes
# only documents) finds it and skips its jobs, and release.yml publishes only code that build.yml passed.
#
# The fingerprint is the SHA-256 of the list of the files of the commit with their contents (git
# ls-tree), without the documents: every *.md, .github/skills/, .claude/ and LICENSE. Those are the
# paths-ignore of build.yml; keep the two in step. Every other file counts, src/version.h included.
#
#   tools/ci_record.sh fingerprint [<commit>]     the fingerprint of the code of the commit (HEAD)
#   tools/ci_record.sh name <workflow> [<commit>] the name of the artifact that records a pass of <workflow>
#   tools/ci_record.sh passed <workflow> [<commit>]
#                                                 exit 0 if the repository has that artifact and it has not
#                                                 expired; needs gh, GH_TOKEN and GITHUB_REPOSITORY
set -eu
cd "$(dirname "$0")/.."

fingerprint() {
  git ls-tree -r --full-tree "${1:-HEAD}" |
    awk -F '\t' '$2 !~ /\.md$/ && $2 !~ /^\.github\/skills\// && $2 !~ /^\.claude\// && $2 != "LICENSE"' |
    sha256sum | cut -c1-64
}

case "${1:-}" in
  fingerprint)
    fingerprint "${2:-HEAD}" ;;
  name)
    [ -n "${2:-}" ] || { echo "ci_record: name needs a workflow" >&2; exit 2; }
    echo "ci-pass-$2-$(fingerprint "${3:-HEAD}")" ;;
  passed)
    [ -n "${2:-}" ] || { echo "ci_record: passed needs a workflow" >&2; exit 2; }
    name="ci-pass-$2-$(fingerprint "${3:-HEAD}")"
    count=$(gh api "repos/$GITHUB_REPOSITORY/actions/artifacts?name=$name&per_page=100" \
      --jq '[.artifacts[] | select(.expired | not)] | length')
    echo "ci_record: $name: $count"
    [ "$count" -gt 0 ] ;;
  *)
    echo "ci_record: fingerprint | name <workflow> | passed <workflow> (see the head of $0)" >&2
    exit 2 ;;
esac
