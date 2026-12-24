#!/usr/bin/env bash
# Opens an issue for a failed scheduled run, or comments on the open issue
# with the same title, so that a broken scheduled run is seen. Run by the
# report jobs of the scheduled workflows (make ci-report-failure), with
# GH_TOKEN allowed to write issues.
#
# Usage: report-failure.sh <title> <repository> <run-url>
#   title       the issue's title, which names the workflow
#   repository  owner/name, as GITHUB_REPOSITORY gives it
#   run-url     the failed run's page
set -euo pipefail

if [ "$#" -ne 3 ]; then
    echo "usage: $0 <title> <repository> <run-url>" >&2
    exit 2
fi
title=$1
repository=$2
run_url=$3

number=$(gh issue list --repo "$repository" --state open \
    --search "\"$title\" in:title" --json number --jq '.[0].number')
if [ -n "$number" ]; then
    gh issue comment "$number" --repo "$repository" \
        --body "Failed again: $run_url"
else
    gh issue create --repo "$repository" --title "$title" \
        --body "The scheduled run failed: $run_url"
fi
