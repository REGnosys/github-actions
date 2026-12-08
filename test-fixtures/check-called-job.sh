#!/usr/bin/env bash
# Checks a job of this run that a reusable workflow ran, for the model-cve-scan tests in test.yml:
#   check-called-job.sh "caller job name / called job id" 'step:Step name=conclusion' 'log:text' ...
# Each step: expectation names a step and the conclusion it must have; each log: expectation is
# text the job's log must contain. Needs GH_TOKEN, GITHUB_REPOSITORY, GITHUB_RUN_ID and
# GITHUB_RUN_ATTEMPT.
set -euo pipefail
job_name=$1
shift
jobs_url="repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/attempts/$GITHUB_RUN_ATTEMPT/jobs?per_page=100"
job_id=$(gh api "$jobs_url" --jq ".jobs[] | select(.name == \"$job_name\") | .id")
if [ -z "$job_id" ]; then
  echo "::error::No job named '$job_name' in this run."
  exit 1
fi
steps=$(gh api "repos/$GITHUB_REPOSITORY/actions/jobs/$job_id" --jq '.steps[] | "\(.name)=\(.conclusion)"')
# curl, not gh api: newer gh refuses to print a log holding terminal escape sequences.
log=$(curl -sSfL -H "Authorization: Bearer $GH_TOKEN" "${GITHUB_API_URL:-https://api.github.com}/repos/$GITHUB_REPOSITORY/actions/jobs/$job_id/logs")
status=0
for want in "$@"; do
  case "$want" in
    step:*)
      want=${want#step:}
      if ! printf '%s\n' "$steps" | grep -qxF -- "$want"; then
        echo "::error::$job_name: expected the step $want; its steps were:"
        printf '%s\n' "$steps"
        status=1
      fi
      ;;
    log:*)
      want=${want#log:}
      if ! printf '%s\n' "$log" | grep -qF -- "$want"; then
        echo "::error::$job_name: expected its log to contain '$want'."
        status=1
      fi
      ;;
    *) echo "::error::unknown expectation '$want'"; exit 2 ;;
  esac
done
exit "$status"
