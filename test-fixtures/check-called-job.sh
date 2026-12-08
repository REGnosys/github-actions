#!/usr/bin/env bash
# Checks a job of this run that a reusable workflow ran, for the model-cve-scan tests in test.yml:
#   check-called-job.sh "caller job name / called job id" 'step:Step name=conclusion' 'log:text' 'arg:word' ...
# A step: expectation names a step and the conclusion it must have; a log: one is text the job's log
# must contain; an arg: one is a whole space-separated word some line of the log must contain, such
# as one argument of the printed scan command. Needs GH_TOKEN, GITHUB_REPOSITORY, GITHUB_RUN_ID and
# GITHUB_RUN_ATTEMPT.
set -euo pipefail
job_name=$1
shift
jobs_url="repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/attempts/$GITHUB_RUN_ATTEMPT/jobs?per_page=100"
# The job's id on the first line, then one step=conclusion line per step.
id_and_steps=$(gh api "$jobs_url" | jq -r --arg name "$job_name" '.jobs[] | select(.name == $name) | (.id, (.steps[] | "\(.name)=\(.conclusion)"))')
job_id=$(head -n 1 <<<"$id_and_steps")
step_conclusions=$(tail -n +2 <<<"$id_and_steps")
if [ -z "$job_id" ]; then
  echo "::error::No job named '$job_name' in this run."
  exit 1
fi
# curl, not gh api: newer gh refuses to print a log holding terminal escape sequences.
log=$(curl -sSfL -H "Authorization: Bearer $GH_TOKEN" "${GITHUB_API_URL:-https://api.github.com}/repos/$GITHUB_REPOSITORY/actions/jobs/$job_id/logs")
# Each line with a space at both ends, so an arg: word can be matched with a space either side.
padded_log=$(sed 's/^/ /; s/$/ /' <<<"$log")
exit_status=0
for expectation in "$@"; do
  text=${expectation#*:}
  case "$expectation" in
    step:*) grep -qxF -- "$text" <<<"$step_conclusions" || {
      echo "::error::$job_name: expected the step $text; its steps were:"
      printf '%s\n' "$step_conclusions"
      exit_status=1
    } ;;
    log:*) grep -qF -- "$text" <<<"$log" || {
      echo "::error::$job_name: expected its log to contain '$text'."
      exit_status=1
    } ;;
    arg:*) grep -qF -- " $text " <<<"$padded_log" || {
      echo "::error::$job_name: expected its log to contain the word '$text'."
      exit_status=1
    } ;;
    *) echo "::error::unknown expectation '$expectation'"; exit 2 ;;
  esac
done
exit "$exit_status"
