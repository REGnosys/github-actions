#!/bin/bash
#
# Tests for summarise.sh. Run with:  bash owasp/summarise/summarise.test.sh
#
# No framework and no network: each case runs the real script and checks the status and details it
# writes to $GITHUB_OUTPUT.
#
# Each check's condition is single-quoted on purpose: expect evaluates it after the run.
# shellcheck disable=SC2016

set -eu

SCRIPT="$(cd "$(dirname "$0")" && pwd)/summarise.sh"
TMPROOT="$(mktemp -d)"
PASS=0
FAIL=0
cleanup() { rm -rf "$TMPROOT"; }
trap cleanup EXIT

# The inputs for a run with one scan that passed, the NVD data updated and the job succeeding.
DEFAULTS=(NVD_DATA=success NVD_UPDATE=success "SCANS=demo: success" STEPS= OSS_INDEX= BASE_IMAGE_SCAN=
  BASE_IMAGE_SCAN_OUTCOME= JOB_STATUS=success)

# run_with <VAR=value>... - runs the script with exactly these variables; sets $status, $output,
# $result (the status it wrote) and $details
run_with() {
  : >"$TMPROOT/github-output"
  status=0
  output="$(env -i PATH="$PATH" GITHUB_OUTPUT="$TMPROOT/github-output" "$@" bash "$SCRIPT" 2>&1)" || status=$?
  # shellcheck disable=SC2034 # read by the checks
  result="$(sed -n 's/^status=//p' "$TMPROOT/github-output")"
  # shellcheck disable=SC2034 # read by the checks
  details="$(sed -n 's/^details=//p' "$TMPROOT/github-output")"
}
# summarise [VAR=value]... - runs it with the defaults, overridden by the variables given
summarise() { run_with "${DEFAULTS[@]}" "$@"; }
warnings() { printf '%s\n' "$output" | grep -c '^::warning::'; }
# sentences <details> - how many problems the details hold: one more than the ". " between them
sentences() { echo $(($(printf '%s' "$1" | grep -o '\. ' | wc -l) + 1)); }
expect() {
  if eval "$2"; then PASS=$((PASS + 1)); else
    FAIL=$((FAIL + 1)); echo "FAIL: $1 (exit $status)"; echo "$output"
  fi
}

summarise
expect "a run where everything passed is a success with no details" '[ $status -eq 0 ] && [ "$result" = success ] && [ -z "$details" ] && ! printf "%s" "$output" | grep -q warning'

# One row per case: NVD data|update|scans (; between lines)|steps (; between lines)|job status|details.
while IFS='|' read -r nvd update scans steps job want; do
  [ -n "$nvd" ] || continue
  summarise NVD_DATA="$nvd" NVD_UPDATE="$update" SCANS="${scans//;/$'\n'}" STEPS="${steps//;/$'\n'}" JOB_STATUS="$job"
  expect "nvd $nvd/$update, scans '$scans', steps '$steps', job $job: $want" \
    '[ $status -eq 0 ] && [ "$result" = failure ] && [ "$details" = "$want" ] && [ "$(warnings)" -eq "$(sentences "$want")" ]'
done <<'CASES'
skipped||demo: skipped|The build: skipped|failure|The NVD data step did not run, so nothing was scanned (see the run log).
failure||demo: success||failure|The NVD data step failed (see its log).
cancelled||demo: cancelled||cancelled|The NVD data step was cancelled. The demo scan was cancelled.
success|failure|demo: success||success|The NVD data update did not complete, so the scan used older cached data.
success|failure|engine: success;ingest: success||success|The NVD data update did not complete, so the scans used older cached data.
success|failure|demo: failure||failure|The NVD data update did not complete. The demo scan failed: a finding at or above its CVSS threshold (see its report), or it could not run (see its log).
success|success|demo: skipped|The build: failure|failure|The build failed (see its log). The demo scan did not run.
success|failure|demo: skipped|The build: failure|failure|The NVD data update did not complete. The build failed (see its log). The demo scan did not run.
success|success|backend: success;npm: skipped|Staging the npm scan: failure|failure|Staging the npm scan failed (see its log). The npm scan did not run.
success|success|engine: failure;engine-enrich: success;ingest: failure||failure|The engine and ingest scans failed: a finding at or above the CVSS threshold (see their reports), or they could not run (see their logs).
success|success|a: failure;b: failure;c: failure||failure|The a, b and c scans failed: a finding at or above the CVSS threshold (see their reports), or they could not run (see their logs).
success|success|a: skipped;b: skipped||failure|The a and b scans did not run.
success|success|a: cancelled;b: skipped||cancelled|The b scan did not run. The a scan was cancelled.
success|success|a: cancelled;b: cancelled||cancelled|The a and b scans were cancelled.
success|success|backend: success|OSS Index for the backend scan: failure|success|OSS Index for the backend scan failed (see its log).
skipped||demo: failure||failure|The NVD data step did not run. The demo scan failed: a finding at or above its CVSS threshold (see its report), or it could not run (see its log).
success|success|rosetta: bsp: failure||failure|The rosetta: bsp scan failed: a finding at or above its CVSS threshold (see its report), or it could not run (see its log).
success|success|demo: success|The report upload: failure|failure|The report upload failed (see its log).
success|success|demo: success|The base image scan: cancelled|success|The base image scan was cancelled.
success|success|demo: success||failure|A step failed (see the run log).
CASES

summarise SCANS=$'\n  backend :  success \r\n\n npm:success\n' STEPS=$'\n'
expect "blank lines, spaces and carriage returns around names and outcomes are ignored" '[ $status -eq 0 ] && [ "$result" = success ]'

summarise SCANS="rosetta-components (bsp): failure"
expect "a scan name may hold spaces and brackets" '[ "$details" = "The rosetta-components (bsp) scan failed: a finding at or above its CVSS threshold (see its report), or it could not run (see its log)." ]'

summarise JOB_STATUS=
expect "an empty job-status adds no catch-all" '[ $status -eq 0 ] && [ "$result" = success ]'

# oss-index and the base image scan. One row per case: NVD data|scans (; between lines)|oss-index
# (; between lines)|base image scan|its outcome output|details, empty for a success.
while IFS='|' read -r nvd scans oss base base_outcome want; do
  [ -n "$nvd" ] || continue
  summarise NVD_DATA="$nvd" SCANS="${scans//;/$'\n'}" OSS_INDEX="${oss//;/$'\n'}" BASE_IMAGE_SCAN="$base" \
    BASE_IMAGE_SCAN_OUTCOME="$base_outcome" JOB_STATUS=
  if [ -z "$want" ]; then
    expect "scans '$scans', oss-index '$oss', base image $base/$base_outcome: a success" \
      '[ $status -eq 0 ] && [ "$result" = success ] && [ -z "$details" ]'
  else
    expect "scans '$scans', oss-index '$oss', base image $base/$base_outcome: $want" \
      '[ $status -eq 0 ] && [ "$result" = failure ] && [ "$details" = "$want" ] && [ "$(warnings)" -eq "$(sentences "$want")" ]'
  fi
done <<'CASES'
success|demo: success|demo: success|success|clean|
success|demo: success|demo: failure|||OSS Index failed during the demo scan, so it has none of OSS Index's findings (see its log).
success|engine: success;npm: failure|engine: failure;npm: failure|||The npm scan failed: a finding at or above its CVSS threshold (see its report), or it could not run (see its log). OSS Index failed during the engine and npm scans, so they have none of OSS Index's findings (see their logs).
success|demo: skipped|demo: |||The demo scan did not run.
success|demo: failure|demo:|||The demo scan failed: a finding at or above its CVSS threshold (see its report), or it could not run (see its log).
success|demo: cancelled|demo: |||The demo scan was cancelled.
success|demo: success||failure|fixable CVEs|The base image scan failed: fixable CVEs (see its reports).
success|demo: success||failure|fixable CVEs, images not scanned, Dockerfiles refused|The base image scan failed: fixable CVEs, images not scanned and Dockerfiles refused (see its reports).
success|demo: success||failure||The base image scan failed (see its log).
success|demo: success||failure|clean|The base image scan failed (see its log).
success|demo: success||skipped||The base image scan did not run.
success|demo: success||cancelled||The base image scan was cancelled.
skipped|demo: skipped|demo: |failure|fixable CVEs|The NVD data step did not run, so no dependency scan ran (see the run log). The base image scan failed: fixable CVEs (see its reports).
CASES

# nvd-update none: a run that scanned a saved copy without updating it. It is not a problem, but a
# failure's details say so first, and a notice says so either way.
summarise NVD_UPDATE=none
expect "a run that did not update and found nothing is a success, with a notice" \
  '[ $status -eq 0 ] && [ "$result" = success ] && [ -z "$details" ] && [ "$(warnings)" -eq 0 ] && printf "%s" "$output" | grep -qF "::notice::The scan used saved NVD data, not updated by this run."'
summarise NVD_UPDATE=none "SCANS=engine: success"$'\n'"ingest: failure" JOB_STATUS=failure
expect "a failure on a run that did not update says the data was not updated" \
  '[ "$result" = failure ] && [ "$details" = "The scans used saved NVD data, not updated by this run. The ingest scan failed: a finding at or above its CVSS threshold (see its report), or it could not run (see its log)." ] && [ "$(warnings)" -eq 1 ]'
summarise NVD_DATA=failure NVD_UPDATE=none
expect "none is not said when the NVD data step failed" '[ "$details" = "The NVD data step failed (see its log)." ]'
summarise NVD_UPDATE=none "SCANS=demo: skipped"
expect "none is not said when no scan ran" '[ "$details" = "The demo scan did not run." ] && ! printf "%s" "$output" | grep -q "::notice::"'

# Scan names that end in another's are different scans, not one named twice.
summarise "SCANS=api engine: success"$'\n'"engine: success" "OSS_INDEX=api engine: success"$'\n'"engine: failure"
expect "oss-index tells 'api engine' and 'engine' apart" \
  '[ $status -eq 0 ] && [ "$details" = "OSS Index failed during the engine scan, so it has none of OSS Index'"'"'s findings (see its log)." ]'
summarise NVD_DATA=failure "SCANS=demo: failure" "OSS_INDEX=demo: failure"
expect "an OSS Index failure is still reported when the NVD data step failed" \
  '[ "$details" = "The NVD data step failed (see its log). The demo scan failed: a finding at or above its CVSS threshold (see its report), or it could not run (see its log). OSS Index failed during the demo scan, so it has none of OSS Index'"'"'s findings (see its log)." ]'
summarise NVD_DATA=skipped NVD_UPDATE= "SCANS=demo: skipped" "OSS_INDEX=demo: "
expect "with every scan skipped, oss-index adds nothing to nothing was scanned" \
  '[ "$details" = "The NVD data step did not run, so nothing was scanned (see the run log)." ]'

# A value it cannot read stops it, rather than being reported as a pass. One row per case:
# scans|oss-index|base image scan|its outcome output|message, which names the rule.
# shellcheck disable=SC2034 # message is read by the check
while IFS='|' read -r scans oss base base_outcome message; do
  [ -n "$scans" ] || continue
  summarise SCANS="$scans" OSS_INDEX="${oss//;/$'\n'}" BASE_IMAGE_SCAN="$base" BASE_IMAGE_SCAN_OUTCOME="$base_outcome"
  expect "stops with \"$message\" (oss-index '$oss', base image $base/$base_outcome)" \
    '[ $status -eq 2 ] && printf "%s" "$output" | grep -qF "$message" && [ -z "$result" ]'
done <<'CASES'
demo: success|demo: |||oss-index 'demo' is empty, but its scan succeeded
demo: success|demo: maybe|||oss-index 'demo' must be success, failure or empty
demo: success|other: success|||oss-index names 'other', which is not a scan in scans
demo: success|demo|||each oss-index line must be
demo: success|: failure|||each oss-index line needs a name
demo: success|demo: failure;demo: success|||oss-index names 'demo' twice
demo: success||done||base-image-scan must be empty, success, failure, cancelled or skipped
demo: success|||fixable CVEs|base-image-scan-outcome needs base-image-scan
demo: success||failure|stale images|base-image-scan-outcome must be clean, or
demo: success||failure|clean, fixable CVEs|base-image-scan-outcome cannot list clean with anything else
demo: success||success|fixable CVEs|base-image-scan is success, but base-image-scan-outcome says
CASES

# A value it cannot read stops it, rather than being reported as a pass. One row per case:
# variable|value|message.
# shellcheck disable=SC2034 # message is read by the check
while IFS='|' read -r var value message; do
  [ -n "$var" ] || continue
  summarise "$var=${value//;/$'\n'}"
  expect "$var '$value' stops it" '[ $status -eq 2 ] && printf "%s" "$output" | grep -qF "$message" && [ -z "$result" ]'
done <<'CASES'
NVD_DATA|done|nvd-data must be success, failure, cancelled or skipped
NVD_UPDATE||nvd-update must be an outcome, or none
NVD_UPDATE|ok|nvd-update must be an outcome
NVD_UPDATE|skip|or none for a run that does not update
SCANS|demo|each scans line must be 'name: outcome'
SCANS|: success|each scans line needs a name
SCANS|demo: passed|scans 'demo' must be success, failure, cancelled or skipped
SCANS|demo: success;other|each scans line must be
STEPS|The build: neutral|steps 'The build' must be
JOB_STATUS|skipped|job-status must be empty, success, failure or cancelled
CASES

summarise SCANS=$'\n \n'
expect "scans with no lines stops it" '[ $status -eq 2 ] && printf "%s" "$output" | grep -qF "scans needs at least one"'

# Each input the action passes, left unset on its own, stops it.
for missing in "${DEFAULTS[@]}"; do
  var="${missing%%=*}"
  without=()
  for kept in "${DEFAULTS[@]}"; do [ "${kept%%=*}" = "$var" ] || without+=("$kept"); done
  run_with "${without[@]}"
  expect "an unset $var stops it" '[ $status -ne 0 ] && printf "%s" "$output" | grep -qF "$var" && [ -z "$result" ]'
done

echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
