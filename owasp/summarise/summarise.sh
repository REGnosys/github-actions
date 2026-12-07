#!/bin/bash
#
# summarise.sh - what a CVE scan run found, for the owasp/summarise action: a status (success or
# failure) and, on a failure, one sentence per problem, for slack-notify's status and details.
#
# Reads the step outcomes owasp/summarise's action.yml passes as NVD_DATA, NVD_UPDATE, SCANS, STEPS,
# OSS_INDEX, BASE_IMAGE_SCAN, BASE_IMAGE_SCAN_OUTCOME and JOB_STATUS; what each means is in its
# inputs. Each outcome is success, failure, cancelled or skipped. SCANS and STEPS hold one
# "name: outcome" line each, OSS_INDEX one "scan name: oss-index-outcome" line each. Writes status
# and, on a failure, details to $GITHUB_OUTPUT when that is set, prints each problem as a warning,
# and exits 0 whatever the run found. A missing input stops it with exit status 1, and a value it cannot read
# with exit status 2.

set -euo pipefail

# shellcheck source-path=SCRIPTDIR source=../common.sh
. "$(dirname "${BASH_SOURCE[0]}")/../common.sh"

is_outcome() { case "$1" in success | failure | cancelled | skipped) return 0 ;; *) return 1 ;; esac; }

: "${NVD_DATA:?}" "${NVD_UPDATE?}" "${SCANS:?}" "${STEPS?}" "${JOB_STATUS?}"
: "${OSS_INDEX?}" "${BASE_IMAGE_SCAN?}" "${BASE_IMAGE_SCAN_OUTCOME?}"
is_outcome "$NVD_DATA" || fail "nvd-data must be success, failure, cancelled or skipped, not '$NVD_DATA'"
# nvd-update none: the run did not update the data by design, and scanned a saved copy.
if [ "$NVD_DATA" = success ]; then
  is_outcome "$NVD_UPDATE" || [ "$NVD_UPDATE" = none ] ||
    fail "nvd-update must be an outcome, or none for a run that does not update, when nvd-data is success, not '$NVD_UPDATE'"
fi
case "$JOB_STATUS" in '' | success | failure | cancelled) ;; *) fail "job-status must be empty, success, failure or cancelled, not '$JOB_STATUS'" ;; esac
[ -z "$BASE_IMAGE_SCAN" ] || is_outcome "$BASE_IMAGE_SCAN" ||
  fail "base-image-scan must be empty, success, failure, cancelled or skipped, not '$BASE_IMAGE_SCAN'"
[ -z "$BASE_IMAGE_SCAN_OUTCOME" ] || [ -n "$BASE_IMAGE_SCAN" ] ||
  fail "base-image-scan-outcome needs base-image-scan, the scan's own outcome or its job's result"

# base-image-scan's outcome output: clean, or what failed, comma-separated. Empty when the scan
# stopped before judging an image.
base_image_findings=()
while IFS= read -r item || [ -n "$item" ]; do
  item="$(trim "$item")"
  case "$item" in
    '') ;;
    clean) [ "$(trim "$BASE_IMAGE_SCAN_OUTCOME")" = clean ] ||
      fail "base-image-scan-outcome cannot list clean with anything else: '$BASE_IMAGE_SCAN_OUTCOME'" ;;
    'fixable CVEs' | 'images not scanned' | 'Dockerfiles refused') base_image_findings+=("$item") ;;
    *) fail "base-image-scan-outcome must be clean, or fixable CVEs, images not scanned and Dockerfiles refused comma-separated, not '$BASE_IMAGE_SCAN_OUTCOME'" ;;
  esac
done < <(printf '%s' "$BASE_IMAGE_SCAN_OUTCOME" | tr ',' '\n')
if [ "$BASE_IMAGE_SCAN" = success ] && [ ${#base_image_findings[@]} -gt 0 ]; then
  fail "base-image-scan is success, but base-image-scan-outcome says '$BASE_IMAGE_SCAN_OUTCOME'"
fi

# read_list <input name> <text> <check> <values allowed> - sets names and outcomes from the
# "name: outcome" lines, blank lines skipped, stopping on an outcome the check command rejects
read_list() {
  names=(); outcomes=()
  local line name outcome
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    [ -n "$(trim "$line")" ] || continue
    case "$line" in *:*) ;; *) fail "each $1 line must be 'name: outcome', not '$line'" ;; esac
    name="$(trim "${line%:*}")"; outcome="$(trim "${line##*:}")"
    [ -n "$name" ] || fail "each $1 line needs a name, not '$line'"
    "$3" "$outcome" || fail "$1 '$name' must be $4, not '$outcome'"
    names+=("$name"); outcomes+=("$outcome")
  done <<<"$2"
}

# english_list <word>... - prints the words as an English list: "a", "a and b", "a, b and c"
english_list() {
  local out="$1"; shift
  while [ $# -gt 1 ]; do out="$out, $1"; shift; done
  if [ $# -eq 1 ]; then out="$out and $1"; fi
  printf '%s' "$out"
}

problems=()

# add_scans <ending for one scan> <ending for several> [name]... - adds "The x scan <one>" or
# "The x and y scans <several>" to problems, or nothing when no name is given
add_scans() {
  local one="$1" several="$2"; shift 2
  if [ $# -eq 1 ]; then problems+=("The $1 scan $one")
  elif [ $# -gt 1 ]; then problems+=("The $(english_list "$@") scans $several"); fi
}

read_list scans "$SCANS" is_outcome "success, failure, cancelled or skipped"
[ ${#names[@]} -gt 0 ] || fail "scans needs at least one 'name: outcome' line"
scan_names=("${names[@]}"); scan_outcomes=("${outcomes[@]}")
read_list steps "$STEPS" is_outcome "success, failure, cancelled or skipped"
# The ${a[@]+...} form, because bash 3.2 (macOS) takes an empty array as unset under set -u.
step_names=(${names[@]+"${names[@]}"}); step_outcomes=(${outcomes[@]+"${outcomes[@]}"})

# scan_outcome <name> - prints the outcome scans gave the scan of that name, or nothing
scan_outcome() {
  local i
  for i in "${!scan_names[@]}"; do
    if [ "${scan_names[$i]}" = "$1" ]; then printf '%s' "${scan_outcomes[$i]}"; return; fi
  done
}

# owasp/scan sets oss-index-outcome once Maven runs, so it is empty only for a scan that did not get
# that far, which the scan's own outcome already reports. A scan that succeeded always sets it, so
# an empty one there means the expression names the wrong step.
is_oss_index_outcome() { case "$1" in success | failure | '') return 0 ;; *) return 1 ;; esac; }
read_list oss-index "$OSS_INDEX" is_oss_index_outcome "success, failure or empty"
oss_index_failed=(); oss_index_seen=" "
for i in ${names[@]+"${!names[@]}"}; do
  outcome="$(scan_outcome "${names[$i]}")"
  [ -n "$outcome" ] || fail "oss-index names '${names[$i]}', which is not a scan in scans"
  case "$oss_index_seen" in *" ${names[$i]} |"*) fail "oss-index names '${names[$i]}' twice" ;; esac
  oss_index_seen="$oss_index_seen${names[$i]} | "
  case "${outcomes[$i]}" in
    failure) oss_index_failed+=("${names[$i]}") ;;
    '') [ "$outcome" != success ] ||
      fail "oss-index '${names[$i]}' is empty, but its scan succeeded, which always sets oss-index-outcome: does the expression name that scan's step?" ;;
  esac
done

failed=(); not_run=(); cancelled=()
for i in "${!scan_names[@]}"; do
  case "${scan_outcomes[$i]}" in
    failure) failed+=("${scan_names[$i]}") ;;
    skipped) not_run+=("${scan_names[$i]}") ;;
    cancelled) cancelled+=("${scan_names[$i]}") ;;
  esac
done
if [ ${#scan_names[@]} -eq 1 ]; then scan_word=scan; else scan_word=scans; fi

if [ "$NVD_DATA" = skipped ] && [ ${#not_run[@]} -eq ${#scan_names[@]} ]; then
  # Nothing ran from the NVD data step on: an earlier step failed, which the run log shows.
  # "nothing" would contradict a base image scan reported below.
  if [ -n "$BASE_IMAGE_SCAN" ]; then scanned="no dependency scan ran"; else scanned="nothing was scanned"; fi
  problems+=("The NVD data step did not run, so $scanned (see the run log)")
else
  if [ "$NVD_DATA" = skipped ]; then
    problems+=("The NVD data step did not run")
  elif [ "$NVD_DATA" = cancelled ]; then
    problems+=("The NVD data step was cancelled")
  elif [ "$NVD_DATA" = failure ]; then
    problems+=("The NVD data step failed (see its log)")
  elif [ "$NVD_UPDATE" = none ]; then
    : # not a problem; said below
  elif [ "$NVD_UPDATE" != success ] && [ $((${#failed[@]} + ${#not_run[@]} + ${#cancelled[@]})) -eq 0 ]; then
    problems+=("The NVD data update did not complete, so the $scan_word used older cached data")
  elif [ "$NVD_UPDATE" != success ]; then
    problems+=("The NVD data update did not complete")
  fi

  for i in "${!step_names[@]}"; do
    case "${step_outcomes[$i]}" in
      failure) problems+=("${step_names[$i]} failed (see its log)") ;;
      skipped) problems+=("${step_names[$i]} did not run") ;;
      cancelled) problems+=("${step_names[$i]} was cancelled") ;;
    esac
  done
  add_scans "failed: a finding at or above its CVSS threshold (see its report), or it could not run (see its log)" \
    "failed: a finding at or above the CVSS threshold (see their reports), or they could not run (see their logs)" \
    ${failed[@]+"${failed[@]}"}
  add_scans "did not run" "did not run" ${not_run[@]+"${not_run[@]}"}
  add_scans "was cancelled" "were cancelled" ${cancelled[@]+"${cancelled[@]}"}
  if [ ${#oss_index_failed[@]} -eq 1 ]; then
    problems+=("OSS Index failed during the ${oss_index_failed[0]} scan, so it has none of OSS Index's findings (see its log)")
  elif [ ${#oss_index_failed[@]} -gt 1 ]; then
    problems+=("OSS Index failed during the $(english_list "${oss_index_failed[@]}") scans, so they have none of OSS Index's findings (see their logs)")
  fi
fi

# The base image scan needs no NVD data, so it is reported whether or not the steps above ran.
case "$BASE_IMAGE_SCAN" in
  failure)
    if [ ${#base_image_findings[@]} -gt 0 ]; then
      problems+=("The base image scan failed: $(english_list "${base_image_findings[@]}") (see its reports)")
    else
      problems+=("The base image scan failed (see its log)")
    fi ;;
  skipped) problems+=("The base image scan did not run") ;;
  cancelled) problems+=("The base image scan was cancelled") ;;
esac

# A step none of the above names failed.
if [ ${#problems[@]} -eq 0 ] && [ "$JOB_STATUS" = failure ]; then
  problems+=("A step failed (see the run log)")
fi

# A run that did not update says so, whatever it found, so a failure is read against older data.
note=""
if [ "$NVD_DATA" = success ] && [ "$NVD_UPDATE" = none ]; then
  note="The $scan_word used saved NVD data, not updated by this run"
  echo "::notice::$note."
fi

if [ ${#problems[@]} -eq 0 ]; then
  output status success
else
  printf '::warning::%s\n' "${problems[@]}"
  details="${note:+$note. }$(printf '%s. ' "${problems[@]}")"
  output status failure
  output details "${details% }"
fi
