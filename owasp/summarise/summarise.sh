#!/bin/bash
#
# summarise.sh - what a CVE scan run found, for the owasp/summarise action: a status (success or
# failure) and, on a failure, one sentence per problem, for slack-notify's status and details.
#
# Reads the step outcomes owasp/summarise's action.yml passes as NVD_DATA, NVD_UPDATE, SCANS, STEPS
# and JOB_STATUS; what each means is in its inputs. Each outcome is success, failure, cancelled or
# skipped. SCANS and STEPS hold one "name: outcome" line each. Writes status and, on a failure,
# details to $GITHUB_OUTPUT when that is set, prints each problem as a warning, and exits 0
# whatever the run found. A missing input stops it with exit status 1, and a value it cannot read
# with exit status 2.

set -euo pipefail

# shellcheck source-path=SCRIPTDIR source=../common.sh
. "$(dirname "${BASH_SOURCE[0]}")/../common.sh"

is_outcome() { case "$1" in success | failure | cancelled | skipped) return 0 ;; *) return 1 ;; esac; }

: "${NVD_DATA:?}" "${NVD_UPDATE?}" "${SCANS:?}" "${STEPS?}" "${JOB_STATUS?}"
is_outcome "$NVD_DATA" || fail "nvd-data must be success, failure, cancelled or skipped, not '$NVD_DATA'"
if [ "$NVD_DATA" = success ]; then
  is_outcome "$NVD_UPDATE" || fail "nvd-update must be an outcome when nvd-data is success, not '$NVD_UPDATE'"
fi
case "$JOB_STATUS" in '' | success | failure | cancelled) ;; *) fail "job-status must be empty, success, failure or cancelled, not '$JOB_STATUS'" ;; esac

# read_list <input name> <text> - sets names and outcomes from the "name: outcome" lines, blank
# lines skipped
read_list() {
  names=(); outcomes=()
  local line name outcome
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    [ -n "$(trim "$line")" ] || continue
    case "$line" in *:*) ;; *) fail "each $1 line must be 'name: outcome', not '$line'" ;; esac
    name="$(trim "${line%:*}")"; outcome="$(trim "${line##*:}")"
    [ -n "$name" ] || fail "a $1 line has no name: '$line'"
    is_outcome "$outcome" || fail "$1 '$name' must be success, failure, cancelled or skipped, not '$outcome'"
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

read_list scans "$SCANS"
[ ${#names[@]} -gt 0 ] || fail "scans needs at least one 'name: outcome' line"
scan_names=("${names[@]}"); scan_outcomes=("${outcomes[@]}")
read_list steps "$STEPS"
# The ${a[@]+...} form, because bash 3.2 (macOS) takes an empty array as unset under set -u.
step_names=(${names[@]+"${names[@]}"}); step_outcomes=(${outcomes[@]+"${outcomes[@]}"})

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
  problems+=("The NVD data step did not run, so nothing was scanned (see the run log)")
else
  if [ "$NVD_DATA" = skipped ]; then
    problems+=("The NVD data step did not run")
  elif [ "$NVD_DATA" = cancelled ]; then
    problems+=("The NVD data step was cancelled")
  elif [ "$NVD_DATA" = failure ]; then
    problems+=("The NVD data step failed (see its log)")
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
fi

# A step none of the above names failed.
if [ ${#problems[@]} -eq 0 ] && [ "$JOB_STATUS" = failure ]; then
  problems+=("A step failed (see the run log)")
fi

if [ ${#problems[@]} -eq 0 ]; then
  output status success
else
  printf '::warning::%s\n' "${problems[@]}"
  details="$(printf '%s. ' "${problems[@]}")"
  output status failure
  output details "${details% }"
fi
