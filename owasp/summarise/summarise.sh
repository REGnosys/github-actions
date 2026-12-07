#!/bin/bash
#
# summarise.sh - what a CVE scan run found, for the owasp/summarise action: a status (success or
# failure) and, on a failure, one sentence per problem, for slack-notify's status and details.
#
# Reads the step outcomes owasp/summarise's action.yml passes as NVD_DATA, NVD_UPDATE, SCANS, STEPS
# and JOB_STATUS; what each means is in its inputs. Each outcome is success, failure, cancelled or
# skipped. SCANS and STEPS hold one "name: outcome" line each. Writes status and, on a failure,
# details to $GITHUB_OUTPUT when that is set, prints each problem as a warning, and exits 0
# whatever the run found. A value it cannot read stops it with exit status 2 instead.

set -euo pipefail

fail() { echo "::error::$1" >&2; exit 2; }
output() { if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "$1=$2" >>"$GITHUB_OUTPUT"; fi; echo "$1=$2"; }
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
    [ -n "${line//[[:space:]]/}" ] || continue
    case "$line" in *:*) ;; *) fail "each $1 line must be 'name: outcome', not '$line'" ;; esac
    name="${line%:*}"; outcome="${line##*:}"
    name="${name#"${name%%[![:space:]]*}"}"; name="${name%"${name##*[![:space:]]}"}"
    outcome="${outcome//[[:space:]]/}"
    [ -n "$name" ] || fail "a $1 line has no name: '$line'"
    is_outcome "$outcome" || fail "$1 '$name' must be success, failure, cancelled or skipped, not '$outcome'"
    names+=("$name"); outcomes+=("$outcome")
  done <<<"$2"
}

# join <word>... - "a", "a and b", "a, b and c"
join() {
  if [ $# -eq 1 ]; then printf '%s' "$1"; return; fi
  local all=("$@") last="${*: -1}"
  local IFS=,; local head="${all[*]:0:$#-1}"
  printf '%s and %s' "${head//,/, }" "$last"
}

read_list steps "$STEPS"; step_names=(${names[@]+"${names[@]}"}); step_outcomes=(${outcomes[@]+"${outcomes[@]}"})
read_list scans "$SCANS"
[ ${#names[@]} -gt 0 ] || fail "scans needs at least one 'name: outcome' line"
scan_names=("${names[@]}"); scan_outcomes=("${outcomes[@]}")

problems=()
if [ "$NVD_DATA" = skipped ]; then
  # The NVD data step comes first, so it is skipped only when a step before it failed.
  problems+=("A step before the NVD data step failed, so nothing was scanned (see the run log)")
else
  failed=(); not_run=()
  for i in "${!scan_names[@]}"; do
    case "${scan_outcomes[$i]}" in
      failure) failed+=("${scan_names[$i]}") ;;
      skipped | cancelled) not_run+=("${scan_names[$i]}") ;;
    esac
  done

  if [ "$NVD_DATA" != success ]; then
    problems+=("The NVD data step failed (see its log)")
  elif [ "$NVD_UPDATE" != success ]; then
    if [ $((${#failed[@]} + ${#not_run[@]})) -eq 0 ]; then
      if [ ${#scan_names[@]} -eq 1 ]; then problems+=("The NVD data update did not complete, so the scan used older cached data")
      else problems+=("The NVD data update did not complete, so the scans used older cached data"); fi
    else
      problems+=("The NVD data update did not complete")
    fi
  fi

  for i in "${!step_names[@]}"; do
    case "${step_outcomes[$i]}" in
      failure) problems+=("${step_names[$i]} failed (see its log)") ;;
      skipped) problems+=("${step_names[$i]} did not run") ;;
      cancelled) problems+=("${step_names[$i]} was cancelled") ;;
    esac
  done

  if [ ${#failed[@]} -eq 1 ]; then
    problems+=("The ${failed[0]} scan failed: a finding at or above its CVSS threshold (see its report), or it could not run (see its log)")
  elif [ ${#failed[@]} -gt 1 ]; then
    problems+=("The $(join "${failed[@]}") scans failed: a finding at or above the CVSS threshold (see their reports), or they could not run (see their logs)")
  fi
  if [ ${#not_run[@]} -eq 1 ]; then
    problems+=("The ${not_run[0]} scan did not run")
  elif [ ${#not_run[@]} -gt 1 ]; then
    problems+=("The $(join "${not_run[@]}") scans did not run")
  fi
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
