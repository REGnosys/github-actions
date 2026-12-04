#!/bin/bash
#
# run-scan.sh - run one OWASP dependency-check scan, for the owasp/scan action.
#
# Runs dependency-check-maven's aggregate or check goal against the NVD data owasp/nvd-data keeps,
# with the flags every REGnosys scan shares: HTML report, fail at CVSS FAIL_ON_CVSS, no NVD update
# (owasp/nvd-data does that), the caller's suppression files, and OSS Index when credentials are
# given. Exits with Maven's status, so a finding at or above the threshold fails the step.
#
# Environment (paths are from the repository root, $GITHUB_WORKSPACE, unless absolute):
#   NAME (required)          the report's project name
#   GOAL                     aggregate (default) or check
#   WORKING_DIRECTORY        where Maven runs (default .)
#   SUPPRESSION_FILES        comma-separated suppression files (default none)
#   OUTPUT_DIRECTORY         where the report goes (default reports)
#   DATA_DIRECTORY           the NVD data (default .dependency-check-data)
#   PLUGIN_VERSION           dependency-check-maven version (default 12.2.2)
#   FAIL_ON_CVSS             CVSS score that fails the scan, 0 to 11 (default 7)
#   OSS_INDEX_USERNAME, OSS_INDEX_TOKEN   both or neither; with both, the OSS Index analyzer runs
#   NODE_AUDIT               true or false (default false): the npm audit analyzer
#   SCAN_DIRECTORY           comma-separated extra folders to scan, such as non-Maven npm projects
#   EXTRA_ARGS               further Maven arguments, split on spaces
#   MVN                      the Maven command (default mvn)
#
# A value it cannot use (an unknown goal, a boolean other than true or false, a threshold that is
# not a number, one OSS Index credential without the other) stops it before Maven runs, rather
# than being ignored.

set -euo pipefail

fail() { echo "::error::$1" >&2; exit 2; }

: "${NAME:?set NAME to the project name the report shows}"
GOAL="${GOAL:-aggregate}"
WORKING_DIRECTORY="${WORKING_DIRECTORY:-.}"
SUPPRESSION_FILES="${SUPPRESSION_FILES:-}"
OUTPUT_DIRECTORY="${OUTPUT_DIRECTORY:-reports}"
DATA_DIRECTORY="${DATA_DIRECTORY:-.dependency-check-data}"
PLUGIN_VERSION="${PLUGIN_VERSION:-12.2.2}"
FAIL_ON_CVSS="${FAIL_ON_CVSS:-7}"
OSS_INDEX_USERNAME="${OSS_INDEX_USERNAME:-}"
OSS_INDEX_TOKEN="${OSS_INDEX_TOKEN:-}"
NODE_AUDIT="${NODE_AUDIT:-false}"
SCAN_DIRECTORY="${SCAN_DIRECTORY:-}"
EXTRA_ARGS="${EXTRA_ARGS:-}"
MVN="${MVN:-mvn}"
ROOT="${GITHUB_WORKSPACE:-$PWD}"

case "$GOAL" in aggregate | check) ;; *) fail "goal must be aggregate or check, not '$GOAL'" ;; esac
case "$NODE_AUDIT" in true | false) ;; *) fail "node-audit must be true or false, not '$NODE_AUDIT'" ;; esac
[[ "$FAIL_ON_CVSS" =~ ^([0-9]|10|11)(\.[0-9]+)?$ ]] || fail "fail-on-cvss must be a CVSS score from 0 to 11, not '$FAIL_ON_CVSS'"
if { [ -n "$OSS_INDEX_USERNAME" ] && [ -z "$OSS_INDEX_TOKEN" ]; } || { [ -z "$OSS_INDEX_USERNAME" ] && [ -n "$OSS_INDEX_TOKEN" ]; }; then
  fail "oss-index-username and oss-index-token go together: one was given without the other"
fi

# absolute <path> - the path from the repository root, unless it is absolute already
absolute() { case "$1" in /*) printf '%s' "$1" ;; *) printf '%s/%s' "$ROOT" "$1" ;; esac; }
# absolute_list <comma-separated paths>
absolute_list() {
  local out="" item
  IFS=',' read -ra items <<<"$1"
  for item in "${items[@]}"; do
    item="${item#"${item%%[![:space:]]*}"}"; item="${item%"${item##*[![:space:]]}"}"
    [ -n "$item" ] || continue
    out="${out:+$out,}$(absolute "$item")"
  done
  printf '%s' "$out"
}

args=(
  -B "org.owasp:dependency-check-maven:$PLUGIN_VERSION:$GOAL"
  "-Dname=$NAME"
  "-DdataDirectory=$(absolute "$DATA_DIRECTORY")"
  "-Dodc.outputDirectory=$(absolute "$OUTPUT_DIRECTORY")"
  -DautoUpdate=false
  -Dformats=HTML
  "-DfailBuildOnCVSS=$FAIL_ON_CVSS"
  "-DnodeAuditAnalyzerEnabled=$NODE_AUDIT"
)
if [ -n "$SUPPRESSION_FILES" ]; then args+=("-DsuppressionFiles=$(absolute_list "$SUPPRESSION_FILES")"); fi
if [ -n "$OSS_INDEX_USERNAME" ]; then
  args+=(-DossIndexAnalyzerEnabled=true "-DossIndexUsername=$OSS_INDEX_USERNAME" "-DossIndexPassword=$OSS_INDEX_TOKEN")
else
  args+=(-DossIndexAnalyzerEnabled=false)
fi
if [ -n "$SCAN_DIRECTORY" ]; then args+=("-DscanDirectory=$(absolute_list "$SCAN_DIRECTORY")"); fi
if [ -n "$EXTRA_ARGS" ]; then
  read -ra extra <<<"$EXTRA_ARGS"
  args+=("${extra[@]}")
fi

cd "$(absolute "$WORKING_DIRECTORY")"
# The command as run, with the OSS Index token masked.
printf '%s' "$MVN"; for a in "${args[@]}"; do
  case "$a" in -DossIndexPassword=*) printf ' %s' "-DossIndexPassword=***" ;; *) printf ' %q' "$a" ;; esac
done; echo
exec "$MVN" "${args[@]}"
