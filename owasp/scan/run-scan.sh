#!/bin/bash
#
# run-scan.sh - run one OWASP dependency-check scan, for the owasp/scan action.
#
# Runs dependency-check-maven's aggregate or check goal against the NVD data owasp/nvd-data keeps,
# with the flags every REGnosys scan shares: HTML report, fail at CVSS FAIL_ON_CVSS, no NVD update
# (owasp/nvd-data does that), the caller's suppression files, and OSS Index when credentials are
# given. Exits with Maven's status, so a finding at or above the threshold fails the step.
#
# Environment, one variable per input of owasp/scan's action.yml, which holds the defaults; paths
# are from the repository root, $GITHUB_WORKSPACE, unless absolute. Each must be set, and those
# not marked "may be empty" must hold a value:
#   NAME                     the project name the report shows
#   GOAL                     aggregate or check
#   WORKING_DIRECTORY        where Maven runs
#   SUPPRESSION_FILES        comma-separated suppression files; may be empty
#   OUTPUT_DIRECTORY         where the report goes
#   DATA_DIRECTORY           the NVD data
#   PLUGIN_VERSION           dependency-check-maven version; may be empty, for the version in
#                            owasp/dependency-check-version
#   FAIL_ON_CVSS             CVSS score that fails the scan, 0 to 11
#   OSS_INDEX_USERNAME, OSS_INDEX_TOKEN   both or neither; with both, the OSS Index analyzer runs
#   NODE_AUDIT               true or false: the npm audit analyzer
#   SCAN_DIRECTORY           comma-separated extra folders to scan; may be empty
#   EXTRA_ARGS               further Maven arguments, split on spaces; may be empty
#   UPLOAD                   true or false: whether the action uploads the report (checked here)
#   MVN                      the Maven command (default mvn)
#
# A value it cannot use (an unknown goal, a boolean other than true or false, a threshold that is
# not a number, one OSS Index credential without the other) stops it before Maven runs, rather
# than being ignored.

set -euo pipefail

fail() { echo "::error::$1" >&2; exit 2; }

: "${NAME:?set NAME to the project name the report shows}" "${GOAL:?}" "${WORKING_DIRECTORY:?}"
: "${OUTPUT_DIRECTORY:?}" "${DATA_DIRECTORY:?}" "${FAIL_ON_CVSS:?}" "${NODE_AUDIT:?}" "${UPLOAD:?}"
: "${SUPPRESSION_FILES?}" "${PLUGIN_VERSION?}" "${OSS_INDEX_USERNAME?}" "${OSS_INDEX_TOKEN?}"
: "${SCAN_DIRECTORY?}" "${EXTRA_ARGS?}"
if [ -z "$PLUGIN_VERSION" ]; then PLUGIN_VERSION="$(cat "$(dirname "$0")/../dependency-check-version")"; fi
MVN="${MVN:-mvn}"
ROOT="${GITHUB_WORKSPACE:-$PWD}"

case "$GOAL" in aggregate | check) ;; *) fail "goal must be aggregate or check, not '$GOAL'" ;; esac
case "$NODE_AUDIT" in true | false) ;; *) fail "node-audit must be true or false, not '$NODE_AUDIT'" ;; esac
case "$UPLOAD" in true | false) ;; *) fail "upload must be true or false, not '$UPLOAD'" ;; esac
[[ "$FAIL_ON_CVSS" =~ ^(([0-9]|10)(\.[0-9]+)?|11(\.0+)?)$ ]] || fail "fail-on-cvss must be a CVSS score from 0 to 11, not '$FAIL_ON_CVSS'"
[ -z "$OSS_INDEX_USERNAME$OSS_INDEX_TOKEN" ] || { [ -n "$OSS_INDEX_USERNAME" ] && [ -n "$OSS_INDEX_TOKEN" ]; } ||
  fail "oss-index-username and oss-index-token go together: one was given without the other"

# absolute <path> - the path from the repository root, unless it is absolute already
absolute() { case "$1" in /*) printf '%s' "$1" ;; *) printf '%s/%s' "$ROOT" "$1" ;; esac; }
# absolute_list <comma-separated paths>
absolute_list() {
  local out="" item items
  IFS=',' read -ra items <<<"$1"
  for item in ${items[@]+"${items[@]}"}; do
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
suppression_files="$(absolute_list "$SUPPRESSION_FILES")"
if [ -n "$suppression_files" ]; then args+=("-DsuppressionFiles=$suppression_files"); fi
if [ -n "$OSS_INDEX_USERNAME" ]; then
  args+=(-DossIndexAnalyzerEnabled=true "-DossIndexUsername=$OSS_INDEX_USERNAME" "-DossIndexPassword=$OSS_INDEX_TOKEN")
else
  args+=(-DossIndexAnalyzerEnabled=false)
fi
scan_directories="$(absolute_list "$SCAN_DIRECTORY")"
if [ -n "$scan_directories" ]; then args+=("-DscanDirectory=$scan_directories"); fi
read -ra extra <<<"$EXTRA_ARGS"
# bash 3.2 (macOS) treats an empty array as unset under set -u.
args+=(${extra[@]+"${extra[@]}"})

cd "$(absolute "$WORKING_DIRECTORY")"
# The command as run, with the OSS Index token masked.
printf '%s' "$MVN"; for a in "${args[@]}"; do
  case "$a" in -DossIndexPassword=*) printf ' %s' "-DossIndexPassword=***" ;; *) printf ' %q' "$a" ;; esac
done; echo
exec "$MVN" "${args[@]}"
