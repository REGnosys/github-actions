#!/bin/bash
#
# run-scan.sh - run one OWASP dependency-check scan, for the owasp/scan action.
#
# Runs dependency-check-maven's aggregate or check goal against the NVD data owasp/nvd-data keeps,
# with the flags every REGnosys scan shares: HTML report, fail at the CVSS threshold, no NVD update
# (owasp/nvd-data does that), the caller's suppression files, and OSS Index as OSS_INDEX says.
# Exits with Maven's status, so a finding at or above the threshold fails the step.
#
# What each input means, and its default, is in owasp/scan's action.yml, which passes each one as
# an environment variable of the same name in upper case (NAME, GOAL, WORKING_DIRECTORY,
# SUPPRESSION_FILES, OUTPUT_DIRECTORY, DATA_DIRECTORY, PLUGIN_VERSION, FAIL_ON_CVSS, OSS_INDEX,
# OSS_INDEX_USERNAME, OSS_INDEX_TOKEN, NODE_AUDIT, SCAN_DIRECTORIES, EXTRA_ARGS, UPLOAD). It also
# passes RUN_HAS_NO_SECRETS, true or false, which it works out from the run (see oss-index there).
# Every one must be set. SUPPRESSION_FILES, PLUGIN_VERSION, the two OSS Index credentials,
# SCAN_DIRECTORIES and EXTRA_ARGS may be empty; the others may not.
#
# Paths are resolved as owasp/common.sh says, apart from those inside EXTRA_ARGS (-s settings.xml),
# which Maven reads from WORKING_DIRECTORY. Optional: MVN, the Maven command (default mvn), and
# GITHUB_WORKSPACE, the repository root (default the current directory). Writes report-directory,
# the resolved OUTPUT_DIRECTORY, to $GITHUB_OUTPUT when that is set, for the upload, and
# oss-index-outcome: failure when Maven's log shows OSS Index failed, success otherwise (OSS Index
# off included).
#
# A value it cannot use stops it with exit status 2 before Maven runs, rather than being ignored:
# a goal other than aggregate or check, a boolean other than true or false, a threshold outside
# 0 to 11, or OSS Index credentials that do not fit OSS_INDEX, as action.yml's oss-index says.

set -euo pipefail

# shellcheck source-path=SCRIPTDIR source=../common.sh
. "$(dirname "${BASH_SOURCE[0]}")/../common.sh"

: "${NAME:?set NAME to the project name the report shows}" "${GOAL:?}" "${WORKING_DIRECTORY:?}"
: "${OUTPUT_DIRECTORY:?}" "${DATA_DIRECTORY:?}" "${FAIL_ON_CVSS:?}" "${NODE_AUDIT:?}" "${UPLOAD:?}"
: "${OSS_INDEX:?}" "${SUPPRESSION_FILES?}" "${PLUGIN_VERSION?}" "${OSS_INDEX_USERNAME?}"
: "${OSS_INDEX_TOKEN?}" "${SCAN_DIRECTORIES?}" "${EXTRA_ARGS?}" "${RUN_HAS_NO_SECRETS:?}"
MVN="${MVN:-mvn}"

case "$GOAL" in aggregate | check) ;; *) fail "goal must be aggregate or check, not '$GOAL'" ;; esac
case "$NODE_AUDIT" in true | false) ;; *) fail "node-audit must be true or false, not '$NODE_AUDIT'" ;; esac
case "$UPLOAD" in true | false) ;; *) fail "upload must be true or false, not '$UPLOAD'" ;; esac
case "$OSS_INDEX" in auto | true | false) ;; *) fail "oss-index must be auto, true or false, not '$OSS_INDEX'" ;; esac
case "$RUN_HAS_NO_SECRETS" in true | false) ;; *) fail "RUN_HAS_NO_SECRETS must be true or false, not '$RUN_HAS_NO_SECRETS'" ;; esac
[[ "$FAIL_ON_CVSS" =~ ^(([0-9]|10)(\.[0-9]+)?|11(\.0+)?)$ ]] || fail "fail-on-cvss must be a CVSS score from 0 to 11, not '$FAIL_ON_CVSS'"
# Whether the OSS Index analyzer runs, by the rule in the oss-index description in action.yml.
if [ -n "$OSS_INDEX_USERNAME" ] && [ -n "$OSS_INDEX_TOKEN" ]; then credentials=both
elif [ -z "$OSS_INDEX_USERNAME$OSS_INDEX_TOKEN" ]; then credentials=none
else fail "oss-index-username and oss-index-token go together: one was given without the other"; fi
case "$OSS_INDEX/$credentials" in
  auto/both | true/both) oss_index_enabled=true ;;
  false/none) oss_index_enabled=false ;;
  auto/none)
    [ "$RUN_HAS_NO_SECRETS" = true ] ||
      fail "No OSS Index credentials: are the OSS Index secrets shared with this repository? Set oss-index to false to scan without it."
    echo "::notice::GitHub gives this run no Actions secrets, so it scans without OSS Index."
    oss_index_enabled=false ;;
  true/none) fail "oss-index is true but no OSS Index credentials were given: are the OSS Index secrets shared with this repository?" ;;
  false/both) fail "oss-index is false, so oss-index-username and oss-index-token must be empty" ;;
esac

report_directory="$(resolve_path "$OUTPUT_DIRECTORY")"
args=(
  -B "org.owasp:dependency-check-maven:$(plugin_version "$PLUGIN_VERSION"):$GOAL"
  "-Dname=$NAME"
  "-DdataDirectory=$(resolve_path "$DATA_DIRECTORY")"
  "-Dodc.outputDirectory=$report_directory"
  -DautoUpdate=false
  -Dformats=HTML
  "-DfailBuildOnCVSS=$FAIL_ON_CVSS"
  "-DnodeAuditAnalyzerEnabled=$NODE_AUDIT"
)
suppression_files="$(resolve_paths "$SUPPRESSION_FILES")"
if [ -n "$suppression_files" ]; then args+=("-DsuppressionFiles=$suppression_files"); fi
if [ "$oss_index_enabled" = true ]; then
  # An OSS Index outage warns rather than failing every scan that day; -DossIndexWarnOnlyOnRemoteErrors=false
  # in EXTRA_ARGS, which comes later, wins.
  args+=(-DossIndexAnalyzerEnabled=true "-DossIndexUsername=$OSS_INDEX_USERNAME" "-DossIndexPassword=$OSS_INDEX_TOKEN"
    -DossIndexWarnOnlyOnRemoteErrors=true)
else
  args+=(-DossIndexAnalyzerEnabled=false)
fi
scan_directories="$(resolve_paths "$SCAN_DIRECTORIES")"
if [ -n "$scan_directories" ]; then args+=("-DscanDirectory=$scan_directories"); fi
while IFS= read -r word; do args+=("$word"); done < <(split_words "$EXTRA_ARGS")

# A report an earlier scan left in the same directory would otherwise be uploaded as this one's
# when this scan stops before writing its own.
rm -f "$report_directory"/dependency-check-report.*
if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "report-directory=$report_directory" >>"$GITHUB_OUTPUT"; fi

cd "$(resolve_path "$WORKING_DIRECTORY")"
# The command as run, with the OSS Index token masked.
printf '%s' "$MVN"; for a in "${args[@]}"; do
  case "$a" in -DossIndexPassword=*) printf ' %s' "-DossIndexPassword=***" ;; *) printf ' %q' "$a" ;; esac
done; echo
if [ "$oss_index_enabled" = false ]; then
  output oss-index-outcome success >/dev/null
  exec "$MVN" "${args[@]}"
fi
# With OSS Index on, Maven's log is kept to tell whether OSS Index failed: with
# ossIndexWarnOnlyOnRemoteErrors the scan goes on and passes without its findings, so the log is the
# only sign. dependency-check (12.2.2, checked by running it) starts each such warning with
# "Sonatype OSS Index / Guide": "had unknown error" when it cannot be reached, "has invalid
# credentials", "socket timeout"; a later version that words them otherwise needs this updated.
log="$(mktemp)"
trap 'rm -f "$log"' EXIT
# With pipefail, the pipeline's status is Maven's when Maven fails, since tee does not.
if "$MVN" "${args[@]}" 2>&1 | tee "$log"; then status=0; else status=$?; fi
if grep -qE "Sonatype OSS Index / Guide|Failed to fetch component-report" "$log"; then
  echo "::warning::OSS Index failed during the $NAME scan, so the scan has none of its findings (see the log above)."
  output oss-index-outcome failure >/dev/null
else
  output oss-index-outcome success >/dev/null
fi
exit "$status"
