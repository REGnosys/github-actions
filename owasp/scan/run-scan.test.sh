#!/bin/bash
#
# Tests for run-scan.sh.
#
# Runs the real script with a stub in place of Maven that records its arguments and working
# directory, and exits with $STUB_EXIT. Run with:  bash owasp/scan/run-scan.test.sh
#
# No framework, no network, no Maven.
#
# Each check's condition is single-quoted on purpose: expect evaluates it after the run.
# shellcheck disable=SC2016

set -eu

SCRIPT="$(cd "$(dirname "$0")" && pwd)/run-scan.sh"
TMPROOT="$(mktemp -d)"
PASS=0
FAIL=0
cleanup() { rm -rf "$TMPROOT"; }
trap cleanup EXIT

STUB="$TMPROOT/mvn"
cat >"$STUB" <<'STUB'
#!/bin/sh
pwd >"$STUB_CALLS.pwd"
for a in "$@"; do printf '%s\n' "$a"; done >"$STUB_CALLS"
if [ -n "${STUB_LOG:-}" ]; then echo "$STUB_LOG"; fi
exit "${STUB_EXIT:-0}"
STUB
chmod +x "$STUB"
ROOT="$TMPROOT/repo"
FAKE_HOME="$TMPROOT/home"
mkdir -p "$ROOT/sub" "$FAKE_HOME"

# The version owasp/scan uses when its plugin-version input is empty; read by the checks.
# shellcheck disable=SC2034
VERSION="$(cat "$(dirname "$SCRIPT")/../dependency-check-version")"

# The variables owasp/scan's action.yml passes, at its default inputs apart from oss-index false,
# which needs no credentials, with NAME=demo, on a run that gets Actions secrets.
DEFAULTS=(NAME=demo GOAL=aggregate WORKING_DIRECTORY=. SUPPRESSION_FILES= OUTPUT_DIRECTORY=reports
  DATA_DIRECTORY=.dependency-check-data PLUGIN_VERSION= FAIL_ON_CVSS=7 OSS_INDEX=false
  OSS_INDEX_USERNAME= OSS_INDEX_TOKEN= NODE_AUDIT=false SCAN_DIRECTORIES= EXTRA_ARGS= UPLOAD=true
  RUN_HAS_NO_SECRETS=false)

# run_with <VAR=value>... - runs the script with exactly these variables, besides the stub's;
# sets $status, $output (its log), $args (Maven's arguments, one per line) and $outputs (what it
# wrote to $GITHUB_OUTPUT)
run_with() {
  : >"$TMPROOT/calls"; rm -f "$TMPROOT/calls.pwd"; : >"$TMPROOT/github-output"
  status=0
  output="$(cd "$ROOT" && env -i PATH="$PATH" HOME="$FAKE_HOME" GITHUB_WORKSPACE="$ROOT" \
    GITHUB_OUTPUT="$TMPROOT/github-output" MVN="$STUB" STUB_CALLS="$TMPROOT/calls" \
    "$@" bash "$SCRIPT" 2>&1)" || status=$?
  args="$(cat "$TMPROOT/calls")"
  # shellcheck disable=SC2034 # read by the checks
  outputs="$(cat "$TMPROOT/github-output")"
}
# scan [VAR=value]... - runs the script as the action does with its default inputs, overridden by
# the variables given
scan() { run_with "${DEFAULTS[@]}" "$@"; }
# expect <name> <condition>
expect() {
  if eval "$2"; then PASS=$((PASS + 1)); else
    FAIL=$((FAIL + 1)); echo "FAIL: $1 (exit $status)"; echo "$output"; echo "-- args:"; echo "$args"
  fi
}
has_arg() { printf '%s\n' "$args" | grep -qxF -- "$1"; }
lacks_arg() { ! printf '%s\n' "$args" | grep -q -- "$1"; }
logged() { printf '%s' "$output" | grep -qF -- "$1"; }
arg_count() { printf '%s\n' "$args" | grep -c .; }

scan
expect "with the default inputs and oss-index false: the version in dependency-check-version, aggregate, the shared flags, paths from the repository root, OSS Index off" \
  '[ $status -eq 0 ] && has_arg "org.owasp:dependency-check-maven:$VERSION:aggregate" && has_arg "-Dname=demo" && has_arg "-DdataDirectory=$ROOT/.dependency-check-data" && has_arg "-Dodc.outputDirectory=$ROOT/reports" && has_arg "-DautoUpdate=false" && has_arg "-Dformats=HTML" && has_arg "-DfailBuildOnCVSS=7" && has_arg "-DnodeAuditAnalyzerEnabled=false" && has_arg "-DossIndexAnalyzerEnabled=false" && lacks_arg "suppressionFiles" && lacks_arg "scanDirectory" && [ "$(arg_count)" -eq 10 ]'
expect "the resolved report directory is written for the upload" 'printf "%s\n" "$outputs" | grep -qxF "report-directory=$ROOT/reports"'

scan GOAL=check PLUGIN_VERSION=12.3.0 FAIL_ON_CVSS=9.5 WORKING_DIRECTORY=sub DATA_DIRECTORY=nvd
expect "goal, plugin version, threshold, data directory and working directory are applied" \
  '[ $status -eq 0 ] && has_arg "org.owasp:dependency-check-maven:12.3.0:check" && has_arg "-DfailBuildOnCVSS=9.5" && has_arg "-DdataDirectory=$ROOT/nvd" && [ "$(cat "$TMPROOT/calls.pwd")" = "$(cd "$ROOT/sub" && pwd)" ]'

scan NAME="dropwizard ext"
expect "a project name with a space stays one argument" 'has_arg "-Dname=dropwizard ext"'

scan SUPPRESSION_FILES="allow-list.xml , /etc/other.xml" SCAN_DIRECTORIES="ui,bsp-proxy" OUTPUT_DIRECTORY=out/npm
expect "suppression files, scan directories and the output directory are resolved, trimmed, absolute ones kept" \
  'has_arg "-DsuppressionFiles=$ROOT/allow-list.xml,/etc/other.xml" && has_arg "-DscanDirectory=$ROOT/ui,$ROOT/bsp-proxy" && has_arg "-Dodc.outputDirectory=$ROOT/out/npm"'

scan SUPPRESSION_FILES=$'allow-list.xml\nnpm-allow-list.xml\n' SCAN_DIRECTORIES=$'ui\nbsp-proxy' EXTRA_ARGS=$'-P regnosys\n-s settings.xml'
expect "a list written over several lines keeps every line" \
  'has_arg "-DsuppressionFiles=$ROOT/allow-list.xml,$ROOT/npm-allow-list.xml" && has_arg "-DscanDirectory=$ROOT/ui,$ROOT/bsp-proxy" && has_arg "-P" && has_arg "regnosys" && has_arg "-s" && has_arg "settings.xml"'

scan DATA_DIRECTORY="~/nvd" OUTPUT_DIRECTORY="~/reports" SUPPRESSION_FILES="~/allow-list.xml"
expect "a ~ path is from the home directory, as actions/cache and the upload read it" \
  'has_arg "-DdataDirectory=$FAKE_HOME/nvd" && has_arg "-Dodc.outputDirectory=$FAKE_HOME/reports" && has_arg "-DsuppressionFiles=$FAKE_HOME/allow-list.xml" && printf "%s\n" "$outputs" | grep -qxF "report-directory=$FAKE_HOME/reports"'

scan NODE_AUDIT=true OSS_INDEX=auto OSS_INDEX_USERNAME=user OSS_INDEX_TOKEN=s3cret
expect "node audit and OSS Index credentials are passed, and the token is masked in the log" \
  'has_arg "-DnodeAuditAnalyzerEnabled=true" && has_arg "-DossIndexAnalyzerEnabled=true" && has_arg "-DossIndexUsername=user" && has_arg "-DossIndexPassword=s3cret" && logged "-DossIndexPassword=***" && ! logged s3cret'

expect "with OSS Index on, an OSS Index error only warns" 'has_arg "-DossIndexWarnOnlyOnRemoteErrors=true"'

scan OSS_INDEX=auto OSS_INDEX_USERNAME=user OSS_INDEX_TOKEN=s3cret EXTRA_ARGS=-DossIndexWarnOnlyOnRemoteErrors=false
expect "extra-args can make an OSS Index error fail the scan, coming after the default" \
  '[ "$(printf "%s\n" "$args" | grep -n ossIndexWarnOnlyOnRemoteErrors | cut -d: -f2 | tr "\n" " ")" = "-DossIndexWarnOnlyOnRemoteErrors=true -DossIndexWarnOnlyOnRemoteErrors=false " ]'

scan EXTRA_ARGS="-P regnosys -s settings.xml"
expect "extra arguments are split on spaces" 'has_arg "-P" && has_arg "regnosys" && has_arg "-s" && has_arg "settings.xml"'

scan EXTRA_ARGS=" " SUPPRESSION_FILES=" , " SCAN_DIRECTORIES=$',\n'
expect "blank extra arguments, suppression files and scan directories add nothing" \
  '[ $status -eq 0 ] && lacks_arg "suppressionFiles" && lacks_arg "scanDirectory" && [ "$(arg_count)" -eq 10 ]'

mkdir -p "$ROOT/reports"; echo old >"$ROOT/reports/dependency-check-report.html"; echo keep >"$ROOT/reports/notes.txt"
scan
expect "a report an earlier scan left in the output directory is removed, other files kept" \
  '[ ! -e "$ROOT/reports/dependency-check-report.html" ] && [ -e "$ROOT/reports/notes.txt" ]'

scan STUB_EXIT=1
expect "a failing scan fails with Maven's status" '[ $status -eq 1 ]'

scan
expect "with OSS Index off, oss-index-outcome is success" 'printf "%s\n" "$outputs" | grep -qxF "oss-index-outcome=success"'

ON=(OSS_INDEX=auto OSS_INDEX_USERNAME=user OSS_INDEX_TOKEN=s3cret)
scan "${ON[@]}" STUB_LOG="[INFO] Finished Sonatype OSS Index Analyzer (0 seconds)"
expect "with OSS Index on and no error: oss-index-outcome success, Maven's output still in the log" \
  '[ $status -eq 0 ] && printf "%s\n" "$outputs" | grep -qxF "oss-index-outcome=success" && logged "Finished Sonatype OSS Index Analyzer" && ! logged "OSS Index failed"'
scan "${ON[@]}" STUB_LOG="[WARNING] Sonatype OSS Index is migrating to Sonatype Guide, but it looks like you're not yet using a Sonatype Guide personal access token."
expect "the migration notice every run logs is not taken for a failure" 'printf "%s\n" "$outputs" | grep -qxF "oss-index-outcome=success"'
# Lines dependency-check-maven 12.2.2 logged with ossIndexWarnOnlyOnRemoteErrors, run against an
# OSS Index that refused the connection and one that refused the credentials.
while IFS= read -r message; do
  [ -n "$message" ] || continue
  scan "${ON[@]}" STUB_LOG="$message"
  expect "OSS Index on, Maven logs '${message:0:60}': oss-index-outcome failure, with a warning, the scan's status kept" \
    '[ $status -eq 0 ] && printf "%s\n" "$outputs" | grep -qxF "oss-index-outcome=failure" && logged "::warning::OSS Index failed during the demo scan"'
done <<'MESSAGES'
[WARNING] Sonatype OSS Index / Guide had unknown error. Download failed, error downloading 'http://127.0.0.1:9/api/v3/component-report'; Connect to http://127.0.0.1:9 failed: Connection refused
[WARNING] Sonatype OSS Index / Guide has invalid credentials, disabling the analyzer.
MESSAGES
scan "${ON[@]}" STUB_EXIT=1 STUB_LOG="[WARNING] Sonatype OSS Index / Guide socket timeout"
expect "OSS Index on, an error and a finding: the scan still fails with Maven's status" '[ $status -eq 1 ] && printf "%s\n" "$outputs" | grep -qxF "oss-index-outcome=failure"'

for score in 0 10 11 11.0 6.5; do
  scan FAIL_ON_CVSS="$score"
  expect "a threshold of $score is accepted" '[ $status -eq 0 ] && has_arg "-DfailBuildOnCVSS=$score"'
done

for score in high 11.5 12 -1 7.; do
  scan FAIL_ON_CVSS="$score"
  expect "a threshold of $score stops it" '[ $status -eq 2 ] && logged "fail-on-cvss must be" && [ -z "$args" ]'
done

scan GOAL=update-only
expect "an unknown goal stops it before Maven runs" '[ $status -eq 2 ] && logged "goal must be aggregate or check" && [ -z "$args" ]'

scan NODE_AUDIT=yes
expect "a node-audit other than true or false stops it" '[ $status -eq 2 ] && logged "node-audit must be true or false" && [ -z "$args" ]'

scan UPLOAD=yes
expect "an upload other than true or false stops it" '[ $status -eq 2 ] && logged "upload must be true or false" && [ -z "$args" ]'

# oss-index, the credentials, whether GitHub gave the run no Actions secrets, and what the scan
# does: on, off, off with the notice, or stopped with the message given.
# One row per case: mode|username|token|run has no secrets|outcome.
while IFS='|' read -r mode user token no_secrets outcome; do
  [ -n "$mode" ] || continue
  scan OSS_INDEX="$mode" OSS_INDEX_USERNAME="$user" OSS_INDEX_TOKEN="$token" RUN_HAS_NO_SECRETS="$no_secrets"
  name="oss-index $mode, user '$user', token '$token', no secrets $no_secrets"
  case "$outcome" in
    on) expect "$name: OSS Index on" '[ $status -eq 0 ] && has_arg "-DossIndexAnalyzerEnabled=true" && has_arg "-DossIndexUsername=$user"' ;;
    off) expect "$name: OSS Index off" \
      '[ $status -eq 0 ] && has_arg "-DossIndexAnalyzerEnabled=false" && lacks_arg "ossIndexUsername" && ! logged "no Actions secrets"' ;;
    off-notice) expect "$name: OSS Index off, with the notice" \
      '[ $status -eq 0 ] && has_arg "-DossIndexAnalyzerEnabled=false" && logged "GitHub gives this run no Actions secrets"' ;;
    *) expect "$name: stops with \"$outcome\"" '[ $status -eq 2 ] && logged "$outcome" && [ -z "$args" ]' ;;
  esac
done <<'CASES'
auto|user|s3cret|true|on
auto|||true|off-notice
auto|||false|are the OSS Index secrets shared
auto|user||true|go together
auto||s3cret|false|go together
true|user|s3cret|false|on
true|||true|oss-index is true but no OSS Index credentials
true|||false|oss-index is true but no OSS Index credentials
true||s3cret|true|go together
false|||true|off
false|||false|off
false|user|s3cret|true|oss-index is false
false|user||false|go together
yes|user|s3cret|false|oss-index must be auto, true or false
CASES

scan RUN_HAS_NO_SECRETS=maybe
expect "a RUN_HAS_NO_SECRETS other than true or false stops it" \
  '[ $status -eq 2 ] && logged "RUN_HAS_NO_SECRETS must be true or false" && [ -z "$args" ]'

# Each input the action passes, left unset on its own, stops the script before Maven runs, rather
# than being taken as a default here.
for missing in "${DEFAULTS[@]}"; do
  var="${missing%%=*}"
  without=()
  for kept in "${DEFAULTS[@]}"; do [ "${kept%%=*}" = "$var" ] || without+=("$kept"); done
  run_with "${without[@]}"
  expect "an unset $var stops it" '[ $status -ne 0 ] && logged "$var" && [ -z "$args" ]'
done

for required in NAME GOAL WORKING_DIRECTORY OUTPUT_DIRECTORY DATA_DIRECTORY FAIL_ON_CVSS NODE_AUDIT UPLOAD OSS_INDEX RUN_HAS_NO_SECRETS; do
  scan "$required="
  expect "an empty $required stops it" '[ $status -ne 0 ] && logged "$required" && [ -z "$args" ]'
done

echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
