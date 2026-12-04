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
exit "${STUB_EXIT:-0}"
STUB
chmod +x "$STUB"
ROOT="$TMPROOT/repo"
mkdir -p "$ROOT/sub"

# scan [VAR=value]... - runs the script with NAME=demo and the given variables; sets $status,
# $output (its log) and $args (Maven's arguments, one per line)
scan() {
  : >"$TMPROOT/calls"; rm -f "$TMPROOT/calls.pwd"
  status=0
  output="$(cd "$ROOT" && env GITHUB_WORKSPACE="$ROOT" MVN="$STUB" STUB_CALLS="$TMPROOT/calls" NAME=demo "$@" bash "$SCRIPT" 2>&1)" || status=$?
  args="$(cat "$TMPROOT/calls")"
}
# expect <name> <condition>
expect() {
  if eval "$2"; then PASS=$((PASS + 1)); else
    FAIL=$((FAIL + 1)); echo "FAIL: $1 (exit $status)"; echo "$output"; echo "-- args:"; echo "$args"
  fi
}
arg() { printf '%s\n' "$args" | grep -qxF -- "$1"; }
no_arg() { ! printf '%s\n' "$args" | grep -q -- "$1"; }

scan
expect "by default: aggregate, the shared flags, paths from the repository root, OSS Index off" \
  '[ $status -eq 0 ] && arg "org.owasp:dependency-check-maven:12.2.2:aggregate" && arg "-Dname=demo" && arg "-DdataDirectory=$ROOT/.dependency-check-data" && arg "-Dodc.outputDirectory=$ROOT/reports" && arg "-DautoUpdate=false" && arg "-Dformats=HTML" && arg "-DfailBuildOnCVSS=7" && arg "-DnodeAuditAnalyzerEnabled=false" && arg "-DossIndexAnalyzerEnabled=false" && no_arg "suppressionFiles" && no_arg "scanDirectory"'

scan GOAL=check PLUGIN_VERSION=12.3.0 FAIL_ON_CVSS=9.5 WORKING_DIRECTORY=sub
expect "goal, plugin version, threshold and working directory are applied" \
  '[ $status -eq 0 ] && arg "org.owasp:dependency-check-maven:12.3.0:check" && arg "-DfailBuildOnCVSS=9.5" && [ "$(cat "$TMPROOT/calls.pwd")" = "$(cd "$ROOT/sub" && pwd)" ]'

scan SUPPRESSION_FILES="allow-list.xml, /etc/other.xml" SCAN_DIRECTORY="ui,bsp-proxy" OUTPUT_DIRECTORY=out/npm
expect "suppression files, scan directories and the output directory are made absolute, absolute ones kept" \
  'arg "-DsuppressionFiles=$ROOT/allow-list.xml,/etc/other.xml" && arg "-DscanDirectory=$ROOT/ui,$ROOT/bsp-proxy" && arg "-Dodc.outputDirectory=$ROOT/out/npm"'

scan NODE_AUDIT=true OSS_INDEX_USERNAME=user OSS_INDEX_TOKEN=s3cret
expect "node audit and OSS Index credentials are passed, and the token is masked in the log" \
  'arg "-DnodeAuditAnalyzerEnabled=true" && arg "-DossIndexAnalyzerEnabled=true" && arg "-DossIndexUsername=user" && arg "-DossIndexPassword=s3cret" && printf "%s" "$output" | grep -qF -- "-DossIndexPassword=***" && ! printf "%s" "$output" | grep -qF s3cret'

scan EXTRA_ARGS="-P regnosys -s settings.xml"
expect "extra arguments are split on spaces" 'arg "-P" && arg "regnosys" && arg "-s" && arg "settings.xml"'

scan STUB_EXIT=1
expect "a failing scan fails with Maven's status" '[ $status -eq 1 ]'

scan GOAL=update-only
expect "an unknown goal stops it before Maven runs" '[ $status -eq 2 ] && printf "%s" "$output" | grep -qF "goal must be aggregate or check" && [ -z "$args" ]'

scan NODE_AUDIT=yes
expect "a node-audit other than true or false stops it" '[ $status -eq 2 ] && printf "%s" "$output" | grep -qF "node-audit must be true or false" && [ -z "$args" ]'

scan FAIL_ON_CVSS=high
expect "a threshold that is not a score stops it" '[ $status -eq 2 ] && printf "%s" "$output" | grep -qF "fail-on-cvss must be" && [ -z "$args" ]'

scan OSS_INDEX_USERNAME=user
expect "one OSS Index credential without the other stops it, rather than scanning without OSS Index" \
  '[ $status -eq 2 ] && printf "%s" "$output" | grep -qF "go together" && [ -z "$args" ]'

status=0
output="$(cd "$ROOT" && env -u NAME GITHUB_WORKSPACE="$ROOT" MVN="$STUB" STUB_CALLS="$TMPROOT/calls" bash "$SCRIPT" 2>&1)" || status=$?
expect "no NAME stops it" '[ $status -ne 0 ] && printf "%s" "$output" | grep -qF "NAME"'

echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
