#!/bin/bash
#
# Tests for nvd-data.sh.
#
# Runs the real script with stubs in place of Maven and timeout: the timeout stub records its own
# arguments and runs the command it was given, and the Maven stub records its arguments. Run with:
# bash owasp/nvd-data/nvd-data.test.sh
#
# No framework, no network, no Maven.
#
# Each check's condition is single-quoted on purpose: expect evaluates it after the run.
# shellcheck disable=SC2016

set -eu

SCRIPT="$(cd "$(dirname "$0")" && pwd)/nvd-data.sh"
TMPROOT="$(mktemp -d)"
PASS=0
FAIL=0
cleanup() { rm -rf "$TMPROOT"; }
trap cleanup EXIT

cat >"$TMPROOT/mvn" <<'STUB'
#!/bin/sh
for a in "$@"; do printf '%s\n' "$a"; done >"$STUB_CALLS.mvn"
STUB
cat >"$TMPROOT/timeout" <<'STUB'
#!/bin/sh
echo "$1 $2" >"$STUB_CALLS.timeout"
shift 2
exec "$@"
STUB
chmod +x "$TMPROOT/mvn" "$TMPROOT/timeout"
ROOT="$TMPROOT/repo"
FAKE_HOME="$TMPROOT/home"
mkdir -p "$ROOT" "$FAKE_HOME"
# shellcheck disable=SC2034 # read by the checks
VERSION="$(cat "$(dirname "$SCRIPT")/../dependency-check-version")"

# nvd <command> [VAR=value]... - runs the script's command with DATA_DIRECTORY=nvd and the update's
# inputs at the action's defaults, overridden by the variables given; sets $status, $output,
# $outputs (what it wrote to $GITHUB_OUTPUT), $mvn_args and $timeout_args
nvd() {
  local command="$1"; shift
  rm -f "$TMPROOT/calls.mvn" "$TMPROOT/calls.timeout"; : >"$TMPROOT/github-output"
  status=0
  output="$(cd "$ROOT" && env -i PATH="$PATH" HOME="$FAKE_HOME" GITHUB_WORKSPACE="$ROOT" \
    GITHUB_OUTPUT="$TMPROOT/github-output" MVN="$TMPROOT/mvn" TIMEOUT="$TMPROOT/timeout" \
    STUB_CALLS="$TMPROOT/calls" DATA_DIRECTORY=nvd NVD_API_KEY=test-key PLUGIN_VERSION= \
    TIME_LIMIT=300m EXTRA_ARGS= CACHE_MATCHED_KEY= PARTIAL_KEY=nvd-data-2026-12-04-partial \
    "$@" bash "$SCRIPT" "$command" 2>&1)" || status=$?
  outputs="$(cat "$TMPROOT/github-output")"
  mvn_args="$(cat "$TMPROOT/calls.mvn" 2>/dev/null || true)"
  # shellcheck disable=SC2034 # read by the checks
  timeout_args="$(cat "$TMPROOT/calls.timeout" 2>/dev/null || true)"
}
expect() {
  if eval "$2"; then PASS=$((PASS + 1)); else
    FAIL=$((FAIL + 1)); echo "FAIL: $1 (exit $status)"; echo "$output"; echo "-- mvn:"; echo "$mvn_args"
  fi
}
has_mvn_arg() { printf '%s\n' "$mvn_args" | grep -qxF -- "$1"; }
has_output() { printf '%s\n' "$outputs" | grep -qxF -- "$1"; }

nvd update
expect "update runs update-only at the version in dependency-check-version, on the resolved data directory, under timeout with a kill" \
  '[ $status -eq 0 ] && has_mvn_arg "org.owasp:dependency-check-maven:$VERSION:update-only" && has_mvn_arg "-DdataDirectory=$ROOT/nvd" && has_mvn_arg "-DnvdApiKeyEnvironmentVariable=NVD_API_KEY" && [ "$timeout_args" = "--kill-after=2m 300m" ]'

nvd update PLUGIN_VERSION=12.3.0 TIME_LIMIT=10m DATA_DIRECTORY="~/nvd" EXTRA_ARGS=$'-s settings.xml\n-Dhttps.proxyHost=proxy'
expect "update applies the version, time limit, a ~ data directory and multi-line extra arguments" \
  'has_mvn_arg "org.owasp:dependency-check-maven:12.3.0:update-only" && has_mvn_arg "-DdataDirectory=$FAKE_HOME/nvd" && has_mvn_arg "-s" && has_mvn_arg "settings.xml" && has_mvn_arg "-Dhttps.proxyHost=proxy" && [ "$timeout_args" = "--kill-after=2m 10m" ]'

nvd update NVD_API_KEY=
expect "update without an API key fails before Maven runs" '[ $status -eq 1 ] && printf "%s" "$output" | grep -qF "nvd-api-key is empty" && [ -z "$mvn_args" ]'

nvd fingerprint
expect "a data directory that does not exist has the fingerprint empty" '[ "$outputs" = "fingerprint=empty" ]'
mkdir -p "$ROOT/nvd"
nvd fingerprint
expect "an empty data directory has the fingerprint empty" '[ "$outputs" = "fingerprint=empty" ]'

echo aaaa >"$ROOT/nvd/odc.mv.db"
nvd fingerprint; first="${outputs#fingerprint=}"
echo bbbb >"$ROOT/nvd/odc.mv.db"
nvd fingerprint; second="${outputs#fingerprint=}"
expect "a file rewritten with other content of the same size changes the fingerprint" '[ "$first" != empty ] && [ "$first" != "$second" ]'

# decide, with the data as it now is ($second) or as it was before ($first)
nvd decide UPDATE_OUTCOME=success CACHE_HIT= BEFORE="$first"
expect "a complete update is saved under today's key, and decide hands the save its partial key" 'has_output save=today && has_output partial-key=nvd-data-2026-12-04-partial'
nvd decide UPDATE_OUTCOME=success CACHE_HIT=true BEFORE="$first"
expect "a complete update is not saved when the restore found today's key" 'has_output save=none'
nvd decide UPDATE_OUTCOME=success CACHE_HIT= CACHE_MATCHED_KEY=nvd-data-2026-12-04-partial BEFORE="$first"
expect "a complete update is saved under today's key when the restore found today's partial key" 'has_output save=today'
nvd decide UPDATE_OUTCOME=failure CACHE_HIT= BEFORE="$first"
expect "a failed update that changed the data is saved under a key of its own" 'has_output save=partial'
nvd decide UPDATE_OUTCOME=cancelled CACHE_HIT=true BEFORE="$first"
expect "a cancelled update that changed the data is saved under a key of its own" 'has_output save=partial'
nvd decide UPDATE_OUTCOME=failure CACHE_HIT= CACHE_MATCHED_KEY=nvd-data-2026-12-03 BEFORE="$first"
expect "a failed update that changed data restored from an earlier day is saved as today's partial" 'has_output save=partial'
nvd decide UPDATE_OUTCOME=failure CACHE_HIT= CACHE_MATCHED_KEY=nvd-data-2026-12-04-partial BEFORE="$first"
expect "a failed update is not saved when today's partial key was what the restore found, and it says why" \
  'has_output save=none && printf "%s" "$output" | grep -qF "already cached (nvd-data-2026-12-04-partial)"'
nvd decide UPDATE_OUTCOME=failure CACHE_HIT= BEFORE="$second"
expect "a failed update that changed nothing is not saved" 'has_output save=none'
nvd decide UPDATE_OUTCOME=skipped CACHE_HIT= BEFORE="$second"
expect "an update that did not run is not saved" 'has_output save=none'

nvd decide CACHE_HIT= BEFORE="$second"
expect "decide without UPDATE_OUTCOME stops" '[ $status -ne 0 ] && printf "%s" "$output" | grep -qF UPDATE_OUTCOME'

nvd tidy
expect "an unknown command stops it" '[ $status -eq 2 ] && printf "%s" "$output" | grep -qF usage'

echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
