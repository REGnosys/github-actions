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

# The inputs owasp/nvd-data's action.yml passes to each command, at its defaults.
UPDATE_INPUTS=(NVD_API_KEY=test-key PLUGIN_VERSION= TIME_LIMIT=300m EXTRA_ARGS=)
DECIDE_INPUTS=(UPDATE_OUTCOME=success PRIMARY_KEY=nvd-data-2026-12-04 CACHE_MATCHED_KEY= BEFORE=empty
  SAVE_BRANCH=default-branch EVENT_NAME=push REF_NAME=master DEFAULT_BRANCH=master)

# run_with <command> [VAR=value]... - runs the script's command with exactly these variables, besides
# the stubs'; sets $status, $output, $outputs (what it wrote to $GITHUB_OUTPUT), $mvn_args and
# $timeout_args
run_with() {
  local command="$1"; shift
  rm -f "$TMPROOT/calls.mvn" "$TMPROOT/calls.timeout"; : >"$TMPROOT/github-output"
  status=0
  output="$(cd "$ROOT" && env -i PATH="$PATH" HOME="$FAKE_HOME" GITHUB_WORKSPACE="$ROOT" \
    GITHUB_OUTPUT="$TMPROOT/github-output" MVN="$TMPROOT/mvn" TIMEOUT="$TMPROOT/timeout" \
    STUB_CALLS="$TMPROOT/calls" "$@" bash "$SCRIPT" "$command" 2>&1)" || status=$?
  outputs="$(cat "$TMPROOT/github-output")"
  mvn_args="$(cat "$TMPROOT/calls.mvn" 2>/dev/null || true)"
  # shellcheck disable=SC2034 # read by the checks
  timeout_args="$(cat "$TMPROOT/calls.timeout" 2>/dev/null || true)"
}
# nvd <command> [VAR=value]... - runs the command with DATA_DIRECTORY=nvd and its inputs at the
# action's defaults, overridden by the variables given
nvd() {
  local command="$1"; shift
  case "$command" in
    update) run_with update DATA_DIRECTORY=nvd "${UPDATE_INPUTS[@]}" "$@" ;;
    decide) run_with decide DATA_DIRECTORY=nvd "${DECIDE_INPUTS[@]}" "$@" ;;
    *) run_with "$command" DATA_DIRECTORY=nvd "$@" ;;
  esac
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

# decide: the update's outcome, the key the restore found, whether the data changed, and the save.
# One row per case: outcome|matched key|data before (first: changed since, second: unchanged)|save.
today=nvd-data-2026-12-04
while IFS='|' read -r outcome matched before save; do
  [ -n "$outcome" ] || continue
  if [ "$before" = first ]; then before="$first"; else before="$second"; fi
  nvd decide UPDATE_OUTCOME="$outcome" CACHE_MATCHED_KEY="$matched" BEFORE="$before"
  expect "an update that ended $outcome, after restoring '${matched:-nothing}', is saved: $save" \
    '[ $status -eq 0 ] && has_output "save=$save" && has_output "partial-key=$today-partial"'
done <<CASES
success||second|today
success|nvd-data-2026-12-03|second|today
success|$today-partial|second|today
success|$today|second|none
failure||first|partial
failure|nvd-data-2026-12-03|first|partial
cancelled|nvd-data-2026-12-03-partial|first|partial
failure|$today-partial|first|none
cancelled|$today|first|none
failure|nvd-data-2026-12-03|second|none
skipped||second|none
CASES

for matched in "$today" "$today-partial"; do
  nvd decide UPDATE_OUTCOME=failure CACHE_MATCHED_KEY="$matched" BEFORE="$first"
  expect "a part-way update after restoring $matched says why it is not saved" \
    'printf "%s" "$output" | grep -qF "already cached ($matched)"'
done
nvd decide UPDATE_OUTCOME=failure CACHE_MATCHED_KEY=nvd-data-2026-12-03 BEFORE="$second"
expect "an update that changed nothing is not saved, and gives no notice" '! printf "%s" "$output" | grep -qF "already cached"'

# save-branch, the run's event, branch and default branch, and whether a complete update is saved.
# One row per case: save-branch|event|ref name|default branch|save.
while IFS='|' read -r save_branch event ref default save; do
  [ -n "$save_branch" ] || continue
  nvd decide SAVE_BRANCH="$save_branch" EVENT_NAME="$event" REF_NAME="$ref" DEFAULT_BRANCH="$default"
  expect "save-branch $save_branch, a $event run on '$ref' (default branch '$default'): save $save" \
    '[ $status -eq 0 ] && has_output "save=$save"'
  if [ "$save" = none ]; then
    expect "save-branch $save_branch, a $event run on '$ref': says why it is not saved" \
      'printf "%s" "$output" | grep -qF "only runs on"'
  fi
done <<'CASES'
default-branch|push|master|master|today
default-branch|schedule|master||today
default-branch|workflow_dispatch|master|master|today
default-branch|push|11.x.x|master|none
default-branch|pull_request|12/merge|master|none
11.x.x|push|11.x.x|master|today
11.x.x|push|master|master|none
11.x.x|pull_request|12/merge|master|none
any|pull_request|12/merge|master|today
any|push|feature|master|today
CASES

nvd decide UPDATE_OUTCOME=failure CACHE_MATCHED_KEY=nvd-data-2026-12-03 BEFORE="$second" EVENT_NAME=pull_request REF_NAME=12/merge
expect "a pull request's update that changed nothing gives no save-branch notice" \
  '[ $status -eq 0 ] && has_output "save=none" && ! printf "%s" "$output" | grep -qF "only runs on"'

nvd decide EVENT_NAME=workflow_dispatch DEFAULT_BRANCH=
expect "save-branch default-branch on a run that does not name the default branch stops" \
  '[ $status -eq 2 ] && printf "%s" "$output" | grep -qF "give the branch"'

# Each input a command needs, left unset on its own, stops it.
for command in update decide; do
  if [ "$command" = update ]; then inputs=("${UPDATE_INPUTS[@]}"); else inputs=("${DECIDE_INPUTS[@]}"); fi
  for missing in "${inputs[@]}"; do
    var="${missing%%=*}"
    without=()
    for kept in "${inputs[@]}"; do [ "${kept%%=*}" = "$var" ] || without+=("$kept"); done
    run_with "$command" DATA_DIRECTORY=nvd "${without[@]}"
    expect "$command with $var unset stops" '[ $status -ne 0 ] && printf "%s" "$output" | grep -qF "$var" && [ -z "$mvn_args" ]'
  done
done
for required in UPDATE_OUTCOME PRIMARY_KEY BEFORE SAVE_BRANCH EVENT_NAME; do
  nvd decide "$required="
  expect "decide with an empty $required stops" '[ $status -ne 0 ] && printf "%s" "$output" | grep -qF "$required"'
done
run_with fingerprint
expect "fingerprint without DATA_DIRECTORY stops" '[ $status -ne 0 ] && printf "%s" "$output" | grep -qF DATA_DIRECTORY'

nvd tidy
expect "an unknown command stops it" '[ $status -eq 2 ] && printf "%s" "$output" | grep -qF usage'

echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
