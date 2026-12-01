#!/bin/sh
#
# Tests for scan-base-images.sh.
#
# Runs the real script on throwaway Dockerfiles, with a stub in place of Trivy whose behaviour each
# image name picks. Run with:  sh base-image-scan/scan-base-images.test.sh
#
# POSIX sh, no test framework, no network. Needs jq, as the script does.
#
# Each check's condition is single-quoted on purpose: expect evaluates it after the run.
# shellcheck disable=SC2016

set -eu

SCRIPT="$(cd "$(dirname "$0")" && pwd)/scan-base-images.sh"
TMPROOT="$(mktemp -d)"
PASS=0
FAIL=0

cleanup() { rm -rf "$TMPROOT"; }
trap cleanup EXIT

# The stub records its arguments, then acts on the image (its last argument), writing a JSON
# report shaped like Trivy's:
#   clean:N   OS packages scanned, no vulnerability
#   cve:N     OS packages scanned, one vulnerability
#   noos:N    exits 0 with no results, as Trivy does for an image whose OS it cannot detect
#   broken:N  exits 1 without a report, as Trivy does on a pull or database error
#   silent:N  exits 0 without writing a report
#   greedy:N  reads all of stdin, then reports clean
#   sha256:built-*  an image ID the docker stub built from a stage: reports clean
#   stage:*   an image whose registry or repository is called stage: reports clean
#   truncated:N  exits 0 with a report cut off mid-JSON
#   langonly:N   exits 0 with language-package results but no OS packages
STUB="$TMPROOT/trivy"
cat >"$STUB" <<'STUB'
#!/bin/sh
echo "$*" >>"$STUB_CALLS"
out=""
while [ $# -gt 1 ]; do
  case "$1" in --output) out="$2"; shift ;; esac
  shift
done
clean='{"Metadata":{"OS":{"Family":"alpine","Name":"3.24.4"}},"Results":[{"Class":"os-pkgs","Target":"x"}]}'
case "$1" in
  clean:*) echo "$clean" >"$out" ;;
  cve:*) echo '{"Metadata":{"OS":{"Family":"alpine"}},"Results":[{"Class":"os-pkgs","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-0001","Severity":"HIGH","PkgName":"libx","InstalledVersion":"1.0","FixedVersion":"1.1"}]}]}' >"$out" ;;
  noos:*) echo '{"Metadata":{}}' >"$out" ;;
  broken:*) echo "FATAL: unable to pull" >&2; exit 1 ;;
  silent:*) : ;;
  greedy:*) cat >/dev/null; echo "$clean" >"$out" ;;
  sha256:built-*) echo "$clean" >"$out" ;;
  stage:*) echo "$clean" >"$out" ;;
  truncated:*) printf '{"Results":[{"Class":"os-pk' >"$out" ;;
  langonly:*) echo '{"Results":[{"Class":"lang-pkgs","Target":"x"}]}' >"$out" ;;
  *) exit 99 ;;
esac
STUB
chmod +x "$STUB"

# The docker stub records its arguments, keeps the Dockerfile it reads on stdin in
# $STUB_CALLS.dockerfile, and writes sha256:built-<target> to the --iidfile, unless the Dockerfile
# holds one of these comments:
#   # build: fails         exits 1 with a build error
#   # build: times out     exits 124, as `timeout` does when it stops a command
#   # build: no image id   exits 0 without writing the image ID
DOCKER_STUB="$TMPROOT/docker"
cat >"$DOCKER_STUB" <<'STUB'
#!/bin/sh
echo "docker $*" >>"$STUB_CALLS"
dockerfile="$(cat)"
printf '%s\n' "$dockerfile" >"$STUB_CALLS.dockerfile"
iidfile=""; target=""
while [ $# -gt 0 ]; do
  case "$1" in --iidfile) iidfile="$2"; shift ;; --target) target="$2"; shift ;; esac
  shift
done
case "$dockerfile" in
  *"# build: fails"*) echo "ERROR: failed to solve" >&2; exit 1 ;;
  *"# build: times out"*) exit 124 ;;
  *"# build: no image id"*) exit 0 ;;
esac
printf 'sha256:built-%s' "$target" >"$iidfile"
STUB
chmod +x "$DOCKER_STUB"

# dockerfiles <case> <image>... - a folder with one Dockerfile per image, named img1, img2, ...
dockerfiles() {
  d="$TMPROOT/$1"; shift
  mkdir -p "$d"
  i=0
  for image in "$@"; do
    i=$((i + 1))
    printf 'FROM %s\n' "$image" >"$d/img$i.dockerfile"
  done
  echo "$d"
}

# run <folder> [<Dockerfile list>] - runs the script on the folder's *.dockerfile, or on the list
# given; sets $status and $output (its log, step summary, outputs and the stub's recorded calls).
# $d.summary and $d.outputs stay for checks of their own. BUILD_STAGES is $stages, which run
# resets to false, so each call that wants stages built sets it again.
stages=false
run() {
  d="$1"
  : >"$d.calls"; rm -f "$d.summary" "$d.outputs" "$d.calls.dockerfile"
  dockerfile_list="${2:-$(for f in "$d"/*.dockerfile; do printf '%s ' "$f"; done)}"
  status=0
  output="$(cd "$d" && BUILD_STAGES="$stages" TRIVY="$STUB" DOCKER="$DOCKER_STUB" STUB_CALLS="$d.calls" DOCKERFILES="$dockerfile_list" ALLOW_LIST=allow.yaml \
    REPORTS="$d.reports" GITHUB_STEP_SUMMARY="$d.summary" GITHUB_OUTPUT="$d.outputs" sh "$SCRIPT" 2>&1)" || status=$?
  output="$output
$(cat "$d.summary" "$d.outputs" "$d.calls" 2>/dev/null || true)"
  stages=false
}

# expect <name> <condition> - counts a check, printing the run when it fails
expect() {
  if eval "$2"; then PASS=$((PASS + 1)); else
    FAIL=$((FAIL + 1)); echo "FAIL: $1 (exit $status)"; echo "$output"
  fi
}
has() { printf '%s' "$output" | grep -qF -- "$1"; }
summary_has() { grep -qF -- "$1" "$d.summary" 2>/dev/null; }

run "$(dockerfiles clean clean:1 clean:2)"
expect "clean images pass, with outcome clean" '[ $status -eq 0 ] && has ":white_check_mark: \`img2\`" && has "outcome=clean"'

run "$(dockerfiles cve clean:1 cve:1)"
expect "an image with a CVE fails and is named as one, with its CVE printed" \
  '[ $status -eq 1 ] && has "fixable HIGH or CRITICAL CVE: img2" && has "CVE-2026-0001 HIGH libx 1.0 -> 1.1" && has "outcome=fixable CVEs"'

run "$(dockerfiles broken broken:1 clean:1)"
expect "a Trivy error is reported as a failed scan" \
  '[ $status -eq 1 ] && has "could not scan (see each one'"'"'s log group): img1" && has "could not be scanned (Trivy exited 1)" && has ":white_check_mark: \`img2\`"'
expect "a Trivy error is not summarised as a CVE" '! summary_has "has a fixable HIGH or CRITICAL CVE" && ! summary_has ":x:"'
expect "a Trivy error alone gives outcome images not scanned" 'grep -qx "outcome=images not scanned" "$d.outputs"'

run "$(dockerfiles noos noos:1)"
expect "an image with no OS packages to scan is not counted as clean" \
  '[ $status -eq 1 ] && has "could not be scanned (Trivy found no OS packages to scan)" && ! summary_has ":white_check_mark:"'

d="$(dockerfiles stale silent:1)"
mkdir -p "$d.reports"; echo "STALE-REPORT" >"$d.reports/img1.txt"
echo '{"Results":[{"Class":"os-pkgs","Vulnerabilities":[{"VulnerabilityID":"STALE-REPORT"}]}]}' >"$d.reports/img1.json"
run "$d"
expect "a report from an earlier run is not read as this run's" \
  '[ $status -eq 1 ] && ! has "STALE-REPORT" && has "could not be scanned (Trivy wrote no report)"'

run "$(dockerfiles greedy greedy:1 clean:2 cve:3)"
expect "a Trivy that reads stdin does not swallow the images after it" \
  'has "clean:2" && has "cve:3" && has "fixable HIGH or CRITICAL CVE: img3"'

run "$(dockerfiles flags clean:1)"
expect "only the vulnerability scanner runs, with the allow-list and a JSON report" \
  'has "--scanners vuln" && has "--ignorefile allow.yaml" && has "--severity HIGH,CRITICAL --ignore-unfixed" && has "--format json"'

d="$(dockerfiles refused clean:1)"; printf 'FROM scratch\n' >"$d/img2.dockerfile"
run "$d"
expect "a refused Dockerfile fails the run without stopping the scan of the others" \
  '[ $status -eq 1 ] && has "clean:1" && has ":white_check_mark: \`img1\`" && has "refused:" && has "outcome=Dockerfiles refused"'

run "$(dockerfiles mixed cve:1 broken:2)"
expect "the outcome names every kind of failure" 'has "outcome=fixable CVEs, images not scanned"'

run "$(dockerfiles truncated truncated:1 clean:2)"
expect "a report that is not JSON is a failed scan, and the images after it are still scanned" \
  '[ $status -eq 1 ] && has "could not be scanned (Trivy wrote a report that is not JSON)" && has ":white_check_mark: \`img2\`" && has "outcome=images not scanned"'

run "$(dockerfiles langonly langonly:1)"
expect "an image with only language-package results is not counted as clean" \
  '[ $status -eq 1 ] && has "could not be scanned (Trivy found no OS packages to scan)" && ! summary_has ":white_check_mark:"'

d="$TMPROOT/same-name"; mkdir -p "$d/sub"
printf 'FROM cve:1\n' >"$d/Dockerfile"; printf 'FROM clean:2\n' >"$d/sub/Dockerfile"
run "$d" "$d/Dockerfile $d/sub/Dockerfile"
expect "Dockerfiles of the same name in two folders keep apart reports" \
  '[ $status -eq 1 ] && grep -q CVE-2026-0001 "$d.reports/Dockerfile.txt" && [ -f "$d.reports/Dockerfile-2.json" ] && has ":white_check_mark: \`Dockerfile-2\`"'

d="$TMPROOT/defaults"; mkdir -p "$d"; printf 'FROM clean:1\n' >"$d/Dockerfile"
: >"$d.calls"
status=0
output="$(cd "$d" && TRIVY="$STUB" STUB_CALLS="$d.calls" REPORTS="$d.reports" ALLOW_LIST=allow.yaml sh "$SCRIPT" 2>&1)" || status=$?
output="$output
$(cat "$d.calls")"
expect "with no DOCKERFILES, ./Dockerfile is scanned" \
  '[ $status -eq 0 ] && has "clean:1" && [ -f "$d.reports/Dockerfile.json" ]'

d="$TMPROOT/no-allow-list"; mkdir -p "$d"; printf 'FROM clean:1\n' >"$d/Dockerfile"
: >"$d.calls"
status=0
output="$(cd "$d" && TRIVY="$STUB" STUB_CALLS="$d.calls" REPORTS="$d.reports" sh "$SCRIPT" 2>&1)" || status=$?
expect "with no ALLOW_LIST, nothing is scanned" '[ $status -ne 0 ] && has "set ALLOW_LIST" && [ ! -s "$d.calls" ]'

d="$TMPROOT/glob"; mkdir -p "$d/df"
printf 'FROM clean:1\n' >"$d/df/a.dockerfile"; printf 'FROM cve:2\n' >"$d/df/b.dockerfile"
run "$d" "$d/df/*.dockerfile"
expect "a glob in DOCKERFILES expands, and each file keeps its own name" \
  '[ $status -eq 1 ] && has ":white_check_mark: \`a\`" && has "fixable HIGH or CRITICAL CVE: b"'

d="$TMPROOT/stage"; mkdir -p "$d"
printf 'FROM clean:1 AS base\nFROM base\n' >"$d/engine-dockerfile"
stages=true; run "$d" "$d/engine-dockerfile"
expect "with BUILD_STAGES=true, the stage is built from the Dockerfile alone and scanned by its image ID" \
  '[ $status -eq 0 ] && has "docker build --pull --target base --iidfile $d.reports/engine-dockerfile.image-id -" && grep -q "image --image-src docker .* sha256:built-base$" "$d.calls" && has ":white_check_mark: \`engine-dockerfile\`: \`stage base, built\`" && ! has "RUN instruction"'
expect "the build gets the Dockerfile on stdin and no context directory" \
  'diff "$d/engine-dockerfile" "$d.calls.dockerfile" >/dev/null && grep -q -- " -$" "$d.calls"'

d="$TMPROOT/stage-final-runs"; mkdir -p "$d"
printf 'FROM clean:1 AS base\nFROM base\nRUN apk add curl\n' >"$d/a.dockerfile"
stages=true; run "$d" "$d/a.dockerfile"
expect "RUN instructions in the final stage are reported as not scanned, without failing the scan" \
  '[ $status -eq 0 ] && has "its final stage runs 1 RUN instruction(s) on top of stage base" && summary_has "the final stage'"'"'s 1 RUN instruction(s) are not scanned"'

d="$TMPROOT/stage-off"; mkdir -p "$d"
printf 'FROM clean:1 AS base\nFROM base\n' >"$d/a.dockerfile"
run "$d" "$d/a.dockerfile"
expect "without BUILD_STAGES, a final FROM naming a stage is refused and nothing is built" \
  '[ $status -eq 1 ] && has "outcome=Dockerfiles refused" && ! has "docker build"'

d="$TMPROOT/image-named-stage"; mkdir -p "$d"
printf 'FROM stage:5000/app:1.0\n' >"$d/a.dockerfile"
run "$d" "$d/a.dockerfile"
expect "an image whose name starts with stage: is scanned as an image, not built" \
  '[ $status -eq 0 ] && grep -q "^image .* stage:5000/app:1.0$" "$d.calls" && ! has "docker build"'

d="$TMPROOT/stage-broken"; mkdir -p "$d"
printf 'FROM clean:1 AS base\n# build: fails\nFROM base\n' >"$d/broken.dockerfile"
printf 'FROM clean:2\n' >"$d/ok.dockerfile"
stages=true; run "$d" "$d/broken.dockerfile $d/ok.dockerfile"
expect "a stage that fails to build is a failed scan, its build log printed, and the others still scanned" \
  '[ $status -eq 1 ] && has "could not be scanned (docker build of stage base failed; see broken.build.log)" && has "ERROR: failed to solve" && [ -s "$d.reports/broken.build.log" ] && has ":white_check_mark: \`ok\`" && has "outcome=images not scanned" && ! grep -q "^image .*sha256:built" "$d.calls"'

d="$TMPROOT/stage-timeout"; mkdir -p "$d"
printf 'FROM clean:1 AS base\n# build: times out\nFROM base\n' >"$d/a.dockerfile"
stages=true; run "$d" "$d/a.dockerfile"
expect "a stage build that times out is reported as such" \
  '[ $status -eq 1 ] && has "could not be scanned (docker build of stage base took longer than 20m)"'

d="$TMPROOT/stage-no-id"; mkdir -p "$d"
printf 'FROM clean:1 AS base\n# build: no image id\nFROM base\n' >"$d/a.dockerfile"
stages=true; run "$d" "$d/a.dockerfile"
expect "a build that reports success but writes no image ID is a failed scan, not a scan of nothing" \
  '[ $status -eq 1 ] && has "could not be scanned (docker build of stage base failed" && ! grep -q "^image " "$d.calls"'

d="$TMPROOT/stage-bad-value"; mkdir -p "$d"; printf 'FROM clean:1\n' >"$d/a.dockerfile"
stages=True; run "$d" "$d/a.dockerfile"
expect "a BUILD_STAGES other than true or false stops the scan before anything runs" \
  '[ $status -eq 1 ] && has "BUILD_STAGES must be true or false" && [ ! -s "$d.calls" ]'

echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
