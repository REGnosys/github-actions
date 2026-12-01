#!/bin/sh
#
# scan-base-images.sh - scan each Dockerfile's base image with Trivy, for the base-image-scan action.
#
# For every line list-base-images.sh prints, has Trivy's vulnerability scanner report HIGH and
# CRITICAL CVEs that have a fixed version, skipping those in the allow-list: the image a
# Dockerfile's final stage is built FROM, or, with BUILD_STAGES=true, the image built from the
# earlier stage that final FROM names. Writes each report to $REPORTS (<name>.json from Trivy,
# <name>.txt one line per CVE, and <name>.build.log for a stage built), prints the .txt in a log
# group, and adds a line per image and per refused Dockerfile to $GITHUB_STEP_SUMMARY when that is
# set. Every image is scanned even after one fails, and even when the lister refuses another
# Dockerfile.
#
# Each image is judged from its JSON report, not from Trivy's exit code alone:
#   - a CVE when the report lists a vulnerability;
#   - not scanned when Trivy failed, wrote no report or one that is not JSON, or found no OS
#     packages to scan (an image whose OS Trivy cannot detect exits 0 with an empty report, which
#     would otherwise pass).
#
# With BUILD_STAGES=true, a Dockerfile whose final FROM names an earlier stage is built up to that
# stage with Docker, pulling its base image afresh, from the Dockerfile alone with no build
# context, and the image built is scanned by its ID. A stage that COPYs or ADDs a file from the
# repository fails to build, and is reported as not scanned, as is a build that takes longer than
# 20 minutes. RUN instructions the final stage adds on top of the stage are not part of that
# build; they are reported as a warning.
#
# Exits 1 when an image has such a CVE, could not be scanned, or a Dockerfile was refused. Writes
# what failed to $GITHUB_OUTPUT as `outcome`, for the Slack message: clean, or a comma-separated
# list of "fixable CVEs", "images not scanned" and "Dockerfiles refused".
#
# Run from the repository root:  REPORTS=<dir> ALLOW_LIST=<file> sh <path>/scan-base-images.sh
#
# Environment: REPORTS and ALLOW_LIST (required), DOCKERFILES (space-separated paths, globs
# expand; default Dockerfile), BUILD_STAGES (true or false, default false), TRIVY (default trivy),
# DOCKER (default docker). Needs jq, and `timeout` for the build's time limit.
#
# POSIX sh, like the other scripts in this folder.

set -eu

: "${REPORTS:?set REPORTS to the folder for the reports}"
DOCKERFILES="${DOCKERFILES:-Dockerfile}"
: "${ALLOW_LIST:?set ALLOW_LIST to the Trivy ignore file}"
TRIVY="${TRIVY:-trivy}"
DOCKER="${DOCKER:-docker}"
case "${BUILD_STAGES:-false}" in
  true) lister_option=--build-stages ;;
  false) lister_option="" ;;
  *) echo "BUILD_STAGES must be true or false, not '$BUILD_STAGES'" >&2; exit 1 ;;
esac
BUILD_TIME_LIMIT=20m

summary() {
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then echo "$1" >>"$GITHUB_STEP_SUMMARY"; fi
}

mkdir -p "$REPORTS"
# The lister prints the Dockerfiles it can read and fails for the rest, so a refused Dockerfile is
# reported without stopping the scan of every other image.
refusals="$REPORTS/refused-dockerfiles.txt"
refused=false
# DOCKERFILES is split on spaces into one argument per Dockerfile, so no path in it may hold one;
# an empty lister_option is meant to vanish.
# shellcheck disable=SC2086
images="$(sh "$(dirname "$0")/list-base-images.sh" $lister_option $DOCKERFILES 2>"$refusals")" || refused=true
if [ "$refused" = true ]; then
  cat "$refusals" >&2
  while IFS= read -r line; do summary "- :warning: refused: $line"; done <"$refusals"
fi

if command -v timeout >/dev/null 2>&1; then limit="timeout $BUILD_TIME_LIMIT"; else limit=""; fi

with_cves=""
not_scanned=""
taken=""
# A stage line is `<dockerfile> stage <stage> <final-stage RUNs>`; an image line has two fields.
while read -r dockerfile image stage final_runs; do
  [ -n "$dockerfile" ] || continue
  # A name already taken (Dockerfiles of the same name in two folders) gets a -2, -3, ... suffix,
  # or the later report would overwrite the earlier one.
  base="$(basename "$dockerfile" .dockerfile)"
  name="$base"
  n=1
  while case " $taken " in *" $name "*) true ;; *) false ;; esac; do
    n=$((n + 1))
    name="$base-$n"
  done
  taken="$taken $name"
  json="$REPORTS/$name.json"
  report="$REPORTS/$name.txt"
  build_log="$REPORTS/$name.build.log"
  image_id="$REPORTS/$name.image-id"
  # A report left by an earlier run would otherwise be read as this image's.
  rm -f "$json" "$report" "$build_log" "$image_id"

  # What to scan: the FROM image as written, or the image built from the stage it names, by ID.
  # Trivy reads a built image from the Docker daemon only, so one that was not loaded is reported
  # as not scanned rather than looked up in a registry under some name.
  build_failed=false
  if [ -n "$stage" ]; then
    shown="stage $stage, built"
    echo "::group::$name: $shown"
    if [ "${final_runs:-0}" -gt 0 ]; then
      echo "::warning::$dockerfile: its final stage runs $final_runs RUN instruction(s) on top of stage $stage, which this scan does not cover"
      summary "- :warning: \`$name\`: the final stage's $final_runs RUN instruction(s) are not scanned, only stage \`$stage\` beneath them"
    fi
    if [ -z "$limit" ]; then echo "No timeout command here, so this build has no time limit."; fi
    # The Dockerfile goes in on stdin, with no build context: the stage is built from what the
    # Dockerfile says alone, and docker reads none of the image list this loop reads from stdin.
    build_status=0
    # shellcheck disable=SC2086 # an empty $limit is meant to vanish
    $limit "$DOCKER" build --pull --target "$stage" --iidfile "$image_id" - \
      <"$dockerfile" >"$build_log" 2>&1 || build_status=$?
    if [ "$build_status" -ne 0 ] || [ ! -s "$image_id" ]; then
      build_failed=true
      cat "$build_log"
      if [ "$build_status" -eq 124 ]; then
        reason="docker build of stage $stage took longer than $BUILD_TIME_LIMIT"
      else
        reason="docker build of stage $stage failed; see $name.build.log"
      fi
    else
      target="$(cat "$image_id")"
      set -- --image-src docker
    fi
  else
    shown="$image"
    echo "::group::$name: $shown"
    target="$image"
    set --
  fi

  result=not-scanned
  if [ "$build_failed" = false ]; then
    status=0
    # stdin from /dev/null: this loop reads the image list from its own stdin, which Trivy or
    # anything it starts would otherwise consume, silently dropping the images after this one.
    "$TRIVY" image "$@" --quiet --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed \
      --ignorefile "$ALLOW_LIST" --format json --output "$json" "$target" </dev/null || status=$?
    reason="Trivy exited $status"
    if [ "$status" -eq 0 ] && [ ! -f "$json" ]; then
      reason="Trivy wrote no report"
    elif [ "$status" -eq 0 ] && ! jq empty "$json" >/dev/null 2>&1; then
      reason="Trivy wrote a report that is not JSON"
    elif [ "$status" -eq 0 ]; then
      if ! jq -e '[.Results[]? | select(.Class == "os-pkgs")] | length > 0' "$json" >/dev/null; then
        reason="Trivy found no OS packages to scan"
      elif jq -e '[.Results[]?.Vulnerabilities[]?] | length > 0' "$json" >/dev/null; then
        result=cves
      else
        result=clean
      fi
      jq -r '.Results[]?.Vulnerabilities[]? | "\(.VulnerabilityID) \(.Severity) \(.PkgName) \(.InstalledVersion) -> \(.FixedVersion) \(.Title // "")"' \
        "$json" >"$report"
      cat "$report"
    fi
  fi
  echo "::endgroup::"
  case "$result" in
    clean) summary "- :white_check_mark: \`$name\`: \`$shown\`" ;;
    cves)
      summary "- :x: \`$name\`: \`$shown\` has a fixable HIGH or CRITICAL CVE"
      with_cves="$with_cves $name" ;;
    *)
      summary "- :warning: \`$name\`: \`$shown\` could not be scanned ($reason)"
      not_scanned="$not_scanned $name" ;;
  esac
done <<EOF
$images
EOF

outcome=""
if [ -n "$with_cves" ]; then
  echo "::error::Base images with a fixable HIGH or CRITICAL CVE:$with_cves"
  outcome="fixable CVEs"
fi
if [ -n "$not_scanned" ]; then
  echo "::error::Base images Trivy could not scan (see each one's log group):$not_scanned"
  outcome="${outcome:+$outcome, }images not scanned"
fi
if [ "$refused" = true ]; then
  echo "::error::Dockerfiles whose base image could not be read (see the lines above)"
  outcome="${outcome:+$outcome, }Dockerfiles refused"
fi
if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "outcome=${outcome:-clean}" >>"$GITHUB_OUTPUT"; fi
if [ -n "$outcome" ]; then exit 1; fi
