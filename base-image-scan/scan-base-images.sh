#!/bin/sh
#
# scan-base-images.sh - scan each Dockerfile's base image with Trivy, for the base-image-scan action.
#
# For every image list-base-images.sh prints, has Trivy's vulnerability scanner report HIGH and
# CRITICAL CVEs that have a fixed version, skipping those in the allow-list. Writes each report to
# $REPORTS (<name>.json from Trivy, <name>.txt one line per CVE), prints the .txt in a log group,
# and adds a line per image and per refused Dockerfile to $GITHUB_STEP_SUMMARY when that is set.
# Every image is scanned even after one fails, and even when the lister refuses another Dockerfile.
#
# Each image is judged from its JSON report, not from Trivy's exit code alone:
#   - a CVE when the report lists a vulnerability;
#   - not scanned when Trivy failed, wrote no report or one that is not JSON, or found no OS
#     packages to scan (an image whose OS Trivy cannot detect exits 0 with an empty report, which
#     would otherwise pass).
#
# Exits 1 when an image has such a CVE, could not be scanned, or a Dockerfile was refused. Writes
# what failed to $GITHUB_OUTPUT as `outcome`, for the Slack message: clean, or a comma-separated
# list of "fixable CVEs", "images not scanned" and "Dockerfiles refused".
#
# Run from the repository root:  REPORTS=<dir> ALLOW_LIST=<file> sh <path>/scan-base-images.sh
#
# Environment: REPORTS and ALLOW_LIST (required), DOCKERFILES (space-separated paths, globs
# expand; default Dockerfile), TRIVY (default trivy). Needs jq.
#
# POSIX sh, like the other scripts in this folder.

set -eu

: "${REPORTS:?set REPORTS to the folder for the reports}"
DOCKERFILES="${DOCKERFILES:-Dockerfile}"
: "${ALLOW_LIST:?set ALLOW_LIST to the Trivy ignore file}"
TRIVY="${TRIVY:-trivy}"

summary() {
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then echo "$1" >>"$GITHUB_STEP_SUMMARY"; fi
}

mkdir -p "$REPORTS"
# The lister prints the Dockerfiles it can read and fails for the rest, so a refused Dockerfile is
# reported without stopping the scan of every other image.
refusals="$REPORTS/refused-dockerfiles.txt"
refused=false
# DOCKERFILES is split on spaces into one argument per Dockerfile, so no path in it may hold one.
# shellcheck disable=SC2086
images="$(sh "$(dirname "$0")/list-base-images.sh" $DOCKERFILES 2>"$refusals")" || refused=true
if [ "$refused" = true ]; then
  cat "$refusals" >&2
  while IFS= read -r line; do summary "- :warning: refused: $line"; done <"$refusals"
fi

with_cves=""
not_scanned=""
taken=""
while read -r dockerfile image; do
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
  # A report left by an earlier run would otherwise be read as this image's.
  rm -f "$json" "$report"
  echo "::group::$name: $image"
  status=0
  # stdin from /dev/null: this loop reads the image list from its own stdin, which Trivy or
  # anything it starts would otherwise consume, silently dropping the images after this one.
  "$TRIVY" image --quiet --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed \
    --ignorefile "$ALLOW_LIST" --format json --output "$json" "$image" </dev/null || status=$?
  result=not-scanned
  reason="Trivy exited $status"
  if [ "$status" -eq 0 ] && [ ! -f "$json" ]; then reason="Trivy wrote no report"; fi
  if [ "$status" -eq 0 ] && [ -f "$json" ] && ! jq empty "$json" >/dev/null 2>&1; then
    reason="Trivy wrote a report that is not JSON"
  elif [ "$status" -eq 0 ] && [ -f "$json" ]; then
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
  echo "::endgroup::"
  case "$result" in
    clean) summary "- :white_check_mark: \`$name\`: \`$image\`" ;;
    cves)
      summary "- :x: \`$name\`: \`$image\` has a fixable HIGH or CRITICAL CVE"
      with_cves="$with_cves $name" ;;
    *)
      summary "- :warning: \`$name\`: \`$image\` could not be scanned ($reason)"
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
