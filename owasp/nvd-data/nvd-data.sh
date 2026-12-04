#!/bin/bash
#
# nvd-data.sh - the steps of the owasp/nvd-data action between restoring and saving the cache.
#
#   nvd-data.sh fingerprint   prints a checksum of the NVD data directory's files, or "empty"
#   nvd-data.sh update        brings the NVD data up to date with dependency-check-maven update-only
#   nvd-data.sh decide        says which save, if any, the data now needs: today, partial or none
#
# What each input means is in owasp/nvd-data's action.yml, which passes it as an environment
# variable of the same name in upper case. DATA_DIRECTORY, resolved as owasp/common.sh says, is
# needed by every command. update also needs NVD_API_KEY, PLUGIN_VERSION (may be empty),
# TIME_LIMIT and EXTRA_ARGS (may be empty); decide needs UPDATE_OUTCOME (the update step's
# outcome), CACHE_HIT (the restore's cache-hit output, may be empty), CACHE_MATCHED_KEY (the key the
# restore found, may be empty), PARTIAL_KEY (the key a partial update is saved under) and BEFORE
# (the fingerprint from before the update). MVN (default mvn) and TIMEOUT (default timeout) can
# stand in for those commands. fingerprint and decide write their answers to $GITHUB_OUTPUT when
# that is set; decide also writes partial-key, the key the partial save is to use.

set -euo pipefail

# shellcheck source-path=SCRIPTDIR source=../common.sh
. "$(dirname "${BASH_SOURCE[0]}")/../common.sh"

: "${DATA_DIRECTORY:?}"
data="$(resolve_path "$DATA_DIRECTORY")"

output() { if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "$1=$2" >>"$GITHUB_OUTPUT"; fi; echo "$1=$2"; }

# The checksum of every file's content, so a database file rewritten in the same second, or to the
# same size, still changes it.
fingerprint() {
  if [ ! -d "$data" ] || [ -z "$(ls -A "$data")" ]; then echo empty; return; fi
  (cd "$data" && find . -type f -exec cksum {} + | sort) | cksum | cut -d' ' -f1
}

case "${1:-}" in
  fingerprint)
    output fingerprint "$(fingerprint)"
    ;;

  update)
    : "${NVD_API_KEY?}" "${PLUGIN_VERSION?}" "${TIME_LIMIT:?}" "${EXTRA_ARGS?}"
    if [ -z "$NVD_API_KEY" ]; then
      echo "::error::nvd-api-key is empty: is the NVD_API_KEY secret shared with this repository?"
      exit 1
    fi
    args=(
      -B "org.owasp:dependency-check-maven:$(plugin_version "$PLUGIN_VERSION"):update-only"
      "-DdataDirectory=$data"
      -DnvdApiKeyEnvironmentVariable=NVD_API_KEY
      -DnvdApiDelay=6000
      -DnvdMaxRetryCount=30
      -DnvdApiResultsPerPage=1000
    )
    while IFS= read -r word; do args+=("$word"); done < <(split_words "$EXTRA_ARGS")
    # --kill-after: a Maven that does not stop on SIGTERM (a shutdown hook stuck closing the
    # database) is killed two minutes later, so the limit holds and the steps after this still run.
    exec "${TIMEOUT:-timeout}" --kill-after=2m "$TIME_LIMIT" "${MVN:-mvn}" "${args[@]}"
    ;;

  decide)
    : "${UPDATE_OUTCOME:?}" "${CACHE_HIT?}" "${CACHE_MATCHED_KEY?}" "${PARTIAL_KEY:?}" "${BEFORE:?}"
    after="$(fingerprint)"
    # A complete update goes under today's key, unless the restore already found it: a key cannot
    # be saved over. Other changed data (an update that failed, timed out or was cancelled
    # part-way) goes under today's partial key, one a day, so it keeps today's key free for a
    # complete update. Data that did not change is not saved again. Two runs that day that both
    # restored an older key and both stop part-way race for the partial key: the second save is
    # refused with a warning, and its progress waits for the next run.
    if [ "$UPDATE_OUTCOME" = success ]; then
      if [ "$CACHE_HIT" = true ]; then save=none; else save=today; fi
    elif [ "$after" = "$BEFORE" ]; then
      save=none
    elif [ "$CACHE_MATCHED_KEY" = "$PARTIAL_KEY" ]; then
      echo "::notice::Today's partial NVD data is already cached ($PARTIAL_KEY), so this run's progress is not saved."
      save=none
    else
      save=partial
    fi
    output save "$save"
    output partial-key "$PARTIAL_KEY"
    ;;

  *)
    echo "usage: nvd-data.sh fingerprint | update | decide" >&2
    exit 2
    ;;
esac
