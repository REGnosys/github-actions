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
# outcome), PRIMARY_KEY (today's key, the restore's cache-primary-key), CACHE_MATCHED_KEY (the key
# the restore found, may be empty), BEFORE (the fingerprint from before the update), SAVE_BRANCH,
# EVENT_NAME and REF_NAME (github.event_name and github.ref_name) and DEFAULT_BRANCH (the
# repository's default branch, empty on a scheduled run, whose event does not name it). MVN
# (default mvn) and TIMEOUT (default timeout) can stand in for those commands. fingerprint and
# decide write their answers to $GITHUB_OUTPUT when that is set; decide also writes partial-key,
# the key a partial save is to use, which it builds from PRIMARY_KEY.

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
    : "${UPDATE_OUTCOME:?}" "${PRIMARY_KEY:?}" "${CACHE_MATCHED_KEY?}" "${BEFORE:?}"
    : "${SAVE_BRANCH:?}" "${EVENT_NAME:?}" "${REF_NAME?}" "${DEFAULT_BRANCH?}"
    # Whether this run's branch saves, as save-branch says. GitHub runs a scheduled workflow on the
    # default branch, and a pull request's run is on no branch (its ref_name is N/merge).
    save_branch="$SAVE_BRANCH"
    if [ "$SAVE_BRANCH" = default-branch ] && [ "$EVENT_NAME" != schedule ]; then
      if [ -z "$DEFAULT_BRANCH" ]; then
        echo "::error::save-branch is default-branch, but a $EVENT_NAME run does not say which branch that is: give the branch's name instead." >&2
        exit 2
      fi
      save_branch="$DEFAULT_BRANCH"
    fi
    case "$SAVE_BRANCH/$EVENT_NAME" in
      any/* | default-branch/schedule) branch_saves=true ;;
      */pull_request | */pull_request_target) branch_saves=false ;;
      *) if [ "$REF_NAME" = "$save_branch" ]; then branch_saves=true; else branch_saves=false; fi ;;
    esac
    partial_key="$PRIMARY_KEY-partial"
    after="$(fingerprint)"
    # A key cannot be saved over, so each of today's two keys is written once: a complete update
    # under today's key, and data an update changed but did not finish (failed, timed out or
    # cancelled) under today's partial key, which keeps today's key free. A part-way update is
    # kept only when the restore found an earlier day's data (or none): when it found one of
    # today's keys, today's data is already cached, and the save is skipped with a notice. Data
    # that did not change is not saved again. Two runs that both restored an earlier day's data
    # and both stop part-way race for the partial key, and actions/cache refuses the later save.
    if [ "$UPDATE_OUTCOME" = success ]; then
      if [ "$CACHE_MATCHED_KEY" = "$PRIMARY_KEY" ]; then save=none; else save=today; fi
    elif [ "$after" = "$BEFORE" ]; then
      save=none
    elif [ "$CACHE_MATCHED_KEY" = "$PRIMARY_KEY" ] || [ "$CACHE_MATCHED_KEY" = "$partial_key" ]; then
      echo "::notice::Today's NVD data is already cached ($CACHE_MATCHED_KEY), so this run's part-way progress is not saved."
      save=none
    else
      save=partial
    fi
    if [ "$save" != none ] && [ "$branch_saves" = false ]; then
      echo "::notice::This run's NVD data is not saved: only runs on $save_branch save it (save-branch)."
      save=none
    fi
    output save "$save"
    output partial-key "$partial_key"
    ;;

  *)
    echo "usage: nvd-data.sh fingerprint | update | decide" >&2
    exit 2
    ;;
esac
