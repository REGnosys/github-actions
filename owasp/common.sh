# shellcheck shell=bash
# common.sh - what the owasp scripts share: how a path input is resolved, how a list input is
# split, which version an empty plugin-version means, and how they stop and write outputs.
# Sourced by bash, not run.

OWASP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="${GITHUB_WORKSPACE:-$PWD}"

# resolve_path <path> - prints the path as actions/cache reads a path input: an absolute one as
# given, ~ from $HOME, anything else from the repository root. Maven, the cache and the upload so
# all name the same directory.
resolve_path() {
  case "$1" in
    /*) printf '%s' "$1" ;;
    \~) printf '%s' "$HOME" ;;
    \~/*) printf '%s/%s' "$HOME" "${1#\~/}" ;;
    *) printf '%s/%s' "$ROOT" "$1" ;;
  esac
}

# fail <message> - stops the script with the message as an error, exit status 2: a value it cannot use.
fail() { echo "::error::$1" >&2; exit 2; }

# output <name> <value> - prints name=value, and writes it to $GITHUB_OUTPUT when that is set.
output() { if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "$1=$2" >>"$GITHUB_OUTPUT"; fi; echo "$1=$2"; }

# trim <text> - prints the text without leading and trailing blanks.
trim() {
  local s="${1#"${1%%[![:space:]]*}"}"
  printf '%s' "${s%"${s##*[![:space:]]}"}"
}

# resolve_paths <list> - prints each path in the list, resolved, comma-separated. Paths are
# separated by commas or newlines, as a YAML | block writes a list; each is trimmed, and empty
# ones are dropped.
resolve_paths() {
  local out="" item
  # shellcheck disable=SC2020 # both commas and carriage returns become newlines
  while IFS= read -r item || [ -n "$item" ]; do
    item="$(trim "$item")"
    [ -n "$item" ] || continue
    out="${out:+$out,}$(resolve_path "$item")"
  done < <(printf '%s' "$1" | tr ',\r' '\n\n')
  printf '%s' "$out"
}

# split_words <text> - prints the text's words one per line, split on spaces, tabs and newlines.
split_words() {
  # shellcheck disable=SC2020 # every blank character becomes a newline
  printf '%s\n' "$1" | tr -s ' \t\r\n' '\n\n\n\n' | sed '/^$/d'
}

# plugin_version <given> - prints the given dependency-check-maven version, or, when it is empty,
# the one in owasp/dependency-check-version.
plugin_version() {
  if [ -n "$1" ]; then printf '%s' "$1"; else tr -d '[:space:]' <"$OWASP_DIR/dependency-check-version"; fi
}
