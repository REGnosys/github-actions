#!/bin/sh
#
# Tests for list-base-images.sh.
#
# Writes throwaway Dockerfiles per case and runs the real script on them. Run with:
# sh base-image-scan/list-base-images.test.sh
#
# POSIX sh, no test framework, no network.

set -eu

SCRIPT="$(cd "$(dirname "$0")" && pwd)/list-base-images.sh"
TMPROOT="$(mktemp -d)"
PASS=0
FAIL=0

cleanup() { rm -rf "$TMPROOT"; }
trap cleanup EXIT

# new_dir <name> - an empty folder for one case's Dockerfiles
new_dir() {
  mkdir -p "${TMPROOT}/$1"
  echo "${TMPROOT}/$1"
}

# check <name> <expected exit code> <expected output fragment> <folder> - runs the script on every
# Dockerfile in the folder, in name order
check() {
  name="$1" expected_status="$2" expected_output="$3" dir="$4"
  status=0
  output="$(sh "$SCRIPT" "$dir"/*.dockerfile 2>&1)" || status=$?
  if [ "$status" -eq "$expected_status" ] && printf '%s' "$output" | grep -qF -- "$expected_output"; then
    PASS=$((PASS + 1))
  else
    FAIL=$((FAIL + 1))
    echo "FAIL: $name (exit $status, expected $expected_status)"
    echo "$output"
  fi
}

d="$(new_dir single)"
printf 'FROM eclipse-temurin:21-jre-alpine\nCOPY app.jar app.jar\n' >"$d/user.dockerfile"
check "a single-stage Dockerfile lists its image" 0 "$d/user.dockerfile eclipse-temurin:21-jre-alpine" "$d"

d="$(new_dir multi-stage)"
printf 'FROM node:24-alpine AS build\nRUN npm ci\n\nFROM nginx:alpine\nCOPY --from=build /app /html\n' >"$d/ui.dockerfile"
check "a multi-stage Dockerfile lists the final stage only" 0 "$d/ui.dockerfile nginx:alpine" "$d"

d="$(new_dir platform)"
printf 'from --platform=linux/amd64 alpine:3.22@sha256:abc as base\n' >"$d/curl.dockerfile"
check "a --platform flag, a digest and lower case are handled" 0 "$d/curl.dockerfile alpine:3.22@sha256:abc" "$d"

d="$(new_dir arg-before-from)"
printf "ARG NODE_VERSION='24'\n# FROM commented:out\nFROM cypress/factory:9.0.1\n" >"$d/e2e.dockerfile"
check "ARGs and comments before FROM are ignored" 0 "$d/e2e.dockerfile cypress/factory:9.0.1" "$d"

d="$(new_dir arg-in-from)"
# shellcheck disable=SC2016 # the Dockerfile must hold a literal $BASE
printf 'ARG BASE=alpine\nFROM $BASE\n' >"$d/a.dockerfile"
check "a final FROM using an ARG fails" 1 "uses an ARG" "$d"

d="$(new_dir from-stage)"
printf 'FROM alpine:3.22 AS base\nFROM base\n' >"$d/a.dockerfile"
check "a final FROM naming an earlier stage fails" 1 "earlier stage base" "$d"

# exact <name> <expected exit code> <expected output> <argument>... - runs the script with the
# arguments given and compares all of its output, stdout and stderr
exact() {
  name="$1" expected_status="$2" expected_output="$3"; shift 3
  status=0
  output="$(sh "$SCRIPT" "$@" 2>&1)" || status=$?
  if [ "$status" -eq "$expected_status" ] && [ "$output" = "$expected_output" ]; then PASS=$((PASS + 1)); else
    FAIL=$((FAIL + 1)); echo "FAIL: $name (exit $status, expected $expected_status)"; echo "$output"
  fi
}

d="$(new_dir stage-built)"
printf 'FROM eclipse-temurin:25-jre-noble AS Base\nFROM base\n' >"$d/a.dockerfile"
exact "with --build-stages, a final FROM naming an earlier stage lists the stage" 0 \
  "$d/a.dockerfile stage base 0" --build-stages "$d/a.dockerfile"

d="$(new_dir stage-runs)"
printf 'FROM alpine:3.22 AS base\nRUN apk upgrade\nFROM base\nRUN apk add curl\nRUN <<EOF\nRUN not an instruction\nEOF\n' >"$d/a.dockerfile"
exact "the stage line counts the final stage's own RUNs, not the named stage's or a heredoc's lines" 0 \
  "$d/a.dockerfile stage base 2" --build-stages "$d/a.dockerfile"

d="$(new_dir image-named-stage)"
printf 'FROM stage:5000/app:1.0\n' >"$d/a.dockerfile"
exact "an image whose name starts with stage: is listed as an image, with two fields" 0 \
  "$d/a.dockerfile stage:5000/app:1.0" --build-stages "$d/a.dockerfile"

exact "an unknown option stops the lister" 2 "unknown option --build-stage (the only one is --build-stages)" \
  --build-stage "$d/a.dockerfile"

d="$(new_dir stage-env-ignored)"
printf 'FROM alpine:3.22 AS base\nFROM base\n' >"$d/a.dockerfile"
status=0
output="$(BUILD_STAGES=true sh "$SCRIPT" "$d/a.dockerfile" 2>&1)" || status=$?
if [ "$status" -eq 1 ] && printf '%s' "$output" | grep -qF "build-stages: true"; then PASS=$((PASS + 1)); else
  FAIL=$((FAIL + 1)); echo "FAIL: the lister reads no BUILD_STAGES from its environment (exit $status)"; echo "$output"
fi

d="$(new_dir from-stage-other-case)"
printf 'FROM node:24-alpine AS Build\nRUN npm ci\nFROM build\n' >"$d/a.dockerfile"
check "a final FROM naming an earlier stage in another case fails" 1 "earlier stage build" "$d"

d="$(new_dir heredoc-from)"
printf 'FROM python:3.13-alpine\nRUN <<EOF\npython3 - <<PY\nfrom os import path\nPY\nEOF\n' >"$d/a.dockerfile"
check "a from line inside a RUN heredoc is skipped" 0 "$d/a.dockerfile python:3.13-alpine" "$d"

d="$(new_dir heredoc-from-image)"
printf 'FROM alpine:3.24\nCOPY <<-"EOT" /app/Dockerfile.template\n\tFROM node:22-alpine\n\tEOT\nRUN echo done\n' >"$d/a.dockerfile"
check "a FROM image:tag line inside a COPY heredoc is not taken as the base image" 0 "$d/a.dockerfile alpine:3.24" "$d"

d="$(new_dir heredoc-then-from)"
printf 'FROM golang:1.25 AS build\nRUN <<EOF\ngo build\nEOF\nFROM alpine:3.24\n' >"$d/a.dockerfile"
check "a FROM after a heredoc ends is read" 0 "$d/a.dockerfile alpine:3.24" "$d"

d="$(new_dir shift)"
# shellcheck disable=SC2016 # the Dockerfile must hold a literal $((1<<SHIFT))
printf 'FROM alpine:3.22 AS build\nRUN echo $((1<<SHIFT))\nFROM nginx:1.31\n' >"$d/a.dockerfile"
check "a shift in a RUN line is not taken for a heredoc" 0 "$d/a.dockerfile nginx:1.31" "$d"

d="$(new_dir here-string)"
printf 'FROM alpine:3.22 AS build\nRUN bash -c "cat <<<HELLO"\nFROM nginx:1.31\n' >"$d/a.dockerfile"
check "a here-string is not taken for a heredoc" 0 "$d/a.dockerfile nginx:1.31" "$d"

d="$(new_dir comment-heredoc)"
printf 'FROM alpine:3.22 AS build\n# RUN <<EOF would go here\nFROM nginx:1.31\n' >"$d/a.dockerfile"
check "a heredoc in a comment is not taken for one" 0 "$d/a.dockerfile nginx:1.31" "$d"

d="$(new_dir scratch)"
printf 'FROM golang:1.25 AS build\nFROM scratch\n' >"$d/a.dockerfile"
check "a final FROM scratch fails, as there is no base image to scan" 1 "final FROM scratch has no :tag or @digest" "$d"

d="$(new_dir registry-port)"
printf 'FROM localhost:5000/team/app\n' >"$d/a.dockerfile"
check "a registry port is not taken for a tag" 1 "has no :tag or @digest" "$d"

d="$(new_dir registry-port-tagged)"
printf 'FROM localhost:5000/team/app:1.2\n' >"$d/a.dockerfile"
check "an image on a registry with a port and a tag is listed" 0 "$d/a.dockerfile localhost:5000/team/app:1.2" "$d"

d="$(new_dir no-from)"
printf 'RUN echo hi\n' >"$d/a.dockerfile"
check "a Dockerfile with no FROM fails" 1 "no FROM line" "$d"

d="$(new_dir one-bad)"
printf 'FROM alpine:3.22\n' >"$d/a.dockerfile"
printf 'RUN echo hi\n' >"$d/b.dockerfile"
check "one bad Dockerfile fails the run but the good one is still listed" 1 "$d/a.dockerfile alpine:3.22" "$d"

d="$(new_dir missing)"
printf 'FROM alpine:3.22\n' >"$d/a.dockerfile"
status=0
output="$(sh "$SCRIPT" "$d/a.dockerfile" "$d/gone.dockerfile" 2>&1)" || status=$?
if [ "$status" -eq 1 ] && printf '%s' "$output" | grep -qF -- "$d/gone.dockerfile: no such Dockerfile" \
  && printf '%s' "$output" | grep -qF -- "$d/a.dockerfile alpine:3.22"; then
  PASS=$((PASS + 1))
else
  FAIL=$((FAIL + 1)); echo "FAIL: a missing Dockerfile fails the run but the others are still listed"; echo "$output"
fi

d="$(new_dir default)"
printf 'FROM nginx:1.31\n' >"$d/Dockerfile"
status=0
# stderr too: the scan reads the lister's stderr as its refusals, so a warning there is a bug.
output="$(cd "$d" && sh "$SCRIPT" 2>&1)" || status=$?
if [ "$status" -eq 0 ] && [ "$output" = "Dockerfile nginx:1.31" ]; then PASS=$((PASS + 1)); else
  FAIL=$((FAIL + 1)); echo "FAIL: with no arguments, ./Dockerfile is listed (exit $status)"; echo "$output"
fi

echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
