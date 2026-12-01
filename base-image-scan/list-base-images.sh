#!/bin/sh
#
# list-base-images.sh - print the image each Dockerfile's final stage is built FROM.
#
# Prints one line per Dockerfile given as an argument (default: Dockerfile):
#
#   <dockerfile> <image>
#
# or, with --build-stages and a final FROM that names an earlier stage,
#
#   <dockerfile> stage <stage name> <RUN instructions in the final stage>
#
# for scan-base-images.sh to build that stage and scan the result. A stage that patches its base
# image (apt-get upgrade, say) ships fewer CVEs than the image it starts from, so scanning that
# image would report CVEs the shipped image no longer has. An image line has two fields and a stage
# line four, so an image named `stage` cannot be taken for one. The last field counts the RUN
# instructions the final stage adds on top of the stage it names: the build of that stage does not
# include them, so packages they install are not scanned.
#
# scan-base-images.sh scans each of these images with Trivy. Only the final stage is listed,
# because it is the one that ships: earlier stages (a build image, say) run only during the build.
#
# Fails, naming the Dockerfile, when it does not exist or its final FROM cannot be scanned as
# written: one with no FROM, one built FROM an ARG ($VAR), one built FROM an earlier stage
# (without --build-stages), or one whose image has no :tag or @digest. Skipping it would quietly
# drop that image from the scan. Requiring a tag or digest also refuses what the awk below does
# not model, such as `FROM scratch`, rather than listing it as an image.
#
# Run from the repository root:  sh <path>/list-base-images.sh [--build-stages] [Dockerfile...]
#
# POSIX sh, like the other scripts in this folder.

set -eu

build_stages=false
case "${1:-}" in
  --build-stages) build_stages=true; shift ;;
  --*) echo "unknown option $1 (the only one is --build-stages)" >&2; exit 2 ;;
esac
if [ "$#" -eq 0 ]; then set -- Dockerfile; fi

status=0
for file in "$@"; do
  if [ ! -f "$file" ]; then
    echo "$file: no such Dockerfile" >&2
    status=1
    continue
  fi
  # The image is the first argument after FROM that is not a flag such as --platform=. Stage
  # names (FROM x AS name) are collected, in lower case as Docker matches them, so a FROM naming an
  # earlier stage can be recognised. A heredoc's body (RUN <<EOF ... EOF, COPY <<EOF ...) is file
  # or script content, so its lines are skipped up to the delimiter, even one starting with FROM.
  # Only RUN, COPY and ADD take a heredoc, and only a << starting a word opens one: a shift
  # ($((1<<N))), a here-string (<<<) or a comment would otherwise hide the rest of the file.
  if ! awk -v file="$file" -v build_stages="$build_stages" '
    heredoc != "" {
      line = $0; sub(/^[ \t]+/, "", line); sub(/[ \t]+$/, "", line)
      if (line == heredoc) heredoc = ""
      next
    }
    toupper($1) ~ /^(RUN|COPY|ADD)$/ && match($0, /(^|[ \t])<<-?["'"'"']?[A-Za-z_][A-Za-z0-9_]*/) {
      heredoc = substr($0, RSTART, RLENGTH); sub(/^[ \t]*<<-?["'"'"']?/, "", heredoc)
    }
    toupper($1) == "RUN" { runs++ }
    toupper($1) == "FROM" {
      image = ""
      for (i = 2; i <= NF; i++) {
        if ($i !~ /^--/) { image = $i; break }
      }
      last = image
      runs = 0
      lastIsStage = (tolower(image) in stages)
      if (toupper($(i + 1)) == "AS") stages[tolower($(i + 2))] = 1
    }
    END {
      if (last == "") { print file ": no FROM line" > "/dev/stderr"; exit 1 }
      if (last ~ /\$/) { print file ": final FROM uses an ARG (" last "), which this script cannot resolve" > "/dev/stderr"; exit 1 }
      if (lastIsStage && build_stages == "true") { print file " stage " tolower(last) " " runs; exit 0 }
      if (lastIsStage) { print file ": final FROM is the earlier stage " last ", not an image (the base-image-scan action builds and scans it with build-stages: true)" > "/dev/stderr"; exit 1 }
      # The tag or digest is in the last path segment, so a registry port (host:5000/image) is not one.
      n = split(last, segments, "/")
      if (segments[n] !~ /[:@]/) { print file ": final FROM " last " has no :tag or @digest, so it is not an image this script can scan" > "/dev/stderr"; exit 1 }
      print file " " last
    }
  ' "$file"; then
    status=1
  fi
done
exit "$status"
