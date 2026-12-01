#!/bin/sh
#
# list-base-images.sh - print the image each Dockerfile's final stage is built FROM.
#
# Prints one line per Dockerfile given as an argument (default: Dockerfile):
#
#   <dockerfile> <image>
#
# scan-base-images.sh scans each of these images with Trivy. Only the final stage is listed,
# because it is the one that ships: earlier stages (a build image, say) run only during the build.
#
# Fails, naming the Dockerfile, when it does not exist or its final FROM cannot be scanned as
# written: one with no FROM, one built FROM an ARG ($VAR), one built FROM an earlier stage, or one
# whose image has no :tag or @digest. Skipping it would quietly drop that image from the scan.
# Requiring a tag or digest also refuses what the awk below does not model, such as
# `FROM scratch`, rather than listing it as an image.
#
# Run from the repository root:  sh <path>/list-base-images.sh [Dockerfile...]
#
# POSIX sh, like the other scripts in this folder.

set -eu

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
  # earlier stage can be refused. A heredoc's body (RUN <<EOF ... EOF, COPY <<EOF ...) is file
  # or script content, so its lines are skipped up to the delimiter, even one starting with FROM.
  # Only RUN, COPY and ADD take a heredoc, and only a << starting a word opens one: a shift
  # ($((1<<N))), a here-string (<<<) or a comment would otherwise hide the rest of the file.
  if ! awk -v file="$file" '
    heredoc != "" {
      line = $0; sub(/^[ \t]+/, "", line); sub(/[ \t]+$/, "", line)
      if (line == heredoc) heredoc = ""
      next
    }
    toupper($1) ~ /^(RUN|COPY|ADD)$/ && match($0, /(^|[ \t])<<-?["'"'"']?[A-Za-z_][A-Za-z0-9_]*/) {
      heredoc = substr($0, RSTART, RLENGTH); sub(/^[ \t]*<<-?["'"'"']?/, "", heredoc)
    }
    toupper($1) == "FROM" {
      image = ""
      for (i = 2; i <= NF; i++) {
        if ($i !~ /^--/) { image = $i; break }
      }
      last = image
      lastIsStage = (tolower(image) in stages)
      if (toupper($(i + 1)) == "AS") stages[tolower($(i + 2))] = 1
    }
    END {
      if (last == "") { print file ": no FROM line" > "/dev/stderr"; exit 1 }
      if (last ~ /\$/) { print file ": final FROM uses an ARG (" last "), which this script cannot resolve" > "/dev/stderr"; exit 1 }
      if (lastIsStage) { print file ": final FROM is the earlier stage " last ", not an image" > "/dev/stderr"; exit 1 }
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
