# A Dockerfile whose final FROM names an earlier stage, for the build-stages test in test.yml.
FROM alpine:3.22 AS base
RUN apk upgrade --no-cache
FROM base
