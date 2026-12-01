# A base image with fixable HIGH and CRITICAL CVEs, for the base-image-scan test in test.yml.
# nginx stopped rebuilding 1.29 on 2026-05-09, so its findings only grow.
FROM nginx:1.29
