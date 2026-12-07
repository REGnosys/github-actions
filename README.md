# REGnosys GitHub Actions

Shared steps for our repositories' GitHub workflows, so each repository calls one copy instead of
carrying its own. Today these are the CVE scan's building blocks.

| Action | What it does |
| --- | --- |
| [`base-image-scan`](base-image-scan/action.yml) | Scans the image each Dockerfile's final stage is built FROM with Trivy, and fails on a HIGH or CRITICAL CVE that has a fixed version and is not in the allow-list. Uploads one report per image. |
| [`slack-notify`](slack-notify/action.yml) | Posts a scan's result to Slack: passed, or failed with what failed. Fails when the webhook is empty. |
| [`owasp/nvd-data`](owasp/nvd-data/action.yml) | Restores the NVD data OWASP dependency-check scans with, brings it up to date and saves it again. A failed update does not fail the step; its `update-outcome` output says so. |
| [`owasp/scan`](owasp/scan/action.yml) | Runs one OWASP dependency-check scan with the shared flags, failing at the CVSS threshold, and uploads the report even when the scan fails. |
| [`owasp/summarise`](owasp/summarise/action.yml) | Says what a CVE scan run found, from each step's outcome: a status and the problems, for `slack-notify`. |

## Using them

Pin an exact release tag. Releases here are immutable, so a tag cannot be moved, and the
`github-actions` entry in your repository's dependabot config opens a PR for each new one.

```yaml
jobs:
  base-image-scan:
    runs-on: ubuntu-slim
    outputs:
      outcome: ${{ steps.scan.outputs.outcome }}
    steps:
      - uses: actions/checkout@v7
      - id: scan
        uses: REGnosys/github-actions/base-image-scan@v1.1.0
        with:
          dockerfiles: Dockerfile            # space-separated; globs expand
          allow-list: .github/cve-scanning/allow-list.yaml

  notify-slack:
    needs: [base-image-scan]
    if: ${{ !cancelled() && github.event_name == 'schedule' }}
    runs-on: ubuntu-slim
    steps:
      - uses: REGnosys/github-actions/slack-notify@v1.1.0
        with:
          webhook: ${{ secrets.SLACK_GITHUB_WEBHOOK_URL }}
          status: ${{ needs.base-image-scan.result }}
          details: 'Base images: ${{ needs.base-image-scan.outputs.outcome }}.'
```

A Dockerfile whose final `FROM` names an earlier stage is refused, since there is no image to
scan as written. When that stage patches its base image (`apt-get upgrade`, say), set
`build-stages: 'true'`: the action builds the Dockerfile up to that stage, from the Dockerfile
alone with no build context, and scans the image built, so CVEs the patch fixed are not reported.
It scans the stage the final `FROM` names, not the final stage: packages that the final stage's
own `RUN` instructions install are not scanned, and the action warns when there are any. A stage
that copies files from the repository cannot be built this way, and is reported as not scanned.
Building needs a Docker daemon, so run that job on `ubuntu-latest`, not `ubuntu-slim`.

For an OWASP dependency-check scan of a Maven project, `owasp/nvd-data` goes before the build and
`owasp/scan` after it:

```yaml
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-java@v6
        with: { java-version: '21', distribution: temurin }
      - id: nvd
        uses: REGnosys/github-actions/owasp/nvd-data@v2.1.0
        with:
          nvd-api-key: ${{ secrets.NVD_API_KEY }}
      - id: build
        run: mvn -B -ntp -DskipTests install
      - id: scan
        if: ${{ !cancelled() && steps.build.outcome == 'success' }}
        uses: REGnosys/github-actions/owasp/scan@v2.1.0
        with:
          name: my-project
          suppression-files: allow-list.xml
          oss-index-username: ${{ secrets.OSS_INDEX_USERNAME }}
          oss-index-token: ${{ secrets.OSS_INDEX_TOKEN }}
      - id: summary
        if: ${{ !cancelled() }}
        uses: REGnosys/github-actions/owasp/summarise@v2.1.0
        with:
          nvd-data: ${{ steps.nvd.outcome }}
          nvd-update: ${{ steps.nvd.outputs.update-outcome }}
          scans: |
            my-project: ${{ steps.scan.outcome }}
          steps: |
            The build: ${{ steps.build.outcome }}
            OSS Index: ${{ steps.scan.outputs.oss-index-outcome || 'skipped' }}
          job-status: ${{ job.status }}
      - if: ${{ !cancelled() && github.event_name == 'schedule' }}
        uses: REGnosys/github-actions/slack-notify@v2.1.0
        with:
          webhook: ${{ secrets.SLACK_GITHUB_WEBHOOK_URL }}
          status: ${{ steps.summary.outputs.status || job.status }}
          details: ${{ steps.summary.outputs.details }}
```

`steps.nvd.outputs.update-outcome` is `failure` when the update did not complete, so the scan ran
on the data from an earlier run; `owasp/summarise` then reports it, so Slack does not post a plain
pass. The NVD data is saved only by scheduled runs and runs on the default branch (the `save`
input), since every other branch, a pull request's included, reads the default branch's cache.

`owasp/scan` runs the OSS Index analyzer when both OSS Index secrets are given. Without them it
stops, so a secret that is not shared with the repository fails the scan instead of quietly
scanning without OSS Index; the `oss-index` input's description lists the runs GitHub gives no
secrets, which scan without it, with a notice. Set `oss-index: 'false'` to scan without OSS
Index on purpose. An OSS Index outage only warns, and the scan goes on without OSS Index's
findings and a warning; its `oss-index-outcome` output is then `failure`, which `owasp/summarise`
reports when it is listed in `steps`, as above. `extra-args: -DossIndexWarnOnlyOnRemoteErrors=false`
fails the scan instead.

The allow-list is a [Trivy ignore file](https://trivy.dev/latest/docs/configuration/filtering/#trivyignoreyaml).
Scope each entry with `purls` to the package build it is waiting on, and give it an `expired_at`,
so it is looked at again.

## Changing them

Each change needs the tests in [`test.yml`](.github/workflows/test.yml) to pass: the scripts'
own tests on Linux and macOS, `base-image-scan` run against an image with known CVEs, and
`slack-notify` posting to a local stand-in webhook, and the `owasp` actions run with a stub Maven.
Run the script tests locally with:

```sh
sh base-image-scan/list-base-images.test.sh
sh base-image-scan/scan-base-images.test.sh
bash owasp/scan/run-scan.test.sh
bash owasp/nvd-data/nvd-data.test.sh
bash owasp/summarise/summarise.test.sh
```

After a change merges, publish a new release with the next version tag.
