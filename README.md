# REGnosys GitHub Actions

Shared steps for our repositories' GitHub workflows, so each repository calls one copy instead of
carrying its own. Today these are the CVE scan's building blocks, and a reusable workflow that runs
a model repository's whole scan with them (see [Scanning a model repository](#scanning-a-model-repository)).

| Action | What it does |
| --- | --- |
| [`base-image-scan`](base-image-scan/action.yml) | Scans the image each Dockerfile's final stage is built FROM with Trivy, and fails on a HIGH or CRITICAL CVE that has a fixed version and is not in the allow-list. Uploads one report per image. |
| [`slack-notify`](slack-notify/action.yml) | Posts a result to Slack: passed, or failed with what failed. `details` is added to a failure message and `success-details` to a success message. Fails when the webhook is empty. |
| [`owasp/nvd-data`](owasp/nvd-data/action.yml) | Restores the NVD data OWASP dependency-check scans with, brings it up to date and saves it again. A failed update does not fail the step; its `update-outcome` output says so. |
| [`owasp/restore-nvd-data`](owasp/restore-nvd-data/action.yml) | Restores the newest NVD data `owasp/nvd-data` saved, for a job that scans without updating it. Fails when no copy is saved. |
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
        uses: REGnosys/github-actions/owasp/nvd-data@v2.2.0
        with:
          nvd-api-key: ${{ secrets.NVD_API_KEY }}
      - id: build
        run: mvn -B -ntp -DskipTests install
      - id: scan
        if: ${{ !cancelled() && steps.build.outcome == 'success' }}
        uses: REGnosys/github-actions/owasp/scan@v2.2.0
        with:
          name: my-project
          suppression-files: allow-list.xml
          oss-index-username: ${{ secrets.OSS_INDEX_USERNAME }}
          oss-index-token: ${{ secrets.OSS_INDEX_TOKEN }}
      - id: summary
        if: ${{ !cancelled() }}
        uses: REGnosys/github-actions/owasp/summarise@v2.2.0
        with:
          nvd-data: ${{ steps.nvd.outcome }}
          nvd-update: ${{ steps.nvd.outputs.update-outcome }}
          scans: |
            my-project: ${{ steps.scan.outcome }}
          steps: |
            The build: ${{ steps.build.outcome }}
          oss-index: |
            my-project: ${{ steps.scan.outputs.oss-index-outcome }}
          job-status: ${{ job.status }}
      - if: ${{ !cancelled() && github.event_name == 'schedule' }}
        uses: REGnosys/github-actions/slack-notify@v2.2.0
        with:
          webhook: ${{ secrets.SLACK_GITHUB_WEBHOOK_URL }}
          status: ${{ steps.summary.outputs.status || job.status }}
          details: ${{ steps.summary.outputs.details }}
```

`steps.nvd.outputs.update-outcome` is `failure` when the update did not complete, so the scan ran
on the data from an earlier run; `owasp/summarise` then reports it, so Slack does not post a plain
pass. The NVD data is saved only by scheduled runs and runs on the default branch (the `save`
input), since every other branch, a pull request's included, reads the default branch's cache.

`owasp/summarise` also takes a `base-image-scan` job's result as `base-image-scan`, and its
`outcome` output as `base-image-scan-outcome`, to say what failed: "The base image scan failed:
fixable CVEs". It reports the base image scan even when the NVD data step did not run.

When the scans run in jobs of their own, for a repository with several Maven projects, one job
updates the NVD data and saves it, and each scan job restores the saved copy with
`owasp/restore-nvd-data`. The scan jobs see the update only through the cache, so the update job
runs only where `owasp/nvd-data` saves: scheduled runs and the default branch. Every other run,
a pull request's included, scans the copy those saved: give `owasp/summarise` `nvd-update: none`
there, so it neither fails the run for a missing update nor implies one ran. A failure's details then
start "The scan used saved NVD data, not updated by this run".

```yaml
jobs:
  nvd-update:
    if: github.event_name == 'schedule' || github.ref_name == github.event.repository.default_branch
    runs-on: ubuntu-latest
    outputs:
      update-outcome: ${{ steps.nvd.outputs.update-outcome }}
    steps:
      - id: nvd
        uses: REGnosys/github-actions/owasp/nvd-data@v2.2.0
        with:
          nvd-api-key: ${{ secrets.NVD_API_KEY }}

  scan:
    needs: nvd-update
    # Also after the update job was skipped or failed: the scans then use the last saved copy.
    if: ${{ !cancelled() }}
    strategy:
      matrix:
        project: [project-a, project-b]
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      # Set up Java and build the project here, as in the first example.
      - id: nvd
        uses: REGnosys/github-actions/owasp/restore-nvd-data@v2.2.0
      - id: scan
        if: ${{ !cancelled() && steps.nvd.outcome == 'success' }}
        uses: REGnosys/github-actions/owasp/scan@v2.2.0
        with:
          name: ${{ matrix.project }}
          working-directory: ${{ matrix.project }}
      - id: summary
        if: ${{ !cancelled() }}
        uses: REGnosys/github-actions/owasp/summarise@v2.2.0
        with:
          nvd-data: ${{ steps.nvd.outcome }}
          nvd-update: ${{ needs.nvd-update.result == 'skipped' && 'none' || needs.nvd-update.outputs.update-outcome || 'failure' }}
          scans: |
            ${{ matrix.project }}: ${{ steps.scan.outcome }}
          oss-index: |
            ${{ matrix.project }}: ${{ steps.scan.outputs.oss-index-outcome }}
          job-status: ${{ job.status }}
```

The `|| 'failure'` covers an update job that failed before reporting: the scans then used the last
saved copy. A release branch that keeps a copy of its own adds itself to the update job's `if`, and
gives `save` the same condition. `owasp/nvd-data` saves one complete copy a day, so a second update
the same day is not saved, and its scans use the day's first copy.

`owasp/scan` runs the OSS Index analyzer when both OSS Index secrets are given. Without them it
stops, so a secret that is not shared with the repository fails the scan instead of quietly
scanning without OSS Index; the `oss-index` input's description lists the runs GitHub gives no
secrets, which scan without it, with a notice. Set `oss-index: 'false'` to scan without OSS
Index on purpose. An OSS Index outage only warns, and the scan goes on without OSS Index's
findings and a warning; its `oss-index-outcome` output is then `failure`, which `owasp/summarise`
reports when it is listed in `oss-index`, as above. `extra-args: -DossIndexWarnOnlyOnRemoteErrors=false`
fails the scan instead.

The allow-list is a [Trivy ignore file](https://trivy.dev/latest/docs/configuration/filtering/#trivyignoreyaml).
Scope each entry with `purls` to the package build it is waiting on, and give it an `expired_at`,
so it is looked at again.

## Scanning a model repository

A model repository runs its whole CVE scan with one call to the reusable workflow
[`model-cve-scan.yml`](.github/workflows/model-cve-scan.yml), and scans its maintained branches each
weekday with [`model-cve-scan-schedule.yml`](.github/workflows/model-cve-scan-schedule.yml). Each
repository keeps only what differs: the model's name, how it builds, its branches and its cron.

`.github/workflows/cve-scanning.yml`:

```yaml
name: CVE Scanning
on:
  workflow_dispatch:
    inputs:
      scheduled:
        description: Set by cve-scanning-schedule.yml, to post the result to Slack.
        type: boolean
        default: false
permissions:
  contents: read
  id-token: write # only for the Google login
jobs:
  cve-scan:
    uses: REGnosys/github-actions/.github/workflows/model-cve-scan.yml@v2.3.0
    with:
      model-name: My Model
      google-workload-identity-provider: projects/123/locations/global/workloadIdentityPools/my-pool/providers/my-provider
      google-project-id: my-project
      scheduled: ${{ inputs.scheduled == true }}
    secrets:
      NVD_API_KEY: ${{ secrets.NVD_API_KEY }}
      OSS_INDEX_USERNAME: ${{ secrets.OSS_INDEX_USERNAME }}
      OSS_INDEX_TOKEN: ${{ secrets.OSS_INDEX_TOKEN }}
      SLACK_GITHUB_WEBHOOK_URL: ${{ secrets.SLACK_GITHUB_WEBHOOK_URL }}
```

`.github/workflows/cve-scanning-schedule.yml`, on the default branch only:

```yaml
name: CVE Scanning Schedule
on:
  schedule:
    - cron: '30 5 * * 1-5'
  workflow_dispatch:
permissions: {}
jobs:
  dispatch:
    uses: REGnosys/github-actions/.github/workflows/model-cve-scan-schedule.yml@v2.3.0
    with:
      branches: master 7.x.x
    secrets:
      CVE_SCAN_DISPATCH_APP_ID: ${{ secrets.CVE_SCAN_DISPATCH_APP_ID }}
      CVE_SCAN_DISPATCH_APP_PRIVATE_KEY: ${{ secrets.CVE_SCAN_DISPATCH_APP_PRIVATE_KEY }}
```

A `schedule` trigger only ever runs the default branch's copy of a workflow, so the schedule
dispatches `cve-scanning.yml` on each branch, which then runs that branch's own copy. It needs a
token from a GitHub App that can run workflows in the repository, since a dispatch made with
`GITHUB_TOKEN` starts no run. To scan on pull requests too, add a `pull_request` trigger with the
paths that change dependencies; `scheduled` is then false.

| `model-cve-scan.yml` input | Default | What it does |
| --- | --- | --- |
| `model-name` | required | The name the report and the summary give the model. |
| `build` | `true` | Sets up Java and runs `mvn -B -ntp -U -DskipTests install` before the scan. `false` scans without building. |
| `java-version` | 21 | The build's Java version. Giving it with `build: false` fails the run. |
| `maven-command` | `mvn` | The Maven executable for the build, the NVD update and the scan, or a path to one, absolute or from the repository root. |
| `suppression-files` | `allow-list.xml` | dependency-check suppression files, separated by commas or newlines. |
| `npm-folders` | none | npm project folders to scan as well, with the npm audit analyzer, such as `website`. |
| `scan-args` | none | Further Maven arguments for the scan only, not the build or the NVD update, split on spaces and newlines, such as `-DreadTimeout=120000` when the npm audit times out. Passed to `owasp/scan`'s `extra-args`, so not the arguments it relies on (`-Dodc.outputDirectory`, `-DdataDirectory`, `-DautoUpdate`), and nothing secret: every word is logged. |
| `google-workload-identity-provider`, `google-project-id` | none | Log in to Google Cloud with Workload Identity before the build, for Google Artifact Registry. Give both or neither; the caller needs `id-token: write`. |
| `scheduled` | `false` | Posts the result to Slack, and gives the run a concurrency group of its own, so a manual or pull request run on the branch cannot cancel it. |

Every input given is used, or the run fails at "Check the inputs", before the build or the scan. The secrets are
passed by name because `secrets: inherit` only reaches a workflow in the same organization or
enterprise. All four are required; the Slack webhook is used only when `scheduled` is true, and
an empty one then fails the run. The workflow's outputs `status` and `details` are the summary's,
as `owasp/summarise` gives them, and empty when the summary did not run.

The workflow runs its actions from its own commit: it checks out `job.workflow_repository` at
`job.workflow_sha`, so a caller pinned to a release runs that release's actions. A workflow's
`uses:` cannot take an expression, and a `./` path in a reusable workflow points into the
caller's checkout, so it could not refer to them otherwise.

## Changing them

Each change needs the tests in [`test.yml`](.github/workflows/test.yml) to pass: the scripts'
own tests on Linux and macOS, `base-image-scan` run against an image with known CVEs, and
`slack-notify` posting to a local stand-in webhook, and the `owasp` actions and `model-cve-scan.yml`
run with a stub Maven.
Run the script tests locally with:

```sh
sh base-image-scan/list-base-images.test.sh
sh base-image-scan/scan-base-images.test.sh
bash owasp/scan/run-scan.test.sh
bash owasp/nvd-data/nvd-data.test.sh
bash owasp/summarise/summarise.test.sh
```

After a change merges, publish a new release with the next version tag.
