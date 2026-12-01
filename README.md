# REGnosys GitHub Actions

Shared steps for our repositories' GitHub workflows, so each repository calls one copy instead of
carrying its own. Today these are the CVE scan's building blocks.

| Action | What it does |
| --- | --- |
| [`base-image-scan`](base-image-scan/action.yml) | Scans the image each Dockerfile's final stage is built FROM with Trivy, and fails on a HIGH or CRITICAL CVE that has a fixed version and is not in the allow-list. Uploads one report per image. |
| [`slack-notify`](slack-notify/action.yml) | Posts a scan's result to Slack: passed, or failed with what failed. Fails when the webhook is empty. |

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

The allow-list is a [Trivy ignore file](https://trivy.dev/latest/docs/configuration/filtering/#trivyignoreyaml).
Scope each entry with `purls` to the package build it is waiting on, and give it an `expired_at`,
so it is looked at again.

## Changing them

Each change needs the tests in [`test.yml`](.github/workflows/test.yml) to pass: the scripts'
own tests on Linux and macOS, `base-image-scan` run against an image with known CVEs, and
`slack-notify` posting to a local stand-in webhook. Run the script tests locally with:

```sh
sh base-image-scan/list-base-images.test.sh
sh base-image-scan/scan-base-images.test.sh
```

After a change merges, publish a new release with the next version tag.
