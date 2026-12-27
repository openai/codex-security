# Releasing Codex Security

[GitHub Releases](https://github.com/openai/codex-security/releases) is the
canonical changelog. Each new release has a reviewed summary and an expandable,
categorized list of merged pull requests. Historical releases may have generated
notes only.

The release tag and npm package use the same stable version: `npm-vX.Y.Z` and
`@openai/codex-security@X.Y.Z`. The npm release contains the package archive and
changelog. If the release source includes the GitHub Action, publication also
creates an `action-vX.Y.Z` companion release that installs the exact CLI version.
It contains the Action manifest and SBOM, links to the npm changelog, and lists
the full distribution commit SHA for consumers to pin.

## Release checklist

1. Review the [rolling release PR](#rolling-release-prs). Verify the version, edit the [highlights and migration steps](#editing-the-release-notes), and complete the [pre-merge checks](#prepare-a-release). Squash-merge the reviewed revision.
2. Wait for CI on the merged commit and the release verification jobs. Approve the **npm** deployment for the [package and container release](#publish). Follow the progress comment on the merged PR through the installation checks and applicable Action and container jobs.
3. If the release includes the Action, [publish its companion release to Marketplace](#publish-to-github-marketplace). [Verify the public artifacts](#verify) before announcing the version. For a partial publication, use the [recovery procedure](#recover-or-repair-a-release) with the original tag.

## Pull request titles and categories

Pull request titles must follow this form:

```text
<type>[optional scope][!]: <description>
```

Use a lowercase type beginning with a letter and containing only letters,
digits, and hyphens. Use a lowercase scope when present. Start the description
with a non-whitespace character and do not leave trailing whitespace. Examples:

```text
feat(cli): add component scan planning
fix(windows): preserve Unicode paths
docs: explain scan cost limits
feat(sdk)!: remove the legacy result field
```

The title controls the generated release category:

| Title                               | Release category |
| ----------------------------------- | ---------------- |
| Any type with `!`                   | Breaking changes |
| `feat`                              | Features         |
| `fix`                               | Fixes            |
| `docs`                              | Documentation    |
| `chore(release)`, `release`, `test` | Excluded         |
| Any other type                      | Other changes    |

Use `chore(release)` for release preparation and `test` for test-only changes.
The legacy `release` type remains supported. Use these only for changes that
do not affect package users. A maintainer can apply `skip-release-notes` to
exclude another internal change. That manual label takes precedence over the
title category.

## Dependency updates

Dependabot checks npm packages and GitHub Actions
daily, including weekends. OpenAI dependencies have no release cooldown; other
releases must be at least seven days old. Security updates do not wait for the
version-update cooldown.
Updates still require review and passing CI; nothing is merged automatically.

Keep `@openai/codex` and `@openai/codex-sdk` on the same exact version across the
TypeScript SDK, MCP app, and triage evals in `evals/triage-finding`. Dependabot
groups their updates across all three projects, and the SDK tests reject
mismatched pins or multiple locked SDK versions. The evals override Promptfoo's
transitive Codex SDK to the direct SDK dependency so it follows the same update.

Each pnpm project applies that seven-day policy to newly resolved dependencies,
including transitive packages; `openai` and `@openai/*` are exempt. The policy
does not prevent installation from committed lockfiles or replace Socket release
checks.

The production dependency audit is a blocking step in CI package builds and npm
release validation. `pnpm --dir sdk/typescript run audit:prod` checks the locked
production graph. During release validation, npm can resolve different transitive
versions when it installs the tarball in a fresh consumer project. The smoke test
audits that project's generated lockfile before loading the SDK or CLI. High or
critical advisories and audit service failures stop publication. Resolve
advisories with dependency and lockfile updates. Retry service failures once the
audit service is available.

## Version policy before 1.0

While the package is on `0.x`, ordinary changes, including features, use a
patch release. Breaking changes use a minor release and reset the patch to
zero. For example, changes after `0.1.23` propose `0.1.24`, or `0.2.0` if any
included change is breaking. The category of a feature remains **Features**;
the category does not imply a minor version bump.

The release PR updater recognizes breaking changes from a `!` in a
Conventional Commit title, a `BREAKING CHANGE:` or `BREAKING-CHANGE:` footer,
or the `breaking-change` label. `skip-release-notes` affects visibility, not
version impact. All merges and direct commits after the release boundary
count toward the next version, including documentation and internal changes.
Review this policy before enabling automation for `1.x`.

## Rolling release PRs

`node-release-pr` previews the proposal after a push to `main` unless
`RELEASE_PR_ENABLED` is `true`. Manual runs preview by default. Disable
**dry_run** to let a manual run create or update the PR. A maintainer merges
the reviewed PR to start the protected release process.

A newer push can replace a pending push. Each manual run keeps its place.
Preview and update jobs share one queue so a preview sees a consistent proposal.

After the first change reaches `main` following the current package version, the
updater opens one ready-for-review proposal on `release/next-<base-version>`. It
calculates the version from all changes since that package version first reached
`main`. A later breaking change updates the version and title on the same PR.

Each update incorporates the latest `main` and appends a commit. The updater
never force-pushes; if another commit lands concurrently, it rereads the branch
and retries. It requests Codex review when proposal files change. Updates that
only incorporate `main` keep CI current without requesting the same review
again. Suggestions for human-owned notes appear in a comment.

Before merging, check CI and request a final Codex review if the last review
targets an older head. Squash-merge the release PR so it lands as one release
boundary commit. Confirm the squash commit subject matches the current PR title,
`chore(release): X.Y.Z`.

The proposal updates the SDK version and the Action version in
`github-action/package.json` and `github-action/package-lock.json` together.
The Action's runtime dependency and lockfile keep an already published CLI
baseline until npm publishes the proposed version. This development baseline
does not necessarily track the latest CLI release. Release packaging then
updates that pin and lockfile to the verified publication. This lets release
PRs run CI while the next npm version is still unavailable; `node-ci` also
tests the Action against the packed CLI candidate before publication.

The GitHub Actions and Azure Pipelines examples pin `CODEX_SECURITY_VERSION`
and `codexSecurityVersion` to the proposed release. The updater changes only
those values. Invoice Desk takes its pin from the SDK manifest at the trusted
workflow revision. After the release PR merges, wait for npm publication before
running these workflows. The GitHub Actions and Azure Pipelines examples
also support older CLI pins. They set up Python only when the installed plugin
contains the legacy database helper.

The updater sets the `version` in [CITATION.cff](CITATION.cff) to the same
package version. The tagged GitHub release supplies the publication date.

GitHub may briefly show the old PR head after the updater changes the release
branch and title. The updater waits for the expected replacement commit; an
unexpected head or newer `main` stops the review handoff. If the PR still shows
the old head, wait for it to catch up, then rerun the updater with **dry_run** disabled
to post any deferred review request or note suggestions. Verify review on the
current head before merging.

When the release version merges, the updater waits for another change to
reach `main` before opening the next proposal. An empty release cycle returns
`action: "unchanged"` without creating a branch or PR. Publication of the
previous version still has to complete and pass the verification steps below.

If another open `chore(release):` or legacy `release:` PR targets `main`, the
updater pauses to avoid a duplicate, including when the other PR was prepared
manually. Finish or close that PR before enabling the flow. Closing an automated
proposal or retargeting it away from `main` also pauses updates; reopen it or
restore its `main` base to resume. Both drafts and ready proposals receive
updates, and marking a draft ready does not pause them.

The updater also pauses if you edit files outside the proposal or change more
than the version in a package file, the citation, or the standalone example.
You can edit the proposal’s notes and ownership state as described below.
The updater checks again before advancing the branch. A paused run succeeds with
`action: "held"`. Preserve or merge the additional changes, then rerun the
updater. If `main` has advanced, review the current head before merging.

### Editing the release notes

Edit the committed `.github/release-notes.md`; it is the source used for publication.
The updater collects candidate highlights from merged PR titles in a disclosure
and puts marked breaking changes in a separate draft section. Before merging,
select the changes users will notice. For each breaking change, name the affected
audience, previous behavior, and required action. Link to a versioned procedure
if the migration needs several steps.

Write release notes for people deciding whether and how to upgrade:

- Start with a short overview and the main user-facing highlights. Use bold
  topic labels to make the bullets easy to skim. Put secondary improvements
  in a `<details>` block when they would crowd out upgrade guidance.
- When bundled instructions change how scans discover or validate findings
  or assign severity, describe the change in the highlights or upgrade notes.
  Name the affected scan modes and behaviors or finding categories. If a
  benchmark measured the effect, report the result and its scope.
- Keep breaking changes and required upgrade actions visible. Long migration
  procedures can go in a clearly named `<details>` block under the relevant
  upgrade note. Keep code fences, tables, and lists intact.
- Keep each prose paragraph or list item on one source line. GitHub Releases
  renders source newlines as visible breaks, including those before links.
  The release-note Prettier override uses `proseWrap: "never"`, and the SDK
  format check includes this file.
- Leave the complete PR inventory to the publisher. It appends the generated
  notes, contributor credits, and comparison link in an **All changes**
  disclosure after the reviewed summary. Releases without a reviewed summary
  keep their generated notes visible.

Preview both the release list and the individual release in GitHub. Check
paragraph flow, inline links, tables, code examples, and expanded details.
Edits to an already published release do not change its immutable tagged
source; rerunning publication uses that tagged summary again.

- Edit the highlights or upgrade notes on the release PR branch. Keep the
  surrounding `release-section` comments if you want to retain section
  boundaries. The bot refreshes a section only while it matches the last
  generated draft. An edit or deletion makes that section human-owned, and
  later updates preserve it. Custom prose outside the sections is preserved.
- Later suggestions appear in a new bot comment on the same PR. They do not
  replace human-owned notes. The bot updates the version header and PR title
  but never rewrites the PR description. Review version-specific links in
  human-owned prose when the proposed version changes.
- `.github/release-pr-state.json` records the cycle and section ownership.
  To explicitly regenerate a section, add `"reset": true` to that section's
  state entry. The next run consumes the reset and resumes automatic updates.
  Restore any damaged section markers before resetting. Do not delete the
  state file to reset ownership. A section with missing ownership metadata
  is preserved until explicitly reset; missing state does not authorize
  replacing manual notes.
- Deleting the notes file is preserved too. Restore reviewed notes, or
  explicitly reset the sections, before merging; publication requires the
  versioned notes file.

### Preview and enable

With an authenticated `gh` CLI, a local checkout can preview the plan with:

```bash
RELEASE_PR_DRY_RUN=true node sdk/typescript/scripts/release-pr.mjs
```

The preview may fetch missing Git objects locally, but performs no GitHub
writes. Its JSON output includes the proposed files and any reason the
updater would pause. After the workflow is on `main`, use its **Run workflow**
form with **dry_run** enabled to test the hosted read-only path.

To test writes, enable **Allow GitHub Actions to create and approve pull requests**
under the repository's **Settings → Actions → General → Workflow permissions**,
then manually dispatch the workflow with **dry_run** disabled. This permits a
single write run while automatic updates remain disabled. The workflow uses
the repository's `GITHUB_TOKEN` with **Contents: write** and **Pull requests: write**
by default; no separate App credentials are required. Preview runs use a separate
job with read-only permissions for both scopes.

Review the resulting PR and select **Approve workflows to run** in its merge
box to start hosted CI. GitHub requires this approval for PRs created or updated
with `GITHUB_TOKEN`. Check that a Codex code review completed on the current
commit; a passing security check alone does not confirm this. If the automated
request does not start a review or the integration asks the automated account
to connect, a maintainer with a connected account should request the code
review manually and verify it completed on that commit.

For CI to start without this approval, optionally configure a GitHub App
installed on this repository with **Contents: write** and **Pull requests: write**.
Set the `RELEASE_APP_CLIENT_ID` repository variable and `RELEASE_APP_PRIVATE_KEY`
secret. When the Client ID is configured, write runs request an App token scoped
to this repository; a missing or invalid private key fails the run. Previews
always use `GITHUB_TOKEN`. See [GitHub's token documentation](https://docs.github.com/en/actions/concepts/security/github_token).

After the manual write run is verified, set the `RELEASE_PR_ENABLED`
repository variable to `true` to allow updates after pushes to `main`.
Remove it or set it to `false` to return push-triggered runs to previews.
Manual runs always honor their **dry_run** input, which defaults to a preview;
disabling automatic updates does not prevent an explicit manual write run.
Generated PRs leave the disclosure attestations unchecked for maintainer review.

## Prepare a release

1. Choose the next stable version and update `sdk/typescript/package.json`,
   `github-action/package.json`, both root version fields in
   `github-action/package-lock.json`, and the top-level `version` in
   `CITATION.cff`. The rolling release PR normally prepares
   these changes. Keep the Action runtime pin on its published CLI baseline;
   release packaging updates it after npm publication.
2. Update `.github/release-notes.md`. Its first line must be
   `<!-- release-version: X.Y.Z -->` with the exact package version.
3. Summarize the changes a user will notice. Call out required migration or
   compatibility work, link relevant public documentation, and leave the
   pull-request inventory to the generated section.
   The release maintainer checks the [published guides and examples](https://learn.chatgpt.com/docs/security)
   against the highlights and upgrade notes and prepares a docs PR for any that need updating.
4. Open a pull request with a strict Conventional Commit title such as
   `chore(release): 0.2.0`.
5. Run the checks required by the changed files and record the initial results
   in the PR description. Post later manual test results in a comment or review
   with the tested commit SHA. Editing the description to update status can
   trigger CI. Before merging, confirm that required CI passed in the **Checks**
   tab and that review and the PR's public disclosure checklist cover the current
   commit.

Review the summary with the same standard as product documentation. Keep it
specific, describe behavior before implementation, and do not include private
repositories, systems, people, findings, links, or issue identifiers.

## Publish

The release starts after the version bump reaches `main` and `node-ci` succeeds
for that exact commit:

1. `node-release-cut` verifies that the version increased, checks the reviewed
   summary, and creates the exact `npm-vX.Y.Z` tag.
2. For a new npm version, `node-release` packs the SDK and plugin from the tagged source.
   It inspects each archive, records its SHA-256 checksum and uploads it before
   a separate job runs smoke tests on downloaded copies. The publisher downloads
   the same artifact IDs, checks the original checksums and reinspects each
   archive before publishing either package.
   An arm64 macOS runner checks the SDK archive checksum before extraction and
   after preparing a diff inventory with a released desktop Node that enforces
   library validation.
   Three TypeScript test shards and the MCP tests also run before publication.
   After every shard and package check passes, approve the **npm** deployment
   for **Publish npm and container images**. This authorizes the npm archive
   and the matching container images built from the tagged release. The job
   publishes the verified archive to npm with signed provenance.
3. `node-github-release` verifies the public package, provenance, tag, and
   archive before publishing the GitHub release. It prepends the reviewed
   summary to GitHub's categorized notes.
4. The same workflow runs `published-install-smoke` against the exact published
   version on Linux, macOS, and Windows. It uses the current release automation
   so the checks also work for historical backfills.
5. If the release source contains `action.yml`, the workflow prepares the
   Action from that exact source commit, pins its runtime to the verified npm
   version and integrity, and fetches the locked runtime through Socket Firewall
   with an empty cache before executing it. The lock retains public npm URLs.
   It builds and tests the distribution in a job with read-only repository
   permissions. A second read-only job downloads the tested runtime lock by
   artifact ID and independently rebuilds and checks the distribution. A fresh
   publisher downloads the rebuilt distribution by exact artifact ID, checks
   its SHA-256 against the independent verifier before parsing it, checks its release/run identity, and
   promotes only the matching distribution without installing build dependencies.
   It revalidates the remote tag before publishing release metadata. It creates
   `action-vX.Y.Z` and publishes a companion GitHub Release with the Action
   manifest and SBOM attached before publication makes those assets immutable.
   The companion links to the `npm-vX.Y.Z` changelog and lists the full Action
   distribution commit SHA. The workflow leaves the previous **Latest** release
   in place while it prepares the Action. After publishing and verifying the
   Action metadata, it rechecks npm and GitHub for newer stable versions. If
   npm lists this version and it is still the newest stable version, the workflow
   marks `action-vX.Y.Z` **Latest** so
   Marketplace's **Use latest version** button selects the tested distribution.
   A final status job reports publication, installation smoke, Action, and
   container results.

Recovery of an already published
version uses the original npm archive.

The Action tag points to a generated distribution commit whose parent is the
CLI release commit. That additional commit contains the runnable Action bundle
and runtime lockfile. Its release manifest records both commits, both tags,
the aligned version, and the npm integrity. Metadata finalization verifies the
bundle hashes against the files being published. Consumers can pin the Action's
distribution commit from that manifest.

Historical releases whose source predates `action.yml` skip Action publication
and still run the exact-version installation checks. The workflow does not add
Action code from a later commit to an older CLI release.

After npm accepts a release, its publish-time scan can delay installation.
GitHub publication retries a missing version every 30 seconds for up to
30 minutes. Once the version is available, it verifies the archive and signed
provenance. Other registry errors fail immediately. If the wait expires,
[retry GitHub publication](#recover-or-repair-a-release) when the version is available.

`node-release` generates the npm plugin payload from the canonical source under
`plugins/codex-security/` during `prepack`. The generated
`sdk/typescript/_bundled_plugin/` directory is not a committed release input;
do not prepare a release by editing or committing files there.

A single progress comment on the merged release PR tracks post-merge CI,
verification and approval, public-package provenance, installation checks, and
Action and container publication. It links to pending deployments and relevant
workflows. Main CI completion requests the first update even if CI failed.

Each automatic release dispatch starts an observer with the returned run ID;
it does not rely on chained `workflow_run` events from the built-in token. The
observer checks release jobs every 30 seconds, including during protected approval
waits, and requests a refresh when a milestone changes. Reruns update the same
comment with their latest results; queued duplicates leave the active run and
approval link visible. Historical stages without a recorded run appear as
**Not recorded**. The comment covers automated workflows; Marketplace publication
is a separate step.

Observers are subject to GitHub's job time limit. To resume observation after a
long approval wait, run `release-progress` on `main` with the release `run-id`
and `watch` enabled. GitHub publication starts its own observer after npm succeeds.

The observer and comment writer execute only helpers from protected `main`.
Only the comment writer can update PR comments, and only the observer can request
a refresh. Reporting runs independently of the tag-cut job. Verification and
publication jobs retain their existing permissions. The dispatch jobs use their
existing Actions permission for a best-effort notification bounded to 15 seconds,
within the downstream resolver's 60-second completion wait. Progress-reporting
failures do not block publication; workflow results remain authoritative.

Monitor all three workflows and the final status in `node-github-release`.
The npm package and CLI GitHub release become public before the installation,
Action, and container checks finish. Announce the automated release as complete
only after npm and GitHub publication, exact-version installation checks, and
applicable Action and container publication have all succeeded. The final job
summarizes each result. Marketplace publication is a separate step; a successful
workflow does not confirm a Marketplace listing.

For new scanner releases, `node-github-release` publishes the matching Action
before starting the Debian and Wolfi builders. The Action distribution records
the runtime dependency lock used by both images with the verified npm tarball.
Debian (amd64 and arm64) and Wolfi (amd64) use the tagged release recipes.
After the image builds pass, the coordinator publishes the tested images
under the release approval and verifies both public version tags.

To recover a missing image, dispatch `node-github-release` on `main` with the
original `npm-vX.Y.Z` tag. The default backfill uses the release recipes.
Publishing missing images for a historical npm-only approval, or using a
different Wolfi recipe commit on request, requires a `container` approval.
Releases from 0.5.0 with a Dockerfile but without coordinated Wolfi
builds require only Debian. Earlier releases or releases without a Dockerfile
skip containers. For retry instructions and independent Wolfi OS revisions, see
[Container releases](docker/README.md#publishing).

## Publish Daybreak alongside Codex Security

By default, the npm release publishes only `@openai/codex-security`.
Before enabling Daybreak, have an npm organization owner confirm that
direct trusted publishing is permitted for both packages. If npm requires
[dual-use declarations](https://docs.npmjs.com/policies/dual-use/), both
packages need disclosure metadata and a root `DISCLOSURE` file. Keep
pairing disabled until the workflow supports staged publication with
provenance and npm two-factor approval.

The name must exist before configuring [trusted publishing](https://docs.npmjs.com/trusted-publishers/).
If direct publication is permitted and the name is new, have an
authorized maintainer publish a reviewed public
`0.0.0-bootstrap.0` prerelease with two-factor authentication under the
`bootstrap` tag. Leave the intended stable version unused. Configure
`@openai/daybreak` for this repository, `node-release.yml`, the protected
`npm` environment and direct publication. Disallow publish tokens.
Complete the first trusted publication within two days or recreate the
expired configuration.

Set the Actions repository variable `PUBLISH_DAYBREAK` to `true` before
cutting a new release. The same deployment approval covers both packages.
Review both verified artifacts before approving it. The archives carry
the same version, commit, SDK exports and bundled runtime. Only the name,
description, command map and README differ. Daybreak installs `daybreak`.
The original package keeps `codex-security` and `cs`. The GitHub release,
Action and containers keep using the original archive. Both packages
remain supported.

Check a pair locally from the repository root with build dependencies installed.

```sh
out="$(mktemp -d)"
pnpm --dir sdk/typescript pack --pack-destination "$out"
node sdk/typescript/scripts/check-package.mjs --pack-daybreak "$out/daybreak" "$out"/*.tgz plugins/codex-security/plugin-files.json
node sdk/typescript/scripts/check-package.mjs --daybreak "$out"/daybreak/*.tgz plugins/codex-security/plugin-files.json
node sdk/typescript/scripts/smoke-daybreak.mjs "$out"/*.tgz "$out"/daybreak/*.tgz
```

The protected workflow publishes Daybreak first and verifies its integrity
and signed provenance before publishing Codex Security. Each publish sets
that package's `latest` tag independently. There can be a brief version
difference. The signing job records whether Daybreak was verified. For paired
releases, `published-install-smoke` checks both packages at the exact version,
including on GitHub release retries. To repeat these checks manually, select
`paired` and supply `X.Y.Z`. Check both `latest` tags before announcing.

If Daybreak succeeds and Codex Security fails, leave the variable enabled
and rerun the failed jobs on the same `npm-vX.Y.Z` tag to reuse both verified
artifacts. The signed Daybreak archive must match the candidate byte for byte.
A different rebuild, a newer stable Daybreak version or a provenance mismatch
stops the release. Resolve partial releases before tagging another version.
Recovery of a published Codex Security release never adds Daybreak.
Unset the variable to return future releases to Codex Security only.

## Publish to GitHub Marketplace

Before announcing a new release that includes the GitHub Action, a maintainer
must publish the companion `action-vX.Y.Z` release to GitHub Marketplace.

1. After `node-github-release` succeeds, follow **edit the Action release** in
   the **release status** job summary, or open `action-vX.Y.Z` and choose **Edit**.
   That tag contains the tested Action distribution. `npm-vX.Y.Z` points to the
   CLI source.
2. Under **Release Action**, select **Publish this Action to the GitHub Marketplace**.
3. Confirm the metadata checks pass. The Marketplace display name comes from
   `name` in the tagged `action.yml`, currently **OpenAI Codex Security**.
   GitHub requires a globally unique Action name. If a released version's name
   is rejected, correct the source metadata and publish a new version; do not
   move an existing release tag.
4. Select **Security** as the primary category and **Code review** as the
   optional secondary category. Confirm the security contact and complete any
   organization-owned Marketplace agreement requirements.
5. Review the listing details, leave the workflow's **Latest** selection in
   place, and choose **Update release**. On the public Marketplace page, verify
   that **Use latest version** shows `uses: openai/codex-security@action-vX.Y.Z`
   for the newest version. For a backfill, select the older version explicitly.

Changing the Marketplace display name does not change the repository reference
used by workflows or the npm package name. Existing releases retain their tagged
metadata. See [GitHub's Marketplace publishing requirements](https://docs.github.com/en/actions/how-tos/create-and-publish-actions/publish-in-github-marketplace).

## Verify

Check the published state before announcing the release:

- `npm-vX.Y.Z` points to the merged release commit.
- `npm view @openai/codex-security@X.Y.Z` reports the expected version and
  commit, and the provenance check passed in `node-release`.
- The npm GitHub Release is stable, has the correct title, and contains one
  verified npm package archive.
- The exact-version published installation checks succeeded.
- For releases at or after 0.5.0 with a Dockerfile, container publication
  succeeded and the version tag is publicly pullable on Linux `amd64` and `arm64`.
  For coordinated Wolfi releases, verify `X.Y.Z-wolfi-amd64` is publicly
  pullable on Linux `amd64` as well.
- For releases with the Action, `action-vX.Y.Z` points to the distribution
  commit recorded in its manifest, whose parent is the CLI release commit.
  Its companion GitHub Release contains the manifest and SBOM, links to the
  npm changelog, and lists that full distribution commit SHA. The manifest and
  runtime lock identify the same CLI version and npm integrity.
- For new releases with the Action, the public Marketplace listing offers the
  matching `action-vX.Y.Z` version.
- GitHub's **Latest** release is `action-vX.Y.Z` for the newest stable version
  with an Action. Only releases that predate the Action can mark `npm-vX.Y.Z`
  **Latest**, and only if no newer stable version exists. Backfills leave the
  newer release in place.
- For releases created under this process, the reviewed highlights, category
  headings, documentation links, and full comparison link are correct.
  Historical releases may have generated notes only.
- Every merged pull request is included or has an intentional
  `skip-release-notes` label.
- Once the documented version ships, publish any prepared docs updates and
  verify the changed instructions on the live site.

The `published-install-smoke` workflow checks each exact version during release
publication. It also checks npm's current `latest` daily and on pull requests
changing its smoke checks. Manual dispatch accepts a **version** (default
`latest`) and an optional **ref** for the source of the smoke checks. It installs
into a temporary consumer, verifies the requested version, checks the npm CLI
shim and public SDK, starts the bundled Codex executable with `--version`,
and initializes the bundled MCP server. Linux covers supported Node majors
22, 24, and 26; macOS and Windows cover Node 24. These checks use temporary
configuration directories and do not run scans or call model APIs.

The smoke test verifies the installed package independently of the version on
`main`, so it can run while the checkout contains unreleased changes. A failure
reports the installed version or failing startup command in the Actions log;
inspect that job before treating it as a release regression. To reproduce
locally, run `node sdk/typescript/scripts/smoke-published-package.mjs X.Y.Z`
from the repository. Omit the version to check `latest`.

## Recover or repair a release

Do not retarget a release tag or replace a published package version.
For each npm name, recover the original signed archive. See
[paired npm releases](#publish-daybreak-alongside-codex-security) for a
partial Daybreak release.

`node-release` can recover only the highest stable version published on npm.
A newer stable version stops recovery before approval. On eligible retries,
**Verify existing npm release** requests **npm** approval to check the
original archive and its signed provenance. This recovery job has read-only
access. Only the new-version publisher can request an npm publishing token.
When updating the npm CLI in `.github/scripts/release-npm.sh`, update its
version and SHA-512 digest together. The release jobs verify the archive
before unpacking it.

Container publication reuses the signing attempt’s combined approval.
If none was recorded, the coordinator requests **container** approval before
publishing missing images.

To retry GitHub publication or backfill an older release, run
`node-github-release` from `main` with the existing `npm-vX.Y.Z` tag.
If automatic lookup fails, pass the successful `node-release` run ID for that
tag as `run_id`. The workflow rechecks the npm artifact and provenance before
creating or updating the release, repeats exact-version installation checks
and completes applicable Action publication.
If `action-vX.Y.Z` already exists, recovery checks its package manifests and
lockfiles against the reviewed source and CLI release identity before installing
dependencies or running package scripts. It then reuses that distribution commit.
Do not move that tag or regenerate the release from newer Action source.
The workflow verifies existing Action release assets and can finish a partial
draft before publishing it. It stops if the release is marked as a prerelease
and never replaces assets on a published release. If only the **Latest** update
failed, rerun the workflow for the same tag. It checks for newer versions again
before promoting the Action.

For example, if `npm-v0.4.0` is already immutable and its Action publication
failed, rerun `node-github-release` from `main` with `tag: npm-v0.4.0`. The retry
creates the missing `action-v0.4.0` companion release without adding or replacing
assets on the npm release. A failure after npm publication can leave the npm
package or GitHub Release visible while later checks or Action publication
remain incomplete; use the final workflow status to identify the remaining work.

To repair categories on an existing release, correct the merged pull request's
title as needed and update its release labels directly. Automatic categorization
uses title checks started while the PR was open. For a title changed from
`test:` to `fix:` after merge, remove `skip-release-notes` and apply `bug` to
include the PR under Fixes. Then rerun `node-github-release` for the tag.

For a release that predates `.github/release-notes.md`, start the existing release
body with this marker block. Keep a blank line between the end marker and the
generated notes:

```text
<!-- codex-security-release-summary:start -->
Reviewed summary
<!-- codex-security-release-summary:end -->

Generated notes
```

The workflow preserves that marked summary and replaces the generated section.
After any recovery or repair, repeat every verification step above and review
the final public release body.
