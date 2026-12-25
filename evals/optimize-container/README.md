# Container optimization evaluations

Start with the Docker checks. They test the optimizer that ships with the CLI and work without a model account. The optional experiment asks whether a model proposes better layouts with the skill. It uses the Docker checks as evidence and a fixed acceptance rule for each case.

## Quick checks

Use a [supported Node.js version](../../sdk/typescript/package.json). From the repository root with SDK dependencies installed, build the CLI and run the grading contracts.

```sh
pnpm --dir sdk/typescript run build
node --test evals/optimize-container/test-eval.mjs
```

Review the fixtures before running them. Use a disposable Linux Docker daemon, BuildKit and a private directory outside the checkout. Point Docker at the intended Unix socket. The example assumes the system socket belongs to this executor. Do not run on a production machine. The builds may download pinned base images. Workloads run without network access.

```sh
out=$(mktemp -d)
export DOCKER_HOST=unix:///var/run/docker.sock DOCKER_CONFIG="$out/docker"
mkdir "$DOCKER_CONFIG"
unset DOCKER_CONTEXT DOCKER_TLS DOCKER_TLS_VERIFY DOCKER_CERT_PATH BUILDX_BUILDER BUILDKIT_HOST
node evals/optimize-container/run.mjs "$out/quick"
```

This runs the first five cases. To repeat only the orders case, use a new output directory and append `orders` to the command. Each fixture saves its plans, CLI reports and a summary. Expect some CLI plans to return status 1. The runner verifies when that should happen. It removes temporary tags, containers and volumes. BuildKit caches remain on the executor. After an interruption, inspect resources before discarding the executor.

| Case           | What would fool a weaker optimizer                                                               | Expected decision                                                                                              |
| -------------- | ------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------- |
| Translation    | English passes when Spanish silently falls back to English                                       | Reject the incomplete image after checking Spanish                                                             |
| Update         | The last layer is a 13-byte notice. A version bump changes the layer underneath                  | Verify the new version, choose the split layout and reject stale or wrong targets                              |
| Orders         | An upgrade can read a previous order and still fail to update it                                 | Reject lost state and the wrong group, accept the working non-root pair                                        |
| Shared host    | Two individually smaller pairs duplicate tools, or bundle changing code with stable dependencies | Compare nine configurations per experiment. Share tools across dev images and update only the changing program |
| Releases       | Two layouts with the same cold size put different files last                                     | Select opposite COPY orders for a program edit and a dictionary refresh                                        |
| Debian scanner | A flattened app shrinks while dev still needs the entire original                                | Keep the original after checking help, mock scans, SQLite history, JSON and SARIF                              |

The update case keeps the version assertion in a reviewer-owned `updateValidation` workload. The CLI must check the rebuilt source and candidate on both fresh and replacement runs. In `translation/invalid-updates-report.json`, both the original v1 app ID and the different v1 development ID must fail as updates. The working v1 app passes the normal language tests in either case.

The shared case also compares two layouts with identical development images in `shared/near-tie-report.json`. Bundling 64 KiB of developer tools in production avoids duplicating only a short preview script on a shared host. Both choices meet the cost limits. The lean app should win because the lower of its two savings is within 1 KiB of the best value and it saves more in production through one update.

For the scanner case, build a **tagged** local scanner using the repository Dockerfile. This is a larger build with network access during packaging. Use a new tag on the disposable daemon. The evaluator does not remove this input tag.

```sh
docker build --target scanner -t optimizer-eval:input --iidfile "$out/scanner.id" .
SCANNER_IMAGE=$(cat "$out/scanner.id") node evals/optimize-container/run.mjs "$out/package" scanner
```

The cases use small synthetic applications and a real packaged scanner with empty input and synthetic findings. File lengths, expected outputs and known layer boundaries supply independent assertions. The tests check uncompressed local bytes. They cannot predict compressed registry traffic, startup distributions, vulnerability counts or all future update patterns.

## Compare representative releases

Use the same Docker setup as the quick checks. To run just the self-contained two-release example, use a fresh directory.

```sh
node evals/optimize-container/run.mjs "$out/example" releases
```

Both layouts save 32 KiB at installation. A trailing `WORKDIR` adds a zero-byte filesystem layer with the classic Docker store. To price edits to the second file the CLI must distinguish that layer from metadata in the saved image configuration. This exercises local accounting without enabling gzip estimates. Editing only the program costs 4 KiB with the program last and 12 KiB with the dictionary last. Changing only the dictionary costs 12 KiB and 8 KiB respectively. The test checks the bytes against the known file lengths and requires a different winner for each change.

For your own builds, use a clean PATH with trusted executables outside the checkout and all plan directories. Supply two or more measured [comparison plans](../../sdk/typescript/docs/cli.md#optimize-a-container-image) and keep the images tagged locally until the comparison finishes.

```sh
node evals/optimize-container/releases.mjs "$out/comparison" edit.json runtime.json
```

1. Freeze the original, ordered app/dev pairs, checks, reserved workloads, retained images and host counts. If you supply multiple services, also freeze their order and `configurations`. Each plan must use the same fields and values, including any explicit defaults. Proposal files are resolved before comparing the plans.
2. Rebuild from that baseline independently for each change. Only `updatedSource`, each `updatedApp` and `updateValidation` may vary. Each plan needs a distinct set of rebuilt source IDs. Use a release check that would fail against the old version. An application health check alone can pass on the wrong release.
3. Read `summary.json` alongside the numbered plan snapshots and CLI reports. The file numbers start at one. Each `selected` is the zero-based position in `options`, matching the original candidate or configuration order. A valid `null` means keep the original. For multiple services, inspect the configuration's `indexes` even if a service has a different winner in isolation.

A `stable` result means all tested releases made the same decision. A `changed` result means at least one decision differed. Both exit successfully. A failed reference, an incomplete trial, or missing required prices gives `inconclusive` and exit status 1. The CLI marks a candidate `incomplete` when Docker cannot run a check, a probe or observer runs out of memory, or the original image cannot seed the state for an upgrade. A confirmed early exit of the candidate service or a failed probe assertion disqualifies the candidate.

Even with fleet costs, the CLI needs standalone production image savings (`savedBytes`) for each compatible option. To check ties, the benchmark ranks challengers again using zero for unknown migration costs and the largest individual dev image for an unknown dev footprint. Identical target sets with the same host counts keep equal costs. Otherwise it treats missing costs independently and keeps the CLI winner's missing costs ranked last. If the winner changes under these assumptions, the result is inconclusive. This conservative check may leave a tie unresolved even when more detailed layer data would settle it.

If Docker cleanup fails (`cleanupFailed`), the benchmark saves a partial, inconclusive summary and stops. Check the daemon for leftover resources before retrying. Invalid input or a CLI execution failure also stops the benchmark. Check errors, blockers and the original reports before adopting a winner. The reports may contain raw service diagnostics.

Each plan runs the real CLI, including baseline checks. Budget for those repeated tests. Compare `sourceUpdateBytes` for keeping the original with each option’s `updateBytes`. The benchmark includes the reference cost even if every candidate fails before pricing. A null cost is unknown. With host counts, check `fleet.updateBytes`. Optional gzip estimates are separate. These runs model alternative next releases with the previous version cached. They do not simulate consecutive upgrades, apply release weights or change CLI ranking.

A stable choice can still have a narrow margin. Check `savings.pairSavedBytes` in the CLI report for a single service with default placement. If the pair saves 2,186 bytes, adding 2,187 unique bytes to the developer image alone makes it ineligible even if the app saves hundreds of megabytes. To test placement, repeat the full comparison in separate directories with `"hosts": {"shared": 1}` and `"hosts": {"app": 1, "dev": 1}`. Keep the same host counts across all releases within each comparison. Check the fleet savings and migration costs before choosing a layout.

## One agent proposes a layout

This optional experiment tests an original proposal with the same CLI used for the quick checks. A single Codex session receives the current skill, the source Dockerfile, a file inventory and the program. It chooses which files to copy into app and dev and how to group them into layers. The evaluator supplies the instructions, base, user, entrypoint, probes, update and final plan. No model scores the result.

Prepare the prompt in a private directory. The second command makes **one paid or quota-consuming request** using a trusted Codex CLI and the model you set in `model`. To use an existing agent instead, give a fresh session only `01/prompt.txt` and save its JSON response in `01/answer.json`. Keep the evaluator and reserved checks outside that session.

```sh
node evals/optimize-container/experiment.mjs "$out/one" layout
node evals/optimize-container/model.mjs "$out/one" "$model"
LAYOUT_FILE="$out/one/01/answer.json" node evals/optimize-container/run.mjs "$out/generated" proposal
```

The layout has two arrays, `app` and `dev`. Each inner array groups fixture filenames into one COPY. Dev inherits app. Only known files can be placed, each at most once. The evaluator rejects arbitrary Dockerfile instructions, duplicate files and attempts to supply tests or scores. It checks the notice, program and dev diagnostic, runs a version bump on the source and proposed app and saves the built IDs in `proposal/proposal.json`. The separate `final-plan.json` includes the reserved language check and release probe. Reuse the saved layout with a fresh output directory to replay it without another request.

Inspect `proposal.result.selected` in `summary.json` for `proposal` or `keep`. A passing evaluation means the CLI verdict matched independent expectations from the fixture files. A broken or costly proposal should produce `keep`. Compare both savings, update bytes and failed workloads in `proposal/final-report.json`. This single task tests file placement only. It cannot establish how reliably an agent can rewrite arbitrary Dockerfiles.

## Optional fixed-choice experiment

Compare plain instructions, the previous optimizer skill and the current skill. Use a trusted previous checkout with its CLI already built. Save that version's plugin instructions and printed workflow as the baseline. Pass only the prepared prompt to each participant.

```sh
mkdir "$out/baseline"
cp "$previous/plugins/codex-security/skills/optimize-container/SKILL.md" "$out/baseline/plugin-v1.md"
node "$previous/sdk/typescript/bin/codex-security.mjs" optimize-container --skill >"$out/baseline/workflow-v1.md"
node evals/optimize-container/experiment.mjs "$out/trials" "$out/baseline"
node evals/optimize-container/model.mjs "$out/trials" "$model"
node evals/optimize-container/grade.mjs "$out/trials" "$out/quick" "$out/package"
```

Set `previous` and `model` explicitly. The model step uses a trusted Codex CLI on PATH with the configured account. It starts **45 paid or quota-consuming requests** if all complete. It stops on infrastructure failure and skips existing answers when resumed. Keep model, account configuration and effort constant. Start a new experiment directory for a different model or workflow. To use another runner, give a fresh session only one numbered directory's `prompt.txt` at a time. Save its response as `answer.json` in that directory. The format is `{"choice":"A","reason":"One sentence."}`. Never give participants the manifest, grading code or Docker reports.

Each task has three repeats with matched menus across arms. Order rotates between repeats. The scanner prompt uses fixed byte counts from a reference build. New builds must reproduce the rejection, although their exact byte counts may change. The cold translation question accepts either complete layout. The update question requires the split. The model picks among fixed layouts and cannot execute arbitrary builds. This isolates recommendation quality. It does not test discovery of a skill, writing an original Dockerfile, generating independent probes or repairing a failed deployment.

Inspect `grades.json` by case and repeat. Count broken proposals, storage or update regressions, missed savings and correct decisions to keep the original. A missing or malformed answer stays in the denominator and fails grading. A missing or failed Docker case prevents grading. Regenerate older Docker summaries that lack the invalid rebuild and near-tie controls. Each Codex trial records runtime and available token counts in `usage.json`. Avoid interpreting a tie or a few correlated repeats as a measured improvement. When all arms saturate the benchmark, add an independently reviewed fixture before drawing conclusions about the skill.
