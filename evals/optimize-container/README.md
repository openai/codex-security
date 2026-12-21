# Container optimization evaluations

Start with the Docker checks. They test the optimizer that ships with the CLI and work without a model account. The optional experiment asks whether a model proposes better layouts with the skill. It uses the Docker checks as evidence and a fixed acceptance rule for each case.

## Quick checks

Use Node.js 22 or later. From the repository root with SDK dependencies installed, run the grading contracts and build the CLI.

```sh
node --test evals/optimize-container/test-eval.mjs
pnpm --dir sdk/typescript run build:ci
```

Review the fixtures before running them. Use a disposable Linux Docker daemon, BuildKit and a private directory outside the checkout. Point Docker at the intended Unix socket. The example assumes the system socket belongs to this executor. Do not run on a production machine. The builds may download pinned base images. Workloads run without network access.

```sh
out=$(mktemp -d)
export DOCKER_HOST=unix:///var/run/docker.sock DOCKER_CONFIG="$out/docker"
mkdir "$DOCKER_CONFIG"
unset DOCKER_CONTEXT DOCKER_TLS DOCKER_TLS_VERIFY DOCKER_CERT_PATH BUILDX_BUILDER BUILDKIT_HOST
node evals/optimize-container/run.mjs "$out/quick"
```

This runs the first four cases. To repeat only the orders case, use a new output directory and append `orders` to the command. Each fixture saves its plans, CLI reports and a summary. Expect some CLI plans to return status 1. The runner verifies when that should happen. It removes temporary tags, containers and volumes. BuildKit caches remain on the executor. After an interruption, inspect resources before discarding the executor.

| Case           | What would fool a weaker optimizer                                              | Expected decision                                                                                 |
| -------------- | ------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| Translation    | English passes when Spanish silently falls back to English                      | Reject the incomplete image after checking Spanish                                                |
| Update         | The last layer is a 13-byte notice. A version bump changes the layer underneath | Choose the split layout and keep the original if the split is unavailable                         |
| Orders         | An upgrade can read a previous order and still fail to update it                | Reject lost state and the wrong group, accept the working non-root pair                           |
| Shared host    | Two individually smaller pairs duplicate the same tools on different parents    | Share tools across dev images, check all nine configurations and the temporary rollback footprint |
| Debian scanner | A flattened app shrinks while dev still needs the entire original               | Keep the original after checking help, mock scans, SQLite history, JSON and SARIF                 |

For the fifth case, build a **tagged** local scanner using the repository Dockerfile. This is a larger build with network access during packaging. Use a new tag on the disposable daemon. The evaluator does not remove this input tag.

```sh
docker build --target scanner -t optimizer-eval:input --iidfile "$out/scanner.id" .
SCANNER_IMAGE=$(cat "$out/scanner.id") node evals/optimize-container/run.mjs "$out/package" scanner
```

The cases use small synthetic applications and a real packaged scanner with empty input and synthetic findings. File lengths, expected outputs and known layer boundaries supply independent assertions. The tests check uncompressed local bytes. They cannot predict compressed registry traffic, startup distributions, vulnerability counts or all future update patterns.

## Optional agent experiment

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

Inspect `grades.json` by case and repeat. Count broken proposals, storage or update regressions, missed savings and correct decisions to keep the original. A missing or malformed answer stays in the denominator and fails grading. A missing or failed Docker case prevents grading. Each Codex trial records runtime and available token counts in `usage.json`. Avoid interpreting a tie or a few correlated repeats as a measured improvement. When all arms saturate the benchmark, add an independently reviewed fixture before drawing conclusions about the skill.
