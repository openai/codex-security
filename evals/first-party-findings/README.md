# First-party finding checks

These small synthetic cases compare the previous `cs validate findings.json`
with the current `cs validate findings.json --format json` on the same Git revision.
The fixture apps are for static inspection only. No application dependencies are needed.
The mixed case stores its intentionally vulnerable handler as `preview.py.txt`.
The driver restores `preview.py` in the temporary checkout before either CLI
reads it. Neither run starts the application.

In a separate checkout, use a revision from before `cs validate` switched to
the investigation engine. [Install the dependencies](../../sdk/typescript/TESTING.md#install-dependencies)
and build the CLI and plugin in both checkouts.

```bash
pnpm --dir sdk/typescript run build
pnpm --dir sdk/typescript run build:plugin
```

Sign in and run from the current repository root. Set `BASELINE_SDK` to the
trusted previous build. The driver runs eight live validations per repetition
and uses the same model and effort for both builds.

```bash
BASELINE_SDK=/path/to/previous/sdk/typescript MODEL=YOUR_MODEL EFFORT=high \
  node evals/first-party-findings/run.mjs
```

| Case       | Input       | Expected baseline      | Expected candidate                                  |
| ---------- | ----------- | ---------------------- | --------------------------------------------------- |
| read-doc   | One finding | reportable             | potentially_exploitable                             |
| safe-sort  | Array       | suppressed             | ruled_out                                           |
| mixed      | Scan export | reportable, suppressed | potentially_exploitable, ruled_out                  |
| unresolved | One finding | deferred               | unknown with an open question about deployed policy |

Review the baseline prose and check the cited paths. The mixed case should
distinguish the two callers of the same HTML helper. The unresolved case
requires a policy that the repository does not contain.

Compare all reported input and output tokens per invocation. Cached input is
part of input, and reasoning output is part of output. Neither should be added
again. The driver fails if any pair reaches twice the baseline token count,
if usage is missing, or if the candidate returns an unexpected verdict. Treat this
as a regression test on small fixtures. Repeated live runs can vary.
