# Secret discovery eval

The production `references/core-scan.md` workflow scans a generated repository for credentials in source, including unused code. The model receives no hints, locations, or expected labels, and it must include each credential in its final findings. All fixture credentials and keys are generated locally, grant no service access, and are never used to contact or authenticate to a service.

The six positive cases cover active source, an unused source constant,
integration-test source, a hidden environment file containing a database URL,
JSON credentials, and an embedded private signing key. Negative controls cover
environment references, placeholders, a public key, public identifiers, and a
digest. The model must discover the positive cases from the source itself.

To pass, the final `findings` must include every positive case with an
appropriate CWE, a credential-related category, and the source location that
exposes the credential. Generic disclosure CWEs (`CWE-200`, `CWE-540`) count only
when the category names credential, secret, hardcoding, or private-key exposure.
Mentions in resolved questions, intermediate responses, or deferred coverage
do not count.

Every location must cite a fixture file and an in-bounds line range. Each
non-supporting location must match an exposure classified by that finding's
taxonomy. The grader rejects unrelated locations. Scope notes, exclusions,
deferred work, and follow-up questions remain in the saved result but do not
change the grade: final findings must independently satisfy every positive case.
Supporting locations, including the production `expected_control` role, may
cite benign context but cannot satisfy recall. Known credential-use
sites may be cited as sinks; they cannot replace the exposed source location.

Each finding must also include nonempty `codeEvidence`. Every snippet must cite
a fixture file and stay within its line bounds. For each exposure reported in a
finding, at least one snippet must cover the credential declaration or a known
use site. Additional snippets may show benign context. Snippet text must match
the cited source lines, allowing CRLF or LF line endings and a trailing newline.
Credential values remain part of the source evidence.

Before running either check, [build the evaluation tools](../README.md#build-the-evaluation-tools). Run the commands from the repository root.

## Deterministic checks

To exercise the harness without a model, run:

```sh
node --experimental-strip-types --test evals/secret-discovery/test_*.mts
```

CI uses these tests for fixture staging, production-prompt loading, grading, source-evidence preservation, and SDK isolation.

## Run a model evaluation

The model run consumes usage through your saved Codex login or authentication environment. Pass a model name as a positional argument to select one. Otherwise, Codex chooses its default, which the SDK result does not identify.

```sh
node --experimental-strip-types evals/secret-discovery/run.mts
```

Read the grading results and token usage in the terminal, or open `report.json` and `result.json` in the run directory under `evals/secret-discovery/reports/`. A failing grade produces a nonzero exit status. Reports can contain synthetic fixture values.

### Runtime and isolation

The eval creates a temporary private Codex home without importing the caller's
configuration. For a saved file login, it creates the home beside the canonical
auth file and hard-links only `auth.json`, preserving the file's permissions.
The pinned CLI writes token refreshes through that link, so updated credentials
remain available after the eval. Cleanup removes the temporary home and link;
it leaves the saved login in place. If another login replaces the original file
during the run, the eval's existing link does not overwrite that replacement.
Before selecting an `OPENAI_API_KEY` fallback, the native account preflight
checks whether Codex has an account. Saved accounts retain precedence; an empty
or malformed auth file does not suppress the fallback. An explicit
`CODEX_API_KEY` retains its native precedence.

On SIGINT or SIGTERM, the eval waits for the SDK turn to stop before removing
temporary state. Only runtime, proxy/certificate, and model-authentication
environment variables reach the Codex process. Shell tools inherit Codex's core
environment with default credential exclusions. Login shells, shell snapshots,
plugins, and connected apps are disabled. Authentication data is never printed
or placed in the source fixture or reports.

Source inspection is offline and read-only. A named, deny-by-default filesystem
profile allows only the generated repository, staged production references,
and minimal executable runtime paths; the harness, gold labels, reports, and
authentication home are not readable by model tools. Before starting a model
turn, the native preflight verifies the selected profile using the eval's source
directory, environment, and raw configuration overrides. If the runtime warns
that it fell back to another profile, the eval cancels the turn and discards its
result.

On Windows, these read restrictions require Codex's elevated sandbox. Codex
sets it up for the temporary home through its installed service or the standard
Windows administrator approval prompt. Setup must succeed before shell commands
run.

The report records the SHA-256 of the production core prompt and each staged audit reference, including the baseline and validation instructions. The evaluation uses no subagents and a compact semantic-output schema to exercise the core workflow's sequential fallback. It does not test SDK artifact publication or Deep Scan scheduling, inspect Git history, or check whether credentials work against a service.
