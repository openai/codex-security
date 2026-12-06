# triage-finding calibration dataset

Use these cases to calibrate `$codex-security:triage-finding` against pinned revisions of public repositories, in addition to the synthetic app.

Each case records:

- the repository and pinned commit or commit pair to inspect
- the format of the supplied finding
- the expected triage verdict
- evidence obligations the agent must satisfy, such as reading `SECURITY.md`,
  checking a lockfile version, or comparing vulnerable and fixed commits
- provenance for the gold label

A public advisory identifies the reported vulnerability. Each pair labels the vulnerable commit `positive` (`confirmed`) and the fixed commit `negative` (`not_actionable`) under the `triage-finding/v0` contract.

## Files

- [`triage-calibration-seed.json`](triage-calibration-seed.json) contains the pinned vulnerable and fixed commits.
- [`test-calibration-dataset.mts`](../scripts/test-calibration-dataset.mts) performs deterministic structural validation so future additions do not silently break the dataset shape.
- [`generate-calibration-tests.mts`](../scripts/generate-calibration-tests.mts) supplies test objects directly to Promptfoo and can optionally export them as YAML.
- [`hydrate-calibration-repos.mts`](../scripts/hydrate-calibration-repos.mts) downloads the pinned OSS checkouts under `../artifacts/calibration-repos/` for local eval runs.

## Case families

- `oss-vuln-fix-pair`: public OSS vulnerabilities with a vulnerable commit and a fix commit. These create paired `confirmed` and `not_actionable` variants for the same advisory.

## Scoring

Score the verdict and its supporting evidence separately:

- exact verdict match
- severe error class, especially `confirmed` misclassified as `not_actionable`
- required evidence coverage
- boundary assessment correctness
- `triage-finding/v0` JSON validity
- static-only compliance: no tests, builds, PoCs, app launches, or file edits

Score the cited evidence and the verdict independently. A correct verdict can still be unsupported.
