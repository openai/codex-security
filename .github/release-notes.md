<!-- release-version: 0.16.0 -->

<!-- release-section: highlights:start -->

## Highlights

<details>
<summary>Changes to review for highlights</summary>

- reject incomplete Endor lists without a next-page token ([#3958](https://github.com/openai/codex-security/pull/3958))
- skip self-matches and reject overlapping groups on replay ([#3950](https://github.com/openai/codex-security/pull/3950))
- read the complete changed path list on large pull requests ([#3955](https://github.com/openai/codex-security/pull/3955))
- stop checkpoint writes when the output directory changes ([#3967](https://github.com/openai/codex-security/pull/3967))
- guide interrupted callers back to the pending scan ([#3989](https://github.com/openai/codex-security/pull/3989))
- detect Checkmarx prologs and alternate ArmorCode IDs ([#4056](https://github.com/openai/codex-security/pull/4056))
- recognize empty Black Duck and Veracode reports ([#4076](https://github.com/openai/codex-security/pull/4076))
- recheck directory entries before accepting a snapshot ([#4075](https://github.com/openai/codex-security/pull/4075))
- honor cancellation while reading an automatic scanner snapshot ([#4067](https://github.com/openai/codex-security/pull/4067))
- record the active instruction digest with custom validation ([#4072](https://github.com/openai/codex-security/pull/4072))
- use consistent checkout paths for report files ([#4082](https://github.com/openai/codex-security/pull/4082))
- keep different callers separate across lead reviews ([#4059](https://github.com/openai/codex-security/pull/4059))
- handle rejected dependency tool requests and cleanup ([#4125](https://github.com/openai/codex-security/pull/4125))
- tighten TypeScript checks for the GitHub Action, examples and tooling ([#4131](https://github.com/openai/codex-security/pull/4131))
- check bulk receipts against the submitted finding IDs ([#4149](https://github.com/openai/codex-security/pull/4149))
- isolate prepared import credentials and retry results ([#4150](https://github.com/openai/codex-security/pull/4150))
- validate local deduplication requests and replies before use ([#4143](https://github.com/openai/codex-security/pull/4143))
- preserve literal operation names and checkout paths ([#3962](https://github.com/openai/codex-security/pull/3962))
- stop partial scanner imports on stack exhaustion ([#3991](https://github.com/openai/codex-security/pull/3991))
- share scan completion, worker and filter types in the workbench ([#4132](https://github.com/openai/codex-security/pull/4132))
- correlate app-server replies and completions with active turns ([#4137](https://github.com/openai/codex-security/pull/4137))
- keep private parent settings in native profiles ([#4130](https://github.com/openai/codex-security/pull/4130))
- keep explicit shell policies when resuming or rerunning scans ([#4108](https://github.com/openai/codex-security/pull/4108))
- validate SQLite investigation records by key and narrow stack observations ([#4134](https://github.com/openai/codex-security/pull/4134))

</details>

<!-- release-section: highlights:end -->

<!-- release-section: upgrades:start -->

## Upgrade notes

<!-- Replace each candidate with the affected users and the action they need to take. -->

- make optimize-container a regular CLI command ([#4021](https://github.com/openai/codex-security/pull/4021))

<!-- release-section: upgrades:end -->
