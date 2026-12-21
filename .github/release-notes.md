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
- keep patch and verification on the current worktree for latest ([#4099](https://github.com/openai/codex-security/pull/4099))
- reject saved IDs excluded from verification ([#4100](https://github.com/openai/codex-security/pull/4100))
- reject conflicting publication options before dispatch ([#4101](https://github.com/openai/codex-security/pull/4101))
- isolate progress and authentication callbacks from scan state ([#3957](https://github.com/openai/codex-security/pull/3957))
- keep confirmed matches when a later source comparison fails ([#3961](https://github.com/openai/codex-security/pull/3961))
- keep dashboard scroll and later replies visible across nested updates ([#3992](https://github.com/openai/codex-security/pull/3992))
- honor the project Cyber access program in local validation ([#4098](https://github.com/openai/codex-security/pull/4098))
- share grapheme-aware terminal clipping ([#4102](https://github.com/openai/codex-security/pull/4102))
- reuse Zod predicates for identifiers and evidence ([#4103](https://github.com/openai/codex-security/pull/4103))
- reject missing JSON finding files in validation, patch and verify-fix ([#4106](https://github.com/openai/codex-security/pull/4106))
- reject saved finding IDs mixed with patch or verification text ([#4107](https://github.com/openai/codex-security/pull/4107))
- reject a blank Linear team before publication ([#4111](https://github.com/openai/codex-security/pull/4111))
- reject separate booleans for execution flags ([#4112](https://github.com/openai/codex-security/pull/4112))
- clarify validation errors and use Zod 4 APIs ([#4124](https://github.com/openai/codex-security/pull/4124))
- avoid repeated scans when parsing fenced JSON ([#4126](https://github.com/openai/codex-security/pull/4126))
- follow directory links in session checkout paths ([#4066](https://github.com/openai/codex-security/pull/4066))
- restore the dashboard screen when input cleanup fails ([#4073](https://github.com/openai/codex-security/pull/4073))
- share deferred outcome checks and preserve worker surface links ([#3941](https://github.com/openai/codex-security/pull/3941))
- share typed tool registration across server modules ([#3942](https://github.com/openai/codex-security/pull/3942))
- verify DOCX text and prevent knowledge document overwrites ([#3959](https://github.com/openai/codex-security/pull/3959))
- release canceled Deep Scan workers during executable checks ([#3960](https://github.com/openai/codex-security/pull/3960))
- match escaped clone paths using Git transport rules ([#3963](https://github.com/openai/codex-security/pull/3963))
- preserve validation score reasons from custom launchers ([#4001](https://github.com/openai/codex-security/pull/4001))
- preserve Snyk SARIF updates with large file lists ([#4011](https://github.com/openai/codex-security/pull/4011))
- recover late worker evidence after a scan stops ([#4061](https://github.com/openai/codex-security/pull/4061))
- preserve worker evidence and completion during cancellation ([#4062](https://github.com/openai/codex-security/pull/4062))
- derive profile and usage types from the pinned SDK ([#4104](https://github.com/openai/codex-security/pull/4104))
- let add-mcp format Amp launchers ([#4105](https://github.com/openai/codex-security/pull/4105))
- preserve structured Snyk scan error messages ([#4127](https://github.com/openai/codex-security/pull/4127))
- validate workbench review bindings and share finding workflow contracts ([#4133](https://github.com/openai/codex-security/pull/4133))
- derive SDK scan and import types from validated data ([#4135](https://github.com/openai/codex-security/pull/4135))
- validate finding entries and SARIF messages before upload ([#4136](https://github.com/openai/codex-security/pull/4136))
- check normalized import metadata before publication ([#4138](https://github.com/openai/codex-security/pull/4138))
- validate hosted executor events before notifying observers ([#4139](https://github.com/openai/codex-security/pull/4139))
- validate live repository findings with the saved result schema ([#4140](https://github.com/openai/codex-security/pull/4140))
- validate supplemental provider assessments and batch alignment ([#4141](https://github.com/openai/codex-security/pull/4141))
- check revisioned investigation claims before reuse ([#4142](https://github.com/openai/codex-security/pull/4142))
- check exact optional properties in the GitHub Action ([#4147](https://github.com/openai/codex-security/pull/4147))
- preserve deduplication settings and evidence across callbacks ([#4151](https://github.com/openai/codex-security/pull/4151))
- prefer Daybreak Blue for local patch, verify-fix, and validate ([#4097](https://github.com/openai/codex-security/pull/4097))
- render only the activity rows needed for the dashboard viewport ([#3948](https://github.com/openai/codex-security/pull/3948))
- retain the last reported phase when a Standard scan stops ([#3964](https://github.com/openai/codex-security/pull/3964))
- reject conflicting scan selectors and execution flags ([#4113](https://github.com/openai/codex-security/pull/4113))
- preserve explicit login, telemetry and feature settings on replay ([#4114](https://github.com/openai/codex-security/pull/4114))
- reject partial patch selections for explicit finding IDs ([#4109](https://github.com/openai/codex-security/pull/4109))
- limit latest to this worktree for publication and provider validation ([#4110](https://github.com/openai/codex-security/pull/4110))
- support parallel Daybreak npm releases ([#4002](https://github.com/openai/codex-security/pull/4002))
- expose missing usage in session callback types ([#4158](https://github.com/openai/codex-security/pull/4158))
- share the streamed Codex client across eval harnesses ([#4162](https://github.com/openai/codex-security/pull/4162))
- check unused TypeScript declarations in the Action and MCP app ([#4163](https://github.com/openai/codex-security/pull/4163))
- share XML byte-order detection with the SDK ([#4164](https://github.com/openai/codex-security/pull/4164))
- narrow optional project settings after validation ([#4176](https://github.com/openai/codex-security/pull/4176))
- share verification of investigation assessments ([#4180](https://github.com/openai/codex-security/pull/4180))
- derive results and refusals from the saved schema ([#4175](https://github.com/openai/codex-security/pull/4175))
- serialize overlapping draft saves for the same scan ([#4182](https://github.com/openai/codex-security/pull/4182))
- validate persisted operation telemetry before counting events ([#4161](https://github.com/openai/codex-security/pull/4161))
- validate local import replies and bind them to the selected repository ([#4167](https://github.com/openai/codex-security/pull/4167))
- carry reportable finding types into interactive patch review ([#4168](https://github.com/openai/codex-security/pull/4168))
- keep artifact metadata structured until text output ([#4173](https://github.com/openai/codex-security/pull/4173))
- bind review decisions to the confirmed ephemeral Codex turn ([#4170](https://github.com/openai/codex-security/pull/4170))
- validate severity checkpoints and bind saved assessments to the requested scan ([#4169](https://github.com/openai/codex-security/pull/4169))
- reject findings from another scan when a Standard scan stops ([#4183](https://github.com/openai/codex-security/pull/4183))

</details>

<!-- release-section: highlights:end -->

<!-- release-section: upgrades:start -->

## Upgrade notes

<!-- Replace each candidate with the affected users and the action they need to take. -->

- make optimize-container a regular CLI command ([#4021](https://github.com/openai/codex-security/pull/4021))

<!-- release-section: upgrades:end -->
