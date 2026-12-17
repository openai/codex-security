<!-- release-version: 0.15.0 -->

<!-- release-section: highlights:start -->

## Highlights

<details>
<summary>Changes to review for highlights</summary>

- use the validation project section for investigations ([#3862](https://github.com/openai/codex-security/pull/3862))
- simplify the quick start and reserve the root README for human editing ([#3871](https://github.com/openai/codex-security/pull/3871))
- trace attack chains across existing findings ([#3867](https://github.com/openai/codex-security/pull/3867))
- enforce spending limits with completed session usage ([#3839](https://github.com/openai/codex-security/pull/3839))
- trace leads through application code and report attack chains ([#3712](https://github.com/openai/codex-security/pull/3712))
- browse saved scans and preview findings in Node.js ([#3637](https://github.com/openai/codex-security/pull/3637))
- manage scan budgets and track worker usage in Node.js (#3654) ([9c38977](https://github.com/openai/codex-security/commit/9c389775df5a891a037c95620db0d7a9749f1a62))
- compare scans, triage findings and request fixes in Node.js (#3658) ([3775a26](https://github.com/openai/codex-security/commit/3775a2676bc5cbbefb8e7f9f590fb1e5a90bd958))
- start scans in Node.js and hand off stalled Deep Scans (#3660) ([fc7187f](https://github.com/openai/codex-security/commit/fc7187febed6dddf6ef0450843b200daed25f981))
- render scan reports and export verified results in Node.js (#3018) ([737ef62](https://github.com/openai/codex-security/commit/737ef6296f992f63d15e93c885858dddac2d69e7))
- finish scans and verify reviewed patches in Node.js (#3667) ([bda05c1](https://github.com/openai/codex-security/commit/bda05c1c68f0202713e3c4a10b0aedc844aa7171))
- resume scans and recover saved drafts in Node.js (#3670) ([4c4a017](https://github.com/openai/codex-security/commit/4c4a0172b7b14db915a0a85834792f5a26fae9f2))
- recover worker findings and run fresh Linux scans without Python (#3676) ([0876909](https://github.com/openai/codex-security/commit/087690943365140037e4ee05739bfa9a5c88ed36))
- use Node.js for Checkmarx, threat model HTML and scan resume (#3047) ([36df3b7](https://github.com/openai/codex-security/commit/36df3b7f916951bbcfc1d142228cf4efee193a90))
- remove the Python dependency from the bundled CLI, SDK and plugin (#3713) ([87c6382](https://github.com/openai/codex-security/commit/87c6382162d4a840c1bafb20d04ca21c63fc85ed))
- share scan setup and preserve usage totals on retry (#3724) ([807afb1](https://github.com/openai/codex-security/commit/807afb1c2d0cfb1e044b23f1789ce20fca1f116d))
- protect saved findings during recovery and concurrent writes (#3728) ([bd920b9](https://github.com/openai/codex-security/commit/bd920b9cd721a40b741df29c4a44b046c61114e3))
- share Node.js helpers for scan history, packaging and cleanup (#3735) ([c36f37f](https://github.com/openai/codex-security/commit/c36f37fb9fcf51e279114e81995800ec38631b2a))
- keep concurrent scans from interrupting launch and recovery (#3748) ([18fef13](https://github.com/openai/codex-security/commit/18fef13eda5107cfca51ac637a915dd99b910036))
- allow retries after canceling an import or bulk scan recovery (#3764) ([8bbb311](https://github.com/openai/codex-security/commit/8bbb311f2f18fb78fa3bd589f81d0353d3d39fdf))
- retain valid stopped diff findings and restore history lookups ([#3768](https://github.com/openai/codex-security/pull/3768))
- bump @linear/sdk from 104.1.0 to 104.2.0 in /sdk/typescript in the third-party group across 1 directory ([#3850](https://github.com/openai/codex-security/pull/3850))
- bump node from 26.14-bookworm-slim to 26.15-bookworm-slim ([#3876](https://github.com/openai/codex-security/pull/3876))
- bump the install-action group across 2 directories with 1 update ([#3877](https://github.com/openai/codex-security/pull/3877))
- bump github/codeql-action/upload-sarif from 4.39.5 to 4.39.6 in /examples/github-actions ([#3878](https://github.com/openai/codex-security/pull/3878))
- bump github/codeql-action/upload-sarif from 4.39.5 to 4.39.6 in /github-action/examples ([#3879](https://github.com/openai/codex-security/pull/3879))
- bump the codex group across 3 directories with 2 updates ([#3849](https://github.com/openai/codex-security/pull/3849))
- bump semver and @openai/codex-security in /docker/wolfi/payload ([#3863](https://github.com/openai/codex-security/pull/3863))
- investigate SARIF results or add dependency review to Standard ([#3595](https://github.com/openai/codex-security/pull/3595))
- bump @inquirer/confirm from 6.4.1 to 7.0.0 in /sdk/typescript ([#3852](https://github.com/openai/codex-security/pull/3852))
- bump undici from 7.30.5 to 8.14.1 in /sdk/typescript ([#3650](https://github.com/openai/codex-security/pull/3650))
- keep interrupt exit codes when a saved-finding patch is interrupted ([#3826](https://github.com/openai/codex-security/pull/3826))
- write owner suggestions when a Deep Scan completes after its budget stop ([#3834](https://github.com/openai/codex-security/pull/3834))
- exclude informational findings from the reportable count ([#3837](https://github.com/openai/codex-security/pull/3837))
- accept uppercase scan IDs in artifact and Deep Scan progress tools ([#3828](https://github.com/openai/codex-security/pull/3828))
- preserve Markdown and quote explicit TOON report strings ([#3870](https://github.com/openai/codex-security/pull/3870))
- validate GitHub identities before case folding ([#3868](https://github.com/openai/codex-security/pull/3868))
- reject malformed UTF-8 when restoring saved profiles ([#3856](https://github.com/openai/codex-security/pull/3856))
- select the model and reasoning effort per validation ([#3780](https://github.com/openai/codex-security/pull/3780))
- report validation cost through onCost and onMeasurement ([#3617](https://github.com/openai/codex-security/pull/3617))
- import ModelScan model-file findings ([#3142](https://github.com/openai/codex-security/pull/3142))
- keep boolean coordinator fields in direct verbose diagnostics ([#3831](https://github.com/openai/codex-security/pull/3831))
- recognize dash scripts in recorded commands ([#3858](https://github.com/openai/codex-security/pull/3858))
- delete complete graphemes in the budget prompt ([#3855](https://github.com/openai/codex-security/pull/3855))
- make Marketplace recommend the verified Action tag ([#3602](https://github.com/openai/codex-security/pull/3602))
- keep Standard scans resumable after a noncanonical manifest ([#3838](https://github.com/openai/codex-security/pull/3838))
- export selected HackerOne reports to a private local file ([#2169](https://github.com/openai/codex-security/pull/2169))
- read worker updates after terminal progress bars ([#3869](https://github.com/openai/codex-security/pull/3869))
- apply provider settings consistently in previews and scans ([#3631](https://github.com/openai/codex-security/pull/3631))
- validate scan results before evaluating policy ([#3893](https://github.com/openai/codex-security/pull/3893))
- keep macOS scan history after an APFS remount ([#3024](https://github.com/openai/codex-security/pull/3024))
- skip workers when a directory has no eligible files ([#2676](https://github.com/openai/codex-security/pull/2676))
- keep findings when a scan hits its cost limit ([#2686](https://github.com/openai/codex-security/pull/2686))
- make shared guidance available to single-skill readers ([#3928](https://github.com/openai/codex-security/pull/3928))
- bind classification and hosted results to validated inputs ([#3891](https://github.com/openai/codex-security/pull/3891))
- preserve finding identity through review and publication ([#3892](https://github.com/openai/codex-security/pull/3892))
- preserve coverage and provenance in evidence reports ([#3894](https://github.com/openai/codex-security/pull/3894))
- preserve the selected scope and settings through scan replay ([#3896](https://github.com/openai/codex-security/pull/3896))
- respect frozen scan scope during history and recovery ([#3897](https://github.com/openai/codex-security/pull/3897))
- decode saved receipts before replaying completed stages ([#3898](https://github.com/openai/codex-security/pull/3898))
- normalize scan metadata and type history views ([#3899](https://github.com/openai/codex-security/pull/3899))
- align candidate validation and share sealed scan types ([#3900](https://github.com/openai/codex-security/pull/3900))
- type finding commands and versioned selections ([#3901](https://github.com/openai/codex-security/pull/3901))
- separate session replay from usage and pricing summaries ([#3902](https://github.com/openai/codex-security/pull/3902))
- decode multiscan attempts before resuming a campaign ([#3903](https://github.com/openai/codex-security/pull/3903))
- require integer lead indices in CSV and ServiceNow reports ([#3915](https://github.com/openai/codex-security/pull/3915))
- use the selected profile for Deep Scan settings and usage ([#3917](https://github.com/openai/codex-security/pull/3917))
- restore exit code 2 for rejected scan contracts ([#3918](https://github.com/openai/codex-security/pull/3918))
- retain in-scope findings when Standard scans stop ([#3920](https://github.com/openai/codex-security/pull/3920))
- keep legacy findings readable across checkout and database changes ([#3921](https://github.com/openai/codex-security/pull/3921))
- reuse compiled schemas during report finalization ([#3929](https://github.com/openai/codex-security/pull/3929))
- keep findings visible when a scanned directory becomes a file ([#3936](https://github.com/openai/codex-security/pull/3936))
- explain Windows npm custom prefixes ([#3835](https://github.com/openai/codex-security/pull/3835))
- configure Hugging Face with an optional gateway ([#2648](https://github.com/openai/codex-security/pull/2648))
- escape terminal controls in publish scan output ([#3829](https://github.com/openai/codex-security/pull/3829))
- align stopped draft recovery and profile helpers with the workbench ([#3949](https://github.com/openai/codex-security/pull/3949))
- normalize ArmorCode location paths and CVE entries ([#2728](https://github.com/openai/codex-security/pull/2728))
- warn about missing source files and out-of-range citations ([#3926](https://github.com/openai/codex-security/pull/3926))
- export a self-contained HTML findings report ([#2647](https://github.com/openai/codex-security/pull/2647))
- select Node by SQLite capability ([#3889](https://github.com/openai/codex-security/pull/3889))
- resolve linked storage paths before creating state (#3925) ([650f97f](https://github.com/openai/codex-security/commit/650f97ff0e565e55f4ec25bb01b2178d8d29a18b))
- keep legacy scan setup editable after upgrade ([#3919](https://github.com/openai/codex-security/pull/3919))
- preserve Deep findings and Standard triage across recovery ([#3880](https://github.com/openai/codex-security/pull/3880))
- recover Deep Scan retries and preserve scoped inventory and draft validation (#3881) ([648bb86](https://github.com/openai/codex-security/commit/648bb86a18efc5ac74aecea3606d13d41f616498))
- retain Deep findings across interrupted writes, cancellations and deadlines (#3883) ([b2c1caa](https://github.com/openai/codex-security/commit/b2c1caa373579316a418a9478d5900da2b40169b))
- keep Deep findings when a worker revision cannot replace them (#3927) ([c4078ff](https://github.com/openai/codex-security/commit/c4078ffc9903deaae297a84956dcdac9b85424e4))
- preserve selected threat models through interrupted publication ([#3922](https://github.com/openai/codex-security/pull/3922))

</details>

<!-- release-section: highlights:end -->

<!-- release-section: upgrades:start -->

## Upgrade notes

<!-- Replace each candidate with the affected users and the action they need to take. -->

- raise Node.js minimums for @inquirer/checkbox 6 ([#3851](https://github.com/openai/codex-security/pull/3851))
- require native SQLite backup for snapshots (#3882) ([c67769e](https://github.com/openai/codex-security/commit/c67769e2f8077000e1ffb3e8d8a3dfd7228729c8))

<!-- release-section: upgrades:end -->
