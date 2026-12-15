<!-- release-version: 0.14.0 -->

<!-- release-section: highlights:start -->

## Highlights

<details>
<summary>Changes to review for highlights</summary>

- add explicit container optimization skill ([#3586](https://github.com/openai/codex-security/pull/3586))
- bump undici from 7.30.2 to 7.30.5 in /sdk/typescript ([#3398](https://github.com/openai/codex-security/pull/3398))
- validate batch budgets before planning and saving a manifest ([#3624](https://github.com/openai/codex-security/pull/3624))
- preserve diff coverage and verify targets on replay ([#3621](https://github.com/openai/codex-security/pull/3621))
- validate imported records and retain dismissal history ([#3622](https://github.com/openai/codex-security/pull/3622))
- honor interactive patch choices and fit terminal controls ([#3623](https://github.com/openai/codex-security/pull/3623))
- improve explorer navigation and retain review details ([#3625](https://github.com/openai/codex-security/pull/3625))
- correct shell completions, command guidance and inspection output ([#3626](https://github.com/openai/codex-security/pull/3626))
- preserve report text and respect output controls ([#3627](https://github.com/openai/codex-security/pull/3627))
- respect Git staging and Codex MCP settings ([#3628](https://github.com/openai/codex-security/pull/3628))
- match draft reviews and respect patch output controls ([#3630](https://github.com/openai/codex-security/pull/3630))
- validate login options and honor account preferences ([#3632](https://github.com/openai/codex-security/pull/3632))
- keep pending ratings out of completed scan reviews ([#3633](https://github.com/openai/codex-security/pull/3633))
- refresh the Wolfi scanner and builder package locks ([#3384](https://github.com/openai/codex-security/pull/3384))
- skip Python recovery for byte-identical files on Linux ([#3058](https://github.com/openai/codex-security/pull/3058))
- reject invalid UTF-8 before reading project settings ([#3689](https://github.com/openai/codex-security/pull/3689))
- keep Standard scans resumable after DNS and socket failures ([#3687](https://github.com/openai/codex-security/pull/3687))
- use the server clock for absolute Retry-After dates ([#3690](https://github.com/openai/codex-security/pull/3690))
- read UTF-16 XML in DOCX files ([#3688](https://github.com/openai/codex-security/pull/3688))
- honor npm update opt-outs with mixed-case variable names ([#3692](https://github.com/openai/codex-security/pull/3692))
- share the host output close listener across progress writes ([#3691](https://github.com/openai/codex-security/pull/3691))
- warn on unrecognized scan approval policies ([#2891](https://github.com/openai/codex-security/pull/2891))
- validate Trivy and Endor evidence URLs ([#3639](https://github.com/openai/codex-security/pull/3639))
- keep synthesis from ruling out a potentially exploitable finding ([#3619](https://github.com/openai/codex-security/pull/3619))
- fail patch results that leave a blocker or failure unexplained ([#3615](https://github.com/openai/codex-security/pull/3615))
- skip hidden DOCX text when extracting knowledge ([#2613](https://github.com/openai/codex-security/pull/2613))
- offer recovery when a stopped scan loses its report ([#2939](https://github.com/openai/codex-security/pull/2939))
- stop retries after permanent program and workspace denials ([#2808](https://github.com/openai/codex-security/pull/2808))
- allow runner npm configuration during CLI installation ([#2557](https://github.com/openai/codex-security/pull/2557))
- allow saved scan comparisons without model calls ([#2646](https://github.com/openai/codex-security/pull/2646))
- collect Tenzai Test findings for local import ([#2876](https://github.com/openai/codex-security/pull/2876))
- validate findings with Tenzai runtime tests ([#3594](https://github.com/openai/codex-security/pull/3594))
- keep a stalled supervisor exclusive until it exits ([#2798](https://github.com/openai/codex-security/pull/2798))
- validate committed receipt metadata on resume ([#147](https://github.com/openai/codex-security/pull/147))
- keep known model keys out of Git clean filters during scans and patch staging ([#258](https://github.com/openai/codex-security/pull/258))
- reject malformed Tenzai, Wiz, and Inspector finding links ([#3776](https://github.com/openai/codex-security/pull/3776))
- check SARIF notification component names ([#3583](https://github.com/openai/codex-security/pull/3583))
- reject invalid UTF-8 in scan prompt files ([#3773](https://github.com/openai/codex-security/pull/3773))
- validate severity rubric bytes before hashing ([#3783](https://github.com/openai/codex-security/pull/3783))
- reject malformed UTF-8 before parsing CSV inventories ([#3719](https://github.com/openai/codex-security/pull/3719))
- reject malformed UTF-8 in validation context and schemas ([#3715](https://github.com/openai/codex-security/pull/3715))
- use the configured npm registry for mixed-case environment keys ([#3717](https://github.com/openai/codex-security/pull/3717))
- identify malformed feature manifests and lockfiles ([#2920](https://github.com/openai/codex-security/pull/2920))
- keep unreadable worker receipts out of thread scope ([#2764](https://github.com/openai/codex-security/pull/2764))
- recover sealed results after budget exhaustion ([#2623](https://github.com/openai/codex-security/pull/2623))
- stop reading scanner errors at the diagnostic byte limit ([#3718](https://github.com/openai/codex-security/pull/3718))
- parse Retry-After consistently and honor import polling delays ([#3714](https://github.com/openai/codex-security/pull/3714))
- skip GitHub entries without a push date or branch target ([#3720](https://github.com/openai/codex-security/pull/3720))
- stop repository discovery on invalid pagination cursors ([#3782](https://github.com/openai/codex-security/pull/3782))
- scope scan format completions to the selected command ([#2773](https://github.com/openai/codex-security/pull/2773))
- reject impossible calendar dates in AWS timestamps ([#3781](https://github.com/openai/codex-security/pull/3781))
- recognize GitHub rate limits returned as HTTP 403 ([#3721](https://github.com/openai/codex-security/pull/3721))
- ignore DOCX indentation between Word runs ([#3772](https://github.com/openai/codex-security/pull/3772))
- preserve literal candidate IDs in saved CSV exports ([#3778](https://github.com/openai/codex-security/pull/3778))
- detect Windows npm globals under a custom prefix ([#3786](https://github.com/openai/codex-security/pull/3786))
- read BOM-prefixed project manifests during updates ([#3716](https://github.com/openai/codex-security/pull/3716))
- recognize npm shrinkwrap in project update guidance ([#3775](https://github.com/openai/codex-security/pull/3775))
- add encryption and PQC audit skill ([#3693](https://github.com/openai/codex-security/pull/3693))
- reject config counts beyond the SDK's safe integers ([#2807](https://github.com/openai/codex-security/pull/2807))
- identify inventory read errors during budget recovery ([#2620](https://github.com/openai/codex-security/pull/2620))
- count remediation patch changes inside file hunks ([#2629](https://github.com/openai/codex-security/pull/2629))
- identify replaced checkout parents on Windows ([#3607](https://github.com/openai/codex-security/pull/3607))
- explain Deep Scan cost-limit disk output in dry runs ([#3609](https://github.com/openai/codex-security/pull/3609))
- ignore repository paths inside POSIX shell comments ([#3722](https://github.com/openai/codex-security/pull/3722))
- recognize mixed-case shell flags around -c ([#3774](https://github.com/openai/codex-security/pull/3774))
- preserve malformed configuration files during settings updates ([#3809](https://github.com/openai/codex-security/pull/3809))
- escape terminal controls in false-positive results ([#3796](https://github.com/openai/codex-security/pull/3796))
- include scope limitations in SARIF for stopped scans ([#3791](https://github.com/openai/codex-security/pull/3791))
- refund discovery runs interrupted by a CLI shutdown on resume ([#3803](https://github.com/openai/codex-security/pull/3803))
- avoid duplicate task IDs across GitHub repository pages ([#3810](https://github.com/openai/codex-security/pull/3810))
- keep rubric and knowledge document order in severity classification ([#3805](https://github.com/openai/codex-security/pull/3805))
- recognize hyphenated instance slugs named in a finding ([#3808](https://github.com/openai/codex-security/pull/3808))
- preserve precision when ordering scan activity ([#3393](https://github.com/openai/codex-security/pull/3393))
- recognize GitHub secondary rate limits without retry headers ([#3813](https://github.com/openai/codex-security/pull/3813))
- join DOCX text across deleted paragraph marks ([#3812](https://github.com/openai/codex-security/pull/3812))
- keep progress markers after triple-backtick code spans ([#3811](https://github.com/openai/codex-security/pull/3811))
- omit Continuum issue reachability from Tenzai validation summaries ([#3789](https://github.com/openai/codex-security/pull/3789))
- keep CRLF security policies intact in Windows file output ([#3817](https://github.com/openai/codex-security/pull/3817))
- expose an inspectable empty schema for mcp doctor ([#3818](https://github.com/openai/codex-security/pull/3818))
- honor npm user agent key casing in project update guidance ([#3814](https://github.com/openai/codex-security/pull/3814))
- split patched version lists in GitHub advisories ([#3806](https://github.com/openai/codex-security/pull/3806))
- keep underscores literal in Markdown report text ([#2855](https://github.com/openai/codex-security/pull/2855))
- bound setup errors and retain the full diagnostic in logs ([#2782](https://github.com/openai/codex-security/pull/2782))
- check existing seals before writing reports ([#3816](https://github.com/openai/codex-security/pull/3816))
- end host runs when output finishes ([#3784](https://github.com/openai/codex-security/pull/3784))
- support uneven PQC trials and portable fixture checks ([#3800](https://github.com/openai/codex-security/pull/3800))
- keep unrelated findings out of encryption audits ([#3799](https://github.com/openai/codex-security/pull/3799))
- update Codex and its TypeScript SDK to 0.177.4 ([#3767](https://github.com/openai/codex-security/pull/3767))
- update fflate to 0.8.4 and tokenx to 2.3.0 ([#3824](https://github.com/openai/codex-security/pull/3824))
- update taiki-e/install-action to v2.90.16 ([#3649](https://github.com/openai/codex-security/pull/3649))
- resume Guardian uploads after a repository rename ([#2413](https://github.com/openai/codex-security/pull/2413))

</details>

<!-- release-section: highlights:end -->

<!-- release-section: upgrades:start -->

## Upgrade notes

<!-- Replace each candidate with the affected users and the action they need to take. -->

- distinguish missing SARIF results from empty findings ([#3148](https://github.com/openai/codex-security/pull/3148))

<!-- release-section: upgrades:end -->
