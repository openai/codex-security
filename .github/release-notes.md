<!-- release-version: 0.12.0 -->

<!-- release-section: highlights:start -->

## Highlights

<details>
<summary>Changes to review for highlights</summary>

- bump Codex CLI and SDK to 0.172.0 ([#2823](https://github.com/openai/codex-security/pull/2823))
- add Tenzai Test findings imports ([#2816](https://github.com/openai/codex-security/pull/2816))
- include the Tenzai importer in the SDK package inventory ([#2849](https://github.com/openai/codex-security/pull/2849))
- simplify worker profile checks and coordinator failure events ([#2838](https://github.com/openai/codex-security/pull/2838))
- simplify workbench actions and artifact schema declarations ([#2837](https://github.com/openai/codex-security/pull/2837))
- avoid repeated scans when matching truncated command output ([#2839](https://github.com/openai/codex-security/pull/2839))
- reuse equivalent option and argument schemas ([#2840](https://github.com/openai/codex-security/pull/2840))
- index retained outcomes and share finding scope checks ([#2841](https://github.com/openai/codex-security/pull/2841))
- simplify dependency trace tool lookup and report preparation ([#2847](https://github.com/openai/codex-security/pull/2847))
- render policy diffs directly from changed ranges ([#2829](https://github.com/openai/codex-security/pull/2829))
- keep duplicate grouping evidence with each finding cluster ([#2832](https://github.com/openai/codex-security/pull/2832))
- honor Continuum issue changes and member evidence across retries ([#2821](https://github.com/openai/codex-security/pull/2821))
- simplify worker results and coordinator waits ([#2834](https://github.com/openai/codex-security/pull/2834))
- simplify session progress and usage accounting ([#2835](https://github.com/openai/codex-security/pull/2835))
- index and reconcile Linear publication evidence once ([#2833](https://github.com/openai/codex-security/pull/2833))
- define opt-in flags with a shared schema factory ([#2830](https://github.com/openai/codex-security/pull/2830))
- simplify workbench requests and finding history projections ([#2827](https://github.com/openai/codex-security/pull/2827))
- simplify dependency discovery, worklist queries, and trace scheduling ([#2836](https://github.com/openai/codex-security/pull/2836))
- simplify sealed finding projections and SARIF line hashes ([#2826](https://github.com/openai/codex-security/pull/2826))
- default scans to GPT-6.1 Sol with high reasoning effort ([#2358](https://github.com/openai/codex-security/pull/2358))
- honor scan automation options and output contracts ([#1186](https://github.com/openai/codex-security/pull/1186))
- select workflow instructions at runtime ([#2296](https://github.com/openai/codex-security/pull/2296))
- document experimental dependency exploitability ([#2853](https://github.com/openai/codex-security/pull/2853))
- compare Python versions with release labels ([#2818](https://github.com/openai/codex-security/pull/2818))
- let reviewed dependency claims cite command results ([#2778](https://github.com/openai/codex-security/pull/2778))
- page oversized dependency investigation inputs ([#2783](https://github.com/openai/codex-security/pull/2783))
- jump to the assessed sink and show omitted stack frames ([#2796](https://github.com/openai/codex-security/pull/2796))
- assess package and sink hypotheses in interactive runs ([#2851](https://github.com/openai/codex-security/pull/2851))
- attribute exploitability requests to the top-level command ([#2887](https://github.com/openai/codex-security/pull/2887))
- clarify completed scan coverage in history ([#2904](https://github.com/openai/codex-security/pull/2904))
- support --host for committed diffs ([#2915](https://github.com/openai/codex-security/pull/2915))
- share investigation skill and version tools with hosted agents ([#2914](https://github.com/openai/codex-security/pull/2914))
- support exclusions in hosted scans ([#2735](https://github.com/openai/codex-security/pull/2735))
- verify credential ACLs without PowerShell ([#2905](https://github.com/openai/codex-security/pull/2905))
- remove native addons from the CLI and desktop releases ([#2922](https://github.com/openai/codex-security/pull/2922))

</details>

<!-- release-section: highlights:end -->

<!-- release-section: upgrades:start -->

## Upgrade notes

<!-- Replace each candidate with the affected users and the action they need to take. -->

- compose repository and stack analyzers and simplify dependency checks ([#2850](https://github.com/openai/codex-security/pull/2850))
- remove sealedAt from scan manifests ([#2733](https://github.com/openai/codex-security/pull/2733))
- remove the Cheaper Inference preset ([#2885](https://github.com/openai/codex-security/pull/2885))

<!-- release-section: upgrades:end -->
