# Codex Security skills

With the plugin enabled, ask Codex to "check my uncommitted changes for security bugs" or include a skill name, such as `$security-diff-scan`, in your request. See [setup and CLI examples](https://github.com/openai/codex-security/blob/main/docs/agent-workflows.md).

When your reader opens one skill at a time, [security-references](security-references/SKILL.md) provides the shared guides, schemas, examples and command templates used by other skills.

## Choose a scan

- [security-scan](security-scan/SKILL.md) audits a repository or selected paths in a Standard scan. Start here for a general security review.
- [security-diff-scan](security-diff-scan/SKILL.md) looks for vulnerabilities introduced or exposed by a PR, commit, branch diff, or local edits.
- [deep-security-scan](deep-security-scan/SKILL.md) makes several passes over the same code and combines the findings in one report.

## Review a patch or skill

- [assess-patch-risk](assess-patch-risk/SKILL.md) reviews a patch file, PR diff, or commit range for possible regressions and gaps in test coverage. Its merge recommendation is advisory.
- [check-skills](check-skills/SKILL.md) reviews an agent skill before installation or use. Start Codex in a separate, trusted workspace, keep the target outside skill discovery paths, and point Codex to the file or bundle. It reads the instructions and scripts without running them.

## Security policy and threat models

- [define-security-policy](define-security-policy/SKILL.md) writes or updates `SECURITY.md` in the repo root or a component folder. Use it to set the rules for future reviews, including what counts as a finding and what's out of scope.
- [threat-model](threat-model/SKILL.md) maps what the current code protects and where an attacker could get in. Look for `threatmodel.md` in the scan output directory, or in the plugin's artifact storage for that repo if you run the skill on its own.
- [threat-model-visualize](threat-model-visualize/SKILL.md) turns an existing assessment into an interactive diagram. It preserves the supplied assessment without independently verifying the code or deployment.

## Investigate a finding

- [triage-finding](triage-finding/SKILL.md) checks a reported security finding against your code and security policy. Give it the alert or ticket.
- [dependency-resolution](dependency-resolution/SKILL.md) explains selected versions and dependency chains in a project or diff. It reports when the available evidence cannot establish an exact count.
- [known-dependency-vuln-check](known-dependency-vuln-check/SKILL.md) checks releases against advisories and traces the affected code into your application. Offline checks require local advisory data.
- [resolve-dependency-alert](resolve-dependency-alert/SKILL.md) traces what pulled a flagged package into your checkout or image and checks your upgrade options.
- [finding-discovery](finding-discovery/SKILL.md) looks for possible vulnerabilities in a path or diff and flags what still needs proof.
- [validation](validation/SKILL.md) checks whether a suspected vulnerability is supported by code evidence or an authorized reproduction.
- [attack-path-analysis](attack-path-analysis/SKILL.md) traces how an attacker could trigger the bug and what they'd gain.
- [chain-findings](chain-findings/SKILL.md) checks whether one issue gives an attacker what they need to exploit another. Give it a list of findings and the relevant checkout.

## Reviewing encryption and PQC readiness

Use [Encryption and PQC Audit](encryption-pqc-audit/SKILL.md) for a focused Standard scan. The workbench accepts a repository or one directory. An SDK scan can supply a list of files. Verified vulnerabilities affecting encryption, keys or credentials appear in Findings and `findings.json`. The separate PQC report covers migration work, key management, policy decisions and missing evidence. Ask for a general security review with PQC readiness to include other vulnerability classes.

> Use $codex-security:encryption-pqc-audit on services/records. Save verified vulnerabilities in Findings and give leadership a separate post-quantum migration plan.

You can also review a saved configuration or handshake without starting a scan. The skill explains what the supplied evidence establishes and leaves deployment gaps open. Neither workflow changes the target or collects live traffic.

## Optimizing a container image

Select [Optimize Container Image](optimize-container/SKILL.md) explicitly.
Use a trusted checkout, a compatible CLI and a disposable Linux Docker executor.

> Use $codex-security:optimize-container to shrink this image. Keep monthly PDF exports working and verify existing data survives the upgrade.

<a id="fix-a-bug"></a>

## Fix a vulnerability

- [fix-finding](fix-finding/SKILL.md) patches a vulnerability and checks that the fix stops the attack and preserves normal use.
- [fix-finding-multipass](fix-finding-multipass/SKILL.md) uses Codex subagents to propose and review a diff for one finding without changing your checkout. Request this skill explicitly. You can choose a model for each role.
- [verify-fix](verify-fix/SKILL.md) checks an existing fix. Give it the original finding and the current checkout to see whether the fix worked or what evidence is missing.
- [propose-security-hardening](propose-security-hardening/SKILL.md) compares design changes that could keep the same kind of bug from turning up again.

## Reports and tickets

- [vulnerability-writeup](vulnerability-writeup/SKILL.md) turns notes or a proof of concept into a report explaining the bug, its impact, and the evidence.
- [publish-findings](publish-findings/SKILL.md) previews alerts from another scanner and imports them into the local workbench. Some formats also support import into Codex Security Cloud.
- [cloud-findings](cloud-findings/SKILL.md) looks up a finding, report, or scan status in your connected Cloud account. You can paste a finding link.
- [track-findings](track-findings/SKILL.md) takes validated findings from a sealed scan directory and checks for existing tickets. It previews proposed issues and updates in Linear, Jira, or GitHub for your approval. It can also draft a GitHub security advisory.
