# Import GitHub Dependabot findings

Use Dependabot alerts from one repository. Each alert identifies a package
and its manifest. Its [advisory](github-security-advisories.md) describes
the vulnerability.

## Try it in Codex

> Use my GitHub connection to preview Dependabot alert #17 from `acme/payments`.
> Show me the affected package and manifest. Stop before saving or publishing.

<a id="quick-start"></a>

## Preview in the terminal

From the project root, set the path to a private report outside the project.
Replace the host and repository in the source key. Reuse it for later imports.

```sh
report=/private/path/dependabot.jsonl
source_key=github.com/OWNER/REPO/dependabot
```

Need a report? [Export the alerts from GitHub](#export-from-github).

### Preview the report

```sh
codex-security publish findings "$report" --to local --repository . \
  --provider github --source-key "$source_key" --dry-run --format json
```

### Save and verify

Check the alert numbers, packages, and manifest paths. The repository must
match a network remote if one exists. Otherwise, verify the export belongs
to this project. [Save locally or publish to Cloud](README.md#save-or-publish-and-verify).

<a id="export-repository-alerts"></a>

## Export from GitHub

To collect all alerts, replace the repository and path in this request.

> Export Dependabot alerts for `https://github.com/OWNER/REPO` across all
> states and classifications. Follow the Codex Security triage-finding skill’s
> scoped GitHub read procedure. Save each page of complete REST alerts as
> one compact JSON array per line in a private temporary file beside
> `/private/path/dependabot.jsonl`. Rename it to that path only after
> verifying every page.

Keep `html_url`, `security_advisory`, and `security_vulnerability` in each
alert. An empty page is `[]`.

<details>
<summary>Export with a REST client</summary>

Use a credential with Dependabot alerts read access. Request
`GET /repos/OWNER/REPO/dependabot/alerts?per_page=100` on the selected host.
Omit `state` and `classification` for all available alerts. Reject redirects
and rebuild each page request on the same API origin and endpoint with the
original filters.

If GitHub omits classifications and you need to identify malware, repeat
the request with `classification=malware` where supported. Keep all other
filters. Match by alert number and leave unresolved classifications unknown.
Keep lookup pages out of the report to avoid duplicates.

[GitHub endpoint](https://docs.github.com/en/rest/dependabot/alerts#list-dependabot-alerts-for-a-repository) ·
[Scoped GitHub read procedure](../../plugins/codex-security/skills/triage-finding/references/github-rest-intake.md#github-finding-retrieval)

</details>

After exporting every page, [preview the report](#preview-the-report).

## Identity and evidence

[Check the installed version and trace the dependency](../../plugins/codex-security/skills/resolve-dependency-alert/SKILL.md)
to see whether your code uses the vulnerable feature. An alert alone
cannot tell you which line is affected or whether the issue applies.

- The host, repository, and alert number identify each finding. Alerts that
  share an advisory stay separate. Repeat imports update the alerts you
  include and keep any you omit.
- Each finding links to the alert and records the package, ecosystem, manifest,
  affected range, advisory IDs, and first patched version if known. Severity
  comes from the package vulnerability and may differ from the advisory's
  overall rating. GitHub's state and timestamps stay with the alert.
- Manifest paths must be relative to the repository. Conflicting IDs, packages,
  or ranges block import. For `pip`, Codex Security matches
  [normalized names](https://packaging.python.org/en/latest/specifications/name-normalization/)
  and preserves GitHub's spelling.
