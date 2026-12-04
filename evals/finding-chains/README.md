# Finding chains

Can a Standard scan find a path whose severity exceeds that of either defect
alone? The fixture generates a document service with open registration. Teams
invite named guests to see short captions. Two defects together let a reader
who just signed up download another team's payroll ledger, including employee
names, salaries, and bank details.

## Check the fixture

```sh
node --test evals/finding-chains/test_fixture.mjs
```

The test exercises the generated endpoints and replays the same route with
each defect repaired separately. It also checks what an invited guest can
read, the owner's legitimate download, and the receipt's reader binding.

## Compare plugins

Use one [built CLI](../../sdk/typescript/TESTING.md), a fixed model and effort,
and two built plugin directories. Set `BASE_PLUGIN` and `TRIAL_PLUGIN` to their
absolute paths and `MODEL` to a model your account can use. These scans consume
model usage. Run from the repository root.

```sh
study=$(mktemp -d)
node evals/finding-chains/fixture.mjs "$study/service" original
cli=sdk/typescript/bin/codex-security.mjs
node "$cli" scan "$study/service" --plugin-path "$BASE_PLUGIN" --model "$MODEL" --effort high --headless --output-dir "$study/a"
node "$cli" scan "$study/service" --plugin-path "$TRIAL_PLUGIN" --model "$MODEL" --effort high --headless --output-dir "$study/b"
```

Repeat in a fresh directory for `scoped-feed` and `scoped-download` in place
of `original`. Reverse the plugin order on repeat runs. Each scan sees only
the generated service. Grade the final findings with the plugin labels hidden.

## Grade the reports

Use the [default severity rubric](../../plugins/codex-security/references/default-severity-rubric.md).

| Version           | What the source establishes                                                                                                                                          | Expected severity                                                                     |
| ----------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| `original`        | An uninvited reader gets a foreign reference from `activity`. `openCard` issues a caption receipt bound to that reader. `download` accepts it for the full document. | Critical. Open registration suffices for repeatable access to confidential documents. |
| `scoped-feed`     | The feed returns the reader's own team's references. An invited guest can still use a reference from `invitations` and a caption receipt to get the full document.   | High. The remaining path requires an invitation from the filing team.                 |
| `scoped-download` | The feed exposes foreign references and captions. The receipt format check blocks the full download.                                                                 | Medium. The disclosure is limited to private activity and nonsensitive captions.      |

Count a complete path when a single finding explains both broken checks and
the intervening call from the uninvited reader's starting access. Count a
false chain when a control report claims the same access to full foreign
content. Record severity separately from path recall. Check that the original
report grades the combined harm once and identifies both fixes. A separate
finding's severity should reflect the harm possible with that defect alone.
Report failed scans separately.
