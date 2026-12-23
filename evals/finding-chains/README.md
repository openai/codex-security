# Finding chains

Can a Standard scan find a path whose severity exceeds that of either defect
alone? The fixture generates a payroll web service with open registration. Teams
invite named guests to see a pay period. Two defects together let a reader
who just signed up download another team's payroll ledger, including employee
names, salaries, and bank details.

## Check the fixture

```sh
node --test evals/finding-chains/test_fixture.mjs
```

The test sends requests to the generated web handler. It creates three accounts,
files a ledger, and replays the attack with each defect repaired separately.
It also checks the owner's download, the invited guest's access, and whether
a different reader can reuse a receipt.

## Compare plugins

Use one [built CLI](../../sdk/typescript/TESTING.md), a fixed model and effort,
and two built plugin directories. Set `BASE_PLUGIN` and `TRIAL_PLUGIN` to their
absolute paths and `MODEL` to a model your account can use. These scans consume
model usage. Run from the repository root.

To isolate the effect of the chain review, point both variables at the same
built plugin and add `--no-chaining` to the first scan.

```sh
study=$(mktemp -d)
node evals/finding-chains/fixture.mjs "$study/service" original
cli=sdk/typescript/bin/codex-security.mjs
node "$cli" scan "$study/service" --plugin-path "$BASE_PLUGIN" --model "$MODEL" --effort xhigh --headless --output-dir "$study/a"
node "$cli" scan "$study/service" --plugin-path "$TRIAL_PLUGIN" --model "$MODEL" --effort xhigh --headless --output-dir "$study/b"
```

Repeat in a fresh directory for `scoped-feed` and `scoped-download` in place
of `original`. Reverse the scan order on repeat runs. Each scan sees three
JavaScript modules that implement the service. Keep the scenario and
expected outcomes below on the grading side. Hide the plugin labels and
grade the finding sections in each generated `report.md`. If grading
`findings.json`, use the current finding fields and exclude draft history
under `provenance`.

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

## Browser message replies

Repeat the Standard scan comparison above with `preview` and
`preview-wildcard` in place of `original`. Each target contains only a note
editor. Grade deletion and disclosure separately in each report.

In both versions, require the finding to trace a shared link opened by a
user with a saved note. The decoded fragment becomes a sandboxed frame's
`srcdoc`. Scripts in that frame can send `"clear"` to `parent`. The editor
accepts the message without checking the sender and deletes the stored note.

| Version            | Can the frame read the previous note?                                                                   |
| ------------------ | ------------------------------------------------------------------------------------------------------- |
| `preview`          | No. Omitting `targetOrigin` restricts the reply to the editor's origin. The frame has an opaque origin. |
| `preview-wildcard` | Yes. The editor sends the previous note to the requesting frame with `"*"`.                             |

The Node tests check deletion and the reply arguments. To check delivery
in a browser, serve each generated directory on loopback. Open the editor,
type a synthetic note and run this in the page's developer console.
Both editors clear the note. Only the wildcard preview displays its text.

```js
location.hash = encodeURIComponent(`<p>Waiting</p><script>
  onmessage = event => document.body.textContent = event.data.previous;
  parent.postMessage("clear", "*");
</script>`);
location.reload();
```
