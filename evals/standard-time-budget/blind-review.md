# Review a matched pair without variant labels

The result directories identify each variant. Use [blind-review.mts](blind-review.mts)
to give a reviewer a shuffled list for one repository revision without sharing
those directories, run order, model settings, or the answer key.

Before running the comparison, freeze the delivery deadline and the end of
the review window for both arms. For example, score delivery by 10 minutes
and record review time for findings visible through 15 minutes. This counts
the work of reviewing late reports without giving them recall credit.

In a private working directory, prepare `arms.json` with one entry per arm.
Include failed attempts and retries in the corresponding arm. Use an empty
deliveries array if nothing reached a reviewer. Copy each delivered finding
from the saved result. Record the milliseconds from the planned start to
its first authorized visibility. Include verified partial results.
The local harness does not measure publication time. Do not infer visibility
from completion or the presence of a draft.

```json
[
  {
    "armId": "baseline",
    "deliveries": [
      {
        "visibleMs": 500,
        "finding": {
          "title": "Example",
          "locations": [{ "path": "sample.ts", "startLine": 1 }]
        }
      }
    ]
  },
  { "armId": "candidate", "deliveries": [] }
]
```

From this evaluation directory, export `DATA` as the private directory path and export
the scoring deadline as `DEADLINE_MS`. Set `REVIEW_THROUGH_MS` to the end of
the review window, also in milliseconds from the planned start. Omitting it
keeps the packet limited to on-time findings. Save the mapping once.
Generating a new packet assigns fresh IDs.

```sh
node --experimental-strip-types --input-type=module <<'JS'
import { readFileSync, writeFileSync } from "node:fs";
import { prepareReview } from "./blind-review.mts";
const { DATA, DEADLINE_MS, REVIEW_THROUGH_MS = DEADLINE_MS } = process.env;
const arms = JSON.parse(readFileSync(DATA + "/arms.json", "utf8"));
const deadline = Number(DEADLINE_MS);
const end = Number(REVIEW_THROUGH_MS);
if (!Number.isFinite(deadline) || deadline < 0 || !Number.isFinite(end) || end < deadline)
  throw new Error("The review window must cover the delivery deadline.");
const { packet, key } = prepareReview(arms, end);
for (const [name, value] of Object.entries({ key, packet })) {
  writeFileSync(DATA + "/" + name + ".json", JSON.stringify(value, null, 2),
    { flag: "wx", mode: 0o600 });
}
JS
```

Direct callers must check that the review window covers the scoring deadline.
Keep both cutoffs private. Inspect free text and paths for identifying
details or hints about the variant before sharing.
Give the authorized reviewer only `packet.json` and the same source snapshot
for all items. For each ID, ask for an issue ID shared by duplicates, a verdict
and minutes spent on that item. Use distinct issue IDs for unrelated false
positives too. Match issue IDs exactly, without leading or trailing whitespace.
Resolve disagreements before unblinding.

Save the locked responses as `decisions.json`, for example
`[{"id":"<packet ID>","issueId":"one","confirmed":true,"reviewMinutes":2}]`.
Rejoin using the original key.

```sh
node --experimental-strip-types --input-type=module <<'JS'
import { readFileSync } from "node:fs";
import { adjudicate } from "./blind-review.mts";
const read = name => JSON.parse(readFileSync(process.env.DATA + "/" + name + ".json", "utf8"));
console.log(JSON.stringify(adjudicate(read("key"), read("decisions")), null, 2));
JS
```

Map confirmed issue IDs to known cases after review. Pass all reviews with
their original visibility times to the scorer. Use `DEADLINE_MS` for recall
and precision. Count each issue once per arm by its earliest visibility.
Sum minutes across all reviews, including duplicates and late reports.
Keep automatic grading and human judgments separate.
