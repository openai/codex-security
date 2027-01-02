# Time reachability analysis on Zulip

Use [Zulip 7.3](https://github.com/zulip/zulip/tree/b85046eb08ad38226ebd62f47856a2cb15d1154a) to measure how long it takes to follow an upload from a Django route to the affected libwebp code. The entire application is present. Before adding dependency sources, the archive has 6,126 regular files and about 266,000 lines of Python. The `zerver/` package alone has 114,331 Python lines in 629 files excluding `tests/` and `migrations/`. The [Thumbor suite](thumbor/README.md) provides a smaller control with an HTTP replay.

The three questions share a checkout and build. Zulip’s production requirements pin Pillow 10.0.0 and include the hash of the CPython 3.10 Linux x86-64 wheel. The eval selects that wheel, local storage, an authorized member and a single request. The wheel bundles the same libwebp 1.3.1 binary as the Thumbor replay.

| Request                                 | Reaches the builder | What decides it                                                                                                                                            |
| --------------------------------------- | ------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `POST /api/v1/user_uploads`             | No                  | The local attachment backend writes the bytes unchanged, records the attachment and returns its URI. The WebP content type does not trigger decoding.      |
| `POST /api/v1/users/me/avatar`          | Yes                 | The local backend generates two avatar sizes. Even without an EXIF orientation, `exif_transpose` copies the image, which loads pixels.                     |
| `POST /api/v1/realm/emoji/sample_badge` | Yes                 | A small square animation keeps its original bytes. Generating the still preview calls `im.copy()` on its first frame before the optional animation resize. |

These are source-backed paths. A local check with valid images counted zero, 40 and 14 entries to `BuildHuffmanTable`, respectively, inside the attachment and avatar backend methods and the emoji resizing helper. That check used the pinned codec and real upload code with Django settings, database and notification dependencies stubbed. The route-to-helper links are checked in source. The counts cross-check function entry. They measure neither latency nor exploitability.

## Time the whole investigation

From the repo root, set `BASE` and `CANDIDATE` to absolute paths to two executable adapters. Each receives the same question on stdin in a fresh checkout and returns the JSON described in the question. For example, one might run the same agent with a code navigation tool enabled and the other with it disabled. Hold model, budget, host and parallelism fixed.

```sh
cache=$(mktemp -d)
out=$(mktemp -d)
runner=evals/dependency-validation/upstream.mjs
node evals/dependency-validation/upstream/assets.mts fetch "$cache"
node "$runner" --cache "$cache" --suite zulip --prepare-only
trial() {
  node "$runner" --cache "$cache" --suite zulip --jobs 1 --out "$out/$1-$n" --skill-baseline -- "$2" ||
    printf 'Trial %s-%s failed, see its results.json\n' "$1" "$n" >&2
}
for n in 1 2 3 4; do
  if [ $((n % 2)) -eq 1 ]; then
    trial base "$BASE"
    trial candidate "$CANDIDATE"
  else
    trial candidate "$CANDIDATE"
    trial base "$BASE"
  fi
done
node evals/dependency-validation/upstream/compare-times.mjs "$out"/base-* -- "$out"/candidate-*
```

Use `--case zulip-avatar` in place of `--suite zulip` for a single question. For two installed dependency CLI builds, set `BASE` and `CANDIDATE` to the CLI binaries and replace `--skill-baseline -- "$2"` with `--cli "$2"`. Runs exit nonzero on a failed grade or execution error. Keep those result directories in the comparison.

The timer starts after materializing, committing and verifying the source. It covers starting the investigator, its tools and returning the answer. It stops before the eval reads and grades citations. The comparison requires the same source and question hashes for each case. Include each run directory only once per side. It reports baseline time divided by candidate time (above 1 means faster), per-case medians, sample counts and failures. One median requires the full evidence grade. The other requires the right caller, verdict and version. Only Zulip and Thumbor grade an explicit route, so other suites have no samples for this second median. An execution failure earns neither. Alternate run order across trials when collecting performance numbers and check for shared model or index caches.

## Time just the code navigation tool

Keep a single source tree when measuring time to first query and subsequent queries on a retained index. This command uses the same verified assets and overlays as the runner and prints the path to the checkout. It requires neither a model nor a running Zulip instance.

```sh
repo=$(node --input-type=module -e 'import {zulipCases} from "./evals/dependency-validation/upstream/zulip-cases.mjs"; console.log(JSON.stringify(zulipCases[0]))' |
  node evals/dependency-validation/upstream/assets.mts materialize "$cache" "$out/tree")
node --input-type=module -e 'import {commitFixture} from "./evals/dependency-validation/fixtures.mjs"; console.log(commitFixture(process.argv[1]))' "$repo"
printf '%s\n' "$repo"
```

For a query with a known answer, ask for the direct callers of `resize_avatar` at `zerver/lib/upload/base.py:62`. Try the full checkout first. For a fixed application scope, this command writes a list of the 629 Python files under `zerver/` outside tests and migrations. Supply it as an explicit file list if the tool supports one. The checkout stays unchanged.

```sh
git -C "$repo" ls-files -- 'zerver/*.py' ':!zerver/tests/**' ':!zerver/migrations/**' > "$out/zerver-files.txt"
```

There are **ten direct call sites in six methods** in that scope. Line numbers are for the pinned revision.

| Caller method             | `zerver/lib/upload/local.py` | `zerver/lib/upload/s3.py` |
| ------------------------- | ---------------------------- | ------------------------- |
| `write_avatar_images`     | 124, 127                     | 277, 286                  |
| `ensure_avatar_image`     | 167, 169                     | 340, 342                  |
| `upload_realm_icon_image` | 187                          | 375                       |

Searching all 1,501 tracked Python files adds eight calls in tests and one in `tools/setup/generate_integration_bots_avatars.py:51`. Definitions and imports do not count as calls. For the HTTP avatar case only the two calls in the local `write_avatar_images` run. The ordinary attachment request reaches none of them.

Record time to first answer with an empty tool index, then repeat the query in the same process and record the warm median. Try a different symbol as well to distinguish a cached answer from reusing the index. Report the tool version, files selected and indexed, and how many expected call sites it returned. If discovery stops at a limit, record that separately. Keep query timings separate from the full agent invocation above.
