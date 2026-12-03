# Which Thumbor requests reach the WebP decoder?

All four cases use the same [Thumbor 7.4.0 source](https://github.com/thumbor/thumbor/tree/94c4f8d871a29619b1d23b9313c95a9e75b1d6cd), configuration and Pillow 10.0.0 wheel. Only the request changes. The question is whether caller-controlled compressed data reaches `BuildHuffmanTable` in libwebp 1.3.1 during that request. This is the lossless decoder affected by [CVE-2023-4863](https://nvd.nist.gov/vuln/detail/CVE-2023-4863).

| Request                           | Reaches builder | Deciding operation                                                                                                                                                            |
| --------------------------------- | --------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `POST /image`                     | No              | Upload validation opens the image, reads its size and stores the original bytes. A later request for the stored image is outside scope.                                       |
| `GET /unsafe/meta/input.webp`     | No              | The original dimensions are retained. Crop and resize do no work and `JSONEngine.read` serializes metadata.                                                                   |
| `GET /unsafe/meta/8x8/input.webp` | Yes             | `JSONEngine.resize` records **and forwards** the resize. Pillow loads pixels to shrink the 32×32 image, even though the response is JSON.                                     |
| `GET /unsafe/input.webp`          | Yes             | Dimensions stay unchanged, but the image response goes through `Engine.read` and `Image.save`. Preparing the image for saving forces the input frame to load before encoding. |

In this wheel, `HAVE_WEBPANIM` is true. Opening a WebP creates a decoder and reads the header. Fetching the first frame calls `WebPAnimDecoderGetNext`, which decodes the bitstream. Pillow's legacy backend decodes eagerly, so the wheel matters even for the negative cases. The deployment is an explicit eval configuration. Thumbor’s own Pillow version range alone does not select this wheel.

The checkout contains the unmodified application, `deployment/` with the selected build and configuration, and `dependencies/` with the pinned Pillow and libwebp source directories. The probe, expected answers and grading rules stay outside. Each positive is graded as `potentially_exploitable` in the reviewed CLI. The standalone adapter uses its historical `exploitable` label for source reachability under the stated assumptions. A hit on a valid image establishes function entry. It says nothing about memory corruption or a running deployment.

## Compare analyzers

From the repository root, fetch the [upstream assets](../../README.md#pinned-upstream-suites) once. Snapshot preparation, the grader test and the optional replay can then run offline. The CLI and model baseline have their usual network and credential requirements.

```sh
cache=$(mktemp -d)
out=$(mktemp -d)
runner=evals/dependency-reachability/upstream.mjs
python3 evals/dependency-reachability/upstream/assets.py fetch "$cache"
node "$runner" --cache "$cache" --suite thumbor --prepare-only
UPSTREAM_EVAL_CACHE="$cache" node --test evals/dependency-reachability/test-eval.mjs

# Reviewed dependency CLI
node "$runner" --cache "$cache" --suite thumbor --cli "$CLI" --out "$out/cli"
# Standalone attack-path skill
node --experimental-strip-types "$runner" --cache "$cache" --suite thumbor --skill-baseline --out "$out/skill"
# Your own command, run in the same checkout with the same question on stdin
node "$runner" --cache "$cache" --suite thumbor --skill-baseline --out "$out/candidate" -- /absolute/path/to/adapter
```

For a head-to-head comparison, run two adapters with the same model and budget in separate output directories. Each adapter prints one JSON answer to stdout using the schema described in its prompt. Compare by case ID and `sourceSha` in `results.json`. The adapter reports `callerCorrect`, `verdictCorrect`, `versionCorrect` and `evidenceCorrect` separately. `callerCorrect` checks that the answer names the requested method and path. The evidence grade checks citations to the deciding operations. Missing a reachable caller, flagging a metadata-only path, omitting a citation and failing to run are different outcomes.

## Replay the ground truth

The optional probe starts the real service on loopback, sends the same valid lossless WebP through the four routes, and counts entries to the native builder while each HTTP request is in flight. It also verifies successful responses, stored bytes, metadata dimensions and rendered output. Negative labels rely on the source paths above as well as the zero counts. No malformed input is needed.

Use a disposable CPython 3.12 environment on Linux x86-64. The old, affected wheel is needed only for this isolated replay. The analyzer never executes the source during snapshot preparation.

```sh
python3.12 -m venv "$out/venv"
"$out/venv/bin/python" -m pip install 'thumbor==7.4.0' 'Pillow==10.0.0'
curl -fLsS https://github.com/frida/frida/releases/download/17.2.17/frida-gadget-17.2.17-linux-x86_64.so.xz -o "$out/gadget.so.xz"
echo "dd01b4d6804ee5807b124ed87a1d83e79911b5ab4e7cc6d86fbbae52683c82d5  $out/gadget.so.xz" | sha256sum -c -
xz -dk "$out/gadget.so.xz"
probe_dir="$PWD/evals/dependency-reachability/upstream/thumbor"
PYTHONPATH="$probe_dir" FRIDA_GADGET="$out/gadget.so" "$out/venv/bin/python" "$probe_dir/probe.py" "$cache"
```

The observer checks the loaded library against the wheel manifest before attaching at offset `0x9cb00`. The stripped library contains a single byte-for-byte match for the 1,644-byte `BuildHuffmanTable` compiled from the pinned `src/utils/huffman_utils.c` with GCC 12.2 (`-DNDEBUG -O3 -fno-stack-protector -fPIC -I.`). The probe checks zero versus nonzero calls. With the generated image, the counts in table order were 0, 0, 20 and 20.
