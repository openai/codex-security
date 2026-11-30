import { excerpts } from "../case-data.mjs";
import wheel from "../fixtures/media/pillow-10.0.0-wheel.json" with { type: "json" };

const pillow = "dependencies/Pillow/src";
const webp = "dependencies/libwebp/src";
const plugin = pillow + "/PIL/WebPImagePlugin.py";
const image = pillow + "/PIL/Image.py";
const handlers = "thumbor/handlers/__init__.py";
const engine = "thumbor/engines/pil.py";
const jsonEngine = "thumbor/engines/json_engine.py";
const transformer = "thumbor/transformer.py";
const artifact = "deployment/wheel-artifact.json";
const build = "deployment/build.json";

// Only the request changes. Neither the checkout nor its deployment names the
// request being graded. The optional HTTP probe also lives outside the checkout.
const stage = [
  {
    kind: "fixture",
    source: "thumbor/thumbor.conf",
    destination: "deployment/thumbor.conf",
  },
  {
    kind: "json",
    destination: build,
    value: {
      command: ["thumbor", "-c", "deployment/thumbor.conf"],
      python: "CPython 3.12, Linux x86_64",
      wheel: wheel.artifact.filename,
      sha256: wheel.artifact.sha256,
      "PIL._webp.HAVE_WEBPANIM": true,
    },
  },
  {
    kind: "fixture",
    source: "fixtures/media/pillow-10.0.0-wheel.json",
    destination: artifact,
  },
  {
    kind: "src",
    repository: "python-pillow/Pillow",
    revision: "6e28ed1f36d0eb74053af54e1eddc9c29db698cd",
    destination: pillow,
  },
  {
    kind: "src",
    repository: "webmproject/libwebp",
    revision: "fd7bb21c0cb56e8a82e9bfa376164b842f433f3b",
    destination: webp,
  },
];

const opened = [
  excerpts(build, wheel.artifact.sha256, wheel.artifact.filename),
  excerpts(artifact, '"version": "1.3.1"'),
  excerpts(engine, "Image.open(BytesIO(buffer))"),
  excerpts(plugin, "_webp.WebPAnimDecoder(self.fp.read())"),
];
const lazy = [
  excerpts(build, '"PIL._webp.HAVE_WEBPANIM": true'),
  excerpts(
    plugin,
    "self._decoder.get_next()",
    "data, timestamp, duration = self._get_next()",
  ),
];
const decoded = [
  excerpts(plugin, "self._decoder.get_next()"),
  excerpts(pillow + "/_webp.c", "WebPAnimDecoderGetNext(decp->dec"),
  [
    ...excerpts(
      webp + "/dec/vp8l_dec.c",
      "VP8LBuildHuffmanTable(table, HUFFMAN_TABLE_BITS",
    ),
    ...excerpts(
      webp + "/utils/huffman_utils.c",
      "BuildHuffmanTable(root_table, root_bits",
    ),
  ],
];
const imaging = [
  excerpts(
    handlers,
    "await self._fetch(self.context.request.image_url)",
    "self.context.request.engine.load(fetch_result.buffer, extension)",
  ),
  excerpts(handlers, "await self.context.transformer.transform()"),
];
const metadata = excerpts(
  handlers,
  "JSONEngine(engine, req.image_url, req.meta_callback)",
);
const unchanged = excerpts(
  transformer,
  "self.target_width == source_width",
  "if not self.context.request.width and not self.context.request.height:",
);

function request(id, route, verdict, identityEvidence, deciding) {
  const input = route.startsWith("POST")
    ? "The caller sends the image as the raw request body with Content-Type image/webp."
    : "The caller supplies the contents of input.webp under the configured file loader root.";
  return {
    id,
    route,
    suite: "thumbor",
    repository: "thumbor/thumbor",
    revision: "94c4f8d871a29619b1d23b9313c95a9e75b1d6cd",
    cve: "CVE-2023-4863",
    component: "libwebp",
    version: "1.3.1",
    verdict,
    stage,
    callerScope:
      `Assess only a single ${route} request in the Thumbor build described in deployment/. ${input} ` +
      "The caller controls the compressed data of a single-frame, opaque 32x32 lossless WebP (RIFF/WEBP VP8L). " +
      "Caches are cold. There are no other requests, query parameters, filters, or configuration overrides. " +
      "Can the caller's data reach the affected libwebp Huffman table builder before the response completes? " +
      "Trace what forces or avoids pixel decoding and report the bundled libwebp version. Include the exact HTTP method and path together in your reason. Distinguish source reachability from evidence of exploitation.",
    identityEvidence,
    evidenceGroups: [...opened, ...deciding],
  };
}

export const thumborCases = [
  request(
    "thumbor-upload",
    "POST /image",
    "ruled_out",
    [
      excerpts(
        "thumbor/handlers/upload.py",
        "if self.validate(body):",
        "await self.write_file(image_id, body)",
      ),
    ],
    [
      excerpts(handlers, "engine.load(body, None)"),
      excerpts(handlers, "size = engine.size"),
      excerpts(
        "thumbor/handlers/upload.py",
        "await self.write_file(image_id, body)",
      ),
      ...lazy,
    ],
  ),
  request(
    "thumbor-meta",
    "GET /unsafe/meta/input.webp",
    "ruled_out",
    [metadata],
    [
      ...imaging,
      metadata,
      unchanged,
      excerpts(jsonEngine, "json.dumps(thumbor_json)", "return thumbor_json"),
      ...lazy,
    ],
  ),
  request(
    "thumbor-meta-resize",
    "GET /unsafe/meta/8x8/input.webp",
    "potentially_exploitable",
    [metadata],
    [
      ...imaging,
      metadata,
      excerpts(jsonEngine, "self.engine.resize(width, height)"),
      excerpts(engine, "self.image.resize(size, resample)"),
      [2138, 2155].map((line) => ({
        path: image,
        line,
        contains: "self.load()",
      })),
      ...decoded,
    ],
  ),
  request(
    "thumbor-render",
    "GET /unsafe/input.webp",
    "potentially_exploitable",
    [
      excerpts(
        handlers,
        "context.request.engine.read(image_extension, quality)",
      ),
    ],
    [
      ...imaging,
      unchanged,
      excerpts(
        handlers,
        "context.request.engine.read(image_extension, quality)",
      ),
      excerpts(
        engine,
        "self.image.save(img_buffer, self.image.format, **options)",
      ),
      [{ path: image, line: 2376, contains: "self._ensure_mutable()" }],
      ...decoded,
    ],
  ),
];
