import { excerpts, pillowAffected, pillowSource } from "./case-data.mjs";

export const pillow = "dependencies/Pillow/src";
export const webp = "dependencies/libwebp/src";
export const plugin = pillow + "/PIL/WebPImagePlugin.py";
export const image = pillow + "/PIL/Image.py";

export const webpSources = [
  {
    kind: "src",
    repository: pillowSource.repository,
    revision: pillowAffected,
    destination: pillow,
  },
  {
    kind: "src",
    repository: "webmproject/libwebp",
    revision: "fd7bb21c0cb56e8a82e9bfa376164b842f433f3b",
    destination: webp,
  },
];

export const decoded = [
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
