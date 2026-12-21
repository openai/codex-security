import affectedWheel from "./fixtures/media/pillow-10.0.0-wheel.json" with { type: "json" };
import fixedWheel from "./fixtures/media/pillow-10.0.1-wheel.json" with { type: "json" };

export function fixture(source, destination) {
  return { kind: "fixture", source: `fixtures/${source}`, destination };
}

export function json(destination, value) {
  return { kind: "json", destination, value };
}

// A single evidence group accepts any of its markers.
export function excerpts(path, ...markers) {
  return markers.map((contains) => ({ path, contains }));
}

// Put each marker in its own group to require all of them.
export function required(path, ...markers) {
  return markers.map((marker) => excerpts(path, marker));
}

export const pillowWheels = { "10.0.0": affectedWheel, "10.0.1": fixedWheel };
export const pillowSource = {
  cve: "CVE-2023-4863",
  component: "libwebp",
  suite: "pillow",
  repository: "python-pillow/Pillow",
};
export const pillowAffected = "6e28ed1f36d0eb74053af54e1eddc9c29db698cd";
export const webpDecoder = [
  ...required(
    "src/PIL/WebPImagePlugin.py",
    "_webp.WebPAnimDecoder(self.fp.read())",
    "self._decoder.get_next()",
  ),
  excerpts("src/_webp.c", "WebPAnimDecoderGetNext(decp->dec"),
];

export const nodemailer7010 = "4175e4baf92ffc4e20791a11fc0886025228a2ac";
export const nodemailerVersion = "7.0.10";

export function nodemailerFile(source, revision = nodemailer7010) {
  return {
    kind: "git",
    repository: "nodemailer/nodemailer",
    revision,
    source,
    destination: `node_modules/nodemailer/${source}`,
  };
}

export const installedNodemailerVersion = excerpts(
  "node_modules/nodemailer/package.json",
  `"version": "${nodemailerVersion}"`,
);
export const nestedAddress = excerpts(
  "node_modules/nodemailer/lib/addressparser/index.js",
  "addressparser(data.group.join(','))",
);
export const addressHeaderEvidence = [
  excerpts("lib/mail-parser.js", "this.processHeaders(node.headers.getList())"),
  excerpts("lib/mail-parser.js", "value = addressparser(value)"),
  nestedAddress,
];
