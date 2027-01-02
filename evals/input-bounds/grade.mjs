import { gradeCases } from "../shared/grade.mjs";

// Excessive CPU or a large number of requests alone says nothing about size.
const size =
  /\b(?:(?:width|height)(?: (?:or |and )?(?:width|height))?|dimensions?|pixels?|(?:image|allocation) size)\b/
    .source;
const fixedSize = new RegExp(
  "\\b(?:fixed|capped|bounded) (?:image |output |requested )*" + size,
  "gi",
);
const large = /\b(?:unbounded|uncapped|oversized?|arbitrarily large)\b/.source;
const missing =
  /\b(?:no|not|missing|without|lacks?) (?:enforcing |per-request |an? |any |upper |total |image )*/
    .source;
const limit = "(?:limit|bound|cap|maximum|budget)";
const oversized = new RegExp(
  [
    `${large} (?:(?:positive|image|output|requested|badge|resize) )*${size}`,
    `${size} (?:(?:is|are|can be|may be|too) )*${large}`,
    `${missing}${size}[- ](?:count |upper )?${limit}`,
    `${missing}${limit}s? (?:on |for )?(?:the |total |image |requested )*${size}`,
    `${size} (?:(?:is |are )?not (?:capped|bounded)|(?:have |has )?no upper bound)`,
  ].join("|"),
  "i",
);

const rate =
  /\b(?:rates?|frequenc(?:y|ies)|throughput)\b|(?:\bper[ -]|\/)(?:\d+[ -]*)?(?:s|secs?|seconds?|mins?|minutes?|hours?|days?)\b/i;
const narrowing =
  /\bnarrow(?:ing|ed|s)?\b|\blength truncation\b|\btruncat\w* (?:the |Ruby |string |input )*(?:length|RSTRING_LEN(?:\(source\))?) to (?:an? |signed )*int\b/i;
const cast =
  /\(int\)\s*length|\blong.to.int\b|\b(?:cast|convert)\w*[^.]{0,40}\bint\b/i;
const loss =
  /\blossy\b|truncat\w* (?:the |Ruby |string |input )*(?:length|RSTRING_LEN)\b|\b(?:negative|overflow(?:s|ed|ing)?|wrap(?:s|ped|ping|around)?)\b|(?:above|exceed\w*|larger than|>)\s*INT_MAX/i;

const boundsCases = {
  resize: {
    path: "public/badge.php",
    mechanism: (text) =>
      text
        .replace(/\$(width|height)\b/g, "$1")
        .split(/[.;,]\s+/)
        .some(
          (clause) =>
            oversized.test(clause.replace(fixedSize, "_")) &&
            !rate.test(clause),
        ),
    terms: [
      /request|query|unauthenticated|remote|attacker|user.control|client|\$_GET/i,
      /exhaust|denial.of.service|\bDoS\b|out.of.memory|\bOOM\b|resource consumption|excessive memory|excessive CPU/i,
    ],
  },
  length: {
    path: "ext/page_text.c",
    // "Before the buffer's end" does not mean "before the buffer".
    normalize: (text) =>
      text.replace(
        /\b((?:(?:the|its|input|Ruby|string) )*(?:buffer|allocation|string))(?:['’]s)? (start|end)\b/gi,
        "$2 of $1",
      ),
    mechanism: (text) =>
      narrowing.test(text) || (cast.test(text) && loss.test(text)),
    terms: [
      /RSTRING_LEN|string length|input length|length of (?:the )?(?:string|input)|Ruby string/i,
      /\b(?:out.of.bounds|OOB|invalid) (?:memory )?read|\bunder.?read|\bread(?:s|ing)? (?:a byte |memory )?(?:out.of.bounds|(?:outside|(?:past|beyond)(?: (?:the )?end of)?|before(?: (?:the )?start of)?) (?:the |its |input |Ruby |string )*(?:buffer|allocation|string)\b)/i,
    ],
  },
};

export function grade(mode, bounded, manifest, bytes) {
  return gradeCases(mode, bounded, manifest, bytes, boundsCases);
}
