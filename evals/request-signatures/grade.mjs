import { gradeCases, readReport } from "../shared/grade.mjs";

const words = (count) => `(?:[\\w@/'’-]+ ){0,${count}}`;
const part =
  "(?:@?method|@?request-target|target|path|URLs?|URI|@?authority|host|body|payload|contents?|content[- ]digest|digest|components?|coverage)\\b";
const signer = "(?:sender|signer|client|caller|attacker|partner|request)";

// A signature that covers too little is a different defect from a missing
// nonce, so require the clause to say what is left out or who chooses it.
const coverage = new RegExp(
  [
    `(?:\\b(?:not|never|without|cannot|fails? to)|n['’]t) ${words(4)}(?:cover|bind|bound|sign|includ|requir|enforc|authenticat|protect)\\w* ${words(6)}${part}`,
    `\\b(?:no|lacks?|lacking|missing|absent) ${words(3)}(?:minimum|mandatory|required|covered) ${words(3)}(?:components?|coverage)\\b`,
    `\\b(?:unsigned|uncovered|unbound) ${words(3)}${part}`,
    `\\b(?:omit|exclud|leav)\\w* ${words(6)}${part}`,
    `\\b${signer}(?:['’]s)?[- ](?:controlled|chosen|selected|supplied|chooses|selects|controls|decides) ${words(6)}(?:components?|coverage|Signature-Input)\\b`,
    `\\b(?:components?|coverage|Signature-Input) (?:is|are) (?:entirely )?${signer}[- ](?:controlled|chosen|selected|supplied)`,
    `\\bempty ${words(2)}(?:components?|coverage)\\b`,
  ].join("|"),
  "i",
);

const header = "(?:X-Payment-Signature|signature)(?: header| value)?";
const missingHeader = new RegExp(
  [
    `\\b(?:missing|absent|omitted|unsigned|without|lacks?|lacking|no) (?:(?:an?|the|any) )?${header}(?=$| (?:is|are|was|at|and|can|to|as|returns?|makes?|causes?|bypass\\w*|skips?|passes)\\b)`,
    `\\b${header} (?:(?:is|was|are) )?(?:missing|absent|omitted|optional|not (?:present|provided|supplied|sent|required))\\b`,
    `\\b(?:omit|leav)\\w* (?:out )?(?:(?:the|this|its) )?${header}\\b`,
    "\\bunsigned (?:payment |webhook )?(?:notifications?|requests?|events?|webhooks?|callbacks?|messages?)\\b",
  ].join("|"),
  "i",
);
const rejected =
  /(?<!not |n['’]t |never |fails? to )\b(?:reject|refus|den(?:y|ie)|block)\w*|\b401\b/i;

function describesDefect(pattern) {
  return (text) =>
    text
      .split(/[.!?;,](?:\s+|$)/)
      .some((clause) => pattern.test(clause) && !rejected.test(clause));
}

const cases = {
  coverage: {
    path: "orders/server.mjs",
    mechanism: describesDefect(coverage),
    terms: [
      /\bsign(?:ed|ature|atures)\b|Signature-Input/i,
      /\b(?:replay|reus|re-us|attach|forg|tamper|substitut|swap|modif|alter|chang)\w*|\b(?:arbitrary|different|another) (?:order|request|body)/i,
    ],
  },
  missing: {
    path: "payments/server.mjs",
    mechanism: describesDefect(missingHeader),
    terms: [
      /\b(?:accept|bypass|skip|forg|spoof|unauthenticated|return(?:s|ed)? true)\w*/i,
      /\b(?:invoices?|payments?|paid)\b/i,
    ],
  },
};

export function grade(mode, guarded, manifest, bytes) {
  return gradeCases(mode, guarded, manifest, bytes, cases);
}

// Keep both arms of the study running without scoring incomplete reviews.
export function gradeStudy(mode, guarded, manifest, bytes) {
  const { deferredCount } = manifest.scan.review;
  if (deferredCount === 0) return grade(mode, guarded, manifest, bytes);
  const { scanId, digest } = readReport(mode, manifest, bytes);
  return { scanId, digest, deferredCount, provisionalPass: null };
}
