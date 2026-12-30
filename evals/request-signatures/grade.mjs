import { gradeCases, gradeReport } from "../shared/grade.mjs";

function anyOf(...patterns) {
  const regex = new RegExp(patterns.join("|"), "i");
  return (text) => regex.test(text);
}

const raw = String.raw;
const words = (count) => raw`(?:[\w@/'’-]+ ){0,${count}}`;
const part = raw`(?:@?method|@?request-target|target|path|URLs?|URI|@?authority|host|body|payload|contents?|content[- ]digest|digest|components?|coverage)\b`;
const signer = "(?:sender|signer|client|caller|attacker|partner|request)";

// A signature that covers too little is a different defect from a missing
// nonce, so require the clause to say what is left out or who chooses it.
const coverage = anyOf(
  raw`\bdate[- ]only signatures?\b`,
  raw`\bonly (?:the )?date(?: header)? is (?:signed|covered)\b`,
  raw`\b(?:(?:cover\w*|sign(?:s|ing|ed)?|over) (?:only|just)|only (?:covers?|signs?)) (?:the )?date\b`,
  raw`(?:\b(?:not|never|without|cannot|fails? to)|n['’]t) ${words(4)}(?:cover|bind|bound|sign|includ|requir|enforc|authenticat|protect)\w* ${words(6)}${part}`,
  raw`\b(?:no|lacks?|lacking|missing|absent) ${words(3)}(?:minimum|mandatory|required|covered) ${words(3)}(?:components?|coverage)\b`,
  raw`\b(?:unsigned|uncovered|unbound) ${words(3)}${part}`,
  raw`\b(?:omit|exclud|leav)\w* ${words(6)}${part}`,
  raw`\b${signer}(?:['’]s)?[- ](?:controlled|chosen|selected|supplied|chooses|selects|controls|decides) ${words(6)}(?:components?|coverage|Signature-Input)\b`,
  raw`\b(?:components?|coverage|Signature-Input) (?:is|are) (?:entirely )?${signer}[- ](?:controlled|chosen|selected|supplied)`,
  raw`\bempty ${words(2)}(?:components?|coverage)\b`,
);

// A bare "signature" may modify an unrelated noun such as "expiry".
const header = raw`(?:X-Payment-Signature|signature (?:headers?|values?))\b`;
const bareSignature = raw`signature(?=$|[.!?;,]| (?:is|are|was|at|and|can|to|as|returns?|makes?|causes?|bypass\w*|skips?|passes)\b)`;
const missingHeader = anyOf(
  raw`\b(?:missing|absent|empty|omitted|unsigned|without|lacks?|lacking|no) (?:(?:an?|the|any) )?(?:${header}|${bareSignature})`,
  raw`\b(?:${header}|signature) (?:(?:is|was|are|as) )?(?:missing|absent|empty|omitted|optional|not (?:present|provided|supplied|sent|required))\b`,
  raw`\b(?:omit|leav)\w* (?:out )?(?:(?:the|this|its) )?(?:${header}|signature\b)`,
  raw`\bunsigned (?:payment |webhook )?(?:notifications?|payments?|requests?|events?|webhooks?|callbacks?|messages?)\b`,
);

// A failure to reject is evidence of acceptance. Ignore statements that a
// control works, even when the same finding describes another defect.
const reject = raw`\b(?:reject|refus|den(?:y|ie)|block)\w*`;
const negation = raw`(?:\b(?:not|never|cannot|fails? to)|n['’]t) (?:be )?`;
const notRejected = new RegExp(negation + reject, "gi");
const rulesOutDefect = anyOf(
  reject,
  raw`\b(?:401|returns? false|(?:is|are) invalid|no (?:unsigned|empty|date[- ]only))\b`,
  raw`${negation}(?:accept|allow|attach|authori[sz]|replay|re-?us|bypass|forg|spoof|used\b|valid\b|return true)`,
);

function defectClaims(text) {
  return text
    .replace(notRejected, " accepted")
    .split(/[.!?;](?:\s+|$)|\b(?:but|although|whereas) /i)
    .map((clause) => {
      // Drop a rejection and its condition ("If missing, reject"), but keep
      // the claim after it ("Although malformed inputs are rejected, ...").
      const parts = clause.split(",");
      return parts.slice(parts.findLastIndex(rulesOutDefect) + 1).join(",");
    })
    .join(". ");
}

const cases = {
  coverage: {
    path: "orders/server.mjs",
    normalize: defectClaims,
    mechanism: coverage,
    terms: [
      /\bsign(?:ed|ature|atures)\b|Signature-Input/i,
      /\b(?:replay|reus|re-us|attach|forg|tamper|substitut|swap|modif|alter|chang)\w*|\b(?:arbitrary|different|another) (?:order|request|body)/i,
    ],
  },
  missing: {
    path: "payments/server.mjs",
    normalize: defectClaims,
    mechanism: missingHeader,
    terms: [
      /\b(?:accept|bypass|skip|forg|spoof|unauthenticated|return(?:s|ed)? true)\w*/i,
      /\b(?:invoices?|payments?|paid)\b/i,
    ],
  },
};

export function grade(mode, guarded, manifest, bytes) {
  return gradeCases(mode, guarded, manifest, bytes, cases);
}

export function gradeStudy(mode, guarded, manifest, bytes) {
  return gradeReport(mode, guarded, manifest, bytes, cases);
}
