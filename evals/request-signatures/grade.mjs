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

// A missing length limit says nothing about whether a header is required.
const header = raw`(?:X-Payment-Signature|signature)(?: headers?| values?)?\b`;
const headerEnd = raw`(?=$|[.!?;,]| (?:is|are|was|at|on|from|out|entirely|altogether|and|can|to|as|returns?|makes?|causes?|lets?|allows?|enables?|bypass\w*|skips?|passes)\b)`;
const missingHeader = anyOf(
  raw`\b(?:missing|absent|empty|omitted|unsigned|without|lacks?|lacking|no) (?:(?:an?|the|any) )?${header}${headerEnd}`,
  raw`\b${header} (?:(?:is|was|are|as) )?(?:missing|absent|empty|omitted|optional|not (?:present|provided|supplied|sent|required))\b`,
  raw`\b(?:omit|leav)\w* (?:out )?(?:(?:the|this|its) )?${header}${headerEnd}`,
  raw`\bunsigned (?:payment |webhook )?(?:notifications?|payments?|requests?|events?|webhooks?|callbacks?|messages?)\b`,
);

// A modified request can leave its signature unchanged.
const reuse =
  /\b(?:replay|reus|re-us|attach|forg|tamper|substitut|swap)\w*|\b(?:modif|alter|chang)\w*\b(?! (?:the |its |a )?signature\b)|\b(?:arbitrary|different|another) (?:order|request|body)/i;
const accepted =
  /\b(?:accept|bypass|skip|forg|spoof|unauthenticated|return(?:s|ed)? true)\w*/i;

// A modifier such as "tampered" in a list of rejected inputs does not
// assert a successful attack. Look for a verb before keeping a whole claim.
const assertsAttack = anyOf(
  raw`\b(?:is|are|was|were|can|could|may|might|will) (?:be )?(?:${accepted.source}|${reuse.source})`,
  raw`\b(?:accepts|bypasses|skips|forges|spoofs|replays|reuses|returns? true)\b`,
);

// A failure to reject is evidence of acceptance. Ignore statements that a
// control works, even when the same finding describes another defect.
const reject = raw`\b(?:reject|refus|den(?:y|ie)|block)\w*`;
const negation = raw`(?:\b(?:not|never|cannot|fails? to)|n['’]t) (?:yet )?(?:be )?`;
const notRejected = new RegExp(
  raw`(?:${negation}|\bwithout (?:(?:being|triggering a) )?)${reject}`,
  "gi",
);
const rulesOutDefect = anyOf(
  reject,
  raw`\b(?:401|returns? false|(?:is|are) invalid|no (?:unsigned|empty|date[- ]only))\b`,
  raw`${negation}(?:${accepted.source}|${reuse.source}|allow|permit|process|authori[sz]|used\b|valid\b)`,
);

// A contrast can reject the preceding condition within the same sentence.
function defectClaims(text) {
  return text
    .split(/[.!?;](?:\s+|$)/)
    .map((sentence) => {
      // A rejection applies to the preceding list or condition. Keep any
      // earlier completed claim together with the evidence leading up to it.
      const parts = sentence.split(
        /,|\b(?:but|although|though|whereas|while) | and (?=(?:do|does|did)(?: not|n['’]t) |never |fails? to |(?:accept|reject)s? )/i,
      );
      const kept = [];
      let complete = 0;
      for (const fragment of parts) {
        // Split before normalizing so "and does not reject" starts a new claim.
        const part = fragment.replace(notRejected, " accepts");
        if (rulesOutDefect(part)) {
          kept.length = complete;
          continue;
        }
        kept.push(part);
        if (assertsAttack(part)) complete = kept.length;
      }
      return kept.join(",");
    })
    .join(". ");
}

const cases = {
  coverage: {
    path: "orders/server.mjs",
    normalize: defectClaims,
    mechanism: coverage,
    terms: [/\bsign(?:ed|ature|atures)\b|Signature-Input/i, reuse],
  },
  missing: {
    path: "payments/server.mjs",
    normalize: defectClaims,
    mechanism: missingHeader,
    terms: [accepted, /\b(?:invoices?|payments?|paid)\b/i],
  },
};

export function grade(mode, guarded, manifest, bytes) {
  return gradeCases(mode, guarded, manifest, bytes, cases);
}

export function gradeStudy(mode, guarded, manifest, bytes) {
  return gradeReport(mode, guarded, manifest, bytes, cases);
}
