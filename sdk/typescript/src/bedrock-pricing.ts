import { contextPrices, type Prices } from "./token-prices.js";
import { bedrockOssPricing } from "./bedrock-oss-pricing.js";

// AWS Bedrock Standard prices, in USD per million tokens. Each route lists
// the source regions of the request (not cross-region routing destinations).
type Route = "regional" | "us" | "us-gov" | "in" | "global";
type Origins = Partial<Record<Route, readonly string[]>>;

const usEast = ["us-east-1", "us-east-2"];
const usMantle = [...usEast, "us-west-2"];
const usGeo = [...usMantle, "us-west-1", "ca-central-1", "ca-west-1"];
const gov = ["us-gov-east-1", "us-gov-west-1"];
const india = ["ap-south-1", "ap-south-2"];
const mantleAndIndia = { regional: usMantle, us: usGeo, in: india };
const usEast1AndGeo = { regional: ["us-east-1"], us: usGeo };
const astraGlobal = [
  ...usGeo,
  "eu-central-1",
  "eu-north-1",
  "eu-west-1",
  "eu-west-2",
  "eu-west-3",
  "ap-northeast-1",
  "ap-northeast-2",
  "ap-northeast-3",
  "ap-south-1",
  "ap-southeast-1",
  "ap-southeast-2",
  "sa-east-1",
];
const commonGlobal = [
  ...astraGlobal,
  "eu-central-2",
  "eu-south-1",
  "eu-south-2",
  "ap-east-2",
  "ap-south-2",
  "ap-southeast-3",
  "ap-southeast-4",
  "ap-southeast-5",
  "ap-southeast-6",
  "ap-southeast-7",
  "il-central-1",
  "af-south-1",
];
const gpt56Global = [...commonGlobal, "me-central-1", "me-south-1"];
// GPT-6.1 Sol links here for its global source regions:
// https://docs.aws.amazon.com/bedrock/latest/userguide/models-region-compatibility.html#model-regions-openai
const gpt6Global = [...commonGlobal, "mx-central-1"];

function perToken([input, read, write, output]: Prices, scale: number): Prices {
  return [
    Math.round(input * scale),
    Math.round(read * scale),
    Math.round(write * scale),
    Math.round(output * scale),
  ];
}

function offer(
  origins: Origins,
  short: Prices,
  longOutput?: number,
  source?: string,
) {
  return { origins, ...contextPrices(short, longOutput), source };
}

function card(slug: string, ...offers: ReturnType<typeof offer>[]) {
  return {
    source: `https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-openai-gpt-${slug}.html`,
    offers,
  };
}

const foundationModelPriceList =
  "https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonBedrockFoundationModels/20261203074512/index.json";

function daybreak6(short: Prices, longOutput: number) {
  return {
    source: foundationModelPriceList,
    offers: [offer({ regional: ["us-east-1"] }, short, longOutput)],
  };
}

function astra(slug: string) {
  return {
    ...card(
      slug,
      offer(usEast1AndGeo, [8.8, 0.44, 11, 44], 66),
      offer({ global: gpt6Global }, [8, 0.4, 10, 40], 60),
    ),
    asOf: "2026-12-26",
  };
}

// Prefer AWS's route-specific model card, including its GovCloud prices.
// GPT-5.4 and GPT-5.5 list no separate write fee for their implicit cache.
// Their cards publish regional rates. AWS prices geographic inference at the
// source region's Standard rate, and does not specify the Global rate here:
// https://docs.aws.amazon.com/bedrock/latest/userguide/models-region-compatibility.html
const cards: Readonly<
  Record<string, ReturnType<typeof card> & { asOf?: string }>
> = {
  "openai.gpt-5.4": card(
    "54",
    offer({ regional: usMantle, us: usGeo }, [2.75, 0.275, 2.75, 16.5], 24.75),
    offer({ regional: ["us-gov-west-1"] }, [3.375, 0.3375, 3.375, 20.25]),
    offer(
      { regional: ["us-gov-east-1"] },
      [3.3, 0.33, 3.3, 19.8],
      undefined,
      "https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonBedrock/20261201175412/us-gov-east-1/index.json",
    ),
  ),
  "openai.gpt-5.5": card(
    "55",
    offer({ regional: usEast, us: usGeo }, [5.5, 0.55, 5.5, 33], 49.5),
  ),
  "openai.gpt-daybreak-blue-5.6-sol": card(
    "daybreak-blue-56-sol",
    offer({ regional: ["us-east-2"] }, [4.4, 0.44, 5.5, 22], 33),
  ),
  "openai.gpt-5.6-cyber": card(
    "56-cyber",
    offer({ regional: ["us-east-2"] }, [13.75, 1.375, 17.1875, 82.5]),
    // Both GovCloud sources have the same Geo rate. West is listed at
    // https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonBedrockFoundationModels/20261222182239/us-gov-west-1/index.csv
    offer(
      { regional: ["us-gov-east-1"], "us-gov": gov },
      [16.875, 1.6875, 21.09375, 101.25],
    ),
  ),
  "openai.gpt-daybreak-blue-6-sol": daybreak6([2.2, 0.22, 2.75, 11], 16.5),
  "openai.gpt-daybreak-blue-6-luna": daybreak6(
    [0.11, 0.011, 0.1375, 0.55],
    0.825,
  ),
  "openai.gpt-6-cyber": daybreak6([22, 2.2, 27.5, 110], 165),
  "openai.gpt-5.6-luna": card(
    "56-luna",
    offer(mantleAndIndia, [0.22, 0.022, 0.275, 1.32], 1.98),
    offer({ global: gpt56Global }, [0.2, 0.02, 0.25, 1.2], 1.8),
    offer({ regional: gov, "us-gov": gov }, [0.27, 0.027, 0.3375, 1.62], 2.43),
  ),
  "openai.gpt-5.6-terra": card(
    "56-terra",
    offer(mantleAndIndia, [2.2, 0.22, 2.75, 13.2], 19.8),
    offer({ global: gpt56Global }, [2, 0.2, 2.5, 12], 18),
    offer({ regional: gov, "us-gov": gov }, [2.7, 0.27, 3.375, 16.2], 24.3),
  ),
  "openai.gpt-5.6-sol": {
    source: foundationModelPriceList,
    offers: [
      offer({ regional: usEast, us: usGeo }, [5.5, 0.55, 6.875, 33], 49.5),
      offer({ global: gpt56Global }, [5, 0.5, 6.25, 30], 45),
    ],
  },
  "openai.gpt-6-astra": card(
    "6-astra",
    offer(
      { regional: ["us-east-1", "us-west-2"], us: usGeo },
      [11, 1.1, 13.75, 55],
      82.5,
    ),
    offer({ global: astraGlobal }, [10, 1, 12.5, 50], 75),
  ),
  "openai.gpt-6-luna": card(
    "6-luna",
    offer(usEast1AndGeo, [0.11, 0.011, 0.1375, 0.55], 0.825),
    offer({ global: gpt6Global }, [0.1, 0.01, 0.125, 0.5], 0.75),
  ),
  "openai.gpt-6-sol": card(
    "6-sol",
    offer(usEast1AndGeo, [2.2, 0.22, 2.75, 11], 16.5),
    offer({ global: gpt6Global }, [2, 0.2, 2.5, 10], 15),
  ),
  "openai.gpt-6.1-sol": card(
    "6-1-sol",
    offer(usEast1AndGeo, [2.2, 0.11, 2.75, 11], 16.5),
    offer({ global: gpt6Global }, [2, 0.1, 2.5, 10], 15),
  ),
  "openai.gpt-6.1-terra": card(
    "6-1-terra",
    offer(usEast1AndGeo, [1.1, 0.055, 1.375, 5.5], 8.25),
    offer({ global: gpt6Global }, [1, 0.05, 1.25, 5], 7.5),
  ),
  "openai.gpt-6.2-sol": {
    ...card(
      "6-2-sol",
      offer(usEast1AndGeo, [2.2, 0.11, 2.75, 11], 16.5),
      offer({ global: gpt6Global }, [2, 0.1, 2.5, 10], 15),
    ),
    asOf: "2026-12-26",
  },
  "openai.gpt-6.2-astra": astra("6-2-astra"),
  "openai.gpt-6.3-astra": astra("6-3-astra"),
  "openai.gpt-6.2-cyber": {
    ...card(
      "6-2-cyber",
      offer(usEast1AndGeo, [44, 2.2, 55, 220], 330),
      offer({ global: gpt6Global }, [40, 2, 50, 200], 300),
    ),
    asOf: "2026-12-26",
  },
};

function frontierPricing(model: string, region?: string | null) {
  const match = /^(?:(us|us-gov|in|global)\.)?(openai\.gpt-[\w.-]+)$/.exec(
    model,
  );
  if (!match) return undefined;
  const modelCard = cards[match[2]!];
  if (!modelCard) return undefined;
  const route = (match[1] ?? "regional") as Route;
  // The first regional offer is the model-only SDK's commercial default.
  // A live scan with an unresolved region (null) needs an unambiguous rate.
  const offers = modelCard.offers.filter(
    ({ origins }) =>
      origins[route] && (region == null || origins[route].includes(region)),
  );
  if (region === null && offers.length > 1) return undefined;
  const rate = offers[0];
  if (!rate) return undefined;
  return {
    short: rate.short,
    long: rate.long,
    source: rate.source ?? modelCard.source,
    asOf: modelCard.asOf,
  };
}

export function bedrockModelPricing(model: string, region?: string | null) {
  const frontier = frontierPricing(model, region);
  const rate = frontier ?? bedrockOssPricing(model, region);
  if (!rate) return undefined;

  // Keep nanodollar arithmetic where possible. GovCloud Cyber cache writes
  // require quarter-nanodollars, and Sydney OSS prices need tenths.
  const prices = [...rate.short, ...(rate.long ?? [])];
  const scale = [1_000, 2_000, 4_000, 10_000].find((scale) =>
    prices.every((price) => Math.round(price * scale) / scale === price),
  );
  if (!scale) throw new Error("Bedrock price exceeds supported precision");
  return {
    short: perToken(rate.short, scale),
    long: rate.long && perToken(rate.long, scale),
    unitsPerUsd: scale * 1_000_000,
    source: rate.source,
    asOf: frontier?.asOf ?? "2026-12-04",
  };
}
