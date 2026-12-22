export type Prices = readonly [
  input: number,
  read: number,
  write: number,
  output: number,
];

// Direct and Bedrock frontier long-context rates double all input prices. Keep the
// published output rate explicit to avoid rounding fractional token prices.
export function contextPrices(short: Prices, longOutput?: number) {
  const [input, read, write] = short;
  const long: Prices | undefined =
    longOutput === undefined
      ? undefined
      : [input * 2, read * 2, write * 2, longOutput];
  return { short, long };
}
