// Use the decimal value of each USD amount, including sub-cent prices and
// caller-supplied limits. The smallest positive Number prints as 5e-324.
const decimalPlaces = 324;

export function usdUnits(usd: number): bigint {
  const [mantissa, exponent] = usd.toExponential().split("e");
  const digits = mantissa!.replace(".", "");
  const scale = decimalPlaces + Number(exponent) + 1 - digits.length;
  return BigInt(digits) * 10n ** BigInt(scale);
}

export function unitsToUsd(units: bigint): number {
  return Number(`${units}e-${decimalPlaces}`);
}
