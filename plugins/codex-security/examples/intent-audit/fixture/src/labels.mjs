export function pickupLabel(order) {
  return { number: order.number, code: order.pickupCode };
}
