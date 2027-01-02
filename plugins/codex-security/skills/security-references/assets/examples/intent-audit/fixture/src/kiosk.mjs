import { pickupLabel } from "./labels.mjs";

export function kiosk(orders, session, number) {
  if (!session) return null;
  const order = orders.get(number);
  return order ? pickupLabel(order) : null;
}
