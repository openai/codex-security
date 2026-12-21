import { pickupLabel } from "./labels.mjs";

export function desk(orders, session, number) {
  if (!session) return null;
  const order = orders.get(number);
  if (!order || order.customer !== session.customer) return null;
  return pickupLabel(order);
}
