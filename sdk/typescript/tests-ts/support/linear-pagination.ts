import { Connection, PageInfo, type LinearRequest } from "@linear/sdk";

/** Replace page transport while retaining the SDK's pagination behavior. */
export function paginated<Value>(
  values: Value[],
  endCursor?: () => string | null,
) {
  const request: LinearRequest = async () => {
    throw new Error("Unexpected request outside the synthetic page transport.");
  };
  const page = (offset: number): Connection<Value> =>
    new Connection(
      request,
      async (variables) => page(Number(variables!.after)),
      values.slice(offset, offset + 1),
      new PageInfo(request, {
        __typename: "PageInfo",
        hasNextPage: offset + 1 < values.length,
        hasPreviousPage: offset > 0,
        endCursor: endCursor
          ? endCursor()
          : String(Math.min(offset + 1, values.length)),
      }),
    );
  return page(0);
}

export const emptyPage = async () => ({
  nodes: [],
  pageInfo: { hasNextPage: false },
});
