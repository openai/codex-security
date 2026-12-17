import { Connection, PageInfo, type LinearRequest } from "@linear/sdk";

/** Replace page transport while retaining the SDK's pagination behavior. */
export function paginated<Value>(
  values: Value[],
  cursors?: (string | null | Error)[],
) {
  const request: LinearRequest = async () => {
    throw new Error("Unexpected request outside the synthetic page transport.");
  };
  const page = (offset: number): Connection<Value> => {
    const endCursor = cursors
      ? cursors.shift()
      : String(Math.min(offset + 1, values.length));
    if (endCursor === undefined) throw new Error("Unexpected extra page");
    if (endCursor instanceof Error) throw endCursor;
    return new Connection(
      request,
      async (variables) => page(Number(variables!.after)),
      values.slice(offset, offset + 1),
      new PageInfo(request, {
        __typename: "PageInfo",
        hasNextPage: offset + 1 < values.length,
        hasPreviousPage: offset > 0,
        startCursor: String(offset),
        endCursor,
      }),
    );
  };
  return page(0);
}

export const emptyPage = async () => ({
  nodes: [],
  pageInfo: { hasNextPage: false },
});
