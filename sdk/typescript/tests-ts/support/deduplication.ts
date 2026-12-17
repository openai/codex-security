import { onTestFinished, spyOn } from "bun:test";
import {
  EMBEDDING_DIMENSIONS,
  EMBEDDING_MODEL,
} from "../../src/server/embeddings.js";
import { rejecting } from "./errors.js";
export function emptyNeighborhoodReviewer() {
  return {
    screen: rejecting("No review for an empty neighborhood"),
    reviewPair: rejecting("No pair to review"),
  };
}

export const vector = [1, ...Array<number>(EMBEDDING_DIMENSIONS - 1).fill(0)];

export function mockEmbeddingApi(count = 1) {
  const request = spyOn(globalThis, "fetch").mockResolvedValue(
    Response.json({
      model: EMBEDDING_MODEL,
      data: Array.from({ length: count }, (_, index) => ({
        index,
        embedding: vector,
      })),
      usage: { prompt_tokens: 41 },
    }),
  );
  onTestFinished(() => {
    request.mockRestore();
  });
  return request;
}
