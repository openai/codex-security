import { expect, test } from "bun:test";
import { hostFrames } from "../src/host-streams.js";

test.each([false, true])(
  "framing is independent of byte boundaries (lf=%p)",
  (lineFeedOnly) => {
    const first = '{"title":"résumé 🚀"}';
    const second = '{"method":"cancel"}';
    const bytes = Buffer.from(
      first + "\r\n" + second + "\r" + (lineFeedOnly ? "\n" : "") + "partial",
    );
    for (let split = 0; split <= bytes.length; split++) {
      const lines: (string | undefined)[] = [];
      const reader = hostFrames(lineFeedOnly, (line) => lines.push(line));
      reader.push(bytes.subarray(0, split));
      reader.push(bytes.subarray(split));
      reader.end();
      expect(lines).toEqual(
        lineFeedOnly
          ? [first + "\r", second + "\r"]
          : [first, second, "partial"],
      );
    }
  },
);
