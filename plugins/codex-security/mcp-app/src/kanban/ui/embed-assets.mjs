import { fileURLToPath } from "node:url";
import sources from "./asset-list.json" with { type: "json" };

// Text imports preserve the published bytes and let esbuild include each
// package in the same dependency and license inventory as the server.
export const embedKanbanAssets = {
  name: "embed-kanban-assets",
  setup(build) {
    build.onLoad({ filter: /kanban[\\/]ui[\\/]assets\.ts$/ }, () => {
      const imports = Object.values(sources).map(
        (path, i) =>
          `import a${i} from ${JSON.stringify("./" + path)} with { type: "text" };`,
      );
      const entries = Object.keys(sources).map(
        (route, i) => `[${JSON.stringify(route)}, a${i}]`,
      );
      return {
        loader: "js",
        resolveDir: fileURLToPath(new URL("../../../", import.meta.url)),
        contents: `${imports.join("\n")}
          const assets = new Map([${entries.join(",")}]);
          export const asset = name => assets.get(name);`,
      };
    });
  },
};
