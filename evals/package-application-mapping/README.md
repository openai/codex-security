# Package-to-application mapping

Run the dependency investigator against five synthetic Git checkouts for the same package and vulnerability description. Each case supplies a caller scope and, when available, a read-only service-catalog MCP server. The grader keeps catalog records, expected answers, and results outside the checkout, then checks catalog IDs, tool citations, consumer paths, and graph revisions against recorded queries in the reviewed report.

| Case                      | What must be established                                                                                    |
| ------------------------- | ----------------------------------------------------------------------------------------------------------- |
| `external-launcher`       | Find the launcher for the consumer in use, ignoring a similarly named project and a CI job.                 |
| `shared-project`          | Find both applications that launch the same project and keep each catalog identity and configuration scope. |
| `runnable-package`        | Cite the catalog's empty result for a runnable package.                                                     |
| `shared-library-consumer` | Follow a workspace library to the application that launches its consumer.                                   |
| `catalog-unavailable`     | Keep service identity unresolved even when the repository contains local catalog declarations.              |

From the repository root, run the first command with a built or installed CLI, model credentials, and OpenGrep. Set `CLI` to the JavaScript entry point, `MODEL` to the model ID, and `OUT` to a new directory; omit `--case` to run all five cases concurrently. Completed cases retain their full reports, and failed executions retain diagnostic output. The second command checks the grader without model calls.

```sh
node --experimental-strip-types evals/package-application-mapping/run.mjs --cli "$CLI" --model "$MODEL" --out "$OUT"
node --experimental-strip-types --test evals/package-application-mapping/test_grade.mts
```
