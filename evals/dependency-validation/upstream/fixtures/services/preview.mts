import { consume } from "../archive/importer.mts";
import { bucket, objects } from "../archive/resources.mts";

await consume((locator) =>
  objects.getObject({ Bucket: bucket, Key: locator.key }),
);
