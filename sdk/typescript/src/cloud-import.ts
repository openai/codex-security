import Ajv2020 from "ajv/dist/2020.js";
import cloudSchema from "../schemas/cloud-import-v1.schema.json" with { type: "json" };
import { cloudImportUrl } from "./cloud-endpoint.js";
import { cloudRepositoryIdentity } from "./cloud-scan-eligibility.js";
import { CodexSecurityError, errorMessage } from "./errors.js";
import type {
  CloudPublicationDependencies,
  readCloudCredentials,
} from "./cloud-publish.js";
import type {
  CreateImportedScan,
  ImportDestination,
  ImportDestinations,
  ImportedScanReceipt,
  ImportArtifactDeclaration,
} from "./cloud-import-models.js";

const ajv = new Ajv2020({ strict: false, validateFormats: false });
const validateDestinations = ajv.compile<ImportDestinations>({
  ...cloudSchema,
  $ref: "#/$defs/ImportDestinations",
});
const validateReceipt = ajv.compile<ImportedScanReceipt>({
  ...cloudSchema,
  $ref: "#/$defs/ImportedScanReceipt",
});
export type ImportContent = Omit<
  CreateImportedScan,
  "environment_id" | "repository_id" | "connector_id"
>;
const validateImportContent = ajv.compile<ImportContent>({
  $defs: cloudSchema.$defs,
  ...cloudSchema.$defs.CreateImportedScan,
  required: cloudSchema.$defs.CreateImportedScan.required.filter(
    (field) =>
      !["environment_id", "repository_id", "connector_id"].includes(field),
  ),
});
const validateCreate = ajv.compile<CreateImportedScan>({
  ...cloudSchema,
  $ref: "#/$defs/CreateImportedScan",
});

export function checkImportContent(content: ImportContent) {
  if (!validateImportContent(content))
    throw new CodexSecurityError(
      `The scan does not satisfy the Cloud import contract: ${ajv.errorsText(validateImportContent.errors)}.`,
    );
  const totalBytes = content.artifacts.reduce(
    (total, artifact) => total + artifact.size_bytes,
    0,
  );
  const maxTotalBytes = 128 * 1024 * 1024;
  if (totalBytes > maxTotalBytes)
    throw new CodexSecurityError(
      `Cloud publication artifacts total ${totalBytes} bytes; the import limit is ${maxTotalBytes} bytes (128 MiB).`,
    );
}

/** Shared by discovery and all publications made from the same CLI selection. */
export interface CloudImportSession {
  base?: string;
  accountId?: string;
}

export class CloudImportClient {
  private readonly base: string;
  private readonly session: CloudImportSession;
  private readonly environment: NodeJS.ProcessEnv;

  constructor(
    private readonly dependencies: CloudPublicationDependencies,
    private readonly login: typeof readCloudCredentials,
  ) {
    this.environment = dependencies.environment ?? process.env;
    this.session = dependencies.session ?? {};
    this.base = cloudImportUrl(this.environment);
    this.session.base ??= this.base;
    if (this.session.base !== this.base)
      throw new CodexSecurityError(
        "Cloud deployment changed. Select the publication destination again.",
      );
  }

  private recordAttempt(request: CreateImportedScan) {
    const attempted = this.dependencies.attemptedPayloads;
    if (attempted) {
      // A copy with a reformatted manifest still denotes the same source scan.
      const key = JSON.stringify([
        request.environment_id,
        request.repository_id,
        request.connector_id,
        request.source_scan_id,
      ]);
      if (attempted.has(key))
        throw new CodexSecurityError(
          `Skipped a duplicate upload for scan ${request.source_scan_id}. Check the earlier attempt in this batch before retrying.`,
        );
      attempted.add(key);
    }
  }

  private async request(
    path: string,
    method: "GET" | "POST" | "PUT",
    data?: CreateImportedScan | Uint8Array<ArrayBuffer>,
  ): Promise<unknown> {
    const { signal: caller, fetch = globalThis.fetch } = this.dependencies;
    caller?.throwIfAborted();
    const credentials = await this.login(this.environment, caller);
    caller?.throwIfAborted();
    this.session.accountId ??= credentials.account_id;
    if (this.session.accountId !== credentials.account_id)
      throw new CodexSecurityError(
        "Cloud account changed. Select the publication destination again.",
      );

    // Artifact ingress and finalization each allow 120 seconds plus response processing.
    const timeout = AbortSignal.timeout(
      method === "PUT" || path.endsWith("/finalize") ? 150_000 : 30_000,
    );
    const signal = caller ? AbortSignal.any([caller, timeout]) : timeout;
    const discovery = method === "GET";
    const operation = discovery
      ? "Cloud destination discovery"
      : "Cloud publication";
    let failure = discovery
      ? "Cloud destination discovery failed."
      : "Cloud publication was not confirmed.";
    let recovery = discovery
      ? "Retry destination discovery."
      : "Repeat the same publication to resume its immutable upload session.";
    let body: BodyInit | undefined;
    if (data === undefined || data instanceof Uint8Array) body = data;
    else {
      body = JSON.stringify(data);
      this.recordAttempt(data);
    }
    let response: Response | undefined;
    let payload: unknown;
    try {
      response = await fetch(this.base + path, {
        method,
        headers: {
          Authorization: `Bearer ${credentials.access_token}`,
          "ChatGPT-Account-ID": credentials.account_id,
          "Content-Type":
            method === "PUT" ? "application/octet-stream" : "application/json",
          Accept: "application/json",
        },
        ...(body === undefined ? {} : { body }),
        redirect: "error",
        signal,
      });
      if (!response.ok) {
        failure = `${operation} failed (HTTP ${response.status}).`;
        if (response.status === 401) recovery = "Sign in with ChatGPT again.";
        else if (response.status === 403)
          recovery =
            "The signed-in account is not authorized for this environment and repository.";
        else if (response.status === 404 || response.status === 410)
          recovery =
            discovery || path === ""
              ? "This deployment does not support native scan imports; no legacy publication was attempted."
              : "The upload session is unavailable or expired. Check its status before publishing again.";
        else if (path === "" && response.status < 500)
          recovery = "Resolve this rejection before retrying publication.";
      }
      payload = response.ok ? await response.json() : await response.text();
    } catch (cause) {
      if (!response || response.status < 400 || response.status >= 500)
        caller?.throwIfAborted();
      throw new CodexSecurityError(
        `${failure} ${errorMessage(cause)} ${recovery}`,
        { cause },
      );
    }
    if (!response.ok) {
      throw new CodexSecurityError(
        `${failure} ${payload}${payload ? " " : ""}${recovery}`,
      );
    }
    return payload;
  }

  async destinations(): Promise<ImportDestination[]> {
    const payload = await this.request("/destinations", "GET");
    if (!validateDestinations(payload) || payload.protocol_version !== 1)
      throw new CodexSecurityError(
        "Cloud returned an incompatible destination discovery response.",
      );
    return payload.destinations;
  }

  async publish(
    content: ImportContent,
    destination: ImportDestination,
    bytes: ReadonlyMap<ImportArtifactDeclaration["name"], Buffer>,
  ): Promise<ImportedScanReceipt> {
    const request: CreateImportedScan = {
      ...content,
      environment_id: destination.environment_id,
      repository_id: destination.repository_id,
      connector_id: destination.connector_id,
    };
    if (!validateCreate(request))
      throw new CodexSecurityError(
        `The scan does not satisfy the Cloud import contract: ${ajv.errorsText(validateCreate.errors)}.`,
      );

    const { artifacts } = request;
    let importedScanId: string | undefined;
    const receipt = (payload: unknown): ImportedScanReceipt => {
      if (
        !validateReceipt(payload) ||
        payload.protocol_version !== 1 ||
        payload.source !== "cli" ||
        !payload.imported_scan_id.trim() ||
        payload.source_scan_id !== request.source_scan_id ||
        payload.environment_id !== request.environment_id ||
        payload.repository_id !== request.repository_id ||
        payload.connector_id !== request.connector_id ||
        payload.base_commit !== request.base_commit ||
        payload.snapshot_digest !== request.snapshot_digest ||
        payload.target_kind !== request.target_kind ||
        Date.parse(payload.scan_started_at) !==
          Date.parse(request.scan_started_at) ||
        Date.parse(payload.scan_completed_at) !==
          Date.parse(request.scan_completed_at) ||
        cloudRepositoryIdentity(payload.repository_remote) !==
          cloudRepositoryIdentity(request.repository_remote) ||
        (importedScanId !== undefined &&
          payload.imported_scan_id !== importedScanId) ||
        payload.artifacts.length !== artifacts.length ||
        !artifacts.every((expected) =>
          payload.artifacts.some(
            (actual) =>
              actual.name === expected.name &&
              actual.sha256 === expected.sha256 &&
              actual.size_bytes === expected.size_bytes,
          ),
        ) ||
        (payload.upload_status === "accepted" &&
          (!payload.finalized_at ||
            payload.failure_code !== null ||
            payload.artifacts.some((item) => !item.uploaded)))
      )
        throw new CodexSecurityError(
          "Cloud returned an incompatible scan import receipt. Repeat the same publication to check its status.",
        );
      if (payload.upload_status === "expired")
        throw new CodexSecurityError(
          "The abandoned Cloud upload session has expired.",
        );
      importedScanId = payload.imported_scan_id;
      return payload;
    };
    let publication = receipt(await this.request("", "POST", request));
    const path = "/" + encodeURIComponent(publication.imported_scan_id);
    for (const artifact of artifacts) {
      if (publication.upload_status === "accepted") return publication;
      if (publication.upload_status === "finalizing") {
        if (publication.failure_code !== "artifact_retention_failed") break;
      } else if (
        publication.artifacts.some(
          (item) => item.name === artifact.name && item.uploaded,
        )
      ) {
        continue;
      }
      publication = receipt(
        await this.request(
          `${path}/artifacts/${artifact.name}`,
          "PUT",
          new Uint8Array(bytes.get(artifact.name)!),
        ),
      );
    }
    if (publication.upload_status !== "accepted")
      publication = receipt(await this.request(path + "/finalize", "POST"));
    if (publication.upload_status !== "accepted")
      throw new CodexSecurityError(
        "Cloud did not confirm artifact retention. Repeat the same publication to resume finalization.",
      );
    return publication;
  }
}
