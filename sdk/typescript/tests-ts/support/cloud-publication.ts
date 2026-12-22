import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";

export const csvHeader =
  "occurrence_id,finding_id,title,summary,severity,confidence,status,close_reason,note,remediation,path,start_line,end_line";
export const csvRow =
  'occ_e79cb19591e696572a1c22be,csf_852f90d6e1177502ff113d4a,"Unsafe archive extraction, including nested entries",' +
  "An attacker-controlled path reaches a filesystem write.,high,high,open,,,Normalize and validate destinations.,src/extract.py,41,44";

export const login = {
  auth_mode: "chatgpt",
  tokens: {
    access_token: "synthetic-access-token",
    account_id: "synthetic-account",
    refresh_token: "synthetic-refresh-token",
    id_token: "synthetic-id-token",
  },
};

export async function writeCloudLogin(home: string) {
  await mkdir(home, { mode: 0o700 });
  await writeFile(join(home, "auth.json"), JSON.stringify(login), {
    mode: 0o600,
  });
  await writeFile(
    join(home, "config.toml"),
    'cli_auth_credentials_store = "file"\n',
  );
}
