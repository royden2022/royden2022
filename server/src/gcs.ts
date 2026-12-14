import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";

/**
 * Minimal Google Cloud Storage client for backing up the SQLite file on Cloud Run,
 * whose filesystem is wiped when an instance stops. Authenticates with the service
 * account attached to the Cloud Run service (metadata server), so no key files are needed.
 *
 * Enabled when RHR_GCS_BUCKET is set. Run Cloud Run with --max-instances 1 so only one
 * instance ever writes the database.
 */
export const GCS_BUCKET = process.env.RHR_GCS_BUCKET ?? "";
const OBJECT = process.env.RHR_GCS_OBJECT ?? "rhr.db";
const STORAGE = process.env.RHR_GCS_API ?? "https://storage.googleapis.com";
const METADATA = process.env.RHR_GCE_METADATA ?? "http://metadata.google.internal";

let cached: { token: string; expires: number } | undefined;
async function accessToken() {
  if (cached && cached.expires > Date.now() + 60_000) return cached.token;
  const res = await fetch(`${METADATA}/computeMetadata/v1/instance/service-accounts/default/token`, { headers: { "Metadata-Flavor": "Google" } });
  if (!res.ok) throw new Error(`metadata token: HTTP ${res.status}`);
  const body = (await res.json()) as { access_token: string; expires_in: number };
  cached = { token: body.access_token, expires: Date.now() + body.expires_in * 1000 };
  return cached.token;
}

/** Download the database from the bucket if a copy exists. Returns true when restored. */
export async function restoreDatabase(dbFile: string) {
  if (!GCS_BUCKET) return false;
  const res = await fetch(`${STORAGE}/storage/v1/b/${encodeURIComponent(GCS_BUCKET)}/o/${encodeURIComponent(OBJECT)}?alt=media`, {
    headers: { Authorization: `Bearer ${await accessToken()}` },
  });
  if (res.status === 404) {
    console.log(`[gcs] No backup at gs://${GCS_BUCKET}/${OBJECT} yet; starting with a new database.`);
    return false;
  }
  if (!res.ok) throw new Error(`[gcs] restore failed: HTTP ${res.status} ${await res.text()}`);
  await mkdir(path.dirname(path.resolve(dbFile)), { recursive: true });
  await writeFile(dbFile, Buffer.from(await res.arrayBuffer()));
  console.log(`[gcs] Restored database from gs://${GCS_BUCKET}/${OBJECT}.`);
  return true;
}

/** Upload a consistent snapshot file (made with better-sqlite3's db.backup()). */
export async function uploadSnapshot(file: string) {
  const res = await fetch(`${STORAGE}/upload/storage/v1/b/${encodeURIComponent(GCS_BUCKET)}/o?uploadType=media&name=${encodeURIComponent(OBJECT)}`, {
    method: "POST",
    headers: { Authorization: `Bearer ${await accessToken()}`, "Content-Type": "application/octet-stream" },
    body: await readFile(file),
  });
  if (!res.ok) throw new Error(`[gcs] backup failed: HTTP ${res.status} ${await res.text()}`);
}
