/**
 * Production entry point. Restores the database from Cloud Storage (when RHR_GCS_BUCKET is set)
 * before the app opens it, then starts the server.
 */
import { restoreDatabase } from "./gcs.js";

const dbFile = process.env.RHR_DB_FILE ?? "./data/rhr.db";
try {
  await restoreDatabase(dbFile);
} catch (err) {
  // Refuse to start on a failed restore: starting empty and then backing up would overwrite the good copy.
  console.error(`[gcs] Could not restore the database; refusing to start: ${(err as Error).message}`);
  process.exit(1);
}
await import("./index.js");
