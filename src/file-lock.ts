import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";

/**
 * Exclusive cross-process lock on `lockPath`, held until `release()` or process death.
 *
 * Node has no file-locking API, and a "create a lock file, delete it if it looks stale" scheme can
 * never be both crash-safe and race-free. SQLite takes real operating-system locks (LockFileEx on
 * Windows, fcntl on Linux/macOS), which the kernel drops when the holder dies. The database stays
 * empty; only its lock is used. The file must never be deleted while anything may be using it.
 *
 * Returns null when another holder keeps the lock for longer than `waitMs`.
 */
export function acquireFileLock(lockPath: string, waitMs: number): (() => void) | null {
  mkdirSync(dirname(lockPath), { recursive: true, mode: 0o700 });
  const db = new DatabaseSync(lockPath);
  try {
    db.exec(`PRAGMA busy_timeout = ${Math.max(0, Math.floor(waitMs))}`);
    db.exec("BEGIN EXCLUSIVE");
  } catch (err) {
    db.close();
    const errcode = (err as { errcode?: unknown }).errcode;
    // SQLITE_BUSY, including its extended codes.
    if (typeof errcode === "number" && (errcode & 0xff) === 5) return null;
    throw err;
  }
  let released = false;
  return () => {
    if (released) return;
    released = true;
    db.close();
  };
}
