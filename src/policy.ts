import { randomBytes, randomUUID } from "node:crypto";
import {
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  realpathSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { assertValidRelayUrl, derivePublicKeyHex } from "./crypto";
import { acquireFileLock } from "./file-lock";
import {
  ALL_NWC_METHODS,
  BUDGET_PERIOD_SECONDS,
  HEX_64_RE,
  isValidNanoAddress,
  normalizeNanoAddress,
  rawToXno,
  UINT_RE,
  type BudgetPeriod,
  type ConnectionPolicy,
  type ConnectionSpendEntry,
  type FoldedPayment,
  type NwcErrorCode,
  type NwcMethod,
  type PublicConnectionInfo,
  type SerializedNwcState,
  type SignedStateBlock,
  type SpentBucketEntry,
} from "./types";

const VALID_METHODS = new Set<string>(ALL_NWC_METHODS);
const VALID_PERIODS = new Set<string>(Object.keys(BUDGET_PERIOD_SECONDS));
const MAX_SEEN_IDS = 1000;
const MAX_SPENDS_PER_CONN = 500;
const MAX_FOLDED_IDEMPOTENCY = 1000;
const MAX_FOLDED_HASHES = 2000;
const MAX_PENDING_SPENDS = 100;
/** Rejected payments that a total budget keeps until they are released. */
const MAX_REJECTED_IN_TOTAL = 500;
const FOLDED_ID = "folded_";
const DEFAULT_MAX_CLOCK_SKEW_SEC = 120;
const LOCK_WAIT_MS = 10_000;
const RENAME_RETRY_MS = 2_000;
const WAIT_BUF = new Int32Array(new SharedArrayBuffer(4));

function sleepSyncMs(ms: number): void {
  Atomics.wait(WAIT_BUF, 0, 0, ms);
}

/** On Windows a virus scanner or backup tool can briefly hold the target open. */
function renameWithRetry(from: string, to: string): void {
  const deadline = Date.now() + RENAME_RETRY_MS;
  for (;;) {
    try {
      renameSync(from, to);
      return;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      const transient = code === "EPERM" || code === "EACCES" || code === "EBUSY";
      if (!transient || Date.now() >= deadline) throw err;
      sleepSyncMs(10);
    }
  }
}

function getBucketSizeSeconds(period: BudgetPeriod): number | null {
  if (period === "total") return null;
  if (period === "hour") return 60;
  return 3600;
}

export class NwcPolicyError extends Error {
  public readonly code: NwcErrorCode;
  constructor(code: NwcErrorCode, message: string) {
    super(message);
    this.code = code;
  }
}

/**
 * The same amount to the same recipient at the same chain position is the same block, so it can be
 * only one payment. `owner` is set while the payment that has it is not known to be made: its block can
 * then be handed over, see `recordPendingBlock`.
 */
export class BlockTakenError extends NwcPolicyError {
  constructor(
    public readonly hash: string,
    public readonly owner?: { connectionId: string; entry: ConnectionSpendEntry }
  ) {
    super(
      "TRY_AGAIN",
      "Nothing was sent for this request: its block would be the same as that of an earlier payment. Try again shortly"
    );
  }
}

export class NwcPolicyStore {
  private readonly stateFile?: string;
  private readonly nowSeconds: () => number;
  private readonly connections = new Map<string, ConnectionPolicy>();
  private readonly byWalletPub = new Map<string, string>();
  private readonly locks = new Map<string, Promise<unknown>>();
  private lastLoadedSig = "";
  private inTransaction = false;
  private daemonClaimed = false;
  private releaseDaemonLock: (() => void) | null = null;
  /** Key pairs already checked, so re-reading the file does not redo one X25519 operation per pairing. */
  private readonly verifiedKeyPairs = new Set<string>();

  private static fileSig(filePath: string): string {
    const st = statSync(filePath);
    return `${st.mtimeMs}:${st.size}:${st.ino}`;
  }

  constructor(options: { stateFile?: string; nowSeconds?: () => number } = {}) {
    this.stateFile = options.stateFile === undefined ? undefined : resolve(options.stateFile);
    this.nowSeconds = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
    if (this.stateFile && existsSync(this.stateFile)) {
      this.withFileLock(() => this.reload());
    }
  }

  private parseStateFile(): { connections: ConnectionPolicy[]; sig: string } | null {
    if (!this.stateFile || !existsSync(this.stateFile)) return null;
    const sig = NwcPolicyStore.fileSig(this.stateFile);
    const raw = readFileSync(this.stateFile, "utf8");
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("Invalid NWC policy state file");
    }
    const data = parsed as Partial<SerializedNwcState>;
    if (data.version !== 1 || !Array.isArray(data.connections)) {
      throw new Error("Unsupported or corrupted NWC policy state file");
    }

    const seenConnIds = new Set<string>();
    const seenWalletPubs = new Set<string>();
    const out: ConnectionPolicy[] = [];

    for (const conn of data.connections) {
      if (
        !conn ||
        typeof conn !== "object" ||
        Array.isArray(conn) ||
        typeof conn.connectionId !== "string" ||
        !/^nwc_[0-9a-f]{16}$/.test(conn.connectionId) ||
        typeof conn.walletPubHex !== "string" ||
        !HEX_64_RE.test(conn.walletPubHex) ||
        typeof conn.walletPrivHex !== "string" ||
        !HEX_64_RE.test(conn.walletPrivHex) ||
        typeof conn.clientPubHex !== "string" ||
        !HEX_64_RE.test(conn.clientPubHex) ||
        typeof conn.relayUrl !== "string" ||
        !Array.isArray(conn.methods) ||
        !conn.methods.every((m) => typeof m === "string" && VALID_METHODS.has(m)) ||
        typeof conn.maxPerTxRaw !== "string" ||
        !UINT_RE.test(conn.maxPerTxRaw) ||
        typeof conn.budgetRaw !== "string" ||
        !UINT_RE.test(conn.budgetRaw) ||
        typeof conn.budgetPeriod !== "string" ||
        !VALID_PERIODS.has(conn.budgetPeriod) ||
        typeof conn.revoked !== "boolean" ||
        typeof conn.createdAt !== "number" ||
        !Number.isFinite(conn.createdAt) ||
        !Array.isArray(conn.spends) ||
        !Array.isArray(conn.seenIds)
      ) {
        throw new Error("Invalid connection record in NWC state file");
      }
      if (conn.name !== undefined && typeof conn.name !== "string") {
        throw new Error("Invalid connection name in NWC state file");
      }
      assertValidRelayUrl(conn.relayUrl);
      if (
        conn.expiresAt !== undefined &&
        (typeof conn.expiresAt !== "number" || !Number.isFinite(conn.expiresAt))
      ) {
        throw new Error("Invalid expiresAt in NWC state file");
      }
      if (conn.allowedRecipients !== undefined) {
        if (
          !Array.isArray(conn.allowedRecipients) ||
          !conn.allowedRecipients.every((a) => typeof a === "string" && isValidNanoAddress(a))
        ) {
          throw new Error("Invalid allowedRecipients in NWC state file");
        }
      }
      if (
        conn.spentTotalRaw !== undefined &&
        (typeof conn.spentTotalRaw !== "string" || !UINT_RE.test(conn.spentTotalRaw))
      ) {
        throw new Error("Invalid spentTotalRaw in NWC state file");
      }
      if (conn.spentBuckets !== undefined) {
        if (!Array.isArray(conn.spentBuckets)) {
          throw new Error("Invalid spentBuckets in NWC state file");
        }
        for (const b of conn.spentBuckets) {
          if (
            !b ||
            typeof b !== "object" ||
            typeof b.bucketStart !== "number" ||
            !Number.isFinite(b.bucketStart) ||
            typeof b.amountRaw !== "string" ||
            !UINT_RE.test(b.amountRaw)
          ) {
            throw new Error("Invalid spentBuckets entry in NWC state file");
          }
        }
      }
      if (conn.foldedIdempotency !== undefined) {
        if (
          !conn.foldedIdempotency ||
          typeof conn.foldedIdempotency !== "object" ||
          Array.isArray(conn.foldedIdempotency)
        ) {
          throw new Error("Invalid foldedIdempotency in NWC state file");
        }
        for (const [k, v] of Object.entries(conn.foldedIdempotency)) {
          if (
            k === "__proto__" ||
            k === "constructor" ||
            k === "prototype" ||
            !v ||
            typeof v !== "object" ||
            typeof v.to !== "string" ||
            !isValidNanoAddress(v.to) ||
            typeof v.amountRaw !== "string" ||
            !UINT_RE.test(v.amountRaw) ||
            typeof v.hash !== "string" ||
            !HEX_64_RE.test(v.hash) ||
            (v.rejected !== undefined && typeof v.rejected !== "boolean")
          ) {
            throw new Error("Invalid foldedIdempotency entry in NWC state file");
          }
        }
      }

      if (
        conn.foldedHashes !== undefined &&
        (!Array.isArray(conn.foldedHashes) ||
          !conn.foldedHashes.every((h) => typeof h === "string" && HEX_64_RE.test(h)))
      ) {
        throw new Error("Invalid foldedHashes in NWC state file");
      }

      const walletPub = conn.walletPubHex.toLowerCase();
      const walletPriv = conn.walletPrivHex.toLowerCase();
      const clientPub = conn.clientPubHex.toLowerCase();
      const pairKey = `${walletPriv}:${walletPub}`;
      if (!this.verifiedKeyPairs.has(pairKey)) {
        if (derivePublicKeyHex(walletPriv) !== walletPub) {
          throw new Error(`walletPrivHex does not match walletPubHex for ${conn.connectionId}`);
        }
        this.verifiedKeyPairs.add(pairKey);
      }
      if (walletPub === clientPub) {
        throw new Error(`walletPubHex and clientPubHex must differ for ${conn.connectionId}`);
      }

      const seenSpendIds = new Set<string>();
      const normalizedSpends: ConnectionSpendEntry[] = [];
      for (const s of conn.spends) {
        if (
          !s ||
          typeof s !== "object" ||
          typeof s.id !== "string" ||
          typeof s.ts !== "number" ||
          !Number.isFinite(s.ts) ||
          typeof s.to !== "string" ||
          !isValidNanoAddress(s.to) ||
          typeof s.amountRaw !== "string" ||
          !UINT_RE.test(s.amountRaw) ||
          (s.status !== "pending" && s.status !== "committed" && s.status !== "rejected")
        ) {
          throw new Error("Invalid spend entry in NWC state file");
        }
        if (seenSpendIds.has(s.id)) {
          throw new Error(`Duplicate spend id in NWC state file: ${s.id}`);
        }
        seenSpendIds.add(s.id);
        if (s.hash !== undefined && (typeof s.hash !== "string" || !HEX_64_RE.test(s.hash))) {
          throw new Error("Invalid spend hash in NWC state file");
        }
        if (s.previous !== undefined && (typeof s.previous !== "string" || !HEX_64_RE.test(s.previous))) {
          throw new Error("Invalid spend previous hash in NWC state file");
        }
        if (s.block !== undefined && (!s.block || typeof s.block !== "object" || Array.isArray(s.block))) {
          throw new Error("Invalid spend block in NWC state file");
        }
        if (s.idempotencyKey !== undefined && typeof s.idempotencyKey !== "string") {
          throw new Error("Invalid idempotencyKey in NWC state file");
        }
        normalizedSpends.push({ ...s, to: normalizeNanoAddress(s.to) });
      }
      for (const r of conn.seenIds) {
        if (
          !r ||
          typeof r !== "object" ||
          typeof r.id !== "string" ||
          typeof r.ts !== "number" ||
          !Number.isFinite(r.ts)
        ) {
          throw new Error("Invalid seenIds entry in NWC state file");
        }
      }

      if (seenConnIds.has(conn.connectionId)) {
        throw new Error(`Duplicate connectionId in NWC state file: ${conn.connectionId}`);
      }
      if (seenWalletPubs.has(walletPub)) {
        throw new Error(`Duplicate walletPubHex in NWC state file: ${walletPub}`);
      }
      seenConnIds.add(conn.connectionId);
      seenWalletPubs.add(walletPub);

      out.push({
        ...conn,
        walletPubHex: walletPub,
        walletPrivHex: walletPriv,
        clientPubHex: clientPub,
        allowedRecipients: conn.allowedRecipients?.map(normalizeNanoAddress),
        spends: normalizedSpends,
        spentBuckets: conn.spentBuckets ? conn.spentBuckets.map((b) => ({ ...b })) : [],
        spentTotalRaw: conn.spentTotalRaw ?? "0",
      });
    }

    return { connections: out, sig };
  }

  /** Path that is the same for every process, whatever relative path or symlink it was given. */
  private canonicalStateFile(): string {
    const file = this.stateFile!;
    if (existsSync(file)) return realpathSync(file);
    mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
    return join(realpathSync(dirname(file)), basename(file));
  }

  private withFileLock<T>(fn: () => T): T {
    const release = acquireFileLock(`${this.canonicalStateFile()}.lock`, LOCK_WAIT_MS);
    if (!release) throw new Error("Timed out waiting for the NWC state file lock");
    try {
      return fn();
    } finally {
      release();
    }
  }

  /**
   * Replaces memory with what is on disk. Existing connection objects are updated in place because
   * callers hold references to them. The file is the only source of truth: merging old memory into
   * it would bring back released reservations and undo revocations.
   */
  private reload(stickyRevocations = true): string[] {
    const disk = this.parseStateFile();
    if (!disk) return [];
    const added: string[] = [];
    const onDisk = new Set<string>();
    for (const diskConn of disk.connections) {
      onDisk.add(diskConn.connectionId);
      const existing = this.connections.get(diskConn.connectionId);
      if (!existing) {
        this.connections.set(diskConn.connectionId, diskConn);
        this.byWalletPub.set(diskConn.walletPubHex, diskConn.connectionId);
        added.push(diskConn.connectionId);
        continue;
      }
      const revoked = diskConn.revoked || (stickyRevocations && existing.revoked);
      for (const key of Object.keys(existing)) {
        if (!(key in diskConn)) delete (existing as unknown as Record<string, unknown>)[key];
      }
      Object.assign(existing, diskConn, { revoked });
    }
    for (const [id, conn] of this.connections) {
      if (onDisk.has(id)) continue;
      // Removed from the file by hand: anything still holding the object must see it as unusable.
      conn.revoked = true;
      this.connections.delete(id);
      this.byWalletPub.delete(conn.walletPubHex);
    }
    this.lastLoadedSig = disk.sig;
    return added;
  }

  /**
   * Runs `fn` as one read-modify-write of the state file while holding the cross-process lock, so
   * no other process's change can be lost. `fn` must be synchronous and must validate before it
   * mutates. If the write fails, memory goes back to what is on disk.
   */
  private transact<T>(fn: () => T): T {
    if (!this.stateFile || this.inTransaction) return fn();
    return this.withFileLock(() => {
      this.reload();
      this.inTransaction = true;
      try {
        const result = fn();
        try {
          this.writeStateFile();
        } catch (err) {
          if (existsSync(this.stateFile!)) {
            this.reload(false);
          } else {
            this.connections.clear();
            this.byWalletPub.clear();
          }
          throw err;
        }
        return result;
      } finally {
        this.inTransaction = false;
      }
    });
  }

  private writeStateFile(): void {
    const target = this.canonicalStateFile();
    const payload: SerializedNwcState = {
      version: 1,
      connections: Array.from(this.connections.values()),
    };
    const tmp = `${target}.tmp-${randomBytes(8).toString("hex")}`;
    let fd: number | undefined;
    try {
      fd = openSync(tmp, "wx", 0o600);
      writeFileSync(fd, JSON.stringify(payload, null, 2), { encoding: "utf8" });
      fsyncSync(fd);
      closeSync(fd);
      fd = undefined;
      renameWithRetry(tmp, target);
      this.lastLoadedSig = NwcPolicyStore.fileSig(target);
    } catch (err) {
      if (fd !== undefined) {
        try {
          closeSync(fd);
        } catch {
          // Ignore close failure
        }
      }
      try {
        unlinkSync(tmp);
      } catch {
        // Ignore cleanup failure
      }
      throw err;
    }
  }

  /**
   * Picks up changes other processes made (`nano-nwc revoke`, `nano-nwc pair`).
   * Returns the ids of connections that were not known before.
   */
  public syncFromDisk(): string[] {
    if (!this.stateFile || this.inTransaction || !existsSync(this.stateFile)) return [];
    try {
      if (NwcPolicyStore.fileSig(this.stateFile) === this.lastLoadedSig) return [];
    } catch {
      // Being replaced right now: wait for the lock and read it.
    }
    return this.withFileLock(() => this.reload());
  }

  /** Rewrites the state file. Every mutating method already persists its own change. */
  public save(): void {
    this.transact(() => undefined);
  }

  /**
   * Claims this state file for one wallet daemon until `releaseDaemon()` or process death.
   * Two daemons would each answer every request, and so pay twice.
   */
  public claimDaemon(): void {
    if (this.daemonClaimed) {
      throw new Error("Another wallet host is already running on this policy store");
    }
    if (!this.stateFile) {
      this.daemonClaimed = true;
      return;
    }
    const file = this.canonicalStateFile();
    const release = acquireFileLock(`${file}.daemon.lock`, 0);
    if (!release) {
      throw new Error(`Another wallet daemon is already running on state file ${file}`);
    }
    this.releaseDaemonLock = release;
    this.daemonClaimed = true;
  }

  public releaseDaemon(): void {
    this.releaseDaemonLock?.();
    this.releaseDaemonLock = null;
    this.daemonClaimed = false;
  }

  public withConnectionLock<T>(connectionId: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.locks.get(connectionId) ?? Promise.resolve();
    const next = prev.then(fn, fn);
    const chain = next.catch(() => {});
    this.locks.set(connectionId, chain);
    return next.finally(() => {
      if (this.locks.get(connectionId) === chain) {
        this.locks.delete(connectionId);
      }
    });
  }

  public addConnection(input: {
    name?: string;
    walletPubHex: string;
    walletPrivHex: string;
    clientPubHex: string;
    relayUrl: string;
    methods: NwcMethod[];
    maxPerTxRaw: bigint;
    budgetRaw: bigint;
    budgetPeriod: BudgetPeriod;
    allowedRecipients?: string[];
    expiresAt?: number;
  }): ConnectionPolicy {
    if (input.maxPerTxRaw < 0n || input.budgetRaw < 0n) {
      throw new Error("Budget and maxPerTxRaw must be non-negative");
    }
    if (!VALID_PERIODS.has(input.budgetPeriod)) {
      throw new Error(`Invalid budgetPeriod: ${input.budgetPeriod}`);
    }
    if (!Array.isArray(input.methods) || input.methods.length === 0) {
      throw new Error("At least one allowed NWC method is required");
    }
    for (const m of input.methods) {
      if (!VALID_METHODS.has(m)) throw new Error(`Invalid NWC method: ${m}`);
    }
    if (input.expiresAt !== undefined && !Number.isFinite(input.expiresAt)) {
      throw new Error("expiresAt must be a finite unix timestamp");
    }
    const relayUrl = assertValidRelayUrl(input.relayUrl);
    const walletPubHex = input.walletPubHex.toLowerCase();
    const walletPrivHex = input.walletPrivHex.toLowerCase();
    const clientPubHex = input.clientPubHex.toLowerCase();
    if (!HEX_64_RE.test(walletPubHex) || !HEX_64_RE.test(walletPrivHex) || !HEX_64_RE.test(clientPubHex)) {
      throw new Error("Connection X25519 keys must be 64-character hex strings");
    }
    if (derivePublicKeyHex(walletPrivHex) !== walletPubHex) {
      throw new Error("walletPrivHex does not match walletPubHex");
    }
    if (walletPubHex === clientPubHex) {
      throw new Error("walletPubHex and clientPubHex must differ");
    }
    if (input.allowedRecipients !== undefined && input.allowedRecipients.length === 0) {
      throw new Error("allowedRecipients cannot be empty; omit it to allow any recipient");
    }
    const allowedRecipients = input.allowedRecipients?.map((addr) => {
      if (!isValidNanoAddress(addr)) throw new Error(`Invalid allowed recipient address: ${addr}`);
      return normalizeNanoAddress(addr);
    });
    const connectionId = `nwc_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
    const record: ConnectionPolicy = {
      connectionId,
      ...(input.name ? { name: input.name.trim().slice(0, 64) } : {}),
      walletPubHex,
      walletPrivHex,
      clientPubHex,
      relayUrl,
      methods: Array.from(new Set(input.methods)),
      maxPerTxRaw: input.maxPerTxRaw.toString(),
      budgetRaw: input.budgetRaw.toString(),
      budgetPeriod: input.budgetPeriod,
      ...(allowedRecipients && allowedRecipients.length > 0 ? { allowedRecipients } : {}),
      revoked: false,
      createdAt: this.nowSeconds(),
      ...(input.expiresAt !== undefined ? { expiresAt: input.expiresAt } : {}),
      spends: [],
      spentBuckets: [],
      spentTotalRaw: "0",
      seenIds: [],
    };
    return this.transact(() => {
      if (this.byWalletPub.has(walletPubHex)) {
        throw new Error("Connection walletPubHex already exists");
      }
      this.connections.set(connectionId, record);
      this.byWalletPub.set(walletPubHex, connectionId);
      return record;
    });
  }

  public get(connectionId: string): ConnectionPolicy | undefined {
    return this.connections.get(connectionId);
  }

  public getByWalletPub(walletPubHex: string): ConnectionPolicy | undefined {
    const id = this.byWalletPub.get(walletPubHex.toLowerCase());
    return id ? this.connections.get(id) : undefined;
  }

  public listActive(): ConnectionPolicy[] {
    const now = this.nowSeconds();
    return Array.from(this.connections.values()).filter(
      (c) => !c.revoked && (c.expiresAt === undefined || now < c.expiresAt)
    );
  }

  public listPublic(): PublicConnectionInfo[] {
    return Array.from(this.connections.values()).map((c) => this.toPublicConnection(c));
  }

  public revoke(connectionId: string): ConnectionPolicy | undefined {
    return this.transact(() => {
      const conn = this.connections.get(connectionId);
      if (!conn) return undefined;
      conn.revoked = true;
      return conn;
    });
  }

  /**
   * What counts against the budget. A signed block counts like a payment from its `ts` on, whether
   * nodes confirmed it, rejected it, or never answered: whoever has it can publish it. A reservation
   * without a block counts until it is released.
   */
  public getSpentInWindowRaw(conn: ConnectionPolicy, now = this.nowSeconds()): bigint {
    const periodSec = BUDGET_PERIOD_SECONDS[conn.budgetPeriod];
    if (periodSec === null) {
      let sum = BigInt(conn.spentTotalRaw ?? "0");
      for (const s of conn.spends) {
        sum += BigInt(s.amountRaw);
      }
      return sum;
    }

    const cutoff = now - periodSec;
    const bucketSize = getBucketSizeSeconds(conn.budgetPeriod)!;
    let sum = 0n;
    for (const b of conn.spentBuckets ?? []) {
      if (b.bucketStart + bucketSize >= cutoff) {
        sum += BigInt(b.amountRaw);
      }
    }
    for (const s of conn.spends) {
      if (s.ts >= cutoff || (s.status === "pending" && s.hash === undefined)) {
        sum += BigInt(s.amountRaw);
      }
    }
    return sum;
  }

  public toPublicConnection(conn: ConnectionPolicy): PublicConnectionInfo {
    const spent = this.getSpentInWindowRaw(conn);
    const budget = BigInt(conn.budgetRaw);
    const remaining = budget > spent ? budget - spent : 0n;
    return {
      connectionId: conn.connectionId,
      ...(conn.name ? { name: conn.name } : {}),
      walletPubHex: conn.walletPubHex,
      clientPubHex: conn.clientPubHex,
      relayUrl: conn.relayUrl,
      methods: [...conn.methods],
      maxPerTxRaw: conn.maxPerTxRaw,
      maxPerTxXno: rawToXno(conn.maxPerTxRaw),
      budgetRaw: conn.budgetRaw,
      budgetXno: rawToXno(conn.budgetRaw),
      budgetPeriod: conn.budgetPeriod,
      spentInWindowRaw: spent.toString(),
      spentInWindowXno: rawToXno(spent),
      remainingInWindowRaw: remaining.toString(),
      remainingInWindowXno: rawToXno(remaining),
      ...(conn.allowedRecipients ? { allowedRecipients: [...conn.allowedRecipients] } : {}),
      revoked: conn.revoked,
      createdAt: conn.createdAt,
      ...(conn.expiresAt !== undefined ? { expiresAt: conn.expiresAt } : {}),
    };
  }

  public assertActiveAndAllowed(conn: ConnectionPolicy, method: NwcMethod): void {
    if (conn.revoked) {
      throw new NwcPolicyError("REVOKED", "Connection has been revoked");
    }
    if (conn.expiresAt !== undefined && this.nowSeconds() >= conn.expiresAt) {
      throw new NwcPolicyError("EXPIRED", "Connection has expired");
    }
    if (!conn.methods.includes(method)) {
      throw new NwcPolicyError(
        "POLICY_DENIED",
        `Method "${method}" is not permitted on this connection`
      );
    }
  }

  /** True for a request that was already started, in this process or before a restart. */
  public hasSeenRequest(connectionId: string, reqId: string): boolean {
    return this.connections.get(connectionId)?.seenIds.some((e) => e.id === reqId) ?? false;
  }

  public checkAndRecordRequestId(
    connectionId: string,
    reqId: string,
    ts: number,
    maxClockSkewSec = DEFAULT_MAX_CLOCK_SKEW_SEC
  ): void {
    this.transact(() => {
      const conn = this.connections.get(connectionId);
      if (!conn) throw new NwcPolicyError("UNAUTHORIZED", "Unknown connection");
      const now = this.nowSeconds();
      if (Math.abs(now - ts) > maxClockSkewSec) {
        throw new NwcPolicyError(
          "REPLAY_DETECTED",
          "Request timestamp outside allowed clock-skew window"
        );
      }
      // Never evict active-window entries; fail closed if capped within the skew window.
      const cutoff = now - Math.max(maxClockSkewSec * 2, 300);
      const activeSeen = conn.seenIds.filter((e) => e.ts >= cutoff);
      if (activeSeen.some((e) => e.id === reqId)) {
        throw new NwcPolicyError("REPLAY_DETECTED", "Duplicate request id rejected");
      }
      if (activeSeen.length >= MAX_SEEN_IDS) {
        throw new NwcPolicyError(
          "RATE_LIMITED",
          "Replay window capacity reached; retry shortly"
        );
      }
      activeSeen.push({ id: reqId, ts });
      conn.seenIds = activeSeen;
    });
  }

  public findByIdempotencyKey(
    connectionId: string,
    idempotencyKey: string
  ): ConnectionSpendEntry | undefined {
    const conn = this.connections.get(connectionId);
    if (!conn) return undefined;
    const inSpends = conn.spends.find((s) => s.idempotencyKey === idempotencyKey);
    if (inSpends) return inSpends;
    const folded = conn.foldedIdempotency?.[idempotencyKey];
    if (folded) {
      return {
        id: FOLDED_ID + idempotencyKey,
        ts: conn.createdAt,
        to: folded.to,
        amountRaw: folded.amountRaw,
        status: folded.rejected ? "rejected" : "committed",
        hash: folded.hash,
        idempotencyKey,
      };
    }
    return undefined;
  }

  /** The other payment that has this block, over all connections; one that was made comes first. */
  private findBlockOwner(
    hash: string,
    connectionId: string,
    entryId: string
  ): { connectionId: string; entry?: ConnectionSpendEntry; paid: boolean } | undefined {
    const target = hash.toUpperCase();
    let unresolved: { connectionId: string; entry: ConnectionSpendEntry; paid: boolean } | undefined;
    for (const conn of this.connections.values()) {
      const id = conn.connectionId;
      if (conn.foldedHashes?.includes(target)) return { connectionId: id, paid: true };
      const folded = Object.entries(conn.foldedIdempotency ?? {})
        .filter(([, f]) => f.hash.toUpperCase() === target)
        .map(([key]) => this.findByIdempotencyKey(id, key)!);
      for (const entry of [...conn.spends, ...folded]) {
        if (entry.hash?.toUpperCase() !== target) continue;
        if (id === connectionId && entry.id === entryId) continue;
        const owner = { connectionId: id, entry: { ...entry }, paid: entry.status === "committed" };
        if (owner.paid) return owner;
        unresolved ??= owner;
      }
    }
    return unresolved;
  }

  /** Whether this block is known to be another payment, so that this one was not made with it. */
  public isPaidByAnother(connectionId: string, entryId: string, hash: string): boolean {
    return this.findBlockOwner(hash, connectionId, entryId)?.paid === true;
  }

  public reserveSpend(
    connectionId: string,
    params: {
      to: string;
      amountRaw: bigint;
      idempotencyKey?: string;
      /** The signer records the block hash before broadcasting (see `NanoSigner.checkBlockStatus`). */
      hashBeforeBroadcast?: boolean;
    }
  ): string {
    return this.transact(() => {
      const conn = this.connections.get(connectionId);
      if (!conn) throw new NwcPolicyError("UNAUTHORIZED", "Unknown connection");
      this.assertActiveAndAllowed(conn, "pay");

      if (!isValidNanoAddress(params.to)) {
        throw new NwcPolicyError("INVALID_PARAMS", "Invalid recipient Nano address");
      }
      const dest = normalizeNanoAddress(params.to);
      if (params.amountRaw <= 0n) {
        throw new NwcPolicyError("INVALID_PARAMS", "Payment amount must be greater than zero");
      }
      const maxPerTx = BigInt(conn.maxPerTxRaw);
      if (params.amountRaw > maxPerTx) {
        throw new NwcPolicyError(
          "QUOTA_EXCEEDED",
          `Amount ${rawToXno(params.amountRaw)} XNO exceeds per-tx cap of ${rawToXno(maxPerTx)} XNO`
        );
      }
      // An empty list (only possible in a hand-edited file) allows nobody.
      if (conn.allowedRecipients && !conn.allowedRecipients.includes(dest)) {
        throw new NwcPolicyError(
          "RECIPIENT_NOT_ALLOWED",
          `Recipient ${dest} is not in connection allowlist`
        );
      }

      const pendingCount = conn.spends.filter((s) => s.status === "pending").length;
      if (pendingCount >= MAX_PENDING_SPENDS) {
        throw new NwcPolicyError(
          "RATE_LIMITED",
          "Too many pending/ambiguous spends awaiting reconciliation"
        );
      }

      if (
        conn.budgetPeriod === "total" &&
        conn.spends.filter((s) => s.status === "rejected").length >= MAX_REJECTED_IN_TOTAL
      ) {
        throw new NwcPolicyError(
          "RATE_LIMITED",
          "Too many rejected payments; the wallet's owner has to release them first"
        );
      }

      const now = this.nowSeconds();
      const spent = this.getSpentInWindowRaw(conn, now);
      const budget = BigInt(conn.budgetRaw);
      if (spent + params.amountRaw > budget) {
        throw new NwcPolicyError(
          "QUOTA_EXCEEDED",
          `Payment exceeds remaining ${conn.budgetPeriod} budget (${rawToXno(budget > spent ? budget - spent : 0n)} XNO left)`
        );
      }

      const reservationId = `res_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
      const entry: ConnectionSpendEntry = {
        id: reservationId,
        ts: now,
        to: dest,
        amountRaw: params.amountRaw.toString(),
        status: "pending",
        ...(params.hashBeforeBroadcast ? { hashBeforeBroadcast: true } : {}),
        ...(params.idempotencyKey ? { idempotencyKey: params.idempotencyKey } : {}),
      };
      conn.spends.push(entry);
      return reservationId;
    });
  }

  /**
   * Stores the signed block of a reservation. Must succeed before the block is broadcast: it is what
   * makes an unknown outcome resolvable later. Throws when the connection was revoked meanwhile, and
   * a `BlockTakenError` when the block already belongs to another payment.
   *
   * With `takeOver` set to this very hash, a payment that is not known to be made gives the block up
   * instead, in the same write: it is removed with its amount and key, and the block counts here.
   * Returns the payments that did.
   */
  public recordPendingBlock(
    connectionId: string,
    reservationId: string,
    hash: string,
    previous: string,
    block?: SignedStateBlock,
    takeOver?: string
  ): Array<{ connectionId: string; entry: ConnectionSpendEntry }> {
    return this.transact(() => {
      const conn = this.connections.get(connectionId);
      if (!conn) throw new NwcPolicyError("UNAUTHORIZED", "Unknown connection");
      this.assertActiveAndAllowed(conn, "pay");
      const entry = conn.spends.find((s) => s.id === reservationId && s.status === "pending");
      if (!entry) throw new Error("Reservation no longer exists");
      const former: Array<{ connectionId: string; entry: ConnectionSpendEntry }> = [];
      for (;;) {
        const owner = this.findBlockOwner(hash, connectionId, reservationId);
        if (!owner) break;
        if (owner.paid || !owner.entry) throw new BlockTakenError(hash.toUpperCase());
        const unpaid = { connectionId: owner.connectionId, entry: owner.entry };
        if (takeOver?.toUpperCase() !== hash.toUpperCase()) {
          throw new BlockTakenError(hash.toUpperCase(), unpaid);
        }
        this.removeSpend(this.connections.get(unpaid.connectionId)!, unpaid.entry.id);
        former.push(unpaid);
      }
      entry.hash = hash.toUpperCase();
      entry.previous = previous.toUpperCase();
      if (block) entry.block = { ...block };
      return former;
    });
  }

  private removeSpend(conn: ConnectionPolicy, entryId: string): void {
    if (this.findFolded(conn, entryId)) {
      delete conn.foldedIdempotency![entryId.slice(FOLDED_ID.length)];
    } else conn.spends = conn.spends.filter((s) => s.id !== entryId);
  }

  /** Payments not known to be made that take up budget: pending ones, and rejected ones that still count. */
  public listUnsettledSpends(): Array<{ connectionId: string; entry: ConnectionSpendEntry }> {
    return Array.from(this.connections.values()).flatMap((c) =>
      c.spends
        .filter((s) => s.status === "pending" || (s.status === "rejected" && !this.hasAgedOut(c, s)))
        .map((s) => ({ connectionId: c.connectionId, entry: { ...s } }))
    );
  }

  private hasAgedOut(conn: ConnectionPolicy, entry: ConnectionSpendEntry): boolean {
    const periodSec = BUDGET_PERIOD_SECONDS[conn.budgetPeriod];
    return periodSec !== null && entry.ts < this.nowSeconds() - periodSec;
  }

  /**
   * Stops looking a signed payment up. Its amount, key and block stay: see `getSpentInWindowRaw`.
   * With `onlyIfAgedOut`, only when it no longer counts against the budget. Returns whether it did.
   */
  public rejectSpend(
    connectionId: string,
    reservationId: string,
    options: { onlyIfAgedOut?: boolean } = {}
  ): boolean {
    const find = () => {
      const conn = this.connections.get(connectionId);
      const entry = conn?.spends.find((s) => s.id === reservationId);
      if (!conn || entry?.status !== "pending" || entry.hash === undefined) return undefined;
      return options.onlyIfAgedOut && !this.hasAgedOut(conn, entry) ? undefined : { conn, entry };
    };
    if (!find()) return false;
    return this.transact(() => {
      const found = find();
      if (!found) return false;
      found.entry.status = "rejected";
      this.foldOldSpends(found.conn);
      return true;
    });
  }

  /**
   * Must succeed before a payment's block is offered to nodes again at its app's request. That can publish
   * it now, so from now on it counts from now, and has to fit into the budget as it is now.
   */
  public renewSpend(connectionId: string, reservationId: string): void {
    this.transact(() => {
      const conn = this.connections.get(connectionId);
      if (!conn) throw new NwcPolicyError("UNAUTHORIZED", "Unknown connection");
      this.assertActiveAndAllowed(conn, "pay");
      const entry = conn.spends.find((s) => s.id === reservationId);
      if (!entry) throw new Error("Reservation no longer exists");
      const others = { ...conn, spends: conn.spends.filter((s) => s !== entry) };
      if (this.getSpentInWindowRaw(others) + BigInt(entry.amountRaw) > BigInt(conn.budgetRaw)) {
        throw new NwcPolicyError("QUOTA_EXCEEDED", "Payment exceeds the remaining budget");
      }
      entry.ts = Math.max(entry.ts, this.nowSeconds());
    });
  }

  public listPendingSpends(connectionId?: string): Array<{ connectionId: string; entry: ConnectionSpendEntry }> {
    const out: Array<{ connectionId: string; entry: ConnectionSpendEntry }> = [];
    const targets = connectionId
      ? [this.connections.get(connectionId)].filter((c): c is ConnectionPolicy => Boolean(c))
      : Array.from(this.connections.values());
    for (const c of targets) {
      for (const s of c.spends) {
        if (s.status === "pending") {
          out.push({ connectionId: c.connectionId, entry: { ...s } });
        }
      }
    }
    return out;
  }

  /** Returns false, and changes nothing, when the block is another payment, or was handed over to one. */
  public commitSpend(connectionId: string, reservationId: string, hash: string): boolean {
    return this.transact(() => {
      const conn = this.connections.get(connectionId);
      if (!conn) return true;
      if (this.isPaidByAnother(connectionId, reservationId, hash)) return false;
      const folded = this.findFolded(conn, reservationId);
      if (folded) delete folded.rejected;
      const idx = conn.spends.findIndex((s) => s.id === reservationId);
      if (idx < 0) return folded !== undefined || !this.findBlockOwner(hash, connectionId, reservationId);

      conn.spends[idx] = {
        ...conn.spends[idx],
        status: "committed",
        hash: hash.toUpperCase(),
      };
      // Only needed while the outcome is unknown.
      delete conn.spends[idx].block;
      this.foldOldSpends(conn);
      return true;
    });
  }

  private findFolded(conn: ConnectionPolicy, entryId: string): FoldedPayment | undefined {
    if (!entryId.startsWith(FOLDED_ID)) return undefined;
    const key = entryId.slice(FOLDED_ID.length);
    return Object.hasOwn(conn.foldedIdempotency ?? {}, key)
      ? conn.foldedIdempotency![key]
      : undefined;
  }

  /**
   * Frees a payment whose block turned out to be another payment: this one was not made, and the
   * block is counted there.
   */
  public releaseTakenSpend(connectionId: string, entryId: string): boolean {
    const known = this.connections.get(connectionId);
    const current =
      known?.spends.find((s) => s.id === entryId)?.hash ??
      (known && this.findFolded(known, entryId)?.hash);
    if (!current || !this.isPaidByAnother(connectionId, entryId, current)) return false;
    return this.transact(() => {
      const conn = this.connections.get(connectionId);
      const entry = conn?.spends.find((s) => s.id === entryId);
      const folded = conn && this.findFolded(conn, entryId);
      const hash = entry?.hash ?? folded?.hash;
      if (!conn || !hash || entry?.status === "committed" || (folded && !folded.rejected)) return false;
      if (!this.isPaidByAnother(connectionId, entryId, hash)) return false;
      this.removeSpend(conn, entryId);
      return true;
    });
  }

  /**
   * Folds the oldest finished spends into exact persistent buckets/totals so dust payments
   * can NEVER bypass the rolling budget or drop pending reservations. Rejected payments never leave a
   * total budget by themselves, so there they stay as they are, for `release-pending`.
   */
  private foldOldSpends(conn: ConnectionPolicy): void {
    const now = this.nowSeconds();
    const periodSec = BUDGET_PERIOD_SECONDS[conn.budgetPeriod];
    const bucketSize = getBucketSizeSeconds(conn.budgetPeriod);

    const pending: ConnectionSpendEntry[] = [];
    const finished: ConnectionSpendEntry[] = [];
    for (const s of conn.spends) {
      if (s.status === "pending" || (s.status === "rejected" && periodSec === null)) pending.push(s);
      else finished.push(s);
    }

    let spentTotal = BigInt(conn.spentTotalRaw ?? "0");
    const bucketMap = new Map<number, bigint>();
    for (const b of conn.spentBuckets ?? []) {
      if (periodSec !== null && bucketSize !== null && b.bucketStart + bucketSize < now - periodSec) {
        continue;
      }
      bucketMap.set(b.bucketStart, (bucketMap.get(b.bucketStart) ?? 0n) + BigInt(b.amountRaw));
    }

    const foldedMap = new Map<string, FoldedPayment>(
      Object.entries(conn.foldedIdempotency ?? {})
    );

    const foldedHashes = [...(conn.foldedHashes ?? [])];

    if (finished.length > MAX_SPENDS_PER_CONN) {
      const overflowCount = finished.length - MAX_SPENDS_PER_CONN;
      const toFold = finished.splice(0, overflowCount);
      for (const s of toFold) {
        if (s.status === "committed" && s.hash) foldedHashes.push(s.hash.toUpperCase());
        if (s.idempotencyKey && s.hash) {
          foldedMap.set(s.idempotencyKey, {
            to: s.to,
            amountRaw: s.amountRaw,
            hash: s.hash,
            ...(s.status === "rejected" ? { rejected: true } : {}),
          });
          if (foldedMap.size > MAX_FOLDED_IDEMPOTENCY) {
            const oldestKey = foldedMap.keys().next().value;
            if (oldestKey !== undefined) foldedMap.delete(oldestKey);
          }
        }
        if (periodSec === null || bucketSize === null) {
          spentTotal += BigInt(s.amountRaw);
        } else if (s.ts >= now - periodSec - bucketSize) {
          const bStart = Math.floor(s.ts / bucketSize) * bucketSize;
          bucketMap.set(bStart, (bucketMap.get(bStart) ?? 0n) + BigInt(s.amountRaw));
        }
      }
    }

    const nextBuckets: SpentBucketEntry[] = Array.from(bucketMap.entries())
      .sort((a, b) => a[0] - b[0])
      .map(([bucketStart, amt]) => ({ bucketStart, amountRaw: amt.toString() }));

    conn.spends = [...finished, ...pending].sort((a, b) => a.ts - b.ts);
    conn.spentBuckets = nextBuckets;
    conn.spentTotalRaw = spentTotal.toString();
    if (foldedHashes.length > 0) conn.foldedHashes = foldedHashes.slice(-MAX_FOLDED_HASHES);
    if (foldedMap.size > 0) {
      const cleanFolded = Object.create(null) as Record<string, FoldedPayment>;
      for (const [k, v] of foldedMap.entries()) {
        if (k !== "__proto__" && k !== "constructor" && k !== "prototype") {
          cleanFolded[k] = v;
        }
      }
      conn.foldedIdempotency = cleanFolded;
    }
  }

  /**
   * Frees a reservation, budget and idempotency key. One whose block was signed is kept, because the
   * block can still be published, unless `force` is set: only a person who made sure that the payment
   * did not happen may do that. Returns false when nothing was freed.
   */
  public releaseSpend(
    connectionId: string,
    reservationId: string,
    options: { force?: boolean } = {}
  ): boolean {
    return this.transact(() => {
      const conn = this.connections.get(connectionId);
      if (!conn) return false;
      // NEVER delete an already-committed spend entry.
      const kept = conn.spends.filter(
        (s) =>
          s.id !== reservationId ||
          s.status === "committed" ||
          (s.hash !== undefined && options.force !== true)
      );
      const freed = kept.length < conn.spends.length;
      conn.spends = kept;
      return freed;
    });
  }
}
