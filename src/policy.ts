import { randomBytes, randomUUID } from "node:crypto";
import {
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname } from "node:path";
import { assertValidRelayUrl, derivePublicKeyHex } from "./crypto";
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
  type NwcErrorCode,
  type NwcMethod,
  type PublicConnectionInfo,
  type SerializedNwcState,
  type SpentBucketEntry,
} from "./types";

const VALID_METHODS = new Set<string>(ALL_NWC_METHODS);
const VALID_PERIODS = new Set<string>(Object.keys(BUDGET_PERIOD_SECONDS));
const MAX_SEEN_IDS = 1000;
const MAX_SPENDS_PER_CONN = 500;
const MAX_FOLDED_IDEMPOTENCY = 1000;
const MAX_PENDING_SPENDS = 100;
const DEFAULT_MAX_CLOCK_SKEW_SEC = 120;
const LOCK_STALE_MS = 30_000;
const LOCK_WAIT_MS = 5_000;
const WAIT_BUF = new Int32Array(new SharedArrayBuffer(4));

function sleepSyncMs(ms: number): void {
  Atomics.wait(WAIT_BUF, 0, 0, ms);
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

export class NwcPolicyStore {
  private readonly stateFile?: string;
  private readonly nowSeconds: () => number;
  private readonly connections = new Map<string, ConnectionPolicy>();
  private readonly byWalletPub = new Map<string, string>();
  private readonly locks = new Map<string, Promise<unknown>>();
  private lastLoadedSig = "";

  private static fileSig(filePath: string): string {
    const st = statSync(filePath);
    return `${st.mtimeMs}:${st.size}:${st.ino}`;
  }

  constructor(options: { stateFile?: string; nowSeconds?: () => number } = {}) {
    this.stateFile = options.stateFile;
    this.nowSeconds = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
    this.load();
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
            !HEX_64_RE.test(v.hash)
          ) {
            throw new Error("Invalid foldedIdempotency entry in NWC state file");
          }
        }
      }

      const walletPub = conn.walletPubHex.toLowerCase();
      const walletPriv = conn.walletPrivHex.toLowerCase();
      const clientPub = conn.clientPubHex.toLowerCase();
      if (derivePublicKeyHex(walletPriv) !== walletPub) {
        throw new Error(`walletPrivHex does not match walletPubHex for ${conn.connectionId}`);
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
          (s.status !== "pending" && s.status !== "committed")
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

  private load(): void {
    const result = this.parseStateFile();
    if (!result) return;
    this.connections.clear();
    this.byWalletPub.clear();
    for (const conn of result.connections) {
      this.connections.set(conn.connectionId, conn);
      this.byWalletPub.set(conn.walletPubHex, conn.connectionId);
    }
    this.lastLoadedSig = result.sig;
  }

  private lockDepth = 0;

  private withStateFileLock<T>(fn: () => T): T {
    if (!this.stateFile || this.lockDepth > 0) {
      return fn();
    }
    mkdirSync(dirname(this.stateFile), { recursive: true, mode: 0o700 });
    const lockPath = `${this.stateFile}.lock`;
    const deadline = Date.now() + LOCK_WAIT_MS;
    let lockFd: number | undefined;

    while (lockFd === undefined) {
      try {
        lockFd = openSync(lockPath, "wx", 0o600);
        writeFileSync(lockFd, `${process.pid}:${Date.now()}`, "utf8");
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code;
        if (code !== "EEXIST") throw err;
        try {
          const st = statSync(lockPath);
          if (Date.now() - st.mtimeMs > LOCK_STALE_MS) {
            unlinkSync(lockPath);
            continue;
          }
        } catch {
          continue;
        }
        if (Date.now() >= deadline) {
          throw new Error("Timed out acquiring NWC state file lock");
        }
        sleepSyncMs(5);
      }
    }

    this.lockDepth += 1;
    try {
      return fn();
    } finally {
      this.lockDepth -= 1;
      try {
        closeSync(lockFd);
      } catch {
        // Ignore
      }
      try {
        unlinkSync(lockPath);
      } catch {
        // Ignore
      }
    }
  }

  private mergeConnectionFromDisk(existing: ConnectionPolicy, disk: ConnectionPolicy): void {
    // Revocation is strictly sticky and can NEVER be undone by a concurrent write!
    if (disk.revoked) {
      existing.revoked = true;
    }

    // Merge spends monotonically by id (committed beats pending; never drop disk spends).
    const spendMap = new Map<string, ConnectionSpendEntry>();
    for (const s of existing.spends) spendMap.set(s.id, { ...s });
    for (const s of disk.spends) {
      const cur = spendMap.get(s.id);
      if (!cur) {
        spendMap.set(s.id, { ...s });
      } else if (cur.status !== "committed" && s.status === "committed") {
        spendMap.set(s.id, { ...s });
      } else if (!cur.hash && s.hash) {
        spendMap.set(s.id, { ...cur, hash: s.hash, previous: cur.previous ?? s.previous });
      }
    }
    existing.spends = Array.from(spendMap.values()).sort((a, b) => a.ts - b.ts);

    // Merge spentBuckets conservatively (max per bucketStart).
    const bucketMap = new Map<number, bigint>();
    for (const b of existing.spentBuckets ?? []) {
      const cur = bucketMap.get(b.bucketStart) ?? 0n;
      const val = BigInt(b.amountRaw);
      bucketMap.set(b.bucketStart, val > cur ? val : cur);
    }
    for (const b of disk.spentBuckets ?? []) {
      const cur = bucketMap.get(b.bucketStart) ?? 0n;
      const val = BigInt(b.amountRaw);
      bucketMap.set(b.bucketStart, val > cur ? val : cur);
    }
    existing.spentBuckets = Array.from(bucketMap.entries())
      .sort((a, b) => a[0] - b[0])
      .map(([bucketStart, amt]) => ({ bucketStart, amountRaw: amt.toString() }));

    const curTotal = BigInt(existing.spentTotalRaw ?? "0");
    const diskTotal = BigInt(disk.spentTotalRaw ?? "0");
    existing.spentTotalRaw = (diskTotal > curTotal ? diskTotal : curTotal).toString();

    if (disk.foldedIdempotency) {
      const cleanFolded = Object.create(null) as Record<
        string,
        { to: string; amountRaw: string; hash: string }
      >;
      for (const [k, v] of Object.entries(existing.foldedIdempotency ?? {})) {
        if (k !== "__proto__" && k !== "constructor" && k !== "prototype") cleanFolded[k] = v;
      }
      for (const [k, v] of Object.entries(disk.foldedIdempotency)) {
        if (k !== "__proto__" && k !== "constructor" && k !== "prototype") cleanFolded[k] = v;
      }
      existing.foldedIdempotency = cleanFolded;
    }

    // Union seenIds so concurrent daemons never accept replayed request IDs.
    const seenMap = new Map<string, number>();
    for (const e of existing.seenIds) seenMap.set(e.id, Math.max(seenMap.get(e.id) ?? 0, e.ts));
    for (const e of disk.seenIds) seenMap.set(e.id, Math.max(seenMap.get(e.id) ?? 0, e.ts));
    existing.seenIds = Array.from(seenMap.entries())
      .sort((a, b) => a[1] - b[1])
      .map(([id, ts]) => ({ id, ts }));
  }

  /**
   * Monotonically merges external revocations, spends, and newly paired connections from disk
   * so concurrent daemons or CLI runs cannot undo revocations or bypass budgets.
   */
  public syncFromDisk(): string[] {
    if (!this.stateFile || !existsSync(this.stateFile)) return [];
    const sig = NwcPolicyStore.fileSig(this.stateFile);
    if (sig === this.lastLoadedSig) return [];

    const disk = this.parseStateFile();
    if (!disk) return [];
    const newlyAddedIds: string[] = [];
    for (const diskConn of disk.connections) {
      const existing = this.connections.get(diskConn.connectionId);
      if (!existing) {
        this.connections.set(diskConn.connectionId, diskConn);
        this.byWalletPub.set(diskConn.walletPubHex, diskConn.connectionId);
        newlyAddedIds.push(diskConn.connectionId);
      } else {
        this.mergeConnectionFromDisk(existing, diskConn);
      }
    }
    this.lastLoadedSig = disk.sig;
    return newlyAddedIds;
  }

  public save(): void {
    if (!this.stateFile) return;
    this.withStateFileLock(() => {
      // Never overwrite an external CLI revocation or concurrent daemon spend on save.
      this.syncFromDisk();
      mkdirSync(dirname(this.stateFile!), { recursive: true, mode: 0o700 });
      const payload: SerializedNwcState = {
        version: 1,
        connections: Array.from(this.connections.values()),
      };
      const tmp = `${this.stateFile}.tmp-${randomBytes(8).toString("hex")}`;
      let fd: number | undefined;
      try {
        fd = openSync(tmp, "wx", 0o600);
        writeFileSync(fd, JSON.stringify(payload, null, 2), { encoding: "utf8" });
        fsyncSync(fd);
        closeSync(fd);
        fd = undefined;
        renameSync(tmp, this.stateFile!);
        this.lastLoadedSig = NwcPolicyStore.fileSig(this.stateFile!);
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
    });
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
    if (this.byWalletPub.has(walletPubHex)) {
      throw new Error("Connection walletPubHex already exists");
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
    this.connections.set(connectionId, record);
    this.byWalletPub.set(walletPubHex, connectionId);
    try {
      this.save();
    } catch (err) {
      this.connections.delete(connectionId);
      this.byWalletPub.delete(walletPubHex);
      throw err;
    }
    return record;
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
    return this.withStateFileLock(() => {
      this.syncFromDisk();
      const conn = this.connections.get(connectionId);
      if (!conn) return undefined;
      const prev = conn.revoked;
      conn.revoked = true;
      try {
        this.save();
      } catch (err) {
        conn.revoked = prev;
        throw err;
      }
      return conn;
    });
  }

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
      if (s.ts >= cutoff || s.status === "pending") {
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

  public checkAndRecordRequestId(
    connectionId: string,
    reqId: string,
    ts: number,
    maxClockSkewSec = DEFAULT_MAX_CLOCK_SKEW_SEC
  ): void {
    this.withStateFileLock(() => {
      this.syncFromDisk();
      const conn = this.connections.get(connectionId);
      if (!conn) throw new NwcPolicyError("UNAUTHORIZED", "Unknown connection");
      const now = this.nowSeconds();
      if (Math.abs(now - ts) > maxClockSkewSec) {
        throw new NwcPolicyError(
          "REPLAY_DETECTED",
          "Request timestamp outside allowed clock-skew window"
        );
      }
      const prevSeen = conn.seenIds.slice();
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
      try {
        this.save();
      } catch (err) {
        conn.seenIds = prevSeen;
        throw err;
      }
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
        id: `folded_${idempotencyKey.slice(0, 12)}`,
        ts: conn.createdAt,
        to: folded.to,
        amountRaw: folded.amountRaw,
        status: "committed",
        hash: folded.hash,
        idempotencyKey,
      };
    }
    return undefined;
  }

  public reserveSpend(
    connectionId: string,
    params: { to: string; amountRaw: bigint; idempotencyKey?: string }
  ): string {
    return this.withStateFileLock(() => {
      this.syncFromDisk();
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
      if (conn.allowedRecipients && conn.allowedRecipients.length > 0) {
        if (!conn.allowedRecipients.includes(dest)) {
          throw new NwcPolicyError(
            "RECIPIENT_NOT_ALLOWED",
            `Recipient ${dest} is not in connection allowlist`
          );
        }
      }

      const pendingCount = conn.spends.filter((s) => s.status === "pending").length;
      if (pendingCount >= MAX_PENDING_SPENDS) {
        throw new NwcPolicyError(
          "RATE_LIMITED",
          "Too many pending/ambiguous spends awaiting reconciliation"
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

      const prevSpends = conn.spends.slice();
      const reservationId = `res_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
      const entry: ConnectionSpendEntry = {
        id: reservationId,
        ts: now,
        to: dest,
        amountRaw: params.amountRaw.toString(),
        status: "pending",
        ...(params.idempotencyKey ? { idempotencyKey: params.idempotencyKey } : {}),
      };
      conn.spends.push(entry);
      try {
        this.save();
      } catch (err) {
        conn.spends = prevSpends;
        throw err;
      }
      return reservationId;
    });
  }

  public recordPendingBlock(
    connectionId: string,
    reservationId: string,
    hash: string,
    previous: string
  ): void {
    this.withStateFileLock(() => {
      this.syncFromDisk();
      const conn = this.connections.get(connectionId);
      if (!conn) return;
      const entry = conn.spends.find((s) => s.id === reservationId && s.status === "pending");
      if (!entry) return;
      entry.hash = hash.toUpperCase();
      if (previous) {
        entry.previous = previous.toUpperCase();
      }
      this.save();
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

  public commitSpend(connectionId: string, reservationId: string, hash: string): void {
    this.withStateFileLock(() => {
      this.syncFromDisk();
      const conn = this.connections.get(connectionId);
      if (!conn) return;
      const idx = conn.spends.findIndex((s) => s.id === reservationId);
      if (idx < 0) return;

      const prevSpends = conn.spends.map((s) => ({ ...s }));
      const prevBuckets = (conn.spentBuckets ?? []).map((b) => ({ ...b }));
      const prevTotal = conn.spentTotalRaw ?? "0";
      const prevFolded = conn.foldedIdempotency ? { ...conn.foldedIdempotency } : undefined;

      conn.spends[idx] = {
        ...conn.spends[idx],
        status: "committed",
        hash: hash.toUpperCase(),
      };

      const now = this.nowSeconds();
      const periodSec = BUDGET_PERIOD_SECONDS[conn.budgetPeriod];
      const bucketSize = getBucketSizeSeconds(conn.budgetPeriod);

      const pending: ConnectionSpendEntry[] = [];
      const committed: ConnectionSpendEntry[] = [];
      for (const s of conn.spends) {
        if (s.status === "pending") pending.push(s);
        else committed.push(s);
      }

      let spentTotal = BigInt(conn.spentTotalRaw ?? "0");
      const bucketMap = new Map<number, bigint>();
      for (const b of conn.spentBuckets ?? []) {
        if (periodSec !== null && bucketSize !== null && b.bucketStart + bucketSize < now - periodSec) {
          continue;
        }
        bucketMap.set(b.bucketStart, (bucketMap.get(b.bucketStart) ?? 0n) + BigInt(b.amountRaw));
      }

      const foldedMap = new Map<string, { to: string; amountRaw: string; hash: string }>(
        Object.entries(conn.foldedIdempotency ?? {})
      );

      if (committed.length > MAX_SPENDS_PER_CONN) {
        const overflowCount = committed.length - MAX_SPENDS_PER_CONN;
        const toFold = committed.splice(0, overflowCount);
        for (const s of toFold) {
          if (s.idempotencyKey && s.hash) {
            foldedMap.set(s.idempotencyKey, { to: s.to, amountRaw: s.amountRaw, hash: s.hash });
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

      conn.spends = [...committed, ...pending].sort((a, b) => a.ts - b.ts);
      conn.spentBuckets = nextBuckets;
      conn.spentTotalRaw = spentTotal.toString();
      if (foldedMap.size > 0) {
        const cleanFolded = Object.create(null) as Record<
          string,
          { to: string; amountRaw: string; hash: string }
        >;
        for (const [k, v] of foldedMap.entries()) {
          if (k !== "__proto__" && k !== "constructor" && k !== "prototype") {
            cleanFolded[k] = v;
          }
        }
        conn.foldedIdempotency = cleanFolded;
      }

      try {
        this.save();
      } catch (err) {
        conn.spends = prevSpends;
        conn.spentBuckets = prevBuckets;
        conn.spentTotalRaw = prevTotal;
        conn.foldedIdempotency = prevFolded;
        throw err;
      }
    });
  }

  public releaseSpend(connectionId: string, reservationId: string): void {
    this.withStateFileLock(() => {
      this.syncFromDisk();
      const conn = this.connections.get(connectionId);
      if (!conn) return;
      const prevSpends = conn.spends.slice();
      // NEVER delete an already-committed spend entry.
      const next = conn.spends.filter(
        (s) => !(s.id === reservationId && s.status === "pending")
      );
      if (next.length === conn.spends.length) return;
      conn.spends = next;
      try {
        this.save();
      } catch (err) {
        conn.spends = prevSpends;
        throw err;
      }
    });
  }
}
