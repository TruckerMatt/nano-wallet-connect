import { renderSVG } from "uqr";
import {
  assertValidRelayUrl,
  decryptEnvelope,
  encryptEnvelope,
  formatPairingUri,
  generateX25519KeyPair,
} from "./crypto";
import { AmbiguousBroadcastError } from "./nano-signer";
import { DEFAULT_HEARTBEAT_MS } from "./heartbeat";
import { BlockTakenError, NwcPolicyError, NwcPolicyStore } from "./policy";
import { RelaySocket, SUBS_PER_SOCKET } from "./relay-socket";
import {
  ALL_NWC_METHODS,
  isValidNanoAddress,
  normalizeNanoAddress,
  rawToXno,
  UINT_RE,
  xnoToRaw,
  type BudgetPeriod,
  type ConnectionPolicy,
  type ConnectionSpendEntry,
  type NanoSigner,
  type NwcEnvelope,
  type NwcErrorCode,
  type NwcMethod,
  type NwcRequestPayload,
  type NwcResponsePayload,
  type PublicConnectionInfo,
  type SignedStateBlock,
} from "./types";

const DEFAULT_POLL_MS = 1_000;
const DEFAULT_RECONCILE_MS = 60_000;
/** How long closing may take to deliver the last answers. */
const CLOSE_FLUSH_MS = 2_000;

export interface NwcWalletHostOptions {
  signer: NanoSigner;
  policyStore: NwcPolicyStore;
  defaultRelayUrl?: string;
  nowSeconds?: () => number;
  maxClockSkewSec?: number;
  /** How often to look for pairings and revocations made by other processes (default 1000 ms). */
  pollIntervalMs?: number;
  /** How often to look up payments whose outcome is unknown (default 60000 ms). */
  reconcileIntervalMs?: number;
  /** WebSocket ping interval towards relays (default 30000 ms). */
  heartbeatMs?: number;
  onEvent?: (event: {
    type: "connection_created" | "connection_revoked" | "payment_sent" | "request_error";
    connectionId: string;
    detail?: string;
  }) => void;
}

export interface CreateConnectionInput {
  name?: string;
  relayUrl?: string;
  methods?: NwcMethod[];
  maxPerTxXno: string;
  budgetXno: string;
  budgetPeriod?: BudgetPeriod;
  allowedRecipients?: string[];
  ttlSeconds?: number;
}

export interface CreateConnectionResult {
  connection: PublicConnectionInfo;
  pairingUri: string;
  qrSvg: string;
}

/**
 * Policy-enforcing Nano Wallet Connect host.
 * Accepts any `NanoSigner` (CLI `NanoRpcSigner` or WebNano's `WalletService` adapter).
 */
export class NwcWalletHost {
  private readonly signer: NanoSigner;
  public readonly policy: NwcPolicyStore;
  private readonly defaultRelayUrl?: string;
  private readonly nowSeconds: () => number;
  private readonly maxClockSkewSec: number;
  private readonly onEvent?: NwcWalletHostOptions["onEvent"];
  private readonly pollIntervalMs: number;
  private readonly reconcileIntervalMs: number;
  private readonly heartbeatMs: number;
  private readonly relays = new Map<string, RelaySocket[]>();
  /** Reservations a payment is working on right now; reconciling leaves them alone. */
  private readonly activeReservations = new Set<string>();
  private pollTimer: ReturnType<typeof setInterval> | null = null;
  private reconcileTimer: ReturnType<typeof setInterval> | null = null;
  private reconciling = false;
  private lastPollError = "";
  private readonly inFlight = new Set<Promise<void>>();
  private started = false;
  private closed = false;

  constructor(options: NwcWalletHostOptions) {
    this.signer = options.signer;
    this.policy = options.policyStore;
    if (options.defaultRelayUrl) {
      this.defaultRelayUrl = assertValidRelayUrl(options.defaultRelayUrl);
    }
    this.nowSeconds = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
    this.maxClockSkewSec = options.maxClockSkewSec ?? 120;
    this.pollIntervalMs = options.pollIntervalMs ?? DEFAULT_POLL_MS;
    this.reconcileIntervalMs = options.reconcileIntervalMs ?? DEFAULT_RECONCILE_MS;
    this.heartbeatMs = options.heartbeatMs ?? DEFAULT_HEARTBEAT_MS;
    this.onEvent = options.onEvent;
  }

  /** Throws when another daemon already serves this state file. */
  public start(): void {
    if (this.closed || this.started) return;
    this.policy.claimDaemon();
    this.started = true;
    this.policy.syncFromDisk();
    this.syncRelays();
    this.pollTimer = setInterval(() => this.poll(), this.pollIntervalMs);
    this.reconcileTimer = setInterval(() => this.reconcileInBackground(), this.reconcileIntervalMs);
    this.reconcileInBackground();
  }

  private emit(event: Parameters<NonNullable<NwcWalletHostOptions["onEvent"]>>[0]): void {
    try {
      this.onEvent?.(event);
    } catch {
      // An observer must not affect payments
    }
  }

  private poll(): void {
    try {
      this.policy.syncFromDisk();
      this.syncRelays();
      this.lastPollError = "";
    } catch (err) {
      const detail = `state file: ${err instanceof Error ? err.message : "unreadable"}`;
      if (detail === this.lastPollError) return;
      this.lastPollError = detail;
      this.emit({ type: "request_error", connectionId: "system", detail });
    }
  }

  private track(task: Promise<unknown>): void {
    const settled = task.then(
      () => undefined,
      () => undefined
    );
    this.inFlight.add(settled);
    void settled.then(() => this.inFlight.delete(settled));
  }

  private reconcileInBackground(): void {
    if (this.closed || this.reconciling || this.policy.listPendingSpends().length === 0) return;
    this.reconciling = true;
    this.track(
      this.reconcilePendingSpends().finally(() => {
        this.reconciling = false;
      })
    );
  }

  /** Makes the relay subscriptions match the active connections. */
  private syncRelays(): void {
    if (!this.started || this.closed) return;
    const wanted = new Map<string, Set<string>>();
    for (const c of this.policy.listActive()) {
      let pubs = wanted.get(c.relayUrl);
      if (!pubs) wanted.set(c.relayUrl, (pubs = new Set()));
      pubs.add(c.walletPubHex);
    }
    for (const [url, sockets] of this.relays) {
      const pubs = wanted.get(url);
      for (const socket of sockets) {
        for (const pub of socket.pubs()) {
          if (pubs?.has(pub)) pubs.delete(pub);
          else socket.unsubscribe(pub);
        }
      }
    }
    for (const [url, pubs] of wanted) {
      let sockets = this.relays.get(url);
      if (!sockets) this.relays.set(url, (sockets = []));
      for (const pub of pubs) {
        let socket = sockets.find((s) => s.size < SUBS_PER_SOCKET);
        if (!socket) {
          socket = new RelaySocket(
            url,
            this.heartbeatMs,
            (envelope) => this.track(this.handleEnvelope(url, envelope)),
            (detail) => this.emit({ type: "request_error", connectionId: "system", detail })
          );
          sockets.push(socket);
        }
        socket.subscribe(pub);
      }
    }
    for (const [url, sockets] of this.relays) {
      const used = sockets.filter((s) => s.size > 0);
      for (const s of sockets) if (s.size === 0) s.close();
      if (used.length > 0) this.relays.set(url, used);
      else this.relays.delete(url);
    }
  }

  public createConnection(input: CreateConnectionInput): CreateConnectionResult {
    const relayUrl = assertValidRelayUrl(input.relayUrl ?? this.defaultRelayUrl ?? "");
    const maxPerTxRaw = xnoToRaw(input.maxPerTxXno);
    const budgetRaw = xnoToRaw(input.budgetXno);
    if (maxPerTxRaw <= 0n && budgetRaw > 0n) {
      throw new Error("maxPerTxXno must be greater than zero when budgetXno > 0");
    }
    // Only default to ALL_NWC_METHODS when omitted; explicit empty list must fail closed.
    const methods = input.methods === undefined ? [...ALL_NWC_METHODS] : input.methods;
    if (!Array.isArray(methods) || methods.length === 0) {
      throw new Error("At least one NWC method must be specified");
    }
    const budgetPeriod: BudgetPeriod = input.budgetPeriod ?? "day";
    let expiresAt: number | undefined;
    if (input.ttlSeconds !== undefined) {
      const ttl = Math.floor(input.ttlSeconds);
      if (!Number.isInteger(ttl) || ttl < 60) {
        throw new Error("ttlSeconds must be an integer >= 60");
      }
      expiresAt = this.nowSeconds() + ttl;
    }

    const walletKeys = generateX25519KeyPair();
    const clientKeys = generateX25519KeyPair();

    const conn = this.policy.addConnection({
      name: input.name,
      walletPubHex: walletKeys.publicKeyHex,
      walletPrivHex: walletKeys.privateKeyHex,
      clientPubHex: clientKeys.publicKeyHex,
      relayUrl,
      methods,
      maxPerTxRaw,
      budgetRaw,
      budgetPeriod,
      allowedRecipients: input.allowedRecipients,
      expiresAt,
    });

    this.syncRelays();

    const pairingUri = formatPairingUri({
      walletPubHex: walletKeys.publicKeyHex,
      relayUrl,
      clientPrivHex: clientKeys.privateKeyHex,
      name: input.name,
    });
    const qrSvg = renderSVG(pairingUri, {
      ecc: "M",
      border: 2,
      pixelSize: 6,
      whiteColor: "#ffffff",
      blackColor: "#0a0e14",
    });

    this.emit({ type: "connection_created", connectionId: conn.connectionId });
    return {
      connection: this.policy.toPublicConnection(conn),
      pairingUri,
      qrSvg,
    };
  }

  /**
   * Looks up every payment whose outcome is unknown. Runs on start and periodically.
   * `released` counts reservations for which nothing was ever signed, or whose block turned out to be
   * another payment. `rejected` ones are not looked
   * up any more but still count against the budget, like a payment made when they were signed.
   */
  public async reconcilePendingSpends(connectionId?: string): Promise<{
    confirmed: number;
    released: number;
    rejected: number;
    stillPending: number;
  }> {
    const counts = { confirmed: 0, released: 0, rejected: 0, stillPending: 0 };
    for (const { connectionId: id, entry } of this.policy.listPendingSpends(connectionId)) {
      // Looked up again because a payment may have changed it while an earlier one was settled.
      const current = this.policy.listPendingSpends(id).find((p) => p.entry.id === entry.id);
      if (!current) continue;
      if (this.activeReservations.has(entry.id)) {
        counts.stillPending += 1;
        continue;
      }
      let outcome = await this.settlePending(id, current.entry);
      if (
        outcome === "stillPending" &&
        this.policy.rejectSpend(id, entry.id, { onlyIfAgedOut: true })
      ) {
        outcome = "rejected";
      }
      counts[outcome] += 1;
    }
    return counts;
  }

  private async settlePending(
    connectionId: string,
    entry: ConnectionSpendEntry
  ): Promise<"confirmed" | "released" | "rejected" | "stillPending"> {
    if (!this.signer.checkBlockStatus) return "stillPending";
    if (!entry.hash) {
      // The hash is stored before broadcasting, so without one nothing was sent. Reservations from
      // versions that did not do that carry no such proof and stay reserved.
      if (!entry.hashBeforeBroadcast) return "stillPending";
      return this.policy.releaseSpend(connectionId, entry.id) ? "released" : "stillPending";
    }
    if (this.policy.releaseTakenSpend(connectionId, entry.id)) return "released";
    const status = await this.signer.checkBlockStatus(entry.hash, entry.previous);
    if (status === "confirmed") {
      if (!this.policy.commitSpend(connectionId, entry.id, entry.hash)) {
        return this.policy.releaseTakenSpend(connectionId, entry.id) ? "released" : "stillPending";
      }
      this.emit({
        type: "payment_sent",
        connectionId,
        detail: `${rawToXno(entry.amountRaw)} XNO -> ${entry.to} (${entry.hash}), confirmed late`,
      });
      return "confirmed";
    }
    if (status === "rejected") this.policy.rejectSpend(connectionId, entry.id);
    return status === "rejected" || entry.status === "rejected" ? "rejected" : "stillPending";
  }

  /**
   * A new payment got the same block as an earlier one whose outcome is unknown. Offers that block to
   * the network on behalf of the earlier one, whose money it is. Returns whether that one is now paid,
   * so that the new one can be signed at the next position.
   */
  private async settleBlockOwner(
    { hash, owner }: BlockTakenError,
    block: SignedStateBlock | undefined
  ): Promise<boolean> {
    if (!owner || this.activeReservations.has(owner.entry.id)) return false;
    const { connectionId, entry } = owner;
    try {
      const outcome = await this.settlePending(connectionId, entry);
      if (outcome === "confirmed" || outcome === "released") return outcome === "confirmed";
      if (!block || !this.signer.rebroadcast) return false;
      this.policy.renewSpend(connectionId, entry.id);
      if ((await this.signer.rebroadcast(block)) !== "confirmed") return false;
      if (!this.policy.commitSpend(connectionId, entry.id, hash)) return false;
      this.emit({
        type: "payment_sent",
        connectionId,
        detail: `${rawToXno(entry.amountRaw)} XNO -> ${entry.to} (${hash}), confirmed late`,
      });
      return true;
    } catch (err) {
      this.emit({
        type: "request_error",
        connectionId,
        detail: `${entry.id} (block ${hash}) stands in the way of an identical payment: ${err instanceof Error ? err.message : "not settled"}`,
      });
      return false;
    }
  }

  public revokeConnection(connectionId: string): PublicConnectionInfo | undefined {
    const conn = this.policy.revoke(connectionId);
    if (!conn) return undefined;
    this.syncRelays();
    this.emit({ type: "connection_revoked", connectionId: conn.connectionId });
    return this.policy.toPublicConnection(conn);
  }

  public listConnections(): PublicConnectionInfo[] {
    return this.policy.listPublic();
  }

  private sendEncryptedResponse(
    conn: ConnectionPolicy,
    reqId: string,
    payload: NwcResponsePayload
  ): void {
    const socket = this.relays
      .get(conn.relayUrl)
      ?.find((s) => s.pubs().includes(conn.walletPubHex));
    // Without a subscription (just revoked), any socket to the relay will do.
    const target = socket ?? this.relays.get(conn.relayUrl)?.[0];
    if (!target) return;
    const env = encryptEnvelope({
      privHex: conn.walletPrivHex,
      fromPubHex: conn.walletPubHex,
      toPubHex: conn.clientPubHex,
      dir: "res",
      id: reqId,
      ts: this.nowSeconds(),
      payload,
    });
    target.send({ action: "send", envelope: env });
  }

  private async handleEnvelope(relayUrl: string, rawEnvelope: unknown): Promise<void> {
    if (this.closed) return;
    if (!rawEnvelope || typeof rawEnvelope !== "object" || Array.isArray(rawEnvelope)) return;
    const partial = rawEnvelope as Partial<NwcEnvelope>;
    if (typeof partial.to !== "string") return;

    // Pick up any external CLI revocation or newly paired connection; fail closed on disk errors.
    try {
      if (this.policy.syncFromDisk().length > 0) this.syncRelays();
    } catch (err) {
      this.emit({
        type: "request_error",
        connectionId: "system",
        detail: `syncFromDisk failed: ${err instanceof Error ? err.message : "unknown"}`,
      });
      return;
    }

    const conn = this.policy.getByWalletPub(partial.to);
    if (!conn || conn.relayUrl !== relayUrl) return;

    let req: NwcRequestPayload;
    let env: NwcEnvelope;
    try {
      req = decryptEnvelope<NwcRequestPayload>({
        privHex: conn.walletPrivHex,
        expectedFromPubHex: conn.clientPubHex,
        expectedToPubHex: conn.walletPubHex,
        expectedDir: "req",
        envelope: rawEnvelope,
      });
      env = rawEnvelope as NwcEnvelope;
    } catch {
      // Invalid ciphertext / wrong sender / tampered AAD: drop silently
      return;
    }

    if (
      !req ||
      typeof req !== "object" ||
      typeof req.method !== "string" ||
      (req.expiresAt !== undefined && !Number.isFinite(req.expiresAt))
    ) {
      this.sendEncryptedResponse(conn, env.id, {
        error: { code: "INVALID_PARAMS", message: "Invalid request payload" },
      });
      return;
    }

    await this.policy.withConnectionLock(conn.connectionId, async () => {
      if (this.closed) return;
      try {
        // Delivered twice, or again after a restart. The first delivery may have been executed, so an
        // error would be a lie. Repeat what is known about the payment, or stay silent.
        if (this.policy.hasSeenRequest(conn.connectionId, env.id)) {
          const known = this.earlierAttempt(conn, req);
          if (known) this.sendEncryptedResponse(conn, env.id, known);
          return;
        }
        this.assertNotExpired(req);
        // Check active status BEFORE mutating seenIds / fsyncing disk.
        this.policy.assertActiveAndAllowed(conn, req.method);
        this.policy.checkAndRecordRequestId(
          conn.connectionId,
          env.id,
          env.ts,
          this.maxClockSkewSec
        );
        const result = await this.dispatchMethod(conn, req);
        this.sendEncryptedResponse(conn, env.id, {
          resultType: req.method,
          result,
        });
      } catch (err) {
        const isPolicy = err instanceof NwcPolicyError;
        const code: NwcErrorCode = isPolicy ? err.code : "INTERNAL_ERROR";
        const clientMessage = isPolicy ? err.message : "Internal wallet error";
        this.emit({
          type: "request_error",
          connectionId: conn.connectionId,
          detail: `${code}: ${err instanceof Error ? err.message : "Wallet error"}`,
        });
        // "This request failed" would read as "you have not paid" if an earlier one may have paid.
        const known = code === "INVALID_PARAMS" ? undefined : this.earlierAttempt(conn, req);
        this.sendEncryptedResponse(
          conn,
          env.id,
          known ?? { resultType: req.method, error: { code, message: clientMessage } }
        );
      }
    });
  }

  private receipt(conn: ConnectionPolicy, entry: ConnectionSpendEntry): Record<string, unknown> {
    const pub = this.policy.toPublicConnection(conn);
    return {
      hash: entry.hash,
      to: entry.to,
      amountRaw: entry.amountRaw,
      amountXno: rawToXno(entry.amountRaw),
      idempotentReplay: true,
      remainingInWindowRaw: pub.remainingInWindowRaw,
      remainingInWindowXno: pub.remainingInWindowXno,
    };
  }

  /** What is recorded about the payment that this request's idempotency key belongs to, if any. */
  private earlierAttempt(
    conn: ConnectionPolicy,
    req: NwcRequestPayload
  ): NwcResponsePayload | undefined {
    const key = req.method === "pay" ? req.params?.idempotencyKey : undefined;
    if (typeof key !== "string" || !key.trim()) return undefined;
    const entry = this.policy.findByIdempotencyKey(conn.connectionId, key.trim());
    if (!entry) return undefined;
    try {
      const sameTo = normalizeNanoAddress(String(req.params?.to)) === entry.to;
      if (!sameTo || this.parseRequestedAmountRaw(req.params ?? {})?.toString() !== entry.amountRaw) {
        return undefined; // the key of another payment
      }
    } catch {
      return undefined;
    }
    if (entry.status === "committed") {
      return { resultType: "pay", result: this.receipt(conn, entry) };
    }
    return {
      resultType: "pay",
      error: {
        code: "OUTCOME_UNKNOWN",
        message: "An earlier attempt with this idempotencyKey may have been paid; do not pay again",
      },
    };
  }

  /**
   * The client gives up at `expiresAt`, and its user may then pay again, so a request that sat in
   * the relay or in a queue until then must not be paid.
   */
  private assertNotExpired(req: NwcRequestPayload): void {
    if (req.expiresAt !== undefined && this.nowSeconds() > req.expiresAt) {
      throw new NwcPolicyError(
        "REQUEST_EXPIRED",
        "Request expired before the wallet started it (check both clocks); it did nothing"
      );
    }
  }

  private parseRequestedAmountRaw(params: Record<string, unknown>): bigint | null {
    const hasRaw = params.amountRaw !== undefined;
    const hasXno = params.amountXno !== undefined;
    if (!hasRaw && !hasXno) return null;

    let rawVal: bigint | undefined;
    let xnoVal: bigint | undefined;
    if (hasRaw) {
      if (typeof params.amountRaw !== "string" || !UINT_RE.test(params.amountRaw)) {
        throw new NwcPolicyError("INVALID_PARAMS", "amountRaw must be a decimal integer string");
      }
      rawVal = BigInt(params.amountRaw);
    }
    if (hasXno) {
      if (typeof params.amountXno !== "string") {
        throw new NwcPolicyError("INVALID_PARAMS", "amountXno must be a decimal string");
      }
      try {
        xnoVal = xnoToRaw(params.amountXno);
      } catch (err) {
        throw new NwcPolicyError(
          "INVALID_PARAMS",
          err instanceof Error ? err.message : "Invalid amountXno"
        );
      }
    }
    if (rawVal !== undefined && xnoVal !== undefined && rawVal !== xnoVal) {
      throw new NwcPolicyError("INVALID_PARAMS", "amountRaw and amountXno do not match");
    }
    return rawVal ?? xnoVal ?? null;
  }

  /**
   * The money is already sent here, so a full disk must not turn into "payment failed". The
   * reservation stays, with its hash, and reconciling commits it later. A block that is known to be
   * another payment is not a success of this one.
   */
  private commitOrReport(connectionId: string, reservationId: string, hash: string): void {
    let committed = true;
    try {
      committed = this.policy.commitSpend(connectionId, reservationId, hash);
      if (!committed && !this.policy.releaseTakenSpend(connectionId, reservationId)) {
        this.policy.releaseSpend(connectionId, reservationId);
      }
    } catch (err) {
      this.emit({
        type: "request_error",
        connectionId,
        detail: `paid (${hash}) but not recorded yet: ${err instanceof Error ? err.message : "write failed"}`,
      });
    }
    if (!committed) throw new BlockTakenError(hash);
  }

  private async dispatchMethod(
    conn: ConnectionPolicy,
    req: NwcRequestPayload
  ): Promise<Record<string, unknown>> {
    this.policy.assertActiveAndAllowed(conn, req.method);
    const params =
      req.params && typeof req.params === "object" && !Array.isArray(req.params)
        ? req.params
        : {};

    switch (req.method) {
      case "get_info": {
        const pub = this.policy.toPublicConnection(conn);
        return {
          address: this.signer.address,
          connectionId: pub.connectionId,
          methods: pub.methods,
          maxPerTxRaw: pub.maxPerTxRaw,
          maxPerTxXno: pub.maxPerTxXno,
          budgetRaw: pub.budgetRaw,
          budgetXno: pub.budgetXno,
          budgetPeriod: pub.budgetPeriod,
          spentInWindowRaw: pub.spentInWindowRaw,
          spentInWindowXno: pub.spentInWindowXno,
          remainingInWindowRaw: pub.remainingInWindowRaw,
          remainingInWindowXno: pub.remainingInWindowXno,
          ...(pub.allowedRecipients ? { allowedRecipients: pub.allowedRecipients } : {}),
          ...(pub.expiresAt !== undefined ? { expiresAt: pub.expiresAt } : {}),
        };
      }

      case "get_balance": {
        return await this.signer.getBalance();
      }

      case "pay": {
        const to = params.to;
        if (typeof to !== "string" || !isValidNanoAddress(to)) {
          throw new NwcPolicyError("INVALID_PARAMS", "Valid recipient 'to' address is required");
        }
        const amountRaw = this.parseRequestedAmountRaw(params);
        if (amountRaw === null || amountRaw <= 0n) {
          throw new NwcPolicyError("INVALID_PARAMS", "Positive 'amountXno' or 'amountRaw' is required");
        }
        const dest = normalizeNanoAddress(to);
        let idempotencyKey: string | undefined;
        if (params.idempotencyKey !== undefined) {
          if (typeof params.idempotencyKey !== "string") {
            throw new NwcPolicyError("INVALID_PARAMS", "idempotencyKey must be a string");
          }
          const trimmed = params.idempotencyKey.trim();
          if (trimmed.length > 128) {
            throw new NwcPolicyError("INVALID_PARAMS", "idempotencyKey must be <= 128 characters");
          }
          if (trimmed.length > 0) idempotencyKey = trimmed;
        }

        if (idempotencyKey) {
          const prev = this.policy.findByIdempotencyKey(conn.connectionId, idempotencyKey);
          if (prev) {
            if (prev.to !== dest || prev.amountRaw !== amountRaw.toString()) {
              throw new NwcPolicyError(
                "INVALID_PARAMS",
                "idempotencyKey already used with different payment parameters"
              );
            }
            let paid = prev.status === "committed";
            if (!paid) {
              const settled = await this.settlePending(conn.connectionId, prev);
              paid = settled === "confirmed";
              if (settled === "stillPending" || settled === "rejected") {
                // The client is asking for this payment again: offer the network the same block.
                let again = "unknown";
                if (prev.block && this.signer.rebroadcast) {
                  this.policy.syncFromDisk();
                  this.policy.renewSpend(conn.connectionId, prev.id);
                  again = await this.signer.rebroadcast(prev.block);
                }
                if (again !== "confirmed" || !prev.hash) {
                  throw new NwcPolicyError(
                    "OUTCOME_UNKNOWN",
                    "The outcome of the payment with this idempotencyKey is still unknown; do not pay again"
                  );
                }
                this.commitOrReport(conn.connectionId, prev.id, prev.hash);
                paid = true;
              }
            }
            // One for which nothing was ever signed is made anew below.
            if (paid) return this.receipt(conn, prev);
          }
        }

        const reservationId = this.policy.reserveSpend(conn.connectionId, {
          to: dest,
          amountRaw,
          idempotencyKey,
          hashBeforeBroadcast: this.signer.checkBlockStatus !== undefined,
        });
        this.activeReservations.add(reservationId);

        let taken: { error: BlockTakenError; block?: SignedStateBlock } | undefined;
        const send = () =>
          this.signer.send(
            { to: dest, amountRaw },
            {
              assertCanBroadcast: () => {
                this.policy.syncFromDisk();
                this.policy.assertActiveAndAllowed(conn, "pay");
                this.assertNotExpired(req);
              },
              onSignedBlock: (hash, previous, block) => {
                try {
                  this.policy.recordPendingBlock(
                    conn.connectionId,
                    reservationId,
                    hash,
                    previous,
                    block
                  );
                } catch (error) {
                  if (error instanceof BlockTakenError) taken = { error, block };
                  throw error;
                }
              },
            }
          );

        let sent: { hash: string; amountRaw: string; amountXno: string; to: string };
        try {
          sent = await send().catch(async (err) => {
            if (!taken || !(await this.settleBlockOwner(taken.error, taken.block))) throw err;
            return await send();
          });
        } catch (err) {
          // Frees it only if no block was signed. A signed block can be published by any node that
          // got it, whatever that node says, so its amount stays in the budget.
          const freed =
            !(err instanceof AmbiguousBroadcastError) &&
            this.policy.releaseSpend(conn.connectionId, reservationId);
          if (!freed) {
            if (!(err instanceof AmbiguousBroadcastError)) {
              this.policy.rejectSpend(conn.connectionId, reservationId);
            }
            throw new NwcPolicyError(
              "OUTCOME_UNKNOWN",
              "The payment may or may not have been published; do not pay again. Ask again with the same idempotencyKey"
            );
          }
          if (err instanceof NwcPolicyError) throw err;
          const msg = err instanceof Error ? err.message : "Payment failed";
          if (/insufficient/i.test(msg)) {
            throw new NwcPolicyError("INSUFFICIENT_BALANCE", "Insufficient confirmed balance");
          }
          throw err;
        } finally {
          this.activeReservations.delete(reservationId);
        }

        // Separate commit & observer callback from send catch so committed spends are NEVER released.
        this.commitOrReport(conn.connectionId, reservationId, sent.hash);
        const pub = this.policy.toPublicConnection(conn);
        this.emit({
          type: "payment_sent",
          connectionId: conn.connectionId,
          detail: `${sent.amountXno} XNO -> ${sent.to} (${sent.hash})`,
        });
        return {
          ...sent,
          remainingInWindowRaw: pub.remainingInWindowRaw,
          remainingInWindowXno: pub.remainingInWindowXno,
        };
      }

      case "make_invoice": {
        const amountRaw = this.parseRequestedAmountRaw(params);
        if (amountRaw !== null && amountRaw <= 0n) {
          throw new NwcPolicyError("INVALID_PARAMS", "Invoice amount must be positive");
        }
        const nanoUri =
          amountRaw !== null
            ? `nano:${encodeURIComponent(this.signer.address)}?amount=${encodeURIComponent(amountRaw.toString())}`
            : `nano:${encodeURIComponent(this.signer.address)}`;
        return {
          address: this.signer.address,
          nanoUri,
          ...(amountRaw !== null
            ? { amountRaw: amountRaw.toString(), amountXno: rawToXno(amountRaw) }
            : {}),
        };
      }

      case "list_transactions": {
        const rawLimit = typeof params.limit === "number" ? Math.floor(params.limit) : 25;
        const limit = Math.max(1, Math.min(100, Number.isFinite(rawLimit) ? rawLimit : 25));
        const txs = conn.spends
          .filter((s) => s.status === "committed")
          .slice(-limit)
          .reverse()
          .map((s) => ({
            id: s.id,
            ts: s.ts,
            to: s.to,
            amountRaw: s.amountRaw,
            amountXno: rawToXno(s.amountRaw),
            hash: s.hash,
          }));
        return { transactions: txs };
      }

      default:
        throw new NwcPolicyError("POLICY_DENIED", "Unsupported NWC method");
    }
  }

  public async close(): Promise<void> {
    this.closed = true;
    if (this.pollTimer) clearInterval(this.pollTimer);
    if (this.reconcileTimer) clearInterval(this.reconcileTimer);
    // Payments under way finish and answer first; a client without an answer might pay again.
    await Promise.allSettled(Array.from(this.inFlight));
    const sockets = Array.from(this.relays.values()).flat();
    this.relays.clear();
    await Promise.all(sockets.map((s) => s.closeGracefully(CLOSE_FLUSH_MS)));
    if (this.started) this.policy.releaseDaemon();
    this.started = false;
  }
}
