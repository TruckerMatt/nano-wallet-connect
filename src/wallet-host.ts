import { renderSVG } from "uqr";
import WebSocket from "ws";
import {
  assertValidRelayUrl,
  decryptEnvelope,
  encryptEnvelope,
  formatPairingUri,
  generateX25519KeyPair,
} from "./crypto";
import { AmbiguousBroadcastError } from "./nano-signer";
import { NwcPolicyError, NwcPolicyStore } from "./policy";
import {
  ALL_NWC_METHODS,
  isValidNanoAddress,
  normalizeNanoAddress,
  rawToXno,
  UINT_RE,
  xnoToRaw,
  type BudgetPeriod,
  type ConnectionPolicy,
  type NanoSigner,
  type NwcEnvelope,
  type NwcErrorCode,
  type NwcMethod,
  type NwcRequestPayload,
  type NwcResponsePayload,
  type PublicConnectionInfo,
} from "./types";

const MAX_WS_PAYLOAD_BYTES = 32 * 1024;

export interface NwcWalletHostOptions {
  signer: NanoSigner;
  policyStore: NwcPolicyStore;
  defaultRelayUrl?: string;
  nowSeconds?: () => number;
  maxClockSkewSec?: number;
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

interface RelaySocketSlot {
  ws: WebSocket | null;
  reconnectTimer: ReturnType<typeof setTimeout> | null;
  reconnectDelay: number;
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
  private readonly relays = new Map<string, RelaySocketSlot>();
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
    this.onEvent = options.onEvent;
  }

  public start(): void {
    if (this.closed) return;
    this.started = true;
    const active = this.policy.listActive();
    const relayUrls = new Set<string>();
    if (this.defaultRelayUrl) relayUrls.add(this.defaultRelayUrl);
    for (const c of active) relayUrls.add(c.relayUrl);
    for (const url of relayUrls) {
      this.ensureRelayConnected(url);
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

    if (this.started && !this.closed) {
      this.ensureRelayConnected(relayUrl);
      this.sendSubscribe(relayUrl, conn.walletPubHex);
    }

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

    try {
      this.onEvent?.({ type: "connection_created", connectionId: conn.connectionId });
    } catch {
      // Never fail pairing due to observer callback
    }
    return {
      connection: this.policy.toPublicConnection(conn),
      pairingUri,
      qrSvg,
    };
  }

  public async reconcilePendingSpends(connectionId?: string): Promise<{
    confirmed: number;
    released: number;
    stillPending: number;
  }> {
    if (!this.signer.checkBlockStatus) {
      return {
        confirmed: 0,
        released: 0,
        stillPending: this.policy.listPendingSpends(connectionId).length,
      };
    }
    let confirmed = 0;
    let released = 0;
    let stillPending = 0;
    const pending = this.policy.listPendingSpends(connectionId);
    for (const item of pending) {
      if (!item.entry.hash) {
        stillPending++;
        continue;
      }
      const status = await this.signer.checkBlockStatus(item.entry.hash, item.entry.previous);
      if (status === "confirmed") {
        this.policy.commitSpend(item.connectionId, item.entry.id, item.entry.hash);
        confirmed++;
      } else if (status === "rejected") {
        this.policy.releaseSpend(item.connectionId, item.entry.id);
        released++;
      } else {
        stillPending++;
      }
    }
    return { confirmed, released, stillPending };
  }

  public revokeConnection(connectionId: string): PublicConnectionInfo | undefined {
    const conn = this.policy.revoke(connectionId);
    if (!conn) return undefined;
    const slot = this.relays.get(conn.relayUrl);
    if (slot?.ws && slot.ws.readyState === WebSocket.OPEN) {
      try {
        slot.ws.send(JSON.stringify({ action: "unsubscribe", pub: conn.walletPubHex }));
      } catch {
        // Ignore
      }
    }
    // Close relay socket if no active connections remain for it (and not default relay).
    const stillActiveOnRelay = this.policy
      .listActive()
      .some((c) => c.relayUrl === conn.relayUrl);
    if (!stillActiveOnRelay && conn.relayUrl !== this.defaultRelayUrl && slot) {
      if (slot.reconnectTimer) {
        clearTimeout(slot.reconnectTimer);
        slot.reconnectTimer = null;
      }
      if (slot.ws) {
        try {
          slot.ws.close();
        } catch {
          // Ignore
        }
        slot.ws = null;
      }
      this.relays.delete(conn.relayUrl);
    }
    try {
      this.onEvent?.({ type: "connection_revoked", connectionId: conn.connectionId });
    } catch {
      // Ignore observer error
    }
    return this.policy.toPublicConnection(conn);
  }

  public listConnections(): PublicConnectionInfo[] {
    return this.policy.listPublic();
  }

  private getOrCreateSlot(relayUrl: string): RelaySocketSlot {
    let slot = this.relays.get(relayUrl);
    if (!slot) {
      slot = { ws: null, reconnectTimer: null, reconnectDelay: 1000 };
      this.relays.set(relayUrl, slot);
    }
    return slot;
  }

  private sendSubscribe(relayUrl: string, walletPubHex: string): void {
    const slot = this.relays.get(relayUrl);
    if (!slot?.ws || slot.ws.readyState !== WebSocket.OPEN) return;
    try {
      slot.ws.send(JSON.stringify({ action: "subscribe", pub: walletPubHex }));
    } catch {
      // Reconnect handles resubscribe
    }
  }

  private ensureRelayConnected(relayUrl: string): void {
    if (this.closed) return;
    const slot = this.getOrCreateSlot(relayUrl);
    if (slot.ws && (slot.ws.readyState === WebSocket.OPEN || slot.ws.readyState === WebSocket.CONNECTING)) {
      return;
    }

    let ws: WebSocket;
    try {
      ws = new WebSocket(relayUrl, { maxPayload: MAX_WS_PAYLOAD_BYTES });
      slot.ws = ws;
    } catch {
      this.scheduleReconnect(relayUrl, slot);
      return;
    }

    ws.on("open", () => {
      if (this.closed) {
        ws.close();
        return;
      }
      slot.reconnectDelay = 1000;
      const subs = this.policy.listActive().filter((c) => c.relayUrl === relayUrl);
      for (const conn of subs) {
        this.sendSubscribe(relayUrl, conn.walletPubHex);
      }
    });

    ws.on("message", (data, isBinary) => {
      if (this.closed || isBinary) return;
      let msg: unknown;
      try {
        const text = typeof data === "string" ? data : data.toString("utf8");
        msg = JSON.parse(text);
      } catch {
        return;
      }
      if (!msg || typeof msg !== "object") return;
      const obj = msg as { type?: unknown; envelope?: unknown };
      if (obj.type !== "envelope" || !obj.envelope) return;

      const task = this.handleEnvelope(relayUrl, obj.envelope).catch(() => {});
      this.inFlight.add(task);
      void task.finally(() => this.inFlight.delete(task));
    });

    ws.on("close", () => {
      if (slot.ws === ws) slot.ws = null;
      if (this.relays.get(relayUrl) !== slot) return;
      this.scheduleReconnect(relayUrl, slot);
    });

    ws.on("error", () => {
      // close event handles reconnect
    });
  }

  private scheduleReconnect(relayUrl: string, slot: RelaySocketSlot): void {
    if (this.closed || slot.reconnectTimer) return;
    const hasActive =
      relayUrl === this.defaultRelayUrl ||
      this.policy.listActive().some((c) => c.relayUrl === relayUrl);
    if (!hasActive) return;
    const delay = slot.reconnectDelay;
    slot.reconnectDelay = Math.min(30_000, slot.reconnectDelay * 2);
    slot.reconnectTimer = setTimeout(() => {
      slot.reconnectTimer = null;
      this.ensureRelayConnected(relayUrl);
    }, delay);
    slot.reconnectTimer.unref?.();
  }

  private sendEncryptedResponse(
    conn: ConnectionPolicy,
    reqId: string,
    payload: NwcResponsePayload
  ): void {
    const slot = this.relays.get(conn.relayUrl);
    if (!slot?.ws || slot.ws.readyState !== WebSocket.OPEN) return;
    try {
      const env = encryptEnvelope({
        privHex: conn.walletPrivHex,
        fromPubHex: conn.walletPubHex,
        toPubHex: conn.clientPubHex,
        dir: "res",
        id: reqId,
        ts: this.nowSeconds(),
        payload,
      });
      slot.ws.send(JSON.stringify({ action: "send", envelope: env }));
    } catch {
      // Ignore send failure on closing socket
    }
  }

  private async handleEnvelope(relayUrl: string, rawEnvelope: unknown): Promise<void> {
    if (!rawEnvelope || typeof rawEnvelope !== "object" || Array.isArray(rawEnvelope)) return;
    const partial = rawEnvelope as Partial<NwcEnvelope>;
    if (typeof partial.to !== "string") return;

    // Pick up any external CLI revocation or newly paired connection; fail closed on disk errors.
    try {
      const added = this.policy.syncFromDisk();
      const now = this.nowSeconds();
      for (const id of added) {
        const c = this.policy.get(id);
        if (
          c &&
          !c.revoked &&
          (c.expiresAt === undefined || now < c.expiresAt) &&
          this.started &&
          !this.closed
        ) {
          this.ensureRelayConnected(c.relayUrl);
          this.sendSubscribe(c.relayUrl, c.walletPubHex);
        }
      }
    } catch (err) {
      try {
        this.onEvent?.({
          type: "request_error",
          connectionId: "system",
          detail: `syncFromDisk failed: ${err instanceof Error ? err.message : "unknown"}`,
        });
      } catch {
        // Ignore observer error
      }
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

    if (!req || typeof req !== "object" || typeof req.method !== "string") {
      this.sendEncryptedResponse(conn, env.id, {
        error: { code: "INVALID_PARAMS", message: "Invalid request payload" },
      });
      return;
    }

    await this.policy.withConnectionLock(conn.connectionId, async () => {
      if (this.closed) return;
      try {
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
        try {
          this.onEvent?.({
            type: "request_error",
            connectionId: conn.connectionId,
            detail: `${code}: ${err instanceof Error ? err.message : "Wallet error"}`,
          });
        } catch {
          // Ignore observer error
        }
        this.sendEncryptedResponse(conn, env.id, {
          resultType: req.method,
          error: { code, message: clientMessage },
        });
      }
    });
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
            if (prev.status === "pending") {
              throw new NwcPolicyError(
                "POLICY_DENIED",
                "Payment with this idempotencyKey is currently pending or awaiting reconciliation"
              );
            }
            const pub = this.policy.toPublicConnection(conn);
            return {
              hash: prev.hash,
              to: prev.to,
              amountRaw: prev.amountRaw,
              amountXno: rawToXno(prev.amountRaw),
              idempotentReplay: true,
              remainingInWindowRaw: pub.remainingInWindowRaw,
              remainingInWindowXno: pub.remainingInWindowXno,
            };
          }
        }

        const reservationId = this.policy.reserveSpend(conn.connectionId, {
          to: dest,
          amountRaw,
          idempotencyKey,
        });

        let sent: { hash: string; amountRaw: string; amountXno: string; to: string };
        try {
          sent = await this.signer.send(
            { to: dest, amountRaw },
            {
              assertCanBroadcast: () => {
                this.policy.syncFromDisk();
                this.policy.assertActiveAndAllowed(conn, "pay");
              },
              onSignedBlock: (hash, previous) => {
                this.policy.recordPendingBlock(conn.connectionId, reservationId, hash, previous);
              },
            }
          );
        } catch (err) {
          // On ambiguous broadcast outcomes, KEEP the reservation pending to prevent double-pay.
          if (err instanceof AmbiguousBroadcastError) {
            throw new NwcPolicyError("INTERNAL_ERROR", "Broadcast outcome ambiguous; reservation held");
          }
          this.policy.releaseSpend(conn.connectionId, reservationId);
          if (err instanceof NwcPolicyError) throw err;
          const msg = err instanceof Error ? err.message : "Payment failed";
          if (/insufficient/i.test(msg)) {
            throw new NwcPolicyError("INSUFFICIENT_BALANCE", "Insufficient confirmed balance");
          }
          throw err;
        }

        // Separate commit & observer callback from send catch so committed spends are NEVER released.
        this.policy.commitSpend(conn.connectionId, reservationId, sent.hash);
        const pub = this.policy.toPublicConnection(conn);
        try {
          this.onEvent?.({
            type: "payment_sent",
            connectionId: conn.connectionId,
            detail: `${sent.amountXno} XNO -> ${sent.to} (${sent.hash})`,
          });
        } catch {
          // Ignore observer error
        }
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
    for (const slot of this.relays.values()) {
      if (slot.reconnectTimer) {
        clearTimeout(slot.reconnectTimer);
        slot.reconnectTimer = null;
      }
      if (slot.ws) {
        try {
          slot.ws.terminate();
        } catch {
          // Ignore
        }
        slot.ws = null;
      }
    }
    this.relays.clear();
    if (this.inFlight.size > 0) {
      await Promise.allSettled(Array.from(this.inFlight));
    }
  }
}
