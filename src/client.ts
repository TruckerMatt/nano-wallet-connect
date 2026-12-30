import { randomBytes } from "node:crypto";
import WebSocket from "ws";
import { decryptEnvelope, encryptEnvelope, parsePairingUri } from "./crypto";
import { startHeartbeat } from "./heartbeat";
import type {
  NwcEnvelope,
  NwcErrorCode,
  NwcMethod,
  NwcResponsePayload,
} from "./types";

const MAX_WS_PAYLOAD_BYTES = 32 * 1024;

export class NwcClientError extends Error {
  public readonly code: NwcErrorCode;
  /** On a failed `pay`: the key that makes a retry safe, whether you passed it or it was generated. */
  public readonly idempotencyKey?: string;
  constructor(code: NwcErrorCode, message: string, idempotencyKey?: string) {
    super(message);
    this.code = code;
    this.idempotencyKey = idempotencyKey;
  }
}

export interface NwcClientOptions {
  pairingUri: string;
  timeoutMs?: number;
  maxClockSkewSec?: number;
  nowSeconds?: () => number;
}

interface PendingCall {
  method: NwcMethod;
  resolve: (value: Record<string, unknown>) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

/**
 * E2E-encrypted Nano Wallet Connect client.
 * Keeps pairing secret strictly inside `#clientPrivHex` and never leaks it in `toJSON()`.
 */
export class NwcClient {
  readonly #clientPrivHex: string;
  public readonly clientPubHex: string;
  public readonly walletPubHex: string;
  public readonly relayUrl: string;
  public readonly name?: string;
  private readonly timeoutMs: number;
  private readonly maxClockSkewSec: number;
  private readonly nowSeconds: () => number;
  private ws: WebSocket | null = null;
  private connectPromise: Promise<void> | null = null;
  private connectTimer: ReturnType<typeof setTimeout> | null = null;
  private readonly pending = new Map<string, PendingCall>();
  private closed = false;

  constructor(options: NwcClientOptions) {
    const parsed = parsePairingUri(options.pairingUri);
    this.#clientPrivHex = parsed.clientPrivHex;
    this.clientPubHex = parsed.clientPubHex;
    this.walletPubHex = parsed.walletPubHex;
    this.relayUrl = parsed.relayUrl;
    this.name = parsed.name;
    this.timeoutMs = options.timeoutMs ?? 15_000;
    this.maxClockSkewSec = options.maxClockSkewSec ?? 120;
    this.nowSeconds = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
  }

  public toJSON() {
    return {
      walletPubHex: this.walletPubHex,
      clientPubHex: this.clientPubHex,
      relayUrl: this.relayUrl,
      ...(this.name ? { name: this.name } : {}),
    };
  }

  public connect(): Promise<void> {
    if (this.closed) return Promise.reject(new Error("NwcClient is closed"));
    if (this.ws && this.ws.readyState === WebSocket.OPEN && this.connectPromise === null) {
      return Promise.resolve();
    }
    if (this.connectPromise) return this.connectPromise;

    this.connectPromise = new Promise<void>((resolve, reject) => {
      let subscribed = false;
      const ws = new WebSocket(this.relayUrl, { maxPayload: MAX_WS_PAYLOAD_BYTES });
      this.ws = ws;

      const failConnect = (err: Error) => {
        if (this.ws !== ws || subscribed) return;
        this.connectPromise = null;
        reject(err);
      };

      const timer = setTimeout(() => {
        if (this.ws !== ws) return;
        this.connectTimer = null;
        failConnect(new NwcClientError("TIMEOUT", "Timed out connecting to NWC relay"));
        try {
          ws.terminate();
        } catch {
          // Ignore
        }
      }, this.timeoutMs);
      timer.unref?.();
      this.connectTimer = timer;

      ws.on("open", () => {
        if (this.ws !== ws) return;
        startHeartbeat(ws);
        try {
          ws.send(JSON.stringify({ action: "subscribe", pub: this.clientPubHex }));
        } catch (err) {
          clearTimeout(timer);
          failConnect(err instanceof Error ? err : new Error("Failed to subscribe on relay"));
        }
      });

      ws.on("message", (data, isBinary) => {
        if (this.ws !== ws || isBinary) return;
        let msg: unknown;
        try {
          const text = typeof data === "string" ? data : data.toString("utf8");
          msg = JSON.parse(text);
        } catch {
          return;
        }
        if (!msg || typeof msg !== "object") return;
        const obj = msg as { type?: unknown; pub?: unknown; envelope?: unknown };
        if (obj.type === "subscribed" && obj.pub === this.clientPubHex && !subscribed) {
          subscribed = true;
          clearTimeout(timer);
          if (this.connectTimer === timer) this.connectTimer = null;
          this.connectPromise = null;
          resolve();
          return;
        }
        if (obj.type === "envelope" && obj.envelope) {
          this.handleEnvelope(obj.envelope);
        }
      });

      ws.on("error", (err) => {
        if (this.ws !== ws) return;
        clearTimeout(timer);
        failConnect(err instanceof Error ? err : new Error("Relay WebSocket error"));
      });

      ws.on("close", () => {
        clearTimeout(timer);
        if (this.ws !== ws) return;
        this.ws = null;
        failConnect(new Error("Relay WebSocket closed before subscribing"));
        this.rejectAllPending(new Error("Relay WebSocket disconnected"));
      });
    });

    return this.connectPromise;
  }

  private handleEnvelope(rawEnvelope: unknown): void {
    let payload: NwcResponsePayload;
    let env: NwcEnvelope;
    try {
      payload = decryptEnvelope<NwcResponsePayload>({
        privHex: this.#clientPrivHex,
        expectedFromPubHex: this.walletPubHex,
        expectedToPubHex: this.clientPubHex,
        expectedDir: "res",
        envelope: rawEnvelope,
      });
      env = rawEnvelope as NwcEnvelope;
    } catch {
      return;
    }

    const pending = this.pending.get(env.id);
    if (!pending) return;
    // An answer that cannot be used says nothing about whether a payment was made. Wallets up to
    // v0.1.0 also answer REPLAY_DETECTED to a second delivery of a request that they did execute.
    const fail = (code: NwcErrorCode, message: string, unusable = true) =>
      pending.reject(
        new NwcClientError(unusable && pending.method === "pay" ? "OUTCOME_UNKNOWN" : code, message)
      );

    const now = this.nowSeconds();
    if (Math.abs(now - env.ts) > this.maxClockSkewSec) {
      this.pending.delete(env.id);
      clearTimeout(pending.timer);
      fail("REPLAY_DETECTED", "Response timestamp outside clock-skew window");
      return;
    }

    this.pending.delete(env.id);
    clearTimeout(pending.timer);

    if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
      fail("INTERNAL_ERROR", "Malformed wallet response");
      return;
    }
    if (payload.resultType !== undefined && payload.resultType !== pending.method) {
      fail("INTERNAL_ERROR", "Response resultType mismatch");
      return;
    }
    if (payload.error !== undefined) {
      const errObj = payload.error as unknown;
      if (
        errObj &&
        typeof errObj === "object" &&
        typeof (errObj as { code?: unknown }).code === "string" &&
        typeof (errObj as { message?: unknown }).message === "string"
      ) {
        const { code, message } = errObj as { code: NwcErrorCode; message: string };
        fail(code, message, code === "REPLAY_DETECTED");
      } else {
        fail("INTERNAL_ERROR", "Malformed wallet error object");
      }
      return;
    }
    if (!payload.result || typeof payload.result !== "object" || Array.isArray(payload.result)) {
      fail("INTERNAL_ERROR", "Malformed wallet result object");
      return;
    }
    pending.resolve(payload.result);
  }

  public async request(
    method: NwcMethod,
    params?: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    await this.connect();
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      throw new NwcClientError("TIMEOUT", "Not connected to NWC relay");
    }

    const id = randomBytes(16).toString("hex");
    const now = this.nowSeconds();
    const env = encryptEnvelope({
      privHex: this.#clientPrivHex,
      fromPubHex: this.clientPubHex,
      toPubHex: this.walletPubHex,
      dir: "req",
      id,
      ts: now,
      payload: {
        method,
        ...(params ? { params } : {}),
        // After our timeout nobody is waiting any more, so the wallet must not start by then.
        expiresAt: now + Math.ceil(this.timeoutMs / 1000),
      },
    });

    return new Promise<Record<string, unknown>>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new NwcClientError("TIMEOUT", `NWC request "${method}" timed out`));
      }, this.timeoutMs);

      this.pending.set(id, { method, resolve, reject, timer });
      try {
        this.ws!.send(JSON.stringify({ action: "send", envelope: env }));
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(err instanceof Error ? err : new Error("Failed to send NWC request"));
      }
    });
  }

  public getInfo() {
    return this.request("get_info");
  }

  public getBalance() {
    return this.request("get_balance");
  }

  /**
   * Pays once per idempotency key; a random key is used when none is given. A failure carries the
   * key as `err.idempotencyKey`. With code TIMEOUT or OUTCOME_UNKNOWN the payment may have been
   * made: call `pay` again only with that key.
   */
  public async pay(params: {
    to: string;
    amountXno?: string;
    amountRaw?: string;
    idempotencyKey?: string;
  }): Promise<Record<string, unknown>> {
    const idempotencyKey =
      params.idempotencyKey?.trim() || `auto_${randomBytes(16).toString("hex")}`;
    // A failure to connect is reported as it is: nothing was asked of the wallet yet.
    await this.connect();
    try {
      return await this.request("pay", { ...params, idempotencyKey });
    } catch (err) {
      const code = err instanceof NwcClientError ? err.code : "OUTCOME_UNKNOWN";
      const message = err instanceof Error ? err.message : String(err);
      const unknown = code === "TIMEOUT" || code === "OUTCOME_UNKNOWN";
      throw new NwcClientError(
        code,
        unknown
          ? `${message}. The payment may have been made; retry only with idempotency key ${idempotencyKey}`
          : message,
        idempotencyKey
      );
    }
  }

  public makeInvoice(params?: { amountXno?: string; amountRaw?: string }) {
    return this.request("make_invoice", params);
  }

  public listTransactions(limit = 25) {
    return this.request("list_transactions", { limit });
  }

  private rejectAllPending(err: Error): void {
    for (const [id, p] of this.pending.entries()) {
      clearTimeout(p.timer);
      p.reject(err);
      this.pending.delete(id);
    }
  }

  public close(): void {
    this.closed = true;
    if (this.connectTimer) {
      clearTimeout(this.connectTimer);
      this.connectTimer = null;
    }
    this.connectPromise = null;
    this.rejectAllPending(new Error("NwcClient closed"));
    if (this.ws) {
      try {
        this.ws.terminate();
      } catch {
        // Ignore
      }
      this.ws = null;
    }
  }
}
