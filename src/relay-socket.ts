import WebSocket from "ws";
import { startHeartbeat } from "./heartbeat";

const MAX_WS_PAYLOAD_BYTES = 32 * 1024;
/** Kept under the 30 messages per second that relays allow by default. */
const SEND_PER_SEC = 20;
const SEND_BURST = 10;
const ACK_TIMEOUT_MS = 5_000;
const QUEUED_RESPONSE_TTL_MS = 60_000;
const MAX_QUEUED_RESPONSES = 256;

/** Subscriptions per socket every relay must allow (SPEC section 3). */
export const SUBS_PER_SOCKET = 64;

/**
 * One wallet-host socket to a relay. Keeps its subscriptions alive: paces them under the relay's
 * rate limit, repeats any the relay did not acknowledge, and reconnects with backoff.
 */
export class RelaySocket {
  private readonly subs = new Map<string, { acked: boolean; sentAt: number }>();
  private readonly outbox: Array<{ text: string; expiresAt: number }> = [];
  private ws: WebSocket | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private reconnectDelay = 1000;
  private pumpTimer: ReturnType<typeof setTimeout> | null = null;
  private tokens = SEND_BURST;
  private refilledAt = Date.now();
  private closed = false;

  constructor(
    private readonly url: string,
    private readonly heartbeatMs: number,
    private readonly onEnvelope: (envelope: unknown) => void,
    private readonly onProblem: (detail: string) => void
  ) {
    this.connect();
  }

  public get size(): number {
    return this.subs.size;
  }

  public pubs(): string[] {
    return Array.from(this.subs.keys());
  }

  public subscribe(pub: string): void {
    if (this.subs.has(pub)) return;
    this.subs.set(pub, { acked: false, sentAt: 0 });
    this.pump();
  }

  public unsubscribe(pub: string): void {
    if (!this.subs.delete(pub)) return;
    if (this.isOpen()) this.send({ action: "unsubscribe", pub });
  }

  public send(message: unknown): void {
    if (this.outbox.length >= MAX_QUEUED_RESPONSES) this.outbox.shift();
    this.outbox.push({
      text: JSON.stringify(message),
      expiresAt: Date.now() + QUEUED_RESPONSE_TTL_MS,
    });
    this.pump();
  }

  public close(): void {
    this.closed = true;
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    if (this.pumpTimer) clearTimeout(this.pumpTimer);
    this.ws?.terminate();
    this.ws = null;
  }

  /** Delivers what is queued, then closes. Gives up after `timeoutMs`. */
  public async closeGracefully(timeoutMs: number): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while (this.outbox.length > 0 && !this.closed && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 10));
    }
    const ws = this.ws;
    if (ws && this.isOpen() && !this.closed) {
      this.closed = true;
      // The relay answers the close frame only after it has read everything sent before it.
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, Math.max(0, deadline - Date.now()));
        ws.once("close", () => {
          clearTimeout(timer);
          resolve();
        });
        ws.close();
      });
    }
    this.close();
  }

  private isOpen(): boolean {
    return this.ws?.readyState === WebSocket.OPEN;
  }

  private connect(): void {
    if (this.closed) return;
    let ws: WebSocket;
    try {
      ws = new WebSocket(this.url, { maxPayload: MAX_WS_PAYLOAD_BYTES });
    } catch {
      this.scheduleReconnect();
      return;
    }
    this.ws = ws;
    ws.on("open", () => {
      if (this.closed) {
        ws.terminate();
        return;
      }
      startHeartbeat(ws, this.heartbeatMs);
      this.reconnectDelay = 1000;
      this.tokens = SEND_BURST;
      this.refilledAt = Date.now();
      for (const sub of this.subs.values()) {
        sub.acked = false;
        sub.sentAt = 0;
      }
      this.pump();
    });
    ws.on("message", (data, isBinary) => {
      if (this.closed || isBinary) return;
      let msg: { type?: unknown; pub?: unknown; envelope?: unknown; code?: unknown } | null;
      try {
        msg = JSON.parse(data.toString()) as typeof msg;
      } catch {
        return;
      }
      if (!msg || typeof msg !== "object") return;
      if (msg.type === "subscribed" && typeof msg.pub === "string") {
        const sub = this.subs.get(msg.pub.toLowerCase());
        if (sub) sub.acked = true;
      } else if (msg.type === "envelope" && msg.envelope) {
        this.onEnvelope(msg.envelope);
      } else if (msg.type === "error") {
        if (msg.code === "RATE_LIMITED") this.tokens = 0;
        this.onProblem(`relay ${this.url} answered ${String(msg.code).slice(0, 40)}`);
      }
    });
    ws.on("close", () => {
      if (this.ws === ws) this.ws = null;
      this.scheduleReconnect();
    });
    ws.on("error", () => {
      // The close event handles reconnecting
    });
  }

  private scheduleReconnect(): void {
    if (this.closed || this.reconnectTimer) return;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.connect();
    }, this.reconnectDelay);
    this.reconnectDelay = Math.min(30_000, this.reconnectDelay * 2);
  }

  /** Sends what the pace allows: answers first, then subscriptions without an acknowledgement. */
  private pump(): void {
    if (this.closed || !this.isOpen()) return;
    const now = Date.now();
    this.tokens = Math.min(
      SEND_BURST,
      this.tokens + ((now - this.refilledAt) / 1000) * SEND_PER_SEC
    );
    this.refilledAt = now;
    let waiting = false;
    for (;;) {
      while (this.outbox.length > 0 && this.outbox[0].expiresAt < now) this.outbox.shift();
      let text = this.outbox[0]?.text;
      let due: { pub: string; sub: { sentAt: number } } | undefined;
      if (text === undefined) {
        for (const [pub, sub] of this.subs) {
          if (!sub.acked && now - sub.sentAt >= ACK_TIMEOUT_MS) {
            due = { pub, sub };
            text = JSON.stringify({ action: "subscribe", pub });
            break;
          }
        }
      }
      if (text === undefined) break;
      if (this.tokens < 1) {
        waiting = true;
        break;
      }
      this.tokens -= 1;
      if (due) due.sub.sentAt = now;
      else this.outbox.shift();
      this.ws!.send(text, () => {
        // A failed send closes the socket
      });
    }
    if (this.pumpTimer) {
      clearTimeout(this.pumpTimer);
      this.pumpTimer = null;
    }
    const unacked = Array.from(this.subs.values()).some((s) => !s.acked);
    if (waiting || unacked) {
      this.pumpTimer = setTimeout(() => this.pump(), waiting ? 1000 / SEND_PER_SEC : 1000);
    }
  }
}
