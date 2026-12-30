import http, { type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import WebSocket, { WebSocketServer } from "ws";
import { isValidNwcEnvelope } from "./crypto";
import { DEFAULT_HEARTBEAT_MS, startHeartbeat } from "./heartbeat";
import { HEX_64_RE, type NwcEnvelope } from "./types";

const DEFAULT_MAX_PAYLOAD_BYTES = 16 * 1024;
const DEFAULT_BUFFER_TTL_MS = 60_000;
const DEFAULT_MAX_BUFFERED_PER_KEY = 16;
const DEFAULT_MAX_BUFFERED_KEYS = 256;
const DEFAULT_MAX_TOTAL_BUFFER_BYTES = 8 * 1024 * 1024;
const DEFAULT_MAX_SUBS_PER_SOCKET = 64;
const DEFAULT_MAX_CONNECTIONS = 256;
const DEFAULT_MAX_CONNECTIONS_PER_IP = 32;
const DEFAULT_RATE_LIMIT_PER_SEC = 30;
const MAX_SOCKET_BUFFERED_AMOUNT = 256 * 1024;
const MAX_ENVELOPE_CLOCK_SKEW_SEC = 300;

export interface NwcRelayOptions {
  host?: string;
  port?: number;
  maxPayloadBytes?: number;
  bufferTtlMs?: number;
  maxBufferedPerKey?: number;
  maxBufferedKeys?: number;
  maxTotalBufferBytes?: number;
  maxSubsPerSocket?: number;
  maxConnections?: number;
  maxConnectionsPerIp?: number;
  rateLimitPerSec?: number;
  /**
   * Count connections by the last X-Forwarded-For address, the one the reverse proxy itself added.
   * Enable only when clients cannot reach the relay except through that proxy (default false).
   */
  trustProxy?: boolean;
  /** Public host names the reverse proxy passes on in the Host header. */
  allowedHosts?: string[];
  heartbeatMs?: number;
  nowMs?: () => number;
}

export interface NwcRelayInstance {
  readonly host: string;
  readonly port: number;
  readonly url: string;
  readonly httpUrl: string;
  close(): Promise<void>;
}

function formatHostForUrl(host: string): string {
  return host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
}

function isLoopbackHostname(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return h === "localhost" || h === "127.0.0.1" || h === "[::1]" || h === "::1";
}

function requestHostname(req: IncomingMessage): string | null {
  if (typeof req.headers.host !== "string" || !req.headers.host.trim()) return null;
  try {
    return new URL(`http://${req.headers.host}`).hostname.toLowerCase();
  } catch {
    return null;
  }
}

function getClientIp(req: IncomingMessage, trustProxy: boolean): string {
  if (trustProxy) {
    // Earlier entries come from the client and can be anything.
    const last = String(req.headers["x-forwarded-for"] ?? "").split(",").pop()!.trim();
    if (last) return last.toLowerCase();
  }
  return req.socket.remoteAddress ?? "unknown";
}

function isLoopbackOrigin(req: IncomingMessage): boolean {
  const origin = req.headers.origin;
  if (origin === undefined) return true;
  try {
    return isLoopbackHostname(new URL(origin).hostname);
  } catch {
    return false;
  }
}

function isValidRequestPath(rawUrl: string | undefined): boolean {
  const u = rawUrl ?? "/";
  return u.startsWith("/") && !u.startsWith("//");
}

interface BufferedEnvelope {
  envelope: NwcEnvelope;
  dedupKey: string;
  approxBytes: number;
  expiresAtMs: number;
  /** Address of the socket that sent it. */
  source: string;
}

interface SocketState {
  ip: string;
  subs: Set<string>;
  replayedKeys: Set<string>;
  tokens: number;
  lastRefillMs: number;
}

/**
 * Lightweight, zero-knowledge encrypted WebSocket relay for Nano Wallet Connect.
 * Routes opaque AES-256-GCM envelopes by recipient X25519 pubkey (`to`).
 * Buffered envelopes are bounded by global byte cap and non-destructive on read.
 */
export async function createNwcRelay(
  options: NwcRelayOptions = {}
): Promise<NwcRelayInstance> {
  const host = options.host ?? "127.0.0.1";
  const port = options.port ?? 4040;
  const maxPayloadBytes = options.maxPayloadBytes ?? DEFAULT_MAX_PAYLOAD_BYTES;
  const bufferTtlMs = options.bufferTtlMs ?? DEFAULT_BUFFER_TTL_MS;
  const maxBufferedPerKey = options.maxBufferedPerKey ?? DEFAULT_MAX_BUFFERED_PER_KEY;
  const maxBufferedKeys = options.maxBufferedKeys ?? DEFAULT_MAX_BUFFERED_KEYS;
  const maxTotalBufferBytes = options.maxTotalBufferBytes ?? DEFAULT_MAX_TOTAL_BUFFER_BYTES;
  const maxSubsPerSocket = options.maxSubsPerSocket ?? DEFAULT_MAX_SUBS_PER_SOCKET;
  const maxConnections = options.maxConnections ?? DEFAULT_MAX_CONNECTIONS;
  const maxConnectionsPerIp = options.maxConnectionsPerIp ?? DEFAULT_MAX_CONNECTIONS_PER_IP;
  const rateLimitPerSec = options.rateLimitPerSec ?? DEFAULT_RATE_LIMIT_PER_SEC;
  const trustProxy = options.trustProxy === true;
  const allowedHosts = new Set(
    (options.allowedHosts ?? []).map((h) => h.trim().toLowerCase()).filter(Boolean)
  );
  const heartbeatMs = options.heartbeatMs ?? DEFAULT_HEARTBEAT_MS;
  const nowMs = options.nowMs ?? (() => Date.now());
  const boundToLoopback = isLoopbackHostname(host);
  const checkHost = boundToLoopback || allowedHosts.size > 0;

  /** Refuses DNS rebinding, and web pages reaching a local relay through its loopback name. */
  const isAllowedRequest = (req: IncomingMessage, checkOrigin: boolean): boolean => {
    if (!checkHost) return true;
    const name = requestHostname(req);
    if (name === null) return false;
    if (allowedHosts.has(name)) return true;
    return isLoopbackHostname(name) && (!checkOrigin || isLoopbackOrigin(req));
  };

  const subscribersByPub = new Map<string, Set<WebSocket>>();
  const socketStates = new Map<WebSocket, SocketState>();
  const connectionsByIp = new Map<string, number>();
  const buffersByPub = new Map<string, BufferedEnvelope[]>();
  let totalBufferBytes = 0;

  const pruneBuffers = (now: number) => {
    for (const [pub, entries] of buffersByPub.entries()) {
      let removedBytes = 0;
      const fresh: BufferedEnvelope[] = [];
      for (const e of entries) {
        if (e.expiresAtMs > now) fresh.push(e);
        else removedBytes += e.approxBytes;
      }
      totalBufferBytes = Math.max(0, totalBufferBytes - removedBytes);
      if (fresh.length === 0) {
        buffersByPub.delete(pub);
      } else if (fresh.length !== entries.length) {
        buffersByPub.set(pub, fresh);
      }
    }
  };

  /**
   * Makes room by dropping the oldest envelope of the address that holds the most, so that somebody
   * flooding the relay (or one known key) pushes out their own envelopes and not other people's.
   */
  const evictOne = (incomingSource: string, onlyPub?: string) => {
    const scope: Array<[string, BufferedEnvelope[]]> =
      onlyPub === undefined
        ? Array.from(buffersByPub.entries())
        : [[onlyPub, buffersByPub.get(onlyPub) ?? []]];
    const counts = new Map<string, number>();
    for (const [, entries] of scope) {
      for (const e of entries) counts.set(e.source, (counts.get(e.source) ?? 0) + 1);
    }
    let heaviest = incomingSource;
    for (const [source, n] of counts) {
      if (n > (counts.get(heaviest) ?? 0)) heaviest = source;
    }
    let victimPub: string | undefined;
    let victim: BufferedEnvelope | undefined;
    for (const [pub, entries] of scope) {
      const oldest = entries.find((e) => e.source === heaviest);
      if (oldest && (!victim || oldest.expiresAtMs < victim.expiresAtMs)) {
        victim = oldest;
        victimPub = pub;
      }
    }
    if (!victim || victimPub === undefined) return;
    const rest = buffersByPub.get(victimPub)!.filter((e) => e !== victim);
    if (rest.length > 0) buffersByPub.set(victimPub, rest);
    else buffersByPub.delete(victimPub);
    totalBufferBytes = Math.max(0, totalBufferBytes - victim.approxBytes);
  };

  const cleanupTimer = setInterval(() => pruneBuffers(nowMs()), Math.min(30_000, bufferTtlMs));
  cleanupTimer.unref?.();

  const sendJsonWs = (ws: WebSocket, obj: unknown) => {
    if (ws.readyState !== WebSocket.OPEN) return;
    if (ws.bufferedAmount > MAX_SOCKET_BUFFERED_AMOUNT) {
      try {
        ws.terminate();
      } catch {
        // Ignore
      }
      return;
    }
    try {
      ws.send(JSON.stringify(obj), (err) => {
        if (err) {
          try {
            ws.terminate();
          } catch {
            // Ignore
          }
        }
      });
    } catch {
      // Ignore send failure on closing socket
    }
  };

  const consumeToken = (state: SocketState, now: number): boolean => {
    const elapsedSec = Math.max(0, (now - state.lastRefillMs) / 1000);
    if (elapsedSec > 0) {
      state.tokens = Math.min(rateLimitPerSec, state.tokens + elapsedSec * rateLimitPerSec);
      state.lastRefillMs = now;
    }
    if (state.tokens < 1) return false;
    state.tokens -= 1;
    return true;
  };

  const removeSub = (ws: WebSocket, pub: string) => {
    const state = socketStates.get(ws);
    state?.subs.delete(pub);
    const set = subscribersByPub.get(pub);
    if (set) {
      set.delete(ws);
      if (set.size === 0) subscribersByPub.delete(pub);
    }
  };

  const httpServer = http.createServer((req: IncomingMessage, res: ServerResponse) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("Cache-Control", "no-store");

    if (!isAllowedRequest(req, false)) {
      res.writeHead(403, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ error: "Invalid Host header (DNS rebinding protection)" }));
      return;
    }
    if (!isValidRequestPath(req.url)) {
      res.writeHead(400, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ error: "Invalid request URL" }));
      return;
    }
    const urlPath = (req.url ?? "/").split("?")[0];
    if (req.method === "GET" && urlPath === "/health") {
      res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
      res.end(
        JSON.stringify({
          ok: true,
          service: "nano-wallet-connect-relay",
          connections: socketStates.size,
          subscribedKeys: subscribersByPub.size,
          bufferedKeys: buffersByPub.size,
          bufferedBytes: totalBufferBytes,
        })
      );
      return;
    }

    res.writeHead(404, { "Content-Type": "application/json; charset=utf-8" });
    res.end(JSON.stringify({ error: "Not found" }));
  });
  httpServer.headersTimeout = 15_000;
  httpServer.requestTimeout = 30_000;

  const wss = new WebSocketServer({
    noServer: true,
    maxPayload: maxPayloadBytes,
  });

  httpServer.on("upgrade", (req, socket, head) => {
    socket.on("error", () => {});
    if (!isValidRequestPath(req.url)) {
      socket.write("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }
    if (!isAllowedRequest(req, true)) {
      socket.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }
    const ip = getClientIp(req, trustProxy);
    const ipCount = connectionsByIp.get(ip) ?? 0;
    if (socketStates.size >= maxConnections || ipCount >= maxConnectionsPerIp) {
      socket.write("HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }
    wss.handleUpgrade(req, socket, head, (ws) => {
      wss.emit("connection", ws, req);
    });
  });

  wss.on("connection", (ws, req) => {
    const ip = getClientIp(req, trustProxy);
    connectionsByIp.set(ip, (connectionsByIp.get(ip) ?? 0) + 1);
    const state: SocketState = {
      ip,
      subs: new Set(),
      replayedKeys: new Set(),
      tokens: rateLimitPerSec,
      lastRefillMs: nowMs(),
    };
    socketStates.set(ws, state);
    startHeartbeat(ws, heartbeatMs);

    ws.on("message", (data, isBinary) => {
      if (isBinary) {
        sendJsonWs(ws, { type: "error", code: "BINARY_NOT_ALLOWED", message: "Text JSON frames only" });
        return;
      }
      const now = nowMs();
      if (!consumeToken(state, now)) {
        sendJsonWs(ws, { type: "error", code: "RATE_LIMITED", message: "Rate limit exceeded" });
        return;
      }

      let msg: unknown;
      try {
        const text = typeof data === "string" ? data : data.toString("utf8");
        msg = JSON.parse(text);
      } catch {
        sendJsonWs(ws, { type: "error", code: "INVALID_JSON", message: "Invalid JSON payload" });
        return;
      }
      if (!msg || typeof msg !== "object" || Array.isArray(msg)) {
        sendJsonWs(ws, { type: "error", code: "INVALID_MESSAGE", message: "Expected JSON object" });
        return;
      }

      const obj = msg as { action?: unknown; pub?: unknown; envelope?: unknown };

      if (obj.action === "ping") {
        sendJsonWs(ws, { type: "pong" });
        return;
      }

      if (obj.action === "subscribe") {
        if (typeof obj.pub !== "string" || !HEX_64_RE.test(obj.pub)) {
          sendJsonWs(ws, { type: "error", code: "INVALID_PUB", message: "pub must be 64-char hex" });
          return;
        }
        const pub = obj.pub.toLowerCase();
        if (!state.subs.has(pub) && state.subs.size >= maxSubsPerSocket) {
          sendJsonWs(ws, {
            type: "error",
            code: "MAX_SUBS",
            message: `Max ${maxSubsPerSocket} subscriptions per socket`,
          });
          return;
        }
        state.subs.add(pub);
        let set = subscribersByPub.get(pub);
        if (!set) {
          set = new Set();
          subscribersByPub.set(pub, set);
        }
        set.add(ws);
        sendJsonWs(ws, { type: "subscribed", pub });

        // Replay fresh buffered envelopes non-destructively (at most once per socket to prevent amplification).
        const buffered = buffersByPub.get(pub);
        if (buffered) {
          const fresh: BufferedEnvelope[] = [];
          let removedBytes = 0;
          for (const entry of buffered) {
            if (entry.expiresAtMs > now) fresh.push(entry);
            else removedBytes += entry.approxBytes;
          }
          totalBufferBytes = Math.max(0, totalBufferBytes - removedBytes);
          if (fresh.length === 0) {
            buffersByPub.delete(pub);
          } else {
            buffersByPub.set(pub, fresh);
            for (const entry of fresh) {
              if (state.replayedKeys.has(entry.dedupKey)) continue;
              if (state.replayedKeys.size > 512) state.replayedKeys.clear();
              state.replayedKeys.add(entry.dedupKey);
              sendJsonWs(ws, { type: "envelope", envelope: entry.envelope });
            }
          }
        }
        return;
      }

      if (obj.action === "unsubscribe") {
        if (typeof obj.pub !== "string" || !HEX_64_RE.test(obj.pub)) {
          sendJsonWs(ws, { type: "error", code: "INVALID_PUB", message: "pub must be 64-char hex" });
          return;
        }
        const pub = obj.pub.toLowerCase();
        removeSub(ws, pub);
        sendJsonWs(ws, { type: "unsubscribed", pub });
        return;
      }

      if (obj.action === "send") {
        if (!isValidNwcEnvelope(obj.envelope)) {
          sendJsonWs(ws, {
            type: "error",
            code: "INVALID_ENVELOPE",
            message: "Invalid NWC v1 envelope",
          });
          return;
        }
        const nowSec = Math.floor(now / 1000);
        if (Math.abs(nowSec - obj.envelope.ts) > MAX_ENVELOPE_CLOCK_SKEW_SEC) {
          sendJsonWs(ws, {
            type: "error",
            code: "STALE_ENVELOPE",
            message: "Envelope timestamp outside relay skew window",
          });
          return;
        }

        const env: NwcEnvelope = {
          v: 1,
          dir: obj.envelope.dir,
          id: obj.envelope.id,
          ts: obj.envelope.ts,
          from: obj.envelope.from.toLowerCase(),
          to: obj.envelope.to.toLowerCase(),
          salt: obj.envelope.salt,
          iv: obj.envelope.iv,
          tag: obj.envelope.tag,
          ct: obj.envelope.ct,
        };
        const dedupKey = `${env.dir}:${env.from}:${env.id}:${env.tag.toLowerCase()}`;
        const approxBytes = Buffer.byteLength(JSON.stringify(env), "utf8");

        pruneBuffers(now);
        const already = (buffersByPub.get(env.to) ?? []).some((e) => e.dedupKey === dedupKey);
        const canBuffer =
          maxBufferedPerKey >= 1 && maxBufferedKeys >= 1 && approxBytes <= maxTotalBufferBytes;
        if (!already && canBuffer) {
          while ((buffersByPub.get(env.to)?.length ?? 0) >= maxBufferedPerKey) {
            evictOne(state.ip, env.to);
          }
          while (
            buffersByPub.size > 0 &&
            (totalBufferBytes + approxBytes > maxTotalBufferBytes ||
              (!buffersByPub.has(env.to) && buffersByPub.size >= maxBufferedKeys))
          ) {
            evictOne(state.ip);
          }
          const entries = buffersByPub.get(env.to) ?? [];
          entries.push({
            envelope: env,
            dedupKey,
            approxBytes,
            expiresAtMs: now + bufferTtlMs,
            source: state.ip,
          });
          buffersByPub.set(env.to, entries);
          totalBufferBytes += approxBytes;
        }

        const recipients = subscribersByPub.get(env.to);
        if (recipients) {
          for (const sub of recipients) {
            sendJsonWs(sub, { type: "envelope", envelope: env });
          }
        }
        sendJsonWs(ws, { type: "ack", id: env.id });
        return;
      }

      sendJsonWs(ws, { type: "error", code: "UNKNOWN_ACTION", message: "Unknown relay action" });
    });

    ws.on("close", () => {
      const s = socketStates.get(ws);
      if (s) {
        for (const pub of Array.from(s.subs)) {
          removeSub(ws, pub);
        }
        const nextCount = (connectionsByIp.get(s.ip) ?? 1) - 1;
        if (nextCount <= 0) connectionsByIp.delete(s.ip);
        else connectionsByIp.set(s.ip, nextCount);
      }
      socketStates.delete(ws);
    });

    ws.on("error", () => {
      // close event cleans up
    });
  });

  await new Promise<void>((resolve, reject) => {
    httpServer.once("error", reject);
    httpServer.listen(port, host, () => {
      httpServer.removeListener("error", reject);
      resolve();
    });
  });

  const actualPort = (httpServer.address() as AddressInfo).port;
  const displayHost = host === "0.0.0.0" ? "127.0.0.1" : host === "::" ? "::1" : host;
  const hostPart = formatHostForUrl(displayHost);

  return {
    host,
    port: actualPort,
    url: `ws://${hostPart}:${actualPort}`,
    httpUrl: `http://${hostPart}:${actualPort}`,
    close: async () => {
      clearInterval(cleanupTimer);
      for (const client of wss.clients) {
        try {
          client.terminate();
        } catch {
          // Ignore
        }
      }
      await new Promise<void>((resolve) => wss.close(() => resolve()));
      httpServer.closeIdleConnections?.();
      httpServer.closeAllConnections?.();
      await new Promise<void>((resolve) => httpServer.close(() => resolve()));
    },
  };
}
