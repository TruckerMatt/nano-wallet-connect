import { mkdtempSync, rmSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import WebSocket from "ws";
import { NwcClient } from "../src/client";
import { encryptEnvelope, generateX25519KeyPair } from "../src/crypto";
import { NwcPolicyStore } from "../src/policy";
import { createNwcRelay, type NwcRelayOptions } from "../src/relay";
import { RelaySocket } from "../src/relay-socket";
import { NwcWalletHost } from "../src/wallet-host";
import { fakeSigner, until } from "./helpers";

const cleanup: Array<() => unknown> = [];
afterEach(async () => {
  while (cleanup.length > 0) await cleanup.pop()!();
});

async function startRelay(options: NwcRelayOptions = {}) {
  const relay = await createNwcRelay({ port: 0, ...options });
  cleanup.push(() => relay.close());
  return relay;
}

/** Resolves to the open socket, or to the HTTP status the relay refused it with. */
function dial(url: string, headers: Record<string, string> = {}): Promise<WebSocket | number> {
  return new Promise((resolve) => {
    const ws = new WebSocket(url, { headers });
    cleanup.push(() => ws.terminate());
    ws.on("open", () => resolve(ws));
    ws.on("error", () => undefined);
    ws.on("unexpected-response", (_q, res) => {
      res.resume();
      resolve(res.statusCode!);
    });
  });
}

const health = async (httpUrl: string) =>
  (await (await fetch(`${httpUrl}/health`)).json()) as {
    subscribedKeys: number;
    connections: number;
  };

function envelope(to: string, id: string) {
  const from = generateX25519KeyPair();
  return encryptEnvelope({
    privHex: from.privateKeyHex,
    fromPubHex: from.publicKeyHex,
    toPubHex: to,
    dir: "req",
    id,
    ts: Math.floor(Date.now() / 1000),
    payload: { method: "get_info" },
  });
}

describe("wallet host and relay", () => {
  it("subscribes every pairing at the relay's default limits", async () => {
    const relay = await startRelay();
    const host = new NwcWalletHost({
      signer: fakeSigner(),
      policyStore: new NwcPolicyStore(),
      defaultRelayUrl: relay.url,
    });
    cleanup.push(() => host.close());
    let last = "";
    for (let i = 0; i < 100; i++) {
      last = host.createConnection({ maxPerTxXno: "1", budgetXno: "1" }).pairingUri;
    }
    host.start();
    let status = await health(relay.httpUrl);
    const deadline = Date.now() + 9000;
    while (status.subscribedKeys < 100 && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 100));
      status = await health(relay.httpUrl);
    }
    expect(status).toMatchObject({ subscribedKeys: 100, connections: 2 });
    const client = new NwcClient({ pairingUri: last });
    cleanup.push(() => client.close());
    expect((await client.getInfo()).budgetXno).toBe("1");
  }, 15_000);

  it("serves a pairing, and drops a revoked one, that another process wrote", async () => {
    const dir = mkdtempSync(join(tmpdir(), "nwc-pair-"));
    cleanup.push(() => rmSync(dir, { recursive: true, force: true }));
    const stateFile = join(dir, "state.json");
    const relay = await startRelay();
    const daemon = new NwcWalletHost({
      signer: fakeSigner(),
      policyStore: new NwcPolicyStore({ stateFile }),
      pollIntervalMs: 20,
    });
    cleanup.push(() => daemon.close());
    daemon.start();

    // Like `nano-nwc pair`: a host that is never started. Its relay is new to the daemon.
    const cli = new NwcWalletHost({
      signer: fakeSigner(),
      policyStore: new NwcPolicyStore({ stateFile }),
      defaultRelayUrl: relay.url,
    });
    const paired = cli.createConnection({ maxPerTxXno: "1", budgetXno: "1" });
    const client = new NwcClient({ pairingUri: paired.pairingUri, timeoutMs: 3000 });
    cleanup.push(() => client.close());
    expect((await client.getInfo()).connectionId).toBe(paired.connection.connectionId);

    new NwcPolicyStore({ stateFile }).revoke(paired.connection.connectionId);
    let keys = 2;
    const poll = setInterval(async () => (keys = (await health(relay.httpUrl)).subscribedKeys), 20);
    cleanup.push(() => clearInterval(poll));
    await until(() => keys === 1); // only the client's own key is left
  });

  it("reconnects when the relay stops answering pings", async () => {
    let connections = 0;
    // Accepts sockets and then plays dead: no pong, no close.
    const { WebSocketServer } = await import("ws");
    const wss = new WebSocketServer({ port: 0, host: "127.0.0.1", autoPong: false });
    cleanup.push(() => {
      for (const c of wss.clients) c.terminate();
      return new Promise((r) => wss.close(r));
    });
    await new Promise((r) => wss.once("listening", r));
    wss.on("connection", () => connections++);
    const host = new NwcWalletHost({
      signer: fakeSigner(),
      policyStore: new NwcPolicyStore(),
      defaultRelayUrl: `ws://127.0.0.1:${(wss.address() as { port: number }).port}`,
      heartbeatMs: 30,
    });
    cleanup.push(() => host.close());
    host.createConnection({ maxPerTxXno: "1", budgetXno: "1" });
    host.start();
    await until(() => connections >= 2, 4000);
  });
});

describe("relay", () => {
  it("drops clients that stop answering pings", async () => {
    const relay = await startRelay({ heartbeatMs: 30 });
    const ws = new WebSocket(relay.url, { autoPong: false });
    cleanup.push(() => ws.terminate());
    let closed = false;
    ws.on("error", () => undefined);
    ws.on("close", () => (closed = true));
    await until(() => closed, 3000);
  });

  it("behind a proxy limits per client and cannot be fooled by a forged X-Forwarded-For", async () => {
    const relay = await startRelay({
      trustProxy: true,
      allowedHosts: ["relay.example"],
      maxConnectionsPerIp: 2,
    });
    // The proxy appends the address it saw; everything before it is the client's own claim.
    const via = (ip: string, forged = "") =>
      dial(relay.url, {
        Host: "relay.example",
        Origin: "https://app.example",
        "X-Forwarded-For": forged ? `${forged}, ${ip}` : ip,
      });
    for (let i = 0; i < 4; i++) {
      expect(await via(`203.0.113.${i}`)).toBeInstanceOf(WebSocket);
    }
    expect(await via("198.51.100.7", "1.1.1.1")).toBeInstanceOf(WebSocket);
    expect(await via("198.51.100.7", "2.2.2.2")).toBeInstanceOf(WebSocket);
    expect(await via("198.51.100.7", "3.3.3.3")).toBe(429);
  });

  it("with allowed hosts still refuses other hosts and web pages on the loopback name", async () => {
    const relay = await startRelay({ allowedHosts: ["relay.example"] });
    expect(await dial(relay.url, { Host: "evil.example" })).toBe(403);
    expect(await dial(relay.url, { Origin: "https://evil.example" })).toBe(403);
    expect(await dial(relay.url)).toBeInstanceOf(WebSocket);
    const status = await new Promise<number>((resolve) => {
      http
        .get(`${relay.httpUrl}/health`, { headers: { Host: "relay.example" } }, (res) => {
          res.resume();
          resolve(res.statusCode!);
        });
    });
    expect(status).toBe(200);
  });

  it("delivers every queued answer before a graceful close, whatever the send pace", async () => {
    const relay = await startRelay();
    const reader = (await dial(relay.url)) as WebSocket;
    const { publicKeyHex } = generateX25519KeyPair();
    let received = 0;
    reader.on("message", (d) => {
      if (JSON.parse(d.toString()).type === "envelope") received++;
    });
    reader.send(JSON.stringify({ action: "subscribe", pub: publicKeyHex }));
    const socket = new RelaySocket(relay.url, 30_000, () => undefined, () => undefined);
    for (let i = 0; i < 16; i++) {
      socket.send({ action: "send", envelope: envelope(publicKeyHex, `answer_${i}_abcdef`) });
    }
    await socket.closeGracefully(3000);
    await until(() => received === 16, 1000);
  });

  it("buffers nothing, and keeps running, with a buffer size of 0", async () => {
    const relay = await startRelay({ maxBufferedPerKey: 0 });
    const ws = (await dial(relay.url)) as WebSocket;
    const { publicKeyHex } = generateX25519KeyPair();
    ws.send(JSON.stringify({ action: "send", envelope: envelope(publicKeyHex, "request_00000001") }));
    expect((await health(relay.httpUrl)).connections).toBe(1);
  });

  it("does not let one address push other people's envelopes out of the buffer", async () => {
    const relay = await startRelay({
      trustProxy: true,
      maxBufferedKeys: 8,
      rateLimitPerSec: 1000,
    });
    const victim = generateX25519KeyPair();
    const honest = (await dial(relay.url, { "X-Forwarded-For": "203.0.113.1" })) as WebSocket;
    const flood = (await dial(relay.url, { "X-Forwarded-For": "203.0.113.2" })) as WebSocket;
    const sendAll = async (ws: WebSocket, envelopes: unknown[]) => {
      let acks = 0;
      ws.on("message", (d) => {
        if (JSON.parse(d.toString()).type === "ack") acks++;
      });
      for (const e of envelopes) ws.send(JSON.stringify({ action: "send", envelope: e }));
      await until(() => acks === envelopes.length);
    };
    await sendAll(honest, [envelope(victim.publicKeyHex, "honest_request")]);
    await sendAll(
      flood,
      Array.from({ length: 40 }, (_, i) =>
        // Half at the victim's own key, half at many other keys.
        envelope(
          i % 2 ? victim.publicKeyHex : generateX25519KeyPair().publicKeyHex,
          `flood_${i}_abcdef`
        )
      )
    );
    const reader = (await dial(relay.url, { "X-Forwarded-For": "203.0.113.3" })) as WebSocket;
    const ids: string[] = [];
    reader.on("message", (d) => {
      const m = JSON.parse(d.toString());
      if (m.type === "envelope") ids.push(m.envelope.id);
    });
    reader.send(JSON.stringify({ action: "subscribe", pub: victim.publicKeyHex }));
    await until(() => ids.includes("honest_request"), 2000);
  });
});
