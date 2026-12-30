import http from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import WebSocket from "ws";
import { computeStateBlockHash } from "../src/blake2b";
import { NwcClient, NwcClientError } from "../src/client";
import { generateX25519KeyPair, encryptEnvelope } from "../src/crypto";
import { NanoRpcSigner } from "../src/nano-signer";
import { tools } from "../src/nano-web";
import { NwcPolicyStore } from "../src/policy";
import { createNwcRelay, type NwcRelayInstance } from "../src/relay";
import { xnoToRaw } from "../src/types";
import { NwcWalletHost } from "../src/wallet-host";

const WALLET_SEED = "0000000000000000000000000000000000000000000000000000000000000042";
const RECIPIENT = "nano_1b5ggqf3bue5urkm3k6xh9a5iwz6jsqi5d8kd3br5h1gomrmbjofn4a7e11d";

let relay: NwcRelayInstance | null = null;
let host: NwcWalletHost | null = null;
let client: NwcClient | null = null;

afterEach(async () => {
  if (client) {
    client.close();
    client = null;
  }
  if (host) {
    await host.close();
    host = null;
  }
  if (relay) {
    await relay.close();
    relay = null;
  }
});

describe("NWC End-to-End (Relay + WalletHost + NanoRpcSigner + NwcClient)", () => {
  it("handles encrypted pairing, real Ed25519 payments, concurrent budget enforcement, idempotency, and revocation", async () => {
    relay = await createNwcRelay({ host: "127.0.0.1", port: 0 });

    // Stateful mock Nano RPC verifying real Ed25519 signatures on every send!
    let frontier = "1".repeat(64);
    let balance = xnoToRaw("1.0");
    let broadcastCount = 0;

    const signer: NanoRpcSigner = new NanoRpcSigner({
      seed: WALLET_SEED,
      rpcUrl: "https://mock-rpc.local",
      fetchImpl: async (_input, init): Promise<Response> => {
        const body = JSON.parse(String(init?.body ?? "{}")) as {
          action?: string;
          block?: {
            type: "state";
            account: string;
            previous: string;
            representative: string;
            balance: string;
            link: string;
            signature: string;
            work: string;
          };
        };
        if (body.action === "account_balance") {
          return Response.json({ balance: balance.toString(), receivable: "0" });
        }
        if (body.action === "account_info") {
          return Response.json({
            frontier,
            balance: balance.toString(),
            representative: RECIPIENT,
          });
        }
        if (body.action === "work_generate") {
          return Response.json({ work: "0123456789abcdef" });
        }
        if (body.action === "process" && body.block) {
          const pubKey = tools.addressToPublicKey(body.block.account);
          expect(tools.verifyBlock(pubKey, body.block)).toBe(true);
          expect(body.block.previous).toBe(frontier);
          const nextBal = BigInt(body.block.balance);
          expect(nextBal).toBeLessThan(balance);
          balance = nextBal;
          frontier = computeStateBlockHash(body.block)!;
          broadcastCount++;
          await new Promise((r) => setTimeout(r, 15));
          return Response.json({ hash: frontier });
        }
        return Response.json({ error: "Unhandled RPC" });
      },
    });

    const policy = new NwcPolicyStore();
    host = new NwcWalletHost({
      signer,
      policyStore: policy,
      defaultRelayUrl: relay.url,
    });
    host.start();

    const paired = host.createConnection({
      name: "Agent Demo",
      maxPerTxXno: "0.01",
      budgetXno: "0.02",
      budgetPeriod: "day",
      allowedRecipients: [RECIPIENT],
    });
    expect(paired.qrSvg).toContain("<svg");
    expect(JSON.stringify(signer)).not.toContain(WALLET_SEED);

    client = new NwcClient({ pairingUri: paired.pairingUri, timeoutMs: 5000 });
    expect(JSON.stringify(client)).not.toContain(paired.pairingUri.split("secret=")[1].split("&")[0]);

    // 1. get_info & get_balance
    const info = await client.getInfo();
    expect(info.address).toBe(signer.address);
    expect(info.budgetXno).toBe("0.02");

    const bal = await client.getBalance();
    expect(bal.balanceXno).toBe("1");

    // 2. Concurrent budget storm: 4 simultaneous calls of 0.01 XNO on a 0.02 XNO budget -> EXACTLY 2 succeed!
    const results = await Promise.allSettled([
      client.pay({ to: RECIPIENT, amountXno: "0.01", idempotencyKey: "tx_1" }),
      client.pay({ to: RECIPIENT, amountXno: "0.01", idempotencyKey: "tx_2" }),
      client.pay({ to: RECIPIENT, amountXno: "0.01", idempotencyKey: "tx_3" }),
      client.pay({ to: RECIPIENT, amountXno: "0.01", idempotencyKey: "tx_4" }),
    ]);
    const ok = results.filter((r) => r.status === "fulfilled");
    const err = results.filter((r) => r.status === "rejected");
    expect(ok.length).toBe(2);
    expect(err.length).toBe(2);
    expect(broadcastCount).toBe(2);
    for (const f of err) {
      expect((f as PromiseRejectedResult).reason).toBeInstanceOf(NwcClientError);
      expect(((f as PromiseRejectedResult).reason as NwcClientError).code).toBe("QUOTA_EXCEEDED");
    }

    // 3. Idempotent replay of tx_1 returns original hash without charging budget or broadcasting again!
    const replay = await client.pay({
      to: RECIPIENT,
      amountXno: "0.01",
      idempotencyKey: "tx_1",
    });
    expect(replay.idempotentReplay).toBe(true);
    expect(broadcastCount).toBe(2);

    // 4. list_transactions & make_invoice
    const txs = await client.listTransactions(10);
    expect((txs.transactions as unknown[]).length).toBe(2);
    const inv = await client.makeInvoice({ amountXno: "0.005" });
    expect(String(inv.nanoUri)).toContain(`nano:${signer.address}`);

    // 5. Revocation unsubscribes immediately on relay (revoked app cannot wake wallet)
    host.revokeConnection(paired.connection.connectionId);
    const revokedClient = new NwcClient({ pairingUri: paired.pairingUri, timeoutMs: 300 });
    try {
      await expect(revokedClient.getBalance()).rejects.toMatchObject({ code: "TIMEOUT" });
    } finally {
      revokedClient.close();
    }
    expect(() =>
      policy.assertActiveAndAllowed(policy.get(paired.connection.connectionId)!, "get_balance")
    ).toThrow(/revoked/i);
  });

  it("enforces relay Host/Origin/URL guards, non-destructive buffering, and rejects empty methods", async () => {
    relay = await createNwcRelay({ host: "127.0.0.1", port: 0, bufferTtlMs: 5000 });

    // Reject forged Host header on /health
    const badHealth = await new Promise<number>((resolve, reject) => {
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port: relay!.port,
          path: "/health",
          headers: { Host: "evil.example.com" },
        },
        (res) => resolve(res.statusCode ?? 0)
      );
      req.on("error", reject);
      req.end();
    });
    expect(badHealth).toBe(403);

    // Reject cross-origin CSWSH upgrade on loopback
    const badOriginStatus = await new Promise<number>((resolve) => {
      const ws = new WebSocket(relay!.url, { headers: { Origin: "https://evil.example.com" } });
      ws.on("unexpected-response", (_req, res) => {
        res.resume();
        resolve(res.statusCode ?? 0);
      });
      ws.on("error", () => {});
    });
    expect(badOriginStatus).toBe(403);

    // Reject explicit empty methods list in createConnection
    const policy = new NwcPolicyStore();
    const dummySigner = {
      address: RECIPIENT,
      getBalance: async () => ({
        balanceRaw: "0",
        receivableRaw: "0",
        totalRaw: "0",
        balanceXno: "0",
        receivableXno: "0",
        totalXno: "0",
      }),
      send: async () => {
        throw new Error("Unused");
      },
    };
    host = new NwcWalletHost({ signer: dummySigner, policyStore: policy, defaultRelayUrl: relay.url });
    expect(() =>
      host!.createConnection({ methods: [], maxPerTxXno: "0.01", budgetXno: "0.02" })
    ).toThrow(/method/i);

    // Send envelope before recipient subscribes; verify TWO separate sockets both receive buffered message!
    const sender = generateX25519KeyPair();
    const receiver = generateX25519KeyPair();
    const env = encryptEnvelope({
      privHex: sender.privateKeyHex,
      fromPubHex: sender.publicKeyHex,
      toPubHex: receiver.publicKeyHex,
      dir: "req",
      id: "buf_msg_12345678",
      ts: Math.floor(Date.now() / 1000),
      payload: { method: "get_info" },
    });

    const wsSend = new WebSocket(relay.url);
    await new Promise<void>((resolve) => wsSend.once("open", resolve));
    wsSend.send(JSON.stringify({ action: "send", envelope: env }));
    await new Promise((r) => setTimeout(r, 40));
    wsSend.close();

    const readOne = () =>
      new Promise<string>((resolve) => {
        const ws = new WebSocket(relay!.url);
        ws.on("open", () => ws.send(JSON.stringify({ action: "subscribe", pub: receiver.publicKeyHex })));
        ws.on("message", (buf) => {
          const msg = JSON.parse(buf.toString("utf8")) as { type?: string; envelope?: { id?: string } };
          if (msg.type === "envelope" && msg.envelope?.id) {
            ws.close();
            resolve(msg.envelope.id);
          }
        });
      });

    expect(await readOne()).toBe("buf_msg_12345678");
    expect(await readOne()).toBe("buf_msg_12345678");
  });

  it("recovers from 'Old block' via block_info and holds reservation on ambiguous broadcast", async () => {
    const frontier = "2".repeat(64);
    const balance = xnoToRaw("1.0");
    let mode: "old_confirmed" | "ambiguous" | "fork" = "old_confirmed";
    let lastHash = "";

    const signer: NanoRpcSigner = new NanoRpcSigner({
      seed: WALLET_SEED,
      rpcUrl: "https://mock-rpc.local",
      fetchImpl: async (_input, init): Promise<Response> => {
        const body = JSON.parse(String(init?.body ?? "{}")) as {
          action?: string;
          hash?: string;
          block?: {
            type: "state";
            account: string;
            previous: string;
            representative: string;
            balance: string;
            link: string;
            signature: string;
            work: string;
          };
        };
        if (body.action === "account_info") {
          return Response.json({ frontier, balance: balance.toString(), representative: RECIPIENT });
        }
        if (body.action === "work_generate") {
          return Response.json({ work: "0123456789abcdef" });
        }
        if (body.action === "process" && body.block) {
          lastHash = computeStateBlockHash(body.block)!;
          if (mode === "old_confirmed") {
            return Response.json({ error: "Old block" });
          }
          if (mode === "fork") {
            return Response.json({ error: "Fork" });
          }
          throw new Error("socket hang up");
        }
        if (body.action === "block_info") {
          if (mode === "old_confirmed" && body.hash === lastHash) {
            return Response.json({ block_account: signer.address });
          }
          return Response.json({ error: "Block not found" });
        }
        return Response.json({ error: "Unhandled" });
      },
    });

    // When RPC returns "Old block" after failover, block_info confirms it landed -> returns exact hash!
    const ok = await signer.send({ to: RECIPIENT, amountRaw: xnoToRaw("0.01") });
    expect(ok.hash).toBe(lastHash);

    // When process drops and block_info doesn't see it yet -> throws AmbiguousBroadcastError
    mode = "ambiguous";
    await expect(signer.send({ to: RECIPIENT, amountRaw: xnoToRaw("0.01") })).rejects.toThrow(
      /ambiguous/i
    );

    // When process returns "Fork" and block_info hasn't propagated -> STILL AmbiguousBroadcastError
    mode = "fork";
    await expect(signer.send({ to: RECIPIENT, amountRaw: xnoToRaw("0.01") })).rejects.toThrow(
      /ambiguous/i
    );
  });
});
