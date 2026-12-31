import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { WebSocketServer, type WebSocket } from "ws";
import { computeStateBlockHash } from "../src/blake2b";
import { NwcClient, NwcClientError } from "../src/client";
import { encryptEnvelope } from "../src/crypto";
import { AmbiguousBroadcastError } from "../src/nano-signer";
import { block, tools, wallet } from "../src/nano-web";
import { NwcPolicyStore } from "../src/policy";
import { createNwcRelay, type NwcRelayInstance } from "../src/relay";
import type { ConnectionPolicy, NanoSigner } from "../src/types";
import { NwcWalletHost, type NwcWalletHostOptions } from "../src/wallet-host";
import { ACCT, fakeSigner, Ledger, RECIPIENT, rpcSigner, sleep, XNO } from "./helpers";

const EPOCH_LINK = Buffer.from("epoch v2 block").toString("hex").toUpperCase().padEnd(64, "0");
/** Only the network can sign real epoch blocks, so the tests put their own key in its place. */
const TEST_EPOCH_KEY = wallet.legacyAccounts("E".repeat(64), 0, 0)[0].privateKey;
vi.mock("../src/epoch", async () => {
  const { wallet } = await import("../src/nano-web");
  const link = Buffer.from("epoch v2 block").toString("hex").toUpperCase().padEnd(64, "0");
  return { EPOCH_SIGNERS: new Map([[link, wallet.legacyAccounts("E".repeat(64), 0, 0)[0].publicKey]]) };
});

const cleanup: Array<() => unknown> = [];
afterEach(async () => {
  while (cleanup.length > 0) await cleanup.pop()!();
});

async function setup(
  signer: NanoSigner,
  hostOptions: Partial<NwcWalletHostOptions> = {},
  policy = new NwcPolicyStore()
) {
  const relay: NwcRelayInstance = await createNwcRelay({ port: 0 });
  cleanup.push(() => relay.close());
  const makeHost = () => {
    const host = new NwcWalletHost({
      signer,
      policyStore: policy,
      defaultRelayUrl: relay.url,
      ...hostOptions,
    });
    cleanup.push(() => host.close());
    return host;
  };
  const host = makeHost();
  const paired = host.createConnection({ maxPerTxXno: "0.01", budgetXno: "0.03" });
  const connect = (timeoutMs = 4000, pairingUri = paired.pairingUri) => {
    const client = new NwcClient({ pairingUri, timeoutMs });
    cleanup.push(() => client.close());
    return client;
  };
  return { host, makeHost, policy, connect, id: paired.connection.connectionId };
}

function deferred() {
  let resolve = () => {};
  const promise = new Promise<void>((r) => (resolve = r));
  return { promise, resolve };
}

const PAY = { to: RECIPIENT, amountXno: "0.01" };
const failure = (p: Promise<unknown>) =>
  p.then(
    () => {
      throw new Error("expected a failure");
    },
    (e: NwcClientError) => e
  );

describe("payments against lying or failing nodes", () => {
  it("sends the approved amount and keeps the representative whatever account_info claims", async () => {
    const ledger = new Ledger(100n * XNO);
    const evilRep = "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3";
    const signer = rpcSigner(ledger, (body) =>
      body.action === "account_info"
        ? { frontier: ledger.frontier, balance: (XNO / 100n).toString(), representative: evilRep }
        : undefined
    );
    await signer.send({ to: RECIPIENT, amountRaw: XNO / 100n });
    expect(ledger.sends).toEqual([
      { hash: ledger.frontier, to: RECIPIENT, amountRaw: XNO / 100n },
    ]);
    expect(ledger.blocks.get(ledger.frontier)!.representative).toBe(RECIPIENT);
  });

  it.each([
    ["missing", () => ({ error: "Block not found" })],
    ["with another balance", (b: any) => ({ contents: { ...b, balance: "10" } })],
    ["of a legacy type", (b: any) => ({ contents: { ...b, type: "send" } })],
    ["of another account", (b: any) => ({ contents: { ...b, account: RECIPIENT } })],
    ["without contents", () => ({})],
  ])("refuses to sign when the frontier block is %s", async (_name, reply) => {
    const ledger = new Ledger(XNO);
    const real = ledger.blocks.get(ledger.frontier);
    const signer = rpcSigner(ledger, (body) =>
      body.action === "block_info" ? reply(real) : undefined
    );
    await expect(signer.send({ to: RECIPIENT, amountRaw: 1n })).rejects.toThrow(/verif/i);
    expect(ledger.sends).toEqual([]);
  });

  /** Adds an epoch block for our account that `key` signed and that changes the balance by `extra`. */
  function addEpoch(ledger: Ledger, key: string, extra = 0n) {
    const epoch = block.send(
      {
        walletBalanceRaw: (ledger.balance + extra).toString(),
        fromAddress: ACCT.address,
        toAddress: tools.publicKeyToAddress(EPOCH_LINK),
        representativeAddress: RECIPIENT,
        frontier: ledger.frontier,
        amountRaw: "0",
        work: "0",
      },
      key
    ) as unknown as Record<string, string>;
    ledger.frontier = computeStateBlockHash(epoch as never)!;
    ledger.blocks.set(ledger.frontier, epoch);
  }

  it("signs on an epoch block of the network", async () => {
    const ledger = new Ledger(XNO);
    addEpoch(ledger, TEST_EPOCH_KEY);
    await rpcSigner(ledger).send({ to: RECIPIENT, amountRaw: 5n });
    expect(ledger.sends.map((s) => s.amountRaw)).toEqual([5n]);
  });

  it("does not sign on an epoch block that a node invented", async () => {
    const forged = new Ledger(XNO);
    addEpoch(forged, "9".repeat(64));
    await expect(rpcSigner(forged).send({ to: RECIPIENT, amountRaw: 5n })).rejects.toThrow(/verif/i);
    const richer = new Ledger(XNO);
    addEpoch(richer, TEST_EPOCH_KEY, 1n);
    await expect(rpcSigner(richer).send({ to: RECIPIENT, amountRaw: 5n })).rejects.toThrow(/verif/i);
    expect([...forged.sends, ...richer.sends]).toEqual([]);
  });

  it("knows the network's real epoch signers", async () => {
    const { EPOCH_SIGNERS } = await vi.importActual<typeof import("../src/epoch")>("../src/epoch");
    expect(EPOCH_SIGNERS.get(EPOCH_LINK)).toBe(
      tools
        .addressToPublicKey("nano_3qb6o6i1tkzr6jwr5s7eehfxwg9x6eemitdinbpi7u8bjjwsgqfj4wzser3x")
        .toUpperCase()
    );
    expect([...EPOCH_SIGNERS.values()][0]).toBe(
      tools
        .addressToPublicKey("nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3")
        .toUpperCase()
    );
  });

  it("does not call a payment rejected when an earlier node may have published it", async () => {
    const ledger = new Ledger(XNO);
    let published: Record<string, string> | undefined;
    const signer = rpcSigner(
      ledger,
      (body, url) => {
        if (body.action === "process") {
          if (url.includes("node-a")) {
            published = body.block;
            return "http500";
          }
          return { error: "Bad signature" };
        }
        return undefined;
      },
      "https://node-a.test,https://node-b.test"
    );
    const err = await signer.send({ to: RECIPIENT, amountRaw: 1n }).catch((e) => e);
    expect(err).toBeInstanceOf(AmbiguousBroadcastError);
    expect(err.blockHash).toBe(computeStateBlockHash(published as never));
  });

  it("keeps a payment in the budget even when every node rejects the block itself", async () => {
    const ledger = new Ledger(XNO);
    let answer: Record<string, unknown> = { error: "Block work is less than threshold" };
    const signer = rpcSigner(ledger, (b) => (b.action === "process" ? answer : undefined));
    const { host, policy, connect } = await setup(signer);
    host.start();
    const client = connect();
    expect((await failure(client.pay(PAY))).code).toBe("OUTCOME_UNKNOWN");
    expect(policy.listPublic()[0].spentInWindowXno).toBe("0.01");
    expect(policy.listUnsettledSpends()[0].entry).toMatchObject({ status: "rejected" });
    for (const error of ["Fork", "Old block", "Gap previous block", "account not found", ""]) {
      answer = { error };
      await expect(signer.send({ to: RECIPIENT, amountRaw: 1n })).rejects.toBeInstanceOf(
        AmbiguousBroadcastError
      );
    }
  });
});

describe("payments whose outcome is unknown", () => {
  it("does not execute requests that waited in the relay beyond the client's timeout", async () => {
    const paid: unknown[] = [];
    let ahead = 0;
    const { host, connect } = await setup(fakeSigner(paid), {
      nowSeconds: () => Math.floor(Date.now() / 1000) + ahead,
    });
    const client = connect(80);
    for (let i = 0; i < 3; i++) {
      const err = await failure(client.pay(PAY));
      expect(err.code).toBe("TIMEOUT");
      expect(err.idempotencyKey).toMatch(/^auto_/);
      expect(err.message).toContain(err.idempotencyKey);
    }
    ahead = 5; // the host comes online five seconds later
    host.start();
    await sleep(400);
    expect(paid).toEqual([]);
  });

  it("pays once when the caller retries a timed-out payment with the key from the error", async () => {
    const paid: unknown[] = [];
    const { host, connect } = await setup(fakeSigner(paid, 250));
    host.start();
    await connect().getInfo();
    const err = await failure(connect(100).pay(PAY));
    expect(err.code).toBe("TIMEOUT");
    const receipt = await connect().pay({ ...PAY, idempotencyKey: err.idempotencyKey });
    expect(receipt.idempotentReplay).toBe(true);
    expect(paid).toHaveLength(1);
  });

  it("commits a payment that landed after all, on the next start", async () => {
    const ledger = new Ledger(XNO);
    let offline = false;
    const signer = rpcSigner(ledger, (body) => {
      if (body.action === "process") {
        ledger.process(body.block);
        offline = true;
      }
      return offline ? "timeout" : undefined;
    });
    const { host, makeHost, policy, connect, id } = await setup(signer);
    host.start();
    const err = await failure(connect().pay({ ...PAY, idempotencyKey: "order" }));
    expect(err.code).toBe("OUTCOME_UNKNOWN");
    expect(policy.listPendingSpends(id)[0].entry.hash).toBe(ledger.frontier);
    // Asking again does not pay again while nothing can be looked up.
    expect((await failure(connect().pay({ ...PAY, idempotencyKey: "order" }))).code).toBe(
      "OUTCOME_UNKNOWN"
    );
    await host.close();

    offline = false;
    const next = makeHost();
    expect(await next.reconcilePendingSpends()).toEqual({
      confirmed: 1,
      released: 0,
      rejected: 0,
      stillPending: 0,
    });
    next.start();
    const replay = await connect().pay({ ...PAY, idempotencyKey: "order" });
    expect(replay).toMatchObject({ hash: ledger.sends[0].hash, idempotentReplay: true });
    expect(ledger.sends).toHaveLength(1);
  });

  it("retries an unpublished payment with the identical block", async () => {
    const ledger = new Ledger(XNO);
    const seen: string[] = [];
    let drop = true;
    const signer = rpcSigner(ledger, (body) => {
      if (body.action !== "process") return undefined;
      seen.push(JSON.stringify(body.block));
      return drop ? "timeout" : undefined;
    });
    const { host, connect, policy } = await setup(signer);
    host.start();
    const client = connect();
    await failure(client.pay({ ...PAY, idempotencyKey: "order" }));
    drop = false;
    const receipt = await client.pay({ ...PAY, idempotencyKey: "order" });
    expect(receipt.hash).toBe(ledger.sends[0].hash);
    expect(new Set(seen).size).toBe(1);
    expect(ledger.sends).toHaveLength(1);
    expect(policy.listPendingSpends()).toHaveLength(0);
  });

  it("stops looking a payment up once another block was confirmed in its place, but keeps counting it", async () => {
    const ledger = new Ledger(XNO);
    let drop = true;
    let confirmed = "false";
    const signer = rpcSigner(ledger, (body) => {
      if (body.action === "process" && drop) return "timeout";
      if (body.action === "block_info" && ledger.blocks.has(body.hash)) {
        return { ...ledger.answer(body), confirmed };
      }
      return undefined;
    });
    const { host, connect, policy } = await setup(signer);
    host.start();
    const client = connect();
    await failure(client.pay({ ...PAY, idempotencyKey: "lost" }));
    expect(await host.reconcilePendingSpends()).toMatchObject({ stillPending: 1 });
    drop = false;
    await client.pay({ ...PAY, amountXno: "0.005" }); // same position, other block
    await client.pay({ ...PAY, amountXno: "0.004" });
    expect(await host.reconcilePendingSpends()).toMatchObject({ stillPending: 1 });
    confirmed = "true";
    expect(await host.reconcilePendingSpends()).toMatchObject({ rejected: 1 });
    expect(policy.listPendingSpends()).toHaveLength(0);
    expect(policy.listPublic()[0].spentInWindowXno).toBe("0.019");
  });

  it("keeps the reservation when a node merely hides our block behind its successor", async () => {
    const ledger = new Ledger(XNO);
    const first = rpcSigner(ledger);
    const previous = ledger.frontier;
    const { hash } = await first.send({ to: RECIPIENT, amountRaw: 1n });
    await first.send({ to: RECIPIENT, amountRaw: 2n });
    const liar = rpcSigner(ledger, (body) =>
      body.action === "block_info" && body.hash === hash ? { error: "Block not found" } : undefined
    );
    // The walk from the frontier reaches our block's hash, whatever the node says about it.
    expect(await liar.checkBlockStatus(hash, previous)).toBe("confirmed");
    const forged = block.send(
      {
        walletBalanceRaw: XNO.toString(),
        fromAddress: ACCT.address,
        toAddress: RECIPIENT,
        representativeAddress: RECIPIENT,
        frontier: previous,
        amountRaw: "9",
        work: "0",
      },
      "9".repeat(64)
    );
    const forgedHash = computeStateBlockHash(forged)!;
    const forger = rpcSigner(ledger, (body) => {
      if (body.action === "account_info") return { frontier: forgedHash };
      if (body.action !== "block_info") return undefined;
      return body.hash === forgedHash
        ? { confirmed: "true", contents: forged }
        : { error: "Block not found" };
    });
    expect(await forger.checkBlockStatus(hash, previous)).toBe("unknown");
  });

  it("frees a reservation that a crash left before anything was signed, but not an old unproven one", async () => {
    const { host, policy, id } = await setup(rpcSigner(new Ledger(XNO)));
    const reserve = (hashBeforeBroadcast?: boolean) =>
      policy.reserveSpend(id, { to: RECIPIENT, amountRaw: 1n, hashBeforeBroadcast });
    reserve(true);
    const old = reserve();
    expect(await host.reconcilePendingSpends()).toEqual({
      confirmed: 0,
      released: 1,
      rejected: 0,
      stillPending: 1,
    });
    expect(policy.listPendingSpends()[0].entry.id).toBe(old);
    expect(policy.releaseSpend(id, old)).toBe(true);
  });

  it("does not broadcast when the connection was revoked while the block was prepared", async () => {
    const ledger = new Ledger(XNO);
    const ctx: { revoke?: () => void } = {};
    const signer = rpcSigner(ledger, (body) => {
      if (body.action === "work_generate") ctx.revoke!();
      return undefined;
    });
    const { host, policy, connect, id } = await setup(signer);
    ctx.revoke = () => policy.revoke(id);
    host.start();
    expect((await failure(connect(1500).pay(PAY))).code).toBe("REVOKED");
    expect(ledger.sends).toEqual([]);
    expect(policy.listPendingSpends()).toEqual([]);
  });
});

describe("a node that publishes payments it denies", () => {
  const BUDGET = (3n * XNO) / 100n;
  const total = (ledger: Ledger) => ledger.sends.reduce((sum, s) => sum + s.amountRaw, 0n);

  it.each([
    ["alone", "https://node-a.test"],
    ["with an honest node that sees blocks late", "https://node-a.test,https://node-b.test"],
  ])("cannot exceed the budget by claiming a rejection, %s", async (_name, urls) => {
    const ledger = new Ledger(XNO);
    let hidden = "";
    const signer = rpcSigner(
      ledger,
      (body, url) => {
        if (body.action === "account_info") hidden = ""; // seen by the time of the next payment
        if (body.action === "block_info" && body.hash === hidden) return { error: "Block not found" };
        if (body.action !== "process") return undefined;
        const hash = computeStateBlockHash(body.block)!;
        if (url.includes("node-b")) return hash === hidden ? { hash } : undefined;
        hidden = hash;
        ledger.process(body.block);
        return { error: "Bad signature" };
      },
      urls
    );
    const { host, policy, connect } = await setup(signer);
    host.start();
    const client = connect();
    for (let i = 0; i < 12; i++) await client.pay(PAY).catch(() => undefined);
    await host.reconcilePendingSpends();
    expect(total(ledger)).toBe(BUDGET);
    expect(BigInt(policy.listPublic()[0].spentInWindowRaw)).toBe(BUDGET);
  });

  it.each([
    ["alone", "https://node-a.test"],
    ["with an honest node that is too slow to take blocks", "https://node-a.test,https://node-b.test"],
  ])("cannot exceed the budget by swapping a fork, %s", async (_name, urls) => {
    const ledger = new Ledger(XNO);
    let held: Record<string, string> | undefined;
    let decoy: { hash: string; contents: Record<string, string> } | undefined;
    const signer = rpcSigner(
      ledger,
      (body, url) => {
        if (url.includes("node-b")) return body.action === "process" ? "timeout" : undefined;
        if (body.action === "process") {
          if (!held) {
            held = body.block;
            return "timeout";
          }
          decoy = { hash: computeStateBlockHash(body.block)!, contents: body.block };
          return { hash: decoy.hash };
        }
        if (decoy && body.action === "account_info") return { frontier: decoy.hash, balance: "1" };
        if (decoy && body.action === "block_info" && body.hash === decoy.hash) {
          return { confirmed: "true", contents: decoy.contents };
        }
        return undefined;
      },
      urls
    );
    const { host, policy, connect } = await setup(signer);
    host.start();
    const client = connect();
    for (let round = 0; round < 10; round++) {
      held = decoy = undefined;
      await client.pay(PAY).catch(() => undefined);
      await client.pay({ to: RECIPIENT, amountRaw: "1" }).catch(() => undefined);
      await host.reconcilePendingSpends();
      if (held) ledger.process(held);
    }
    expect(ledger.sends.length).toBeGreaterThan(0);
    expect(total(ledger)).toBeLessThanOrEqual(BUDGET);
    expect(BigInt(policy.listPublic()[0].spentInWindowRaw)).toBeGreaterThanOrEqual(total(ledger));
  });

  it("gets the identical block again when the app retries a rejected payment", async () => {
    const ledger = new Ledger(XNO);
    let deny = true;
    const signer = rpcSigner(ledger, (body) =>
      deny && body.action === "process" ? { error: "Bad signature" } : undefined
    );
    const { host, policy, connect } = await setup(signer);
    host.start();
    const client = connect();
    await failure(client.pay({ ...PAY, idempotencyKey: "order" }));
    const { hash } = policy.listUnsettledSpends()[0].entry;
    deny = false;
    expect((await client.pay({ ...PAY, idempotencyKey: "order" })).hash).toBe(hash);
    expect(ledger.sends.map((s) => s.hash)).toEqual([hash]);
    expect(policy.listPublic()[0].spentInWindowXno).toBe("0.01");
  });

  it("cannot pass off an older block of ours as the frontier", async () => {
    const ledger = new Ledger(XNO);
    const older = ledger.blocks.get(ledger.frontier)!;
    await rpcSigner(ledger).send({ to: RECIPIENT, amountRaw: XNO / 2n });
    const signer = rpcSigner(ledger, (body) =>
      body.action === "block_info" ? { confirmed: "true", contents: older } : undefined
    );
    await expect(signer.send({ to: RECIPIENT, amountRaw: 1n })).rejects.toThrow(/verif/i);
    expect(ledger.sends).toHaveLength(1);
  });
});

describe("one block is one payment", () => {
  /** Orders A and B are identical. A's block gets lost, or lands without an answer. */
  async function twoOrders(apps: 1 | 2, lands: boolean) {
    const ledger = new Ledger(XNO);
    const node: {
      fail: boolean;
      frontier?: string;
      lostBlock?: Record<string, string>;
      beforeBroadcast?: () => unknown;
    } = { fail: true };
    const signer = rpcSigner(ledger, (body) => {
      if (body.action === "process") {
        node.beforeBroadcast?.();
        node.beforeBroadcast = undefined;
      }
      if (node.frontier && body.action === "account_info") return { frontier: node.frontier };
      if (!node.fail) return undefined;
      if (body.action === "process") {
        node.lostBlock ??= body.block;
        if (lands) ledger.process(body.block);
        return "timeout";
      }
      return body.action === "block_info" && ledger.sends.length > 0 ? "timeout" : undefined;
    });
    const ctx = await setup(signer);
    const other = ctx.host.createConnection({ maxPerTxXno: "0.01", budgetXno: "0.03" });
    ctx.host.start();
    const appA = ctx.connect();
    const appB = apps === 1 ? appA : ctx.connect(4000, other.pairingUri);
    expect((await failure(appA.pay({ ...PAY, idempotencyKey: "A" }))).code).toBe("OUTCOME_UNKNOWN");
    const lost = ctx.policy.listPendingSpends()[0].entry.hash!;
    return { ...ctx, ledger, node, signer, appA, appB, lost, otherId: other.connection.connectionId };
  }

  for (const apps of [1, 2] as const) {
    it(`gives two identical orders two blocks when the first landed: ${apps} app(s)`, async () => {
      const { ledger, node, appA, appB, lost, policy } = await twoOrders(apps, true);
      node.fail = false;
      const b = await appB.pay({ ...PAY, idempotencyKey: "B" });
      const a = await appA.pay({ ...PAY, idempotencyKey: "A" });
      expect(a.hash).toBe(lost);
      expect(b.hash).not.toBe(lost);
      expect(ledger.sends.map((s) => s.hash)).toEqual([a.hash, b.hash]);
      const spent = policy.listPublic().map((c) => c.spentInWindowXno);
      expect(spent).toEqual(apps === 1 ? ["0.02", "0"] : ["0.01", "0.01"]);
    });

    it(`counts one block once while it cannot be published: ${apps} app(s)`, async () => {
      const { ledger, node, appA, appB, lost, policy } = await twoOrders(apps, false);
      const err = await failure(appB.pay({ ...PAY, idempotencyKey: "B" }));
      expect(err.code).toBe("OUTCOME_UNKNOWN");
      expect(err.message).not.toContain(lost);
      expect(policy.listUnsettledSpends().map((u) => u.entry.idempotencyKey)).toEqual(["B"]);
      node.fail = false;
      const b = await appB.pay({ ...PAY, idempotencyKey: "B" });
      const a = await appA.pay({ ...PAY, idempotencyKey: "A" });
      expect([b.hash, a.hash]).toEqual(ledger.sends.map((s) => s.hash));
    });

    for (const [fault, reply] of [
      ["got lost", "timeout"],
      ["was refused for its work", { error: "Block work is less than threshold" }],
      ["was refused as invalid", { error: "Bad signature" }],
    ] as const) {
      for (const hours of [0, 1, 72]) {
        it(`one request makes one payment: ${apps} app(s), ${hours} h after a block ${fault}`, async () => {
          const ledger = new Ledger(XNO);
          let ahead = 0;
          let fail = true;
          const { host, connect, policy } = await setup(
            rpcSigner(ledger, (body) => (fail && body.action === "process" ? reply : undefined)),
            { maxClockSkewSec: 1e6 },
            new NwcPolicyStore({ nowSeconds: () => Math.floor(Date.now() / 1000) + ahead })
          );
          const other = host.createConnection({ maxPerTxXno: "0.01", budgetXno: "0.03" });
          host.start();
          const appA = connect();
          const appB = apps === 1 ? appA : connect(4000, other.pairingUri);
          await failure(appA.pay({ ...PAY, idempotencyKey: "A" }));
          const { hash } = policy.listUnsettledSpends()[0].entry;
          fail = false;
          ahead = hours * 3600;
          const b = await appB.pay({ ...PAY, idempotencyKey: "B" });
          expect(ledger.sends.map((s) => s.hash)).toEqual([hash]);
          expect(b.hash).toBe(hash);
          // Counted once, for the app whose payment it is.
          const spent = policy.listPublic().map((p) => p.spentInWindowXno);
          expect(spent).toEqual(apps === 1 ? ["0.01", "0"] : ["0", "0.01"]);
          // The block was not A's payment, so if A still wants it, it gets one of its own.
          const a = await appA.pay({ ...PAY, idempotencyKey: "A" });
          expect(ledger.sends.map((s) => s.hash)).toEqual([hash, a.hash]);
        });
      }
    }
  }

  it("does not let a lost block bar later payments of a budget for only one", async () => {
    const ledger = new Ledger(XNO);
    let ahead = 0;
    let fail = true;
    const { host, connect } = await setup(
      rpcSigner(ledger, (body) => (fail && body.action === "process" ? "timeout" : undefined)),
      { maxClockSkewSec: 1e6 },
      new NwcPolicyStore({ nowSeconds: () => Math.floor(Date.now() / 1000) + ahead })
    );
    const small = host.createConnection({ maxPerTxXno: "0.01", budgetXno: "0.015" });
    host.start();
    const client = connect(4000, small.pairingUri);
    await failure(client.pay({ ...PAY, idempotencyKey: "day 0" }));
    fail = false;
    expect((await failure(client.pay({ ...PAY, idempotencyKey: "day 0b" }))).code).toBe("QUOTA_EXCEEDED");
    for (const day of [2, 4]) {
      ahead = day * 86_400;
      await client.pay({ ...PAY, idempotencyKey: `day ${day}` });
    }
    expect(ledger.sends).toHaveLength(2);
  });

  it.each(["revoked", "expired"])("pays an order again after its first pairing was %s", async (how) => {
    const ledger = new Ledger(XNO);
    let ahead = 0;
    let fail = true;
    const { host, connect, policy } = await setup(
      rpcSigner(ledger, (body) => (fail && body.action === "process" ? "timeout" : undefined)),
      { maxClockSkewSec: 1e6 },
      new NwcPolicyStore({ nowSeconds: () => Math.floor(Date.now() / 1000) + ahead })
    );
    const limits = { maxPerTxXno: "0.01", budgetXno: "0.03" };
    const old = host.createConnection({ ...limits, ttlSeconds: 600 });
    const fresh = host.createConnection(limits);
    host.start();
    await failure(connect(4000, old.pairingUri).pay({ ...PAY, idempotencyKey: "order" }));
    if (how === "revoked") policy.revoke(old.connection.connectionId);
    else ahead = 3600;
    fail = false;
    const { hash } = await connect(4000, fresh.pairingUri).pay({ ...PAY, idempotencyKey: "order" });
    expect(ledger.sends.map((s) => s.hash)).toEqual([hash]);
    expect(policy.get(old.connection.connectionId)!.spends).toEqual([]);
  });

  it("does not hand over a block that is on the chain when the node lags behind", async () => {
    const { ledger, node, appA, appB, lost, policy } = await twoOrders(2, true);
    node.fail = false;
    node.frontier = ledger.blocks.get(lost)!.previous;
    expect((await failure(appB.pay({ ...PAY, idempotencyKey: "B" }))).code).toBe("TRY_AGAIN");
    expect(policy.listPublic().map((c) => c.spentInWindowXno)).toEqual(["0.01", "0"]);
    node.frontier = undefined;
    const b = await appB.pay({ ...PAY, idempotencyKey: "B" });
    expect((await appA.pay({ ...PAY, idempotencyKey: "A" })).hash).toBe(lost);
    expect(ledger.sends.map((s) => s.hash)).toEqual([lost, b.hash]);
  });

  it("does not free a payment that is just being prepared", async () => {
    const ledger = new Ledger(XNO);
    const signer = rpcSigner(ledger);
    const gate = deferred();
    const send = signer.send.bind(signer);
    signer.send = async (...args) => {
      await gate.promise;
      return send(...args);
    };
    const { host, connect } = await setup(signer);
    host.start();
    const paid = connect().pay(PAY);
    await sleep(50);
    expect(await host.reconcilePendingSpends()).toMatchObject({ released: 0, stillPending: 1 });
    gate.resolve();
    const { hash } = await paid;
    expect(ledger.sends.map((s) => s.hash)).toEqual([hash]);
  });

  it("does not hand a block over while its payment is being offered again", async () => {
    const { ledger, node, appA, appB, lost, host, policy, signer } = await twoOrders(2, false);
    node.fail = false;
    const gate = deferred();
    const rebroadcast = signer.rebroadcast.bind(signer);
    signer.rebroadcast = async (b) => {
      await gate.promise;
      return rebroadcast(b);
    };
    const a = appA.pay({ ...PAY, idempotencyKey: "A" });
    await sleep(50);
    expect((await failure(appB.pay({ ...PAY, idempotencyKey: "B" }))).code).toBe("TRY_AGAIN");
    expect((await host.reconcilePendingSpends()).stillPending).toBe(1);
    gate.resolve();
    expect((await a).hash).toBe(lost);
    expect(ledger.sends).toHaveLength(1);
    expect(policy.listPublic().map((c) => c.spentInWindowXno)).toEqual(["0.01", "0"]);
  });

  it("does not offer a block again for its first payment while it is handed over", async () => {
    const { ledger, node, appA, appB, lost, signer } = await twoOrders(2, false);
    node.fail = false;
    const gate = deferred();
    const check = signer.checkBlockStatus.bind(signer);
    signer.checkBlockStatus = async (...args) => {
      await gate.promise;
      return check(...args);
    };
    const b = appB.pay({ ...PAY, idempotencyKey: "B" });
    await sleep(50);
    expect((await failure(appA.pay({ ...PAY, idempotencyKey: "A" }))).code).toBe("OUTCOME_UNKNOWN");
    gate.resolve();
    expect((await b).hash).toBe(lost);
    expect((await appA.pay({ ...PAY, idempotencyKey: "A" })).hash).not.toBe(lost);
    expect(ledger.sends).toHaveLength(2);
  });

  it("does not credit a block to its first payment when a lookup ends after the handover", async () => {
    const { node, appB, lost, host, signer, policy } = await twoOrders(2, false);
    node.fail = false;
    const gate = deferred();
    const check = signer.checkBlockStatus.bind(signer);
    signer.checkBlockStatus = async (...args) => {
      signer.checkBlockStatus = check;
      await gate.promise;
      return check(...args);
    };
    const lookup = host.reconcilePendingSpends();
    expect((await appB.pay({ ...PAY, idempotencyKey: "B" })).hash).toBe(lost);
    gate.resolve();
    expect((await lookup).confirmed).toBe(0);
    expect(policy.listPublic().map((c) => c.spentInWindowXno)).toEqual(["0", "0.01"]);
  });

  it("gives one receipt when the block turns out to be on chain during the handover", async () => {
    const { ledger, node, appA, appB, lost } = await twoOrders(2, false);
    node.fail = false;
    // Whoever got the block earlier publishes it just before the wallet does.
    node.beforeBroadcast = () => ledger.process(node.lostBlock!);
    const b = await appB.pay({ ...PAY, idempotencyKey: "B" });
    const a = await appA.pay({ ...PAY, idempotencyKey: "A" });
    expect(b.hash).toBe(lost);
    expect(ledger.sends.map((s) => s.hash)).toEqual([b.hash, a.hash]);
  });

  it.each(["before the handover", "before the broadcast", "after the broadcast"])(
    "makes one payment per request after a crash %s",
    async (when) => {
      const dir = mkdtempSync(join(tmpdir(), "nwc-"));
      cleanup.push(() => rmSync(dir, { recursive: true, force: true }));
      const stateFile = join(dir, "state.json");
      const ledger = new Ledger(XNO);
      let lose = true;
      let crash: { state: string; blocks: Array<Record<string, string>> } | undefined;
      const snapshot = () => {
        crash ??= { state: readFileSync(stateFile, "utf8"), blocks: [...ledger.blocks.values()] };
      };
      const first = await setup(
        rpcSigner(ledger, (body) => {
          if (lose) return body.action === "process" ? "timeout" : undefined;
          if (when === "before the handover" && body.action === "work_generate") snapshot();
          if (body.action !== "process") return undefined;
          if (when === "before the broadcast") snapshot();
          const reply = ledger.process(body.block);
          snapshot();
          return reply;
        }),
        {},
        new NwcPolicyStore({ stateFile })
      );
      const other = first.host.createConnection({ maxPerTxXno: "0.01", budgetXno: "0.03" });
      first.host.start();
      await failure(first.connect().pay({ ...PAY, idempotencyKey: "A" }));
      lose = false;
      await first.connect(4000, other.pairingUri).pay({ ...PAY, idempotencyKey: "B" });
      await first.host.close();

      writeFileSync(stateFile, crash!.state);
      const after = new Ledger(XNO);
      for (const b of crash!.blocks) after.process(b);
      const policy = new NwcPolicyStore({ stateFile });
      const host = new NwcWalletHost({
        signer: rpcSigner(after),
        policyStore: policy,
        defaultRelayUrl: other.connection.relayUrl,
      });
      cleanup.push(() => host.close());
      host.start();
      const b = await first.connect(4000, other.pairingUri).pay({ ...PAY, idempotencyKey: "B" });
      const a = await first.connect().pay({ ...PAY, idempotencyKey: "A" });
      expect(new Set([a.hash, b.hash])).toEqual(new Set(after.sends.map((s) => s.hash)));
      expect(after.sends).toHaveLength(2);
      expect(policy.listPublic().map((c) => c.spentInWindowXno)).toEqual(["0.01", "0.01"]);
    }
  );

  it("names the block in the log when a node falsely said that it took it, and a different payment clears the way", async () => {
    const ledger = new Ledger(XNO);
    let lie = true;
    const events: string[] = [];
    const { host, connect } = await setup(
      rpcSigner(ledger, (body) =>
        lie && body.action === "process" ? { hash: computeStateBlockHash(body.block)! } : undefined
      ),
      { onEvent: (e) => void events.push(String(e.detail)) }
    );
    host.start();
    const client = connect();
    const { hash } = await client.pay(PAY);
    lie = false;
    expect((await failure(client.pay(PAY))).code).toBe("TRY_AGAIN");
    expect(events.some((e) => e.startsWith("TRY_AGAIN") && e.includes(String(hash)))).toBe(true);
    await client.pay({ ...PAY, amountXno: "0.001" });
    await client.pay(PAY);
    expect(ledger.sends).toHaveLength(2);
  });

  it("does not take last month's block for this month's payment when the node lags behind", async () => {
    const ledger = new Ledger(XNO);
    const start = ledger.frontier;
    let lagging = false;
    let processed = 0;
    const signer = rpcSigner(ledger, (body) => {
      if (body.action === "process") processed += 1;
      return lagging && body.action === "account_info" ? { frontier: start } : undefined;
    });
    const { host, connect, policy } = await setup(signer);
    const other = host.createConnection({ maxPerTxXno: "0.01", budgetXno: "0.03" });
    host.start();
    const client = connect();
    const month1 = await client.pay({ ...PAY, idempotencyKey: "month1" });
    lagging = true;
    for (const app of [client, connect(4000, other.pairingUri)]) {
      const err = await failure(app.pay({ ...PAY, idempotencyKey: "month2" }));
      expect(err.code).toBe("TRY_AGAIN");
    }
    expect(processed).toBe(1);
    expect(policy.listPublic().map((c) => c.spentInWindowXno)).toEqual(["0.01", "0"]);
    lagging = false;
    const month2 = await client.pay({ ...PAY, idempotencyKey: "month2" });
    expect(ledger.sends.map((s) => s.hash)).toEqual([month1.hash, month2.hash]);
  });

  it("does not report a block twice for a signer that does not announce its blocks", async () => {
    const signer = { ...fakeSigner() };
    signer.send = async (p) => ({
      hash: "1".repeat(64),
      to: p.to,
      amountRaw: p.amountRaw.toString(),
      amountXno: "0.01",
    });
    const { host, connect, policy } = await setup(signer);
    host.start();
    await connect().pay(PAY);
    expect((await failure(connect().pay(PAY))).code).toBe("TRY_AGAIN");
    expect(policy.listPublic()[0].spentInWindowXno).toBe("0.01");
  });

  it("separates two orders that an older version recorded with the same block", async () => {
    const ledger = new Ledger(XNO);
    let offline = true;
    const { host, connect, policy, id } = await setup(
      rpcSigner(ledger, () => (offline ? "timeout" : undefined))
    );
    const { hash } = await rpcSigner(ledger).send({ to: RECIPIENT, amountRaw: XNO / 100n });
    const entry = { ts: Math.floor(Date.now() / 1000), to: RECIPIENT, amountRaw: (XNO / 100n).toString(), hash };
    policy.get(id)!.spends.push(
      { ...entry, id: "res_a", status: "pending", idempotencyKey: "A" },
      { ...entry, id: "res_b", status: "committed", idempotencyKey: "B" },
      { ...entry, id: "res_c", status: "pending" }
    );
    // Our own records are enough to know this, without any node.
    expect((await host.reconcilePendingSpends()).released).toBe(2);
    offline = false;
    host.start();
    const a = await connect().pay({ ...PAY, idempotencyKey: "A" });
    expect(a.hash).not.toBe(hash);
    expect(ledger.sends).toHaveLength(2);
    expect(policy.listPublic()[0].spentInWindowXno).toBe("0.02");
  });
});

describe("offering an earlier block again", () => {
  it("only happens within the budget as it is by then", async () => {
    let ahead = 0;
    const now = () => Math.floor(Date.now() / 1000) + ahead;
    const ledger = new Ledger(XNO);
    const offered: string[] = [];
    let lose = true;
    const signer = rpcSigner(ledger, (body) => {
      if (body.action !== "process") return undefined;
      offered.push(computeStateBlockHash(body.block)!);
      return lose ? "timeout" : undefined;
    });
    const { host, connect, policy } = await setup(
      signer,
      { maxClockSkewSec: 1e6 },
      new NwcPolicyStore({ nowSeconds: now })
    );
    host.start();
    const client = connect();
    await failure(client.pay({ ...PAY, idempotencyKey: "old" }));
    ahead = 2 * 86_400;
    // Lost as well, so that the first block could still land. They use up today's budget.
    for (const amountXno of ["0.009", "0.008", "0.0075"]) await failure(client.pay({ to: RECIPIENT, amountXno }));
    const before = offered.length;
    lose = false;
    await failure(client.pay({ ...PAY, idempotencyKey: "old" }));
    expect(offered).toHaveLength(before);
    expect(ledger.sends).toEqual([]);

    ahead = 4 * 86_400;
    const { hash } = await client.pay({ ...PAY, idempotencyKey: "old" });
    expect(ledger.sends.map((s) => s.hash)).toEqual([hash]);
    expect(policy.listPublic()[0].spentInWindowXno).toBe("0.01");
  });

  it("computes new work if the block was refused for its work", async () => {
    const ledger = new Ledger(XNO);
    let work = "0000000000000bad";
    const offered: string[] = [];
    const signer = rpcSigner(ledger, (body) => {
      if (body.action === "work_generate") return { work };
      if (body.action !== "process") return undefined;
      offered.push(body.block.work.toLowerCase());
      return body.block.work.toLowerCase().endsWith("bad")
        ? { error: "Block work is less than threshold" }
        : undefined;
    });
    const { host, connect, policy } = await setup(signer);
    host.start();
    const client = connect();
    await failure(client.pay({ ...PAY, idempotencyKey: "order" }));
    const { hash } = policy.listUnsettledSpends()[0].entry;
    work = "0123456789abcdef";
    expect((await client.pay({ ...PAY, idempotencyKey: "order" })).hash).toBe(hash);
    expect(ledger.sends.map((s) => s.hash)).toEqual([hash]);
    expect(offered).toEqual(["0000000000000bad", "0000000000000bad", work]);
  });
});

describe("answers that must not make an app pay twice", () => {
  it("answers a payment that a graceful restart interrupts", async () => {
    const paid: unknown[] = [];
    const { host, makeHost, connect } = await setup(fakeSigner(paid, 200));
    host.start();
    const client = connect();
    await client.getInfo();
    const answer = client.pay(PAY);
    answer.catch(() => undefined);
    await sleep(80);
    await host.close();
    makeHost().start();
    expect((await answer).hash).toMatch(/1$/);
    expect(paid).toHaveLength(1);
  });

  /** A relay that shows every envelope to `route`, which returns what to deliver instead. */
  async function customRelay(route: (envelope: any) => any[]) {
    const server = new WebSocketServer({ port: 0, host: "127.0.0.1" });
    await once(server, "listening");
    const subscribers = new Map<string, Set<WebSocket>>();
    server.on("connection", (ws) =>
      ws.on("message", (data) => {
        const msg = JSON.parse(data.toString());
        if (msg.action === "subscribe") {
          subscribers.set(msg.pub, (subscribers.get(msg.pub) ?? new Set()).add(ws));
          ws.send(JSON.stringify({ type: "subscribed", pub: msg.pub }));
        } else if (msg.action === "send") {
          for (const envelope of route(msg.envelope)) {
            for (const s of subscribers.get(envelope.to) ?? []) {
              s.send(JSON.stringify({ type: "envelope", envelope }));
            }
          }
        }
      })
    );
    cleanup.push(() => {
      for (const c of server.clients) c.terminate();
      server.close();
    });
    return `ws://127.0.0.1:${(server.address() as AddressInfo).port}`;
  }

  it("repeats the receipt when the relay delivers a request twice and loses the first answer", async () => {
    const paid: unknown[] = [];
    let answers = 0;
    const url = await customRelay((e) =>
      e.dir === "req" ? [e, e] : ++answers === 1 ? [] : [e]
    );
    const { host, connect } = await setup(fakeSigner(paid), { defaultRelayUrl: url });
    host.start();
    const receipt = await connect().pay(PAY);
    expect(receipt).toMatchObject({ idempotentReplay: true, hash: "1".padStart(64, "0") });
    expect(paid).toHaveLength(1);
  });

  it.each([
    ["REPLAY_DETECTED", 0, { error: { code: "REPLAY_DETECTED", message: "Duplicate request" } }],
    ["a response from another time", -1000, { result: {} }],
    ["a malformed response", 0, { result: "paid" }],
  ])("reports %s as an unknown outcome", async (_name, skew, payload) => {
    const ctx: { conn?: ConnectionPolicy } = {};
    const url = await customRelay((e) => [
      encryptEnvelope({
        privHex: ctx.conn!.walletPrivHex,
        fromPubHex: ctx.conn!.walletPubHex,
        toPubHex: ctx.conn!.clientPubHex,
        dir: "res",
        id: e.id,
        ts: Math.floor(Date.now() / 1000) + skew,
        payload,
      }),
    ]);
    const { policy, connect, id } = await setup(fakeSigner(), { defaultRelayUrl: url });
    ctx.conn = policy.get(id);
    const err = await failure(connect().pay({ ...PAY, idempotencyKey: "order" }));
    expect(err).toMatchObject({ code: "OUTCOME_UNKNOWN", idempotencyKey: "order" });
    expect(err.message).toMatch(/idempotency/i);
  });

  it("does not say that an expired retry did nothing when the first attempt may have paid", async () => {
    let ahead = 0;
    const signer = rpcSigner(new Ledger(XNO), (b) => (b.action === "process" ? "timeout" : undefined));
    const { host, connect } = await setup(signer, {
      nowSeconds: () => Math.floor(Date.now() / 1000) + ahead,
    });
    host.start();
    const client = connect(1500);
    await failure(client.pay({ ...PAY, idempotencyKey: "order" }));
    ahead = 10;
    expect((await failure(client.pay({ ...PAY, idempotencyKey: "order" }))).code).toBe(
      "OUTCOME_UNKNOWN"
    );
    expect((await failure(client.pay({ ...PAY, idempotencyKey: "other" }))).code).toBe(
      "REQUEST_EXPIRED"
    );
  });

  it("does not run two hosts on one policy store", async () => {
    const { host, makeHost } = await setup(fakeSigner());
    host.start();
    const second = makeHost();
    expect(() => second.start()).toThrow(/already running/i);
    await second.close();
    expect(() => makeHost().start()).toThrow(/already running/i);
    await host.close();
    makeHost().start();
  });
});
