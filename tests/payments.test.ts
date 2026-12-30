import { afterEach, describe, expect, it } from "vitest";
import { computeStateBlockHash } from "../src/blake2b";
import { NwcClient, NwcClientError } from "../src/client";
import { AmbiguousBroadcastError } from "../src/nano-signer";
import { block } from "../src/nano-web";
import { NwcPolicyStore } from "../src/policy";
import { createNwcRelay, type NwcRelayInstance } from "../src/relay";
import type { NanoSigner } from "../src/types";
import { NwcWalletHost, type NwcWalletHostOptions } from "../src/wallet-host";
import { ACCT, fakeSigner, Ledger, RECIPIENT, rpcSigner, sleep, XNO } from "./helpers";

const cleanup: Array<() => unknown> = [];
afterEach(async () => {
  while (cleanup.length > 0) await cleanup.pop()!();
});

async function setup(signer: NanoSigner, hostOptions: Partial<NwcWalletHostOptions> = {}) {
  const relay: NwcRelayInstance = await createNwcRelay({ port: 0 });
  cleanup.push(() => relay.close());
  const policy = new NwcPolicyStore();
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
  const connect = (timeoutMs = 4000) => {
    const client = new NwcClient({ pairingUri: paired.pairingUri, timeoutMs });
    cleanup.push(() => client.close());
    return client;
  };
  return { host, makeHost, policy, connect, id: paired.connection.connectionId };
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

  it("accepts an epoch upgrade block, signed by the network, as frontier", async () => {
    const ledger = new Ledger(XNO);
    const epoch = {
      ...ledger.blocks.get(ledger.frontier)!,
      previous: ledger.frontier,
      link: Buffer.from("epoch v2 block").toString("hex").toUpperCase().padEnd(64, "0"),
      signature: "1".repeat(128),
    };
    ledger.frontier = computeStateBlockHash(epoch as never)!;
    ledger.blocks.set(ledger.frontier, epoch);
    await rpcSigner(ledger).send({ to: RECIPIENT, amountRaw: 5n });
    expect(ledger.sends.map((s) => s.amountRaw)).toEqual([5n]);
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

  it("releases the budget only when every tried node rejects the block itself", async () => {
    const ledger = new Ledger(XNO);
    let answer: Record<string, unknown> = { error: "Block work is less than threshold" };
    const signer = rpcSigner(ledger, (b) => (b.action === "process" ? answer : undefined));
    const { host, policy, connect } = await setup(signer);
    host.start();
    const client = connect();
    expect((await failure(client.pay(PAY))).code).toBe("INTERNAL_ERROR");
    expect(policy.listPendingSpends()).toHaveLength(0);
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

  it("releases a dead payment only once another of our blocks was confirmed in its place", async () => {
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
    expect(await host.reconcilePendingSpends()).toMatchObject({ released: 1 });
    expect(policy.listPendingSpends()).toHaveLength(0);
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
