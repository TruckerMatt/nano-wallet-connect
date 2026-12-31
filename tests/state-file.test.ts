import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { once } from "node:events";
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { build } from "esbuild";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { generateX25519KeyPair } from "../src/crypto";
import { NwcPolicyStore } from "../src/policy";
import type { SignedStateBlock } from "../src/types";
import { NwcWalletHost } from "../src/wallet-host";
import { fakeSigner, RECIPIENT, XNO } from "./helpers";

/** Only stored, never checked, by the policy store. */
const BLOCK = {} as SignedStateBlock;
let bundleDir: string;
let childScript: string;
let cliScript: string;
let dir: string;
let stateFile: string;
const children: ChildProcess[] = [];

beforeAll(async () => {
  bundleDir = mkdtempSync(join(tmpdir(), "nwc-child-"));
  childScript = join(bundleDir, "child.cjs");
  await build({
    entryPoints: [join(import.meta.dirname, "child.ts")],
    outfile: childScript,
    bundle: true,
    platform: "node",
    format: "cjs",
    logLevel: "error",
  });
  cliScript = join(bundleDir, "cli.mjs");
  await build({
    entryPoints: [join(import.meta.dirname, "..", "src", "cli.ts")],
    outfile: cliScript,
    bundle: true,
    platform: "node",
    format: "esm",
    logLevel: "error",
    banner: {
      js: 'import { createRequire } from "node:module"; const require = createRequire(import.meta.url);',
    },
  });
});
afterAll(() => rmSync(bundleDir, { recursive: true, force: true }));

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "nwc-state-"));
  stateFile = join(dir, "state.json");
});
afterEach(async () => {
  await Promise.all(children.splice(0).map(kill));
  rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
});

async function startChild(...args: string[]) {
  const child = spawn(process.execPath, [childScript, ...args], {
    stdio: ["ignore", "pipe", "inherit"],
  });
  children.push(child);
  let output = "";
  child.stdout!.on("data", (d: Buffer) => (output += d.toString()));
  while (!output.includes("ready")) await once(child.stdout!, "data");
  return { child, output: () => output };
}

async function kill(child: ChildProcess) {
  if (child.exitCode !== null || child.signalCode !== null) return;
  const exited = once(child, "exit");
  child.kill("SIGKILL");
  await exited;
}

function pair(store: NwcPolicyStore, extra: object = {}) {
  const w = generateX25519KeyPair();
  return store.addConnection({
    walletPubHex: w.publicKeyHex,
    walletPrivHex: w.privateKeyHex,
    clientPubHex: generateX25519KeyPair().publicKeyHex,
    relayUrl: "ws://127.0.0.1:4040",
    methods: ["pay"],
    maxPerTxRaw: XNO,
    budgetRaw: XNO,
    budgetPeriod: "day",
    ...extra,
  });
}

describe("state file shared by several processes", () => {
  it("never loses a pairing or a revocation while a daemon keeps writing", async () => {
    const busy = pair(new NwcPolicyStore({ stateFile })).connectionId;
    const daemon = await startChild("daemon", stateFile, busy);
    // The loop below never pauses, and can keep the lock from a daemon that has not written yet.
    while (!daemon.output().includes("wrote")) await once(daemon.child.stdout!, "data");
    const revoked: string[] = [];
    for (let i = 0; i < 60; i++) {
      // A new store each time, like one `nano-nwc` run after another.
      const { connectionId } = pair(new NwcPolicyStore({ stateFile }));
      expect(new NwcPolicyStore({ stateFile }).revoke(connectionId)).toBeDefined();
      revoked.push(connectionId);
    }
    await kill(daemon.child);
    expect(daemon.output()).not.toContain("error");
    const final = new NwcPolicyStore({ stateFile });
    expect(revoked.filter((id) => final.get(id)?.revoked !== true)).toEqual([]);
    const written = [...daemon.output().matchAll(/wrote (\S+);/g)].map((m) => m[1]);
    expect(written.length).toBeGreaterThan(0);
    const kept = new Set(final.get(busy)!.seenIds.map((e) => e.id));
    expect(written.filter((id) => !kept.has(id))).toEqual([]);
  }, 40_000);

  it("carries on at once after a process died holding the lock", async () => {
    const { connectionId } = pair(new NwcPolicyStore({ stateFile }));
    const { child } = await startChild("die-in-transaction", stateFile);
    await kill(child);
    const started = Date.now();
    expect(new NwcPolicyStore({ stateFile }).revoke(connectionId)!.revoked).toBe(true);
    expect(Date.now() - started).toBeLessThan(3000);
  });

  it("refuses a second daemon until the first one ends, even by crashing", async () => {
    pair(new NwcPolicyStore({ stateFile }));
    const { child } = await startChild("claim", stateFile);
    const make = () =>
      new NwcWalletHost({
        signer: fakeSigner(),
        policyStore: new NwcPolicyStore({ stateFile }),
      });
    expect(() => make().start()).toThrow(/already running/i);
    // The state file itself stays usable for `pair`, `revoke` and `list`.
    pair(new NwcPolicyStore({ stateFile }));
    await kill(child);

    const first = make();
    first.start();
    const second = make();
    expect(() => second.start()).toThrow(/already running/i);
    await second.close();
    expect(() => make().start()).toThrow(/already running/i);
    await first.close();
    const third = make();
    third.start();
    await third.close();
  });

  it("does not bring a released reservation back from another store's memory", () => {
    const a = new NwcPolicyStore({ stateFile });
    const { connectionId } = pair(a);
    const reservation = a.reserveSpend(connectionId, { to: RECIPIENT, amountRaw: XNO });
    const b = new NwcPolicyStore({ stateFile });
    a.releaseSpend(connectionId, reservation);
    b.checkAndRecordRequestId(connectionId, "request_00000001", Math.floor(Date.now() / 1000));
    expect(new NwcPolicyStore({ stateFile }).listPendingSpends()).toEqual([]);
  });

  it("puts memory back when the change could not be written", () => {
    const store = new NwcPolicyStore({ stateFile });
    const { connectionId } = pair(store);
    const inner = store as unknown as { writeStateFile: () => void };
    const write = inner.writeStateFile;
    inner.writeStateFile = () => {
      throw new Error("disk full");
    };
    expect(() => store.revoke(connectionId)).toThrow(/disk full/);
    expect(() => store.reserveSpend(connectionId, { to: RECIPIENT, amountRaw: XNO })).toThrow();
    inner.writeStateFile = write;
    expect(store.get(connectionId)!.revoked).toBe(false);
    expect(store.listPendingSpends()).toEqual([]);
  });

  it("loads a state file written by v0.1.0 and keeps enforcing what it says", () => {
    copyFileSync(join(import.meta.dirname, "fixtures", "state-v0.1.0.json"), stateFile);
    const now = 1_750_000_100;
    const store = new NwcPolicyStore({ stateFile, nowSeconds: () => now });
    const [bot, gone] = store.listPublic();
    expect(bot).toMatchObject({ name: "old bot", revoked: false, spentInWindowXno: "0.02" });
    expect(gone.revoked).toBe(true);
    expect(store.findByIdempotencyKey(bot.connectionId, "order_1")!.status).toBe("committed");
    expect(() =>
      store.checkAndRecordRequestId(bot.connectionId, "req_old_00000001", now)
    ).toThrow(/duplicate/i);
    expect(() =>
      store.reserveSpend(bot.connectionId, { to: RECIPIENT, amountRaw: XNO / 25n })
    ).toThrow();
    const id = store.reserveSpend(bot.connectionId, { to: RECIPIENT, amountRaw: XNO / 100n });
    store.commitSpend(bot.connectionId, id, "b".repeat(64));
    expect(JSON.parse(readFileSync(stateFile, "utf8")).connections[0].spends).toHaveLength(3);
  });

  it("counts a rejected payment like a made one: for its window, or for good in a total budget", () => {
    for (const budgetPeriod of ["day", "total"] as const) {
      const file = join(dir, `${budgetPeriod}.json`);
      let now = 1_750_000_000;
      const open = () => new NwcPolicyStore({ stateFile: file, nowSeconds: () => now });
      const store = open();
      const { connectionId } = pair(store, { budgetPeriod });
      const reservation = store.reserveSpend(connectionId, { to: RECIPIENT, amountRaw: XNO });
      store.recordPendingBlock(connectionId, reservation, "a".repeat(64), "b".repeat(64), BLOCK);
      expect(store.rejectSpend(connectionId, reservation)).toBe(true);
      expect(open().listPublic()[0].remainingInWindowRaw).toBe("0");
      now += 86_401;
      expect(open().listPublic()[0].remainingInWindowRaw).toBe(
        budgetPeriod === "day" ? XNO.toString() : "0"
      );
      // Offering the block again makes it count from now on.
      store.renewSpend(connectionId, reservation);
      expect(open().listPublic()[0].remainingInWindowRaw).toBe("0");
    }
  });

  it("keeps amounts and keys of rejected payments when it folds old entries", () => {
    const store = new NwcPolicyStore();
    const { connectionId } = pair(store);
    for (let i = 0; i < 502; i++) {
      const id = store.reserveSpend(connectionId, {
        to: RECIPIENT,
        amountRaw: 1n,
        idempotencyKey: `k${i}`,
      });
      store.recordPendingBlock(connectionId, id, i.toString(16).padStart(64, "0"), "b".repeat(64), BLOCK);
      store.rejectSpend(connectionId, id);
    }
    expect(store.get(connectionId)!.spends).toHaveLength(500);
    expect(store.listPublic()[0].spentInWindowRaw).toBe("502");
    expect(store.findByIdempotencyKey(connectionId, "k0")!.status).toBe("rejected");
  });

  it("keeps every rejected payment of a total budget releasable", () => {
    const store = new NwcPolicyStore();
    const { connectionId } = pair(store, { budgetPeriod: "total" });
    const sign = (i: number) => {
      const id = store.reserveSpend(connectionId, { to: RECIPIENT, amountRaw: 1n });
      const hash = i.toString(16).padStart(64, "0");
      store.recordPendingBlock(connectionId, id, hash, "b".repeat(64), BLOCK);
      return { id, hash };
    };
    const reject = (i: number) => store.rejectSpend(connectionId, sign(i).id);
    reject(0);
    // Enough payments for the first one to be folded.
    for (let i = 1; i <= 502; i++) {
      const { id, hash } = sign(i);
      store.commitSpend(connectionId, id, hash);
    }
    const [{ entry }] = store.listUnsettledSpends();
    expect(entry.hash).toBe("0".repeat(64));
    expect(store.listPublic()[0].spentInWindowRaw).toBe("503");
    expect(store.releaseSpend(connectionId, entry.id, { force: true })).toBe(true);
    expect(store.listPublic()[0].spentInWindowRaw).toBe("502");

    // They are never dropped, so there is a limit.
    for (let i = 1000; i < 1500; i++) reject(i);
    expect(() => sign(2000)).toThrow(/rejected payments/);
    store.releaseSpend(connectionId, store.listUnsettledSpends()[0].entry.id, { force: true });
    expect(() => sign(2000)).not.toThrow();
  });

  it("lets only one payment have a block, also after a restart and after folding", () => {
    const store = new NwcPolicyStore({ stateFile });
    const a = pair(store).connectionId;
    const b = pair(store).connectionId;
    const reserve = (id: string, idempotencyKey?: string) =>
      store.reserveSpend(id, { to: RECIPIENT, amountRaw: 1n, idempotencyKey });
    const [HASH, PREV] = ["a".repeat(64), "b".repeat(64)];
    const first = reserve(a);
    store.recordPendingBlock(a, first, HASH, PREV, BLOCK);
    const second = reserve(b);
    const claim = (s: NwcPolicyStore) => {
      try {
        s.recordPendingBlock(b, second, HASH, PREV, BLOCK);
      } catch (err) {
        return err;
      }
    };
    expect(claim(new NwcPolicyStore({ stateFile }))).toMatchObject({
      code: "TRY_AGAIN",
      owner: { connectionId: a, entry: { id: first } },
    });
    store.commitSpend(a, first, HASH);
    // The entry leaves the list when 500 newer ones exist.
    const state = JSON.parse(readFileSync(stateFile, "utf8"));
    const conn = state.connections.find((c: { connectionId: string }) => c.connectionId === a);
    for (let i = 0; i < 500; i++) {
      conn.spends.push({
        id: `s${i}`,
        ts: conn.spends[0].ts,
        to: RECIPIENT,
        amountRaw: "1",
        status: "committed",
        hash: i.toString(16).padStart(64, "0"),
      });
    }
    writeFileSync(stateFile, JSON.stringify(state));
    const last = reserve(a);
    store.recordPendingBlock(a, last, "c".repeat(64), PREV, BLOCK);
    store.commitSpend(a, last, "c".repeat(64));
    const restarted = new NwcPolicyStore({ stateFile });
    expect(restarted.get(a)!.spends.some((s) => s.id === first)).toBe(false);
    const err = claim(restarted);
    expect(err).toMatchObject({ code: "TRY_AGAIN" });
    expect((err as { owner?: unknown }).owner).toBeUndefined();
    expect(restarted.commitSpend(b, second, HASH)).toBe(false);
  });

  it("hands a block over in one write, unless it is known to be paid", () => {
    const store = new NwcPolicyStore({ stateFile });
    const [a, b, c] = [0, 1, 2].map(() => pair(store).connectionId);
    const [HASH, PREV] = ["A".repeat(64), "B".repeat(64)];
    const reserve = (id: string) =>
      store.reserveSpend(id, { to: RECIPIENT, amountRaw: 1n, idempotencyKey: "k" });
    const take = (id: string, entry: string, takeOver: string) =>
      store.recordPendingBlock(id, entry, HASH, PREV, BLOCK, takeOver);
    const [first, second, third] = [reserve(a), reserve(b), reserve(c)];
    store.recordPendingBlock(a, first, HASH, PREV, BLOCK);
    expect(() => take(b, second, "C".repeat(64))).toThrow(/Nothing was sent/);
    expect(take(b, second, HASH)).toMatchObject([{ connectionId: a, entry: { id: first } }]);
    const restarted = new NwcPolicyStore({ stateFile });
    expect(restarted.get(a)!.spends).toEqual([]);
    expect(restarted.get(b)!.spends).toMatchObject([{ id: second, hash: HASH, block: BLOCK }]);
    expect(store.commitSpend(a, first, HASH)).toBe(false);
    expect(store.commitSpend(b, second, HASH)).toBe(true);
    expect(() => take(c, third, HASH)).toThrow(/Nothing was sent/);
    expect(store.get(b)!.spends).toHaveLength(1);
  });

  it("does not record a block for a connection that was revoked meanwhile", () => {
    const store = new NwcPolicyStore();
    const { connectionId } = pair(store);
    const id = store.reserveSpend(connectionId, { to: RECIPIENT, amountRaw: 1n });
    store.revoke(connectionId);
    expect(() =>
      store.recordPendingBlock(connectionId, id, "a".repeat(64), "b".repeat(64), BLOCK)
    ).toThrow(/revoked/i);
    expect(store.listPendingSpends()[0].entry.hash).toBeUndefined();
  });

  it("frees a signed payment only by force, with a warning", () => {
    const store = new NwcPolicyStore({ stateFile });
    const { connectionId } = pair(store);
    const id = store.reserveSpend(connectionId, { to: RECIPIENT, amountRaw: 1n });
    store.recordPendingBlock(connectionId, id, "a".repeat(64), "b".repeat(64), BLOCK);
    expect(store.releaseSpend(connectionId, id)).toBe(false);
    const cli = (...extra: string[]) =>
      spawnSync(
        process.execPath,
        [cliScript, "release-pending", "--state-file", stateFile, "--id", connectionId, "--reservation", id, ...extra],
        { encoding: "utf8" }
      );
    const refused = cli();
    expect(refused.status).not.toBe(0);
    expect(refused.stderr).toContain("A".repeat(64));
    expect(refused.stderr).toContain("--force");
    expect(new NwcPolicyStore({ stateFile }).listPendingSpends()).toHaveLength(1);
    const forced = cli("--force");
    expect(forced.status).toBe(0);
    expect(forced.stderr).toMatch(/warning/i);
    expect(new NwcPolicyStore({ stateFile }).listPendingSpends()).toHaveLength(0);
  });

  it("treats an empty recipient list as nobody", () => {
    const store = new NwcPolicyStore();
    expect(() => pair(store, { allowedRecipients: [] })).toThrow(/allowedRecipients/);
    const conn = pair(store);
    conn.allowedRecipients = [];
    expect(() =>
      store.reserveSpend(conn.connectionId, { to: RECIPIENT, amountRaw: 1n })
    ).toThrow(/allowlist/);
  });
});
