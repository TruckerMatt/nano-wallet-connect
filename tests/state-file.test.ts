import { spawn, type ChildProcess } from "node:child_process";
import { once } from "node:events";
import { copyFileSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { build } from "esbuild";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { generateX25519KeyPair } from "../src/crypto";
import { NwcPolicyStore } from "../src/policy";
import { NwcWalletHost } from "../src/wallet-host";
import { fakeSigner, RECIPIENT, XNO } from "./helpers";

let bundleDir: string;
let childScript: string;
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
    expect(final.get(busy)!.seenIds.length).toBeGreaterThan(0);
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
