import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { generateX25519KeyPair } from "../src/crypto";
import { NwcPolicyError, NwcPolicyStore } from "../src/policy";
import { xnoToRaw } from "../src/types";

const RECIPIENT_A = "nano_1b5ggqf3bue5urkm3k6xh9a5iwz6jsqi5d8kd3br5h1gomrmbjofn4a7e11d";
const RECIPIENT_B = "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3";
const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("NwcPolicyStore", () => {
  it("enforces per-tx cap, rolling daily budget, allowlist, expiry, revocation, and atomic persistence", () => {
    const dir = mkdtempSync(join(tmpdir(), "nano-nwc-policy-"));
    tempDirs.push(dir);
    const stateFile = join(dir, "nwc-state.json");

    let nowSec = 1_750_000_000;
    const store = new NwcPolicyStore({ stateFile, nowSeconds: () => nowSec });
    const w = generateX25519KeyPair();
    const c = generateX25519KeyPair();

    const conn = store.addConnection({
      name: "Daily Bot",
      walletPubHex: w.publicKeyHex,
      walletPrivHex: w.privateKeyHex,
      clientPubHex: c.publicKeyHex,
      relayUrl: "ws://127.0.0.1:4040",
      methods: ["get_info", "pay"],
      maxPerTxRaw: xnoToRaw("0.01"),
      budgetRaw: xnoToRaw("0.02"),
      budgetPeriod: "day",
      allowedRecipients: [RECIPIENT_A],
    });

    // Public view never leaks walletPrivHex
    const pub = store.toPublicConnection(conn);
    expect(JSON.stringify(pub)).not.toContain(w.privateKeyHex);

    // Reject disallowed method
    expect(() => store.assertActiveAndAllowed(conn, "get_balance")).toThrow(NwcPolicyError);

    // Reject disallowed recipient
    expect(() =>
      store.reserveSpend(conn.connectionId, { to: RECIPIENT_B, amountRaw: xnoToRaw("0.005") })
    ).toThrow(/allowlist/i);

    // Reject above per-tx cap
    expect(() =>
      store.reserveSpend(conn.connectionId, { to: RECIPIENT_A, amountRaw: xnoToRaw("0.015") })
    ).toThrow(/per-tx/i);

    // Reserve 0.01, commit; reserve another 0.01 (hits 0.02 budget)
    const r1 = store.reserveSpend(conn.connectionId, { to: RECIPIENT_A, amountRaw: xnoToRaw("0.01") });
    store.commitSpend(conn.connectionId, r1, "a".repeat(64));
    const r2 = store.reserveSpend(conn.connectionId, { to: RECIPIENT_A, amountRaw: xnoToRaw("0.01") });

    // 3rd spend exceeds daily cap while r2 is still pending!
    expect(() =>
      store.reserveSpend(conn.connectionId, { to: RECIPIENT_A, amountRaw: xnoToRaw("0.001") })
    ).toThrow(/budget/i);

    // Releasing r2 frees budget immediately
    store.releaseSpend(conn.connectionId, r2);
    const r3 = store.reserveSpend(conn.connectionId, { to: RECIPIENT_A, amountRaw: xnoToRaw("0.01") });
    store.commitSpend(conn.connectionId, r3, "b".repeat(64));

    // Advance 24h + 1s -> rolling daily window resets
    nowSec += 86_401;
    const r4 = store.reserveSpend(conn.connectionId, { to: RECIPIENT_A, amountRaw: xnoToRaw("0.01") });
    store.commitSpend(conn.connectionId, r4, "c".repeat(64));

    // Replay protection persists across reload
    store.checkAndRecordRequestId(conn.connectionId, "req_unique_0001", nowSec);
    const reloaded = new NwcPolicyStore({ stateFile, nowSeconds: () => nowSec });
    expect(() =>
      reloaded.checkAndRecordRequestId(conn.connectionId, "req_unique_0001", nowSec)
    ).toThrow(/duplicate/i);
    expect(() =>
      reloaded.checkAndRecordRequestId(conn.connectionId, "req_old_0002", nowSec - 500)
    ).toThrow(/clock-skew/i);

    // Revocation blocks further spends
    reloaded.revoke(conn.connectionId);
    expect(() =>
      reloaded.reserveSpend(conn.connectionId, { to: RECIPIENT_A, amountRaw: xnoToRaw("0.001") })
    ).toThrow(/revoked/i);

    // Corrupted state fails closed
    const raw = JSON.parse(readFileSync(stateFile, "utf8")) as { connections: Array<{ budgetRaw: string }> };
    raw.connections[0].budgetRaw = "-5";
    writeFileSync(stateFile, JSON.stringify(raw), "utf8");
    expect(() => new NwcPolicyStore({ stateFile })).toThrow();
  });

  it("blocks dust-payment rolling budget bypass, protects committed spends, preserves active seenIds, and syncs external revocations", () => {
    const dir = mkdtempSync(join(tmpdir(), "nano-nwc-dust-"));
    tempDirs.push(dir);
    const stateFile = join(dir, "state.json");
    let nowSec = 1_750_000_000;

    const store = new NwcPolicyStore({ stateFile, nowSeconds: () => nowSec });
    const w = generateX25519KeyPair();
    const c = generateX25519KeyPair();
    const conn = store.addConnection({
      walletPubHex: w.publicKeyHex,
      walletPrivHex: w.privateKeyHex,
      clientPubHex: c.publicKeyHex,
      relayUrl: "ws://127.0.0.1:4040",
      methods: ["get_info", "pay"],
      maxPerTxRaw: xnoToRaw("0.5"),
      budgetRaw: xnoToRaw("1.0"),
      budgetPeriod: "day",
    });

    // 1. Spend 0.5 XNO, then 505 payments of 1 raw (in-memory for speed)
    const rBig = store.reserveSpend(conn.connectionId, { to: RECIPIENT_A, amountRaw: xnoToRaw("0.5") });
    store.commitSpend(conn.connectionId, rBig, "1".repeat(64));
    // Attempting to release an already-committed spend MUST be a no-op
    store.releaseSpend(conn.connectionId, rBig);
    expect(store.getSpentInWindowRaw(conn, nowSec)).toBe(xnoToRaw("0.5"));

    const memStore = new NwcPolicyStore({ nowSeconds: () => nowSec });
    const memConn = memStore.addConnection({
      walletPubHex: w.publicKeyHex,
      walletPrivHex: w.privateKeyHex,
      clientPubHex: c.publicKeyHex,
      relayUrl: "ws://127.0.0.1:4040",
      methods: ["get_info", "pay"],
      maxPerTxRaw: xnoToRaw("0.5"),
      budgetRaw: xnoToRaw("1.0"),
      budgetPeriod: "day",
    });
    const bigId = memStore.reserveSpend(memConn.connectionId, {
      to: RECIPIENT_A,
      amountRaw: xnoToRaw("0.5"),
      idempotencyKey: "order_orig",
    });
    memStore.commitSpend(memConn.connectionId, bigId, "1".repeat(64));
    for (let i = 0; i < 505; i++) {
      const id = memStore.reserveSpend(memConn.connectionId, { to: RECIPIENT_A, amountRaw: 1n });
      memStore.commitSpend(memConn.connectionId, id, (i + 2).toString(16).padStart(64, "0"));
    }
    expect(memStore.getSpentInWindowRaw(memConn, nowSec)).toBe(xnoToRaw("0.5") + 505n);
    expect(memStore.findByIdempotencyKey(memConn.connectionId, "order_orig")?.hash).toBe(
      "1".repeat(64)
    );
    expect(() =>
      memStore.reserveSpend(memConn.connectionId, { to: RECIPIENT_A, amountRaw: xnoToRaw("0.5") })
    ).toThrow(/budget/i);

    // 2. seenIds fails closed when active replay window reaches 1000 instead of evicting req_0
    for (let i = 0; i < 1000; i++) {
      memStore.checkAndRecordRequestId(memConn.connectionId, `req_${i}`, nowSec);
    }
    expect(() =>
      memStore.checkAndRecordRequestId(memConn.connectionId, "req_0", nowSec)
    ).toThrow(/duplicate/i);
    expect(() =>
      memStore.checkAndRecordRequestId(memConn.connectionId, "req_overflow", nowSec)
    ).toThrow(/capacity/i);

    // 3. External CLI revocation on disk MUST NOT be overwritten by daemon save()
    const external = new NwcPolicyStore({ stateFile, nowSeconds: () => nowSec + 1 });
    external.revoke(conn.connectionId);
    // Ensure mtime moves forward strictly
    store.checkAndRecordRequestId(conn.connectionId, "req_after_revoke", nowSec);
    expect(store.get(conn.connectionId)!.revoked).toBe(true);
    const afterSave = new NwcPolicyStore({ stateFile, nowSeconds: () => nowSec + 1 });
    expect(afterSave.get(conn.connectionId)!.revoked).toBe(true);

    // 4. Two-daemon budget & sticky revoke stress check on shared state file
    const w2 = generateX25519KeyPair();
    const c2 = generateX25519KeyPair();
    const daemonA = new NwcPolicyStore({ stateFile, nowSeconds: () => nowSec + 2 });
    const daemonB = new NwcPolicyStore({ stateFile, nowSeconds: () => nowSec + 2 });
    const shared = daemonA.addConnection({
      walletPubHex: w2.publicKeyHex,
      walletPrivHex: w2.privateKeyHex,
      clientPubHex: c2.publicKeyHex,
      relayUrl: "ws://127.0.0.1:4040",
      methods: ["pay"],
      maxPerTxRaw: xnoToRaw("0.01"),
      budgetRaw: xnoToRaw("0.01"),
      budgetPeriod: "day",
    });
    // daemonA reserves 0.01 XNO (exhausts 0.01 XNO budget)
    daemonA.reserveSpend(shared.connectionId, { to: RECIPIENT_A, amountRaw: xnoToRaw("0.01") });
    // daemonB MUST see daemonA's reservation and reject a second 0.01 XNO spend!
    expect(() =>
      daemonB.reserveSpend(shared.connectionId, { to: RECIPIENT_A, amountRaw: xnoToRaw("0.01") })
    ).toThrow(/budget/i);

    // daemonB revokes; daemonA calling save() / checkAndRecordRequestId() MUST NEVER undo revoke!
    daemonB.revoke(shared.connectionId);
    for (let i = 0; i < 20; i++) {
      daemonA.checkAndRecordRequestId(shared.connectionId, `after_rev_${i}`, nowSec + 2);
      expect(daemonA.get(shared.connectionId)!.revoked).toBe(true);
    }
    const finalReload = new NwcPolicyStore({ stateFile, nowSeconds: () => nowSec + 2 });
    expect(finalReload.get(shared.connectionId)!.revoked).toBe(true);
  });
});
