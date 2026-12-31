// Runs in a separate process for tests/state-file.test.ts (bundled there with esbuild).
import { randomUUID } from "node:crypto";
import { NwcPolicyStore } from "../src/policy";

const [mode, stateFile, connectionId] = process.argv.slice(2);
const store = new NwcPolicyStore({ stateFile });

if (mode === "daemon") {
  // What a busy daemon does to the file: record request ids as fast as it can until killed.
  console.log("ready");
  const tick = () => {
    for (let i = 0; i < 5; i++) {
      try {
        const id = randomUUID();
        store.checkAndRecordRequestId(connectionId, id, Math.floor(Date.now() / 1000));
        console.log(`wrote ${id};`);
      } catch (err) {
        // The replay window fills up after 1000 requests; a plain save writes the file too.
        if (!/capacity/i.test(String(err))) console.log(`error ${String(err)}`);
        store.save();
      }
    }
    setImmediate(tick);
  };
  tick();
} else if (mode === "die-in-transaction") {
  // Hold the state file lock for good; the parent kills us while we do.
  const inner = store as unknown as { transact(fn: () => void): void };
  inner.transact(() => {
    console.log("ready");
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 60_000);
  });
} else if (mode === "claim") {
  store.claimDaemon();
  console.log("ready");
  setInterval(() => undefined, 1000);
}
