# `nano-wallet-connect` (NWC for Nano)

Open specification, zero-knowledge encrypted WebSocket relay, atomic policy engine, wallet host, and TypeScript client SDK for **Nano Wallet Connect (`nwc-nano://`)**.

Scan one QR code to grant a recurring subscription, streaming tip app, or AI agent a **scoped Nano spending budget** (e.g., max `0.01 XNO/tx`, `0.1 XNO/day`, optional recipient allowlist)—without ever sharing your seed phrase.

See [SPEC.md](./SPEC.md) for the full v1 wire protocol specification.

## Features

- **End-to-End Encrypted (`X25519` + `HKDF-SHA256` + `AES-256-GCM`):**
  - Fresh per-connection X25519 keypairs
  - Explicit RFC 7748 all-zero shared secret rejection
  - Directional HKDF key separation & full AAD binding (`dir`, `from`, `to`, `id`, `ts`)
- **Zero-Knowledge Relay (`nano-nwc relay`):**
  - Routes opaque ciphertext envelopes by `to` pubkey
  - Non-destructive bounded TTL ring buffer (16 envelopes / 60s per key); a flood displaces its own envelopes first
  - Per-socket rate limits, max payload cap, loopback `Host` DNS-rebinding guard
- **Atomic Scoped Policy Engine (`NwcPolicyStore`):**
  - Per-tx cap (`maxPerTxRaw`), rolling budgets (`hour`, `day`, `week`, `month`, `total`)
  - Optional destination address allowlist (`allowedRecipients`)
  - Method allowlists (`get_info`, `get_balance`, `pay`, `make_invoice`, `list_transactions`)
  - Atomic `pending` spend reservation persisted with `fsync` + rename *before* signing
  - Idempotency keys (`idempotencyKey`) & persisted replay protection (`seenIds`)
  - Instant revocation & expiry enforcement
  - Every change is one read-modify-write under an operating-system file lock, so `pair` and `revoke` are safe while the daemon runs, and a crashed process never leaves the file locked
- **Pluggable `NanoSigner` Interface:**
  - Ships with `NanoRpcSigner` (multi-RPC failover, local dev PoW, serialized send queue)
  - Signs only on a balance taken from the hash-verified frontier block, never on what a node claims. Accounts whose newest block is a pre-2018 legacy block are refused
  - Ready for direct integration into **WebNano** (browser extension, PWA, Android APK)

## Quickstart (CLI)

```bash
npm install
npm run build

# 1. Start a local encrypted relay
node dist/cli.js relay --port 4040

# 2. Create a scoped pairing URI (max 0.01 XNO/tx, 0.05 XNO/day)
node dist/cli.js pair \
  --state-file ./wallet.nwc-state.json \
  --relay-url ws://127.0.0.1:4040 \
  --name "My AI Agent" \
  --max-per-tx 0.01 \
  --budget 0.05 \
  --period day

# 3. Start the policy-enforcing wallet host daemon (env var scrubbed on boot)
NANO_WALLET_SEED="<64-hex-or-128-hex-seed>" \
node dist/cli.js wallet \
  --state-file ./wallet.nwc-state.json \
  --rpc-url http://127.0.0.1:17076 \
  --dev-pow

# 4. Use the client with the generated pairing URI
NWC_URI="nwc-nano://..." node dist/cli.js info
NWC_URI="nwc-nano://..." node dist/cli.js balance
NWC_URI="nwc-nano://..." node dist/cli.js pay --to nano_... --amount 0.005
```

Requires Node.js 22.13 or newer 22.x, or 23.4 or newer (`node:sqlite` supplies the file locks).

## Running the wallet daemon

- **One daemon per state file.** A second one refuses to start. Next to the state file you will see `<file>.lock` and `<file>.daemon.lock`; they stay there, are always empty, and must not be deleted while anything runs. Stop a v0.1.0 daemon before using this version on its file, because the old one ignores the locks. Keep the file on a local disk.
- **New pairings and revocations** made with `pair` and `revoke` reach a running daemon within about a second.
- **The state file is a secret.** With `walletPrivHex` anyone can compute the shared key of a pairing, and so forge payment requests within its limits. It is created with mode `0600`, which Windows ignores. On Windows keep it in your user profile, or restrict it yourself: `icacls wallet.nwc-state.json /inheritance:r /grant:r "%USERNAME%:F"`, and repeat that after changes, since each one replaces the file. Restricting its folder is easier.
- **A signed payment always counts against the budget**, even if every node says that it rejected the block: whoever has a signed block can publish it later. `list` shows such payments under `pendingPayments`. `pending` ones are looked up at start and every minute; `rejected` ones, which a node called dead, only when the app asks again with the same `idempotencyKey`. Both age out of an hourly or daily budget like a payment that was made. **A `total` budget never gets the amount back by itself.** It keeps up to 500 rejected payments until you release them; beyond that it refuses new payments.
- **Freeing such an amount** is up to you: `release-pending --id <nwc_...> --reservation <res_...>` refuses, and tells you which block to look for in the account's history. If you are sure that the payment was not and will not be published, repeat it with `--force`. It is safe once a later block of yours is confirmed in its place on nodes you trust.
- **One block is one payment, and one request makes at most one payment.** The same amount to the same recipient, at the same place in your chain, is the same block, so the wallet never reports one block as two payments, whichever apps ask. If a new payment would get the block of an earlier one that is not settled, the wallet looks the block up. If it is on the chain, the earlier payment has it and the new one gets the next place. If not, the new payment takes the block over: it counts against the budget of the new one only, and the earlier one is off the record, which the log says. If the app of the earlier one asks again, that is a new payment with its own block.
- **`TRY_AGAIN`** means that nothing was sent or counted, because the block already is another payment, or that one is being settled at this moment. Usually a node is behind and it passes. If it stays, a node probably claimed that a payment was made when it was not: the log names the block. Look it up on a node you trust, and if it does not exist, use another node and send any other amount once, which moves the account on.
- **One wallet per account.** All this only covers payments that this state file knows: do not use the same account in another wallet at the same time.
- **What a dishonest node can still do:** refuse service, use up a budget without paying anyone, show wrong balances in `get_balance`, or claim that a payment was made when it was not. Use a node you trust, or your own.
- **Upgrading from v0.1.0:** that version dropped an empty `allowedRecipients` list when saving, so a pairing created with one allows *any* recipient and still does after the upgrade. Revoke such pairings and pair again. The state file cannot be used with v0.1.0 again once it holds a `rejected` payment.

### Relay behind a reverse proxy

TLS has to end in a reverse proxy. Tell the relay about it, or it refuses the public host name and counts all clients as one:

```bash
node dist/cli.js relay --host 127.0.0.1 --port 4040 \
  --allowed-host relay.example.com --trust-proxy
```

`--trust-proxy` believes the last address in `X-Forwarded-For`. Use it only if clients cannot reach the relay directly, and with exactly one proxy in front. `--max-connections`, `--max-connections-per-ip` and `--rate-limit` change the limits.

## SDK Usage

```ts
import { NwcClient } from "nano-wallet-connect";

const client = new NwcClient({ pairingUri: process.env.NWC_URI! });
const info = await client.getInfo();
const receipt = await client.pay({
  to: "nano_1b5ggqf3bue5urkm3k6xh9a5iwz6jsqi5d8kd3br5h1gomrmbjofn4a7e11d",
  amountXno: "0.005",
  idempotencyKey: "order_12345",
});
console.log(receipt.hash);
client.close();
```

If `pay` fails with code `TIMEOUT` or `OUTCOME_UNKNOWN`, the payment may have been made. Retry only with the key from the error:

```ts
try {
  await client.pay(order);
} catch (err) {
  if (err instanceof NwcClientError && (err.code === "TIMEOUT" || err.code === "OUTCOME_UNKNOWN")) {
    await client.pay({ ...order, idempotencyKey: err.idempotencyKey });
  } else throw err;
}
```

`TRY_AGAIN` means that nothing was sent for this request. Repeat it with the same key a little later.

**Only a successful answer is a receipt.** After an error, a block of the right amount on the chain does not prove that *your* request was paid: it can be the payment of another app. The wallet does not put block hashes into errors. Accept each hash for one order only.

A custom `NanoSigner` that implements `checkBlockStatus` must call `onSignedBlock` before it broadcasts. One that does not must throw `AmbiguousBroadcastError` whenever a node may have received the block: any other error frees the amount. `onSignedBlock` can throw because the block belongs to another payment: do not broadcast it, and let the error through.

## Development

```bash
npm run build
npm run typecheck
npm test
```

## License

MIT © 2026 TruckerMatt
