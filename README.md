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
  - Non-destructive bounded TTL ring buffer (32 envelopes / 60s per key)
  - Per-socket rate limits, max payload cap, loopback `Host` DNS-rebinding guard
- **Atomic Scoped Policy Engine (`NwcPolicyStore`):**
  - Per-tx cap (`maxPerTxRaw`), rolling budgets (`hour`, `day`, `week`, `month`, `total`)
  - Optional destination address allowlist (`allowedRecipients`)
  - Method allowlists (`get_info`, `get_balance`, `pay`, `make_invoice`, `list_transactions`)
  - Atomic `pending` spend reservation persisted with `0600` + `fsyncSync` + rename *before* signing
  - Idempotency keys (`idempotencyKey`) & persisted replay protection (`seenIds`)
  - Instant revocation & expiry enforcement
- **Pluggable `NanoSigner` Interface:**
  - Ships with `NanoRpcSigner` (multi-RPC failover, local dev PoW, serialized send queue)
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

## Development

```bash
npm run build
npm run typecheck
npm test
```

## License

MIT © 2026 TruckerMatt
