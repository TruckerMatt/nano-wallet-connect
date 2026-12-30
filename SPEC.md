# Nano Wallet Connect (`nwc-nano`) Specification — v1

An open, lightweight, end-to-end encrypted protocol enabling recurring subscriptions, streaming micropayments, and policy-capped AI agent spending budgets for **Nano (XNO)**. Inspired by Nostr Wallet Connect (NIP-47), designed specifically for Nano's feeless sub-second architecture without requiring Nostr event relays.

---

## 1. Pairing URI (`nwc-nano://`)

```text
nwc-nano://<walletPubHex>?relay=<wsUrl>&secret=<clientPrivHex>[&name=<label>]
```

- `walletPubHex`: 64-character lowercase hex X25519 public key unique to this connection.
- `relay`: URL-encoded `wss://` (or `ws://` for local development) relay endpoint. Embedded URL credentials are forbidden.
- `secret`: 64-character lowercase hex X25519 private key held strictly by the paired client/app.
- `name` *(optional)*: Human-readable label (≤ 64 chars).

Each pairing uses a **fresh pair of X25519 keys** (`wallet` and `client`). The relay never sees Nano addresses, seeds, private keys, amounts, or method names.

---

## 2. Encrypted Envelope Format

All application messages are transported as JSON envelopes:

```json
{
  "v": 1,
  "dir": "req",
  "id": "<8-64 url-safe chars>",
  "ts": 1750000000,
  "from": "<64-hex sender X25519 pubkey>",
  "to": "<64-hex recipient X25519 pubkey>",
  "salt": "<32-hex random 16-byte salt>",
  "iv": "<24-hex random 12-byte GCM nonce>",
  "tag": "<32-hex 16-byte GCM auth tag>",
  "ct": "<base64 ciphertext>"
}
```

### Key Derivation & AEAD
1. Compute `shared = X25519(localPriv, peerPub)`. **Reject all-zero `shared`** (RFC 7748 contributory check).
2. Derive 32-byte key via **HKDF-SHA256**:
   - `ikm = shared`
   - `salt = envelope.salt` (16 random bytes per message)
   - `info = "nwc-nano:v1:" + dir + ":" + from.toLowerCase() + ":" + to.toLowerCase()` (strict directional separation prevents reflection attacks)
3. Encrypt/decrypt plaintext JSON using **AES-256-GCM** with:
   - `iv = envelope.iv` (12 random bytes per message)
   - `aad = "nwc-nano:v1|" + dir + "|" + from.toLowerCase() + "|" + to.toLowerCase() + "|" + id + "|" + ts`

---

## 3. Relay Wire Protocol

Relays are stateless/ephemeral WebSocket routers supporting four JSON actions:

- `{ "action": "subscribe", "pub": "<64-hex>" }` → `{ "type": "subscribed", "pub": "<64-hex>" }`
  Replays any fresh buffered envelopes for `pub` **without deleting them** (prevents third-party message-stealing DoS).
- `{ "action": "unsubscribe", "pub": "<64-hex>" }` → `{ "type": "unsubscribed", "pub": "<64-hex>" }`
- `{ "action": "send", "envelope": { ... } }` → `{ "type": "ack", "id": "<env.id>" }`
  Validates envelope schema and routes to all sockets subscribed to `envelope.to`, also caching in a bounded TTL ring buffer (default: 32 envelopes / 60s per key).
- `{ "action": "ping" }` → `{ "type": "pong" }`

---

## 4. JSON-RPC Methods

Encrypted request plaintext: `{ "method": "<name>", "params": { ... } }`  
Encrypted response plaintext: `{ "resultType": "<name>", "result": { ... } }` or `{ "resultType": "<name>", "error": { "code": "...", "message": "..." } }`

| Method | Params | Result |
| :--- | :--- | :--- |
| `get_info` | *(none)* | `address`, `connectionId`, `methods`, `maxPerTxRaw/Xno`, `budgetRaw/Xno`, `budgetPeriod`, `spentInWindowRaw/Xno`, `remainingInWindowRaw/Xno`, `allowedRecipients?`, `expiresAt?` |
| `get_balance` | *(none)* | `balanceRaw/Xno`, `receivableRaw/Xno`, `totalRaw/Xno` |
| `pay` | `to`, `amountXno` or `amountRaw`, `idempotencyKey?` | `hash`, `to`, `amountRaw/Xno`, `idempotentReplay?`, `remainingInWindowRaw/Xno` |
| `make_invoice` | `amountXno?` or `amountRaw?` | `address`, `nanoUri`, `amountRaw/Xno?` |
| `list_transactions` | `limit?` (1–100) | `transactions[]` (committed spends for this connection only) |

### Error Codes
`UNAUTHORIZED`, `EXPIRED`, `REVOKED`, `RATE_LIMITED`, `POLICY_DENIED`, `QUOTA_EXCEEDED`, `RECIPIENT_NOT_ALLOWED`, `INSUFFICIENT_BALANCE`, `INVALID_PARAMS`, `REPLAY_DETECTED`, `INTERNAL_ERROR`, `TIMEOUT`.

---

## 5. Security Requirements for Wallet Hosts
1. **Per-connection keys & isolation:** Never share X25519 keys across apps.
2. **Replay protection:** Enforce timestamp window (default ±120s) and persist seen `id` values across restarts.
3. **Atomic budget reservation:** Serialize requests per connection and persist `"pending"` spend reservations *before* signing/broadcasting; release on failure, commit on success.
4. **Frontier serialization:** Serialize concurrent Nano sends across all connections to avoid block-lattice forks.
5. **Instant revocation:** Mark `revoked: true` atomically and unsubscribe from relay immediately.
6. **Secret hygiene:** Never expose Nano seeds, private keys, or `walletPrivHex` in `get_info`, logs, or `toJSON()`.
