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
  Validates envelope schema and routes to all sockets subscribed to `envelope.to`, also caching in a bounded TTL ring buffer (default: 16 envelopes / 60s per key). When it is full, a relay should drop envelopes of the address that sent the most, so that a flood displaces itself.
- `{ "action": "ping" }` → `{ "type": "pong" }`

Errors arrive as `{ "type": "error", "code": "...", "message": "..." }`, among them `RATE_LIMITED` and `MAX_SUBS`.

Limits: a relay must allow at least 64 subscriptions per socket and 30 messages per second. A wallet host with more connections opens one socket per 64 subscriptions, paces its messages below the rate limit, and repeats every `subscribe` that was not answered with `subscribed`.

Both sides send WebSocket pings (default every 30 s) and drop a peer that misses one.

---

## 4. JSON-RPC Methods

Encrypted request plaintext: `{ "method": "<name>", "params": { ... }, "expiresAt": 1750000015 }`  
Encrypted response plaintext: `{ "resultType": "<name>", "result": { ... } }` or `{ "resultType": "<name>", "error": { "code": "...", "message": "..." } }`

`expiresAt` *(optional, unix seconds)* is when the client stops waiting. A wallet must not start a request, or sign a payment, after that time; it answers `REQUEST_EXPIRED`. Without it, a payment request that waited in the relay could be executed after the user already paid another way. It compares two clocks, so a wallet whose clock is ahead by more than the client's timeout refuses every request.

| Method | Params | Result |
| :--- | :--- | :--- |
| `get_info` | *(none)* | `address`, `connectionId`, `methods`, `maxPerTxRaw/Xno`, `budgetRaw/Xno`, `budgetPeriod`, `spentInWindowRaw/Xno`, `remainingInWindowRaw/Xno`, `allowedRecipients?`, `expiresAt?` |
| `get_balance` | *(none)* | `balanceRaw/Xno`, `receivableRaw/Xno`, `totalRaw/Xno` |
| `pay` | `to`, `amountXno` or `amountRaw`, `idempotencyKey?` | `hash`, `to`, `amountRaw/Xno`, `idempotentReplay?`, `remainingInWindowRaw/Xno` |
| `make_invoice` | `amountXno?` or `amountRaw?` | `address`, `nanoUri`, `amountRaw/Xno?` |
| `list_transactions` | `limit?` (1–100) | `transactions[]` (committed spends for this connection only) |

### Error Codes
`UNAUTHORIZED`, `EXPIRED`, `REVOKED`, `RATE_LIMITED`, `POLICY_DENIED`, `QUOTA_EXCEEDED`, `RECIPIENT_NOT_ALLOWED`, `INSUFFICIENT_BALANCE`, `INVALID_PARAMS`, `REPLAY_DETECTED`, `REQUEST_EXPIRED`, `OUTCOME_UNKNOWN`, `TRY_AGAIN`, `INTERNAL_ERROR`, `TIMEOUT`.

### Unknown outcomes and idempotency keys
For `pay`, two errors do **not** mean that the payment failed:

- `TIMEOUT` (raised by the client): no answer arrived. The payment may have been made.
- `OUTCOME_UNKNOWN`: the wallet signed a block and does not know that the network has it. That includes blocks which nodes rejected, because a node can publish a block and deny it.

After either one, never send a new payment. Repeat the same request with the same `idempotencyKey`: the wallet then returns the original receipt, re-broadcasts the identical block, or answers `OUTCOME_UNKNOWN` again. If the block became the payment of another request in the meantime (see below), it makes the payment anew, with a block of its own. A client must therefore put a key on every `pay` and give it back to its caller with the error. A key belongs to one `to` and amount.

A request `id` that the wallet has seen before (delivered twice, or replayed by the relay after a restart) is never answered with an error. The wallet repeats what it knows about the payment with that `idempotencyKey`, or stays silent. `REPLAY_DETECTED` only reports a request timestamp outside the allowed window. `REQUEST_EXPIRED` is likewise replaced by the outcome of an earlier attempt with the same key, if there was one.

For `pay`, a client treats `REPLAY_DETECTED`, a response outside its own clock-skew window, and a malformed response as `OUTCOME_UNKNOWN`.

`TRY_AGAIN`: nothing was sent for this request, because its block would be the same as that of another payment that was made or is being settled, or because the node is behind. Repeat the request later with the same `idempotencyKey`.

A block hash belongs to exactly one payment. A wallet must never return the same `hash` as the receipt of two payments with different keys, or to two clients.

One `pay` request leads to at most one payment. If its block is identical to that of an earlier payment whose outcome is unknown, a wallet must not publish it for the earlier one and then sign another. It either finds the block on the chain, credits the earlier payment and signs at the next position, or it moves the block to the new payment, in one durable write before it broadcasts. The earlier payment then has no block and does not count against its budget.

Only a success response is a receipt. Error responses must not contain a block hash, and a client must not take a block that it finds on the chain as proof that its own request was paid.

---

## 5. Security Requirements for Wallet Hosts
1. **Per-connection keys & isolation:** Never share X25519 keys across apps.
2. **Replay protection:** Enforce timestamp window (default ±120s) and persist seen `id` values across restarts.
3. **Atomic budget reservation:** Serialize requests per connection and persist `"pending"` spend reservations *before* signing/broadcasting; commit on success. Release only when no block was signed. Once a signed block was offered to any node, its amount counts like a payment made at that time, whatever nodes answer: it ages out of an hourly or daily budget and never out of a `total` one. Offering an old block again makes it count from then on. Only the wallet's owner may release it earlier, after a warning.
4. **Frontier serialization:** Serialize concurrent Nano sends across all connections to avoid block-lattice forks.
5. **Verified balance:** Derive the balance and representative only from the frontier block, after recomputing its hash and checking its account and signature. An epoch upgrade block is signed by the network instead: check that signature, and that balance and representative equal those of the verified block before it. A block that a node invented could never be built upon. A Nano block states the *remaining* balance, so signing on a balance that a node understated sends the difference away.
6. **Resolvable payments:** Persist the signed block and its hash before broadcasting. Settle unknown outcomes by looking that hash up. A node's claim that another block was confirmed with the same `previous` may end the lookups, but does not free the amount. A new payment may be signed at the position of an unresolved one: only one of them can land, and both count. Before shutting down, finish and answer the payments under way.
7. **One wallet per state:** Two hosts with the same connections both answer, and pay, each request. Lock the state against a second host, and apply every change to it as one locked read-modify-write.
8. **Instant revocation:** Mark `revoked: true` atomically and unsubscribe from relay immediately.
9. **Secret hygiene:** Never expose Nano seeds, private keys, or `walletPrivHex` in `get_info`, logs, or `toJSON()`.

---

## 6. Known Limits
- **No forward secrecy.** Message keys derive from the two long-lived pairing keys. Whoever records relay traffic and later obtains either private key can read all of it. Pair again to change the keys.
- **A relay can withhold or delay messages** and sees keys, sizes and times. An attacker with many addresses can still flood its buffer.
- **`walletPrivHex` and `secret` are spending credentials** within the connection's limits.
