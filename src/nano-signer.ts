import { randomBytes } from "node:crypto";
import { blake2b, bytesToHex, computeStateBlockHash, hexToBytes } from "./blake2b";
import { EPOCH_SIGNERS } from "./epoch";
import { block, tools, wallet } from "./nano-web";
import {
  HEX_128_RE,
  HEX_16_RE,
  HEX_64_RE,
  isValidNanoAddress,
  normalizeNanoAddress,
  rawToXno,
  UINT_RE,
  type NanoSigner,
  type SignedStateBlock,
} from "./types";

const DEV_POW_THRESHOLD = 0xfff0000000000000n;
const ZERO_HASH = "0".repeat(64);
const UINT128_MAX = (1n << 128n) - 1n;
const MAX_RPC_RESPONSE_BYTES = 1024 * 1024;
const RETRIABLE_RPC_RE =
  /rate.?limit|too many|disabled|not allowed|not supported|unavailable|timeout|timed out|overloaded|connection error/i;

/**
 * Node answers that say the block itself is unacceptable. They only choose the wording of the error:
 * a node can publish a block and deny it, so nothing is ever released because of them. "Old block"
 * and "Fork" are not here: our block may be the one the node already has. Neither is "Gap previous":
 * the node keeps such a block and can still accept it later.
 */
const DEFINITIVE_REJECTION_RE =
  /bad signature|bad work|insufficient work|work is (?:insufficient|less than)|negative spend|unreceivable|block is invalid|invalid block|balance and amount delta|cannot follow the previous/i;
const BAD_WORK_RE = /bad work|insufficient work|work is (?:insufficient|less than)/i;
const MAX_CHAIN_WALK = 64;
const LEGACY_BLOCK_TYPES = new Set(["open", "send", "receive", "change"]);

interface VerifiedOwnBlock {
  balanceRaw: bigint;
  representative: string;
  previous: string;
  signedByAccount: boolean;
}

export class AmbiguousBroadcastError extends Error {
  public readonly blockHash?: string;
  constructor(message: string, blockHash?: string) {
    super(message);
    this.blockHash = blockHash;
  }
}

function bytesToLeUint64(bytes: Uint8Array): bigint {
  let result = 0n;
  for (let i = 7; i >= 0; i--) {
    result = (result << 8n) | BigInt(bytes[i]);
  }
  return result;
}

export function generateLocalDevWork(
  rootHex: string,
  threshold = DEV_POW_THRESHOLD
): string {
  if (!HEX_64_RE.test(rootHex)) {
    throw new Error("PoW rootHash must be a 64-character hex string");
  }
  const input = new Uint8Array(40);
  input.set(randomBytes(8), 0);
  input.set(hexToBytes(rootHex), 8);
  for (let iter = 0; iter < 250_000; iter++) {
    const digest = blake2b(input, 8);
    if (bytesToLeUint64(digest) >= threshold) {
      const workBytes = new Uint8Array(8);
      for (let i = 0; i < 8; i++) workBytes[i] = input[7 - i];
      return bytesToHex(workBytes, false);
    }
    for (let i = 0; i < 8; i++) {
      input[i] = (input[i] + 1) & 0xff;
      if (input[i] !== 0) break;
    }
  }
  throw new Error("Local dev PoW generation exceeded iteration limit");
}

async function readJsonWithLimit(res: Response, maxBytes: number): Promise<unknown> {
  const cl = Number(res.headers.get("content-length") ?? "0");
  if (Number.isFinite(cl) && cl > maxBytes) {
    await res.body?.cancel().catch(() => {});
    throw new Error("RPC response exceeded size limit");
  }
  if (!res.body) {
    const text = await res.text();
    if (Buffer.byteLength(text, "utf8") > maxBytes) {
      throw new Error("RPC response exceeded size limit");
    }
    return JSON.parse(text);
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new Error("RPC response exceeded size limit");
    }
    chunks.push(value);
  }
  const buf = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    buf.set(c, offset);
    offset += c.byteLength;
  }
  return JSON.parse(new TextDecoder().decode(buf));
}

export interface NanoRpcSignerOptions {
  /** 64-hex legacy seed or 128-hex BIP39 seed. */
  seed?: string;
  /** Direct 64-hex account private key (requires 'address'; mutually exclusive with seed). */
  privateKey?: string;
  /** Account address corresponding to 'privateKey' (verified cryptographically on init). */
  address?: string;
  /** Account index when using seed (default: 0). */
  accountIndex?: number;
  /** Comma-separated Nano RPC URL(s). */
  rpcUrl: string;
  /** Optional PoW work_generate URL(s). */
  workUrl?: string;
  /** Fall back to local dev PoW (0xfff0000000000000) when work_generate fails. */
  devPow?: boolean;
  /** Custom fetch implementation for testing. */
  fetchImpl?: typeof fetch;
  /** RPC request timeout in ms (default: 8000). */
  rpcTimeoutMs?: number;
}

/**
 * Standard Nano RPC signer implementing `NanoSigner` for `NwcWalletHost`.
 * Keeps private key strictly inside `#privateKey` and serializes sends to avoid frontier forks.
 */
export class NanoRpcSigner implements NanoSigner {
  readonly #privateKey: string;
  public readonly address: string;
  public readonly accountIndex: number;
  private readonly rpcUrls: string[];
  private readonly workUrls: string[];
  private readonly devPow: boolean;
  private readonly fetchImpl: typeof fetch;
  private readonly rpcTimeoutMs: number;
  private sendQueue: Promise<unknown> = Promise.resolve();

  constructor(options: NanoRpcSignerOptions) {
    if (Boolean(options.seed) === Boolean(options.privateKey)) {
      throw new Error("Provide exactly one of 'seed' or 'privateKey'");
    }
    this.accountIndex = options.accountIndex ?? 0;
    if (!Number.isInteger(this.accountIndex) || this.accountIndex < 0 || this.accountIndex > 2_147_483_647) {
      throw new Error("Invalid accountIndex");
    }

    if (options.privateKey) {
      const clean = options.privateKey.trim();
      if (!HEX_64_RE.test(clean)) {
        throw new Error("privateKey must be a 64-character hex string");
      }
      if (!options.address || !isValidNanoAddress(options.address)) {
        throw new Error("Valid 'address' is required when using 'privateKey'");
      }
      const normAddr = normalizeNanoAddress(options.address);
      this.#privateKey = clean.toUpperCase();
      const pubKey = tools.addressToPublicKey(normAddr);
      const probe = "nano-nwc-keycheck";
      const sig = tools.sign(this.#privateKey, probe);
      if (!tools.verify(pubKey, sig, probe)) {
        throw new Error("privateKey does not match the provided Nano address");
      }
      this.address = normAddr;
    } else {
      const clean = options.seed!.trim();
      let derived;
      if (HEX_128_RE.test(clean)) {
        derived = wallet.accounts(clean.toUpperCase(), this.accountIndex, this.accountIndex)[0];
      } else if (HEX_64_RE.test(clean)) {
        derived = wallet.legacyAccounts(clean.toUpperCase(), this.accountIndex, this.accountIndex)[0];
      } else {
        throw new Error("seed must be a 64-hex legacy seed or 128-hex BIP39 seed");
      }
      this.#privateKey = derived.privateKey.toUpperCase();
      this.address = normalizeNanoAddress(derived.address);
    }

    this.rpcUrls = options.rpcUrl
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (this.rpcUrls.length === 0) {
      throw new Error("At least one Nano RPC URL is required");
    }
    this.workUrls = (options.workUrl ?? options.rpcUrl)
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    this.devPow = options.devPow === true;
    this.fetchImpl = options.fetchImpl ?? ((input, init) => fetch(input, init));
    const timeout = options.rpcTimeoutMs ?? 8000;
    if (!Number.isFinite(timeout) || timeout <= 0) {
      throw new Error("rpcTimeoutMs must be a positive finite number");
    }
    this.rpcTimeoutMs = timeout;
  }

  public toJSON() {
    return { address: this.address, accountIndex: this.accountIndex };
  }

  private async postRpc(
    urls: string[],
    body: Record<string, unknown>,
    preferredUrl?: string
  ): Promise<{ url: string; data: Record<string, unknown> }> {
    const orderedUrls = preferredUrl
      ? [preferredUrl, ...urls.filter((u) => u !== preferredUrl)]
      : urls;
    let lastError = "RPC request failed";
    for (let i = 0; i < orderedUrls.length; i++) {
      const targetUrl = orderedUrls[i];
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.rpcTimeoutMs);
      try {
        const res = await this.fetchImpl(targetUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
          redirect: "error",
          signal: controller.signal,
        });
        if (!res.ok) {
          await res.body?.cancel().catch(() => {});
          lastError = `RPC HTTP ${res.status}`;
          continue;
        }
        const parsed = await readJsonWithLimit(res, MAX_RPC_RESPONSE_BYTES);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          lastError = "RPC returned non-object JSON";
          continue;
        }
        const record = parsed as Record<string, unknown>;
        if (
          typeof record.error === "string" &&
          i < orderedUrls.length - 1 &&
          RETRIABLE_RPC_RE.test(record.error)
        ) {
          lastError = record.error;
          continue;
        }
        return { url: targetUrl, data: record };
      } catch (err) {
        lastError = err instanceof Error ? err.message : "RPC network error";
      } finally {
        clearTimeout(timer);
      }
    }
    throw new Error(lastError);
  }

  private async getWork(rootHex: string): Promise<string> {
    try {
      const { data } = await this.postRpc(this.workUrls, {
        action: "work_generate",
        hash: rootHex,
      });
      if (typeof data.work === "string" && HEX_16_RE.test(data.work) && data.work !== "0000000000000000") {
        return data.work.toLowerCase();
      }
    } catch (err) {
      if (!this.devPow) throw err;
    }
    if (this.devPow) {
      return generateLocalDevWork(rootHex);
    }
    throw new Error("work_generate failed on configured RPC/work endpoints");
  }

  private parseAndVerifyOwnStateBlock(
    rawContents: unknown,
    expectedHash: string
  ): VerifiedOwnBlock | null {
    let parsed: unknown = rawContents;
    if (typeof rawContents === "string") {
      try {
        parsed = JSON.parse(rawContents);
      } catch {
        return null;
      }
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    const b = parsed as Record<string, unknown>;
    if (
      b.type !== "state" ||
      typeof b.account !== "string" ||
      !isValidNanoAddress(b.account) ||
      typeof b.previous !== "string" ||
      !HEX_64_RE.test(b.previous) ||
      typeof b.representative !== "string" ||
      !isValidNanoAddress(b.representative) ||
      typeof b.balance !== "string" ||
      !UINT_RE.test(b.balance) ||
      typeof b.link !== "string" ||
      typeof b.signature !== "string" ||
      !HEX_128_RE.test(b.signature)
    ) {
      return null;
    }
    const bal = BigInt(b.balance);
    if (bal < 0n || bal > UINT128_MAX) return null;
    const account = normalizeNanoAddress(b.account);
    if (account !== this.address) return null;
    const rep = normalizeNanoAddress(b.representative);
    let linkHex: string;
    if (HEX_64_RE.test(b.link)) {
      linkHex = b.link.toUpperCase();
    } else if (isValidNanoAddress(b.link)) {
      linkHex = tools.addressToPublicKey(normalizeNanoAddress(b.link)).toUpperCase();
    } else {
      return null;
    }
    const canonical = {
      type: "state" as const,
      account,
      previous: b.previous.toUpperCase(),
      representative: rep,
      balance: b.balance,
      link: linkHex,
      signature: b.signature.toUpperCase(),
      work: typeof b.work === "string" ? b.work.toUpperCase() : "",
    };
    const computedHash = computeStateBlockHash(canonical);
    if (!computedHash || computedHash !== expectedHash.toUpperCase()) return null;
    const signedByAccount = tools.verifyBlock(tools.addressToPublicKey(this.address), canonical);
    if (!signedByAccount) {
      const epochSigner = EPOCH_SIGNERS.get(linkHex);
      if (!epochSigner || !tools.verifyBlock(epochSigner, canonical)) return null;
    }
    return { balanceRaw: bal, representative: rep, previous: canonical.previous, signedByAccount };
  }

  private async verifyFrontierBlock(
    frontier: string,
    preferredUrl?: string
  ): Promise<{ balanceRaw: bigint; representative: string }> {
    if (!HEX_64_RE.test(frontier) || frontier.toUpperCase() === ZERO_HASH) {
      throw new Error("Account has invalid or missing frontier");
    }
    const { data } = await this.postRpc(
      this.rpcUrls,
      {
        action: "block_info",
        json_block: "true",
        hash: frontier.toUpperCase(),
      },
      preferredUrl
    );
    if (typeof data.error === "string") {
      throw new Error(`Failed to verify frontier block: ${data.error}`);
    }
    const verified = this.parseAndVerifyOwnStateBlock(data.contents, frontier);
    if (!verified) {
      throw new Error(
        `RPC frontier block ${frontier.toUpperCase()} failed local hash/signature verification`
      );
    }
    if (!verified.signedByAccount) await this.verifyEpochBlock(verified, preferredUrl);
    return {
      balanceRaw: verified.balanceRaw,
      representative: verified.representative,
    };
  }

  /**
   * An epoch block must leave balance and representative as they were. A legacy predecessor cannot be
   * compared, so there the network's signature has to be enough.
   */
  private async verifyEpochBlock(epoch: VerifiedOwnBlock, preferredUrl?: string): Promise<void> {
    if (epoch.previous === ZERO_HASH) {
      if (epoch.balanceRaw === 0n) return;
      throw new Error("Failed to verify epoch block: it opens the account with a balance");
    }
    const { data } = await this.postRpc(
      this.rpcUrls,
      { action: "block_info", json_block: "true", hash: epoch.previous },
      preferredUrl
    );
    let contents = data.contents;
    try {
      if (typeof contents === "string") contents = JSON.parse(contents);
    } catch {
      // Refused below
    }
    const type = (contents as { type?: unknown } | null | undefined)?.type;
    if (typeof type === "string" && LEGACY_BLOCK_TYPES.has(type)) return;
    const before = this.parseAndVerifyOwnStateBlock(contents, epoch.previous);
    if (
      !before ||
      before.balanceRaw !== epoch.balanceRaw ||
      before.representative !== epoch.representative
    ) {
      throw new Error("Failed to verify epoch block against the block before it");
    }
  }

  /** True when any configured node has the block and it verifies as ours. */
  private async verifyBlockOnChain(expectedHash: string): Promise<boolean> {
    for (const url of this.rpcUrls) {
      try {
        const { data } = await this.postRpc([url], {
          action: "block_info",
          json_block: "true",
          hash: expectedHash,
        });
        if (this.parseAndVerifyOwnStateBlock(data.contents, expectedHash)) return true;
      } catch {
        // Ask the next node
      }
    }
    return false;
  }

  /**
   * Sends one signed block to the configured nodes until one accepts it. "rejected" means that all of
   * them rejected the block itself and none has it, which is still only their word.
   */
  private async broadcast(
    signed: SignedStateBlock,
    expectedHash: string,
    preferredUrl?: string
  ): Promise<{ outcome: "accepted" | "rejected" | "unknown"; detail: string; badWork?: boolean }> {
    const urls = preferredUrl
      ? [preferredUrl, ...this.rpcUrls.filter((u) => u !== preferredUrl)]
      : this.rpcUrls;
    let uncertain = false;
    let badWork = false;
    let detail = "no node answered";
    for (const url of urls) {
      try {
        const { data } = await this.postRpc([url], {
          action: "process",
          json_block: "true",
          subtype: "send",
          block: signed,
        });
        if (typeof data.hash === "string" && data.hash.toUpperCase() === expectedHash) {
          return { outcome: "accepted", detail: "" };
        }
        detail =
          typeof data.error === "string" ? data.error : "node answered without the block's hash";
        badWork ||= BAD_WORK_RE.test(detail);
        if (typeof data.error !== "string" || !DEFINITIVE_REJECTION_RE.test(data.error)) {
          uncertain = true;
        }
      } catch (err) {
        detail = err instanceof Error ? err.message : "network error";
        uncertain = true;
      }
    }
    if (await this.verifyBlockOnChain(expectedHash)) return { outcome: "accepted", detail: "" };
    return { outcome: uncertain ? "unknown" : "rejected", detail, badWork };
  }

  public async rebroadcast(signed: SignedStateBlock): Promise<"confirmed" | "unknown"> {
    const hash = computeStateBlockHash(signed);
    if (!hash || normalizeNanoAddress(signed.account) !== this.address) return "unknown";
    let { outcome, badWork } = await this.broadcast(signed, hash);
    if (outcome !== "accepted" && badWork) {
      // The work is not part of the hash, so this is still the same block.
      try {
        const work = await this.getWork(signed.previous);
        ({ outcome } = await this.broadcast({ ...signed, work }, hash));
      } catch {
        // Unknown, as before
      }
    }
    return outcome === "accepted" ? "confirmed" : "unknown";
  }

  public async checkBlockStatus(
    expectedHash: string,
    previousFrontier?: string
  ): Promise<"confirmed" | "rejected" | "unknown"> {
    if (!HEX_64_RE.test(expectedHash)) return "unknown";
    const target = expectedHash.toUpperCase();
    try {
      if (await this.verifyBlockOnChain(target)) return "confirmed";
      if (!previousFrontier || !HEX_64_RE.test(previousFrontier)) return "unknown";
      // The block looks dead only if another block signed by us was confirmed at the same position.
      // A frontier that merely moved proves nothing: it may be a successor of our block.
      const { url, data: info } = await this.postRpc(this.rpcUrls, {
        action: "account_info",
        account: this.address,
      });
      let cursor = typeof info.frontier === "string" ? info.frontier.toUpperCase() : "";
      for (let i = 0; i < MAX_CHAIN_WALK; i++) {
        if (cursor === target) return "confirmed";
        if (!HEX_64_RE.test(cursor) || cursor === ZERO_HASH) return "unknown";
        const { data } = await this.postRpc(
          this.rpcUrls,
          { action: "block_info", json_block: "true", hash: cursor },
          url
        );
        const own = this.parseAndVerifyOwnStateBlock(data.contents, cursor);
        if (!own) return "unknown";
        if (own.previous === previousFrontier.toUpperCase()) {
          const confirmed = data.confirmed === true || data.confirmed === "true";
          return own.signedByAccount && confirmed ? "rejected" : "unknown";
        }
        cursor = own.previous;
      }
      return "unknown";
    } catch {
      return "unknown";
    }
  }

  public async getBalance() {
    const { data: info } = await this.postRpc(this.rpcUrls, {
      action: "account_balance",
      account: this.address,
      include_only_confirmed: "true",
    });
    if (typeof info.error === "string") {
      throw new Error(info.error);
    }
    if (typeof info.balance !== "string" || !UINT_RE.test(info.balance)) {
      throw new Error("Invalid balance field in account_balance response");
    }
    const balanceRaw = BigInt(info.balance);
    const rawRec =
      typeof info.receivable === "string" && UINT_RE.test(info.receivable)
        ? info.receivable
        : typeof info.pending === "string" && UINT_RE.test(info.pending)
          ? info.pending
          : "0";
    const receivableRaw = BigInt(rawRec);
    const totalRaw = balanceRaw + receivableRaw;
    return {
      balanceRaw: balanceRaw.toString(),
      receivableRaw: receivableRaw.toString(),
      totalRaw: totalRaw.toString(),
      balanceXno: rawToXno(balanceRaw),
      receivableXno: rawToXno(receivableRaw),
      totalXno: rawToXno(totalRaw),
    };
  }

  public send(
    params: { to: string; amountRaw: bigint },
    options?: {
      assertCanBroadcast?: () => void;
      onSignedBlock?: (hash: string, previous: string, block?: SignedStateBlock) => void;
    }
  ): Promise<{
    hash: string;
    amountRaw: string;
    amountXno: string;
    to: string;
  }> {
    const run = async () => {
      if (!isValidNanoAddress(params.to)) {
        throw new Error("Invalid recipient Nano address");
      }
      if (params.amountRaw <= 0n) {
        throw new Error("Send amount must be greater than zero");
      }
      options?.assertCanBroadcast?.();

      const dest = normalizeNanoAddress(params.to);
      const { url, data: info } = await this.postRpc(this.rpcUrls, {
        action: "account_info",
        account: this.address,
        representative: "true",
      });
      if (typeof info.error === "string") {
        throw new Error(info.error);
      }
      const frontier = typeof info.frontier === "string" ? info.frontier.toUpperCase() : "";
      if (!HEX_64_RE.test(frontier)) {
        throw new Error("Account has invalid or missing frontier");
      }
      // account_info's balance and representative are only claims. Signing on an understated balance
      // would send the difference away, so both come from the hash-verified frontier block.
      const verifiedFrontier = await this.verifyFrontierBlock(frontier, url);
      const balanceRaw = verifiedFrontier.balanceRaw;
      const representative = verifiedFrontier.representative;
      if (balanceRaw < params.amountRaw) {
        throw new Error("Insufficient confirmed balance");
      }

      const work = await this.getWork(frontier);
      options?.assertCanBroadcast?.();

      const signed = block.send(
        {
          walletBalanceRaw: balanceRaw.toString(),
          fromAddress: this.address,
          toAddress: dest,
          representativeAddress: representative,
          frontier,
          amountRaw: params.amountRaw.toString(),
          work,
        },
        this.#privateKey
      );
      const expectedHash = computeStateBlockHash(signed);
      if (!expectedHash) {
        throw new Error("Failed to compute signed state block hash");
      }
      // Stored before broadcasting so that a lost reply or a crash can be resolved later.
      options?.onSignedBlock?.(expectedHash, frontier, signed as SignedStateBlock);

      const { outcome, detail } = await this.broadcast(
        signed as SignedStateBlock,
        expectedHash,
        url
      );
      if (outcome === "rejected") {
        throw new Error(`Failed to broadcast send block: ${detail}`);
      }
      if (outcome === "unknown") {
        throw new AmbiguousBroadcastError(`Broadcast outcome ambiguous: ${detail}`, expectedHash);
      }
      return {
        hash: expectedHash,
        amountRaw: params.amountRaw.toString(),
        amountXno: rawToXno(params.amountRaw),
        to: dest,
      };
    };

    const next = this.sendQueue.then(run, run);
    this.sendQueue = next.catch(() => {});
    return next;
  }
}
