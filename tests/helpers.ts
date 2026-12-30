import { computeStateBlockHash } from "../src/blake2b";
import { NanoRpcSigner } from "../src/nano-signer";
import { block, tools, wallet } from "../src/nano-web";
import { type NanoSigner, rawToXno } from "../src/types";

export const SEED = "0000000000000000000000000000000000000000000000000000000000000042";
export const ACCT = wallet.legacyAccounts(SEED, 0, 0)[0];
export const RECIPIENT = "nano_1b5ggqf3bue5urkm3k6xh9a5iwz6jsqi5d8kd3br5h1gomrmbjofn4a7e11d";
export const XNO = 10n ** 30n;

type Block = Record<string, string>;
export type NodeReply = Record<string, unknown> | "timeout" | "http500" | undefined;

/** The real ledger behind one or more simulated nodes. Only this decides what a block does. */
export class Ledger {
  readonly blocks = new Map<string, Block>();
  frontier: string;
  readonly sends: Array<{ hash: string; to: string; amountRaw: bigint }> = [];

  constructor(balanceRaw: bigint) {
    const open = block.receive(
      {
        walletBalanceRaw: "0",
        toAddress: ACCT.address,
        representativeAddress: RECIPIENT,
        frontier: "0".repeat(64),
        transactionHash: "A".repeat(64),
        amountRaw: balanceRaw.toString(),
        work: "0000000000000001",
      },
      ACCT.privateKey
    ) as unknown as Block;
    this.frontier = computeStateBlockHash(open as never)!;
    this.blocks.set(this.frontier, open);
  }

  get balance(): bigint {
    return BigInt(this.blocks.get(this.frontier)!.balance);
  }

  process(b: Block): Record<string, unknown> {
    const hash = computeStateBlockHash(b as never)!;
    if (this.blocks.has(hash)) return { error: "Old block" };
    if (!tools.verifyBlock(tools.addressToPublicKey(b.account), b as never)) {
      return { error: "Bad signature" };
    }
    if (!this.blocks.has(b.previous)) return { error: "Gap previous block" };
    if (b.previous !== this.frontier) return { error: "Fork" };
    const delta = this.balance - BigInt(b.balance);
    if (delta > 0n) {
      this.sends.push({ hash, to: tools.publicKeyToAddress(b.link), amountRaw: delta });
    }
    this.blocks.set(hash, b);
    this.frontier = hash;
    return { hash };
  }

  answer(body: Record<string, any>): Record<string, unknown> {
    switch (body.action) {
      case "account_info":
        return {
          frontier: this.frontier,
          balance: this.balance.toString(),
          representative: RECIPIENT,
        };
      case "block_info": {
        const b = this.blocks.get(body.hash);
        return b
          ? { block_account: b.account, confirmed: "true", contents: b }
          : { error: "Block not found" };
      }
      case "work_generate":
        return { work: "0123456789abcdef" };
      case "process":
        return this.process(body.block);
      default:
        return { error: "Unhandled" };
    }
  }
}

/** `node` may replace the ledger's answer; undefined means "answer honestly". */
export function rpcSigner(
  ledger: Ledger,
  node: (body: Record<string, any>, url: string) => NodeReply = () => undefined,
  rpcUrl = "https://node-a.test"
): NanoRpcSigner {
  return new NanoRpcSigner({
    seed: SEED,
    rpcUrl,
    fetchImpl: (async (url: string, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body));
      const reply = node(body, url);
      if (reply === "timeout") throw new Error("timed out");
      if (reply === "http500") return new Response("oops", { status: 500 });
      return Response.json(reply ?? ledger.answer(body));
    }) as typeof fetch,
  });
}

/** Signer that only records what it was asked to pay. */
export function fakeSigner(paid: unknown[] = [], delayMs = 0): NanoSigner {
  return {
    address: ACCT.address,
    getBalance: async () => ({}) as never,
    send: async (p) => {
      if (delayMs) await sleep(delayMs);
      paid.push(p);
      return {
        hash: paid.length.toString(16).padStart(64, "0"),
        to: p.to,
        amountRaw: p.amountRaw.toString(),
        amountXno: rawToXno(p.amountRaw),
      };
    },
  };
}

export const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

export async function until(cond: () => boolean, timeoutMs = 8000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!cond()) {
    if (Date.now() > deadline) throw new Error("condition not met in time");
    await sleep(15);
  }
}
