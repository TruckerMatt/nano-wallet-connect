import { tools } from "./nano-web";

export const RAW_PER_XNO = 10n ** 30n;
const XNO_DECIMAL_RE = /^\d{1,12}(?:\.\d{1,30})?$/;
export const HEX_64_RE = /^[0-9a-fA-F]{64}$/;
export const HEX_128_RE = /^[0-9a-fA-F]{128}$/;
export const HEX_16_RE = /^[0-9a-fA-F]{16}$/;
export const HEX_24_RE = /^[0-9a-fA-F]{24}$/;
export const HEX_32_RE = /^[0-9a-fA-F]{32}$/;
export const UINT_RE = /^\d{1,40}$/;

export function xnoToRaw(xno: string): bigint {
  const trimmed = xno.trim();
  if (!XNO_DECIMAL_RE.test(trimmed)) {
    throw new Error(`Invalid XNO decimal amount: "${xno}"`);
  }
  const [whole, frac = ""] = trimmed.split(".");
  return BigInt(whole) * RAW_PER_XNO + BigInt(frac.padEnd(30, "0"));
}

export function rawToXno(raw: bigint | string): string {
  const val = typeof raw === "bigint" ? raw : BigInt(raw);
  if (val < 0n) return `-${rawToXno(-val)}`;
  const whole = val / RAW_PER_XNO;
  const frac = (val % RAW_PER_XNO).toString().padStart(30, "0").replace(/0+$/, "");
  return frac.length > 0 ? `${whole}.${frac}` : whole.toString();
}

export function isValidNanoAddress(address: string): boolean {
  return typeof address === "string" && tools.validateAddress(address);
}

export function normalizeNanoAddress(address: string): string {
  if (address.startsWith("xrb_")) {
    return `nano_${address.slice(4)}`;
  }
  return address;
}

export type NwcMethod =
  | "get_info"
  | "get_balance"
  | "pay"
  | "make_invoice"
  | "list_transactions";

export const ALL_NWC_METHODS: readonly NwcMethod[] = [
  "get_info",
  "get_balance",
  "pay",
  "make_invoice",
  "list_transactions",
] as const;

export type BudgetPeriod = "hour" | "day" | "week" | "month" | "total";

export const BUDGET_PERIOD_SECONDS: Record<BudgetPeriod, number | null> = {
  hour: 3600,
  day: 86_400,
  week: 604_800,
  month: 2_592_000,
  total: null,
};

export type NwcDirection = "req" | "res";

export interface NwcEnvelope {
  v: 1;
  dir: NwcDirection;
  id: string;
  ts: number;
  from: string;
  to: string;
  salt: string;
  iv: string;
  tag: string;
  ct: string;
}

export interface NwcRequestPayload {
  method: NwcMethod;
  params?: Record<string, unknown>;
  /** Unix seconds after which the wallet must not start executing the request. */
  expiresAt?: number;
}

export type NwcErrorCode =
  | "UNAUTHORIZED"
  | "EXPIRED"
  | "REVOKED"
  | "RATE_LIMITED"
  | "POLICY_DENIED"
  | "QUOTA_EXCEEDED"
  | "RECIPIENT_NOT_ALLOWED"
  | "INSUFFICIENT_BALANCE"
  | "INVALID_PARAMS"
  | "REPLAY_DETECTED"
  | "REQUEST_EXPIRED"
  | "OUTCOME_UNKNOWN"
  | "TRY_AGAIN"
  | "INTERNAL_ERROR"
  | "TIMEOUT";

export interface NwcErrorObject {
  code: NwcErrorCode;
  message: string;
}

export interface NwcResponsePayload {
  resultType?: NwcMethod;
  result?: Record<string, unknown>;
  error?: NwcErrorObject;
}

export interface SignedStateBlock {
  type: "state";
  account: string;
  previous: string;
  representative: string;
  balance: string;
  link: string;
  signature: string;
  work: string;
}

export interface ConnectionSpendEntry {
  id: string;
  ts: number;
  to: string;
  amountRaw: string;
  /**
   * "rejected": nodes said the block is dead, or it stayed unknown for a whole budget window. Nodes
   * can lie or be wrong, so it still counts like a payment made at `ts`, and keeps its block.
   */
  status: "pending" | "committed" | "rejected";
  hash?: string;
  /** `previous` of the signed block: the chain position it competes for. */
  previous?: string;
  /** The signed block itself, kept until the payment is known to be made. */
  block?: SignedStateBlock;
  /** Set when a reservation without `hash` proves that nothing was broadcast yet. */
  hashBeforeBroadcast?: boolean;
  idempotencyKey?: string;
}

/** What is left of an old payment, so that its idempotency key keeps working. */
export interface FoldedPayment {
  to: string;
  amountRaw: string;
  hash: string;
  /** Not known to be paid. */
  rejected?: boolean;
}

export interface SeenRequestEntry {
  id: string;
  ts: number;
}

export interface SpentBucketEntry {
  bucketStart: number;
  amountRaw: string;
}

export interface ConnectionPolicy {
  connectionId: string;
  name?: string;
  walletPubHex: string;
  walletPrivHex: string;
  clientPubHex: string;
  relayUrl: string;
  methods: NwcMethod[];
  maxPerTxRaw: string;
  budgetRaw: string;
  budgetPeriod: BudgetPeriod;
  allowedRecipients?: string[];
  revoked: boolean;
  createdAt: number;
  expiresAt?: number;
  spends: ConnectionSpendEntry[];
  spentBuckets?: SpentBucketEntry[];
  spentTotalRaw?: string;
  foldedIdempotency?: Record<string, FoldedPayment>;
  /** Blocks of old payments that were made, newest last: no other payment may claim them. */
  foldedHashes?: string[];
  seenIds: SeenRequestEntry[];
}

export interface PublicConnectionInfo {
  connectionId: string;
  name?: string;
  walletPubHex: string;
  clientPubHex: string;
  relayUrl: string;
  methods: NwcMethod[];
  maxPerTxRaw: string;
  maxPerTxXno: string;
  budgetRaw: string;
  budgetXno: string;
  budgetPeriod: BudgetPeriod;
  spentInWindowRaw: string;
  spentInWindowXno: string;
  remainingInWindowRaw: string;
  remainingInWindowXno: string;
  allowedRecipients?: string[];
  revoked: boolean;
  createdAt: number;
  expiresAt?: number;
}

export interface SerializedNwcState {
  version: 1;
  connections: ConnectionPolicy[];
}

export interface NanoSigner {
  readonly address: string;
  getBalance(): Promise<{
    balanceRaw: string;
    receivableRaw: string;
    totalRaw: string;
    balanceXno: string;
    receivableXno: string;
    totalXno: string;
  }>;
  send(
    params: { to: string; amountRaw: bigint },
    options?: {
      /** Throws when the payment must no longer happen. Call it right before signing. */
      assertCanBroadcast?: () => void;
      /**
       * Persists the signed block. Must be called before broadcasting; if it throws, do not broadcast.
       * It throws when the block already belongs to another payment.
       */
      onSignedBlock?: (hash: string, previous: string, block?: SignedStateBlock) => void;
    }
  ): Promise<{
    hash: string;
    amountRaw: string;
    amountXno: string;
    to: string;
  }>;
  /**
   * What became of a block this signer signed. Return "rejected" when another block took its place.
   * The amount stays in the budget either way. A signer that implements this must always call `onSignedBlock` before
   * broadcasting: the host then knows that a reservation without a hash was never sent.
   */
  checkBlockStatus?(
    expectedHash: string,
    previousFrontier?: string
  ): Promise<"confirmed" | "rejected" | "unknown">;
  /** Broadcasts exactly this already signed block again. */
  rebroadcast?(block: SignedStateBlock): Promise<"confirmed" | "unknown">;
}
