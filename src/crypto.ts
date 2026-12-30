import {
  createCipheriv,
  createDecipheriv,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  type KeyObject,
} from "node:crypto";
import {
  HEX_24_RE,
  HEX_32_RE,
  HEX_64_RE,
  type NwcDirection,
  type NwcEnvelope,
} from "./types";

// RFC 8410 DER prefixes for raw 32-byte X25519 keys.
const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");
const X25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");
const ZERO_32 = Buffer.alloc(32, 0);
const ENVELOPE_ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
const BASE64_CT_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const MAX_ENVELOPE_CT_LEN = 12 * 1024;

export interface X25519KeyPair {
  privateKeyHex: string;
  publicKeyHex: string;
}

export function generateX25519KeyPair(): X25519KeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("x25519");
  const spki = publicKey.export({ type: "spki", format: "der" });
  const pkcs8 = privateKey.export({ type: "pkcs8", format: "der" });
  if (spki.length !== 44 || pkcs8.length !== 48) {
    throw new Error("Unexpected X25519 DER key length");
  }
  return {
    publicKeyHex: spki.subarray(12).toString("hex").toLowerCase(),
    privateKeyHex: pkcs8.subarray(16).toString("hex").toLowerCase(),
  };
}

function importX25519PrivateKey(privHex: string): KeyObject {
  if (!HEX_64_RE.test(privHex)) {
    throw new Error("X25519 private key must be a 64-character hex string");
  }
  const der = Buffer.concat([X25519_PKCS8_PREFIX, Buffer.from(privHex, "hex")]);
  return createPrivateKey({ key: der, format: "der", type: "pkcs8" });
}

function importX25519PublicKey(pubHex: string): KeyObject {
  if (!HEX_64_RE.test(pubHex)) {
    throw new Error("X25519 public key must be a 64-character hex string");
  }
  const der = Buffer.concat([X25519_SPKI_PREFIX, Buffer.from(pubHex, "hex")]);
  return createPublicKey({ key: der, format: "der", type: "spki" });
}

export function derivePublicKeyHex(privHex: string): string {
  const priv = importX25519PrivateKey(privHex);
  const pub = createPublicKey(priv);
  const spki = pub.export({ type: "spki", format: "der" });
  if (spki.length !== 44) {
    throw new Error("Unexpected X25519 SPKI DER length");
  }
  return spki.subarray(12).toString("hex").toLowerCase();
}

export function computeSharedSecret(privHex: string, peerPubHex: string): Buffer {
  const priv = importX25519PrivateKey(privHex);
  const pub = importX25519PublicKey(peerPubHex);
  const shared = diffieHellman({ privateKey: priv, publicKey: pub });
  if (shared.length !== 32 || ZERO_32.equals(shared)) {
    throw new Error("Rejected non-contributory all-zero X25519 shared secret");
  }
  return shared;
}

function deriveEnvelopeKey(
  sharedSecret: Buffer,
  salt: Buffer,
  dir: NwcDirection,
  fromPubHex: string,
  toPubHex: string
): Buffer {
  const info = Buffer.from(
    `nwc-nano:v1:${dir}:${fromPubHex.toLowerCase()}:${toPubHex.toLowerCase()}`,
    "utf8"
  );
  const derived = hkdfSync("sha256", sharedSecret, salt, info, 32);
  return Buffer.from(derived);
}

function buildEnvelopeAad(
  dir: NwcDirection,
  fromPubHex: string,
  toPubHex: string,
  id: string,
  ts: number
): Buffer {
  return Buffer.from(
    `nwc-nano:v1|${dir}|${fromPubHex.toLowerCase()}|${toPubHex.toLowerCase()}|${id}|${ts}`,
    "utf8"
  );
}

export function isValidNwcEnvelope(value: unknown): value is NwcEnvelope {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const e = value as Partial<NwcEnvelope>;
  return (
    e.v === 1 &&
    (e.dir === "req" || e.dir === "res") &&
    typeof e.id === "string" &&
    ENVELOPE_ID_RE.test(e.id) &&
    typeof e.ts === "number" &&
    Number.isSafeInteger(e.ts) &&
    e.ts > 0 &&
    typeof e.from === "string" &&
    HEX_64_RE.test(e.from) &&
    typeof e.to === "string" &&
    HEX_64_RE.test(e.to) &&
    typeof e.salt === "string" &&
    HEX_32_RE.test(e.salt) &&
    typeof e.iv === "string" &&
    HEX_24_RE.test(e.iv) &&
    typeof e.tag === "string" &&
    HEX_32_RE.test(e.tag) &&
    typeof e.ct === "string" &&
    e.ct.length > 0 &&
    e.ct.length <= MAX_ENVELOPE_CT_LEN &&
    BASE64_CT_RE.test(e.ct)
  );
}

export function encryptEnvelope(params: {
  privHex: string;
  fromPubHex: string;
  toPubHex: string;
  dir: NwcDirection;
  id: string;
  ts: number;
  payload: unknown;
}): NwcEnvelope {
  const from = params.fromPubHex.toLowerCase();
  const to = params.toPubHex.toLowerCase();
  if (!HEX_64_RE.test(from) || !HEX_64_RE.test(to)) {
    throw new Error("Envelope public keys must be 64-character hex strings");
  }
  if (!ENVELOPE_ID_RE.test(params.id)) {
    throw new Error("Envelope id must be 8-64 URL-safe characters");
  }
  if (!Number.isSafeInteger(params.ts) || params.ts <= 0) {
    throw new Error("Envelope timestamp must be a positive safe integer");
  }
  if (derivePublicKeyHex(params.privHex) !== from) {
    throw new Error("Envelope sender public key does not match private key");
  }

  const shared = computeSharedSecret(params.privHex, to);
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = deriveEnvelopeKey(shared, salt, params.dir, from, to);
  const aad = buildEnvelopeAad(params.dir, from, to, params.id, params.ts);

  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(aad);
  const plaintext = Buffer.from(JSON.stringify(params.payload), "utf8");
  const ctBuf = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tagBuf = cipher.getAuthTag();
  const ct = ctBuf.toString("base64");
  if (ct.length > MAX_ENVELOPE_CT_LEN) {
    throw new Error("Encrypted NWC envelope exceeds maximum size");
  }

  return {
    v: 1,
    dir: params.dir,
    id: params.id,
    ts: params.ts,
    from,
    to,
    salt: salt.toString("hex"),
    iv: iv.toString("hex"),
    tag: tagBuf.toString("hex"),
    ct,
  };
}

export function decryptEnvelope<T = unknown>(params: {
  privHex: string;
  expectedFromPubHex: string;
  expectedToPubHex: string;
  expectedDir: NwcDirection;
  envelope: unknown;
}): T {
  if (!isValidNwcEnvelope(params.envelope)) {
    throw new Error("Invalid NWC envelope structure");
  }
  const env = params.envelope;
  const expectedFrom = params.expectedFromPubHex.toLowerCase();
  const expectedTo = params.expectedToPubHex.toLowerCase();
  if (env.dir !== params.expectedDir) {
    throw new Error(`Unexpected NWC envelope direction "${env.dir}"`);
  }
  if (env.from.toLowerCase() !== expectedFrom) {
    throw new Error("NWC envelope sender does not match expected peer");
  }
  if (env.to.toLowerCase() !== expectedTo) {
    throw new Error("NWC envelope recipient does not match local key");
  }

  const shared = computeSharedSecret(params.privHex, expectedFrom);
  const salt = Buffer.from(env.salt, "hex");
  const iv = Buffer.from(env.iv, "hex");
  const tag = Buffer.from(env.tag, "hex");
  const ct = Buffer.from(env.ct, "base64");
  const key = deriveEnvelopeKey(shared, salt, env.dir, expectedFrom, expectedTo);
  const aad = buildEnvelopeAad(env.dir, expectedFrom, expectedTo, env.id, env.ts);

  const decipher = createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  const plaintext = Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
  return JSON.parse(plaintext) as T;
}

export function assertValidRelayUrl(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("Invalid NWC relay URL");
  }
  if (parsed.protocol !== "wss:" && parsed.protocol !== "ws:") {
    throw new Error("NWC relay URL must use wss:// or ws://");
  }
  if (parsed.username || parsed.password) {
    throw new Error("NWC relay URL must not contain embedded credentials");
  }
  if (parsed.hash) {
    throw new Error("NWC relay URL must not contain a fragment");
  }
  return parsed.toString();
}

export interface ParsedPairingUri {
  walletPubHex: string;
  relayUrl: string;
  clientPrivHex: string;
  clientPubHex: string;
  name?: string;
}

export function formatPairingUri(params: {
  walletPubHex: string;
  relayUrl: string;
  clientPrivHex: string;
  name?: string;
}): string {
  const walletPub = params.walletPubHex.toLowerCase();
  const clientPriv = params.clientPrivHex.toLowerCase();
  if (!HEX_64_RE.test(walletPub)) {
    throw new Error("walletPubHex must be a 64-character hex string");
  }
  if (!HEX_64_RE.test(clientPriv)) {
    throw new Error("clientPrivHex must be a 64-character hex string");
  }
  const relayUrl = assertValidRelayUrl(params.relayUrl);
  const qs = new URLSearchParams();
  qs.set("relay", relayUrl);
  qs.set("secret", clientPriv);
  if (params.name && params.name.trim().length > 0) {
    qs.set("name", params.name.trim().slice(0, 64));
  }
  return `nwc-nano://${walletPub}?${qs.toString()}`;
}

export function parsePairingUri(uri: string): ParsedPairingUri {
  const trimmed = uri.trim();
  if (!trimmed.toLowerCase().startsWith("nwc-nano://")) {
    throw new Error("Pairing URI must start with nwc-nano://");
  }
  let parsed: URL;
  try {
    // Replace scheme for consistent WHATWG URL parsing across runtimes.
    parsed = new URL(`https://${trimmed.slice("nwc-nano://".length)}`);
  } catch {
    throw new Error("Invalid nwc-nano:// pairing URI");
  }
  if (parsed.username || parsed.password) {
    throw new Error("Pairing URI must not contain embedded credentials");
  }
  const walletPubHex = parsed.hostname.toLowerCase();
  if (!HEX_64_RE.test(walletPubHex)) {
    throw new Error("Pairing URI wallet pubkey must be a 64-character hex string");
  }
  const rawRelay = parsed.searchParams.get("relay");
  if (!rawRelay) {
    throw new Error("Pairing URI is missing required 'relay' parameter");
  }
  const relayUrl = assertValidRelayUrl(rawRelay);
  const rawSecret = parsed.searchParams.get("secret");
  if (!rawSecret || !HEX_64_RE.test(rawSecret)) {
    throw new Error("Pairing URI 'secret' must be a 64-character hex X25519 private key");
  }
  const clientPrivHex = rawSecret.toLowerCase();
  const clientPubHex = derivePublicKeyHex(clientPrivHex);
  if (clientPubHex === walletPubHex) {
    throw new Error("Pairing URI client and wallet public keys must differ");
  }
  const name = parsed.searchParams.get("name")?.trim().slice(0, 64) || undefined;
  return { walletPubHex, relayUrl, clientPrivHex, clientPubHex, name };
}

export function redactPairingUri(uri: string): string {
  try {
    const parsed = parsePairingUri(uri);
    const qs = new URLSearchParams();
    qs.set("relay", parsed.relayUrl);
    qs.set("secret", "<redacted>");
    if (parsed.name) qs.set("name", parsed.name);
    return `nwc-nano://${parsed.walletPubHex}?${qs.toString()}`;
  } catch {
    return "nwc-nano://<redacted>";
  }
}
