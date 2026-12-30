import { describe, expect, it } from "vitest";
import {
  computeSharedSecret,
  decryptEnvelope,
  derivePublicKeyHex,
  encryptEnvelope,
  formatPairingUri,
  generateX25519KeyPair,
  isValidNwcEnvelope,
  parsePairingUri,
  redactPairingUri,
} from "../src/crypto";

describe("NWC Crypto (X25519 + HKDF-SHA256 + AES-256-GCM) & Pairing URI", () => {
  it("generates X25519 keypairs, derives matching pubkeys, and encrypts/decrypts envelopes", () => {
    const wallet = generateX25519KeyPair();
    const client = generateX25519KeyPair();

    expect(derivePublicKeyHex(wallet.privateKeyHex)).toBe(wallet.publicKeyHex);
    expect(derivePublicKeyHex(client.privateKeyHex)).toBe(client.publicKeyHex);

    const payload = { method: "pay", params: { to: "nano_123", amountXno: "0.005" } };
    const env = encryptEnvelope({
      privHex: client.privateKeyHex,
      fromPubHex: client.publicKeyHex,
      toPubHex: wallet.publicKeyHex,
      dir: "req",
      id: "req_0123456789abcdef",
      ts: 1_750_000_000,
      payload,
    });
    expect(isValidNwcEnvelope(env)).toBe(true);

    const decoded = decryptEnvelope<typeof payload>({
      privHex: wallet.privateKeyHex,
      expectedFromPubHex: client.publicKeyHex,
      expectedToPubHex: wallet.publicKeyHex,
      expectedDir: "req",
      envelope: env,
    });
    expect(decoded).toEqual(payload);

    // Directional separation prevents reflection attacks (req cannot decrypt as res)
    expect(() =>
      decryptEnvelope({
        privHex: client.privateKeyHex,
        expectedFromPubHex: client.publicKeyHex,
        expectedToPubHex: wallet.publicKeyHex,
        expectedDir: "res",
        envelope: env,
      })
    ).toThrow();

    // Tampering with AAD (timestamp or id) fails GCM authentication
    expect(() =>
      decryptEnvelope({
        privHex: wallet.privateKeyHex,
        expectedFromPubHex: client.publicKeyHex,
        expectedToPubHex: wallet.publicKeyHex,
        expectedDir: "req",
        envelope: { ...env, ts: env.ts + 1 },
      })
    ).toThrow();
    expect(() =>
      decryptEnvelope({
        privHex: wallet.privateKeyHex,
        expectedFromPubHex: client.publicKeyHex,
        expectedToPubHex: wallet.publicKeyHex,
        expectedDir: "req",
        envelope: { ...env, id: "req_tampered_12345" },
      })
    ).toThrow();
  });

  it("rejects non-contributory all-zero X25519 peer public key", () => {
    const wallet = generateX25519KeyPair();
    expect(() => computeSharedSecret(wallet.privateKeyHex, "0".repeat(64))).toThrow(
      /zero|failed during derivation/i
    );
  });

  it("formats, parses, redacts, and validates nwc-nano:// pairing URIs", () => {
    const wallet = generateX25519KeyPair();
    const client = generateX25519KeyPair();

    const uri = formatPairingUri({
      walletPubHex: wallet.publicKeyHex,
      relayUrl: "wss://relay.example.com/ws",
      clientPrivHex: client.privateKeyHex,
      name: "AI Agent #1",
    });
    expect(uri.startsWith(`nwc-nano://${wallet.publicKeyHex}?`)).toBe(true);

    const parsed = parsePairingUri(uri);
    expect(parsed.walletPubHex).toBe(wallet.publicKeyHex);
    expect(parsed.clientPubHex).toBe(client.publicKeyHex);
    expect(parsed.clientPrivHex).toBe(client.privateKeyHex);
    expect(parsed.relayUrl).toBe("wss://relay.example.com/ws");
    expect(parsed.name).toBe("AI Agent #1");

    const redacted = redactPairingUri(uri);
    expect(redacted).not.toContain(client.privateKeyHex);
    expect(redacted).toContain("redacted");

    // Reject invalid schemes, credentials, and matching wallet/client keys
    expect(() => parsePairingUri("https://example.com")).toThrow();
    expect(() =>
      formatPairingUri({
        walletPubHex: wallet.publicKeyHex,
        relayUrl: "wss://user:pass@relay.example.com",
        clientPrivHex: client.privateKeyHex,
      })
    ).toThrow(/credentials/i);
    expect(() =>
      formatPairingUri({
        walletPubHex: wallet.publicKeyHex,
        relayUrl: "https://relay.example.com",
        clientPrivHex: client.privateKeyHex,
      })
    ).toThrow(/ws/i);
    expect(() =>
      parsePairingUri(
        formatPairingUri({
          walletPubHex: wallet.publicKeyHex,
          relayUrl: "wss://relay.example.com",
          clientPrivHex: wallet.privateKeyHex,
        })
      )
    ).toThrow(/differ/i);
  });
});
