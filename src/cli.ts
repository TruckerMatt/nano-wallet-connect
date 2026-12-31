import { redactPairingUri } from "./crypto";
import { NwcClient } from "./client";
import { NanoRpcSigner } from "./nano-signer";
import { NwcPolicyStore } from "./policy";
import { createNwcRelay, type NwcRelayOptions } from "./relay";
import {
  ALL_NWC_METHODS,
  BUDGET_PERIOD_SECONDS,
  type BudgetPeriod,
  type NwcMethod,
} from "./types";
import { NwcWalletHost } from "./wallet-host";

const VERSION = "0.1.0";
const DEFAULT_RPC_URL =
  "https://rainstorm.city/api,https://app.natrium.io/api,https://rpc.nano.to";

function printHelp(): void {
  console.log(`
nano-nwc v${VERSION} — Nano Wallet Connect (NWC for Nano)

SUBCOMMANDS:
  relay                          Run an E2E-encrypted WebSocket relay
  wallet                         Start a policy-enforcing NWC wallet host daemon
  pair                           Create a scoped connection pairing URI (nwc-nano://)
  revoke --id <nwc_...>          Revoke an existing connection
  release-pending --id <nwc_...> --reservation <res_...> [--force]
                                 Free the budget held by a payment that was never made. If it may
                                 have been made, only with --force, after checking the account
  list                           List connections & remaining budgets (no secrets)
  info                           Client: call get_info using NWC_URI env var
  balance                        Client: call get_balance using NWC_URI env var
  pay --to <nano_> --amount <x>  Client: send a scoped payment using NWC_URI env var

ENV VARS (immediately scrubbed from process.env on startup):
  NANO_WALLET_SEED               64-hex legacy or 128-hex BIP39 seed (for 'wallet')
  NANO_WALLET_PRIVATE_KEY        Direct 64-hex private key (alternative to seed)
  NWC_URI                        nwc-nano:// pairing URI (for client commands)

COMMON OPTIONS:
  --state-file <path>            Atomic 0600 JSON policy state file
  --relay-url <wss://...>        Relay WebSocket URL (for 'wallet' and 'pair')
  --rpc-url <urls>               Comma-separated Nano RPC URL(s)
  --work-url <url>               Optional PoW work_generate URL
  --address <nano_addr>          Account address (required with NANO_WALLET_PRIVATE_KEY)
  --dev-pow                      Fallback to local dev PoW (for nano-devnet)
  --host <addr>                  Relay bind host (default: 127.0.0.1)
  --port <n>                     Relay bind port (default: 4040)
  --trust-proxy                  Relay: count clients by the last X-Forwarded-For address; only
                                 when the relay is reachable solely through your reverse proxy
  --allowed-host <csv>           Relay: public host name(s) your reverse proxy passes on
  --max-connections <n>          Relay: sockets in total (default: 256)
  --max-connections-per-ip <n>   Relay: sockets per client address (default: 32)
  --rate-limit <n>               Relay: messages per second per socket (default: 30)
  --name <label>                 Connection label
  --max-per-tx <xno>             Max XNO per transaction (default: 0.01)
  --budget <xno>                 Rolling budget cap in XNO (default: 0.1)
  --period <hour|day|week|month|total>  Budget window (default: day)
  --methods <csv>                Allowed methods (default: all)
  --allow <csv>                  Optional comma-separated recipient allowlist
  --ttl <seconds>                Optional connection lifetime in seconds
  --idempotency-key <key>        Idempotency key for 'pay'; repeat it to retry safely
  -v, --version                  Show version
  -h, --help                     Show this help
`);
}

function parseFlag(argv: string[], i: number): { key: string; val: string; nextIdx: number } {
  const raw = argv[i];
  const eq = raw.indexOf("=");
  if (eq >= 0) {
    const key = raw.slice(0, eq);
    const val = raw.slice(eq + 1);
    if (!val) throw new Error(`Missing value for ${key}`);
    return { key, val, nextIdx: i };
  }
  const val = argv[i + 1];
  if (val === undefined || val === "" || val.startsWith("--")) {
    throw new Error(`Missing value for ${raw}`);
  }
  return { key: raw, val, nextIdx: i + 1 };
}

function positiveInt(flag: string, val: string): number {
  const n = Number(val);
  if (!Number.isInteger(n) || n < 1) throw new Error(`${flag} must be a positive integer`);
  return n;
}

function isLoopbackHost(host: string): boolean {
  const h = host.toLowerCase();
  return h === "127.0.0.1" || h === "localhost" || h === "::1" || h === "[::1]";
}

function warnIfInsecureRelay(rawUrl: string | undefined, label: string): void {
  if (!rawUrl) return;
  try {
    const isPairing = rawUrl.toLowerCase().startsWith("nwc-nano://");
    const parsed = new URL(isPairing ? `https://${rawUrl.slice("nwc-nano://".length)}` : rawUrl);
    const target = isPairing ? parsed.searchParams.get("relay") : rawUrl;
    if (!target) return;
    const relayParsed = new URL(target);
    if (relayParsed.protocol === "ws:" && !isLoopbackHost(relayParsed.hostname)) {
      console.warn(
        `[nano-nwc] Warning: ${label} uses plaintext ws:// to non-loopback host "${relayParsed.hostname}". Use wss:// in production.`
      );
    }
  } catch {
    // Validation errors surface normally below
  }
}

async function main() {
  const seed = process.env.NANO_WALLET_SEED;
  const privateKey = process.env.NANO_WALLET_PRIVATE_KEY;
  const nwcUri = process.env.NWC_URI;
  delete process.env.NANO_WALLET_SEED;
  delete process.env.NANO_WALLET_PRIVATE_KEY;
  delete process.env.NWC_URI;

  const argv = process.argv.slice(2);
  if (argv.length === 0 || argv[0] === "-h" || argv[0] === "--help") {
    printHelp();
    return;
  }
  if (argv[0] === "-v" || argv[0] === "--version") {
    console.log(VERSION);
    return;
  }

  const cmd = argv[0];
  let host = "127.0.0.1";
  let port = 4040;
  let stateFile: string | undefined;
  let relayUrl: string | undefined;
  let rpcUrl = DEFAULT_RPC_URL;
  let workUrl: string | undefined;
  let devPow = false;
  let force = false;
  let accountIndex = 0;
  let address: string | undefined;
  let name: string | undefined;
  let maxPerTx = "0.01";
  let budget = "0.1";
  let period: BudgetPeriod = "day";
  let methods: NwcMethod[] = [...ALL_NWC_METHODS];
  let allowedRecipients: string[] | undefined;
  let ttlSeconds: number | undefined;
  let connId: string | undefined;
  let to: string | undefined;
  let amount: string | undefined;
  let idempotencyKey: string | undefined;
  let reservationId: string | undefined;
  const relayOptions: NwcRelayOptions = {};

  for (let i = 1; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      printHelp();
      return;
    }
    if (arg === "--dev-pow") {
      devPow = true;
      continue;
    }
    if (arg === "--force") {
      force = true;
      continue;
    }
    if (arg === "--trust-proxy") {
      relayOptions.trustProxy = true;
      continue;
    }
    const { key, val, nextIdx } = parseFlag(argv, i);
    i = nextIdx;
    switch (key) {
      case "--host":
        host = val;
        break;
      case "--port": {
        const n = Number(val);
        if (!Number.isInteger(n) || n < 0 || n > 65535) throw new Error("--port must be 0..65535");
        port = n;
        break;
      }
      case "--state-file":
        stateFile = val;
        break;
      case "--relay-url":
        relayUrl = val;
        break;
      case "--rpc-url":
        rpcUrl = val;
        break;
      case "--work-url":
        workUrl = val;
        break;
      case "--account-index": {
        const n = Number(val);
        if (!Number.isInteger(n) || n < 0 || n > 2_147_483_647) {
          throw new Error("--account-index must be 0..2147483647");
        }
        accountIndex = n;
        break;
      }
      case "--address":
        address = val;
        break;
      case "--name":
        name = val;
        break;
      case "--max-per-tx":
        maxPerTx = val;
        break;
      case "--budget":
        budget = val;
        break;
      case "--period":
        if (!(val in BUDGET_PERIOD_SECONDS)) {
          throw new Error("--period must be hour, day, week, month, or total");
        }
        period = val as BudgetPeriod;
        break;
      case "--methods": {
        const list = val.split(",").map((s) => s.trim()).filter(Boolean);
        if (list.length === 0) {
          throw new Error("--methods must specify at least one valid NWC method");
        }
        for (const m of list) {
          if (!ALL_NWC_METHODS.includes(m as NwcMethod)) {
            throw new Error(`Unknown NWC method: ${m}`);
          }
        }
        methods = list as NwcMethod[];
        break;
      }
      case "--allow": {
        const list = val.split(",").map((s) => s.trim()).filter(Boolean);
        if (list.length === 0) {
          throw new Error("--allow must specify at least one valid Nano address");
        }
        allowedRecipients = list;
        break;
      }
      case "--ttl": {
        const n = Number(val);
        if (!Number.isInteger(n) || n < 60) throw new Error("--ttl must be an integer >= 60");
        ttlSeconds = n;
        break;
      }
      case "--allowed-host": {
        const list = val.split(",").map((s) => s.trim()).filter(Boolean);
        if (list.length === 0) throw new Error("--allowed-host must name at least one host");
        relayOptions.allowedHosts = list;
        break;
      }
      case "--max-connections":
        relayOptions.maxConnections = positiveInt(key, val);
        break;
      case "--max-connections-per-ip":
        relayOptions.maxConnectionsPerIp = positiveInt(key, val);
        break;
      case "--rate-limit":
        relayOptions.rateLimitPerSec = positiveInt(key, val);
        break;
      case "--reservation":
        reservationId = val;
        break;
      case "--id":
        connId = val;
        break;
      case "--to":
        to = val;
        break;
      case "--amount":
        amount = val;
        break;
      case "--idempotency-key":
        idempotencyKey = val;
        break;
      default:
        throw new Error(`Unknown option: ${key}`);
    }
  }

  if (cmd === "relay") {
    const relay = await createNwcRelay({ ...relayOptions, host, port });
    console.log(`[nano-nwc relay] Listening on ${relay.url} (health: ${relay.httpUrl}/health)`);
    if (!isLoopbackHost(host)) {
      console.warn(
        `[nano-nwc relay] Warning: bound to non-loopback host "${host}" over plaintext ws:// — terminate TLS (wss://) in a reverse proxy.`
      );
    }
    let closing = false;
    const shutdown = async () => {
      if (closing) return;
      closing = true;
      let exitCode = 0;
      try {
        await relay.close();
      } catch (err) {
        console.error(`[nano-nwc relay] Shutdown error: ${err instanceof Error ? err.message : String(err)}`);
        exitCode = 1;
      } finally {
        process.exit(exitCode);
      }
    };
    process.on("SIGINT", () => void shutdown());
    process.on("SIGTERM", () => void shutdown());
    return;
  }

  if (cmd === "pair") {
    if (!stateFile) throw new Error("--state-file is required for 'pair'");
    if (!relayUrl) throw new Error("--relay-url is required for 'pair'");
    warnIfInsecureRelay(relayUrl, "--relay-url");
    const policy = new NwcPolicyStore({ stateFile });
    const dummySigner = {
      address: "nano_1111111111111111111111111111111111111111111111111111hifc8npp",
      getBalance: async () => {
        throw new Error("Unused in pair mode");
      },
      send: async () => {
        throw new Error("Unused in pair mode");
      },
    };
    const walletHost = new NwcWalletHost({ signer: dummySigner, policyStore: policy, defaultRelayUrl: relayUrl });
    const result = walletHost.createConnection({
      name,
      relayUrl,
      methods,
      maxPerTxXno: maxPerTx,
      budgetXno: budget,
      budgetPeriod: period,
      allowedRecipients,
      ttlSeconds,
    });
    console.log(JSON.stringify({ connection: result.connection, pairingUri: result.pairingUri }, null, 2));
    return;
  }

  if (cmd === "revoke") {
    if (!stateFile) throw new Error("--state-file is required for 'revoke'");
    if (!connId) throw new Error("--id is required for 'revoke'");
    const policy = new NwcPolicyStore({ stateFile });
    const revoked = policy.revoke(connId);
    if (!revoked) throw new Error(`Connection not found: ${connId}`);
    console.log(JSON.stringify(policy.toPublicConnection(revoked), null, 2));
    return;
  }

  if (cmd === "list") {
    if (!stateFile) throw new Error("--state-file is required for 'list'");
    const policy = new NwcPolicyStore({ stateFile });
    const pendingPayments = policy.listUnsettledSpends().map(({ connectionId, entry }) => ({
      connectionId,
      reservation: entry.id,
      status: entry.status,
      to: entry.to,
      amountRaw: entry.amountRaw,
      ts: entry.ts,
      ...(entry.hash ? { hash: entry.hash } : {}),
    }));
    console.log(JSON.stringify({ connections: policy.listPublic(), pendingPayments }, null, 2));
    return;
  }

  if (cmd === "release-pending") {
    if (!stateFile) throw new Error("--state-file is required for 'release-pending'");
    if (!connId || !reservationId) {
      throw new Error("--id and --reservation are required for 'release-pending' (see 'list')");
    }
    const policy = new NwcPolicyStore({ stateFile });
    const entry = policy.get(connId)?.spends.find((s) => s.id === reservationId);
    if (!entry || entry.status === "committed") {
      throw new Error(`No unsettled payment ${reservationId} on ${connId}`);
    }
    if (entry.hash || !entry.hashBeforeBroadcast) {
      const risk =
        `This payment may have been made${entry.hash ? ` (block ${entry.hash})` : ""}, and a node that ` +
        "has its block can still publish it. Releasing it lets the app spend the amount again.";
      if (!force) {
        throw new Error(
          `${risk} Check the account's history first; repeat with --force if it is not there.`
        );
      }
      console.warn(`[nano-nwc] Warning: ${risk}`);
    }
    if (!policy.releaseSpend(connId, reservationId, { force })) {
      throw new Error(`${reservationId} changed meanwhile; look at 'list' again`);
    }
    console.log(JSON.stringify({ released: reservationId }));
    return;
  }

  if (cmd === "wallet") {
    if (!stateFile) throw new Error("--state-file is required for 'wallet'");
    warnIfInsecureRelay(relayUrl, "--relay-url");
    const signer = new NanoRpcSigner({ seed, privateKey, address, accountIndex, rpcUrl, workUrl, devPow });
    const policy = new NwcPolicyStore({ stateFile });
    const walletHost = new NwcWalletHost({
      signer,
      policyStore: policy,
      defaultRelayUrl: relayUrl,
      onEvent: (ev) => {
        console.log(`[nano-nwc wallet] ${ev.type} (${ev.connectionId})${ev.detail ? `: ${ev.detail}` : ""}`);
      },
    });
    walletHost.start();
    console.log(`[nano-nwc wallet] Serving address ${signer.address} (${policy.listActive().length} active connection(s))`);
    let closing = false;
    const shutdown = async () => {
      if (closing) return;
      closing = true;
      let exitCode = 0;
      try {
        await walletHost.close();
      } catch (err) {
        console.error(`[nano-nwc wallet] Shutdown error: ${err instanceof Error ? err.message : String(err)}`);
        exitCode = 1;
      } finally {
        process.exit(exitCode);
      }
    };
    process.on("SIGINT", () => void shutdown());
    process.on("SIGTERM", () => void shutdown());
    return;
  }

  if (cmd === "info" || cmd === "balance" || cmd === "pay") {
    if (!nwcUri) throw new Error("Missing NWC_URI environment variable");
    warnIfInsecureRelay(nwcUri, "NWC_URI");
    const client = new NwcClient({ pairingUri: nwcUri });
    try {
      let res: Record<string, unknown>;
      if (cmd === "info") {
        res = await client.getInfo();
      } else if (cmd === "balance") {
        res = await client.getBalance();
      } else {
        if (!to || !amount) throw new Error("--to and --amount are required for 'pay'");
        res = await client.pay({ to, amountXno: amount, idempotencyKey });
      }
      console.log(JSON.stringify(res, null, 2));
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new Error(`${msg} (connection: ${redactPairingUri(nwcUri)})`);
    } finally {
      client.close();
    }
    return;
  }

  throw new Error(`Unknown subcommand: ${cmd}`);
}

main().catch((err) => {
  console.error(`[nano-nwc] Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
