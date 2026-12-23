// Offline unit and adversarial-guard tests for src/buyer-agent.mjs.
// Zero live network calls, zero 64-char hex literals, and zero Stellar secret literals.
import test from "node:test";
import assert from "node:assert/strict";
import { Address, Keypair, StrKey, nativeToScVal, xdr } from "@stellar/stellar-sdk";
import { USDC_TESTNET_ADDRESS, USDC_PUBNET_ADDRESS, STELLAR_TESTNET_CAIP2, STELLAR_PUBNET_CAIP2 } from "@x402/stellar";
import { computeSha256 } from "../src/catalog.mjs";
import {
  parseArgs,
  redactSecrets,
  runBuyerAgent,
  usdToBaseUnits,
  validateChallenge,
  verifySettlement,
} from "../src/buyer-agent.mjs";

const SYNTHETIC_KEYPAIR = Keypair.random();
const SYNTHETIC_SECRET = SYNTHETIC_KEYPAIR.secret();
const SYNTHETIC_PAYER = SYNTHETIC_KEYPAIR.publicKey();
const SYNTHETIC_TX = "a".repeat(64);
const SAMPLE_CONTENT = "# Deterministic checklist\n- Check auth\n- Check TTL\n";
const SAMPLE_SHA256 = computeSha256(SAMPLE_CONTENT);
const SAMPLE_PAY_TO = Keypair.random().publicKey();
const SAMPLE_MIN_LEDGER = 1000;

function makeTransferMetaXdr({
  version = 3,
  asset = USDC_TESTNET_ADDRESS,
  from = SYNTHETIC_PAYER,
  to = SAMPLE_PAY_TO,
  amount = 100000n,
  symbol = "transfer",
  includeEvent = true,
} = {}) {
  const events = includeEvent
    ? [
        new xdr.ContractEvent({
          ext: new xdr.ExtensionPoint(0),
          contractId: StrKey.decodeContract(asset),
          type: xdr.ContractEventType.contract(),
          body: new xdr.ContractEventBody(
            0,
            new xdr.ContractEventV0({
              topics: [
                nativeToScVal(symbol, { type: "symbol" }),
                Address.fromString(from).toScVal(),
                Address.fromString(to).toScVal(),
              ],
              data: nativeToScVal(amount, { type: "i128" }),
            }),
          ),
        }),
      ]
    : [];

  const meta =
    version === 4
      ? new xdr.TransactionMeta(
          4,
          new xdr.TransactionMetaV4({
            ext: new xdr.ExtensionPoint(0),
            txChangesBefore: [],
            operations: [
              new xdr.OperationMetaV2({
                ext: new xdr.ExtensionPoint(0),
                changes: [],
                events,
              }),
            ],
            txChangesAfter: [],
            sorobanMeta: null,
            events: [],
            diagnosticEvents: [],
          }),
        )
      : new xdr.TransactionMeta(
          3,
          new xdr.TransactionMetaV3({
            ext: new xdr.ExtensionPoint(0),
            txChangesBefore: [],
            operations: [],
            txChangesAfter: [],
            sorobanMeta: new xdr.SorobanTransactionMeta({
              ext: new xdr.SorobanTransactionMetaExt(0),
              events,
              returnValue: xdr.ScVal.scvVoid(),
              diagnosticEvents: [],
            }),
          }),
        );

  return meta.toXDR("base64");
}

function defaultSettlementOpts(overrides = {}) {
  return {
    rpcUrl: "https://rpc.local",
    minLedger: SAMPLE_MIN_LEDGER,
    expectedAsset: USDC_TESTNET_ADDRESS,
    expectedPayer: SYNTHETIC_PAYER,
    expectedPayTo: SAMPLE_PAY_TO,
    expectedAmount: 100000n,
    sleepImpl: async () => {},
    ...overrides,
  };
}

function b64Json(obj) {
  return Buffer.from(JSON.stringify(obj), "utf8").toString("base64");
}

function makeOffer(overrides = {}) {
  return {
    scheme: "exact",
    network: STELLAR_TESTNET_CAIP2,
    asset: USDC_TESTNET_ADDRESS,
    payTo: SAMPLE_PAY_TO,
    amount: "100000",
    maxTimeoutSeconds: 60,
    ...overrides,
  };
}

function makeChallenge(overrides = {}, offerOverrides = {}) {
  return {
    x402Version: 2,
    resource: { url: "http://seller.local/buy" },
    accepts: [makeOffer(offerOverrides)],
    ...overrides,
  };
}

function makePoisonedEnv() {
  return Object.defineProperty({}, "STELLAR_PRIVATE_KEY", {
    enumerable: true,
    get() {
      throw new Error("STELLAR_PRIVATE_KEY MUST NOT BE READ BEFORE PRE-SIGN GUARDS PASS");
    },
  });
}

function jsonResponse(status, body, headers = {}) {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

// ---------------------------------------------------------------------------
// 1. parseArgs & usdToBaseUnits
// ---------------------------------------------------------------------------

test("parseArgs handles --help, -h, defaults, and explicit flags", () => {
  assert.equal(parseArgs(["--help"]).help, true);
  assert.equal(parseArgs(["-h"]).help, true);

  const defaults = parseArgs([]);
  assert.equal(defaults.help, false);
  assert.equal(defaults.baseUrl, "http://127.0.0.1:4413");
  assert.equal(defaults.url, undefined);
  assert.equal(defaults.listing, undefined);
  assert.equal(defaults.maxUsd, "0.05");
  assert.equal(defaults.rpcUrl, "https://soroban-testnet.stellar.org");
  assert.equal(defaults.timeoutMs, 15000);

  const explicit = parseArgs([
    "--base-url",
    "http://127.0.0.1:9999/",
    "--listing=prompt-soroban-audit-checklist",
    "--max-usd",
    "0.125",
    "--rpc-url=https://rpc.example.org/",
    "--timeout-ms",
    "5000",
  ]);
  assert.equal(explicit.baseUrl, "http://127.0.0.1:9999");
  assert.equal(explicit.listing, "prompt-soroban-audit-checklist");
  assert.equal(explicit.maxUsd, "0.125");
  assert.equal(explicit.rpcUrl, "https://rpc.example.org");
  assert.equal(explicit.timeoutMs, 5000);
});

test("usdToBaseUnits performs exact BigInt 7-decimal conversion and rejects invalid inputs", () => {
  assert.equal(usdToBaseUnits("0.01"), 100000n);
  assert.equal(usdToBaseUnits("0.0000001"), 1n);
  assert.equal(usdToBaseUnits("0.05"), 500000n);
  assert.equal(usdToBaseUnits("1"), 10000000n);
  assert.equal(usdToBaseUnits("12.3456789"), 123456789n);

  for (const bad of ["", "0", "0.0000000", "-0.01", "0.00000001", "1e-2", "abc", "$0.01", null, 0.01]) {
    assert.throws(() => usdToBaseUnits(bad), /USD|Invalid/);
  }
});

test("parseArgs rejects unknown flags, invalid --max-usd, and invalid --timeout-ms", () => {
  assert.throws(() => parseArgs(["--unknown", "1"]), /Unknown flag/);
  assert.throws(() => parseArgs(["positional"]), /Unknown argument/);
  assert.throws(() => parseArgs(["--max-usd"]), /Missing value/);
  assert.throws(() => parseArgs(["--max-usd", "-0.01"]), /Invalid USD/);
  assert.throws(() => parseArgs(["--max-usd", "0"]), /Invalid USD/);
  assert.throws(() => parseArgs(["--max-usd", "0.00000001"]), /7 decimal/);
  assert.throws(() => parseArgs(["--max-usd", "not-a-number"]), /Invalid USD/);
  assert.throws(() => parseArgs(["--timeout-ms", "0"]), /positive integer/);
  assert.throws(() => parseArgs(["--timeout-ms", "-10"]), /positive integer/);
  assert.throws(() => parseArgs(["--timeout-ms", "abc"]), /positive integer/);
  assert.throws(() => parseArgs(["--timeout-ms", "1.5"]), /positive integer/);
});

// ---------------------------------------------------------------------------
// 2. Happy path (--base-url discovery mode and --url direct mode)
// ---------------------------------------------------------------------------

test("happy path (--base-url mode): /listings -> 402 -> signed 200 -> RPC SUCCESS -> SHA-256 verified", async () => {
  let signCalls = 0;
  let rpcPolls = 0;

  const fetchImpl = async (url, init = {}) => {
    assert.ok(init.signal instanceof AbortSignal, "fetch must pass AbortSignal");
    if (url === "http://seller.local/listings") {
      return jsonResponse(200, {
        listings: [
          {
            id: "prompt-soroban-audit-checklist",
            title: "Checklist",
            description: "Desc",
            price: "$0.01",
            contentSha256: SAMPLE_SHA256,
          },
        ],
      });
    }
    if (url === "http://seller.local/buy") {
      if (!init.headers?.["payment-signature"]) {
        return jsonResponse(402, { error: "payment required" }, { "payment-required": b64Json(makeChallenge()) });
      }
      return jsonResponse(
        200,
        {
          listingId: "prompt-soroban-audit-checklist",
          title: "Checklist",
          content: SAMPLE_CONTENT,
          contentSha256: SAMPLE_SHA256,
        },
        { "payment-response": b64Json({ success: true, transaction: SYNTHETIC_TX, network: STELLAR_TESTNET_CAIP2 }) },
      );
    }
    if (url === "https://rpc.local") {
      const rpcReq = JSON.parse(init.body);
      if (rpcReq.method === "getLatestLedger") {
        return jsonResponse(200, { jsonrpc: "2.0", id: rpcReq.id, result: { sequence: SAMPLE_MIN_LEDGER } });
      }
      rpcPolls += 1;
      const result =
        rpcPolls === 1
          ? { status: "NOT_FOUND" }
          : {
              status: "SUCCESS",
              ledger: SAMPLE_MIN_LEDGER + 1,
              resultMetaXdr: makeTransferMetaXdr({ version: 3 }),
            };
      return jsonResponse(200, { jsonrpc: "2.0", id: rpcPolls, result });
    }
    throw new Error(`Unexpected URL: ${url}`);
  };

  const result = await runBuyerAgent({
    baseUrl: "http://seller.local",
    rpcUrl: "https://rpc.local",
    maxUsd: "0.05",
    fetchImpl,
    env: { STELLAR_PRIVATE_KEY: SYNTHETIC_SECRET },
    signPayment: async () => {
      signCalls += 1;
      return "SIGNED_PAYLOAD_BASE64";
    },
    sleepImpl: async () => {},
  });

  assert.equal(signCalls, 1);
  assert.equal(rpcPolls, 2);
  assert.deepEqual(result, {
    ok: true,
    url: "http://seller.local/buy",
    listingId: "prompt-soroban-audit-checklist",
    transaction: SYNTHETIC_TX,
    network: STELLAR_TESTNET_CAIP2,
    amount: "100000",
    contentVerified: true,
    contentSha256: SAMPLE_SHA256,
  });
});

test("happy path (--url direct mode): skips /listings, pays, verifies RPC SUCCESS", async () => {
  let signCalls = 0;
  let listingsCalled = false;

  const fetchImpl = async (url, init = {}) => {
    if (url.endsWith("/listings")) {
      listingsCalled = true;
      throw new Error("should not call /listings in --url mode");
    }
    if (url === "http://wasit.local/paid") {
      if (!init.headers?.["payment-signature"]) {
        return jsonResponse(402, {}, { "payment-required": b64Json(makeChallenge()) });
      }
      return jsonResponse(
        200,
        { ok: true },
        { "payment-response": b64Json({ success: true, transaction: SYNTHETIC_TX, network: STELLAR_TESTNET_CAIP2 }) },
      );
    }
    if (url === "https://rpc.local") {
      const rpcReq = JSON.parse(init.body);
      if (rpcReq.method === "getLatestLedger") {
        return jsonResponse(200, { jsonrpc: "2.0", id: rpcReq.id, result: { sequence: SAMPLE_MIN_LEDGER } });
      }
      return jsonResponse(200, {
        jsonrpc: "2.0",
        id: 1,
        result: {
          status: "SUCCESS",
          ledger: SAMPLE_MIN_LEDGER,
          resultMetaXdr: makeTransferMetaXdr({ version: 4 }),
        },
      });
    }
    throw new Error(`Unexpected URL: ${url}`);
  };

  const result = await runBuyerAgent({
    url: "http://wasit.local/paid",
    rpcUrl: "https://rpc.local",
    fetchImpl,
    env: { STELLAR_PRIVATE_KEY: SYNTHETIC_SECRET },
    signPayment: async () => {
      signCalls += 1;
      return "SIGNED_PAYLOAD_BASE64";
    },
    sleepImpl: async () => {},
  });

  assert.equal(listingsCalled, false);
  assert.equal(signCalls, 1);
  assert.deepEqual(result, {
    ok: true,
    url: "http://wasit.local/paid",
    listingId: null,
    transaction: SYNTHETIC_TX,
    network: STELLAR_TESTNET_CAIP2,
    amount: "100000",
    contentVerified: false,
    contentSha256: null,
  });
});

// ---------------------------------------------------------------------------
// 3. 14+ Pre-sign guard cases (signPayment=0 AND env.STELLAR_PRIVATE_KEY never read)
// ---------------------------------------------------------------------------

const preSignGuardCases = [
  {
    name: "empty /listings []",
    config: { baseUrl: "http://seller.local" },
    fetchImpl: async () => jsonResponse(200, { listings: [] }),
    match: /empty catalog/i,
  },
  {
    name: "unknown --listing ID",
    config: { baseUrl: "http://seller.local", listing: "does-not-exist" },
    fetchImpl: async () =>
      jsonResponse(200, {
        listings: [{ id: "prompt-soroban-audit-checklist", contentSha256: SAMPLE_SHA256 }],
      }),
    match: /not found/i,
  },
  {
    name: "unexpected non-402 probe status",
    config: { url: "http://seller.local/buy" },
    fetchImpl: async () => jsonResponse(200, { ok: true }),
    match: /Expected HTTP 402/i,
  },
  {
    name: "missing PAYMENT-REQUIRED header (v1-challenge)",
    config: { url: "http://seller.local/buy" },
    fetchImpl: async () => jsonResponse(402, { x402Version: 1 }),
    match: /missing PAYMENT-REQUIRED/i,
  },
  {
    name: "malformed PAYMENT-REQUIRED header (not base64 JSON)",
    config: { url: "http://seller.local/buy" },
    fetchImpl: async () => jsonResponse(402, {}, { "payment-required": "!!!not-base64!!!" }),
    match: /not valid base64/i,
  },
  {
    name: "wrong x402Version (1)",
    config: { url: "http://seller.local/buy" },
    fetchImpl: async () => jsonResponse(402, {}, { "payment-required": b64Json(makeChallenge({ x402Version: 1 })) }),
    match: /x402Version/i,
  },
  {
    name: "empty accepts array",
    config: { url: "http://seller.local/buy" },
    fetchImpl: async () => jsonResponse(402, {}, { "payment-required": b64Json(makeChallenge({ accepts: [] })) }),
    match: /accepts must be a non-empty array/i,
  },
  {
    name: "wrong scheme (upto)",
    config: { url: "http://seller.local/buy" },
    fetchImpl: async () =>
      jsonResponse(402, {}, { "payment-required": b64Json(makeChallenge({}, { scheme: "upto" })) }),
    match: /Unsupported payment scheme/i,
  },
  {
    name: "wrong network (stellar:pubnet)",
    config: { url: "http://seller.local/buy" },
    fetchImpl: async () =>
      jsonResponse(402, {}, { "payment-required": b64Json(makeChallenge({}, { network: STELLAR_PUBNET_CAIP2 })) }),
    match: /non-testnet network/i,
  },
  {
    name: "wrong network (eip155:84532)",
    config: { url: "http://seller.local/buy" },
    fetchImpl: async () =>
      jsonResponse(402, {}, { "payment-required": b64Json(makeChallenge({}, { network: "eip155:84532" })) }),
    match: /non-testnet network/i,
  },
  {
    name: "wrong asset (non-testnet USDC)",
    config: { url: "http://seller.local/buy" },
    fetchImpl: async () =>
      jsonResponse(402, {}, { "payment-required": b64Json(makeChallenge({}, { asset: USDC_PUBNET_ADDRESS })) }),
    match: /unexpected asset/i,
  },
  {
    name: "invalid payTo address",
    config: { url: "http://seller.local/buy" },
    fetchImpl: async () =>
      jsonResponse(402, {}, { "payment-required": b64Json(makeChallenge({}, { payTo: "INVALID_PAY_TO" })) }),
    match: /payTo/i,
  },
  {
    name: "overpriced amount above --max-usd cap",
    config: { url: "http://seller.local/buy", maxUsd: "0.05" },
    fetchImpl: async () =>
      jsonResponse(402, {}, { "payment-required": b64Json(makeChallenge({}, { amount: "500001" })) }),
    match: /exceeds max-usd cap/i,
  },
  {
    name: "invalid/zero amount",
    config: { url: "http://seller.local/buy" },
    fetchImpl: async () => jsonResponse(402, {}, { "payment-required": b64Json(makeChallenge({}, { amount: "0" })) }),
    match: /greater than zero/i,
  },
  {
    name: "invalid/excessive maxTimeoutSeconds",
    config: { url: "http://seller.local/buy" },
    fetchImpl: async () =>
      jsonResponse(402, {}, { "payment-required": b64Json(makeChallenge({}, { maxTimeoutSeconds: 301 })) }),
    match: /maxTimeoutSeconds/i,
  },
];

for (const tc of preSignGuardCases) {
  test(`pre-sign guard rejects ${tc.name} before reading key or signing`, async () => {
    let signCalls = 0;
    await assert.rejects(
      () =>
        runBuyerAgent({
          ...tc.config,
          fetchImpl: tc.fetchImpl,
          env: makePoisonedEnv(),
          signPayment: async () => {
            signCalls += 1;
            return "SHOULD_NEVER_SIGN";
          },
          sleepImpl: async () => {},
        }),
      (err) => {
        assert.doesNotMatch(err.message, /MUST NOT BE READ/);
        assert.match(err.message, tc.match);
        return true;
      },
    );
    assert.equal(signCalls, 0);
  });
}

test("validateChallenge rejects valid base64 that decodes to non-JSON", () => {
  const notJsonB64 = Buffer.from("{not json", "utf8").toString("base64");
  assert.throws(() => validateChallenge(notJsonB64), /not valid JSON/i);
});

// ---------------------------------------------------------------------------
// 4. Post-sign & settlement failure cases
// ---------------------------------------------------------------------------

test("no-settle: HTTP 200 without PAYMENT-RESPONSE header is rejected", async () => {
  const fetchImpl = async (url, init = {}) => {
    if (url === "https://rpc.local") {
      return jsonResponse(200, { jsonrpc: "2.0", id: 1, result: { sequence: SAMPLE_MIN_LEDGER } });
    }
    if (!init.headers?.["payment-signature"]) {
      return jsonResponse(402, {}, { "payment-required": b64Json(makeChallenge()) });
    }
    return jsonResponse(200, { ok: true });
  };

  await assert.rejects(
    () =>
      runBuyerAgent({
        url: "http://seller.local/buy",
        rpcUrl: "https://rpc.local",
        fetchImpl,
        env: { STELLAR_PRIVATE_KEY: SYNTHETIC_SECRET },
        signPayment: async () => "SIGNED_PAYLOAD",
        sleepImpl: async () => {},
      }),
    /answer has no PAYMENT-RESPONSE header \(payment was not settled\)/,
  );
});

test("malformed PAYMENT-RESPONSE or non-64-hex transaction is rejected", async () => {
  await assert.rejects(
    () =>
      verifySettlement(
        "!!!bad-base64!!!",
        defaultSettlementOpts({
          fetchImpl: async () => {
            throw new Error("no rpc");
          },
        }),
      ),
    /answer has no PAYMENT-RESPONSE header \(payment was not settled\)/,
  );

  await assert.rejects(
    () =>
      verifySettlement(
        b64Json({ success: true, transaction: "short-hash" }),
        defaultSettlementOpts({
          fetchImpl: async () => {
            throw new Error("no rpc");
          },
        }),
      ),
    /64-char lowercase hex hash/i,
  );
});

test("wrong-settlement: Soroban RPC NOT_FOUND and FAILED both reject", async () => {
  const header = b64Json({ success: true, transaction: SYNTHETIC_TX, network: STELLAR_TESTNET_CAIP2 });

  let notFoundPolls = 0;
  await assert.rejects(
    () =>
      verifySettlement(
        header,
        defaultSettlementOpts({
          maxPolls: 3,
          pollIntervalMs: 1,
          fetchImpl: async () => {
            notFoundPolls += 1;
            return jsonResponse(200, { jsonrpc: "2.0", id: notFoundPolls, result: { status: "NOT_FOUND" } });
          },
        }),
      ),
    /NOT_FOUND/,
  );
  assert.equal(notFoundPolls, 3);

  let failedPolls = 0;
  await assert.rejects(
    () =>
      verifySettlement(
        header,
        defaultSettlementOpts({
          maxPolls: 3,
          pollIntervalMs: 1,
          fetchImpl: async () => {
            failedPolls += 1;
            return jsonResponse(200, { jsonrpc: "2.0", id: failedPolls, result: { status: "FAILED" } });
          },
        }),
      ),
    /FAILED/,
  );
  assert.equal(failedPolls, 1);
});

test("post-settlement body tamper: valid RPC SUCCESS but mismatched content SHA-256 rejects", async () => {
  const fetchImpl = async (url, init = {}) => {
    if (url === "http://seller.local/listings") {
      return jsonResponse(200, {
        listings: [{ id: "prompt-soroban-audit-checklist", contentSha256: SAMPLE_SHA256 }],
      });
    }
    if (url === "http://seller.local/buy") {
      if (!init.headers?.["payment-signature"]) {
        return jsonResponse(402, {}, { "payment-required": b64Json(makeChallenge()) });
      }
      return jsonResponse(
        200,
        {
          listingId: "prompt-soroban-audit-checklist",
          content: "TAMPERED CONTENT",
          contentSha256: SAMPLE_SHA256,
        },
        { "payment-response": b64Json({ success: true, transaction: SYNTHETIC_TX, network: STELLAR_TESTNET_CAIP2 }) },
      );
    }
    if (url === "https://rpc.local") {
      const rpcReq = JSON.parse(init.body);
      if (rpcReq.method === "getLatestLedger") {
        return jsonResponse(200, { jsonrpc: "2.0", id: rpcReq.id, result: { sequence: SAMPLE_MIN_LEDGER } });
      }
      return jsonResponse(200, {
        jsonrpc: "2.0",
        id: 1,
        result: {
          status: "SUCCESS",
          ledger: SAMPLE_MIN_LEDGER + 2,
          resultMetaXdr: makeTransferMetaXdr({ version: 3 }),
        },
      });
    }
    throw new Error(`Unexpected URL: ${url}`);
  };

  await assert.rejects(
    () =>
      runBuyerAgent({
        baseUrl: "http://seller.local",
        rpcUrl: "https://rpc.local",
        fetchImpl,
        env: { STELLAR_PRIVATE_KEY: SYNTHETIC_SECRET },
        signPayment: async () => "SIGNED_PAYLOAD",
        sleepImpl: async () => {},
      }),
    /SHA-256 does not match expectedSha256/i,
  );
});

// ---------------------------------------------------------------------------
// 4b. Adversarial settlement replay & XDR transfer event verification
// ---------------------------------------------------------------------------

test("adversarial replay: rejects historical SUCCESS tx whose ledger < minLedger", async () => {
  const header = b64Json({ success: true, transaction: SYNTHETIC_TX, network: STELLAR_TESTNET_CAIP2 });
  await assert.rejects(
    () =>
      verifySettlement(
        header,
        defaultSettlementOpts({
          minLedger: SAMPLE_MIN_LEDGER,
          fetchImpl: async () =>
            jsonResponse(200, {
              jsonrpc: "2.0",
              id: 1,
              result: {
                status: "SUCCESS",
                ledger: SAMPLE_MIN_LEDGER - 1,
                resultMetaXdr: makeTransferMetaXdr({ version: 3 }),
              },
            }),
        }),
      ),
    /predates payment attempt/i,
  );
});

test("adversarial replay: rejects SUCCESS tx with mismatched transfer amount (wasit serve --settlement-tx attack)", async () => {
  const header = b64Json({ success: true, transaction: SYNTHETIC_TX, network: STELLAR_TESTNET_CAIP2 });
  await assert.rejects(
    () =>
      verifySettlement(
        header,
        defaultSettlementOpts({
          expectedAmount: 10000n,
          fetchImpl: async () =>
            jsonResponse(200, {
              jsonrpc: "2.0",
              id: 1,
              result: {
                status: "SUCCESS",
                ledger: SAMPLE_MIN_LEDGER + 1,
                resultMetaXdr: makeTransferMetaXdr({ version: 4, amount: 100000n }),
              },
            }),
        }),
      ),
    /does not contain a matching transfer event/i,
  );
});

test("adversarial replay: rejects SUCCESS tx with mismatched payTo, payer, or asset contract ID", async () => {
  const header = b64Json({ success: true, transaction: SYNTHETIC_TX, network: STELLAR_TESTNET_CAIP2 });
  const otherAccount = Keypair.random().publicKey();

  const mismatches = [
    ["mismatched payTo", makeTransferMetaXdr({ version: 3, to: otherAccount })],
    ["mismatched payer", makeTransferMetaXdr({ version: 4, from: otherAccount })],
    ["mismatched asset", makeTransferMetaXdr({ version: 3, asset: USDC_PUBNET_ADDRESS })],
  ];

  for (const [label, resultMetaXdr] of mismatches) {
    await assert.rejects(
      () =>
        verifySettlement(
          header,
          defaultSettlementOpts({
            fetchImpl: async () =>
              jsonResponse(200, {
                jsonrpc: "2.0",
                id: 1,
                result: { status: "SUCCESS", ledger: SAMPLE_MIN_LEDGER + 1, resultMetaXdr },
              }),
          }),
        ),
      /does not contain a matching transfer event/i,
      label,
    );
  }
});

test("adversarial replay: rejects SUCCESS tx missing resultMetaXdr or lacking matching transfer event", async () => {
  const header = b64Json({ success: true, transaction: SYNTHETIC_TX, network: STELLAR_TESTNET_CAIP2 });

  // Missing resultMetaXdr
  await assert.rejects(
    () =>
      verifySettlement(
        header,
        defaultSettlementOpts({
          fetchImpl: async () =>
            jsonResponse(200, {
              jsonrpc: "2.0",
              id: 1,
              result: { status: "SUCCESS", ledger: SAMPLE_MIN_LEDGER + 1 },
            }),
        }),
      ),
    /missing resultMetaXdr/i,
  );

  // Empty events array
  await assert.rejects(
    () =>
      verifySettlement(
        header,
        defaultSettlementOpts({
          fetchImpl: async () =>
            jsonResponse(200, {
              jsonrpc: "2.0",
              id: 1,
              result: {
                status: "SUCCESS",
                ledger: SAMPLE_MIN_LEDGER + 1,
                resultMetaXdr: makeTransferMetaXdr({ version: 4, includeEvent: false }),
              },
            }),
        }),
      ),
    /does not contain a matching transfer event/i,
  );

  // Non-transfer event symbol
  await assert.rejects(
    () =>
      verifySettlement(
        header,
        defaultSettlementOpts({
          fetchImpl: async () =>
            jsonResponse(200, {
              jsonrpc: "2.0",
              id: 1,
              result: {
                status: "SUCCESS",
                ledger: SAMPLE_MIN_LEDGER + 1,
                resultMetaXdr: makeTransferMetaXdr({ version: 3, symbol: "mint" }),
              },
            }),
        }),
      ),
    /does not contain a matching transfer event/i,
  );
});

// ---------------------------------------------------------------------------
// 5. Network & RPC timeout cases
// ---------------------------------------------------------------------------

test("network and RPC timeouts abort cleanly without hanging", async () => {
  const makeTimeoutError = () => new DOMException("The operation was aborted due to timeout", "TimeoutError");

  // Timeout on /listings
  await assert.rejects(
    () =>
      runBuyerAgent({
        baseUrl: "http://seller.local",
        timeoutMs: 50,
        env: makePoisonedEnv(),
        fetchImpl: async (_url, init) => {
          assert.ok(init.signal instanceof AbortSignal);
          throw makeTimeoutError();
        },
      }),
    /timeout/i,
  );

  // Timeout on /buy
  await assert.rejects(
    () =>
      runBuyerAgent({
        url: "http://seller.local/buy",
        timeoutMs: 50,
        env: makePoisonedEnv(),
        fetchImpl: async (_url, init) => {
          assert.ok(init.signal instanceof AbortSignal);
          throw makeTimeoutError();
        },
      }),
    /timeout/i,
  );

  // Timeout on Soroban RPC getTransaction
  const header = b64Json({ success: true, transaction: SYNTHETIC_TX, network: STELLAR_TESTNET_CAIP2 });
  await assert.rejects(
    () =>
      verifySettlement(
        header,
        defaultSettlementOpts({
          timeoutMs: 50,
          fetchImpl: async (_url, init) => {
            assert.ok(init.signal instanceof AbortSignal);
            throw makeTimeoutError();
          },
        }),
      ),
    /timeout/i,
  );
});

// ---------------------------------------------------------------------------
// 6. Secret redaction
// ---------------------------------------------------------------------------

test("redactSecrets strips Stellar secret keys from error messages", () => {
  const raw = `sign failed using ${SYNTHETIC_SECRET} on stellar:testnet`;
  const redacted = redactSecrets(raw);
  assert.equal(redacted.includes(SYNTHETIC_SECRET), false);
  assert.equal(redacted, "sign failed using [REDACTED_STELLAR_SECRET] on stellar:testnet");
});
