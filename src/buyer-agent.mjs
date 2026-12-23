#!/usr/bin/env node
// Guarded Stellar testnet x402 v2 buyer agent CLI.
// Validates pricing, network, asset, payTo, and timeout before reading STELLAR_PRIVATE_KEY,
// then verifies PAYMENT-RESPONSE, on-chain Soroban settlement, and delivered SHA-256 content hash.
import { createHash } from "node:crypto";
import { pathToFileURL } from "node:url";
import { encodePaymentSignatureHeader } from "@x402/core/http";
import {
  DEFAULT_TESTNET_RPC_URL,
  STELLAR_TESTNET_CAIP2,
  USDC_TESTNET_ADDRESS,
  createEd25519Signer,
} from "@x402/stellar";
import { ExactStellarScheme } from "@x402/stellar/exact/client";

const DEFAULT_BASE_URL = "http://127.0.0.1:4413";
const DEFAULT_MAX_USD = "0.05";
const DEFAULT_TIMEOUT_MS = 15_000;
const DEFAULT_POLL_ATTEMPTS = 10;
const DEFAULT_POLL_INTERVAL_MS = 1_000;

const STELLAR_PUBLIC_KEY_RE = /^G[A-Z2-7]{55}$/;
const STELLAR_SECRET_KEY_RE = /^S[A-Z2-7]{55}$/;
const STELLAR_SECRET_GLOBAL_RE = /\bS[A-Z2-7]{55}\b/g;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

const USAGE = [
  "Usage: node src/buyer-agent.mjs [options]",
  "",
  "Options:",
  `  --base-url <url>     Seller base URL for /listings + /buy mode (default: ${DEFAULT_BASE_URL})`,
  "  --url <url>          Direct paid endpoint URL (skips /listings discovery)",
  "  --listing <id>       Catalog listing ID (default: first listing from /listings)",
  `  --max-usd <decimal>  Maximum price cap in USD, up to 7 decimals (default: ${DEFAULT_MAX_USD})`,
  `  --rpc-url <url>      Soroban testnet RPC URL (default: ${DEFAULT_TESTNET_RPC_URL})`,
  `  --timeout-ms <ms>    Per-request timeout in milliseconds (default: ${DEFAULT_TIMEOUT_MS})`,
  "  -h, --help           Show this help message and exit",
].join("\n");

function computeSha256(text) {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function validateHttpUrl(value, flagName) {
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error(`${flagName} must be a valid URL`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`${flagName} must use http or https`);
  }
  return parsed.toString().replace(/\/+$/, "");
}

/**
 * Redact any Stellar secret key pattern (S + 55 base32 chars) from text.
 * @param {unknown} input
 * @returns {string}
 */
export function redactSecrets(input) {
  return String(input ?? "").replace(STELLAR_SECRET_GLOBAL_RE, "[REDACTED_STELLAR_SECRET]");
}

/**
 * Convert a positive USD decimal string (max 7 decimal places) into Stellar 7-decimal BigInt base units.
 * Never uses IEEE-754 floating point arithmetic.
 * @param {string} usdString
 * @returns {bigint}
 */
export function usdToBaseUnits(usdString) {
  if (typeof usdString !== "string") {
    throw new Error("USD amount must be a decimal string");
  }
  const trimmed = usdString.trim();
  const match = /^(\d+)(?:\.(\d+))?$/.exec(trimmed);
  if (!match) {
    throw new Error(`Invalid USD amount "${usdString}": expected positive decimal with up to 7 decimal places`);
  }
  const [, wholePart, fracPart = ""] = match;
  if (fracPart.length > 7) {
    throw new Error(`Invalid USD amount "${usdString}": at most 7 decimal places are supported`);
  }
  const units = BigInt(wholePart) * 10_000_000n + BigInt(fracPart.padEnd(7, "0"));
  if (units <= 0n) {
    throw new Error(`Invalid USD amount "${usdString}": must be greater than zero`);
  }
  return units;
}

/**
 * Parse CLI arguments for the buyer agent.
 * @param {string[]} argv
 */
export function parseArgs(argv) {
  const options = {
    baseUrl: DEFAULT_BASE_URL,
    url: undefined,
    listing: undefined,
    maxUsd: DEFAULT_MAX_USD,
    rpcUrl: DEFAULT_TESTNET_RPC_URL,
    timeoutMs: DEFAULT_TIMEOUT_MS,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const raw = argv[i];
    if (raw === "-h" || raw === "--help") {
      options.help = true;
      continue;
    }

    if (!raw.startsWith("--")) {
      throw new Error(`Unknown argument: ${raw}`);
    }

    let flag = raw;
    let value;
    const eqIdx = raw.indexOf("=");
    if (eqIdx !== -1) {
      flag = raw.slice(0, eqIdx);
      value = raw.slice(eqIdx + 1);
    } else {
      i += 1;
      if (i >= argv.length) {
        throw new Error(`Missing value for ${flag}`);
      }
      value = argv[i];
    }

    switch (flag) {
      case "--base-url":
        options.baseUrl = validateHttpUrl(value, "--base-url");
        break;
      case "--url":
        options.url = validateHttpUrl(value, "--url");
        break;
      case "--listing":
        if (typeof value !== "string" || value.trim().length === 0) {
          throw new Error("--listing must be a non-empty string");
        }
        options.listing = value.trim();
        break;
      case "--max-usd":
        usdToBaseUnits(value);
        options.maxUsd = value.trim();
        break;
      case "--rpc-url":
        options.rpcUrl = validateHttpUrl(value, "--rpc-url");
        break;
      case "--timeout-ms": {
        if (!/^\d+$/.test(value)) {
          throw new Error("--timeout-ms must be a positive integer");
        }
        const parsed = Number.parseInt(value, 10);
        if (!Number.isSafeInteger(parsed) || parsed <= 0) {
          throw new Error("--timeout-ms must be a positive integer");
        }
        options.timeoutMs = parsed;
        break;
      }
      default:
        throw new Error(`Unknown flag: ${flag}`);
    }
  }

  return options;
}

function decodeStrictBase64Json(headerValue, label) {
  if (typeof headerValue !== "string" || headerValue.trim().length === 0) {
    throw new Error(`${label} header is missing or empty`);
  }
  const trimmed = headerValue.trim();
  if (trimmed.length % 4 !== 0 || !BASE64_RE.test(trimmed)) {
    throw new Error(`${label} header is not valid base64`);
  }
  const decodedText = Buffer.from(trimmed, "base64").toString("utf8");
  let parsed;
  try {
    parsed = JSON.parse(decodedText);
  } catch {
    throw new Error(`${label} header is not valid JSON`);
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`${label} header must decode to a JSON object`);
  }
  return parsed;
}

/**
 * Strictly validate an HTTP 402 PAYMENT-REQUIRED header before signing anything.
 * @param {string} paymentRequiredHeader
 * @param {{ maxUsd?: string, maxAmountBaseUnits?: bigint }} [options]
 */
export function validateChallenge(paymentRequiredHeader, options = {}) {
  const cap = options.maxAmountBaseUnits ?? usdToBaseUnits(options.maxUsd ?? DEFAULT_MAX_USD);
  const required = decodeStrictBase64Json(paymentRequiredHeader, "PAYMENT-REQUIRED");

  if (required.x402Version !== 2) {
    throw new Error(`Unsupported x402Version: expected 2, got ${String(required.x402Version)}`);
  }

  if (!Array.isArray(required.accepts) || required.accepts.length === 0) {
    throw new Error("PAYMENT-REQUIRED accepts must be a non-empty array");
  }

  const offer = required.accepts[0];
  if (offer === null || typeof offer !== "object" || Array.isArray(offer)) {
    throw new Error("PAYMENT-REQUIRED accepts[0] must be an object");
  }

  if (offer.scheme !== "exact") {
    throw new Error(`Unsupported payment scheme: expected "exact", got ${String(offer.scheme)}`);
  }

  if (offer.network !== STELLAR_TESTNET_CAIP2) {
    throw new Error(`Refusing non-testnet network: expected "${STELLAR_TESTNET_CAIP2}", got ${String(offer.network)}`);
  }

  if (offer.asset !== USDC_TESTNET_ADDRESS) {
    throw new Error(`Refusing unexpected asset: expected testnet USDC ${USDC_TESTNET_ADDRESS}, got ${String(offer.asset)}`);
  }

  if (typeof offer.payTo !== "string" || !STELLAR_PUBLIC_KEY_RE.test(offer.payTo)) {
    throw new Error("PAYMENT-REQUIRED payTo must be a valid Stellar G-account public key");
  }

  if (typeof offer.amount !== "string" || !/^\d+$/.test(offer.amount)) {
    throw new Error("PAYMENT-REQUIRED amount must be a positive integer string");
  }
  const amount = BigInt(offer.amount);
  if (amount <= 0n) {
    throw new Error("PAYMENT-REQUIRED amount must be greater than zero");
  }
  if (amount > cap) {
    throw new Error(`Payment amount ${amount.toString()} exceeds max-usd cap ${cap.toString()}`);
  }

  if (
    typeof offer.maxTimeoutSeconds !== "number" ||
    !Number.isInteger(offer.maxTimeoutSeconds) ||
    offer.maxTimeoutSeconds <= 0 ||
    offer.maxTimeoutSeconds > 300
  ) {
    throw new Error(
      `Invalid maxTimeoutSeconds: expected integer in (0, 300], got ${String(offer.maxTimeoutSeconds)}`,
    );
  }

  return { required, offer, amount };
}

async function defaultSignPayment({ privateKey, required, offer, rpcUrl }) {
  const signer = createEd25519Signer(privateKey, STELLAR_TESTNET_CAIP2);
  const scheme = new ExactStellarScheme(signer, { url: rpcUrl });
  const partial = await scheme.createPaymentPayload(2, offer);
  const paymentPayload = {
    x402Version: partial.x402Version,
    accepted: offer,
    ...(required.resource !== undefined ? { resource: required.resource } : {}),
    payload: partial.payload,
  };
  return encodePaymentSignatureHeader(paymentPayload);
}

function defaultSleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Decode PAYMENT-RESPONSE and poll Soroban RPC getTransaction until terminal status.
 * @param {string | null} paymentResponseHeader
 * @param {{ rpcUrl?: string, timeoutMs?: number, fetchImpl?: typeof fetch, sleepImpl?: (ms: number) => Promise<void>, maxPolls?: number, pollIntervalMs?: number }} [options]
 */
export async function verifySettlement(paymentResponseHeader, options = {}) {
  const {
    rpcUrl = DEFAULT_TESTNET_RPC_URL,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    fetchImpl = fetch,
    sleepImpl = defaultSleep,
    maxPolls = DEFAULT_POLL_ATTEMPTS,
    pollIntervalMs = DEFAULT_POLL_INTERVAL_MS,
  } = options;

  if (typeof paymentResponseHeader !== "string" || paymentResponseHeader.trim().length === 0) {
    throw new Error("answer has no PAYMENT-RESPONSE header (payment was not settled)");
  }

  let decoded;
  try {
    decoded = decodeStrictBase64Json(paymentResponseHeader, "PAYMENT-RESPONSE");
  } catch {
    throw new Error("answer has no PAYMENT-RESPONSE header (payment was not settled)");
  }

  if (decoded.success === false) {
    throw new Error("PAYMENT-RESPONSE reported settlement failure");
  }

  const transaction = decoded.transaction;
  if (typeof transaction !== "string" || !SHA256_HEX_RE.test(transaction)) {
    throw new Error("PAYMENT-RESPONSE transaction must be a 64-char lowercase hex hash");
  }

  for (let attempt = 1; attempt <= maxPolls; attempt += 1) {
    const rpcRes = await fetchImpl(rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: attempt,
        method: "getTransaction",
        params: { hash: transaction },
      }),
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (!rpcRes.ok) {
      throw new Error(`Soroban RPC getTransaction HTTP ${rpcRes.status}`);
    }

    const rpcBody = await rpcRes.json();
    if (rpcBody?.error) {
      throw new Error(`Soroban RPC error: ${rpcBody.error.message ?? JSON.stringify(rpcBody.error)}`);
    }

    const status = rpcBody?.result?.status;
    if (status === "SUCCESS") {
      return { transaction, status, paymentResponse: decoded, rpcResult: rpcBody.result };
    }
    if (status === "FAILED") {
      throw new Error(`On-chain transaction ${transaction} FAILED`);
    }
    if (status !== "NOT_FOUND") {
      throw new Error(`Unexpected Soroban RPC transaction status: ${String(status)}`);
    }

    if (attempt < maxPolls) {
      await sleepImpl(pollIntervalMs);
    }
  }

  throw new Error(`On-chain transaction ${transaction} stayed NOT_FOUND after ${maxPolls} polls`);
}

/**
 * Execute the full guarded x402 buyer flow.
 * @param {{
 *   baseUrl?: string,
 *   url?: string,
 *   listing?: string,
 *   maxUsd?: string,
 *   rpcUrl?: string,
 *   timeoutMs?: number,
 *   fetchImpl?: typeof fetch,
 *   env?: Record<string, string | undefined>,
 *   signPayment?: typeof defaultSignPayment,
 *   sleepImpl?: (ms: number) => Promise<void>,
 *   maxPolls?: number,
 *   pollIntervalMs?: number,
 * }} [config]
 */
export async function runBuyerAgent(config = {}) {
  const {
    baseUrl = DEFAULT_BASE_URL,
    url: directUrl,
    listing: requestedListingId,
    maxUsd = DEFAULT_MAX_USD,
    rpcUrl = DEFAULT_TESTNET_RPC_URL,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    fetchImpl = fetch,
    env = process.env,
    signPayment = defaultSignPayment,
    sleepImpl = defaultSleep,
    maxPolls = DEFAULT_POLL_ATTEMPTS,
    pollIntervalMs = DEFAULT_POLL_INTERVAL_MS,
  } = config;

  const maxAmountBaseUnits = usdToBaseUnits(maxUsd);

  let targetUrl;
  let listingId = requestedListingId ?? null;
  let expectedSha256 = null;
  let requestBody;

  if (directUrl) {
    targetUrl = validateHttpUrl(directUrl, "--url");
    requestBody = listingId ? { listingId } : {};
  } else {
    const normalizedBase = validateHttpUrl(baseUrl, "--base-url");
    const listingsRes = await fetchImpl(`${normalizedBase}/listings`, {
      method: "GET",
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!listingsRes.ok) {
      throw new Error(`GET /listings failed with HTTP ${listingsRes.status}`);
    }
    const listingsJson = await listingsRes.json();
    const listings = listingsJson?.listings;
    if (!Array.isArray(listings) || listings.length === 0) {
      throw new Error("GET /listings returned an empty catalog");
    }

    const chosen = requestedListingId
      ? listings.find((item) => item && item.id === requestedListingId)
      : listings[0];

    if (!chosen) {
      throw new Error(`Listing "${requestedListingId}" not found in GET /listings`);
    }
    if (typeof chosen.id !== "string" || chosen.id.length === 0) {
      throw new Error("Selected listing is missing a valid id");
    }
    if (typeof chosen.contentSha256 !== "string" || !SHA256_HEX_RE.test(chosen.contentSha256)) {
      throw new Error("Selected listing is missing a valid 64-char contentSha256");
    }

    listingId = chosen.id;
    expectedSha256 = chosen.contentSha256;
    targetUrl = `${normalizedBase}/buy`;
    requestBody = { listingId, expectedSha256 };
  }

  const serializedBody = JSON.stringify(requestBody);

  // Step 1: Unpaid request to obtain the 402 challenge.
  const unpaidRes = await fetchImpl(targetUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: serializedBody,
    signal: AbortSignal.timeout(timeoutMs),
  });

  if (unpaidRes.status !== 402) {
    throw new Error(`Expected HTTP 402 from unpaid POST ${targetUrl}, got ${unpaidRes.status}`);
  }

  const paymentRequiredHeader = unpaidRes.headers.get("payment-required");
  if (!paymentRequiredHeader) {
    throw new Error("HTTP 402 response is missing PAYMENT-REQUIRED header");
  }

  // Step 2: Strict pre-sign validation BEFORE reading STELLAR_PRIVATE_KEY.
  const { required, offer, amount } = validateChallenge(paymentRequiredHeader, { maxAmountBaseUnits });

  // Step 3: Read and validate STELLAR_PRIVATE_KEY only after all pre-sign guards pass.
  const privateKey = env.STELLAR_PRIVATE_KEY;
  if (typeof privateKey !== "string" || !STELLAR_SECRET_KEY_RE.test(privateKey)) {
    throw new Error("STELLAR_PRIVATE_KEY must be set to a valid Stellar secret key (S + 55 base32 chars)");
  }

  // Step 4: Sign payment and retry POST with PAYMENT-SIGNATURE header.
  const paymentSignatureHeader = await signPayment({
    privateKey,
    required,
    offer,
    rpcUrl,
  });

  const paidRes = await fetchImpl(targetUrl, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "payment-signature": paymentSignatureHeader,
    },
    body: serializedBody,
    signal: AbortSignal.timeout(timeoutMs),
  });

  if (paidRes.status !== 200) {
    throw new Error(`Paid POST ${targetUrl} failed with HTTP ${paidRes.status}`);
  }

  // Step 5: Verify PAYMENT-RESPONSE and on-chain Soroban settlement.
  const paymentResponseHeader = paidRes.headers.get("payment-response");
  const settlement = await verifySettlement(paymentResponseHeader, {
    rpcUrl,
    timeoutMs,
    fetchImpl,
    sleepImpl,
    maxPolls,
    pollIntervalMs,
  });

  // Step 6: Verify delivered content hash when expectedSha256 is known.
  const paidBody = await paidRes.json();
  let contentVerified = false;
  let contentSha256 = null;

  if (expectedSha256 !== null) {
    if (typeof paidBody?.content !== "string" || paidBody.content.length === 0) {
      throw new Error("Delivered response is missing non-empty content");
    }
    const actualSha256 = computeSha256(paidBody.content);
    if (actualSha256 !== expectedSha256) {
      throw new Error("Delivered content SHA-256 does not match expectedSha256");
    }
    contentVerified = true;
    contentSha256 = actualSha256;
  } else if (typeof paidBody?.content === "string" && paidBody.content.length > 0) {
    contentSha256 = computeSha256(paidBody.content);
  }

  return {
    ok: true,
    url: targetUrl,
    listingId,
    transaction: settlement.transaction,
    network: offer.network,
    amount: amount.toString(),
    contentVerified,
    contentSha256,
  };
}

async function main(argv) {
  try {
    const options = parseArgs(argv);
    if (options.help) {
      console.log(USAGE);
      process.exit(0);
    }
    const result = await runBuyerAgent(options);
    console.log(JSON.stringify(result, null, 2));
  } catch (error) {
    const message = redactSecrets(error instanceof Error ? error.message : String(error));
    console.error(`buyer-agent: ${message}`);
    process.exit(1);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await main(process.argv.slice(2));
}
