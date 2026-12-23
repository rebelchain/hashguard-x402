// Offline tests for GET /health, GET /listings, and POST /buy against a stand-in facilitator.
// Nothing leaves this machine and nothing is signed.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { Keypair } from "@stellar/stellar-sdk";
import { decodePaymentRequiredHeader, encodePaymentSignatureHeader } from "@x402/core/http";
import express from "express";
import { computeSha256, getListingById, listPublicListings } from "../src/catalog.mjs";
import { LIFETIME_SECONDS, ROUTE, createRoutes } from "../src/routes.mjs";

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const USDC = {
  "stellar:testnet": "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA",
  "stellar:pubnet": "CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75",
};

function standInFacilitator(network) {
  const calls = { verify: 0, settle: 0 };
  const payer = Keypair.random().publicKey();
  return {
    calls,
    async getSupported() {
      return {
        kinds: [{ x402Version: 2, scheme: "exact", network, extra: { areFeesSponsored: true } }],
        extensions: [],
        signers: {},
      };
    },
    async verify() {
      calls.verify += 1;
      return { isValid: true, payer };
    },
    async settle() {
      calls.settle += 1;
      return { success: true, transaction: "stand-in-transaction", network, payer };
    },
  };
}

async function withSeller(network, run, options = {}) {
  const payTo = Keypair.random().publicKey();
  const facilitator = standInFacilitator(network);
  const routeOpts = { facilitatorClient: facilitator, network, payTo };
  if (options.catalog) routeOpts.catalog = options.catalog;
  const app = express().use(createRoutes(routeOpts));
  const server = app.listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const url = `${baseUrl}${ROUTE}`;
  try {
    await run({ baseUrl, url, payTo, facilitator });
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function challenge(url, body = "{}", contentType = "application/json") {
  const headers = contentType ? { "content-type": contentType } : {};
  const response = await fetch(url, { method: "POST", headers, body });
  assert.equal(response.status, 402);
  return decodePaymentRequiredHeader(response.headers.get("payment-required"));
}

async function pay(url, required, body, contentType = "application/json") {
  const payload = {
    x402Version: 2,
    accepted: required.accepts[0],
    resource: required.resource,
    payload: { transaction: "AAAA" },
  };
  const headers = {
    "payment-signature": encodePaymentSignatureHeader(payload),
    ...(contentType ? { "content-type": contentType } : {}),
  };
  return fetch(url, { method: "POST", headers, body });
}

test("GET /health and GET /listings are free and never leak paid content", async () => {
  await withSeller("stellar:testnet", async ({ baseUrl, facilitator }) => {
    const healthRes = await fetch(`${baseUrl}/health`);
    assert.equal(healthRes.status, 200);
    assert.deepEqual(await healthRes.json(), { ok: true, network: "stellar:testnet" });

    const listingsRes = await fetch(`${baseUrl}/listings`);
    assert.equal(listingsRes.status, 200);
    const body = await listingsRes.json();
    assert.ok(Array.isArray(body.listings));
    assert.equal(body.listings.length, 3);
    for (const item of body.listings) {
      assert.equal(Object.hasOwn(item, "content"), false);
      assert.equal("content" in item, false);
      assert.match(item.contentSha256, SHA256_HEX_RE);
    }
    assert.deepEqual(facilitator.calls, { verify: 0, settle: 0 });
  });
});

const firstListing = listPublicListings()[0];
const unpaidCases = [
  ["valid body", JSON.stringify({ listingId: firstListing.id, expectedSha256: firstListing.contentSha256 })],
  ["malformed JSON", "{not json"],
  ["empty body", ""],
  [
    "oversized >16kb body",
    JSON.stringify({ listingId: firstListing.id, expectedSha256: firstListing.contentSha256, pad: "x".repeat(17 * 1024) }),
  ],
];

for (const network of ["stellar:testnet", "stellar:pubnet"]) {
  test(`${network}: unpaid POST /buy always returns 402 with valid v2 PAYMENT-REQUIRED header and zero facilitator calls`, async () => {
    await withSeller(network, async ({ url, payTo, facilitator }) => {
      for (const [label, body] of unpaidCases) {
        const required = await challenge(url, body);
        assert.equal(required.x402Version, 2, `${network} ${label}: x402Version`);
        assert.equal(required.accepts.length, 1, `${network} ${label}: accepts length`);
        const [offer] = required.accepts;
        assert.equal(offer.scheme, "exact", `${network} ${label}: scheme`);
        assert.equal(offer.network, network, `${network} ${label}: network`);
        assert.equal(offer.payTo, payTo, `${network} ${label}: payTo`);
        assert.equal(offer.asset, USDC[network], `${network} ${label}: asset`);
        assert.equal(offer.amount, "100000", `${network} ${label}: amount`);
        assert.equal(offer.maxTimeoutSeconds, LIFETIME_SECONDS, `${network} ${label}: maxTimeoutSeconds`);
      }
      assert.deepEqual(facilitator.calls, { verify: 0, settle: 0 });
    });
  });
}

test("paid POST /buy happy path returns verified content and settles once", async () => {
  await withSeller("stellar:testnet", async ({ url, facilitator }) => {
    const required = await challenge(url);
    const response = await pay(
      url,
      required,
      JSON.stringify({ listingId: firstListing.id, expectedSha256: firstListing.contentSha256 }),
    );
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.listingId, firstListing.id);
    assert.equal(body.title, firstListing.title);
    assert.ok(typeof body.content === "string" && body.content.length > 0);
    assert.equal(body.contentSha256, computeSha256(body.content));
    assert.equal(body.contentSha256, firstListing.contentSha256);
    assert.deepEqual(facilitator.calls, { verify: 1, settle: 1 });
  });
});

const refusalMatrix = [
  ["malformed JSON", "{not json", 400],
  [
    ">16kb oversized payload",
    JSON.stringify({ listingId: firstListing.id, expectedSha256: firstListing.contentSha256, pad: "x".repeat(17 * 1024) }),
    413,
  ],
  ["empty body", "", 400],
  ["JSON null", "null", 400],
  ["JSON array []", "[]", 400],
  ["missing listingId", JSON.stringify({ expectedSha256: firstListing.contentSha256 }), 400],
  ["non-string listingId", JSON.stringify({ listingId: 123, expectedSha256: firstListing.contentSha256 }), 400],
  ["empty listingId", JSON.stringify({ listingId: "   ", expectedSha256: firstListing.contentSha256 }), 400],
  ["missing expectedSha256", JSON.stringify({ listingId: firstListing.id }), 400],
  ["non-string expectedSha256", JSON.stringify({ listingId: firstListing.id, expectedSha256: 12345 }), 400],
  ["short/invalid expectedSha256", JSON.stringify({ listingId: firstListing.id, expectedSha256: "abc123" }), 400],
  ["uppercase 64-hex expectedSha256", JSON.stringify({ listingId: firstListing.id, expectedSha256: "A".repeat(64) }), 400],
  ["unknown listingId", JSON.stringify({ listingId: "unknown-listing", expectedSha256: "0".repeat(64) }), 404],
  [
    "mismatched 64-hex expectedSha256",
    JSON.stringify({ listingId: firstListing.id, expectedSha256: "0".repeat(64) }),
    422,
    "content hash mismatch, not delivered",
  ],
];

assert.equal(refusalMatrix.length, 14, "refusal matrix must cover all 14 cases");

for (const [label, body, expectedStatus, expectedError] of refusalMatrix) {
  test(`paid refusal (${label}): returns ${expectedStatus} with verify=1 and settle=0`, async () => {
    await withSeller("stellar:testnet", async ({ url, facilitator }) => {
      const required = await challenge(url);
      const response = await pay(url, required, body);
      assert.equal(response.status, expectedStatus);
      const json = await response.json();
      assert.ok(typeof json.error === "string" && json.error.length > 0);
      if (expectedError) {
        assert.equal(json.error, expectedError);
      }
      assert.deepEqual(facilitator.calls, { verify: 1, settle: 0 });
    });
  });
}

test("corruptCatalog injection returns 422 and never settles even when buyer sends stored digest", async () => {
  const fullEntry = getListingById(firstListing.id);
  const corruptCatalog = {
    listPublicListings,
    getListingById(id) {
      if (id !== fullEntry.id) return undefined;
      return Object.freeze({
        ...fullEntry,
        content: `${fullEntry.content}\nTAMPERED`,
      });
    },
  };

  await withSeller(
    "stellar:testnet",
    async ({ url, facilitator }) => {
      const required = await challenge(url);
      const response = await pay(
        url,
        required,
        JSON.stringify({ listingId: fullEntry.id, expectedSha256: fullEntry.contentSha256 }),
      );
      assert.equal(response.status, 422);
      assert.deepEqual(await response.json(), { error: "catalog integrity check failed, not delivered" });
      assert.deepEqual(facilitator.calls, { verify: 1, settle: 0 });
    },
    { catalog: corruptCatalog },
  );
});

test("wasit.config.json endpoint matches catalog commitment and valid mismatch reject case", () => {
  const config = JSON.parse(fs.readFileSync(new URL("../wasit.config.json", import.meta.url), "utf8"));
  const [endpoint] = config.endpoints;
  assert.equal(endpoint.method, "POST");
  assert.equal(endpoint.path, "/buy");

  const listing = getListingById(endpoint.body.listingId);
  assert.ok(listing, `listing ${endpoint.body.listingId} must exist in catalog`);
  assert.equal(endpoint.body.expectedSha256, listing.contentSha256);

  assert.equal(endpoint.reject.body.listingId, listing.id);
  assert.match(endpoint.reject.body.expectedSha256, SHA256_HEX_RE);
  assert.notEqual(endpoint.reject.body.expectedSha256, listing.contentSha256);
});

test("concurrent POST /buy requests settle only valid purchases and reject mismatches", async () => {
  const listings = listPublicListings();
  await withSeller("stellar:testnet", async ({ url, facilitator }) => {
    const required = await challenge(url);
    const plan = [
      ...listings.map((item) => ({ kind: "valid", item, expectedSha256: item.contentSha256 })),
      ...listings.map((item) => ({ kind: "mismatch", item, expectedSha256: "0".repeat(64) })),
    ];
    assert.ok(plan.length >= 6);

    const results = await Promise.all(
      plan.map(async (step) => {
        const res = await pay(
          url,
          required,
          JSON.stringify({ listingId: step.item.id, expectedSha256: step.expectedSha256 }),
        );
        return { step, status: res.status, body: await res.json() };
      }),
    );

    const validCount = plan.filter((p) => p.kind === "valid").length;
    for (const { step, status, body } of results) {
      if (step.kind === "valid") {
        assert.equal(status, 200);
        assert.equal(body.listingId, step.item.id);
        assert.equal(body.title, step.item.title);
        assert.equal(body.contentSha256, computeSha256(body.content));
        assert.equal(body.contentSha256, step.item.contentSha256);
      } else {
        assert.equal(status, 422);
        assert.equal(body.error, "content hash mismatch, not delivered");
      }
    }

    assert.deepEqual(facilitator.calls, { verify: plan.length, settle: validCount });
  });
});
