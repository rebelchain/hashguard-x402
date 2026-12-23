import test from "node:test";
import assert from "node:assert/strict";
import { computeSha256, getListingById, listPublicListings } from "../src/catalog.mjs";

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

test("catalog has exactly 3 listings with unique IDs and expected first entry", () => {
  const listings = listPublicListings();
  assert.equal(listings.length, 3);

  const ids = listings.map((item) => item.id);
  assert.equal(new Set(ids).size, 3);
  assert.equal(ids[0], "prompt-soroban-audit-checklist");

  for (const item of listings) {
    assert.equal(item.price, "$0.01");
    assert.ok(typeof item.title === "string" && item.title.length > 0);
    assert.ok(typeof item.description === "string" && item.description.length > 0);
  }
});

test("listPublicListings never leaks paid content", () => {
  const listings = listPublicListings();
  const expectedKeys = ["contentSha256", "description", "id", "price", "title"];

  for (const item of listings) {
    assert.equal(Object.hasOwn(item, "content"), false);
    assert.equal("content" in item, false);
    assert.equal(item.content, undefined);
    assert.deepEqual(Object.keys(item).sort(), expectedKeys);
  }
});

test("every contentSha256 matches computeSha256(entry.content) and is 64-char lowercase hex", () => {
  const listings = listPublicListings();

  for (const pub of listings) {
    assert.match(pub.contentSha256, SHA256_HEX_RE);

    const full = getListingById(pub.id);
    assert.ok(full, `expected full listing for ${pub.id}`);
    assert.ok(typeof full.content === "string" && full.content.length > 0);

    const computed = computeSha256(full.content);
    assert.match(computed, SHA256_HEX_RE);
    assert.equal(full.contentSha256, computed);
    assert.equal(pub.contentSha256, computed);
  }
});

test("public listings and full entries are deeply frozen and reject mutations in strict mode", () => {
  const listings = listPublicListings();
  assert.equal(Object.isFrozen(listings), true);

  assert.throws(() => {
    listings.push({ id: "injected" });
  }, TypeError);

  for (const pub of listings) {
    assert.equal(Object.isFrozen(pub), true);
    assert.throws(() => {
      pub.price = "$0.00";
    }, TypeError);
    assert.throws(() => {
      pub.content = "leaked";
    }, TypeError);

    const full = getListingById(pub.id);
    assert.equal(Object.isFrozen(full), true);
    assert.throws(() => {
      full.content = "tampered";
    }, TypeError);
    assert.throws(() => {
      full.contentSha256 = computeSha256("tampered");
    }, TypeError);
  }
});

test("getListingById returns undefined for unknown IDs and non-string inputs", () => {
  const invalidInputs = [
    "unknown-listing-id",
    "toString",
    "__proto__",
    "constructor",
    "",
    null,
    undefined,
    123,
    {},
    [],
    true,
  ];

  for (const input of invalidInputs) {
    assert.equal(getListingById(input), undefined);
  }
});
