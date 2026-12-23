// The seller's routes, as an Express router: free routes (GET /health, GET /listings) and one paid route (POST /buy).
// Kept apart from server.mjs so tests can run against a stand-in facilitator without a network.
//
// Ordering on POST /buy is critical: paymentMiddlewareFromConfig runs before express.json({ limit: "16kb" }) so
// unpaid malformed or oversized requests still receive HTTP 402 without leaking validation errors.
// Any 4xx or 5xx response after verification prevents settlement in @x402/express.
import express from "express";
import { paymentMiddlewareFromConfig } from "@x402/express";
import { ExactStellarScheme } from "@x402/stellar/exact/server";
import { computeSha256, getListingById, listPublicListings } from "./catalog.mjs";

export const PRICE = "$0.01";
export const LIFETIME_SECONDS = 60;
export const ROUTE = "/buy";

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const defaultCatalog = Object.freeze({ listPublicListings, getListingById, computeSha256 });

export function createRoutes({ facilitatorClient, network, payTo, catalog = defaultCatalog }) {
  const router = express.Router();
  const hashContent = typeof catalog.computeSha256 === "function" ? catalog.computeSha256 : computeSha256;

  // Free: Wasit waits for this address before a run (service.ready in wasit.config.json).
  router.get("/health", (_req, res) => res.json({ ok: true, network }));

  // Free: public catalog metadata with SHA-256 commitments; never exposes paid content.
  router.get("/listings", (_req, res) => res.json({ listings: catalog.listPublicListings() }));

  // Payment gate MUST run before body parsing so unpaid malformed/oversized requests get HTTP 402.
  router.use(
    paymentMiddlewareFromConfig(
      {
        [`POST ${ROUTE}`]: {
          accepts: { scheme: "exact", price: PRICE, network, payTo, maxTimeoutSeconds: LIFETIME_SECONDS },
        },
      },
      facilitatorClient,
      [{ network, server: new ExactStellarScheme() }],
    ),
  );

  // Paid atomic delivery: validate input and verify double SHA-256 commitment before returning 200.
  router.post(ROUTE, express.json({ limit: "16kb" }), (req, res) => {
    if (req.body === null || typeof req.body !== "object" || Array.isArray(req.body)) {
      return res.status(400).json({ error: "invalid request body" });
    }

    const { listingId, expectedSha256 } = req.body;
    if (typeof listingId !== "string" || listingId.trim().length === 0) {
      return res.status(400).json({ error: "listingId is required" });
    }

    if (typeof expectedSha256 !== "string" || !SHA256_HEX_RE.test(expectedSha256)) {
      return res.status(400).json({ error: "expectedSha256 must be a 64-char lowercase hex digest" });
    }

    const listing = catalog.getListingById(listingId);
    if (!listing) {
      return res.status(404).json({ error: "listing not found" });
    }

    if (typeof listing.content !== "string" || listing.content.length === 0) {
      return res.status(422).json({ error: "catalog integrity check failed, not delivered" });
    }

    const actualSha256 = hashContent(listing.content);
    if (actualSha256 !== listing.contentSha256) {
      return res.status(422).json({ error: "catalog integrity check failed, not delivered" });
    }

    if (actualSha256 !== expectedSha256) {
      return res.status(422).json({ error: "content hash mismatch, not delivered" });
    }

    return res.status(200).json({
      listingId: listing.id,
      title: listing.title,
      content: listing.content,
      contentSha256: actualSha256,
    });
  });

  // Scoped JSON parse / payload-too-large error handler: non-2xx responses are never settled.
  router.use((error, _req, res, _next) => {
    const status = Number.isInteger(error?.status) && error.status >= 400 && error.status < 500 ? error.status : 500;
    const message =
      status === 413 ? "payload too large" : status === 500 ? "internal error" : "invalid json payload";
    res.status(status).json({ error: message });
  });

  return router;
}
