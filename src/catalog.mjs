import { createHash } from "node:crypto";

/**
 * Compute the lowercase hex SHA-256 digest of a UTF-8 string.
 * @param {string} text
 * @returns {string}
 */
export function computeSha256(text) {
  if (typeof text !== "string") {
    throw new TypeError("computeSha256 expects a string");
  }
  return createHash("sha256").update(text, "utf8").digest("hex");
}

const RAW_ENTRIES = [
  {
    id: "prompt-soroban-audit-checklist",
    title: "Soroban smart contract security audit checklist",
    description:
      "Structured pre-deployment review prompt covering Soroban auth, storage TTL, arithmetic bounds, and cross-contract reentrancy.",
    price: "$0.01",
    content: [
      "# Soroban smart contract security audit checklist",
      "",
      "Role: Review the provided Rust Soroban smart contract for exploitable defects before testnet or mainnet deployment.",
      "",
      "1. Authorization and access control",
      "- Verify every state-mutating entrypoint calls `require_auth()` or `require_auth_for_args(...)` on the exact caller address.",
      "- Check admin initialization cannot be front-run or re-invoked after deployment.",
      "- Confirm role transfers use a two-step propose/accept pattern or explicit signer checks.",
      "",
      "2. Storage class and TTL management",
      "- Classify keys across Instance, Persistent, and Temporary storage; confirm critical balances and config never live in Temporary storage.",
      "- Verify `extend_ttl` thresholds and extensions prevent premature archival of user positions.",
      "- Check unbounded maps or vectors in Instance storage that could exceed ledger entry size limits.",
      "",
      "3. Arithmetic, token accounting, and invariants",
      "- Require checked arithmetic (`checked_add`, `checked_sub`, `checked_mul`, `checked_div`) on all `i128`/`u128` amounts.",
      "- Validate non-negative inputs for `i128` token transfers and enforce rounding direction against the caller.",
      "- Verify balance-before/balance-after invariants when interacting with arbitrary SAC or custom token contracts.",
      "",
      "4. Cross-contract calls and state transitions",
      "- Enforce checks-effects-interactions before invoking external contracts.",
      "- Inspect panic paths, custom `#[contracterror]` codes, and event emissions for completeness.",
      "",
      "Output format: Return findings ordered by severity (Critical, High, Medium, Low, Info) with file path, line range, exploit scenario, and minimal diff.",
    ].join("\n"),
  },
  {
    id: "prompt-x402-threat-model",
    title: "x402 payment-gated API threat model prompt",
    description:
      "Deterministic review prompt for auditing HTTP 402 seller endpoints, facilitator verification, settlement timing, and replay defenses.",
    price: "$0.01",
    content: [
      "# x402 payment-gated API threat model prompt",
      "",
      "Role: Audit an HTTP 402 (x402) seller service on Stellar for payment bypass, premature settlement, and denial-of-wallet risks.",
      "",
      "1. Challenge integrity and pinning",
      "- Confirm 402 responses pin exact `network`, `asset`, `payTo`, `amount`, and `maxTimeoutSeconds` from trusted server configuration.",
      "- Ensure client headers or query parameters cannot override destination address, network, or pricing.",
      "",
      "2. Verify-before-work and settle-after-validation",
      "- Verify the payment payload is validated before executing expensive work.",
      "- Confirm invalid request bodies (400/413/422) are rejected before settlement so buyers are never charged for rejected requests.",
      "- Check that settlement happens at most once per valid paid response.",
      "",
      "3. Replay, idempotency, and facilitator trust",
      "- Confirm facilitator responses are bound to the expected network and exact scheme.",
      "- Check timeout bounds, error sanitization (never leak bearer keys or secrets in logs or HTTP errors), and strict JSON body size caps.",
      "",
      "4. Delivery verification",
      "- Verify paid digital goods commit to deterministic content hashes (e.g., SHA-256) so clients can verify payload integrity after settlement.",
      "",
      "Output format: Produce a threat matrix (Threat, Precondition, Impact, Existing Control, Residual Risk, Remediation).",
    ].join("\n"),
  },
  {
    id: "prompt-stellar-gas-profiler",
    title: "Stellar Soroban resource and fee profiling prompt",
    description:
      "Engineering prompt to analyze Soroban CPU instructions, memory footprint, ledger read/write bytes, and fee optimization opportunities.",
    price: "$0.01",
    content: [
      "# Stellar Soroban resource and fee profiling prompt",
      "",
      "Role: Profile a Soroban contract invocation budget and recommend concrete optimizations to lower inclusion and resource fees.",
      "",
      "1. Ledger footprint minimization",
      "- Audit every `storage().persistent()`, `storage().instance()`, and `storage().temporary()` read and write per transaction.",
      "- Flag redundant reads of the same key within a single invocation and recommend local caching.",
      "- Separate hot per-user keys from cold configuration to keep Instance storage compact.",
      "",
      "2. CPU instruction and memory budget",
      "- Identify expensive loops, repeated XDR serialization, or unnecessary `Vec`/`Map` cloning inside hot paths.",
      "- Check crypto primitives (hashing, signature verification) for avoidable allocations or repeated passes.",
      "",
      "3. Rent and TTL cost modeling",
      "- Inspect TTL bump frequency and extension windows to avoid paying rent bumps on every transaction when threshold checks suffice.",
      "- Estimate byte-level write amplification for struct layouts and suggest tighter representations.",
      "",
      "4. Benchmarking plan",
      "- Specify `env.cost_estimate().budget()` assertions and before/after instruction and memory deltas to verify each optimization.",
      "",
      "Output format: Rank optimizations by expected CPU and ledger-byte savings, noting any safety or readability tradeoffs.",
    ].join("\n"),
  },
];

const CATALOG_ENTRIES = Object.freeze(
  RAW_ENTRIES.map((entry) =>
    Object.freeze({
      id: entry.id,
      title: entry.title,
      description: entry.description,
      price: entry.price,
      content: entry.content,
      contentSha256: computeSha256(entry.content),
    }),
  ),
);

const PUBLIC_LISTINGS = Object.freeze(
  CATALOG_ENTRIES.map(({ id, title, description, price, contentSha256 }) =>
    Object.freeze({
      id,
      title,
      description,
      price,
      contentSha256,
    }),
  ),
);

const CATALOG_BY_ID = new Map(CATALOG_ENTRIES.map((entry) => [entry.id, entry]));

/**
 * Return the frozen public catalog listings without paid content.
 * @returns {readonly Readonly<{id: string, title: string, description: string, price: string, contentSha256: string}>[]}
 */
export function listPublicListings() {
  return PUBLIC_LISTINGS;
}

/**
 * Return the frozen full catalog entry for a listing ID, or undefined for unknown/non-string inputs.
 * @param {unknown} id
 * @returns {Readonly<{id: string, title: string, description: string, price: string, content: string, contentSha256: string}> | undefined}
 */
export function getListingById(id) {
  if (typeof id !== "string" || id.length === 0) {
    return undefined;
  }
  return CATALOG_BY_ID.get(id);
}
