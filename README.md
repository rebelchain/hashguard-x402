# HashGuard x402

Atomic buyer-protected digital goods delivery on Stellar x402 v2 (Seller API + guarded testnet buyer agent CLI), 100% deterministic with zero external LLM/API dependencies.

## Problem and core invariant

Paid API endpoints can charge a buyer even when delivered content is corrupted, mutated, or differs from what the buyer agreed to buy. HashGuard x402 binds every `POST /buy` purchase ($0.01 USDC, 60 s authorization lifetime) to a client-supplied `expectedSha256` digest from the public catalog.

Before returning `HTTP 200`, the seller computes `actualSha256` over the payload to be delivered and checks:

```text
actualSha256 === listing.contentSha256 && actualSha256 === expectedSha256
```

If either check fails (client hash mismatch or catalog corruption), the seller returns `HTTP 422`. Because `@x402/express` only settles 2xx responses, non-2xx responses produce zero settlement. On Stellar testnet, `X402-11` verified this invariant on-chain: the signed buyer authorization expired unused at ledger `6405905`, confirmed at ledger `6405906`.

## Architecture and request flow

- `GET /health`: liveness probe returning `{ ok: true, network }`.
- `GET /listings`: public catalog returning `id`, `title`, `description`, `price`, and `contentSha256`; never leaks `content`.
- `POST /buy`: mounts `paymentMiddlewareFromConfig` before `express.json({ limit: "16kb" })` so unpaid malformed or oversized requests still return `HTTP 402` with `verify: 0, settle: 0`. Valid paid requests that pass schema validation and double SHA-256 verification return `HTTP 200` and settle once. Validation errors (`400`), missing listings (`404`), oversized bodies (`413`), and hash or integrity mismatches (`422`) return non-2xx with zero settlement.
- `src/buyer-agent.mjs`: CLI buyer agent hard-locked to `stellar:testnet` (testnet USDC SAC). It enforces 15 pre-sign guards before reading `STELLAR_PRIVATE_KEY`, caps spend using exact BigInt 7-decimal arithmetic (`--max-usd`), bounds all HTTP and RPC calls with `AbortSignal.timeout`, redacts Stellar secret keys from errors, captures a Soroban `getLatestLedger` recency lower bound before signing, verifies `PAYMENT-RESPONSE` and on-chain `resultMetaXdr` SAC `transfer` events (`asset`, `from`, `to`, `amount`), and checks the delivered content SHA-256 client-side.

## Quickstart

Install dependencies with lifecycle scripts disabled and run the 76 offline unit, safety, and concurrency tests:

```sh
npm ci --ignore-scripts && npm test
```

Start the seller locally on Stellar testnet (`127.0.0.1:4413`):

```sh
npm start
```

Start the seller locally for Stellar mainnet read-only checks (`127.0.0.1:4414`, requires `OZ_API_KEY`):

```sh
X402_NETWORK=stellar:pubnet npm start
```

Run Wasit conformance checks:

```sh
# Testnet read-only (X402-01..X402-05)
npx -y @wasit-dev/cli@0.8.0 run --read-only --start

# Testnet payment checks (X402-01..X402-11, requires testnet-only STELLAR_PRIVATE_KEY)
npx -y @wasit-dev/cli@0.8.0 run --start

# Mainnet read-only (X402-01..X402-05, against running mainnet seller on 127.0.0.1:4414)
npx -y @wasit-dev/cli@0.8.0 run --read-only --env mainnet
```

Run the guarded testnet buyer agent against a local seller (requires testnet-only `STELLAR_PRIVATE_KEY`):

```sh
node src/buyer-agent.mjs --base-url http://127.0.0.1:4413
```

Run adversarial fault checks against `wasit serve` fault modes (`malformed-header`, `wrong-network`, `overprice`, `v1-challenge`, `no-settle`, and `wrong-settlement`):

```sh
# Terminal 1: start a fault-injecting mock seller (default port 4020)
npx -y @wasit-dev/cli@0.8.0 serve --mode wrong-settlement --pay-to GDYZKGB5LGWCDIG6LM5SNH6MFPLVBEIZYGTQ7RUJ23UT25IR3QPDDUSB --amount 10000 --settlement-tx <old_tx>

# Terminal 2: point buyer-agent at the mock endpoint (expected: exit 1)
node src/buyer-agent.mjs --url http://127.0.0.1:4020/buy
```

## Verification evidence

| Check | Result | Reference |
| --- | --- | --- |
| Offline test suite (`npm test`, including `test/safety.test.mjs`) | 76/76 PASS | Local and CI (`npm ci --ignore-scripts && npm test`) |
| PR #1 (Seller core + Wasit testnet read-only CI) | PASS | [PR #1](https://github.com/rebelchain/hashguard-x402/pull/1), [CI run 51406395788](https://github.com/rebelchain/hashguard-x402/actions/runs/51406395788) |
| Push `main` CI (Wasit testnet payment `X402-01`..`X402-11`) | PASS | [CI job 158840635560](https://github.com/rebelchain/hashguard-x402/actions/runs/51406910365/job/158840635560) |
| Push `main` CI (Wasit mainnet read-only `X402-01`..`X402-05`) | PASS | [CI job 158840634913](https://github.com/rebelchain/hashguard-x402/actions/runs/51406910365/job/158840634913) |
| Live testnet `X402-06` settlement tx | Settled ($0.01 USDC) | [121c8484...](https://stellar.expert/explorer/testnet/tx/121c8484c89f802dea5318ced0e2e6818296b3a1daa6c5f2f389dbbb69add992) |
| Live hardened buyer agent testnet tx | Settled ($0.01 USDC) | [ffee5db7...](https://stellar.expert/explorer/testnet/tx/ffee5db7e545d5cf89b6bbc1d9f9d48ccf749ba1b0394afe5ff707ee50c1050c) |
| Wasit Report Issue | Submitted | [wasit-labs/wasit#113](https://github.com/wasit-labs/wasit/issues/113) |
| UX Session Recording | Public (no login, zero keys) | [YouTube](https://youtu.be/Bc_HTJp_qyc) |

## Adversarial experimentation

In [PR #2](https://github.com/rebelchain/hashguard-x402/pull/2), testing the baseline buyer agent against `wasit serve --mode wrong-settlement --amount 10000 --settlement-tx <old_tx>` exposed a replay bypass: verifying only `getTransaction` `status === "SUCCESS"` accepted an unrelated historical transaction hash and exited `0`.

Hardening `verifySettlement` in `src/buyer-agent.mjs` closed this bypass with two on-chain checks:

1. Ledger recency check: fetch `getLatestLedger` before signing and require `tx.ledger >= minLedger`.
2. SAC `transfer` event decoding: decode `resultMetaXdr` via `@stellar/stellar-sdk` and require a contract `transfer` event matching the exact `asset`, `from` (payer public key), `to` (`payTo`), and `amount`.

With these checks in place, the exact same `wrong-settlement` replay attack exits `1`, while live Stellar testnet purchases continue to pass end-to-end.

## Known limitations

- Offline tests for `src/buyer-agent.mjs` inject mock `fetch`, signer, and `resultMetaXdr` fixtures; real Ed25519 signing and live Soroban `resultMetaXdr` decoding are verified live on Stellar testnet.
- Paid mainnet execution is gated behind manual `workflow_dispatch` (`mainnet-paid` in the `wasit-mainnet` GitHub environment) and explicit caps (`maxRunUsd` at most `$1` and Circle USDC pinned in `wasit.config.json`).
- `src/buyer-agent.mjs` is hard-locked to `stellar:testnet` and refuses `stellar:pubnet` payment challenges.

## License

MIT. See `LICENSE`.
