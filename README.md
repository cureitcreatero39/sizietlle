# Sizietlle — Verifiable Financial Interoperability Infrastructure on Solana

> **Sizietlle makes financial assumptions between protocols explicit, verifiable, and enforceable.**

**Sizietlle** allows one Solana protocol to verify the financial guarantees of another: how much a position pays out, under what conditions it can be redeemed, which authorities or oracles can alter the outcome, and whether it can be safely composed with positions from other programs.

> **Core Principle:** Sizietlle provides verifiable grounds to **accept** a financial claim, **refute** it with a concrete counterexample, or mark it **undetermined**—never approximating compatibility as a proof.

---

## The Problem: Hidden Incompatibility Across DeFi & Prediction Markets

Two financial tokens may appear compatible while carrying fundamentally different obligations:
- Suppose two prediction markets both ask *"Will SOL be above \$150?"*. A trader or router buys `YES` on the first and `NO` on the second expecting a guaranteed payout.
- However, the two programs use different price observation timestamps, different oracle authorities, or conflicting cancellation rules—causing **both positions to lose** in edge cases.
- Lending protocols, routers, and settlement engines cannot safely accept positions as collateral or compose them based on metadata alone.

**Sizietlle** binds financial payout claims directly to **executable SBF bytecode, program state, assumptions, and cryptographic proofs**.

---

## Why Solana?

Solana enables verifying a cryptographic proof and invoking multiple DeFi/prediction market programs **within a single atomic transaction**. A protocol can verify that a property holds—such as collateral coverage or payout conservation across `split`, `merge`, `redeem`, or swap routes—and immediately execute the dependent financial operation without off-chain trust.

*(Note: A proof establishes mathematical and behavioral guarantees under explicit assumptions; it does not create liquidity or bypass custody—actual token conversions still rely on real available operations such as `split`, `merge`, `redeem`, or counterparty liquidity.)*

---

## Architecture & What Was Built During the Hackathon

### 1. Off-Chain Deterministic Verifier (`checker/` — 3,700+ LOC Rust)
An independent Rust verification engine (`sizietlle-checker`) that requires no trust in a central server:
- **Four-Outcome Financial Semantics (`classify.rs`):** Distinguishes between `paid` (positive payout), `zero_payout` (successful redemption paying 0), `rejected` (e.g., `AlreadyClaimed` / `NotResolved`), and `unavailable` (temporarily underfunded vault)—situations that look identical in raw balance diffs but represent distinct financial rights.
- **Formal Property Evaluation (`evaluate.rs` & `property.rs`):** Evaluates payout invariants (`payout-floor`, `payout-exact`, `rejection`, `unavailable`) under explicit assumptions (`assumptionsHash`, `codeHash`, `propertyHash`). State-space coverage is verified *before* accepting the absence of a counterexample as a proof.
- **Honest Fail-Safe (`Never Guess`):** If coverage is incomplete, compute budgets truncate execution, or the VM backend is disabled in an air-gapped environment, the checker refuses to fabricate a pass and emits a signed `undetermined` verdict (exit code `2`).

### 2. Reproducible Proof Artifacts & Manifest Binding (`schema.rs`, `artifact.rs`, `verify.rs`)
Packages verification results so any third-party protocol or on-chain verifier can independently audit them:
- **Deterministic Serialization:** Emits Canonical JSON (sorted keys, zero whitespace) alongside a distinct deterministic **Borsh** encoding (`artifact.borsh` + `artifact.borsh.hash`).
- **Cryptographic Signatures (`ed25519.rs`):** Signs artifacts with detached `Ed25519` keys and binds them to `manifest-request.json` matching `artifact-schema.ts`.
- **Tamper Detection:** Any modification to bytecode hashes, assumptions, observations, or verdicts immediately fails SHA-256, `Ed25519`, and manifest binding verification.

### 3. SBF Bytecode Execution & Prediction Market Fixtures (`exec_vm.rs`, `fixtures/`)
- **LiteSVM Execution Backend (`--features litesvm-backend`):** Full VM simulation tracking signers, account constraints, CPI stack traces, compute units, and instruction errors, isolated as an optional feature for air-gapped reproducibility.
- **End-to-End Prediction Market Subject (`fixtures/prediction-market`):** A binary prediction market Solana program (`.so`) with real PDA vault CPI transfers, 4 property bundles, and **25 automated unit and cryptographic tests**.

---

## Quick Start

### 1. Run All 25 Unit & Cryptographic Tests
```bash
cd checker
cargo test --offline
```

### 2. Build the CLI
```bash
cargo build --offline
```

### 3. Generate an Auditor Keypair (`Ed25519`)
```bash
./target/debug/checker keygen --out ./checker.key --force
```

### 4. Verify a Compiled Prediction Market Program
```bash
./target/debug/checker run \
  --key ./checker.key \
  --property fixtures/prediction-market/bundles/payout-floor.json \
  --subject fixtures/prediction-market/target/deploy/prediction_market.so \
  --out ./out
```

Generated proof bundle in `./out`:
- `artifact.json` & `artifact.hash` (Canonical JSON + SHA-256)
- `artifact.sig` (Detached `Ed25519` signature)
- `artifact.borsh` & `artifact.borsh.hash` (Deterministic Borsh representation)
- `manifest-request.json` (Bound payload for on-chain manifest publication)
- `evidence.json`, `statement.json`, `assumptions.json`

### 5. Independent Verification & Tamper Detection
```bash
./target/debug/checker verify --artifact ./out --manifest ./out/manifest-request.json
```
Altering any field in `artifact.json` (e.g., changing `verdict` to `redeemed_as_declared`) immediately triggers hash, signature, and manifest binding failures (`result FAILED`).

---

## Repository Layout

```text
├── artifact-schema.ts         # Shared schema for proof artifacts & on-chain manifests
├── programs/                  # Solana on-chain program workspace
└── checker/                   # Independent Rust off-chain verifier
    ├── src/
    │   ├── main.rs            # CLI (run, verify, keygen, pubkey, hash)
    │   ├── lib.rs             # End-to-end verification pipeline
    │   ├── property.rs        # Property bundles, assumptions & payout models
    │   ├── exec.rs            # Execution front-end & safe air-gapped fallback
    │   ├── exec_vm.rs         # Optional LiteSVM SBF bytecode execution backend
    │   ├── classify.rs        # Four-outcome financial classification
    │   ├── evaluate.rs        # Coverage checks & counterexample evaluation
    │   ├── schema.rs          # Canonical JSON, SHA-256 & Borsh encoding
    │   ├── ed25519.rs         # Key management, signing & verification
    │   ├── artifact.rs        # Proof artifact packaging
    │   └── verify.rs          # Independent artifact & manifest verification
    ├── tests/
    │   ├── artifact.rs        # 11 serialization, hashing & signature tests
    │   └── rules.rs           # 14 classification & payout evaluation tests
    └── fixtures/
        └── prediction-market/ # Binary prediction market program (.so) & 4 bundles
```
