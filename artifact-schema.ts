/**
 * Sizietlle artifact schema.
 *
 * This file is the contract between the three things that talk about a
 * financial claim:
 *
 *   * a **property statement** — what exactly is being claimed about the
 *     subject program (machine-checkable, no free text);
 *   * an **assumptions set** — under which conditions the claim is meant to
 *     hold (frozen programs, trusted authorities, execution budget);
 *   * a **proof artifact** — what the checker actually observed, ending in one
 *     of exactly three verdicts: `proved`, `refuted`, `undetermined`.
 *
 * Absence of a counterexample is NOT a proof. Unsupported logic yields
 * `undetermined`, never an approximate match.
 *
 * Hashing rules (must be reproduced byte-for-byte by the Rust checker):
 *
 *   1. Values are serialised as *canonical JSON*: object keys sorted
 *      lexicographically, no insignificant whitespace, integers as numbers,
 *      64-bit amounts as decimal strings, byte arrays as lowercase hex.
 *   2. `property_hash` = sha256(canonical JSON of PropertyStatement).
 *   3. `assumptions_hash` = sha256(canonical JSON of Assumptions).
 *   4. `artifact_hash` = sha256(canonical JSON of ProofArtifact), which nests
 *      `propertyHash` and `assumptionsHash`, so the signed artifact is bound to
 *      both.
 *
 * A zero hash is never valid: `publish_signed_manifest` rejects an all-zero
 * `artifact_hash`, and `verify_property` rejects an unsigned manifest.
 */

import { createHash } from "crypto";
import { PublicKey } from "@solana/web3.js";

export const SCHEMA_VERSION = 1 as const;

/** The only three answers Sizietlle gives. */
export type Verdict = "proved" | "refuted" | "undetermined";

/** What the program issues and in what unit the claim is denominated. */
export interface Exposure {
  /** Mint the payout is denominated in; System Program id for lamports. */
  assetMint: string;
  /** Fixed-point scale applied to every amount. */
  decimals: number;
  /** Whether the program may issue claims without full backing. */
  unbackedIssuance: boolean;
}

/** What happens to the claim outside the happy path. */
export interface CancellationRule {
  paysOnCancel: boolean;
  /** Who may declare an outcome; System Program id means permissionless. */
  resolver: string;
  redeemableWhenUnresolved: boolean;
}

/** The payout shapes the verifier understands. Anything else is unsupported. */
export type PayoutModel =
  | { kind: "binary"; payoutIfTrue: string; payoutIfFalse: string }
  | { kind: "threshold"; threshold: string; payout: string }
  | { kind: "range"; lower: string; upper: string; payout: string };

/**
 * The property being claimed. Every variant is decidable by executing the
 * subject program in scenarios the assumptions allow. A statement that does
 * not fit one of these variants cannot be published: it would be
 * `undetermined` by construction.
 */
export type PropertyKind =
  | { kind: "payout_model"; model: PayoutModel }
  | { kind: "cancellation_rule"; rule: CancellationRule }
  | { kind: "exposure"; exposure: Exposure }
  | { kind: "unresolved_redemption"; redeemable: boolean };

/** A claim about one deployment of one program. */
export interface PropertyStatement {
  schemaVersion: typeof SCHEMA_VERSION;
  /** Base58 program id. */
  subjectProgram: string;
  /** Lowercase hex, 32 bytes: sha256 of the deployed programdata payload. */
  codeHash: string;
  property: PropertyKind;
}

/** What the checker was allowed to rely on. */
export interface Assumptions {
  schemaVersion: typeof SCHEMA_VERSION;
  /** Programs that must remain byte-identical for the result to hold. */
  frozenPrograms: string[];
  /** Keys that can change behaviour (upgrade authority, oracle owner, ...). */
  trustedAuthorities: string[];
  /** Maximum number of scenarios the checker may execute. */
  scenarioBudget: number;
  /** Maximum compute units per scenario. */
  maxComputeUnits: number;
}

// ---------------------------------------------------------------------------
// Canonical encoding
// ---------------------------------------------------------------------------

type Canonical = string | number | boolean | null | Canonical[] | { [k: string]: Canonical };

/**
 * Canonical JSON: keys sorted, no whitespace, `undefined` fields dropped.
 * Two producers that disagree by one byte produce different hashes, which is
 * why this function is the only serializer used for hashing.
 */
export function canonicalJson(value: unknown): string {
  const normalize = (v: unknown): Canonical => {
    if (v === null) return null;
    if (Array.isArray(v)) return v.map(normalize);
    switch (typeof v) {
      case "string":
      case "boolean":
        return v;
      case "number": {
        if (!Number.isFinite(v)) throw new Error("canonicalJson: non-finite number");
        if (!Number.isInteger(v)) throw new Error("canonicalJson: non-integer number");
        return v;
      }
      case "object": {
        const src = v as Record<string, unknown>;
        const out: { [k: string]: Canonical } = {};
        for (const key of Object.keys(src).sort()) {
          const child = src[key];
          if (child === undefined) continue;
          out[key] = normalize(child);
        }
        return out;
      }
      default:
        throw new Error(`canonicalJson: unsupported type ${typeof v}`);
    }
  };
  return JSON.stringify(normalize(value));
}

export function sha256Hex(payload: string | Uint8Array): string {
  return createHash("sha256").update(payload).digest("hex");
}

/** 32 raw bytes of the property hash, ready to be published on-chain. */
export function propertyHashBytes(statement: PropertyStatement): Uint8Array {
  return createHash("sha256").update(canonicalJson(statement)).digest();
}

/**
 * The `property_hash` account key used by the on-chain manifest PDA
 * (`seeds = [b"manifest", subject_program, property_hash]`). The hash is used
 * directly as a 32-byte public key: it is not a key anybody holds, it is a
 * commitment.
 */
export function propertyHashToPublicKey(statement: PropertyStatement): PublicKey {
  return new PublicKey(propertyHashBytes(statement));
}

export function propertyHashHex(statement: PropertyStatement): string {
  return sha256Hex(canonicalJson(statement));
}

export function assumptionsHashBytes(assumptions: Assumptions): Uint8Array {
  return createHash("sha256").update(canonicalJson(assumptions)).digest();
}

export function assumptionsHashHex(assumptions: Assumptions): string {
  return sha256Hex(canonicalJson(assumptions));
}

/** The hash a checker signs with ed25519 and publishes on-chain. */
export function artifactHashBytes(artifact: ProofArtifact): Uint8Array {
  return createHash("sha256").update(canonicalJson(artifact)).digest();
}

export function artifactHashHex(artifact: ProofArtifact): string {
  return sha256Hex(canonicalJson(artifact));
}

// ---------------------------------------------------------------------------
// Invariants
// ---------------------------------------------------------------------------

/** Hex string of exactly 32 bytes. */
export function isHex32(value: string): boolean {
  return /^[0-9a-f]{64}$/.test(value);
}

/**
 * Structural sanity of an artifact before it is submitted. Returns the list of
 * violations instead of throwing so a CLI can print all of them at once.
 *
 * These checks are not the verification: they only stop an artifact that is
 * self-contradictory from entering the registry.
 */
export function artifactViolations(artifact: ProofArtifact): string[] {
  const problems: string[] = [];
  const zero = "0".repeat(64);
  if (artifact.schemaVersion !== SCHEMA_VERSION) {
    problems.push(`schemaVersion must be ${SCHEMA_VERSION}`);
  }
  if (!isHex32(artifact.propertyHash)) problems.push("propertyHash must be 32-byte hex");
  if (!isHex32(artifact.codeHash)) problems.push("codeHash must be 32-byte hex");
  if (!isHex32(artifact.assumptionsHash)) problems.push("assumptionsHash must be 32-byte hex");
  if (!isHex32(artifact.checkerEd25519Pubkey)) {
    problems.push("checkerEd25519Pubkey must be 32-byte hex");
  }
  if (artifact.propertyHash === zero) problems.push("propertyHash must not be zero");
  if (artifact.codeHash === zero) problems.push("codeHash must not be zero");
  if (artifact.verdict === "proved") {
    if (artifact.counterexample) problems.push("proved artifact must not carry a counterexample");
    if (artifact.observations.length === 0) {
      problems.push("proved artifact needs at least one observation");
    }
    if (artifact.observations.some((o) => o.outcome === "redeemed_differently")) {
      problems.push("proved artifact contains a contradicting observation");
    }
    if (artifact.observations.some((o) => o.outcome === "undetermined")) {
      problems.push("proved artifact contains an undetermined observation");
    }
    if (artifact.limits.truncated) {
      problems.push("proved artifact cannot be truncated: coverage was not complete");
    }
  }
  if (artifact.verdict === "refuted" && !artifact.counterexample) {
    problems.push("refuted artifact must carry the counterexample");
  }
  if (artifact.verdict === "undetermined" && artifact.counterexample) {
    problems.push("undetermined artifact must not claim a counterexample");
  }
  return problems;
}


/**
 * What a single executed scenario produced.
 *
 * The four outcomes are deliberately distinct, because collapsing them is how
 * a checker starts lying: "the program returned an error" and "the program
 * rejected a redemption it should have paid" are not the same observation.
 */
export type ScenarioOutcome =
  /** Transaction succeeded and the payout matched the declaration. */
  | "redeemed_as_declared"
  /** Transaction succeeded but paid something else: a counterexample. */
  | "redeemed_differently"
  /** The program itself rejected the instruction (anchored / custom error). */
  | "rejected_by_program"
  /** Could not run or could not interpret: infrastructure, decode, unsupported. */
  | "undetermined";

/** One executed scenario, kept as evidence in the artifact. */
export interface ScenarioObservation {
  /** Stable identifier of the scenario, derived from its inputs. */
  scenarioId: string;
  outcome: ScenarioOutcome;
  /** Machine-readable detail, never prose a consumer has to interpret. */
  detail: string;
}

/** The case that refutes the claim, kept verbatim. */
export interface Counterexample {
  scenarioId: string;
  /** Payout per the declaration. */
  expected: string;
  /** Payout actually observed. */
  observed: string;
}

/** The signed evidence a checker publishes. */
export interface ProofArtifact {
  schemaVersion: typeof SCHEMA_VERSION;
  verdict: Verdict;
  /** Hex sha256 of the PropertyStatement this artifact is about. */
  propertyHash: string;
  /** Hex code hash the artifact was produced against. */
  codeHash: string;
  /** Hex sha256 of the Assumptions. */
  assumptionsHash: string;
  /** Hex ed25519 public key of the checker that signed the artifact. */
  checkerEd25519Pubkey: string;
  observations: ScenarioObservation[];
  /** Present iff verdict === "refuted". */
  counterexample?: Counterexample;
  limits: {
    computeUnitsUsed: number;
    scenariosExecuted: number;
    /** True when the budget ran out before the space was covered. */
    truncated: boolean;
  };
}
