import * as crypto from "crypto";

/**
 * Minimal Ed25519 support for the tests, built on Node's own crypto module.
 *
 * The chain only ever sees a raw 32-byte public key and a 64-byte detached
 * signature (that is what the Ed25519SigVerify precompile and the program's
 * instruction parser read), so this module hides the DER wrappers Node insists
 * on and exposes the raw bytes.
 */
export interface Ed25519KeyPair {
  /** Raw 32-byte public key. */
  publicKey: Uint8Array;
  /** Raw 32-byte seed, kept for signing. */
  secretKey: Uint8Array;
}

// PKCS#8 header that turns a bare 32-byte seed into an Ed25519 private key.
const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
// SubjectPublicKeyInfo header of an Ed25519 public key.
const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function privateKeyOf(seed: Uint8Array): crypto.KeyObject {
  if (seed.length !== 32) {
    throw new Error(`ed25519 seeds are 32 bytes, got ${seed.length}`);
  }
  return crypto.createPrivateKey({
    key: Buffer.concat([PKCS8_PREFIX, Buffer.from(seed)]),
    format: "der",
    type: "pkcs8",
  });
}

/** Derives the raw public key of the given 32-byte seed. */
export function publicKeyFromSeed(seed: Uint8Array): Uint8Array {
  const spki = crypto
    .createPublicKey(privateKeyOf(seed))
    .export({ format: "der", type: "spki" });
  const raw = Buffer.from(spki).subarray(SPKI_PREFIX.length);
  if (raw.length !== 32) {
    throw new Error(`unexpected public key length ${raw.length}`);
  }
  return Uint8Array.from(raw);
}

/** A fresh random key pair, the way a checker would generate one. */
export function randomKeyPair(): Ed25519KeyPair {
  const seed = crypto.randomBytes(32);
  return {
    publicKey: publicKeyFromSeed(seed),
    secretKey: Uint8Array.from(seed),
  };
}

/** 64-byte detached Ed25519 signature over `message`. */
export function signDetached(
  secretKey: Uint8Array,
  message: Uint8Array
): Uint8Array {
  return Uint8Array.from(
    crypto.sign(null, Buffer.from(message), privateKeyOf(secretKey))
  );
}
