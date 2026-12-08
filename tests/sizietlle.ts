import * as anchor from "@anchor-lang/core";
import BN from "bn.js";
import assert from "assert";
import * as web3 from "@solana/web3.js";
import { Sizietlle } from "../target/types/sizietlle";
import { Ed25519KeyPair, randomKeyPair, signDetached } from "./ed25519";
import {
  Assumptions,
  ProofArtifact,
  PropertyStatement,
  artifactHashBytes,
  assumptionsHashHex,
  propertyHashHex,
  propertyHashToPublicKey,
} from "../artifact-schema";

/**
 * End-to-end tests for the on-chain half of Sizietlle.
 *
 * The suite is organised as the trust chain itself: registry -> passport ->
 * manifest -> verification. Everything adversarial lives next to the happy
 * path it is trying to break.
 */

export const PROGRAM_ID = new web3.PublicKey(
  "GzPae64YCo3gVhmywgBtvbaMVbwpLhawpiQYTVjxC9Uo"
);

function bytes32(source: Uint8Array | string): number[] {
  if (typeof source === "string") {
    return Array.from(Buffer.from(source.replace(/^0x/, ""), "hex"));
  }
  assert.strictEqual(source.length, 32, "hash must be 32 bytes");
  return Array.from(source);
}

function hexBytes(hex: string): Uint8Array {
  return Uint8Array.from(Buffer.from(hex, "hex"));
}

function pda(seeds: (Buffer | Uint8Array)[]): web3.PublicKey {
  return web3.PublicKey.findProgramAddressSync(seeds, PROGRAM_ID)[0];
}

const registryPda = () => pda([Buffer.from("registry")]);
const checkerPda = (checker: web3.PublicKey) =>
  pda([Buffer.from("checker"), checker.toBuffer()]);
const passportPda = (subject: web3.PublicKey) =>
  pda([Buffer.from("passport"), subject.toBuffer()]);
const manifestPda = (subject: web3.PublicKey, propertyHash: web3.PublicKey) =>
  pda([Buffer.from("manifest"), subject.toBuffer(), propertyHash.toBuffer()]);

/** A code hash that is not all zero, as the passport handler demands. */
const CODE_HASH = Uint8Array.from([
  0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
  0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
  0x01, 0x02,
]);

const arbitraryProgram = () => web3.Keypair.generate().publicKey;

/** A property statement about `subject`, unique per test through its amounts. */
function statementFor(
  subject: web3.PublicKey,
  payoutIfTrue = "1000000",
  payoutIfFalse = "0"
): PropertyStatement {
  return {
    schemaVersion: 1,
    subjectProgram: subject.toBase58(),
    codeHash: Buffer.from(CODE_HASH).toString("hex"),
    property: {
      kind: "payout_model",
      model: { kind: "binary", payoutIfTrue, payoutIfFalse },
    },
  };
}

const ASSUMPTIONS: Assumptions = {
  schemaVersion: 1,
  frozenPrograms: [],
  trustedAuthorities: [],
  scenarioBudget: 32,
  maxComputeUnits: 200_000,
};

/** A complete, self-consistent artifact for `statement`. */
function artifactFor(
  statement: PropertyStatement,
  checkerEd25519Pubkey: Uint8Array,
  verdict: ProofArtifact["verdict"] = "proved"
): ProofArtifact {
  const contradicting = verdict === "refuted";
  const artifact: ProofArtifact = {
    schemaVersion: 1,
    verdict,
    propertyHash: propertyHashHex(statement),
    codeHash: Buffer.from(CODE_HASH).toString("hex"),
    assumptionsHash: assumptionsHashHex(ASSUMPTIONS),
    checkerEd25519Pubkey: Buffer.from(checkerEd25519Pubkey).toString("hex"),
    observations: [
      contradicting
        ? {
            scenarioId: "binary/false/outcome=false",
            outcome: "redeemed_differently" as const,
            detail: "expected payout=0, observed payout=1000000",
          }
        : {
            scenarioId: "binary/true/outcome=true",
            outcome: "redeemed_as_declared" as const,
            detail: "payout=1000000",
          },
    ],
    limits: { computeUnitsUsed: 1200, scenariosExecuted: 1, truncated: false },
  };
  if (contradicting) {
    artifact.counterexample = {
      scenarioId: "binary/false/outcome=false",
      expected: "0",
      observed: "1000000",
    };
  }
  return artifact;
}

/** Ed25519SigVerify precompile instruction over exactly `message`. */
function ed25519Ix(pubkey: Uint8Array, message: Uint8Array, signature: Uint8Array) {
  return web3.Ed25519Program.createInstructionWithPublicKey({
    publicKey: pubkey,
    message,
    signature,
  });
}

/** Assert that `run` fails and that the failure mentions `code`. */
async function expectError(run: Promise<unknown>, code: string): Promise<void> {
  try {
    await run;
  } catch (err: any) {
    const parts: string[] = [
      String(err?.message ?? ""),
      String(err?.error?.errorCode?.code ?? ""),
      String(err?.error?.errorCode?.number ?? ""),
      String(err?.error?.errorMessage ?? ""),
      (err?.logs ?? []).join("\n"),
    ];
    try {
      parts.push(JSON.stringify(err, Object.getOwnPropertyNames(err)));
    } catch {
      parts.push(String(err));
    }
    const haystack = parts.join("\n");
    assert.ok(
      haystack.includes(code),
      `expected failure mentioning "${code}", got:\n${haystack}`
    );
    return;
  }
  assert.fail(`expected failure mentioning "${code}", but the call succeeded`);
}

describe("sizietlle", () => {
  anchor.setProvider(anchor.AnchorProvider.env());
  const provider = anchor.getProvider() as anchor.AnchorProvider;
  const program = anchor.workspace.Sizietlle as unknown as anchor.Program<Sizietlle>;
  const authority = (provider.wallet as anchor.Wallet).payer;

  // The ed25519 identity of the first checker (the authority itself).
  const checkerEd = randomKeyPair();
  // A second on-chain checker, used for the takeover tests.
  const checker2 = web3.Keypair.generate();
  const checker2Ed = randomKeyPair();

  const connection = provider.connection;
  const slot = async () => new BN(await connection.getSlot("confirmed"));

  const airdrop = async (to: web3.PublicKey, sol = 1) => {
    const signature = await connection.requestAirdrop(
      to,
      sol * web3.LAMPORTS_PER_SOL
    );
    await connection.confirmTransaction(signature, "confirmed");
  };

  /** An unrelated key with rent money, for the "who may not do this" tests. */
  const fundedKeypair = async () => {
    const keypair = web3.Keypair.generate();
    await airdrop(keypair.publicKey, 1);
    return keypair;
  };

  const registry = registryPda();
  const checkerAccount = checkerPda(authority.publicKey);
  const checker2Account = checkerPda(checker2.publicKey);

  before(async () => {
    // A checker pays for its own manifests, so it needs rent money up front.
    await airdrop(checker2.publicKey, 2);

    await program.methods
      .initializeRegistry()
      .accountsPartial({
        registry,
        authority: authority.publicKey,
        payer: authority.publicKey,
        systemProgram: web3.SystemProgram.programId,
      })
      .rpc();

    await program.methods
      .addChecker(bytes32(checkerEd.publicKey), true)
      .accountsPartial({
        registry,
        authority: authority.publicKey,
        checkerAccount,
        checker: authority.publicKey,
        systemProgram: web3.SystemProgram.programId,
      })
      .rpc();

    await program.methods
      .addChecker(bytes32(checker2Ed.publicKey), true)
      .accountsPartial({
        registry,
        authority: authority.publicKey,
        checkerAccount: checker2Account,
        checker: checker2.publicKey,
        systemProgram: web3.SystemProgram.programId,
      })
      .signers([checker2])
      .rpc();
  });

  // ---------------------------------------------------------------- registry

  it("initialises the registry with the caller as authority", async () => {
    const record = await program.account.registry.fetch(registry);
    assert.ok(record.authority.equals(authority.publicKey));
  });

  it("refuses to initialise the registry twice", async () => {
    await expectError(
      program.methods
        .initializeRegistry()
        .accountsPartial({
          registry,
          authority: authority.publicKey,
          payer: authority.publicKey,
          systemProgram: web3.SystemProgram.programId,
        })
        .rpc(),
      // Anchor reports `AccountAlreadyInitialized`; the system program behind
      // it says "account already in use". Both contain "already".
      "already"
    );
  });

  it("registers a checker with its ed25519 key", async () => {
    const record = await program.account.checkerRecord.fetch(checkerAccount);
    assert.ok(record.checker.equals(authority.publicKey));
    assert.ok(record.registry.equals(registry));
    assert.strictEqual(record.active, true);
    assert.deepStrictEqual(
      Buffer.from(record.ed25519Pubkey as number[]).toString("hex"),
      Buffer.from(checkerEd.publicKey).toString("hex")
    );
  });

  it("refuses checker registration from a non-authority", async () => {
    const intruder = await fundedKeypair();
    const victim = web3.Keypair.generate();
    await expectError(
      program.methods
        .addChecker(bytes32(new Uint8Array(32).fill(9)), true)
        .accountsPartial({
          registry,
          authority: intruder.publicKey,
          checkerAccount: checkerPda(victim.publicKey),
          checker: victim.publicKey,
          systemProgram: web3.SystemProgram.programId,
        })
        .signers([intruder, victim])
        .rpc(),
      "NotRegistryAuthority"
    );
  });

  it("refuses a checker record for an already registered checker", async () => {
    await expectError(
      program.methods
        .addChecker(bytes32(checkerEd.publicKey), true)
        .accountsPartial({
          registry,
          authority: authority.publicKey,
          checkerAccount,
          checker: authority.publicKey,
          systemProgram: web3.SystemProgram.programId,
        })
        .rpc(),
      "already"
    );
  });

  it("deactivates and reactivates a checker", async () => {
    await program.methods
      .setCheckerActive(false)
      .accountsPartial({
        registry,
        authority: authority.publicKey,
        checkerAccount: checker2Account,
      })
      .rpc();
    let record = await program.account.checkerRecord.fetch(checker2Account);
    assert.strictEqual(record.active, false);

    await program.methods
      .setCheckerActive(true)
      .accountsPartial({
        registry,
        authority: authority.publicKey,
        checkerAccount: checker2Account,
      })
      .rpc();
    record = await program.account.checkerRecord.fetch(checker2Account);
    assert.strictEqual(record.active, true);
  });

  it("refuses to flip a checker flag from a non-authority", async () => {
    const intruder = web3.Keypair.generate();
    await expectError(
      program.methods
        .setCheckerActive(false)
        .accountsPartial({
          registry,
          authority: intruder.publicKey,
          checkerAccount: checker2Account,
        })
        .signers([intruder])
        .rpc(),
      "NotRegistryAuthority"
    );
  });

  // ---------------------------------------------------------------- passport

  const exposure = {
    assetMint: web3.PublicKey.default,
    decimals: 6,
    unbackedIssuance: false,
  };
  const cancellation = {
    paysOnCancel: true,
    resolver: web3.PublicKey.default,
    redeemableWhenUnresolved: false,
  };
  const binary = {
    binary: { payoutIfTrue: new BN(1_000_000), payoutIfFalse: new BN(0) },
  };

  const setPassport = (
    subject: web3.PublicKey,
    codeHash: Uint8Array | number[],
    payout: any,
    frozenPrograms: web3.PublicKey[] = [],
    trustedAuthorities: web3.PublicKey[] = [],
    signer: web3.Keypair = authority
  ) =>
    program.methods
      .setPassport(
        bytes32(codeHash as Uint8Array),
        exposure,
        cancellation,
        payout,
        frozenPrograms,
        trustedAuthorities
      )
      .accountsPartial({
        registry,
        authority: signer.publicKey,
        subjectProgram: subject,
        passport: passportPda(subject),
        systemProgram: web3.SystemProgram.programId,
      })
      .signers(signer === authority ? [] : [signer])
      .rpc();

  it("declares a financial passport for a subject program", async () => {
    const subject = arbitraryProgram();
    await setPassport(subject, CODE_HASH, binary);

    const passport = await program.account.passport.fetch(passportPda(subject));
    assert.ok(passport.subjectProgram.equals(subject));
    assert.strictEqual(
      Buffer.from(passport.codeHash as number[]).toString("hex"),
      Buffer.from(CODE_HASH).toString("hex")
    );
    assert.strictEqual(passport.exposure.decimals, 6);
    assert.strictEqual(passport.exposure.unbackedIssuance, false);
    assert.strictEqual(passport.cancellation.paysOnCancel, true);
    assert.strictEqual(passport.cancellation.redeemableWhenUnresolved, false);
    assert.strictEqual(passport.payout.binary.payoutIfTrue.toString(), "1000000");
    assert.strictEqual(passport.payout.binary.payoutIfFalse.toString(), "0");
    assert.strictEqual(passport.revoked, false);
    assert.strictEqual(passport.frozenPrograms.length, 0);
    assert.strictEqual(passport.trustedAuthorities.length, 0);
  });

  it("accepts a threshold payout model", async () => {
    const subject = arbitraryProgram();
    await setPassport(subject, CODE_HASH, {
      threshold: { threshold: new BN(-5), payout: new BN(42) },
    });
    const passport = await program.account.passport.fetch(passportPda(subject));
    assert.strictEqual(passport.payout.threshold.threshold.toString(), "-5");
    assert.strictEqual(passport.payout.threshold.payout.toString(), "42");
  });

  it("accepts a range payout model", async () => {
    const subject = arbitraryProgram();
    await setPassport(subject, CODE_HASH, {
      range: { lower: new BN(10), upper: new BN(20), payout: new BN(7) },
    });
    const passport = await program.account.passport.fetch(passportPda(subject));
    assert.strictEqual(passport.payout.range.lower.toString(), "10");
    assert.strictEqual(passport.payout.range.upper.toString(), "20");
  });

  it("rejects a passport with an all-zero code hash", async () => {
    await expectError(
      setPassport(arbitraryProgram(), new Uint8Array(32), binary),
      "EmptyCodeHash"
    );
  });

  it("rejects a passport whose trust chain contradicts itself", async () => {
    // The subject is declared frozen and its upgrade authority trusted at the
    // same time: the declaration would overstate what it guarantees.
    const subject = arbitraryProgram();
    await expectError(
      setPassport(subject, CODE_HASH, binary, [subject], [arbitraryProgram()]),
      "InconsistentTrustChain"
    );
  });

  it("rejects a passport with too many trust entries", async () => {
    const subject = arbitraryProgram();
    const tooMany = Array.from({ length: 9 }, () => arbitraryProgram());
    await expectError(
      setPassport(subject, CODE_HASH, binary, tooMany, []),
      "TooManyTrustEntries"
    );
    await expectError(
      setPassport(subject, CODE_HASH, binary, [], tooMany),
      "TooManyTrustEntries"
    );
  });

  it("refuses a passport declared by a non-authority", async () => {
    const intruder = await fundedKeypair();
    await expectError(
      setPassport(arbitraryProgram(), CODE_HASH, binary, [], [], intruder),
      "NotRegistryAuthority"
    );
  });

  it("revokes a passport and refuses to revoke it from a non-authority", async () => {
    const subject = arbitraryProgram();
    await setPassport(subject, CODE_HASH, binary);
    const passportKey = passportPda(subject);

    const intruder = web3.Keypair.generate();
    await expectError(
      program.methods
        .revokePassport()
        .accountsPartial({
          registry,
          authority: intruder.publicKey,
          passport: passportKey,
        })
        .signers([intruder])
        .rpc(),
      "NotRegistryAuthority"
    );

    await program.methods
      .revokePassport()
      .accountsPartial({ registry, authority: authority.publicKey, passport: passportKey })
      .rpc();

    const passport = await program.account.passport.fetch(passportKey);
    assert.strictEqual(passport.revoked, true);
  });

  // ---------------------------------------------------------------- manifests

  const assumptionsHash = hexBytes(assumptionsHashHex(ASSUMPTIONS));

  function signedPublish(args: {
    subject: web3.PublicKey;
    propertyHash: web3.PublicKey;
    artifact: ProofArtifact;
    verdict: any;
    validFrom: BN;
    expires: BN;
    signer?: web3.Keypair;
    edKey?: Ed25519KeyPair;
    /** Overrides the message handed to the precompile (adversarial). */
    signedMessage?: Uint8Array;
    /** Overrides the artifact hash argument (adversarial). */
    artifactHashArg?: Uint8Array;
    withPrecompile?: boolean;
  }) {
    const signer = args.signer ?? authority;
    const edKey = args.edKey ?? checkerEd;
    const artifactHash = args.artifactHashArg ?? artifactHashBytes(args.artifact);
    const message = args.signedMessage ?? artifactHash;
    const signature = signDetached(edKey.secretKey, message);
    const pre =
      args.withPrecompile === false
        ? []
        : [ed25519Ix(edKey.publicKey, message, signature)];

    return program.methods
      .publishSignedManifest(
        bytes32(CODE_HASH),
        bytes32(assumptionsHash),
        args.verdict,
        bytes32(artifactHash),
        args.validFrom,
        args.expires
      )
      .accountsPartial({
        registry,
        checkerAccount: checkerPda(signer.publicKey),
        checker: signer.publicKey,
        manifest: manifestPda(args.subject, args.propertyHash),
        subjectProgram: args.subject,
        propertyHash: args.propertyHash,
        instructionsSysvar: web3.SYSVAR_INSTRUCTIONS_PUBKEY,
        systemProgram: web3.SystemProgram.programId,
      })
      .preInstructions(pre)
      .signers(signer === authority ? [] : [signer]);
  }

  const verify = (
    subject: web3.PublicKey,
    propertyHash: web3.PublicKey,
    observedCodeHash: Uint8Array | number[] = CODE_HASH,
    passport?: web3.PublicKey
  ) =>
    program.methods
      .verifyProperty(bytes32(observedCodeHash as Uint8Array))
      .accountsPartial({
        manifest: manifestPda(subject, propertyHash),
        // Anchor marks an omitted optional account by passing the program id in
        // its place; the program then reads it back as `None`.
        passport: passport ?? program.programId,
      })
      .rpc();

  it("publishes an unsigned manifest and reports it as unsigned", async () => {
    const subject = arbitraryProgram();
    const propertyHash = propertyHashToPublicKey(statementFor(subject, "1000001"));
    const from = await slot();
    await program.methods
      .publishManifest(
        bytes32(CODE_HASH),
        bytes32(assumptionsHash),
        { proved: {} },
        from,
        from.addn(10_000)
      )
      .accountsPartial({
        registry,
        checkerAccount,
        checker: authority.publicKey,
        manifest: manifestPda(subject, propertyHash),
        subjectProgram: subject,
        propertyHash,
        systemProgram: web3.SystemProgram.programId,
      })
      .rpc();

    const manifest = await program.account.manifest.fetch(manifestPda(subject, propertyHash));
    assert.deepStrictEqual(
      Array.from(manifest.artifactHash as number[]),
      new Array(32).fill(0)
    );
    assert.deepStrictEqual(
      Array.from(manifest.checkerEd25519Pubkey as number[]),
      new Array(32).fill(0)
    );
    assert.ok(manifest.subjectProgram.equals(subject));
    assert.ok(manifest.propertyHash.equals(propertyHash));
  });

  it("never verifies an unsigned manifest", async () => {
    const subject = arbitraryProgram();
    const propertyHash = propertyHashToPublicKey(statementFor(subject, "1000002"));
    const from = await slot();
    await program.methods
      .publishManifest(
        bytes32(CODE_HASH),
        bytes32(assumptionsHash),
        { proved: {} },
        from,
        from.addn(10_000)
      )
      .accountsPartial({
        registry,
        checkerAccount,
        checker: authority.publicKey,
        manifest: manifestPda(subject, propertyHash),
        subjectProgram: subject,
        propertyHash,
        systemProgram: web3.SystemProgram.programId,
      })
      .rpc();

    await expectError(verify(subject, propertyHash), "UnsignedManifest");
  });

  it("rejects a manifest whose slot window is inverted", async () => {
    const subject = arbitraryProgram();
    const propertyHash = propertyHashToPublicKey(statementFor(subject, "1000003"));
    const from = await slot();
    await expectError(
      program.methods
        .publishManifest(
          bytes32(CODE_HASH),
          bytes32(assumptionsHash),
          { proved: {} },
          from.addn(10),
          from
        )
        .accountsPartial({
          registry,
          checkerAccount,
          checker: authority.publicKey,
          manifest: manifestPda(subject, propertyHash),
          subjectProgram: subject,
          propertyHash,
          systemProgram: web3.SystemProgram.programId,
        })
        .rpc(),
      "InvalidSlotRange"
    );
  });

  it("publishes a signed manifest that binds the artifact hash", async () => {
    const subject = arbitraryProgram();
    const statement = statementFor(subject, "1000004");
    const propertyHash = propertyHashToPublicKey(statement);
    const artifact = artifactFor(statement, checkerEd.publicKey);
    const from = await slot();

    await signedPublish({
      subject,
      propertyHash,
      artifact,
      verdict: { proved: {} },
      validFrom: from,
      expires: from.addn(10_000),
    }).rpc();

    const manifest = await program.account.manifest.fetch(manifestPda(subject, propertyHash));
    assert.strictEqual(
      Buffer.from(manifest.artifactHash as number[]).toString("hex"),
      Buffer.from(artifactHashBytes(artifact)).toString("hex")
    );
    assert.strictEqual(
      Buffer.from(manifest.checkerEd25519Pubkey as number[]).toString("hex"),
      Buffer.from(checkerEd.publicKey).toString("hex")
    );
    assert.ok(manifest.verdict.proved !== undefined);
  });

  it("rejects a signed manifest without the ed25519 precompile", async () => {
    const subject = arbitraryProgram();
    const statement = statementFor(subject, "1000005");
    const propertyHash = propertyHashToPublicKey(statement);
    const from = await slot();
    await expectError(
      signedPublish({
        subject,
        propertyHash,
        artifact: artifactFor(statement, checkerEd.publicKey),
        verdict: { proved: {} },
        validFrom: from,
        expires: from.addn(10_000),
        withPrecompile: false,
      }).rpc(),
      "MissingEd25519Instruction"
    );
  });

  it("rejects a signed manifest with an all-zero artifact hash", async () => {
    const subject = arbitraryProgram();
    const statement = statementFor(subject, "1000006");
    const propertyHash = propertyHashToPublicKey(statement);
    const from = await slot();
    await expectError(
      signedPublish({
        subject,
        propertyHash,
        artifact: artifactFor(statement, checkerEd.publicKey),
        verdict: { proved: {} },
        validFrom: from,
        expires: from.addn(10_000),
        artifactHashArg: new Uint8Array(32),
      }).rpc(),
      "EmptyArtifactHash"
    );
  });

  it("rejects a signature made by an unrelated ed25519 key", async () => {
    const subject = arbitraryProgram();
    const statement = statementFor(subject, "1000007");
    const propertyHash = propertyHashToPublicKey(statement);
    const from = await slot();
    await expectError(
      signedPublish({
        subject,
        propertyHash,
        artifact: artifactFor(statement, checkerEd.publicKey),
        verdict: { proved: {} },
        validFrom: from,
        expires: from.addn(10_000),
        edKey: randomKeyPair(),
      }).rpc(),
      "Ed25519SignerMismatch"
    );
  });

  it("rejects a signature over a different message than the artifact hash", async () => {
    const subject = arbitraryProgram();
    const statement = statementFor(subject, "1000008");
    const propertyHash = propertyHashToPublicKey(statement);
    const from = await slot();
    await expectError(
      signedPublish({
        subject,
        propertyHash,
        artifact: artifactFor(statement, checkerEd.publicKey),
        verdict: { proved: {} },
        validFrom: from,
        expires: from.addn(10_000),
        signedMessage: new Uint8Array(32).fill(3),
      }).rpc(),
      "ArtifactHashMismatch"
    );
  });

  it("rejects publication from a deactivated checker", async () => {
    const subject = arbitraryProgram();
    const statement = statementFor(subject, "1000009");
    const propertyHash = propertyHashToPublicKey(statement);
    const from = await slot();

    await program.methods
      .setCheckerActive(false)
      .accountsPartial({
        registry,
        authority: authority.publicKey,
        checkerAccount: checker2Account,
      })
      .rpc();

    try {
      await expectError(
        signedPublish({
          subject,
          propertyHash,
          artifact: artifactFor(statement, checker2Ed.publicKey),
          verdict: { proved: {} },
          validFrom: from,
          expires: from.addn(10_000),
          signer: checker2,
          edKey: checker2Ed,
        }).rpc(),
        "CheckerInactive"
      );
    } finally {
      await program.methods
        .setCheckerActive(true)
        .accountsPartial({
          registry,
          authority: authority.publicKey,
          checkerAccount: checker2Account,
        })
        .rpc();
    }
  });

  // -------------------------------------------------------------- verification

  /** Publishes a fresh proved manifest for `subject` and returns its key. */
  async function provedManifest(subject: web3.PublicKey, seedTag: string, ttl = 10_000) {
    const statement = statementFor(subject, seedTag);
    const propertyHash = propertyHashToPublicKey(statement);
    const from = await slot();
    await signedPublish({
      subject,
      propertyHash,
      artifact: artifactFor(statement, checkerEd.publicKey),
      verdict: { proved: {} },
      validFrom: from,
      expires: from.addn(ttl),
    }).rpc();
    return { propertyHash, manifest: manifestPda(subject, propertyHash) };
  }

  it("verifies a proved property against the observed code hash", async () => {
    const subject = arbitraryProgram();
    const { propertyHash } = await provedManifest(subject, "2000001");
    await verify(subject, propertyHash);
  });

  it("verifies a proved property together with its matching passport", async () => {
    const subject = arbitraryProgram();
    await setPassport(subject, CODE_HASH, binary);
    const { propertyHash } = await provedManifest(subject, "2000002");
    await verify(subject, propertyHash, CODE_HASH, passportPda(subject));
  });

  it("rejects verification when the observed code hash differs", async () => {
    const subject = arbitraryProgram();
    const { propertyHash } = await provedManifest(subject, "2000003");
    await expectError(
      verify(subject, propertyHash, new Uint8Array(32).fill(7)),
      "CodeHashMismatch"
    );
  });

  it("rejects verification when the passport is revoked", async () => {
    const subject = arbitraryProgram();
    await setPassport(subject, CODE_HASH, binary);
    const { propertyHash } = await provedManifest(subject, "2000004");
    await program.methods
      .revokePassport()
      .accountsPartial({
        registry,
        authority: authority.publicKey,
        passport: passportPda(subject),
      })
      .rpc();
    await expectError(
      verify(subject, propertyHash, CODE_HASH, passportPda(subject)),
      "PassportRevoked"
    );
  });

  it("rejects verification when the passport declares another code hash", async () => {
    const subject = arbitraryProgram();
    await setPassport(subject, new Uint8Array(32).fill(5), binary);
    const { propertyHash } = await provedManifest(subject, "2000005");
    await expectError(
      verify(subject, propertyHash, CODE_HASH, passportPda(subject)),
      "CodeHashMismatch"
    );
  });

  it("rejects verification with a passport that belongs to another subject", async () => {
    const subject = arbitraryProgram();
    const other = arbitraryProgram();
    await setPassport(other, CODE_HASH, binary);
    const { propertyHash } = await provedManifest(subject, "2000006");
    await expectError(
      verify(subject, propertyHash, CODE_HASH, passportPda(other)),
      "PassportSubjectMismatch"
    );
  });

  it("rejects verification before the manifest becomes valid", async () => {
    const subject = arbitraryProgram();
    const statement = statementFor(subject, "2000007");
    const propertyHash = propertyHashToPublicKey(statement);
    const from = await slot();
    await signedPublish({
      subject,
      propertyHash,
      artifact: artifactFor(statement, checkerEd.publicKey),
      verdict: { proved: {} },
      validFrom: from.addn(1_000),
      expires: from.addn(20_000),
    }).rpc();
    await expectError(verify(subject, propertyHash), "NotYetValid");
  });

  it("rejects verification after the manifest expired", async () => {
    const subject = arbitraryProgram();
    const statement = statementFor(subject, "2000008");
    const propertyHash = propertyHashToPublicKey(statement);
    const from = await slot();
    // The window has already closed. `validFrom` is 1 rather than `from - 10_000`
    // because a young ledger has fewer than 10 000 slots and the BN subtraction
    // would wrap around to a u64 near 2^64, making the window look inverted.
    await signedPublish({
      subject,
      propertyHash,
      artifact: artifactFor(statement, checkerEd.publicKey),
      verdict: { proved: {} },
      validFrom: new BN(1),
      expires: from,
    }).rpc();
    await expectError(verify(subject, propertyHash), "Expired");
  });

  it("rejects verification of a refuted manifest", async () => {
    const subject = arbitraryProgram();
    const statement = statementFor(subject, "2000009");
    const propertyHash = propertyHashToPublicKey(statement);
    const from = await slot();
    await signedPublish({
      subject,
      propertyHash,
      artifact: artifactFor(statement, checkerEd.publicKey, "refuted"),
      verdict: { refuted: {} },
      validFrom: from,
      expires: from.addn(10_000),
    }).rpc();
    await expectError(verify(subject, propertyHash), "NotProved");
  });

  it("refuses to let another checker overwrite a manifest", async () => {
    const subject = arbitraryProgram();
    const statement = statementFor(subject, "2000010");
    const propertyHash = propertyHashToPublicKey(statement);
    const from = await slot();
    await signedPublish({
      subject,
      propertyHash,
      artifact: artifactFor(statement, checkerEd.publicKey),
      verdict: { proved: {} },
      validFrom: from,
      expires: from.addn(10_000),
    }).rpc();

    await expectError(
      signedPublish({
        subject,
        propertyHash,
        artifact: artifactFor(statement, checker2Ed.publicKey),
        verdict: { proved: {} },
        validFrom: from,
        expires: from.addn(10_000),
        signer: checker2,
        edKey: checker2Ed,
      }).rpc(),
      "ManifestOwnedByOtherChecker"
    );
  });

  it("revokes a manifest and turns it undetermined", async () => {
    const subject = arbitraryProgram();
    const { propertyHash, manifest } = await provedManifest(subject, "2000011");
    await program.methods
      .revokeManifest()
      .accountsPartial({
        registry,
        authority: authority.publicKey,
        checker: authority.publicKey,
        manifest,
      })
      .rpc();

    const record = await program.account.manifest.fetch(manifest);
    assert.ok(record.verdict.undetermined !== undefined);
    await expectError(verify(subject, propertyHash), "NotProved");
  });


});
