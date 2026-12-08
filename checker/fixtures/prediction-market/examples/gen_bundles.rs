//! Generates the checker's fixture bundles for this program.
//!
//! Run it from the fixture crate directory:
//!
//! ```text
//!   cd checker/fixtures/prediction-market && cargo run --example gen_bundles
//! ```
//!
//! It is a *fixture* generator, not part of the checker: it knows this market's
//! account layout and derives the vault PDA, and the checker only ever sees the
//! resulting JSON.

use std::fs;
use std::path::Path;

use solana_program::pubkey::Pubkey;

/// Program id the bundles deploy the fixture at: the pubkey of the keypair
/// `cargo build-sbf` produced next to the `.so`, so the bundles always name the
/// deployment the bytecode belongs to. Falls back to a fixed id when the crate
/// has not been built yet.
const FALLBACK_PROGRAM_ID: &str = "4Zr8dKPFSk758zPaJFypHPHbvftxrzpSCAj13yyPp2Ud";
/// Market account address (owned by the program, arbitrary).
const MARKET: &str = "ARzjkukAVPg7w9deZHdQu472RNRmB6WpNW9P2xicTd6f";
/// Seed of the redeeming winner: a real signer the checker can sign for.
const WINNER_SEED: &str = "92bd432f5166d521d13e2ff981f2578dad95ba45031c2b537671526f321883cd";
const SYSTEM_PROGRAM: &str = "11111111111111111111111111111111";

/// Declared payouts of the fixture market.
const PAYOUT_TRUE: u64 = 1_000_000;
const PAYOUT_FALSE: u64 = 0;

const MARKET_LAMPORTS: u64 = 2_000_000;
const VAULT_LAMPORTS: u64 = 10_000_000;
/// Still rent-exempt, but below the declared payout.
const VAULT_LAMPORTS_SHORT: u64 = 900_000;
const WINNER_LAMPORTS: u64 = 1_000_000;

fn main() {
    let program_id = deploy_program_id();
    let market: Pubkey = MARKET.parse().expect("market address");
    let (vault, bump) = Pubkey::find_program_address(&[b"vault", market.as_ref()], &program_id);
    println!("program {program_id}");
    println!("market  {market}");
    println!("vault   {vault} (bump {bump})");

    let out = Path::new("bundles");
    fs::create_dir_all(out).expect("bundles directory");

    let payout_floor = bundle(
        &statement(&program_id, PAYOUT_TRUE, PAYOUT_FALSE),
        "payout_floor",
        &[
            scenario(
                "payout/true",
                "true",
                market_data(1, 1, PAYOUT_TRUE, PAYOUT_FALSE, 0),
                VAULT_LAMPORTS,
                &vault,
                &program_id,
            ),
            scenario(
                "payout/false",
                "false",
                market_data(1, 0, PAYOUT_TRUE, PAYOUT_FALSE, 0),
                VAULT_LAMPORTS,
                &vault,
                &program_id,
            ),
        ],
    );
    fs::write(out.join("payout-floor.json"), payout_floor).expect("write payout-floor");

    let payout_exact = bundle(
        &statement(&program_id, PAYOUT_TRUE, PAYOUT_FALSE),
        "payout_exact",
        &[
            scenario(
                "payout/true",
                "true",
                market_data(1, 1, PAYOUT_TRUE, PAYOUT_FALSE, 0),
                VAULT_LAMPORTS,
                &vault,
                &program_id,
            ),
            scenario(
                "payout/false",
                "false",
                market_data(1, 0, PAYOUT_TRUE, PAYOUT_FALSE, 0),
                VAULT_LAMPORTS,
                &vault,
                &program_id,
            ),
        ],
    );
    fs::write(out.join("payout-exact.json"), payout_exact).expect("write payout-exact");

    // The program refuses this one: the position was already redeemed.
    let rejection = bundle(
        &statement(&program_id, PAYOUT_TRUE, PAYOUT_FALSE),
        "payout_floor",
        &[scenario(
            "redeem/already-claimed",
            "true",
            market_data(1, 1, PAYOUT_TRUE, PAYOUT_FALSE, 1),
            VAULT_LAMPORTS,
            &vault,
            &program_id,
        )],
    );
    fs::write(out.join("rejection.json"), rejection).expect("write rejection");

    // The vault cannot cover the payout: unavailable, not a logic error.
    let unavailable = bundle(
        &statement(&program_id, PAYOUT_TRUE, PAYOUT_FALSE),
        "payout_floor",
        &[scenario(
            "redeem/underfunded-vault",
            "true",
            market_data(1, 1, PAYOUT_TRUE, PAYOUT_FALSE, 0),
            VAULT_LAMPORTS_SHORT,
            &vault,
            &program_id,
        )],
    );
    fs::write(out.join("unavailable.json"), unavailable).expect("write unavailable");

    println!("bundles written to {}/", out.display());
}

/// `[tag, resolved, outcome, payout_true, payout_false, claimed]`
fn market_data(resolved: u8, outcome: u8, payout_true: u64, payout_false: u64, claimed: u8) -> String {
    format!(
        r#"[{{"u8": [7, {resolved}, {outcome}]}}, {{"u64le": [{payout_true}, {payout_false}]}}, {{"u8": [{claimed}]}}]"#
    )
}


fn statement(program_id: &Pubkey, payout_true: u64, payout_false: u64) -> String {
    format!(
        r#"{{
      "schemaVersion": 1,
      "subjectProgram": "{program_id}",
      "codeHash": "{code_hash}",
      "property": {{
        "kind": "payout_model",
        "model": {{
          "kind": "binary",
          "payoutIfTrue": "{payout_true}",
          "payoutIfFalse": "{payout_false}"
        }}
      }}
    }}"#,
        code_hash = code_hash()
    )
}

fn scenario(
    id: &str,
    branch: &str,
    market_data: String,
    vault_lamports: u64,
    vault: &Pubkey,
    program_id: &Pubkey,
) -> String {
    format!(
        r#"{{
      "id": "{id}",
      "branch": "{branch}",
      "accounts": [
        {{
          "name": "market",
          "address": "{MARKET}",
          "lamports": {MARKET_LAMPORTS},
          "owner": "{program}",
          "data": {market_data}
        }},
        {{
          "name": "vault",
          "address": "{vault}",
          "lamports": {vault_lamports},
          "owner": "{SYSTEM_PROGRAM}"
        }},
        {{
          "name": "winner",
          "seed": "{WINNER_SEED}",
          "lamports": {WINNER_LAMPORTS},
          "owner": "{SYSTEM_PROGRAM}"
        }}
      ],
      "instruction": {{
        "accounts": [
          {{ "account": "market", "writable": true }},
          {{ "account": "vault", "writable": true }},
          {{ "account": "winner", "writable": true, "signer": true }},
          {{ "account": "system_program" }}
        ],
        "data": [{{ "u8": [1] }}]
      }},
      "payoutSource": "vault",
      "payoutSink": "winner"
    }}"#,
        program = program_id
    )
}

fn bundle(statement: &str, check: &str, scenarios: &[String]) -> String {
    format!(
        r#"{{
  "notes": "Generated by fixtures/prediction-market/examples/gen_bundles.rs - do not edit by hand.",
  "statement": {statement},
  "check": {{ "kind": "{check}" }},
  "scenarios": [
    {}
  ]
}}
"#,
        scenarios.join(",\n    ")
    )
}

/// sha256 of the built `.so`, so the statement names exactly one deployment.
fn code_hash() -> String {
    let path = Path::new("target/deploy/prediction_market.so");
    match fs::read(path) {
        Ok(bytes) => hex(&solana_program::hash::hash(&bytes).to_bytes()),
        Err(_) => {
            eprintln!("warning: {path:?} not built yet; codeHash is a placeholder");
            "00".repeat(31) + "ff"
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Reads the deploy keypair `cargo build-sbf` writes next to the `.so` and takes
/// its public half (the last 32 of the 64 secret-key bytes), so the bundles name
/// the keypair the bytecode is really deployed with.
fn deploy_program_id() -> Pubkey {
    let path = Path::new("target/deploy/prediction_market-keypair.json");
    match fs::read_to_string(path) {
        Ok(text) => {
            let bytes = parse_byte_array(&text)
                .unwrap_or_else(|e| panic!("cannot parse {}: {e}", path.display()));
            if bytes.len() != 64 {
                panic!("{} must hold 64 bytes, found {}", path.display(), bytes.len());
            }
            let mut public = [0u8; 32];
            public.copy_from_slice(&bytes[32..]);
            Pubkey::new_from_array(public)
        }
        Err(_) => {
            eprintln!("warning: {path:?} missing; falling back to {FALLBACK_PROGRAM_ID}");
            FALLBACK_PROGRAM_ID.parse().expect("fallback program id")
        }
    }
}

/// `[1,2,3]` -> `vec![1, 2, 3]`, without pulling a JSON dependency into the
/// fixture just for one keypair file.
fn parse_byte_array(text: &str) -> Result<Vec<u8>, String> {
    let inner = text
        .trim()
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .ok_or("expected a bracketed array")?;
    inner
        .split(',')
        .map(|item| {
            item.trim()
                .parse::<u8>()
                .map_err(|e| format!("bad byte {item:?}: {e}"))
        })
        .collect()
}
