//! `checker` — the command line surface.
//!
//! ```text
//!   checker run    --property <file> --subject <path.so> --out <dir> [--key <file>]
//!                  [--assumptions <file>] [--scenario-budget <n>]
//!   checker verify --artifact <file|dir> [--manifest <file>]
//!   checker keygen --out <file> [--force]
//!   checker pubkey --key <file>
//!   checker hash   --property <file> [--assumptions <file>]
//! ```
//!
//! Exit codes: `0` a verdict was reached (proved or refuted) and the files were
//! written; `2` the verdict is undetermined; `1` the checker itself could not
//! do its job. Verification exits `0` only when there is nothing to report.

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{bail, Context, Result};
use sizietlle_checker::{
    artifact_path_in, run, verify, Assumptions, Bundle, CheckerKey, RunRequest, Verdict,
};

const USAGE: &str = "\
sizietlle checker

USAGE:
  checker run    --property <file> --subject <path.so> --out <dir> [options]
  checker verify --artifact <file|dir> [--manifest <file>]
  checker keygen --out <file> [--force]
  checker pubkey --key <file>
  checker hash   --property <file> [--assumptions <file>]

RUN OPTIONS:
  --key <file>            checker ed25519 seed (hex). Default: $CHECKER_KEY_FILE
  --assumptions <file>    stand-alone assumptions JSON, overriding the bundle's
  --scenario-budget <n>   override assumptions.scenarioBudget (changes assumptionsHash)

VERIFY OPTIONS:
  --manifest <file>       manifest snapshot to bind the artifact against

EXIT CODES:
  0  a verdict was reached / verification is clean
  1  the checker failed
  2  verdict is undetermined
";

fn main() -> ExitCode {
    match dispatch() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::from(1)
        }
    }
}

fn dispatch() -> Result<ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = args.first().map(String::as_str) else {
        print!("{USAGE}");
        return Ok(ExitCode::from(1));
    };
    let flags = Flags::parse(&args[1..])?;

    match command {
        "run" => cmd_run(&flags),
        "verify" => cmd_verify(&flags),
        "keygen" => cmd_keygen(&flags),
        "pubkey" => cmd_pubkey(&flags),
        "hash" => cmd_hash(&flags),
        "--help" | "-h" | "help" => {
            print!("{USAGE}");
            Ok(ExitCode::SUCCESS)
        }
        other => bail!("unknown command {other:?}\n\n{USAGE}"),
    }
}

/// Tiny flag parser: `--name value`, no positional arguments, no surprises.
struct Flags {
    values: Vec<(String, String)>,
}

impl Flags {
    /// Flags that stand alone, with no value after them.
    const BARE: &'static [&'static str] = &["force"];

    fn parse(args: &[String]) -> Result<Self> {
        let mut values = Vec::new();
        let mut index = 0;
        while index < args.len() {
            let key = &args[index];
            if !key.starts_with("--") {
                bail!("unexpected argument {key:?}");
            }
            let name = key.trim_start_matches("--").to_string();
            if Self::BARE.contains(&name.as_str()) {
                values.push((name, "true".to_string()));
                index += 1;
                continue;
            }
            let value = args
                .get(index + 1)
                .ok_or_else(|| anyhow::anyhow!("--{name} needs a value"))?;
            values.push((name, value.clone()));
            index += 2;
        }
        Ok(Flags { values })
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.values
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    fn has(&self, name: &str) -> bool {
        self.values.iter().any(|(key, _)| key == name)
    }

    fn required(&self, name: &str) -> Result<&str> {
        self.get(name)
            .ok_or_else(|| anyhow::anyhow!("--{name} is required"))
    }
}


fn load_key(flags: &Flags) -> Result<CheckerKey> {
    let path = flags
        .get("key")
        .map(PathBuf::from)
        .or_else(|| std::env::var("CHECKER_KEY_FILE").ok().map(PathBuf::from));
    match path {
        Some(path) => CheckerKey::load(&path),
        None => bail!(
            "no checker key: pass --key <file> or set CHECKER_KEY_FILE \
             (create one with `checker keygen --out checker.key`)"
        ),
    }
}

fn cmd_run(flags: &Flags) -> Result<ExitCode> {
    let property = PathBuf::from(flags.required("property")?);
    let subject = PathBuf::from(flags.required("subject")?);
    let out = PathBuf::from(flags.required("out")?);
    let key = load_key(flags)?;
    let scenario_budget = match flags.get("scenario-budget") {
        Some(text) => Some(
            text.parse::<u64>()
                .with_context(|| format!("--scenario-budget must be an integer, got {text:?}"))?,
        ),
        None => None,
    };
    let assumptions = flags.get("assumptions").map(PathBuf::from);

    let result = run(&RunRequest {
        property: &property,
        subject: &subject,
        out: &out,
        key,
        scenario_budget,
        assumptions: assumptions.as_deref(),
    })?;

    let artifact = &result.output.artifact;
    println!("subject      {}", result.subject.program_id);
    println!("code hash    {}", result.subject.code_hash_hex);
    println!("check        {}", result.output.check_id);
    println!("reason       {}", result.output.reason);
    println!("verdict      {}", artifact.verdict.as_str());
    for observation in &artifact.observations {
        println!(
            "  {:<18} {:<22} {}",
            observation.scenario_id,
            observation.outcome.as_str(),
            observation.detail
        );
    }
    if let Some(counterexample) = &artifact.counterexample {
        println!(
            "counterexample {}: expected {}, observed {}",
            counterexample.scenario_id, counterexample.expected, counterexample.observed
        );
    }
    println!("artifact     {}", result.files.artifact.display());
    println!("hash         {}", result.files.hash.display());
    println!("signature    {}", result.files.signature.display());
    println!("borsh hash   {}", result.files.borsh_hash.display());
    println!("evidence     {}", result.files.evidence.display());

    Ok(match artifact.verdict {
        Verdict::Undetermined => ExitCode::from(2),
        _ => ExitCode::SUCCESS,
    })
}


fn cmd_verify(flags: &Flags) -> Result<ExitCode> {
    let artifact = artifact_path_in(&PathBuf::from(flags.required("artifact")?));
    let manifest = flags.get("manifest").map(PathBuf::from);

    let report = verify::verify_artifact(&artifact, manifest.as_deref())?;
    println!("artifact     {}", report.artifact_path.display());
    println!("verdict      {}", report.artifact.verdict.as_str());
    println!("hash         {}", report.recomputed_hash);
    if let Some(recorded) = &report.recorded_hash {
        println!("recorded     {recorded}");
    }
    if let Some(borsh) = &report.borsh_hash {
        println!("borsh hash   {borsh}");
    }
    println!(
        "signature    {}",
        if report.signature_verified {
            "verified"
        } else {
            "NOT verified"
        }
    );
    println!(
        "manifest     {}",
        if report.manifest_checked {
            "bound"
        } else {
            "not supplied"
        }
    );

    if report.ok() {
        println!("result       OK");
        Ok(ExitCode::SUCCESS)
    } else {
        for problem in &report.problems {
            println!("problem      {problem}");
        }
        println!("result       FAILED");
        Ok(ExitCode::from(1))
    }
}

fn cmd_keygen(flags: &Flags) -> Result<ExitCode> {
    let path = PathBuf::from(flags.required("out")?);
    if path.exists() && !flags.has("force") {
        bail!(
            "{} already exists; refusing to overwrite a signing key (use --force)",
            path.display()
        );
    }
    let key = CheckerKey::generate()?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(
        &path,
        format!(
            "# Sizietlle checker ed25519 seed (32 bytes, hex). Keep it secret.\n\
             # Register the matching public key with `add_checker` on-chain.\n{}\n",
            key.seed_hex()
        ),
    )?;
    println!("key          {}", path.display());
    println!("ed25519      {}", key.public_hex());
    Ok(ExitCode::SUCCESS)
}

fn cmd_pubkey(flags: &Flags) -> Result<ExitCode> {
    let key = load_key(flags)?;
    println!("{}", key.public_hex());
    Ok(ExitCode::SUCCESS)
}

fn cmd_hash(flags: &Flags) -> Result<ExitCode> {
    let property = PathBuf::from(flags.required("property")?);
    let bundle = Bundle::load(&property)?;
    let assumptions = match flags.get("assumptions") {
        Some(path) => Assumptions::parse(&std::fs::read_to_string(path)?)?,
        None => bundle.assumptions.clone(),
    };
    println!("property statement (canonical)");
    println!("{}", bundle.statement.canonical_json());
    println!("property hash    {}", bundle.statement.hash_hex());
    println!("assumptions hash {}", assumptions.hash_hex());
    let code_hash = bundle
        .statement
        .code_hash()
        .map(|hash| sizietlle_checker::schema::hex_encode(&hash))
        .unwrap_or_default();
    println!("code hash        {code_hash}");
    Ok(ExitCode::SUCCESS)
}
