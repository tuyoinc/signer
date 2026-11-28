//! tuyo-signer: an offline signer for Tuyo agents.

mod backends;
mod config;
mod error;
mod fsutil;
mod keys;
mod mcp;
mod proxy;
mod request;
mod service;
mod state;
mod submit;
mod touchid;
mod update;

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use serde_json::json;

use backends::{FileBackend, KeyStorage, KeychainBackend, StorageSetting};
use config::{Config, Overrides};
use error::SignerError;
use request::{IdentityInput, MAX_WAIT_MS, SignAndSubmitInput, SignExecutionInput};
use service::{Hooks, Service};
use state::StateStore;
use update::Updater;

#[derive(Parser)]
#[command(
    name = "tuyo-signer",
    version,
    about = "Local signer for Tuyo agents. Signs identity assertions and operation hashes with locally stored keys. Only sign-and-submit, status --check and update use the network."
)]
struct Cli {
    /// Profile name (TUYO_SIGNER_PROFILE, default "default").
    #[arg(long, global = true)]
    profile: Option<String>,
    /// Profile directory (TUYO_SIGNER_DATA_DIR).
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,
    /// Key storage for new signers: auto, keychain or file (TUYO_SIGNER_KEY_STORAGE, default auto).
    #[arg(long, global = true)]
    storage: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the MCP server on stdin and stdout.
    Mcp,
    /// List the profile's signers.
    List,
    /// Show one signer.
    Get { tag: String },
    /// Create a signer, or show the existing one with this tag.
    Create {
        tag: String,
        /// macOS: require Touch ID for every signature. Cannot be changed later.
        #[arg(long)]
        require_touch_id: bool,
    },
    /// Sign a 32-byte hash with personal_sign (EIP-191).
    SignHash {
        /// The signer's address or tag.
        #[arg(long)]
        signer: String,
        /// The 32-byte hash, 0x-prefixed.
        #[arg(long)]
        hash: String,
    },
    /// Print an opaque five-minute identity token for the Tuyo-Agent-Identity header.
    Identity {
        /// The original agent key's tag or address.
        #[arg(long)]
        signer: String,
        /// API issuer override; defaults to TUYO_SIGNER_API_ISSUER or https://api.tuyo.com/.
        #[arg(long)]
        issuer: Option<String>,
        /// API audience override; defaults to TUYO_SIGNER_API_AUDIENCE or issuer + public.
        #[arg(long)]
        audience: Option<String>,
        /// Opaque scope interpreted by the API; all adds no restriction to existing permissions.
        #[arg(long, default_value = "all")]
        scope: String,
        /// Return structured metadata, token and headers instead of only the token.
        #[arg(long)]
        json: bool,
    },
    /// Sign backend-prepared bytes offline. Read {signer, signing} JSON from stdin. Payload meaning is not checked.
    SignExecution,
    /// Sign a backend-prepared execution and submit it to Tuyo's API. Read {signer, signing, wait?, waitMs?, apiBase?} JSON from stdin.
    SignAndSubmit {
        /// Wait up to 10 seconds for the execution to leave submitted. Replaces stdin wait and waitMs.
        #[arg(long, conflicts_with = "no_wait")]
        wait: bool,
        /// Return as soon as the API accepts the submission. Replaces stdin wait and waitMs.
        #[arg(long)]
        no_wait: bool,
        /// Milliseconds to wait, 0 to 15000. Takes precedence over --wait, --no-wait and stdin.
        #[arg(long, value_parser = clap::value_parser!(u64).range(0..=MAX_WAIT_MS))]
        wait_ms: Option<u64>,
        /// API origin; defaults to TUYO_SIGNER_API_ISSUER or https://api.tuyo.com.
        #[arg(long)]
        api_base: Option<String>,
    },
    /// Show version, configuration and update status.
    Status {
        /// Check for a new release now.
        #[arg(long)]
        check: bool,
    },
    /// Install the latest release over this binary.
    Update,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // Errors never include keys, signatures or file contents.
            let _ = writeln!(
                std::io::stderr(),
                "{}",
                json!({"code": error.code, "message": error.message})
            );
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), SignerError> {
    let config = Config::load(Overrides {
        profile: cli.profile,
        data_dir: cli.data_dir,
        storage: cli.storage,
    })?;
    let updater = Updater::from_env();
    let service = Service {
        store: StateStore::new(config.data_dir.clone()),
        storage: KeyStorage {
            keychain: Box::new(KeychainBackend::new(&config.data_dir)),
            file: Box::new(FileBackend::new(config.key_dir.clone())),
            setting: config.storage,
            keychain_usable: Box::new(backends::keychain_usable),
        },
        hooks: Hooks::system(),
    };

    match cli.command {
        Command::Mcp => {
            let server = mcp::Server {
                service: &service,
                updater: &updater,
                profile: config.profile.clone(),
                storage: config.storage.as_str(),
            };
            server
                .run(std::io::stdin().lock(), std::io::stdout().lock())
                .map_err(|_| {
                    SignerError::new("io_error", "The MCP connection closed unexpectedly.")
                })
        }
        Command::List => print(service.list_signers()?),
        Command::Get { tag } => print(service.get_signer(&tag)?),
        Command::Create {
            tag,
            require_touch_id,
        } => print(service.create_signer(&tag, require_touch_id)?),
        Command::SignHash { signer, hash } => print(service.sign_hash(&signer, &hash)?),
        Command::Identity {
            signer,
            issuer,
            audience,
            scope,
            json,
        } => {
            let identity = service.identity(&IdentityInput {
                signer,
                issuer,
                audience,
                scope,
            })?;
            if json {
                print(identity)
            } else {
                println!("{}", identity.token);
                Ok(())
            }
        }
        Command::SignExecution => {
            print(service.sign_execution(&read_input::<SignExecutionInput>()?)?)
        }
        Command::SignAndSubmit {
            wait,
            no_wait,
            wait_ms,
            api_base,
        } => {
            let mut input = read_input::<SignAndSubmitInput>()?;
            if wait || no_wait {
                input.wait = Some(wait);
                input.wait_ms = None;
            }
            if wait_ms.is_some() {
                input.wait_ms = wait_ms;
            }
            if api_base.is_some() {
                input.api_base = api_base;
            }
            print(service.sign_and_submit(&input)?)
        }
        Command::Status { check } => {
            let check_error = if check {
                updater.check(true).err()
            } else {
                None
            };
            let mut status = serde_json::to_value(updater.status()).expect("serializable");
            status["profile"] = json!(config.profile);
            status["dataDirectory"] = json!(config.data_dir);
            status["keyDirectory"] = json!(config.key_dir);
            status["keyStorage"] = json!(config.storage.as_str());
            if config.storage == StorageSetting::Auto {
                status["keychainUsable"] = json!(backends::keychain_usable());
            }
            status["touchIdAvailable"] = json!(touchid::available().is_ok());
            if let Some(error) = check_error {
                status["checkError"] = json!({"code": error.code, "message": error.message});
            }
            print(status)
        }
        Command::Update => match updater.apply()? {
            Some(version) => print(json!({"updated": true, "version": version})),
            None => print(json!({"updated": false, "version": update::VERSION})),
        },
    }
}

fn read_input<T: serde::de::DeserializeOwned>() -> Result<T, SignerError> {
    let mut input = zeroize::Zeroizing::new(String::new());
    std::io::stdin()
        .take(256 * 1024 + 1)
        .read_to_string(&mut input)
        .map_err(|_| {
            SignerError::new("invalid_request", "Could not read request JSON from stdin.")
        })?;
    if input.len() > 256 * 1024 {
        return Err(SignerError::new(
            "invalid_request",
            "Request JSON exceeds 256 KiB.",
        ));
    }
    serde_json::from_str(&input).map_err(|_| {
        SignerError::new(
            "invalid_request",
            "Pass the tool's JSON arguments on stdin. Check the required fields and types.",
        )
    })
}

fn print(value: impl serde::Serialize) -> Result<(), SignerError> {
    println!(
        "{}",
        serde_json::to_string_pretty(&value).expect("serializable")
    );
    Ok(())
}
