//! `sentry-relay`: keys, deployment and the daemon that forwards reports to Sentry.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use ed25519_dalek::Signer;
use freenet_migrate::pointer::{PointerRecord, pointer_params, pointer_signing_message};
use freenet_stdlib::client_api::{ClientRequest, ContractRequest, ContractResponse, HostResponse, WebApi};
use freenet_stdlib::prelude::*;
use sentry_relay::relay::{RelayKey, envelope_url};
use sentry_relay::{APP_ID, Inbox, envelope_dsn, inbox};

/// The frozen canonical pointer contract (freenet-migrate, LGPL-3.0-only).
const POINTER_WASM: &[u8] = include_bytes!("../../vendor/pointer-v1.wasm");
const DEFAULT_NODE: &str = "ws://127.0.0.1:7509/v1/contract/command?encodingProtocol=native";

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Args)]
struct Common {
    /// The relay's secret seed (from `keygen`).
    #[arg(long, env = "SENTRY_RELAY_KEY")]
    key: PathBuf,
    /// WebSocket API of the Freenet node.
    #[arg(long, env = "SENTRY_RELAY_NODE", default_value = DEFAULT_NODE)]
    node: String,
}

#[derive(Subcommand)]
enum Command {
    /// Write a new secret seed (refuses to overwrite) and print the relay address.
    Keygen { key: PathBuf },
    /// Print the relay address apps are built with.
    Address { key: PathBuf },
    /// PUT the inbox contract and point the relay's pointer at it.
    Deploy(Common),
    /// Forward reports from the inbox to Sentry, and ack them.
    Run {
        #[command(flatten)]
        common: Common,
        /// DSNs whose envelopes are forwarded (comma-separated); any other is dropped.
        #[arg(long, env = "SENTRY_RELAY_ALLOW_DSN", value_delimiter = ',', required = true)]
        allow_dsn: Vec<String>,
        /// Seconds between reads of the inbox.
        #[arg(long, env = "SENTRY_RELAY_INTERVAL", default_value_t = 30)]
        interval: u64,
    },
}

fn read_key(path: &Path) -> Result<RelayKey> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let seed: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("{} is not a 32-byte seed", path.display()))?;
    Ok(RelayKey::from_seed(&seed))
}

fn keygen(path: &Path) -> Result<()> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| anyhow!("randomness: {e}"))?;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    use std::io::Write;
    opts.open(path)
        .with_context(|| format!("creating {}", path.display()))?
        .write_all(&seed)?;
    println!("{}", RelayKey::from_seed(&seed).address().encode());
    Ok(())
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("after 1970").as_millis() as u64
}

async fn connect(url: &str) -> Result<WebApi> {
    let (ws, _) = tokio::time::timeout(Duration::from_secs(10), tokio_tungstenite::connect_async(url))
        .await
        .map_err(|_| anyhow!("connecting to {url} timed out"))?
        .with_context(|| format!("connecting to {url}"))?;
    Ok(WebApi::start(ws))
}

/// Sends `req` and waits for the response `pick` accepts, skipping others
/// (update notifications of the subscription).
async fn call<T>(
    api: &mut WebApi,
    what: &str,
    req: ClientRequest<'static>,
    pick: impl Fn(HostResponse) -> Option<T>,
) -> Result<T> {
    api.send(req).await.map_err(|e| anyhow!("sending {what}: {e}"))?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(90);
    loop {
        let r = tokio::time::timeout_at(deadline, api.recv())
            .await
            .map_err(|_| anyhow!("{what} timed out"))?
            .map_err(|e| anyhow!("{what} failed: {e}"))?;
        if let Some(t) = pick(r) {
            return Ok(t);
        }
    }
}

async fn put(api: &mut WebApi, code: &[u8], params: Vec<u8>, state: Vec<u8>) -> Result<ContractKey> {
    let code = Arc::new(ContractCode::from(code.to_vec()));
    let params = Parameters::from(params);
    let key = ContractKey::from_params_and_code(&params, &*code);
    let req = ClientRequest::ContractOp(ContractRequest::Put {
        contract: ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(code, params))),
        state: WrappedState::new(state),
        related_contracts: Default::default(),
        subscribe: false,
        blocking_subscribe: false,
    });
    call(api, &format!("PUT {}", key.id()), req, |r| match r {
        HostResponse::ContractResponse(ContractResponse::PutResponse { key: k }) if k == key => Some(()),
        _ => None,
    })
    .await?;
    Ok(key)
}

async fn deploy(c: &Common) -> Result<()> {
    let key = read_key(&c.key)?;
    let vk = key.signing.verifying_key();
    let mut api = connect(&c.node).await?;
    let inbox_key = put(&mut api, inbox::CONTRACT_WASM, vk.as_bytes().to_vec(), Inbox::default().encode()).await?;
    println!("inbox   {}", inbox_key.id());
    // Seconds since 1970: increases with every deploy, fits u32 until 2106.
    let version = (now_ms() / 1000) as u32;
    let code_hash = *inbox::code_hash();
    let params = pointer_params(&vk, APP_ID).map_err(|e| anyhow!("pointer params: {e}"))?;
    let signature = key.signing.sign(&pointer_signing_message(&params, version, &code_hash)).to_bytes();
    let record = PointerRecord { version, code_hash, signature };
    let pointer = put(&mut api, POINTER_WASM, params, record.encode().to_vec()).await?;
    println!("pointer {} (version {version})", pointer.id());
    Ok(())
}

struct Relay {
    key: RelayKey,
    inbox: ContractKey,
    allow: HashSet<String>,
    http: reqwest::Client,
    last_seq: u64,
}

enum Forward {
    /// Sent, or refused for good: ack it.
    Done,
    /// Try again next round.
    Later,
}

impl Relay {
    async fn forward(&self, report: &[u8]) -> Forward {
        let envelope = match self.key.open(report) {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!("dropping a report: {e}");
                return Forward::Done;
            }
        };
        let Some(dsn) = envelope_dsn(&envelope).filter(|d| self.allow.contains(d)) else {
            tracing::warn!("dropping an envelope for a DSN not allowed");
            return Forward::Done;
        };
        let url = match envelope_url(&dsn) {
            Ok(u) => u,
            Err(e) => {
                tracing::warn!("dropping an envelope: {e}");
                return Forward::Done;
            }
        };
        let sent = self
            .http
            .post(&url)
            .header("content-type", "application/x-sentry-envelope")
            .body(envelope)
            .send()
            .await;
        match sent {
            Ok(r) if r.status().is_success() => Forward::Done,
            Ok(r) if r.status().is_client_error() && r.status().as_u16() != 429 => {
                tracing::warn!("Sentry refused an envelope: {}", r.status());
                Forward::Done
            }
            Ok(r) => {
                tracing::warn!("Sentry answered {}; retrying later", r.status());
                Forward::Later
            }
            Err(e) => {
                tracing::warn!("posting to Sentry: {e}; retrying later");
                Forward::Later
            }
        }
    }

    /// Reads the inbox (subscribing, so the node keeps it fresh), forwards every
    /// report and acks the handled ones. Returns how many were handled.
    async fn round(&mut self, api: &mut WebApi) -> Result<usize> {
        let id = *self.inbox.id();
        let req = ClientRequest::ContractOp(ContractRequest::Get {
            key: id,
            return_contract_code: false,
            subscribe: true,
            blocking_subscribe: false,
        });
        let state = call(api, &format!("GET {id}"), req, |r| match r {
            HostResponse::ContractResponse(ContractResponse::GetResponse { key, state, .. })
                if *key.id() == id =>
            {
                Some(Ok(state.to_vec()))
            }
            HostResponse::ContractResponse(ContractResponse::NotFound { instance_id }) if instance_id == id => {
                Some(Err(anyhow!("inbox {id} not found; run `sentry-relay deploy`")))
            }
            _ => None,
        })
        .await??;
        let pending = Inbox::decode(&state).map_err(|e| anyhow!("inbox state: {e}"))?;
        let mut done = Vec::new();
        for report in &pending.reports {
            if let Forward::Done = self.forward(report).await {
                done.push(inbox::report_id(report));
            }
        }
        if done.is_empty() {
            return Ok(0);
        }
        self.last_seq = now_ms().max(self.last_seq + 1);
        let n = done.len();
        let delta = Inbox {
            reports: vec![],
            acks: vec![inbox::Ack::sign(&self.key.signing, self.last_seq, done)],
        };
        let req = ClientRequest::ContractOp(ContractRequest::Update {
            key: self.inbox,
            data: UpdateData::Delta(StateDelta::from(delta.encode())),
        });
        call(api, &format!("UPDATE {id}"), req, |r| match r {
            HostResponse::ContractResponse(ContractResponse::UpdateResponse { key, .. }) if *key.id() == id => {
                Some(())
            }
            _ => None,
        })
        .await?;
        Ok(n)
    }
}

async fn run(c: &Common, allow: Vec<String>, interval: u64) -> Result<()> {
    let key = read_key(&c.key)?;
    let vk = key.signing.verifying_key();
    let mut relay = Relay {
        inbox: inbox::contract_key(&vk, &inbox::code_hash()),
        key,
        allow: allow.into_iter().map(|d| d.trim().to_owned()).collect(),
        http: reqwest::Client::builder().timeout(Duration::from_secs(30)).build()?,
        last_seq: 0,
    };
    tracing::info!(inbox = %relay.inbox.id(), "relaying");
    let mut api = None;
    loop {
        let result = async {
            if api.is_none() {
                api = Some(connect(&c.node).await?);
            }
            relay.round(api.as_mut().expect("connected")).await
        }
        .await;
        match result {
            Ok(0) => {}
            Ok(n) => tracing::info!("forwarded and acked {n} reports"),
            Err(e) => {
                tracing::warn!("{e:#}");
                api = None;
            }
        }
        tokio::time::sleep(Duration::from_secs(interval)).await;
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    match Cli::parse().command {
        Command::Keygen { key } => keygen(&key),
        Command::Address { key } => {
            println!("{}", read_key(&key)?.address().encode());
            Ok(())
        }
        Command::Deploy(c) => deploy(&c).await,
        Command::Run { common, allow_dsn, interval } => {
            if allow_dsn.iter().all(|d| d.trim().is_empty()) {
                bail!("--allow-dsn is empty");
            }
            run(&common, allow_dsn, interval).await
        }
    }
}
