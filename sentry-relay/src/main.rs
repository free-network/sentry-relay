//! `sentry-relay`: keys, deployment and the daemon that forwards reports to Sentry.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use ed25519_dalek::Signer;
use freenet_migrate::pointer::{PointerRecord, pointer_params, pointer_signing_message};
use freenet_stdlib::client_api::{ClientRequest, ContractRequest, ContractResponse, HostResponse, WebApi};
use freenet_stdlib::prelude::*;
use sentry_relay::relay::{RelayKey, envelope_url, with_dsn};
use sentry_relay::{Inbox, app_id, inbox};

/// The frozen canonical pointer contract (freenet-migrate, LGPL-3.0-only).
const POINTER_WASM: &[u8] = include_bytes!("../../vendor/pointer-v1.wasm");
const DEFAULT_NODE: &str = "ws://127.0.0.1:7509/v1/contract/command?encodingProtocol=native";

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// A source and the DSN its reports go to: `name=dsn`.
#[derive(Clone)]
struct Source {
    name: String,
    dsn: String,
}

fn parse_source(s: &str) -> Result<Source, String> {
    let (name, dsn) = s.split_once('=').ok_or("expected <name>=<dsn>")?;
    let (name, dsn) = (name.trim(), dsn.trim());
    if !inbox::valid_source(name) {
        return Err(format!(
            "source name {name:?}: 1..={} bytes of a-z 0-9 . - _",
            inbox::MAX_SOURCE_LEN
        ));
    }
    envelope_url(dsn)?;
    Ok(Source { name: name.into(), dsn: dsn.into() })
}

#[derive(clap::Args)]
struct Common {
    /// The relay's secret seed (from `keygen`).
    #[arg(long, env = "SENTRY_RELAY_KEY")]
    key: PathBuf,
    /// WebSocket API of the Freenet node.
    #[arg(long, env = "SENTRY_RELAY_NODE", default_value = DEFAULT_NODE)]
    node: String,
    /// The sources, `name=dsn`: each gets an inbox, and its reports go to its DSN.
    /// Repeat the flag, or separate them with commas in the variable.
    #[arg(long = "source", env = "SENTRY_RELAY_SOURCES", value_delimiter = ',', value_parser = parse_source, required = true)]
    sources: Vec<Source>,
}

#[derive(Subcommand)]
enum Command {
    /// Print the committed inbox wasm's code hash.
    CodeHash,
    /// Write a new secret seed (refuses to overwrite).
    Keygen { key: PathBuf },
    /// Print the address a source's app is built with.
    Address { key: PathBuf, source: String },
    /// PUT every source's inbox contract and point its pointer at it.
    Deploy(Common),
    /// Send a test event as `source`'s app would: resolve its pointer, seal, push.
    Test {
        #[arg(long, env = "SENTRY_RELAY_KEY")]
        key: PathBuf,
        #[arg(long, env = "SENTRY_RELAY_NODE", default_value = DEFAULT_NODE)]
        node: String,
        source: String,
    },
    /// Show each source's inbox: pending reports and kept acks.
    Status(Common),
    /// Forward reports from every source's inbox to its DSN, and ack them.
    Run {
        #[command(flatten)]
        common: Common,
        /// Seconds between reads of the inboxes.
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
    eprintln!("wrote {}; `sentry-relay address` prints a source's address", path.display());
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

async fn test(key: &Path, node: &str, source: &str) -> Result<()> {
    if !inbox::valid_source(source) {
        bail!("invalid source name {source:?}");
    }
    let address = read_key(key)?.address(source);
    let mut api = connect(node).await?;
    let pointer = address.pointer_id();
    let req = ClientRequest::ContractOp(ContractRequest::Get {
        key: pointer,
        return_contract_code: false,
        subscribe: false,
        blocking_subscribe: false,
    });
    let state = call(&mut api, &format!("GET {pointer}"), req, |r| match r {
        HostResponse::ContractResponse(ContractResponse::GetResponse { key, state, .. }) if *key.id() == pointer => {
            Some(Ok(state.to_vec()))
        }
        HostResponse::ContractResponse(ContractResponse::NotFound { instance_id }) if instance_id == pointer => {
            Some(Err(anyhow!("pointer {pointer} not found; run `sentry-relay deploy`")))
        }
        _ => None,
    })
    .await??;
    let inbox_key = address.inbox_key(&state).map_err(|e| anyhow!(e))?;
    let message = format!("sentry-relay test event {}", now_ms() / 1000);
    let envelope = sentry_relay::event_envelope(serde_json::json!({
        "level": "error",
        "platform": "other",
        "timestamp": now_ms() as f64 / 1000.0,
        "exception": { "values": [{ "type": "SentryRelayTest", "value": message }] },
    }));
    let delta = address.push(&envelope).map_err(|e| anyhow!(e))?;
    let id = *inbox_key.id();
    let req = ClientRequest::ContractOp(ContractRequest::Update {
        key: inbox_key,
        data: UpdateData::Delta(StateDelta::from(delta)),
    });
    call(&mut api, &format!("UPDATE {id}"), req, |r| match r {
        HostResponse::ContractResponse(ContractResponse::UpdateResponse { key, .. }) if *key.id() == id => Some(()),
        _ => None,
    })
    .await?;
    println!("pushed \"{message}\" to {id}");
    Ok(())
}

async fn get_inbox(api: &mut WebApi, key: &ContractKey) -> Result<Inbox> {
    let id = *key.id();
    let req = ClientRequest::ContractOp(ContractRequest::Get {
        key: id,
        return_contract_code: false,
        subscribe: false,
        blocking_subscribe: false,
    });
    let state = call(api, &format!("GET {id}"), req, |r| match r {
        HostResponse::ContractResponse(ContractResponse::GetResponse { key, state, .. }) if *key.id() == id => {
            Some(Ok(state.to_vec()))
        }
        HostResponse::ContractResponse(ContractResponse::NotFound { instance_id }) if instance_id == id => {
            Some(Err(anyhow!("inbox {id} not found; run `sentry-relay deploy`")))
        }
        _ => None,
    })
    .await??;
    Inbox::decode(&state).map_err(|e| anyhow!("inbox state: {e}"))
}

async fn status(c: &Common) -> Result<()> {
    let vk = read_key(&c.key)?.signing.verifying_key();
    let mut api = connect(&c.node).await?;
    for s in &c.sources {
        let key = inbox::contract_key(&vk, &s.name, &inbox::code_hash());
        let inbox = get_inbox(&mut api, &key).await?;
        let sizes: Vec<usize> = inbox.reports.iter().map(|r| r.len()).collect();
        println!(
            "{}: inbox {}, {} pending {:?}, acks {:?}",
            s.name,
            key.id(),
            sizes.len(),
            sizes,
            inbox.acks.iter().map(|a| a.seq).collect::<Vec<_>>()
        );
    }
    Ok(())
}

async fn deploy(c: &Common) -> Result<()> {
    let key = read_key(&c.key)?;
    let vk = key.signing.verifying_key();
    let mut api = connect(&c.node).await?;
    // Seconds since 1970: increases with every deploy, fits u32 until 2106.
    let version = (now_ms() / 1000) as u32;
    let code_hash = *inbox::code_hash();
    for source in &c.sources {
        let params = inbox::params(&vk, &source.name);
        let inbox_key = put(&mut api, inbox::CONTRACT_WASM, params, Inbox::default().encode()).await?;
        let params = pointer_params(&vk, &app_id(&source.name)).map_err(|e| anyhow!("pointer params: {e}"))?;
        let signature = key.signing.sign(&pointer_signing_message(&params, version, &code_hash)).to_bytes();
        let record = PointerRecord { version, code_hash, signature };
        let pointer = put(&mut api, POINTER_WASM, params, record.encode().to_vec()).await?;
        println!("{}: inbox {}, pointer {} (version {version})", source.name, inbox_key.id(), pointer.id());
    }
    Ok(())
}

/// How often the relay re-announces its inboxes. Its node's copy can go stale (a
/// subscription that lapsed silently on prod, 2026-12-06): reconnecting and re-PUTting
/// the inbox picks the network's reports up again.
const REFRESH: Duration = Duration::from_secs(600);

struct Relay {
    key: RelayKey,
    /// Each source with its inbox.
    sources: Vec<(Source, ContractKey)>,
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
    async fn forward(&self, source: &Source, report: &[u8]) -> Forward {
        let envelope = match self.key.open(&source.name, report).and_then(|e| with_dsn(&e, &source.dsn)) {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!(source = source.name, "dropping a report: {e}");
                return Forward::Done;
            }
        };
        let url = envelope_url(&source.dsn).expect("checked when parsing the source");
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
                tracing::warn!(source = source.name, "Sentry refused an envelope: {}", r.status());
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

    /// PUT every inbox again with the node's current state (a merge: nothing is lost).
    async fn refresh(&self, api: &mut WebApi) -> Result<()> {
        let vk = self.key.signing.verifying_key();
        for (source, key) in &self.sources {
            let state = get_inbox(api, key).await?;
            put(api, inbox::CONTRACT_WASM, inbox::params(&vk, &source.name), state.encode()).await?;
        }
        Ok(())
    }

    /// Reads every source's inbox, forwards and acks. Returns how many were handled.
    async fn round(&mut self, api: &mut WebApi) -> Result<usize> {
        let mut n = 0;
        for i in 0..self.sources.len() {
            let (source, inbox) = self.sources[i].clone();
            n += self
                .source_round(api, &source, inbox)
                .await
                .with_context(|| format!("source {}", source.name))?;
        }
        Ok(n)
    }

    /// Reads `source`'s inbox (subscribing, so the node keeps it fresh), forwards
    /// every report and acks the handled ones.
    async fn source_round(&mut self, api: &mut WebApi, source: &Source, inbox_key: ContractKey) -> Result<usize> {
        let id = *inbox_key.id();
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
            if let Forward::Done = self.forward(source, report).await {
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
            acks: vec![inbox::Ack::sign(&self.key.signing, &source.name, self.last_seq, done)],
        };
        let req = ClientRequest::ContractOp(ContractRequest::Update {
            key: inbox_key,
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

async fn run(c: &Common, interval: u64) -> Result<()> {
    let key = read_key(&c.key)?;
    let vk = key.signing.verifying_key();
    let mut names = std::collections::HashSet::new();
    let sources = c
        .sources
        .iter()
        .map(|s| {
            if !names.insert(&s.name) {
                bail!("source {} is given twice", s.name);
            }
            let inbox = inbox::contract_key(&vk, &s.name, &inbox::code_hash());
            tracing::info!(source = s.name, inbox = %inbox.id(), "relaying");
            Ok((s.clone(), inbox))
        })
        .collect::<Result<_>>()?;
    let mut relay = Relay {
        key,
        sources,
        http: reqwest::Client::builder().timeout(Duration::from_secs(30)).build()?,
        last_seq: 0,
    };
    let mut api = None;
    let mut refreshed = tokio::time::Instant::now();
    loop {
        if refreshed.elapsed() >= REFRESH {
            // A new connection subscribes anew.
            api = None;
        }
        let result = async {
            if api.is_none() {
                let mut fresh = connect(&c.node).await?;
                if refreshed.elapsed() >= REFRESH {
                    relay.refresh(&mut fresh).await?;
                    refreshed = tokio::time::Instant::now();
                }
                api = Some(fresh);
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
        Command::CodeHash => {
            println!("{}", inbox::code_hash().encode());
            Ok(())
        }
        Command::Keygen { key } => keygen(&key),
        Command::Address { key, source } => {
            if !inbox::valid_source(&source) {
                bail!("invalid source name {source:?}");
            }
            println!("{}", read_key(&key)?.address(&source).encode());
            Ok(())
        }
        Command::Deploy(c) => deploy(&c).await,
        Command::Status(c) => status(&c).await,
        Command::Test { key, node, source } => test(&key, &node, &source).await,
        Command::Run { common, interval } => run(&common, interval).await,
    }
}
