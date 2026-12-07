//! `sentry-relay`: keys, deployment and the daemon that forwards reports to Sentry.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use sealed_inbox::node::{Node, REFRESH};
use sealed_inbox::owner::OwnerKey;
use sealed_inbox::{MAX_NAME_LEN, contract, valid_name};
use sentry_relay::relay::{envelope_url, with_dsn};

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
    if !valid_name(name) {
        return Err(format!("source name {name:?}: 1..={MAX_NAME_LEN} bytes of a-z 0-9 . - _"));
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

fn read_key(path: &Path) -> Result<OwnerKey> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let seed: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("{} is not a 32-byte seed", path.display()))?;
    Ok(sentry_relay::relay::key(&seed))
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

async fn connect(url: &str) -> Result<Node> {
    Node::connect(url).await.map_err(|e| anyhow!(e))
}

async fn test(key: &Path, node: &str, source: &str) -> Result<()> {
    if !valid_name(source) {
        bail!("invalid source name {source:?}");
    }
    let address = read_key(key)?.address(source);
    let message = format!("sentry-relay test event {}", now_ms() / 1000);
    let envelope = sentry_relay::event_envelope(serde_json::json!({
        "level": "error",
        "platform": "other",
        "timestamp": now_ms() as f64 / 1000.0,
        "exception": { "values": [{ "type": "SentryRelayTest", "value": message }] },
    }));
    let inbox = connect(node)
        .await?
        .push(&address, &envelope)
        .await
        .map_err(|e| anyhow!("{e} (run `sentry-relay deploy`?)"))?;
    println!("pushed \"{message}\" to {}", inbox.id());
    Ok(())
}

async fn status(c: &Common) -> Result<()> {
    let key = read_key(&c.key)?;
    let mut node = connect(&c.node).await?;
    for s in &c.sources {
        let inbox = node.inbox(&key, &s.name).await.map_err(|e| anyhow!(e))?;
        let sizes: Vec<usize> = inbox.reports.iter().map(|r| r.len()).collect();
        println!(
            "{}: inbox {}, {} pending {:?}, acks {:?}",
            s.name,
            key.inbox_key(&s.name).id(),
            sizes.len(),
            sizes,
            inbox.acks.iter().map(|a| a.seq).collect::<Vec<_>>()
        );
    }
    Ok(())
}

async fn deploy(c: &Common) -> Result<()> {
    let key = read_key(&c.key)?;
    let mut node = connect(&c.node).await?;
    for source in &c.sources {
        let (inbox, pointer) = node.deploy(&key, &source.name).await.map_err(|e| anyhow!(e))?;
        println!("{}: inbox {}, pointer {}", source.name, inbox.id(), pointer.id());
    }
    Ok(())
}

struct Relay {
    key: OwnerKey,
    sources: Vec<Source>,
    http: reqwest::Client,
}

enum Forward {
    /// Sent, or refused for good: ack it.
    Done,
    /// Try again next round.
    Later,
}

impl Relay {
    async fn forward(&self, source: &Source, opened: Result<Vec<u8>, String>) -> Forward {
        let envelope = match opened.and_then(|e| with_dsn(&e, &source.dsn)) {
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
    async fn refresh(&self, node: &mut Node) -> Result<()> {
        for source in &self.sources {
            node.refresh(&self.key, &source.name)
                .await
                .map_err(|e| anyhow!("source {}: {e}", source.name))?;
        }
        Ok(())
    }

    /// Reads every source's inbox (subscribing, so the node keeps it fresh),
    /// forwards every report and acks the handled ones. Returns how many.
    async fn round(&self, node: &mut Node) -> Result<usize> {
        let mut n = 0;
        for source in &self.sources {
            let reports = node.fetch(&self.key, &source.name).await;
            let reports = reports.map_err(|e| anyhow!("source {}: {e}", source.name))?;
            let mut done = Vec::new();
            for (id, opened) in reports {
                if let Forward::Done = self.forward(source, opened).await {
                    done.push(id);
                }
            }
            n += done.len();
            node.ack(&self.key, &source.name, done)
                .await
                .map_err(|e| anyhow!("source {}: {e}", source.name))?;
        }
        Ok(n)
    }
}

async fn run(c: &Common, interval: u64) -> Result<()> {
    let key = read_key(&c.key)?;
    let mut names = std::collections::HashSet::new();
    for s in &c.sources {
        if !names.insert(&s.name) {
            bail!("source {} is given twice", s.name);
        }
        tracing::info!(source = s.name, inbox = %key.inbox_key(&s.name).id(), "relaying");
    }
    let relay = Relay {
        key,
        sources: c.sources.clone(),
        http: reqwest::Client::builder().timeout(Duration::from_secs(30)).build()?,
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
            println!("{}", contract::code_hash().encode());
            Ok(())
        }
        Command::Keygen { key } => keygen(&key),
        Command::Address { key, source } => {
            if !valid_name(&source) {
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
