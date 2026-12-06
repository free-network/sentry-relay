//! An inbox of sealed reports on Freenet. Anyone may drop a report in; only the
//! relay, whose Ed25519 key is the contract's parameters, can take reports out.
//!
//! * **Params**: the relay's Ed25519 verifying key (32 bytes), then the source's
//!   name (1..=[`MAX_SOURCE_LEN`] bytes of `a-z 0-9 . - _`). One relay serves many
//!   sources, each with its own inbox.
//! * **State** and **delta**: the same CBOR [`Inbox`]: sealed reports (opaque to
//!   the contract, 1..=[`MAX_REPORT_LEN`] bytes, identified by their BLAKE3 hash)
//!   and the relay's signed [`Ack`]s. A push is an `Inbox` with only reports, an
//!   ack one with only acks; peers sync with the difference to a [`Summary`].
//! * **Merge**: the union of both sides, then [`Inbox::normalize`]: the
//!   [`MAX_ACKS`] newest acks (by `seq`) are kept, acked reports are dropped, and
//!   at most [`MAX_REPORTS`] reports remain (the smallest ids). Every step is a
//!   function of the set alone, so merging commutes.
//!
//! The cleanup is the relay's acks: it acks every report it has handled, and the
//! report is gone everywhere the ack reaches. A report that comes back after its
//! ack has aged out is handled again (Sentry drops the duplicate by event id).

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use freenet_stdlib::prelude::*;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use std::collections::{BTreeMap, BTreeSet};

/// Longest sealed report: an X-Wing encapsulation (1120 bytes) and a Sentry
/// envelope of ~30 KiB.
pub const MAX_REPORT_LEN: usize = 32 * 1024;
/// Most reports held at once. With [`MAX_REPORT_LEN`] the state stays near 1 MiB,
/// the practical ceiling for a contract state.
pub const MAX_REPORTS: usize = 32;
/// Acks kept, newest first. A report acked by an older ack can come back.
pub const MAX_ACKS: usize = 8;
/// Most report ids in one ack.
pub const MAX_ACK_IDS: usize = 4 * MAX_REPORTS;
/// Longest source name.
pub const MAX_SOURCE_LEN: usize = 48;
/// Domain separation of ack signatures.
pub const ACK_SIGNING_DOMAIN: &[u8] = b"sentry-relay/ack-v1";

pub type Id = [u8; 32];

/// The id of a sealed report.
pub fn report_id(report: &[u8]) -> Id {
    *blake3::hash(report).as_bytes()
}

/// The relay's statement that it has handled these reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ack {
    /// Increases with every ack the relay signs (it uses the time in milliseconds).
    pub seq: u64,
    pub ids: Vec<ByteBuf>,
    pub sig: ByteBuf,
}

impl Ack {
    /// The signed message: domain, the inbox's params (so an ack for one source's
    /// inbox is no ack in another's), `seq` (big-endian), the ids.
    pub fn message(params: &[u8], seq: u64, ids: &[ByteBuf]) -> Vec<u8> {
        let mut m = Vec::with_capacity(ACK_SIGNING_DOMAIN.len() + params.len() + 8 + 32 * ids.len());
        m.extend_from_slice(ACK_SIGNING_DOMAIN);
        m.extend_from_slice(params);
        m.extend_from_slice(&seq.to_be_bytes());
        for id in ids {
            m.extend_from_slice(id);
        }
        m
    }

    pub fn verify(&self, p: &Params) -> Result<(), String> {
        if self.ids.len() > MAX_ACK_IDS {
            return Err(format!("ack lists {} ids, at most {MAX_ACK_IDS}", self.ids.len()));
        }
        if self.ids.iter().any(|id| id.len() != 32) {
            return Err("ack id is not 32 bytes".into());
        }
        let sig = Signature::from_slice(&self.sig).map_err(|e| format!("ack signature: {e}"))?;
        p.relay
            .verify(&Self::message(p.raw, self.seq, &self.ids), &sig)
            .map_err(|_| format!("ack {} is not signed by the relay", self.seq))
    }

    #[cfg(feature = "publisher")]
    pub fn sign(relay: &ed25519_dalek::SigningKey, source: &str, seq: u64, ids: Vec<Id>) -> Self {
        use ed25519_dalek::Signer;
        let ids: Vec<ByteBuf> = ids.into_iter().map(|id| ByteBuf::from(id.to_vec())).collect();
        let sig = relay.sign(&Self::message(&params(&relay.verifying_key(), source), seq, &ids));
        Self {
            seq,
            ids,
            sig: ByteBuf::from(sig.to_bytes().to_vec()),
        }
    }
}

/// The state, and every delta.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inbox {
    #[serde(default)]
    pub reports: Vec<ByteBuf>,
    #[serde(default)]
    pub acks: Vec<Ack>,
}

/// What a peer holds: report ids and ack seqs.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Summary {
    pub ids: Vec<ByteBuf>,
    pub seqs: Vec<u64>,
}

fn other(e: impl ToString) -> ContractError {
    ContractError::Other(e.to_string())
}

fn invalid_update(e: impl ToString) -> ContractError {
    ContractError::InvalidUpdateWithInfo {
        reason: e.to_string(),
    }
}

/// Is `source` a valid source name?
pub fn valid_source(source: &str) -> bool {
    (1..=MAX_SOURCE_LEN).contains(&source.len())
        && source
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_'))
}

/// The params of `source`'s inbox at `relay`. Panics on an invalid source name.
pub fn params(relay: &VerifyingKey, source: &str) -> Vec<u8> {
    assert!(valid_source(source), "invalid source name {source:?}");
    [relay.as_bytes(), source.as_bytes()].concat()
}

/// Parsed params.
pub struct Params<'a> {
    pub relay: VerifyingKey,
    pub source: &'a str,
    pub raw: &'a [u8],
}

impl<'a> Params<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self, String> {
        if raw.len() < 33 {
            return Err(format!("params of {} bytes: a 32-byte key and a source name", raw.len()));
        }
        let relay = VerifyingKey::from_bytes(raw[..32].try_into().expect("32 bytes"))
            .map_err(|e| format!("params: {e}"))?;
        let source = std::str::from_utf8(&raw[32..])
            .ok()
            .filter(|s| valid_source(s))
            .ok_or("params: invalid source name")?;
        Ok(Self { relay, source, raw })
    }
}

impl Inbox {
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.is_empty() {
            return Ok(Self::default());
        }
        ciborium::from_reader(bytes).map_err(|e| format!("not an inbox: {e}"))
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::into_writer(self, &mut out).expect("CBOR into a Vec");
        out
    }

    /// Checks every report's size and every ack's signature.
    pub fn verify(&self, p: &Params) -> Result<(), String> {
        for r in &self.reports {
            if r.is_empty() || r.len() > MAX_REPORT_LEN {
                return Err(format!("report of {} bytes, 1..={MAX_REPORT_LEN} allowed", r.len()));
            }
        }
        self.acks.iter().try_for_each(|a| a.verify(p))
    }

    /// The canonical form of this set of reports and acks (see the crate docs).
    /// Expects [`Self::verify`]d content.
    pub fn normalize(self) -> Self {
        // Newest acks first; one ack per seq (the relay never reuses one; a forged
        // duplicate cannot be signed, so the tie-break is only for determinism).
        let mut acks: BTreeMap<u64, Ack> = BTreeMap::new();
        for a in self.acks {
            match acks.get(&a.seq) {
                Some(have) if have.encode_ids() >= a.encode_ids() => {}
                _ => {
                    acks.insert(a.seq, a);
                }
            }
        }
        let acks: Vec<Ack> = acks.into_values().rev().take(MAX_ACKS).collect();
        let acked: BTreeSet<&[u8]> = acks.iter().flat_map(|a| a.ids.iter().map(|i| &i[..])).collect();
        let mut reports: BTreeMap<Id, ByteBuf> = BTreeMap::new();
        for r in self.reports {
            let id = report_id(&r);
            if !acked.contains(&id[..]) {
                reports.insert(id, r);
            }
        }
        // ponytail: when full, the smallest ids stay (random to senders); a
        // spammer can crowd out real reports until the relay acks the junk.
        let reports = reports.into_values().take(MAX_REPORTS).collect();
        Self { reports, acks }
    }

    pub fn summary(&self) -> Summary {
        Summary {
            ids: self.reports.iter().map(|r| ByteBuf::from(report_id(r).to_vec())).collect(),
            seqs: self.acks.iter().map(|a| a.seq).collect(),
        }
    }

    /// What `summary`'s holder lacks.
    pub fn delta(&self, summary: &Summary) -> Self {
        let ids: BTreeSet<&[u8]> = summary.ids.iter().map(|i| &i[..]).collect();
        let seqs: BTreeSet<u64> = summary.seqs.iter().copied().collect();
        Self {
            reports: self
                .reports
                .iter()
                .filter(|r| !ids.contains(&report_id(r)[..]))
                .cloned()
                .collect(),
            acks: self.acks.iter().filter(|a| !seqs.contains(&a.seq)).cloned().collect(),
        }
    }
}

impl Ack {
    fn encode_ids(&self) -> Vec<u8> {
        self.ids.iter().flat_map(|i| i.iter().copied()).collect()
    }
}

pub struct InboxContract;

#[contract]
impl ContractInterface for InboxContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        let relay = Params::parse(parameters.as_ref()).map_err(other)?;
        let inbox = Inbox::decode(state.as_ref()).map_err(other)?;
        if inbox.verify(&relay).is_err() || inbox.clone().normalize() != inbox {
            return Ok(ValidateResult::Invalid);
        }
        Ok(ValidateResult::Valid)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        let relay = Params::parse(parameters.as_ref()).map_err(other)?;
        let mut merged = Inbox::decode(state.as_ref()).map_err(other)?;
        for update in data {
            let incoming: Vec<&[u8]> = match &update {
                UpdateData::State(s) => vec![s.as_ref()],
                UpdateData::Delta(d) => vec![d.as_ref()],
                UpdateData::StateAndDelta { state, delta } => vec![state.as_ref(), delta.as_ref()],
                _ => return Err(invalid_update("sentry-relay-inbox has no related contracts")),
            };
            for bytes in incoming {
                let inbox = Inbox::decode(bytes).map_err(invalid_update)?;
                inbox.verify(&relay).map_err(invalid_update)?;
                merged.reports.extend(inbox.reports);
                merged.acks.extend(inbox.acks);
            }
        }
        Ok(UpdateModification::valid(State::from(merged.normalize().encode())))
    }

    fn summarize_state(
        _parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        let inbox = Inbox::decode(state.as_ref()).map_err(other)?;
        let mut out = Vec::new();
        ciborium::into_writer(&inbox.summary(), &mut out).map_err(other)?;
        Ok(StateSummary::from(out))
    }

    fn get_state_delta(
        _parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        let inbox = Inbox::decode(state.as_ref()).map_err(other)?;
        let summary: Summary = if summary.as_ref().is_empty() {
            Summary::default()
        } else {
            ciborium::from_reader(summary.as_ref()).map_err(other)?
        };
        Ok(StateDelta::from(inbox.delta(&summary).encode()))
    }
}

/// The committed wasm and key helpers.
#[cfg(feature = "publisher")]
mod publisher {
    use super::*;

    /// The committed, reproducibly built contract wasm (see `build-wasm.sh`).
    pub const CONTRACT_WASM: &[u8] = include_bytes!("../sentry_relay_inbox.wasm");

    /// The wasm's code hash.
    pub fn code_hash() -> CodeHash {
        CodeHash::from_code(CONTRACT_WASM)
    }

    /// `source`'s inbox at `relay` under the contract with `code_hash`.
    pub fn contract_key(relay: &VerifyingKey, source: &str, code_hash: &CodeHash) -> ContractKey {
        let mut h = blake3::Hasher::new();
        h.update(&code_hash[..]);
        h.update(&params(relay, source));
        ContractKey::from_id_and_code(ContractInstanceId::new(*h.finalize().as_bytes()), *code_hash)
    }
}

#[cfg(feature = "publisher")]
pub use publisher::*;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
