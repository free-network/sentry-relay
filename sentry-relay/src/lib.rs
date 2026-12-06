//! Sentry for Freenet web apps.
//!
//! A web app on Freenet runs in the node's sandbox and can only talk to the node,
//! so it cannot reach sentry.io. With this crate it seals each Sentry envelope to
//! a relay (HPKE, RFC 9180, with the X-Wing KEM: X25519 + ML-KEM-768, a fresh
//! ephemeral key per report) and drops it into the relay's inbox contract
//! ([`sentry_relay_inbox`]). The relay daemon (`sentry-relay run`) opens the
//! reports, forwards the envelopes of the DSNs it allows to Sentry and acks them,
//! which removes them from the inbox.
//!
//! One relay serves many **sources** (apps), each with its own inbox and its own
//! Sentry DSN, which only the relay knows: apps send envelopes without a DSN and
//! the relay routes each source's reports to that source's DSN.
//!
//! An app knows one public [`Address`]: its source name, the relay's Ed25519 key
//! and its X-Wing public key. The inbox's code hash comes from the source's
//! pointer contract (freenet-migrate's frozen pointer, `app_id`
//! `sentry-relay.<source>`), so the relay can move to a new inbox contract
//! without rebuilding its apps.
//!
//! Client side, per report: [`event_envelope`] → [`Address::push`] → an UPDATE of
//! the [`Address::inbox_key`] resolved from the pointer at [`Address::pointer_id`].
//! In a browser app, feature `browser` does all of it: `browser::install` captures
//! panics and uncaught errors, builds the events ([`event`]) and delivers them.

pub mod event;
#[cfg(all(feature = "browser", target_arch = "wasm32"))]
pub mod browser;

use ed25519_dalek::VerifyingKey;
use freenet_migrate::driver::Step;
use freenet_migrate::pointer::{PointerFloor, PointerOutcome, PointerResolver, pointer_contract_id};
use freenet_stdlib::prelude::{CodeHash, ContractInstanceId, ContractKey};
use hpke::{Deserializable, Serializable};
use serde_bytes::ByteBuf;

pub use sentry_relay_inbox::{self as inbox, Inbox, MAX_REPORT_LEN};

/// Prefix of a source's pointer `app_id`.
pub const APP_ID_PREFIX: &str = "sentry-relay.";

/// The `app_id` of `source`'s pointer.
pub fn app_id(source: &str) -> Vec<u8> {
    format!("{APP_ID_PREFIX}{source}").into_bytes()
}

type Kem = hpke::kem::XWing;
type Kdf = hpke::kdf::HkdfSha256;
type Aead = hpke::aead::ChaCha20Poly1305;

/// Length of the X-Wing encapsulation at the start of every sealed report.
pub const ENCAPPED_LEN: usize = 1120;
const KEM_PK_LEN: usize = 1216;
const HPKE_INFO: &[u8] = b"sentry-relay/report-v1";

/// What an app needs to report through a relay. Its text form is
/// `<source>:<base58>`, the base58 of the relay's Ed25519 key (32 bytes) followed
/// by its X-Wing public key (1216 bytes).
#[derive(Clone)]
pub struct Address {
    pub source: String,
    pub relay: VerifyingKey,
    kem: <Kem as hpke::Kem>::PublicKey,
}

impl Address {
    pub fn parse(text: &str) -> Result<Self, String> {
        let (source, keys) = text.trim().split_once(':').ok_or("relay address has no source")?;
        if !inbox::valid_source(source) {
            return Err(format!("invalid source name {source:?}"));
        }
        let bytes = bs58::decode(keys)
            .into_vec()
            .map_err(|e| format!("relay address is not base58: {e}"))?;
        if bytes.len() != 32 + KEM_PK_LEN {
            return Err(format!(
                "relay address is {} bytes, expected {}",
                bytes.len(),
                32 + KEM_PK_LEN
            ));
        }
        let relay = VerifyingKey::from_bytes(bytes[..32].try_into().expect("32 bytes"))
            .map_err(|e| format!("relay key: {e}"))?;
        let kem = <Kem as hpke::Kem>::PublicKey::from_bytes(&bytes[32..])
            .map_err(|e| format!("relay X-Wing key: {e:?}"))?;
        Ok(Self {
            source: source.to_owned(),
            relay,
            kem,
        })
    }

    pub fn encode(&self) -> String {
        let mut bytes = self.relay.as_bytes().to_vec();
        bytes.extend_from_slice(&self.kem.to_bytes());
        format!("{}:{}", self.source, bs58::encode(bytes).into_string())
    }

    /// The source's pointer contract, whose state names the inbox's code hash.
    pub fn pointer_id(&self) -> ContractInstanceId {
        pointer_contract_id(&self.relay, &app_id(&self.source)).expect("a valid source is a valid app id")
    }

    /// The inbox, from the state at [`Self::pointer_id`], verified against the
    /// relay's key. Starts from no floor: a peer may serve an older record (an
    /// inbox the relay retired) until an honest answer arrives.
    pub fn inbox_key(&self, pointer_state: &[u8]) -> Result<ContractKey, String> {
        let mut resolver =
            PointerResolver::new(&self.relay, &app_id(&self.source), PointerFloor::never_resolved())
                .map_err(|e| format!("relay pointer: {e}"))?;
        let Step::Get(id) = resolver.next_action() else {
            return Err("relay pointer resolver finished before fetching".into());
        };
        if !resolver.on_response(id, pointer_state) {
            return Err("relay pointer resolver refused the response".into());
        }
        match resolver.take_outcome() {
            Some(Ok(PointerOutcome::Resolved(r) | PointerOutcome::Unchanged(r))) => Ok(
                inbox::contract_key(&self.relay, &self.source, &CodeHash::new(r.code_hash())),
            ),
            Some(Ok(other)) => Err(format!("relay pointer did not resolve: {other:?}")),
            Some(Err(e)) => Err(format!("relay pointer: {e}")),
            None => Err("relay pointer resolver produced no outcome".into()),
        }
    }

    /// `envelope` sealed to the relay: the X-Wing encapsulation, then the
    /// ChaCha20-Poly1305 ciphertext.
    pub fn seal(&self, envelope: &[u8]) -> Result<Vec<u8>, String> {
        let (enc, ct) = hpke::single_shot_seal::<Aead, Kdf, Kem>(
            &hpke::OpModeS::Base,
            &self.kem,
            &self.info(),
            envelope,
            &[],
        )
        .map_err(|e| format!("sealing: {e:?}"))?;
        let mut out = enc.to_bytes().to_vec();
        out.extend_from_slice(&ct);
        if out.len() > MAX_REPORT_LEN {
            return Err(format!(
                "sealed report is {} bytes, the inbox takes {MAX_REPORT_LEN}",
                out.len()
            ));
        }
        Ok(out)
    }

    /// The UPDATE delta that drops `envelope`, sealed, into the inbox.
    pub fn push(&self, envelope: &[u8]) -> Result<Vec<u8>, String> {
        let report = self.seal(envelope)?;
        Ok(Inbox {
            reports: vec![ByteBuf::from(report)],
            acks: vec![],
        }
        .encode())
    }

    fn info(&self) -> Vec<u8> {
        [HPKE_INFO, &inbox::params(&self.relay, &self.source)].concat()
    }
}

/// A random Sentry event id: 32 lowercase hex digits.
pub fn event_id() -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("system randomness");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A Sentry envelope with one event and no DSN (the relay sets its source's).
/// Sets the event's `event_id` when it has none.
pub fn event_envelope(mut event: serde_json::Value) -> Vec<u8> {
    if event.get("event_id").is_none() {
        event["event_id"] = event_id().into();
    }
    let header = serde_json::json!({ "event_id": event["event_id"] });
    let payload = serde_json::to_vec(&event).expect("JSON");
    let mut out = serde_json::to_vec(&header).expect("JSON");
    out.push(b'\n');
    out.extend_from_slice(
        &serde_json::to_vec(&serde_json::json!({ "type": "event", "length": payload.len() }))
            .expect("JSON"),
    );
    out.push(b'\n');
    out.extend_from_slice(&payload);
    out.push(b'\n');
    out
}


/// The relay's side: keys from one secret seed, and opening reports.
#[cfg(feature = "relay")]
pub mod relay {
    use super::*;
    use ed25519_dalek::SigningKey;
    use hpke::Kem as _;

    /// Every key of a relay, derived from a 32-byte seed.
    pub struct RelayKey {
        pub signing: SigningKey,
        kem_secret: <Kem as hpke::Kem>::PrivateKey,
        kem_public: <Kem as hpke::Kem>::PublicKey,
    }

    impl RelayKey {
        pub fn from_seed(seed: &[u8; 32]) -> Self {
            let signing = SigningKey::from_bytes(&blake3::derive_key("sentry-relay v1 ed25519", seed));
            let (kem_secret, kem_public) =
                Kem::derive_keypair(&blake3::derive_key("sentry-relay v1 x-wing", seed));
            Self {
                signing,
                kem_secret,
                kem_public,
            }
        }

        pub fn address(&self, source: &str) -> Address {
            assert!(inbox::valid_source(source), "invalid source name {source:?}");
            Address {
                source: source.to_owned(),
                relay: self.signing.verifying_key(),
                kem: self.kem_public.clone(),
            }
        }

        /// The envelope inside a report sealed for `source`.
        pub fn open(&self, source: &str, report: &[u8]) -> Result<Vec<u8>, String> {
            if report.len() < ENCAPPED_LEN {
                return Err(format!("report of {} bytes is too short", report.len()));
            }
            let (enc, ct) = report.split_at(ENCAPPED_LEN);
            let enc = <Kem as hpke::Kem>::EncappedKey::from_bytes(enc)
                .map_err(|e| format!("encapsulation: {e:?}"))?;
            hpke::single_shot_open::<Aead, Kdf, Kem>(
                &hpke::OpModeR::Base,
                &self.kem_secret,
                &enc,
                &self.address(source).info(),
                ct,
                &[],
            )
            .map_err(|e| format!("opening: {e:?}"))
        }
    }

    /// `envelope` with its header's `dsn` set to `dsn`.
    pub fn with_dsn(envelope: &[u8], dsn: &str) -> Result<Vec<u8>, String> {
        let end = envelope.iter().position(|b| *b == b'\n').unwrap_or(envelope.len());
        let mut header: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&envelope[..end]).map_err(|e| format!("envelope header: {e}"))?;
        header.insert("dsn".into(), dsn.into());
        let mut out = serde_json::to_vec(&header).expect("JSON");
        out.extend_from_slice(&envelope[end..]);
        Ok(out)
    }

    /// Where Sentry takes envelopes for `dsn` (`https://key@host/project`).
    pub fn envelope_url(dsn: &str) -> Result<String, String> {
        let (scheme, rest) = dsn.split_once("://").ok_or("DSN has no scheme")?;
        let (_key, rest) = rest.split_once('@').ok_or("DSN has no key")?;
        let (host, project) = rest.rsplit_once('/').ok_or("DSN has no project")?;
        if project.is_empty() || !project.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("DSN project {project:?} is not a number"));
        }
        Ok(format!("{scheme}://{host}/api/{project}/envelope/"))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn seal_open_round_trip() {
            let key = RelayKey::from_seed(&[7; 32]);
            let addr = Address::parse(&key.address("app").encode()).unwrap();
            assert_eq!(addr.source, "app");
            let env = event_envelope(serde_json::json!({"message": "hi"}));
            let report = addr.seal(&env).unwrap();
            assert_eq!(key.open("app", &report).unwrap(), env);
            // Not as another source's report, nor by another relay.
            assert!(key.open("other", &report).is_err());
            assert!(RelayKey::from_seed(&[8; 32]).open("app", &report).is_err());
            let routed = with_dsn(&env, "https://k@o1.ingest.sentry.io/42").unwrap();
            let header: serde_json::Value =
                serde_json::from_slice(routed.split(|b| *b == b'\n').next().unwrap()).unwrap();
            assert_eq!(header["dsn"], "https://k@o1.ingest.sentry.io/42");
            assert!(routed.ends_with(&env[env.iter().position(|b| *b == b'\n').unwrap()..]));
            // Two seals of one envelope share nothing (fresh ephemeral keys).
            assert_ne!(addr.seal(&env).unwrap()[..ENCAPPED_LEN], report[..ENCAPPED_LEN]);
        }

        #[test]
        fn envelope_url_from_dsn() {
            assert_eq!(
                envelope_url("https://abc@o1.ingest.de.sentry.io/4512").unwrap(),
                "https://o1.ingest.de.sentry.io/api/4512/envelope/"
            );
            assert!(envelope_url("https://o1.ingest.sentry.io/4512").is_err());
        }
    }
}
