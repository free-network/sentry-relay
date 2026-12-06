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
//! The app knows one public [`Address`]: the relay's Ed25519 key and its X-Wing
//! public key. The inbox's code hash comes from the relay's pointer contract
//! (freenet-migrate's frozen pointer, `app_id` [`APP_ID`]), so the relay can move
//! to a new inbox contract without rebuilding its apps.
//!
//! Client side, per report: [`event_envelope`] → [`Address::push`] → an UPDATE of
//! the [`Address::inbox_key`] resolved from the pointer at [`Address::pointer_id`].

use ed25519_dalek::VerifyingKey;
use freenet_migrate::driver::Step;
use freenet_migrate::pointer::{PointerFloor, PointerOutcome, PointerResolver, pointer_contract_id};
use freenet_stdlib::prelude::{CodeHash, ContractInstanceId, ContractKey};
use hpke::{Deserializable, Serializable};
use serde_bytes::ByteBuf;

pub use sentry_relay_inbox::{self as inbox, Inbox, MAX_REPORT_LEN};

/// The pointer contract's `app_id`: one per relay key.
pub const APP_ID: &[u8] = b"sentry-relay.inbox";

type Kem = hpke::kem::XWing;
type Kdf = hpke::kdf::HkdfSha256;
type Aead = hpke::aead::ChaCha20Poly1305;

/// Length of the X-Wing encapsulation at the start of every sealed report.
pub const ENCAPPED_LEN: usize = 1120;
const KEM_PK_LEN: usize = 1216;
const HPKE_INFO: &[u8] = b"sentry-relay/report-v1";

/// What an app needs to report through a relay. Its text form is base58 of the
/// relay's Ed25519 key (32 bytes) followed by its X-Wing public key (1216 bytes).
#[derive(Clone)]
pub struct Address {
    pub relay: VerifyingKey,
    kem: <Kem as hpke::Kem>::PublicKey,
}

impl Address {
    pub fn parse(text: &str) -> Result<Self, String> {
        let bytes = bs58::decode(text.trim())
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
        Ok(Self { relay, kem })
    }

    pub fn encode(&self) -> String {
        let mut bytes = self.relay.as_bytes().to_vec();
        bytes.extend_from_slice(&self.kem.to_bytes());
        bs58::encode(bytes).into_string()
    }

    /// The relay's pointer contract, whose state names the inbox's code hash.
    pub fn pointer_id(&self) -> ContractInstanceId {
        pointer_contract_id(&self.relay, APP_ID).expect("APP_ID is a valid app id")
    }

    /// The inbox, from the state at [`Self::pointer_id`], verified against the
    /// relay's key. Starts from no floor: a peer may serve an older record (an
    /// inbox the relay retired) until an honest answer arrives.
    pub fn inbox_key(&self, pointer_state: &[u8]) -> Result<ContractKey, String> {
        let mut resolver =
            PointerResolver::new(&self.relay, APP_ID, PointerFloor::never_resolved())
                .map_err(|e| format!("relay pointer: {e}"))?;
        let Step::Get(id) = resolver.next_action() else {
            return Err("relay pointer resolver finished before fetching".into());
        };
        if !resolver.on_response(id, pointer_state) {
            return Err("relay pointer resolver refused the response".into());
        }
        match resolver.take_outcome() {
            Some(Ok(PointerOutcome::Resolved(r) | PointerOutcome::Unchanged(r))) => Ok(
                inbox::contract_key(&self.relay, &CodeHash::new(r.code_hash())),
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
        [HPKE_INFO, self.relay.as_bytes()].concat()
    }
}

/// A random Sentry event id: 32 lowercase hex digits.
pub fn event_id() -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("system randomness");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A Sentry envelope with one event. Sets the event's `event_id` when it has none.
pub fn event_envelope(dsn: &str, mut event: serde_json::Value) -> Vec<u8> {
    if event.get("event_id").is_none() {
        event["event_id"] = event_id().into();
    }
    let header = serde_json::json!({ "event_id": event["event_id"], "dsn": dsn });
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

/// The `dsn` in an envelope's header.
pub fn envelope_dsn(envelope: &[u8]) -> Option<String> {
    let header = envelope.split(|b| *b == b'\n').next()?;
    let v: serde_json::Value = serde_json::from_slice(header).ok()?;
    Some(v.get("dsn")?.as_str()?.to_owned())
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

        pub fn address(&self) -> Address {
            Address {
                relay: self.signing.verifying_key(),
                kem: self.kem_public.clone(),
            }
        }

        /// The envelope inside a sealed report.
        pub fn open(&self, report: &[u8]) -> Result<Vec<u8>, String> {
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
                &self.address().info(),
                ct,
                &[],
            )
            .map_err(|e| format!("opening: {e:?}"))
        }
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
            let addr = Address::parse(&key.address().encode()).unwrap();
            let env = event_envelope("https://k@o1.ingest.sentry.io/42", serde_json::json!({"message": "hi"}));
            let report = addr.seal(&env).unwrap();
            assert_eq!(key.open(&report).unwrap(), env);
            assert_eq!(envelope_dsn(&env).unwrap(), "https://k@o1.ingest.sentry.io/42");
            // Another relay cannot open it.
            assert!(RelayKey::from_seed(&[8; 32]).open(&report).is_err());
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
