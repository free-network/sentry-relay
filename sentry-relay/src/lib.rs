//! Sentry for Freenet web apps.
//!
//! A web app on Freenet runs in the node's sandbox and can only talk to the node,
//! so it cannot reach sentry.io. With this crate it seals each Sentry envelope to
//! a relay and drops it into the relay's inbox contract: a [`sealed_inbox`] in
//! namespace [`NAMESPACE`] (HPKE with the X-Wing KEM, see that crate). The relay
//! daemon (`sentry-relay run`) opens the reports, forwards the envelopes to Sentry
//! and acks them, which removes them from the inbox.
//!
//! One relay serves many **sources** (apps), each with its own inbox (named after
//! the source) and its own Sentry DSN, which only the relay knows: apps send
//! envelopes without a DSN and the relay routes each source's reports to that
//! source's DSN.
//!
//! An app knows one public [`Address`] (see [`address`]): its source name, the
//! relay's Ed25519 key and its X-Wing public key. The inbox's code hash comes from
//! the source's pointer contract (`app_id` `sentry-relay.<source>`), so the relay
//! can move to a new inbox contract without rebuilding its apps.
//!
//! Client side, per report: [`event_envelope`] → [`Address::push`] → an UPDATE of
//! the [`Address::inbox_key`] resolved from the pointer at [`Address::pointer_id`].
//! In a browser app, feature `browser` does all of it: `browser::install` captures
//! panics and uncaught errors, builds the events ([`event`]) and delivers them.

pub mod event;
#[cfg(all(feature = "browser", target_arch = "wasm32"))]
pub mod browser;

pub use sealed_inbox::{self, Address, Inbox, MAX_REPORT_LEN};

/// The sealed-inbox namespace of sentry-relay: pointer `app_id`s
/// `sentry-relay.<source>`, HPKE info and key derivation.
pub const NAMESPACE: &str = "sentry-relay";

/// Parses a relay address, `<source>:<base58>`.
pub fn address(text: &str) -> Result<Address, String> {
    Address::parse(NAMESPACE, text)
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

/// The relay's side: its keys, and routing envelopes to Sentry.
#[cfg(feature = "relay")]
pub mod relay {
    use super::*;
    use sealed_inbox::owner::OwnerKey;

    /// Every key of a relay, derived from its 32-byte seed.
    pub fn key(seed: &[u8; 32]) -> OwnerKey {
        OwnerKey::from_seed(NAMESPACE, seed)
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
            let key = key(&[7; 32]);
            let addr = address(&key.address("app").encode()).unwrap();
            assert_eq!(addr.name, "app");
            let env = event_envelope(serde_json::json!({"message": "hi"}));
            let report = addr.seal(&env).unwrap();
            assert_eq!(key.open("app", &report).unwrap(), env);
            // Not as another source's report, nor by another relay.
            assert!(key.open("other", &report).is_err());
            assert!(super::key(&[8; 32]).open("app", &report).is_err());
            let routed = with_dsn(&env, "https://k@o1.ingest.sentry.io/42").unwrap();
            let header: serde_json::Value =
                serde_json::from_slice(routed.split(|b| *b == b'\n').next().unwrap()).unwrap();
            assert_eq!(header["dsn"], "https://k@o1.ingest.sentry.io/42");
            assert!(routed.ends_with(&env[env.iter().position(|b| *b == b'\n').unwrap()..]));
            // Two seals of one envelope share nothing (fresh ephemeral keys).
            let enc = sealed_inbox::ENCAPPED_LEN;
            assert_ne!(addr.seal(&env).unwrap()[..enc], report[..enc]);
        }

        /// The relay key and addresses are those of sentry-relay before it moved to
        /// sealed-inbox (0328946): existing keys keep their addresses.
        #[test]
        fn addresses_unchanged() {
            let addr = key(&[7; 32]).address("app");
            assert!(addr.encode().starts_with("app:48esgAmisp3z525874bugBmEWayMnN1wjaJMUgXo2TmvtZ1LokmzK4CRa9E1CJ2bbrsdAeFrAdH1"));
            assert_eq!(addr.pointer_id().to_string(), "9g7mfz1ZrqqQCTNXx7vceU44nD1Ftvh72qAq2sbFpJ6y");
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
