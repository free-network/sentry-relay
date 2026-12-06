use super::*;
use ed25519_dalek::{Signer, SigningKey};

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn ack(k: &SigningKey, seq: u64, reports: &[&[u8]]) -> Ack {
    let ids: Vec<ByteBuf> = reports.iter().map(|r| ByteBuf::from(report_id(r).to_vec())).collect();
    let sig = k.sign(&Ack::message(&params(&k.verifying_key(), "app"), seq, &ids));
    Ack { seq, ids, sig: ByteBuf::from(sig.to_bytes().to_vec()) }
}

fn push(reports: &[&[u8]]) -> Inbox {
    Inbox { reports: reports.iter().map(|r| ByteBuf::from(r.to_vec())).collect(), acks: vec![] }
}

fn update(k: &SigningKey, state: &Inbox, delta: &Inbox) -> Result<Inbox, ContractError> {
    let m = InboxContract::update_state(
        Parameters::from(params(&k.verifying_key(), "app")),
        State::from(state.encode()),
        vec![UpdateData::Delta(StateDelta::from(delta.encode()))],
    )?;
    Ok(Inbox::decode(m.new_state.unwrap().as_ref()).unwrap())
}

#[test]
fn push_then_ack_clears() {
    let k = key(1);
    let s = update(&k, &Inbox::default(), &push(&[b"a", b"b"])).unwrap();
    assert_eq!(s.reports.len(), 2);
    let s = update(&k, &s, &Inbox { reports: vec![], acks: vec![ack(&k, 1, &[b"a"])] }).unwrap();
    assert_eq!(s.reports, vec![ByteBuf::from(b"b".to_vec())]);
    // An acked report pushed again stays out while its ack is kept.
    let s = update(&k, &s, &push(&[b"a"])).unwrap();
    assert_eq!(s.reports.len(), 1);
}

#[test]
fn forged_ack_is_refused() {
    let k = key(1);
    let s = update(&k, &Inbox::default(), &push(&[b"a"])).unwrap();
    let forged = Inbox { reports: vec![], acks: vec![ack(&key(2), 1, &[b"a"])] };
    assert!(update(&k, &s, &forged).is_err());
}

#[test]
fn oversize_report_is_refused() {
    let big = vec![0u8; MAX_REPORT_LEN + 1];
    assert!(update(&key(1), &Inbox::default(), &push(&[&big])).is_err());
}

#[test]
fn caps_hold_and_merge_commutes() {
    let k = key(1);
    let many: Vec<Vec<u8>> = (0..MAX_REPORTS as u32 + 5).map(|i| i.to_be_bytes().to_vec()).collect();
    let refs: Vec<&[u8]> = many.iter().map(|r| r.as_slice()).collect();
    let (a, b) = refs.split_at(10);
    let acks: Vec<Ack> = (0..MAX_ACKS as u64 + 3).map(|seq| ack(&k, seq, &[a[0]])).collect();
    let one = update(&k, &push(&[]), &Inbox { reports: push(a).reports, acks: acks[..5].to_vec() }).unwrap();
    let one = update(&k, &one, &Inbox { reports: push(b).reports, acks: acks[5..].to_vec() }).unwrap();
    let two = update(&k, &push(&[]), &Inbox { reports: push(b).reports, acks: acks[5..].to_vec() }).unwrap();
    let two = update(&k, &two, &Inbox { reports: push(a).reports, acks: acks[..5].to_vec() }).unwrap();
    assert_eq!(one, two);
    assert_eq!(one.reports.len(), MAX_REPORTS);
    assert_eq!(one.acks.len(), MAX_ACKS);
    assert_eq!(one.acks[0].seq, MAX_ACKS as u64 + 2);
}

#[test]
fn delta_fills_the_gap_and_validates() {
    let k = key(1);
    let params = Parameters::from(super::params(&k.verifying_key(), "app"));
    let full = update(&k, &Inbox::default(), &push(&[b"a", b"b"])).unwrap();
    let partial = update(&k, &Inbox::default(), &push(&[b"a"])).unwrap();
    let delta = full.delta(&partial.summary());
    assert_eq!(delta.reports, vec![ByteBuf::from(b"b".to_vec())]);
    assert_eq!(update(&k, &partial, &delta).unwrap(), full);
    let v = InboxContract::validate_state(params.clone(), State::from(full.encode()), RelatedContracts::default()).unwrap();
    assert!(matches!(v, ValidateResult::Valid));
    let unsorted = Inbox { reports: full.reports.iter().rev().cloned().collect(), acks: vec![] };
    let v = InboxContract::validate_state(params, State::from(unsorted.encode()), RelatedContracts::default()).unwrap();
    assert!(matches!(v, ValidateResult::Invalid));
}

#[test]
fn ack_for_another_source_is_refused() {
    let k = key(1);
    let s = update(&k, &Inbox::default(), &push(&[b"a"])).unwrap();
    let ids = vec![ByteBuf::from(report_id(b"a").to_vec())];
    let sig = k.sign(&Ack::message(&params(&k.verifying_key(), "other"), 1, &ids));
    let a = Ack { seq: 1, ids, sig: ByteBuf::from(sig.to_bytes().to_vec()) };
    assert!(update(&k, &s, &Inbox { reports: vec![], acks: vec![a] }).is_err());
}

#[test]
fn source_names() {
    assert!(valid_source("clover-search"));
    assert!(!valid_source(""));
    assert!(!valid_source("Upper"));
    assert!(!valid_source(&"a".repeat(MAX_SOURCE_LEN + 1)));
}
