//! Coin-holder voting end to end at library level, on the real wallet database, builders, scanner
//! and verifier (`kaspa_shielded_core::vote`).
//!
//! chain: b0 (coinbase) -> b1 (A spends a0, coinbase) == SNAPSHOT == -> b2 (A spends a1, coinbase)
//!
//! Run: cargo test --release -p kaspa-shielded-core --features circuit --test vote -- --nocapture
#![cfg(feature = "circuit")]
use kaspa_shielded_core::bundle::ShieldedBundle;
use kaspa_shielded_core::coinbase::{CoinbaseNoteDesc, derive_coinbase_note_desc};
use kaspa_shielded_core::message::sign_spend_auth_from_seed;
use kaspa_shielded_core::verify::{sighash, verify_bundle};
use kaspa_shielded_core::vote::{
    BallotError, BoxKind, BoxMessage, MAX_BALLOT_NOTES, Offered, Poll, Tally, VoteBuildError, ballot_sighash, build_ballot, check_ballot,
    check_ballot_signatures, chunk_diversifier, compact_box_hits, finalize_ballot, parse_ballot, prepare_ballot,
};
use kaspa_shielded_core::wallet::build::{SendShape, ShieldedKeys, build_wallet_payment_multi_anchored_with, fvk_from_bytes};
use kaspa_shielded_core::wallet::{CompactActionRecord, fvk_bytes_from_seed};
use kaspa_shielded_core::walletdb::WalletDb;
use orchard::note::{ExtractedNoteCommitment, Note, RandomSeed, Rho};
use orchard::tree::MerklePath;
use orchard::value::NoteValue;
use std::collections::HashSet;
use std::time::Instant;

const CHAIN: [u8; 32] = [0x55; 32];
const A: [u8; 32] = [42; 32];
const B: [u8; 32] = [43; 32];

fn addr(seed: [u8; 32]) -> [u8; 43] {
    ShieldedKeys::from_seed(seed).unwrap().address().to_raw_address_bytes()
}

fn cb(seed: [u8; 32], tag: &str, value: u64) -> (CoinbaseNoteDesc, u64) {
    (derive_coinbase_note_desc(addr(seed), tag.as_bytes()), value)
}

fn note_of(seed: [u8; 32], d: &CoinbaseNoteDesc, value: u64) -> Note {
    let rho = Option::<Rho>::from(Rho::from_bytes(&d.rho)).unwrap();
    let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(d.rseed, &rho)).unwrap();
    let a = ShieldedKeys::from_seed(seed).unwrap().address();
    Option::<Note>::from(Note::from_parts(a, NoteValue::from_raw(value), rho, rseed, orchard::note::NoteVersion::V2)).unwrap()
}

struct Blk {
    coinbase: Vec<(CoinbaseNoteDesc, u64)>,
    txs: Vec<ShieldedBundle>,
}

fn ingest(db: &mut WalletDb, b: &Blk) {
    let txs: Vec<&ShieldedBundle> = b.txs.iter().collect();
    db.ingest_block(&b.coinbase, &txs);
}

fn replay(seed: [u8; 32], chain: &[Blk]) -> WalletDb {
    let mut db = WalletDb::from_seed(seed).unwrap();
    for b in chain {
        ingest(&mut db, b);
    }
    db
}

fn pay(seed: [u8; 32], input: (Note, MerklePath), payees: &[([u8; 43], u64, [u8; 512])], fee: u64, anchor_block: [u8; 32]) -> ShieldedBundle {
    let tx = build_wallet_payment_multi_anchored_with(seed, vec![input], payees, fee, &CHAIN, b"tx", false, Some(anchor_block), SendShape::LEGACY)
        .expect("payment");
    let b = ShieldedBundle::from_bytes_at(&tx, true).unwrap();
    verify_bundle(&b, &sighash(&b, &CHAIN, b"tx")).expect("a valid ordinary payment");
    b
}

#[test]
fn vote_end_to_end() {
    // ---- chain ----
    let a0 = cb(A, "a0", 10_000);
    let a1 = cb(A, "a1", 50_000);
    let mut b0 = Blk { coinbase: vec![a0.clone(), a1.clone()], txs: vec![] };
    b0.coinbase.extend((0..10).map(|i| cb(B, &format!("f{i}"), 7)));
    let mut chain = vec![b0];

    // b1: A pays B from a0 (BEFORE the snapshot).
    let mut live = replay(A, &chain);
    let n = live.notes().iter().find(|n| n.value() == 10_000).unwrap();
    let a0_pos = n.position;
    let pay0 = pay(A, (n.note, live.witness_path(n.position).unwrap()), &[(addr(B), 5_000, [0u8; 512])], 1_000, [1; 32]);
    chain.push(Blk { coinbase: vec![cb(A, "a2", 30_000), cb(A, "a3", 20_000)], txs: vec![pay0] });
    ingest(&mut live, &chain[1]);

    // ---- SNAPSHOT after b1 ----
    let size_s = live.size();
    let root_s = live.anchor();
    let spent_at_snapshot: HashSet<[u8; 32]> = chain.iter().flat_map(|b| b.txs.iter()).flat_map(|t| t.actions.iter().map(|a| a.nullifier)).collect();
    let poll = Poll {
        network: CHAIN,
        snapshot_block: [0xAB; 32],
        snapshot_daa: 2,
        snapshot_leaves: size_s,
        snapshot_root: root_s,
        snapshot_nullifiers: spent_at_snapshot.len() as u64,
        snapshot_spent_hash: {
            let mut sorted: Vec<&[u8; 32]> = spent_at_snapshot.iter().collect();
            sorted.sort();
            kaspa_shielded_core::vote::spent_set_hash(sorted)
        },
        open_daa: 3,
        close_daa: 100,
        min_weight: 1_000,
        text_hash: [0; 32],
        title: "test poll".into(),
        choices: vec!["yes".into(), "no".into()],
        setup: Default::default(),
    };
    poll.validate().unwrap();
    let poll = Poll::from_bytes(&poll.to_bytes()).unwrap();
    let id = poll.id();
    println!("snapshot: {size_s} leaves, {} nullifiers spent", spent_at_snapshot.len());

    // b2: AFTER the snapshot A pays B from a1, and receives a4 (used to pay for posting).
    let n = live.notes().iter().find(|n| n.value() == 50_000).unwrap();
    let pay1 = pay(A, (n.note, live.witness_path(n.position).unwrap()), &[(addr(B), 49_000, [0u8; 512])], 1_000, poll.snapshot_block);
    chain.push(Blk { coinbase: vec![cb(A, "a4", 10_000_000)], txs: vec![pay1] });
    ingest(&mut live, &chain[2]);
    assert!(live.size() > size_s);

    // ---- ballot L: from the LIVE wallet, witnesses rolled back to the snapshot size ----
    let old: Vec<_> = live.notes().iter().filter(|n| n.position < size_s).collect();
    let live_weight: u64 = old.iter().map(|n| n.value()).sum();
    assert_eq!(live_weight, 4_000 + 30_000 + 20_000, "a1 was spent after the snapshot: the live wallet lost its weight");
    let inputs_l: Vec<(Note, MerklePath)> =
        old.iter().map(|n| (n.note, live.witness_path_at(n.position, size_s).expect("witness at a past size"))).collect();
    let t = Instant::now();
    let ballot_l = build_ballot(A, inputs_l.clone(), &poll, 1).expect("ballot from the live wallet");
    println!("ballot L (live wallet, 3 notes): {} bytes in {:.2?}", ballot_l.len(), t.elapsed());

    // A witness at the CURRENT size is refused before any proving.
    let stale: Vec<(Note, MerklePath)> = old.iter().map(|n| (n.note, live.witness_path(n.position).unwrap())).collect();
    assert!(matches!(build_ballot(A, stale, &poll, 1), Err(VoteBuildError::NotInSnapshot)));
    assert!(matches!(build_ballot(A, inputs_l.clone(), &poll, 2), Err(VoteBuildError::UnknownChoice)));
    assert!(matches!(build_ballot(A, vec![], &poll, 0), Err(VoteBuildError::NoteCount(0))));
    let five = vec![inputs_l[0].clone(); MAX_BALLOT_NOTES + 1];
    assert!(matches!(build_ballot(A, five, &poll, 0), Err(VoteBuildError::NoteCount(5))));
    let dust: Vec<(Note, MerklePath)> = replay(B, &chain[..2])
        .notes()
        .iter()
        .filter(|n| n.value() == 7)
        .take(1)
        .map(|n| (n.note, replay(B, &chain[..2]).witness_path(n.position).unwrap()))
        .collect();
    assert!(matches!(build_ballot(B, dust, &poll, 0), Err(VoteBuildError::TooLight { weight: 7, min: 1_000 })));

    // ---- ballot V: from a fresh replay that STOPS at the snapshot, proved WITHOUT the spend key ----
    let view = replay(A, &chain[..2]);
    assert_eq!((view.size(), view.anchor()), (size_s, root_s));
    let view_weight: u64 = view.notes().iter().map(|n| n.value()).sum();
    assert_eq!(view_weight, 4_000 + 50_000 + 30_000 + 20_000, "the replay holds every note unspent at the snapshot, a1 included");
    let inputs_v: Vec<(Note, MerklePath)> = view.notes().iter().map(|n| (n.note, view.witness_path(n.position).unwrap())).collect();
    let fvk = fvk_from_bytes(&fvk_bytes_from_seed(A).unwrap()).unwrap();
    let prepared = prepare_ballot(&fvk, inputs_v, &poll, 0).expect("prover role");
    assert_eq!(prepared.spend_auth_requests.len(), 4, "the device signs the four real spends");
    // DEVICE: recompute the hash from the poll definition; never sign a supplied one.
    let h = ballot_sighash(&poll, 0, &prepared.effects).unwrap();
    assert_eq!(h, prepared.sighash);
    assert_ne!(h, sighash(&prepared.effects, &CHAIN, b"tx"));
    let sigs: Vec<(usize, [u8; 64])> = prepared.spend_auth_requests.iter().map(|(i, a)| (*i, sign_spend_auth_from_seed(A, *a, h).unwrap())).collect();
    // The prover checks the signatures before using up its proof: the right ones pass; a flipped
    // bit, signatures made for the other choice, or one naming an action that does not exist do not.
    assert_eq!(check_ballot_signatures(&poll, 0, &prepared.effects, &sigs), Ok(()));
    let mut flipped_bit = sigs.clone();
    flipped_bit[0].1[5] ^= 1;
    assert_eq!(check_ballot_signatures(&poll, 0, &prepared.effects, &flipped_bit), Err(BallotError::Invalid));
    assert_eq!(check_ballot_signatures(&poll, 1, &prepared.effects, &sigs), Err(BallotError::Invalid));
    let mut nowhere = sigs.clone();
    nowhere[0].0 = prepared.effects.actions.len();
    assert_eq!(check_ballot_signatures(&poll, 0, &prepared.effects, &nowhere), Err(BallotError::Invalid));
    let ballot_v = finalize_ballot(prepared, 0, sigs).expect("finalize");
    println!("ballot V (snapshot replay, 4 notes): {} bytes", ballot_v.len());
    assert_eq!(ballot_v.len(), 1 + 2869 + 3156 * 4);
    let checked = check_ballot(&poll, &ballot_v).expect("ballot V verifies");
    assert_eq!((checked.choice, checked.weight), (0, 104_000));

    // A ballot is not a transaction, and is bound to its choice, its poll and its weight.
    let bv = ShieldedBundle::from_bytes_at(&ballot_v[1..], true).unwrap();
    assert!(verify_bundle(&bv, &sighash(&bv, &CHAIN, b"tx")).is_err(), "must fail under the chain's own domain");
    let mut flipped = ballot_v.clone();
    flipped[0] = 1;
    assert_eq!(check_ballot(&poll, &flipped), Err(BallotError::Invalid));
    // `parse_ballot` checks everything but the proof: it agrees on a good ballot and does NOT
    // catch a flipped choice. A relay may use it only to refuse early, never to accept.
    assert_eq!(parse_ballot(&poll, &ballot_v).unwrap().0, checked);
    assert_eq!(parse_ballot(&poll, &flipped).unwrap().0.choice, 1);
    assert_eq!(parse_ballot(&poll, &ballot_v[..ballot_v.len() - 1]).map(|p| p.0), Err(BallotError::Malformed));
    let mut other_poll = poll.clone();
    other_poll.title = "another poll at the same snapshot".into();
    assert_eq!(check_ballot(&other_poll, &ballot_v), Err(BallotError::Invalid));
    let mut heavier = bv.clone();
    heavier.value_balance += 1;
    let mut body = vec![0u8];
    body.extend_from_slice(&heavier.to_bytes());
    assert_eq!(check_ballot(&poll, &body), Err(BallotError::Invalid));
    assert_eq!(check_ballot(&poll, &ballot_v[..ballot_v.len() - 1]), Err(BallotError::Malformed));

    // ---- ballot X: a cheat with a0, which was spent BEFORE the snapshot ----
    let a0_note = note_of(A, &a0.0, a0.1);
    let a0_path = live.witness_path_at(a0_pos, size_s).expect("the leaf is still in the tree");
    assert_eq!(a0_path.root(ExtractedNoteCommitment::from(a0_note.commitment())).to_bytes(), root_s);
    let ballot_x = build_ballot(A, vec![(a0_note, a0_path)], &poll, 0).expect("the proof alone cannot tell a0 is spent");
    assert!(check_ballot(&poll, &ballot_x).is_ok());

    // ---- posting: each ballot in ONE ordinary transaction to the ballot box ----
    let payer = live.notes().iter().find(|n| n.value() == 10_000_000).unwrap();
    let post = |msg: &BoxMessage| -> ShieldedBundle {
        let payees = msg.payees().unwrap();
        let t = Instant::now();
        let b = pay(A, (payer.note, live.witness_path(payer.position).unwrap()), &payees, 50_000, [2; 32]);
        println!("carrier: {} chunks, {} actions, {} bytes, built in {:.2?}", payees.len(), b.actions.len(), b.to_bytes().len(), t.elapsed());
        assert_eq!(BoxMessage::read(&b), Some(Ok(msg.clone())), "the carrier reads back to the message");
        // What survives pruning: the compact records still show one note per chunk in the box.
        let recs: Vec<CompactActionRecord> = b.actions.iter().map(CompactActionRecord::from_wire).collect();
        assert_eq!(compact_box_hits(&recs), payees.len());
        b
    };
    let c_v = post(&BoxMessage::ballot(&id, ballot_v.clone()));
    let c_l = post(&BoxMessage::ballot(&id, ballot_l));
    let c_x = post(&BoxMessage::ballot(&id, ballot_x));
    let c_poll = post(&BoxMessage::announce(&poll));
    let announced = BoxMessage::read(&c_poll).unwrap().unwrap();
    assert_eq!(announced.kind, BoxKind::Poll);
    assert_eq!(Poll::from_bytes(&announced.body).unwrap(), poll, "a poll is discoverable on chain");
    // An ordinary payment is not a carrier.
    assert_eq!(BoxMessage::read(&chain[1].txs[0]), None);
    assert_eq!(compact_box_hits(&chain[1].txs[0].actions.iter().map(CompactActionRecord::from_wire).collect::<Vec<_>>()), 0);

    // ---- tally ----
    let spent = |n: &[u8; 32]| spent_at_snapshot.contains(n);
    let run = |carriers: &[(&ShieldedBundle, u64)]| -> (Vec<u64>, Vec<Offered>) {
        let mut t = Tally::new(poll.clone());
        let offers = carriers.iter().filter_map(|(c, daa)| BoxMessage::read(c).map(|m| t.offer(&m.unwrap(), *daa, spent))).collect();
        (t.totals().to_vec(), offers)
    };
    let (totals, offers) = run(&[(&c_poll, 5), (&c_v, 5), (&c_l, 6), (&c_x, 7)]);
    println!("tally V,L,X: {totals:?} {offers:?}");
    assert_eq!(totals, vec![104_000, 0]);
    assert_eq!(
        offers,
        vec![
            Offered::Ignored,
            Offered::Counted { choice: 0, weight: 104_000 },
            Offered::Rejected(BallotError::AlreadyVoted),
            Offered::Rejected(BallotError::SpentAtSnapshot)
        ]
    );
    // Order matters only between ballots that share a note (the first wins).
    let (totals, offers) = run(&[(&c_x, 5), (&c_l, 6), (&c_v, 7)]);
    assert_eq!(totals, vec![0, 54_000]);
    assert_eq!(offers[2], Offered::Rejected(BallotError::AlreadyVoted));
    // The window is the DAA score of the block that accepted the carrier.
    let (totals, offers) = run(&[(&c_v, 2), (&c_v, 101), (&c_v, 100)]);
    assert_eq!(totals, vec![104_000, 0]);
    assert_eq!(offers[..2], [Offered::Rejected(BallotError::OutsideWindow); 2]);

    // A stranger re-posting A's ballot with the choice flipped changes nothing.
    let bdb = replay(B, &chain);
    let n = bdb.notes().iter().find(|n| n.value() == 49_000).unwrap();
    let forged = pay(B, (n.note, bdb.witness_path(n.position).unwrap()), &BoxMessage::ballot(&id, flipped).payees().unwrap(), 1_000, [2; 32]);
    let (totals, offers) = run(&[(&forged, 5), (&c_v, 6)]);
    assert_eq!(totals, vec![104_000, 0]);
    assert_eq!(offers[0], Offered::Rejected(BallotError::Invalid));
    // Another poll does not see these ballots at all.
    let mut t = Tally::new(other_poll);
    assert_eq!(t.offer(&BoxMessage::read(&c_v).unwrap().unwrap(), 5, spent), Offered::Ignored);

    // A chunk whose memo was altered no longer matches the address it was sent to.
    let mut payees = BoxMessage::ballot(&id, ballot_v).payees().unwrap();
    payees[3].2[100] ^= 1;
    assert_ne!(chunk_diversifier(&payees[3].2)[..], payees[3].0[..11]);
}
