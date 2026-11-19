//! Research probe (20 Nov 2026): a two-step ballot that hides which coins cast which vote, using
//! only the existing circuit, builder and verifier.
//!
//! Step 1, REGISTER: an unbroadcast bundle under a register domain spends the holder's coins at
//! the snapshot root (their nullifiers show, so "unspent at the snapshot" is checkable) and pays
//! their whole value, fee 0, to a VOTE KEY that only the device holds. Its outputs never enter the
//! chain's tree. Every tallier appends them, in chain order, to a tree of its own: the shadow pool.
//!
//! Step 2, VOTE: a second unbroadcast bundle, under the poll domain and the choice, spends one
//! shadow note against the shadow pool's root with its whole value as the public "fee" (the
//! weight). It shows the shadow note's nullifier, which nobody can connect to the registration
//! that created the note without the vote key.
//!
//! Run: cargo test --release -p kaspa-shielded-core --features circuit --test vote_shadow -- --nocapture
#![cfg(feature = "circuit")]
use kaspa_shielded_core::bundle::ShieldedBundle;
use kaspa_shielded_core::coinbase::{CoinbaseNoteDesc, derive_coinbase_note_desc};
use kaspa_shielded_core::verify::{sighash, verify_bundle};
use kaspa_shielded_core::wallet::build::{SendShape, ShieldedKeys, build_wallet_payment_multi_anchored_with};
use kaspa_shielded_core::walletdb::WalletDb;
use orchard::note::Note;
use orchard::tree::MerklePath;
use std::collections::HashSet;
use std::time::Instant;

const CHAIN: [u8; 32] = [0x55; 32];
const REGISTER: [u8; 32] = [0x71; 32]; // would be H("register", poll id)
const POLL: [u8; 32] = [0x72; 32]; // would be H("vote", poll id)
const SNAPSHOT_BLOCK: [u8; 32] = [0xAB; 32];
const A: [u8; 32] = [42; 32]; // a holder's wallet seed (a hosted service holds its viewing key)
const A_VOTE: [u8; 32] = [77; 32]; // A's vote key: made on the device, shown to nobody
const B: [u8; 32] = [43; 32];
const B_VOTE: [u8; 32] = [78; 32];

fn addr(seed: [u8; 32]) -> [u8; 43] {
    ShieldedKeys::from_seed(seed).unwrap().address().to_raw_address_bytes()
}
fn cb(seed: [u8; 32], tag: &str, value: u64) -> (CoinbaseNoteDesc, u64) {
    (derive_coinbase_note_desc(addr(seed), tag.as_bytes()), value)
}
fn bundle(seed: [u8; 32], inputs: Vec<(Note, MerklePath)>, payees: &[([u8; 43], u64, [u8; 512])], fee: u64, domain: &[u8; 32], ctx: &[u8], anchor_block: [u8; 32]) -> ShieldedBundle {
    let tx = build_wallet_payment_multi_anchored_with(seed, inputs, payees, fee, domain, ctx, false, Some(anchor_block), SendShape::LEGACY).expect("bundle");
    ShieldedBundle::from_bytes_at(&tx, true).unwrap()
}

#[test]
fn register_then_vote_through_a_shadow_pool() {
    // ---- the chain up to the snapshot: A holds three coins, B two ----
    let coinbase = vec![cb(A, "a0", 10_000), cb(A, "a1", 50_000), cb(A, "a2", 30_000), cb(B, "b0", 20_000), cb(B, "b1", 5_000)];
    let mut a = WalletDb::from_seed(A).unwrap();
    let mut b = WalletDb::from_seed(B).unwrap();
    a.ingest_block(&coinbase, &[]);
    b.ingest_block(&coinbase, &[]);
    let snapshot_root = a.anchor();
    assert_eq!(snapshot_root, b.anchor());

    // ---- step 1: registrations (one bundle each; outputs go to the device's vote key) ----
    let coins = |db: &WalletDb| -> Vec<(Note, MerklePath)> { db.notes().iter().map(|n| (n.note, db.witness_path(n.position).unwrap())).collect() };
    let t = Instant::now();
    // A splits 90,000 into two shadow notes of its own choosing; nothing is paid as fee.
    let reg_a = bundle(A, coins(&a), &[(addr(A_VOTE), 60_000, [0; 512]), (addr(A_VOTE), 30_000, [0; 512])], 0, &REGISTER, b"register", SNAPSHOT_BLOCK);
    println!("registration A: {} bytes, {} actions, built in {:.2?}", reg_a.to_bytes().len(), reg_a.actions.len(), t.elapsed());
    let reg_b = bundle(B, coins(&b), &[(addr(B_VOTE), 25_000, [0; 512])], 0, &REGISTER, b"register", SNAPSHOT_BLOCK);
    for reg in [&reg_a, &reg_b] {
        verify_bundle(reg, &sighash(reg, &REGISTER, b"register")).expect("a registration verifies under the register domain");
        assert!(verify_bundle(reg, &sighash(reg, &CHAIN, b"tx")).is_err(), "it is not a payment on the chain");
        assert_eq!(reg.anchor, snapshot_root, "it is anchored at the snapshot");
        assert_eq!(reg.value_balance, 0, "the registered weight is not shown");
    }
    // The registration shows the real nullifiers: the tally checks them against the spent set.
    let a_nullifiers: HashSet<[u8; 32]> = a.notes().iter().map(|n| n.nullifier()).collect();
    let shown: HashSet<[u8; 32]> = reg_a.actions.iter().map(|x| x.nullifier).collect();
    assert!(a_nullifiers.is_subset(&shown));

    // ---- the shadow pool: every tallier appends the registrations' outputs in chain order ----
    // Here the wallets of the two vote keys play the tallier's tree and the voters' own view.
    let mut pool_a = WalletDb::from_seed(A_VOTE).unwrap();
    let mut pool_b = WalletDb::from_seed(B_VOTE).unwrap();
    for pool in [&mut pool_a, &mut pool_b] {
        pool.ingest_block(&[], &[&reg_a, &reg_b]);
    }
    let shadow_root = pool_a.anchor();
    assert_eq!(shadow_root, pool_b.anchor(), "one deterministic tree");
    assert_ne!(shadow_root, snapshot_root);
    let mut held: Vec<u64> = pool_a.notes().iter().map(|n| n.value()).collect();
    held.sort();
    assert_eq!(held, vec![30_000, 60_000], "the vote key holds A's shadow notes");
    // A's own wallet key (what a hosted service has) finds nothing of it in the registration.
    let mut service_view = WalletDb::from_seed(A).unwrap();
    service_view.ingest_block(&[], &[&reg_a, &reg_b]);
    assert!(service_view.notes().is_empty(), "the wallet's viewing key does not see the shadow notes");

    // ---- step 2: votes ----
    let vote = |pool: &WalletDb, seed: [u8; 32], value: u64, choice: &[u8]| -> ShieldedBundle {
        let n = pool.notes().iter().find(|n| n.value() == value).unwrap();
        bundle(seed, vec![(n.note, pool.witness_path(n.position).unwrap())], &[(addr(seed), 0, [0; 512])], value, &POLL, choice, [0xCD; 32])
    };
    let t = Instant::now();
    let v1 = vote(&pool_a, A_VOTE, 60_000, b"choice/1");
    println!("vote: {} bytes, {} actions, built in {:.2?}", v1.to_bytes().len(), v1.actions.len(), t.elapsed());
    let v2 = vote(&pool_a, A_VOTE, 30_000, b"choice/0");
    let v3 = vote(&pool_b, B_VOTE, 25_000, b"choice/1");
    let mut totals = [0u64; 2];
    let mut voted: HashSet<[u8; 32]> = HashSet::new();
    for (v, choice) in [(&v1, 1usize), (&v2, 0), (&v3, 1)] {
        let ctx = [b"choice/".as_slice(), &[b'0' + choice as u8]].concat();
        verify_bundle(v, &sighash(v, &POLL, &ctx)).expect("a vote verifies under the poll domain and its choice");
        assert_eq!(v.anchor, shadow_root, "it spends from the shadow pool");
        let other = [b"choice/".as_slice(), &[b'0' + (1 - choice) as u8]].concat();
        assert!(verify_bundle(v, &sighash(v, &POLL, &other)).is_err(), "the choice cannot be switched");
        assert!(verify_bundle(v, &sighash(v, &REGISTER, &ctx)).is_err());
        assert!(verify_bundle(v, &sighash(v, &CHAIN, b"tx")).is_err(), "it is not a payment on the chain");
        assert!(v.value_balance > 0);
        for x in &v.actions {
            assert!(voted.insert(x.nullifier), "each shadow note votes once");
        }
        totals[choice] += v.value_balance as u64;
    }
    assert_eq!(totals, [30_000, 85_000]);

    // ---- what an observer has ----
    // Public in the registrations: real nullifiers and the output commitments. Public in the votes:
    // shadow nullifiers, weight, choice. No value of one set appears in the other.
    let reg_public: HashSet<[u8; 32]> =
        [&reg_a, &reg_b].iter().flat_map(|r| r.actions.iter().flat_map(|x| [x.nullifier, x.cmx])).collect();
    assert!(voted.is_disjoint(&reg_public), "no vote nullifier equals anything a registration shows");
    // The same shadow note voted again (another choice) shows the same nullifier: the tally drops it.
    let again = vote(&pool_a, A_VOTE, 60_000, b"choice/0");
    let first: HashSet<[u8; 32]> = v1.actions.iter().map(|x| x.nullifier).collect();
    assert!(again.actions.iter().any(|x| first.contains(&x.nullifier)), "a second vote with the same note is detectable");
    println!("totals: {totals:?}; registrations show {} values, votes show {} nullifiers, none in common", reg_public.len(), voted.len());
}
