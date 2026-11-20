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

// ---------------------------------------------------------------------------------------------
// Further probes of the same design (20 Nov, second pass). Each states a rule a tallier would
// apply and checks it against the real builder and verifier.
// ---------------------------------------------------------------------------------------------

const SHADOW: [u8; 32] = [0x73; 32]; // would be H("shadow transfer", epoch id)
const POLL2: [u8; 32] = [0x74; 32];
const D_VOTE: [u8; 32] = [79; 32]; // a delegate's vote key

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The chain to the snapshot and both registrations, as in the first test.
fn registered() -> (ShieldedBundle, ShieldedBundle, WalletDb, WalletDb) {
    let coinbase = vec![cb(A, "a0", 10_000), cb(A, "a1", 50_000), cb(A, "a2", 30_000), cb(B, "b0", 20_000), cb(B, "b1", 5_000)];
    let mut a = WalletDb::from_seed(A).unwrap();
    let mut b = WalletDb::from_seed(B).unwrap();
    a.ingest_block(&coinbase, &[]);
    b.ingest_block(&coinbase, &[]);
    let coins = |db: &WalletDb| -> Vec<(Note, MerklePath)> { db.notes().iter().map(|n| (n.note, db.witness_path(n.position).unwrap())).collect() };
    let reg_a = bundle(A, coins(&a), &[(addr(A_VOTE), 60_000, [0; 512]), (addr(A_VOTE), 30_000, [0; 512])], 0, &REGISTER, b"register", SNAPSHOT_BLOCK);
    let reg_b = bundle(B, coins(&b), &[(addr(B_VOTE), 25_000, [0; 512])], 0, &REGISTER, b"register", SNAPSHOT_BLOCK);
    (reg_a, reg_b, a, b)
}

fn spend(pool: &WalletDb, seed: [u8; 32], value: u64, payees: &[([u8; 43], u64, [u8; 512])], fee: u64, domain: &[u8; 32], ctx: &[u8]) -> ShieldedBundle {
    let n = pool.notes().iter().find(|n| n.value() == value).expect("the shadow note");
    bundle(seed, vec![(n.note, pool.witness_path(n.position).unwrap())], payees, fee, domain, ctx, [0xCD; 32])
}

/// SEALED BALLOT. The signatures cover `choice ‖ salt`; the salt is not in the ballot. Until the
/// voter publishes those bytes nobody can tell which choice the ballot is for, and afterwards
/// anyone can check it.
#[test]
fn a_ballot_is_sealed_by_withholding_its_context() {
    let (reg_a, reg_b, _, _) = registered();
    let mut pool = WalletDb::from_seed(A_VOTE).unwrap();
    pool.ingest_block(&[], &[&reg_a, &reg_b]);
    let salt = [0x5A; 32];
    let ctx = |choice: u8, salt: &[u8; 32]| [b"choice/".as_slice(), &[choice], salt].concat();
    let sealed = spend(&pool, A_VOTE, 60_000, &[(addr(A_VOTE), 0, [0; 512])], 60_000, &POLL, &ctx(1, &salt));
    // What is posted while the poll is open: the bundle. Weight visible, choice not.
    assert_eq!(sealed.value_balance, 60_000);
    for guess in 0u8..=3 {
        assert!(verify_bundle(&sealed, &sighash(&sealed, &POLL, &[b"choice/".as_slice(), &[guess]].concat())).is_err(), "no choice opens it without the salt");
        assert!(verify_bundle(&sealed, &sighash(&sealed, &POLL, &ctx(guess, &[0; 32]))).is_err(), "nor with a guessed salt");
    }
    // The reveal: 33 bytes, publishable by anyone who was given them.
    verify_bundle(&sealed, &sighash(&sealed, &POLL, &ctx(1, &salt))).expect("the reveal opens it");
    assert!(verify_bundle(&sealed, &sighash(&sealed, &POLL, &ctx(0, &salt))).is_err(), "and it opens to one choice only");
}

/// THE LOCK. A registration counts only if its coins are still unspent when the roll closes. A
/// holder who moves a registered coin before that is left out of the pool, and a vote built
/// against a pool that includes them is anchored at the wrong root.
#[test]
fn a_registration_whose_coins_move_before_the_roll_closes_is_left_out() {
    let (reg_a, reg_b, _, b) = registered();
    // After registering, B pays someone on chain with one registered coin.
    let n = b.notes().iter().find(|n| n.value() == 20_000).unwrap();
    let payment = bundle(B, vec![(n.note, b.witness_path(n.position).unwrap())], &[(addr(A), 19_000, [0; 512])], 1_000, &CHAIN, b"tx", SNAPSHOT_BLOCK);
    verify_bundle(&payment, &sighash(&payment, &CHAIN, b"tx")).expect("an ordinary payment");
    // The tallier's rule at the close: every nullifier a registration shows must be absent from
    // the chain's spent set. Registrations show real nullifiers, so this is a set lookup.
    let spent_at_close: HashSet<[u8; 32]> = payment.actions.iter().map(|x| x.nullifier).collect();
    let counted: Vec<&ShieldedBundle> = [&reg_a, &reg_b].into_iter().filter(|r| r.actions.iter().all(|x| !spent_at_close.contains(&x.nullifier))).collect();
    assert_eq!(counted.len(), 1, "B's registration is out: one of its coins moved");
    let mut official = WalletDb::from_seed(A_VOTE).unwrap();
    official.ingest_block(&[], &counted);
    // B can still build a vote against a tree of its own making...
    let mut wishful = WalletDb::from_seed(B_VOTE).unwrap();
    wishful.ingest_block(&[], &[&reg_a, &reg_b]);
    let vote_b = spend(&wishful, B_VOTE, 25_000, &[(addr(B_VOTE), 0, [0; 512])], 25_000, &POLL, b"choice/1");
    verify_bundle(&vote_b, &sighash(&vote_b, &POLL, b"choice/1")).expect("the proof itself is fine");
    // ...but its anchor is not the pool's root, which is what the tallier compares.
    assert_ne!(vote_b.anchor, official.anchor());
    let vote_a = spend(&official, A_VOTE, 60_000, &[(addr(A_VOTE), 0, [0; 512])], 60_000, &POLL, b"choice/0");
    assert_eq!(vote_a.anchor, official.anchor());
}

/// DELEGATION AS A SHADOW PAYMENT. A pays one shadow note to a delegate's vote key with an
/// unbroadcast bundle under the shadow-transfer domain. The tallier appends its outputs; the
/// delegate votes with the weight. A cannot also vote with the note it gave away.
#[test]
fn a_shadow_note_can_be_paid_to_a_delegate() {
    let (reg_a, reg_b, _, _) = registered();
    let mut pool_a = WalletDb::from_seed(A_VOTE).unwrap();
    let mut pool_d = WalletDb::from_seed(D_VOTE).unwrap();
    for p in [&mut pool_a, &mut pool_d] {
        p.ingest_block(&[], &[&reg_a, &reg_b]);
    }
    let root_before = pool_a.anchor();
    let given = pool_a.notes().iter().find(|n| n.value() == 30_000).unwrap().nullifier();
    let transfer = spend(&pool_a, A_VOTE, 30_000, &[(addr(D_VOTE), 30_000, [0; 512])], 0, &SHADOW, b"transfer");
    verify_bundle(&transfer, &sighash(&transfer, &SHADOW, b"transfer")).expect("a shadow transfer verifies under its own domain");
    assert_eq!((transfer.anchor, transfer.value_balance), (root_before, 0));
    assert!(verify_bundle(&transfer, &sighash(&transfer, &POLL, b"choice/1")).is_err(), "a transfer is not a vote");
    // Tallier: the transfer's nullifiers leave the pool, its outputs join it. A poll opened after
    // this point uses the new root and the new spent set.
    let moved: HashSet<[u8; 32]> = transfer.actions.iter().map(|x| x.nullifier).collect();
    assert!(moved.contains(&given));
    for p in [&mut pool_a, &mut pool_d] {
        p.ingest_block(&[], &[&transfer]);
    }
    let root_at_open = pool_d.anchor();
    assert_ne!(root_at_open, root_before);
    assert_eq!(pool_d.notes().iter().map(|n| n.value()).sum::<u64>(), 30_000, "the delegate holds the weight");
    assert!(pool_a.notes().iter().all(|n| n.value() != 30_000), "A's wallet no longer holds it");
    let vote_d = spend(&pool_d, D_VOTE, 30_000, &[(addr(D_VOTE), 0, [0; 512])], 30_000, &POLL, b"choice/1");
    verify_bundle(&vote_d, &sighash(&vote_d, &POLL, b"choice/1")).expect("the delegate's vote");
    assert_eq!(vote_d.anchor, root_at_open);
    assert!(vote_d.actions.iter().all(|x| !moved.contains(&x.nullifier)), "the delegate votes with a new note, not the one A spent");
    // A still votes its other note against the same root.
    let vote_a = spend(&pool_a, A_VOTE, 60_000, &[(addr(A_VOTE), 0, [0; 512])], 60_000, &POLL, b"choice/0");
    assert_eq!(vote_a.anchor, root_at_open);
}

/// REISSUE. A vote that is a shadow self-transfer (nothing leaves, `value_balance` 0) with its
/// output DISCLOSED: address, value and seed. The disclosed value is the weight, and the disclosed
/// note is the voter's note for the next poll. Whoever reads the disclosure can recompute the
/// commitment but not the note's nullifier, so the next vote cannot be connected to this one.
#[test]
fn a_vote_can_reissue_its_note_for_the_next_poll() {
    use kaspa_shielded_core::payproof::{PaymentDisclosure, verify as verify_disclosure};
    use orchard::note::ExtractedNoteCommitment;
    let (reg_a, reg_b, _, _) = registered();
    let mut pool = WalletDb::from_seed(A_VOTE).unwrap();
    pool.ingest_block(&[], &[&reg_a, &reg_b]);
    let root1 = pool.anchor();
    // Poll 1: spend the 60,000 note to self, fee 0.
    let vote1 = spend(&pool, A_VOTE, 60_000, &[(addr(A_VOTE), 60_000, [0; 512])], 0, &POLL, b"choice/1");
    verify_bundle(&vote1, &sighash(&vote1, &POLL, b"choice/1")).expect("vote 1");
    assert_eq!((vote1.anchor, vote1.value_balance), (root1, 0));
    // The tallier's tree for the next poll: the outputs of poll 1's votes.
    let mut pool2 = WalletDb::from_seed(A_VOTE).unwrap();
    pool2.ingest_block(&[], &[&vote1]);
    let new = pool2.notes().iter().find(|n| n.value() == 60_000).expect("the reissued note");
    let cmx = ExtractedNoteCommitment::from(new.note.commitment()).to_bytes();
    let index = vote1.actions.iter().position(|x| x.cmx == cmx).expect("its action");
    let disclosure = PaymentDisclosure {
        v: 1,
        txid: hexs(&[0; 32]),
        daa: 0,
        action_index: index as u32,
        recipient: hexs(&new.note.recipient().to_raw_address_bytes()),
        value: 60_000,
        rseed: hexs(new.note.rseed().as_bytes()),
        memo: vec![],
    };
    verify_disclosure(&disclosure, &vote1.actions).expect("anyone checks the weight against the bundle");
    let mut inflated = disclosure.clone();
    inflated.value = 60_001;
    assert!(verify_disclosure(&inflated, &vote1.actions).is_err(), "a larger weight does not open the commitment");
    // Poll 2: the reissued note votes.
    let vote2 = spend(&pool2, A_VOTE, 60_000, &[(addr(A_VOTE), 60_000, [0; 512])], 0, &POLL2, b"choice/0");
    verify_bundle(&vote2, &sighash(&vote2, &POLL2, b"choice/0")).expect("vote 2");
    assert_eq!(vote2.anchor, pool2.anchor());
    // Everything poll 1 made public about the note: the bundle and the disclosure. The nullifier
    // poll 2 shows is none of it.
    let public1: HashSet<[u8; 32]> = vote1.actions.iter().flat_map(|x| [x.nullifier, x.cmx, x.ephemeral_key]).collect();
    let shown2: HashSet<[u8; 32]> = vote2.actions.iter().map(|x| x.nullifier).collect();
    assert!(shown2.contains(&new.nullifier()));
    assert!(shown2.is_disjoint(&public1));
    let shown1: HashSet<[u8; 32]> = vote1.actions.iter().map(|x| x.nullifier).collect();
    assert!(shown1.is_disjoint(&shown2), "the two polls show different nullifiers for the same voter");
}

/// SIZE. A pool as large as 5,000 registrations of 4 notes: what the device must hold to build
/// its own path (so it never asks a server for it), and how long that takes. Plus the cost of
/// checking one registration and one vote.
#[test]
fn a_device_builds_its_path_from_the_whole_pool() {
    let (reg_a, reg_b, _, _) = registered();
    // 20,000 other shadow notes ahead of ours. Their content does not matter to the tree; coinbase
    // descriptors are the cheapest way to make real leaves.
    let filler: Vec<_> = (0..20_000u32).map(|i| cb(B, &format!("s{i}"), 1)).collect();
    let mut pool = WalletDb::from_seed(A_VOTE).unwrap();
    let t = Instant::now();
    pool.ingest_block(&filler, &[]);
    pool.ingest_block(&[], &[&reg_a, &reg_b]);
    println!("pool of {} leaves ({} KB of commitments) built in {:.2?}", pool.size(), pool.size() * 32 / 1024, t.elapsed());
    let n = pool.notes().iter().find(|n| n.value() == 60_000).unwrap();
    let t = Instant::now();
    let path = pool.witness_path(n.position).unwrap();
    println!("own path in {:.2?}", t.elapsed());
    let vote = bundle(A_VOTE, vec![(n.note, path)], &[(addr(A_VOTE), 0, [0; 512])], 60_000, &POLL, b"choice/1", [0xCD; 32]);
    assert_eq!(vote.anchor, pool.anchor());
    let t = Instant::now();
    for _ in 0..20 {
        verify_bundle(&vote, &sighash(&vote, &POLL, b"choice/1")).unwrap();
    }
    println!("checking a vote (2 actions): {:.2?} each", t.elapsed() / 20);
    let t = Instant::now();
    for _ in 0..20 {
        verify_bundle(&reg_a, &sighash(&reg_a, &REGISTER, b"register")).unwrap();
    }
    println!("checking a registration (3 actions): {:.2?} each", t.elapsed() / 20);
}
