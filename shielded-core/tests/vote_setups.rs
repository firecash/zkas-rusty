//! Poll setups and voter rolls end to end at library level, on the real wallet database, builders
//! and verifier: holds, voting again, polls that never close with ballots anchored after the
//! snapshot, sealed ballots and their reveals, and rolls with a lock, a pool and delegation.
//!
//! chain: b0 (coinbase: A a0 10,000 a1 50,000; B b0 20,000 b1 5,000) == SNAPSHOT (daa 2) ==
//!        b1 (daa 5: A pays B from a1; coinbase A a2 70,000) == CHECKPOINT (daa 5) ==
//!
//! Run: cargo test --release -p kaspa-shielded-core --features circuit --test vote_setups -- --nocapture
#![cfg(feature = "circuit")]
use kaspa_shielded_core::bundle::ShieldedBundle;
use kaspa_shielded_core::coinbase::{CoinbaseNoteDesc, derive_coinbase_note_desc};
use kaspa_shielded_core::verify::{sighash, verify_bundle};
use kaspa_shielded_core::vote::{
    BallotError, BoxMessage, Hold, NEVER, Offered, Poll, Reveal, SEALED, Setup, Standing, Tally, VoteBuildError, ballot_id, build_ballot,
    build_ballot_with, spent_set_hash,
};
use kaspa_shielded_core::vote_roll::{PoolBuilder, PoolOffered, Roll, RollError, build_registration, build_transfer, vote_seed};
use kaspa_shielded_core::wallet::build::{SendShape, ShieldedKeys, build_wallet_payment_multi_anchored_with};
use kaspa_shielded_core::walletdb::WalletDb;
use orchard::note::Note;
use orchard::tree::MerklePath;
use std::collections::{HashMap, HashSet};

const CHAIN: [u8; 32] = [0x55; 32];
const A: [u8; 32] = [42; 32];
const B: [u8; 32] = [43; 32];
const D: [u8; 32] = [44; 32];
const SNAPSHOT_BLOCK: [u8; 32] = [0xAB; 32];
const CHECKPOINT_BLOCK: [u8; 32] = [0xC5; 32];

fn addr(seed: [u8; 32]) -> [u8; 43] {
    ShieldedKeys::from_seed(seed).unwrap().address().to_raw_address_bytes()
}

fn cb(seed: [u8; 32], tag: &str, value: u64) -> (CoinbaseNoteDesc, u64) {
    (derive_coinbase_note_desc(addr(seed), tag.as_bytes()), value)
}

struct Chain {
    b0: Vec<(CoinbaseNoteDesc, u64)>,
    b1_coinbase: Vec<(CoinbaseNoteDesc, u64)>,
    b1_tx: ShieldedBundle,
    spent_at_snapshot: HashSet<[u8; 32]>,
}

fn chain() -> Chain {
    let b0 = vec![cb(A, "a0", 10_000), cb(A, "a1", 50_000), cb(B, "b0", 20_000), cb(B, "b1", 5_000)];
    let mut a = WalletDb::from_seed(A).unwrap();
    a.ingest_block(&b0, &[]);
    let n = a.notes().iter().find(|n| n.value() == 50_000).unwrap();
    let tx = build_wallet_payment_multi_anchored_with(
        A,
        vec![(n.note, a.witness_path(n.position).unwrap())],
        &[(addr(B), 49_000, [0; 512])],
        1_000,
        &CHAIN,
        b"tx",
        false,
        Some(SNAPSHOT_BLOCK),
        SendShape::LEGACY,
    )
    .unwrap();
    let b1_tx = ShieldedBundle::from_bytes_at(&tx, true).unwrap();
    verify_bundle(&b1_tx, &sighash(&b1_tx, &CHAIN, b"tx")).unwrap();
    Chain { b0, b1_coinbase: vec![cb(A, "a2", 70_000)], b1_tx, spent_at_snapshot: HashSet::new() }
}

/// A wallet replayed to the snapshot (after b0), or to the checkpoint (after b1).
fn wallet(seed: [u8; 32], c: &Chain, to_checkpoint: bool) -> WalletDb {
    let mut db = WalletDb::from_seed(seed).unwrap();
    db.ingest_block(&c.b0, &[]);
    if to_checkpoint {
        db.ingest_block(&c.b1_coinbase, &[&c.b1_tx]);
    }
    db
}

fn inputs(db: &WalletDb, values: &[u64]) -> Vec<(Note, MerklePath)> {
    values
        .iter()
        .map(|v| {
            let n = db.notes().iter().find(|n| n.value() == *v).unwrap_or_else(|| panic!("a note of {v}"));
            (n.note, db.witness_path(n.position).unwrap())
        })
        .collect()
}

fn poll(c: &Chain, setup: Setup, close: u64) -> Poll {
    let snap = wallet(A, c, false);
    let p = Poll {
        network: CHAIN,
        snapshot_block: SNAPSHOT_BLOCK,
        snapshot_daa: 2,
        snapshot_leaves: snap.size(),
        snapshot_root: snap.anchor(),
        snapshot_nullifiers: 0,
        snapshot_spent_hash: spent_set_hash([]),
        open_daa: 3,
        close_daa: close,
        min_weight: 1,
        text_hash: [0; 32],
        title: "setups".into(),
        choices: vec!["yes".into(), "no".into()],
        setup,
    };
    p.validate().unwrap();
    Poll::from_bytes(&p.to_bytes()).unwrap()
}

/// Every nullifier b1 spends, as the tallier hears of them.
fn b1_spends(c: &Chain) -> Vec<[u8; 32]> {
    c.b1_tx.actions.iter().map(|a| a.nullifier).collect()
}

fn msg(p: &Poll, body: Vec<u8>) -> BoxMessage {
    BoxMessage::ballot(&p.id(), body)
}

#[test]
fn holds_and_voting_again() {
    let c = chain();
    let snap = wallet(A, &c, false);
    let spent = |n: &[u8; 32]| c.spent_at_snapshot.contains(n);

    // No hold: A votes a0 + a1 at the snapshot, then pays from a1. The ballot still counts.
    let free = poll(&c, Setup::default(), 100);
    let ballot = build_ballot(A, inputs(&snap, &[10_000, 50_000]), &free, 0).unwrap();
    let mut t = Tally::new(free.clone());
    assert_eq!(t.offer(&msg(&free, ballot.clone()), 4, spent), Offered::Counted { choice: 0, weight: 60_000 });
    assert!(!t.tracks_spends());
    for nf in b1_spends(&c) {
        t.note_spent(nf, 5);
    }
    assert_eq!(t.totals(), vec![60_000, 0]);

    // Hold until the close: the same move puts the ballot out, and frees a0 for a later ballot.
    let held = poll(&c, Setup { hold: Hold::UntilClose, ..Setup::default() }, 100);
    let ballot = build_ballot(A, inputs(&snap, &[10_000, 50_000]), &held, 0).unwrap();
    let mut t = Tally::new(held.clone());
    assert!(t.tracks_spends());
    assert_eq!(t.offer(&msg(&held, ballot), 4, spent), Offered::Counted { choice: 0, weight: 60_000 });
    for nf in b1_spends(&c) {
        t.note_spent(nf, 5);
    }
    assert_eq!(t.totals(), vec![0, 0]);
    let (count, standing) = t.standings();
    assert_eq!(standing[0].1, Standing::Out(BallotError::Moved));
    assert_eq!(count.out, 1);
    let again = build_ballot(A, inputs(&snap, &[10_000]), &held, 1).unwrap();
    assert_eq!(t.offer(&msg(&held, again), 6, spent), Offered::Counted { choice: 1, weight: 10_000 });
    assert_eq!(t.totals(), vec![0, 10_000], "the coin that stayed counts again in a later ballot");

    // A hold that runs past the close must not let a voter switch after the close. The voter posts
    // two ballots on the big coin a1... here: X = {a0, a1} for yes, then Y = {a0} for no, both before
    // the move. X stands, Y is out. When a1 moves (after both were accepted), X is out, and Y must
    // NOT come back: it lost to X when it was accepted. Only a ballot posted after the move may
    // vote a0 again.
    let lockin = poll(&c, Setup { hold: Hold::UntilDaa(500), ..Setup::default() }, 100);
    let x = build_ballot(A, inputs(&snap, &[10_000, 50_000]), &lockin, 0).unwrap();
    let y = build_ballot(A, inputs(&snap, &[10_000]), &lockin, 1).unwrap();
    let z = build_ballot(A, inputs(&snap, &[10_000]), &lockin, 0).unwrap();
    let mut t = Tally::new(lockin.clone());
    assert_eq!(t.offer(&msg(&lockin, x), 3, spent), Offered::Counted { choice: 0, weight: 60_000 });
    t.offer(&msg(&lockin, y), 4, spent);
    assert_eq!(t.totals(), vec![60_000, 0]);
    // What a relay asks before paying for another ballot: X's coins are taken while X stands.
    assert_eq!(t.taken().len(), 2);
    for nf in b1_spends(&c) {
        t.note_spent(nf, 5);
    }
    assert_eq!(t.totals(), vec![0, 0], "the move takes X out and does not bring Y back");
    assert!(t.taken().is_empty(), "a ballot whose coin moved holds nothing");
    let (_, s) = t.standings();
    assert_eq!((s[0].1, s[1].1), (Standing::Out(BallotError::Moved), Standing::Out(BallotError::AlreadyVoted)));
    assert_eq!(t.offer(&msg(&lockin, z), 6, spent), Offered::Counted { choice: 0, weight: 10_000 });
    assert_eq!(t.totals(), vec![10_000, 0], "a ballot posted after the move votes the coin that stayed");
    // The same with voting again allowed: Y replaced X when it was accepted, so the later move of
    // X's coin changes nothing.
    let lockin = poll(&c, Setup { hold: Hold::UntilDaa(500), revote: true, ..Setup::default() }, 100);
    let x = build_ballot(A, inputs(&snap, &[10_000, 50_000]), &lockin, 0).unwrap();
    let y = build_ballot(A, inputs(&snap, &[10_000]), &lockin, 1).unwrap();
    let mut t = Tally::new(lockin.clone());
    t.offer(&msg(&lockin, x), 3, spent);
    t.offer(&msg(&lockin, y), 4, spent);
    for nf in b1_spends(&c) {
        t.note_spent(nf, 5);
    }
    assert_eq!(t.totals(), vec![0, 10_000]);
    // Feeding the spends before the ballots gives the same count: only DAA scores decide.
    let mut t2 = Tally::new(lockin.clone());
    for nf in b1_spends(&c) {
        t2.note_spent(nf, 5);
    }
    let x = build_ballot(A, inputs(&snap, &[10_000, 50_000]), &lockin, 0).unwrap();
    let y = build_ballot(A, inputs(&snap, &[10_000]), &lockin, 1).unwrap();
    t2.offer(&msg(&lockin, x), 3, spent);
    t2.offer(&msg(&lockin, y), 4, spent);
    assert_eq!(t2.totals(), vec![0, 10_000]);

    // A hold that ended before the move: the ballot keeps counting.
    let short = poll(&c, Setup { hold: Hold::UntilDaa(4), ..Setup::default() }, 100);
    let ballot = build_ballot(A, inputs(&snap, &[10_000, 50_000]), &short, 0).unwrap();
    let mut t = Tally::new(short.clone());
    t.offer(&msg(&short, ballot), 4, spent);
    for nf in b1_spends(&c) {
        t.note_spent(nf, 5);
    }
    assert_eq!(t.totals(), vec![60_000, 0]);

    // Voting again: first wins, or the latest ballot of a coin wins.
    for (revote, expect) in [(false, vec![60_000, 0]), (true, vec![10_000, 50_000])] {
        let p = poll(&c, Setup { revote, ..Setup::default() }, 100);
        let first = build_ballot(A, inputs(&snap, &[10_000, 50_000]), &p, 0).unwrap();
        let second = build_ballot(A, inputs(&snap, &[50_000]), &p, 1).unwrap();
        let third = build_ballot(A, inputs(&snap, &[10_000]), &p, 0).unwrap();
        let mut t = Tally::new(p.clone());
        t.offer(&msg(&p, first), 4, spent);
        let o = t.offer(&msg(&p, second), 5, spent);
        let o3 = t.offer(&msg(&p, third), 6, spent);
        if revote {
            assert_eq!(o, Offered::Counted { choice: 1, weight: 50_000 });
            assert_eq!(o3, Offered::Counted { choice: 0, weight: 10_000 });
            let (_, s) = t.standings();
            assert_eq!(s[0].1, Standing::Out(BallotError::Replaced), "the second ballot replaced the whole first one");
        } else {
            assert_eq!(o, Offered::Rejected(BallotError::AlreadyVoted));
            assert_eq!(o3, Offered::Rejected(BallotError::AlreadyVoted));
        }
        assert_eq!(t.totals(), expect, "revote = {revote}");
    }
}

#[test]
fn a_poll_that_never_closes_counts_coins_that_are_still_unspent() {
    let c = chain();
    let snap = wallet(A, &c, false);
    let later = wallet(A, &c, true);
    let roots: HashMap<[u8; 32], (u64, [u8; 32])> = HashMap::from([(SNAPSHOT_BLOCK, (2, snap.anchor())), (CHECKPOINT_BLOCK, (5, later.anchor()))]);
    let anchor_root = |b: &[u8; 32]| roots.get(b).copied();
    let spent = |n: &[u8; 32]| c.spent_at_snapshot.contains(n);
    let standing = poll(&c, Setup { revote: true, hold: Hold::WhileUnspent, any_anchor: true, ..Setup::default() }, NEVER);
    assert_eq!(standing.settles_at(), None);
    let mut t = Tally::new(standing.clone());

    // A votes everything at the snapshot.
    let first = build_ballot(A, inputs(&snap, &[10_000, 50_000]), &standing, 0);
    assert!(matches!(first, Err(VoteBuildError::Setup(BallotError::WrongSnapshot))), "this poll's ballots name their anchor");
    let first = build_ballot_with(A, inputs(&snap, &[10_000, 50_000]), &standing, 0, None, Some((SNAPSHOT_BLOCK, snap.anchor()))).unwrap();
    assert_eq!(t.offer_with(&msg(&standing, first), 3, spent, anchor_root), Offered::Counted { choice: 0, weight: 60_000 });
    // Then pays from a1 and receives a2 (b1). The count follows the coins: a1 is gone.
    for nf in b1_spends(&c) {
        t.note_spent(nf, 5);
    }
    assert_eq!(t.totals(), vec![0, 0], "the ballot's coins moved; it is out, and a0 is free again");
    // A new ballot anchored at the checkpoint votes a0 and a2, a coin made after the snapshot.
    let anchor = (CHECKPOINT_BLOCK, later.anchor());
    let second = build_ballot_with(A, inputs(&later, &[10_000, 70_000]), &standing, 1, None, Some(anchor)).unwrap();
    assert_eq!(t.offer_with(&msg(&standing, second.clone()), 6, spent, anchor_root), Offered::Counted { choice: 1, weight: 80_000 });
    assert_eq!(t.totals(), vec![0, 80_000]);

    // An anchor the chain never had, or one after the ballot's own acceptance, is refused.
    let forged_roots = |b: &[u8; 32]| (b == &CHECKPOINT_BLOCK).then_some((5, [9u8; 32]));
    let mut t2 = Tally::new(standing.clone());
    assert_eq!(t2.offer_with(&msg(&standing, second.clone()), 6, spent, forged_roots), Offered::Rejected(BallotError::WrongSnapshot));
    assert_eq!(t2.offer_with(&msg(&standing, second), 4, spent, anchor_root), Offered::Rejected(BallotError::WrongSnapshot));
}

#[test]
fn sealed_ballots_count_only_once_revealed() {
    let c = chain();
    let snap = wallet(A, &c, false);
    let b = wallet(B, &c, false);
    let spent = |n: &[u8; 32]| c.spent_at_snapshot.contains(n);
    let sealed = poll(&c, Setup { reveal_until: Some(200), ..Setup::default() }, 100);
    let salt_a = [0x5A; 32];
    let salt_b = [0x5B; 32];

    // Open ballots are refused by a sealed poll, and a salt is refused by an open one.
    assert!(matches!(build_ballot(A, inputs(&snap, &[10_000]), &sealed, 0), Err(VoteBuildError::Setup(BallotError::NeedsSalt))));
    let open = poll(&c, Setup::default(), 100);
    assert!(matches!(build_ballot_with(A, inputs(&snap, &[10_000]), &open, 0, Some(&salt_a), None), Err(VoteBuildError::Setup(BallotError::NotSealed))));

    let ballot_a = build_ballot_with(A, inputs(&snap, &[10_000, 50_000]), &sealed, 1, Some(&salt_a), None).unwrap();
    assert_eq!(ballot_a[0], SEALED, "the posted ballot does not name its choice");
    let ballot_b = build_ballot_with(B, inputs(&b, &[20_000]), &sealed, 0, Some(&salt_b), None).unwrap();

    // A copy of A's ballot with a broken signature (as a prover holding A's viewing key could
    // make): the commitment is in the ballot, so the tally verifies it when posted and refuses it.
    let mut bundle = ShieldedBundle::from_bytes_at(&ballot_a[33..], true).unwrap();
    bundle.actions[0].spend_auth_sig[3] ^= 1;
    let commitment: [u8; 32] = ballot_a[1..33].try_into().unwrap();
    let fake = kaspa_shielded_core::vote::sealed_ballot_body(&commitment, &bundle);
    // A second sealed ballot of A's coins for the other choice: a voter who posts both could
    // reveal whichever suits them after seeing the others. The first posted stands.
    let other_choice = build_ballot_with(A, inputs(&snap, &[10_000, 50_000]), &sealed, 0, Some(&[0x77; 32]), None).unwrap();

    let mut t = Tally::new(sealed.clone());
    let id = *t.poll_id();
    assert_eq!(t.offer(&msg(&sealed, fake), 4, spent), Offered::Rejected(BallotError::Invalid));
    assert_eq!(t.offer(&msg(&sealed, ballot_a.clone()), 5, spent), Offered::Sealed { weight: 60_000 });
    // What a reveal escrow checks a reveal against: the commitment the ballot carries.
    assert_eq!(t.commitment_of(&ballot_id(&ballot_a)), Some(kaspa_shielded_core::vote::seal(&id, 1, &salt_a)));
    assert_eq!(t.commitment_of(&[0; 32]), None);
    assert!(!t.is_open(&ballot_id(&ballot_a)));
    assert_eq!(t.offer(&msg(&sealed, other_choice), 6, spent), Offered::Rejected(BallotError::AlreadyVoted));
    // B's reveal is mined before B's ballot: it waits for it.
    let reveal_b = Reveal { ballot: ballot_id(&ballot_b), choice: 0, salt: salt_b };
    assert_eq!(t.offer(&BoxMessage::reveal(&id, &reveal_b), 6, spent), Offered::Rejected(BallotError::UnknownBallot));
    assert_eq!(t.offer(&msg(&sealed, ballot_b), 7, spent), Offered::Revealed { choice: 0, weight: 20_000 });
    let c0 = t.count();
    assert_eq!((c0.totals.clone(), c0.sealed, c0.sealed_weight), (vec![20_000, 0], 1, 60_000), "A's choice unknown while sealed");

    // A wrong salt or a wrong choice opens nothing; the right one opens A's ballot once.
    let try_open = |t: &mut Tally, ballot: &[u8], choice: u8, salt: [u8; 32], daa: u64| {
        t.offer(&BoxMessage::reveal(&id, &Reveal { ballot: ballot_id(ballot), choice, salt }), daa, spent)
    };
    assert_eq!(try_open(&mut t, &ballot_a, 0, salt_a, 101), Offered::Rejected(BallotError::Invalid));
    assert_eq!(try_open(&mut t, &ballot_a, 1, [0; 32], 101), Offered::Rejected(BallotError::Invalid));
    assert_eq!(try_open(&mut t, &ballot_a, 1, salt_a, 102), Offered::Revealed { choice: 1, weight: 60_000 });
    assert!(t.is_open(&ballot_id(&ballot_a)));
    assert_eq!(try_open(&mut t, &ballot_a, 1, salt_a, 103), Offered::Ignored, "a second reveal changes nothing");
    assert_eq!(t.totals(), vec![20_000, 60_000]);
    let (fin, _) = t.final_standings();
    assert_eq!((fin.totals, fin.sealed), (vec![20_000, 60_000], 0));
    // check_sealed_ballot: what a relay holding the reveal checks before posting.
    assert!(kaspa_shielded_core::vote::check_sealed_ballot(&sealed, &ballot_a, 1, &salt_a).is_ok());
    assert_eq!(kaspa_shielded_core::vote::check_sealed_ballot(&sealed, &ballot_a, 0, &salt_a).map(|_| ()), Err(BallotError::Invalid));

    // Reveals after the end of the reveals do not count.
    let mut late = Tally::new(sealed.clone());
    late.offer(&msg(&sealed, ballot_a.clone()), 5, spent);
    assert_eq!(try_open(&mut late, &ballot_a, 1, salt_a, 201), Offered::Rejected(BallotError::OutsideWindow));
    assert_eq!(late.final_standings().0.totals, vec![0, 0]);
}

#[test]
fn a_roll_with_a_lock_a_pool_and_a_delegation() {
    let c = chain();
    let a = wallet(A, &c, false);
    let b = wallet(B, &c, false);
    let snap = &a;
    let roll = Roll {
        network: CHAIN,
        snapshot_block: SNAPSHOT_BLOCK,
        snapshot_daa: 2,
        snapshot_leaves: snap.size(),
        snapshot_root: snap.anchor(),
        snapshot_nullifiers: 0,
        snapshot_spent_hash: spent_set_hash([]),
        register_open: 3,
        register_close: 10,
        lock_until: 12,
        // A fixed pool, so pool notes can be passed on (delegation, below).
        standing: false,
        delegation: true,
        title: "roll".into(),
    };
    roll.validate().unwrap();
    let rid = roll.id();
    let spent = |n: &[u8; 32]| c.spent_at_snapshot.contains(n);

    // Registrations: A registers a0 in two pool notes; B registers b0 + b1 in one; A registers a1
    // separately (and will move it before the lock ends, as b1 does in the chain).
    let reg_a = build_registration(A, inputs(&a, &[10_000]), &roll, &[6_000, 4_000]).unwrap();
    let reg_a1 = build_registration(A, inputs(&a, &[50_000]), &roll, &[50_000]).unwrap();
    let reg_b = build_registration(B, inputs(&b, &[20_000, 5_000]), &roll, &[25_000]).unwrap();
    assert_eq!(reg_a.value_balance, 0, "a registration shows no amount");
    assert!(build_registration(A, inputs(&a, &[10_000]), &roll, &[6_000]).is_err(), "the parts must add up to the coins");

    let mut pool = PoolBuilder::new(roll.clone());
    assert_eq!(pool.offer(&roll.registration_message(&reg_a), 2, spent), PoolOffered::Rejected(RollError::OutsideWindow));
    assert_eq!(pool.offer(&roll.registration_message(&reg_a), 3, spent), PoolOffered::Registered);
    assert_eq!(pool.offer(&roll.registration_message(&reg_a), 4, spent), PoolOffered::Rejected(RollError::AlreadyRegistered));
    assert_eq!(pool.offer(&roll.registration_message(&reg_a1), 4, spent), PoolOffered::Registered);
    assert_eq!(pool.offer(&roll.registration_message(&reg_b), 4, spent), PoolOffered::Registered);
    // A registration is not a payment, nor a registration of another roll.
    assert!(verify_bundle(&reg_b, &sighash(&reg_b, &CHAIN, b"tx")).is_err());
    let mut other = roll.clone();
    other.title = "another roll".into();
    let mut pool_other = PoolBuilder::new(other.clone());
    let cross = BoxMessage { poll_prefix: other.id()[..8].try_into().unwrap(), ..roll.registration_message(&reg_b) };
    assert_eq!(pool_other.offer(&cross, 4, spent), PoolOffered::Rejected(RollError::Invalid));

    // b1 moves a1 at daa 5, inside the lock: A's second registration is dropped at the freeze.
    for nf in b1_spends(&c) {
        pool.note_spent(nf, 5);
    }
    let early = build_transfer(vote_seed(&A, &rid), vec![], &roll, &[]).is_err();
    assert!(early, "a transfer needs inputs");
    pool.freeze();
    assert_eq!(pool.counts(), (2, 1, 2));
    let facts = pool.facts([0xF1; 32], 13).unwrap();
    println!("pool after the freeze: {} leaves", facts.leaves);

    // Each voter finds its pool notes by replaying the pool's records with its vote key.
    let replay = |seed: [u8; 32], recs: &[Vec<kaspa_shielded_core::wallet::CompactActionRecord>]| {
        let mut db = WalletDb::from_seed(seed).unwrap();
        for r in recs {
            db.ingest_block_compact_with_meta(&[], std::slice::from_ref(r), None);
        }
        db
    };
    let va = replay(vote_seed(&A, &rid), &pool.records_at(u64::MAX));
    let vb = replay(vote_seed(&B, &rid), &pool.records_at(u64::MAX));
    assert_eq!(va.anchor(), facts.root);
    let mut a_notes: Vec<u64> = va.notes().iter().map(|n| n.value()).collect();
    a_notes.sort();
    assert_eq!(a_notes, vec![4_000, 6_000], "A's pool notes; the dropped registration is not in the pool");
    assert_eq!(vb.notes().iter().map(|n| n.value()).sum::<u64>(), 25_000);
    // The wallet's own key (what a wallet service holds) sees nothing in the pool.
    assert!(replay(A, &pool.records_at(u64::MAX)).notes().is_empty());

    // A poll voted from the pool, at a block after the freeze.
    let mut p = poll(&c, Setup::default(), 100);
    facts.apply_to(rid, &mut p);
    p.open_daa = 14;
    p.validate().unwrap();
    let p = Poll::from_bytes(&p.to_bytes()).unwrap();
    let shadow_spent: HashSet<[u8; 32]> = pool.spent_sorted().into_iter().collect();
    let pool_spent = |n: &[u8; 32]| shadow_spent.contains(n);
    let vote_a = build_ballot(vote_seed(&A, &rid), inputs(&va, &[6_000]), &p, 0).unwrap();
    let vote_b = build_ballot(vote_seed(&B, &rid), inputs(&vb, &[25_000]), &p, 1).unwrap();
    // A vote made with the wallet's own key against the snapshot is not a vote of this poll.
    assert!(build_ballot(A, inputs(&a, &[10_000]), &p, 0).is_err());
    let mut t = Tally::new(p.clone());
    assert_eq!(t.offer(&msg(&p, vote_a.clone()), 15, pool_spent), Offered::Counted { choice: 0, weight: 6_000 });
    assert_eq!(t.offer(&msg(&p, vote_b), 15, pool_spent), Offered::Counted { choice: 1, weight: 25_000 });
    assert_eq!(t.totals(), vec![6_000, 25_000]);
    // Nothing a vote shows appears in any registration.
    let reg_public: HashSet<[u8; 32]> = [&reg_a, &reg_b].iter().flat_map(|r| r.actions.iter().flat_map(|x| [x.nullifier, x.cmx])).collect();
    let vote_nfs: HashSet<[u8; 32]> = ShieldedBundle::from_bytes_at(&vote_a[1..], true).unwrap().actions.iter().map(|x| x.nullifier).collect();
    assert!(vote_nfs.is_disjoint(&reg_public));

    // Delegation: A pays its 4,000 pool note to D's vote key. Too early (before the freeze) is
    // refused; after it, the pool grows and a poll taken later sees the delegate's note and not
    // A's.
    let d_vote = ShieldedKeys::from_seed(vote_seed(&D, &rid)).unwrap().address().to_raw_address_bytes();
    let transfer = build_transfer(vote_seed(&A, &rid), inputs(&va, &[4_000]), &roll, &[(d_vote, 4_000)]).unwrap();
    assert_eq!(pool.offer(&roll.transfer_message(&transfer), 12, spent), PoolOffered::Rejected(RollError::OutsideWindow));
    assert_eq!(pool.offer(&roll.transfer_message(&transfer), 20, spent), PoolOffered::Transferred);
    assert_eq!(pool.offer(&roll.transfer_message(&transfer), 21, spent), PoolOffered::Rejected(RollError::AlreadyRegistered));
    let facts2 = pool.facts([0xF2; 32], 21).unwrap();
    assert_ne!(facts2.root, facts.root);
    assert_eq!(facts2.spent, transfer.actions.len() as u64, "the transfer's spends, its padding included");
    let vd = replay(vote_seed(&D, &rid), &pool.records_at(u64::MAX));
    assert_eq!(vd.notes().iter().map(|n| n.value()).sum::<u64>(), 4_000, "the delegate holds the weight");
    let mut p2 = poll(&c, Setup::default(), 100);
    facts2.apply_to(rid, &mut p2);
    p2.open_daa = 22;
    let p2 = Poll::from_bytes(&p2.to_bytes()).unwrap();
    let shadow_spent2: HashSet<[u8; 32]> = pool.spent_sorted().into_iter().collect();
    let pool_spent2 = |n: &[u8; 32]| shadow_spent2.contains(n);
    let va2 = replay(vote_seed(&A, &rid), &pool.records_at(u64::MAX));
    let vote_d = build_ballot(vote_seed(&D, &rid), inputs(&vd, &[4_000]), &p2, 1).unwrap();
    let mut t2 = Tally::new(p2.clone());
    assert_eq!(t2.offer(&msg(&p2, vote_d), 23, pool_spent2), Offered::Counted { choice: 1, weight: 4_000 });
    // A still holds the 4,000 note in its old view (witnessed at the older root): that ballot is
    // anchored at the wrong root for this poll, and the note is spent in the pool anyway.
    assert!(build_ballot(vote_seed(&A, &rid), inputs(&va, &[4_000]), &p2, 0).is_err(), "the old witness does not reach the new root");
    assert!(va2.notes().iter().all(|n| n.value() != 4_000), "A's wallet no longer holds the delegated note");
    let vote_a2 = build_ballot(vote_seed(&A, &rid), inputs(&va2, &[6_000]), &p2, 0).unwrap();
    assert_eq!(t2.offer(&msg(&p2, vote_a2), 23, pool_spent2), Offered::Counted { choice: 0, weight: 6_000 });
    assert_eq!(t2.totals(), vec![6_000, 4_000]);
}

#[test]
fn a_roll_without_a_lock_keeps_coins_that_move_after_registering() {
    let c = chain();
    let a = wallet(A, &c, false);
    let spent = |n: &[u8; 32]| c.spent_at_snapshot.contains(n);
    let roll = Roll {
        network: CHAIN,
        snapshot_block: SNAPSHOT_BLOCK,
        snapshot_daa: 2,
        snapshot_leaves: a.size(),
        snapshot_root: a.anchor(),
        snapshot_nullifiers: 0,
        snapshot_spent_hash: spent_set_hash([]),
        register_open: 3,
        register_close: 10,
        lock_until: 2,
        standing: false,
        delegation: false,
        title: "no lock".into(),
    };
    assert!(!roll.has_lock());
    let reg = build_registration(A, inputs(&a, &[50_000]), &roll, &[50_000]).unwrap();
    // Registered at 4, the coin moves at 5: no lock, so it stays.
    let mut pool = PoolBuilder::new(roll.clone());
    assert_eq!(pool.offer(&roll.registration_message(&reg), 4, spent), PoolOffered::Registered);
    for nf in b1_spends(&c) {
        pool.note_spent(nf, 5);
    }
    pool.freeze();
    assert_eq!(pool.counts(), (1, 0, 0));
    // Registered at 6, after the coin moved at 5: dropped, even without a lock.
    let mut pool = PoolBuilder::new(roll.clone());
    assert_eq!(pool.offer(&roll.registration_message(&reg), 6, spent), PoolOffered::Registered);
    for nf in b1_spends(&c) {
        pool.note_spent(nf, 5);
    }
    pool.freeze();
    assert_eq!(pool.counts(), (0, 1, 0));
}

/// A STANDING roll: the lock never ends. A registration whose coins move after the pool formed is
/// left out of the pool of every poll taken after the move, and stays in the pool of polls taken
/// before it. Transfers are refused (a note passed on could not be dropped with its registration).
#[test]
fn a_standing_roll_drops_a_registration_whose_coins_move_after_the_pool_formed() {
    let c = chain();
    let a = wallet(A, &c, false);
    let b = wallet(B, &c, false);
    let spent = |n: &[u8; 32]| c.spent_at_snapshot.contains(n);
    let roll = Roll {
        network: CHAIN,
        snapshot_block: SNAPSHOT_BLOCK,
        snapshot_daa: 2,
        snapshot_leaves: a.size(),
        snapshot_root: a.anchor(),
        snapshot_nullifiers: 0,
        snapshot_spent_hash: spent_set_hash([]),
        register_open: 3,
        register_close: 4,
        lock_until: 4,
        standing: true,
        delegation: false,
        title: "standing".into(),
    };
    roll.validate().unwrap();
    let rid = roll.id();
    // A registers a1 (the coin b1 spends at daa 5, after the freeze at 4); B registers b0.
    let reg_a1 = build_registration(A, inputs(&a, &[50_000]), &roll, &[50_000]).unwrap();
    let reg_b = build_registration(B, inputs(&b, &[20_000]), &roll, &[20_000]).unwrap();
    let mut pool = PoolBuilder::new(roll.clone());
    assert_eq!(pool.offer(&roll.registration_message(&reg_a1), 3, spent), PoolOffered::Registered);
    assert_eq!(pool.offer(&roll.registration_message(&reg_b), 4, spent), PoolOffered::Registered);
    pool.freeze();
    for nf in b1_spends(&c) {
        pool.note_spent(nf, 5);
    }
    // A poll taken before the move sees both; one taken after sees only B's.
    let before = pool.facts([0xE4; 32], 4).unwrap();
    let after = pool.facts([0xE6; 32], 6).unwrap();
    assert_ne!(before.root, after.root);
    assert_eq!(pool.standing_at(4), (2, 0));
    assert_eq!(pool.standing_at(6), (1, 1));
    let va_before = {
        let mut db = WalletDb::from_seed(vote_seed(&A, &rid)).unwrap();
        for r in &pool.records_at(4) {
            db.ingest_block_compact_with_meta(&[], std::slice::from_ref(r), None);
        }
        db
    };
    assert_eq!(va_before.anchor(), before.root);
    let mut p_after = poll(&c, Setup::default(), 100);
    after.apply_to(rid, &mut p_after);
    p_after.open_daa = 7;
    let p_after = Poll::from_bytes(&p_after.to_bytes()).unwrap();
    // A's pool note, witnessed in the pool before the move, is no vote in the poll after it.
    assert!(build_ballot(vote_seed(&A, &rid), inputs(&va_before, &[50_000]), &p_after, 0).is_err());
    // B's still is.
    let vb_after = {
        let mut db = WalletDb::from_seed(vote_seed(&B, &rid)).unwrap();
        for r in &pool.records_at(6) {
            db.ingest_block_compact_with_meta(&[], std::slice::from_ref(r), None);
        }
        db
    };
    assert_eq!(vb_after.anchor(), after.root);
    let vote_b = build_ballot(vote_seed(&B, &rid), inputs(&vb_after, &[20_000]), &p_after, 1).unwrap();
    let mut t = Tally::new(p_after.clone());
    assert_eq!(t.offer(&msg(&p_after, vote_b), 8, |_| false), Offered::Counted { choice: 1, weight: 20_000 });
    // No transfers on a standing roll.
    let d_vote = ShieldedKeys::from_seed(vote_seed(&D, &rid)).unwrap().address().to_raw_address_bytes();
    let transfer = build_transfer(vote_seed(&B, &rid), inputs(&vb_after, &[20_000]), &roll, &[(d_vote, 20_000)]).unwrap();
    assert_eq!(pool.offer(&roll.transfer_message(&transfer), 9, spent), PoolOffered::Rejected(RollError::NoDelegation));
}

/// A registration proved from the viewing key alone (what a wallet service does) into pool notes
/// the device chose: the device's check passes exactly those parts to its vote address and
/// refuses any other split or address; signed with the spend key under the roll's domain it is a
/// registration the count takes, and the vote key finds one pool note per part.
#[test]
fn a_registration_prepared_for_a_device_goes_into_the_parts_the_device_chose() {
    use kaspa_shielded_core::payment_check::{PaymentCheckError, check_prepared_multi};
    use kaspa_shielded_core::vote_roll::{check_registration, prepare_registration_parts, registration_sighash};
    use kaspa_shielded_core::wallet::build::finalize_payment;
    let c = chain();
    let a = wallet(A, &c, false);
    let spent = |n: &[u8; 32]| c.spent_at_snapshot.contains(n);
    let roll = Roll {
        network: CHAIN,
        snapshot_block: SNAPSHOT_BLOCK,
        snapshot_daa: 2,
        snapshot_leaves: a.size(),
        snapshot_root: a.anchor(),
        snapshot_nullifiers: 0,
        snapshot_spent_hash: spent_set_hash([]),
        register_open: 3,
        register_close: 10,
        lock_until: 2,
        standing: true,
        delegation: false,
        title: "parts".into(),
    };
    let fvk = a.fvk().clone();
    let vote = addr(vote_seed(&A, &roll.id()));
    let parts = [50_000u64, 7_000, 3_000];
    let payees: Vec<([u8; 43], u64)> = parts.iter().map(|p| (vote, *p)).collect();

    // Parts that do not add up to the coins, or a part of nothing, are not built.
    assert!(prepare_registration_parts(&fvk, inputs(&a, &[10_000, 50_000]), &roll, vote, &[50_000, 7_000]).is_err());
    assert!(prepare_registration_parts(&fvk, inputs(&a, &[10_000, 50_000]), &roll, vote, &[60_000, 0]).is_err());

    let prepared = prepare_registration_parts(&fvk, inputs(&a, &[10_000, 50_000]), &roll, vote, &parts).unwrap();
    assert_eq!(prepared.value_balance, 0);
    assert_eq!(check_prepared_multi(&prepared.effects, &prepared.disclosure, &fvk, &payees, 0), Ok(()));
    // The device asked for other sizes, or for another key: refused.
    assert!(check_prepared_multi(&prepared.effects, &prepared.disclosure, &fvk, &[(vote, 50_000), (vote, 10_000)], 0).is_err());
    assert!(matches!(check_prepared_multi(&prepared.effects, &prepared.disclosure, &fvk, &[(addr(B), 50_000), (vote, 7_000), (vote, 3_000)], 0), Err(PaymentCheckError::UnexpectedRecipient(_))));
    // A prover that sends one part to its own key instead is caught the same way.
    let stolen = prepare_registration_parts(&fvk, inputs(&a, &[10_000, 50_000]), &roll, addr(D), &parts).unwrap();
    assert!(matches!(check_prepared_multi(&stolen.effects, &stolen.disclosure, &fvk, &payees, 0), Err(PaymentCheckError::UnexpectedRecipient(_))));

    // The device signs under the roll's domain; the result is a registration the count takes.
    let message = registration_sighash(&roll, &prepared.effects);
    let sigs: Vec<(usize, [u8; 64])> =
        prepared.spend_auth_requests.iter().map(|(i, alpha)| (*i, kaspa_shielded_core::message::sign_spend_auth_from_seed(A, *alpha, message).unwrap())).collect();
    let bundle = finalize_payment(prepared, sigs).unwrap();
    check_registration(&roll, &bundle.to_bytes()).expect("a registration the count takes");
    assert!(verify_bundle(&bundle, &sighash(&bundle, &CHAIN, b"")).is_err(), "never a payment");
    let mut pool = PoolBuilder::new(roll.clone());
    assert_eq!(pool.offer(&roll.registration_message(&bundle), 4, spent), PoolOffered::Registered);
    pool.freeze();
    assert_eq!(pool.counts(), (1, 0, 0));
    // The vote key finds one pool note per part, and the wallet's own key finds none.
    let mut view = WalletDb::from_seed(vote_seed(&A, &roll.id())).unwrap();
    let mut own = WalletDb::from_seed(A).unwrap();
    for r in &pool.records_at(11) {
        view.ingest_block_compact_with_meta(&[], std::slice::from_ref(r), None);
        own.ingest_block_compact_with_meta(&[], std::slice::from_ref(r), None);
    }
    let mut found: Vec<u64> = view.notes().iter().map(|n| n.value()).collect();
    found.sort_unstable();
    assert_eq!(found, vec![3_000, 7_000, 50_000]);
    assert!(own.notes().is_empty());
}
