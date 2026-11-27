//! Voter rolls: register coins once, then vote from a pool that hides which coins cast which vote.
//!
//! A **roll** names a snapshot of the chain (as a poll does), a registration window, and a lock.
//! A **registration** is an Orchard bundle that is never broadcast: it spends the holder's coins
//! against the snapshot root under the roll's register domain and pays their whole value, fee 0,
//! to a *vote key* the holder's device derives from its seed ([`vote_seed`]). It shows the coins'
//! real nullifiers, so anyone can check that they were unspent at the snapshot, and it shows no
//! amount.
//!
//! The **lock**: a registration counts only if none of its coins moves before `lock_until` (nor
//! before the registration itself was accepted). Weight must then be held, not borrowed for an
//! instant, and wallets that must keep paying (pools, exchanges) drop off by themselves. A lock
//! ending at the snapshot is no lock.
//!
//! The **pool**: once the chain passes the roll's freeze point (the later of the registration
//! close and the lock end), every tallier appends the outputs of the counted registrations, in
//! chain order, to a note tree of its own. After the freeze, **transfers** inside the pool
//! (delegations, splits, merges) are further unbroadcast bundles under the roll's transfer domain
//! that spend pool notes against any root the pool has had and add their outputs.
//!
//! A **standing** roll (the default) keeps its lock for good: the pool a poll is voted from holds
//! only the registrations whose coins are still unspent at that poll's pool block, so weight cannot
//! be sold and still voted. Every tallier recomputes it from the registrations' public
//! spent-markers; nothing about who voted is shown. A standing roll has no transfers: a pool note
//! passed on could not be dropped with the registration it came from. A roll with a fixed pool
//! (its lock ends at the freeze) may allow **delegation**.
//!
//! A poll voted from the pool is an ordinary [`crate::vote::Poll`] whose snapshot fields describe
//! the pool at a chain block after the freeze ([`PoolFacts`]): its root, its leaf count, and the
//! pool notes spent by transfers by then. Its ballots are ordinary ballots made with the vote
//! key, so everything in [`crate::vote`] applies unchanged. A vote shows a pool note's nullifier
//! and weight; nothing it shows can be connected to the registration that made the note.

use crate::bundle::ShieldedBundle;
use crate::tree::{GlobalTree, NoteCommitmentTree};
use crate::vote::{BoxKind, BoxMessage, MAX_TITLE_LEN, PollError, spent_set_hash};
use crate::wallet::CompactActionRecord;
use blake2b_simd::Params;
use std::collections::{HashMap, HashSet};

/// Version byte of the [`Roll`] encoding.
pub const ROLL_VERSION: u8 = 1;
/// Context a registration is signed with.
pub const REGISTER_CONTEXT: &[u8] = b"zkas-vote-v2/register";
/// Context a pool transfer is signed with.
pub const TRANSFER_CONTEXT: &[u8] = b"zkas-vote-v2/transfer";
/// Most coins one registration spends: the same carrier limit as a ballot.
pub const MAX_REGISTRATION_NOTES: usize = crate::vote::MAX_BALLOT_NOTES;

/// The smallest standard pool-note size, in sompi (0.01 ZKAS).
pub const MIN_STANDARD_NOTE: u64 = 1_000_000;

/// Whether `value` is a standard pool-note size: 1, 2 or 5 times a power of ten, in sompi, and
/// at least [`MIN_STANDARD_NOTE`]. Standard sizes are what hides a vote's owner: a vote shows its
/// weight, and a weight many registrants share points at none of them.
pub fn is_standard_size(value: u64) -> bool {
    if value < MIN_STANDARD_NOTE {
        return false;
    }
    let mut v = value;
    while v.is_multiple_of(10) {
        v /= 10;
    }
    matches!(v, 1 | 2 | 5)
}

/// The largest standard size not above `value`, if there is one.
fn standard_below(value: u64) -> Option<u64> {
    let mut best = None;
    let mut p = MIN_STANDARD_NOTE;
    loop {
        for m in [1u64, 2, 5] {
            match p.checked_mul(m) {
                Some(d) if d <= value => best = Some(d),
                _ => return best,
            }
        }
        match p.checked_mul(10) {
            Some(next) => p = next,
            None => return best,
        }
    }
}

/// Split `value` into at most `max_notes` pool notes: standard sizes, largest first, and last
/// whatever is left (a registration pays its coins' whole value, so the parts add up to it).
/// The remainder is the one part whose size can point at its owner; a wallet that hides its
/// amount votes the standard parts and leaves the remainder out. `max_notes` of 1 keeps the
/// value whole.
pub fn standard_parts(value: u64, max_notes: usize) -> Vec<u64> {
    let max_notes = max_notes.clamp(1, MAX_REGISTRATION_NOTES);
    if value == 0 || max_notes == 1 {
        return vec![value];
    }
    let mut parts = Vec::with_capacity(max_notes);
    let mut rest = value;
    while rest > 0 && parts.len() + 1 < max_notes {
        match standard_below(rest) {
            Some(d) => {
                parts.push(d);
                rest -= d;
            }
            None => break,
        }
    }
    if rest > 0 {
        parts.push(rest);
    }
    parts
}

fn hash32(personal: &[u8; 16], parts: &[&[u8]]) -> [u8; 32] {
    let mut s = Params::new().hash_length(32).personal(personal).to_state();
    for p in parts {
        s.update(p);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(s.finalize().as_bytes());
    out
}

/// A voter roll.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Roll {
    /// The chain the coins are on (its genesis hash).
    pub network: [u8; 32],
    /// The snapshot: a selected-chain block and the note tree and spent set after it, as for a
    /// [`crate::vote::Poll`]. Registrations are anchored here.
    pub snapshot_block: [u8; 32],
    pub snapshot_daa: u64,
    pub snapshot_leaves: u64,
    pub snapshot_root: [u8; 32],
    pub snapshot_nullifiers: u64,
    pub snapshot_spent_hash: [u8; 32],
    /// A registration counts when the chain block that accepted its carrier has a DAA score in
    /// `register_open..=register_close`.
    pub register_open: u64,
    pub register_close: u64,
    /// A registration's coins must stay unspent through this DAA score. Equal to `snapshot_daa`:
    /// no lock.
    pub lock_until: u64,
    /// Standing: each poll's pool holds only the registrations whose coins are still unspent at
    /// the poll's pool block (the lock never ends). Otherwise the pool is fixed at the freeze.
    pub standing: bool,
    /// Pool notes may be paid on (delegation, splits) after the freeze. Only for a fixed pool.
    pub delegation: bool,
    pub title: String,
}

const ROLL_STANDING: u8 = 1;
const ROLL_DELEGATION: u8 = 2;

impl Roll {
    pub fn validate(&self) -> Result<(), PollError> {
        if self.title.is_empty() || self.title.len() > MAX_TITLE_LEN {
            return Err(PollError::BadTitle);
        }
        if self.register_open <= self.snapshot_daa || self.register_close < self.register_open {
            return Err(PollError::BadWindow);
        }
        if self.lock_until < self.snapshot_daa {
            return Err(PollError::BadSetup("the lock cannot end before the snapshot"));
        }
        if self.standing && self.delegation {
            return Err(PollError::BadSetup("a standing roll drops a registration whose coins move, which it cannot do once its pool notes are passed on: delegation needs a fixed pool"));
        }
        if self.snapshot_leaves == 0 || self.snapshot_nullifiers > self.snapshot_leaves {
            return Err(PollError::BadSnapshot);
        }
        Ok(())
    }

    /// Whether the roll has a lock at all.
    pub fn has_lock(&self) -> bool {
        self.lock_until > self.snapshot_daa
    }

    /// The DAA score after which the pool's registrations are settled: the later of the
    /// registration close and the lock end.
    pub fn freeze_daa(&self) -> u64 {
        self.register_close.max(self.lock_until)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(220 + self.title.len());
        v.push(ROLL_VERSION);
        v.extend_from_slice(&self.network);
        v.extend_from_slice(&self.snapshot_block);
        v.extend_from_slice(&self.snapshot_daa.to_le_bytes());
        v.extend_from_slice(&self.snapshot_leaves.to_le_bytes());
        v.extend_from_slice(&self.snapshot_root);
        v.extend_from_slice(&self.snapshot_nullifiers.to_le_bytes());
        v.extend_from_slice(&self.snapshot_spent_hash);
        v.extend_from_slice(&self.register_open.to_le_bytes());
        v.extend_from_slice(&self.register_close.to_le_bytes());
        v.extend_from_slice(&self.lock_until.to_le_bytes());
        v.push(if self.standing { ROLL_STANDING } else { 0 } | if self.delegation { ROLL_DELEGATION } else { 0 });
        v.extend_from_slice(&(self.title.len() as u16).to_le_bytes());
        v.extend_from_slice(self.title.as_bytes());
        v
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PollError> {
        let take = |b: &mut &[u8], n: usize| -> Result<Vec<u8>, PollError> {
            if b.len() < n {
                return Err(PollError::Truncated);
            }
            let (a, rest) = b.split_at(n);
            *b = rest;
            Ok(a.to_vec())
        };
        let mut b = bytes;
        let version = take(&mut b, 1)?[0];
        if version != ROLL_VERSION {
            return Err(PollError::UnknownVersion(version));
        }
        let h32 = |b: &mut &[u8]| -> Result<[u8; 32], PollError> { Ok(take(b, 32)?.try_into().expect("32 bytes")) };
        let u64_ = |b: &mut &[u8]| -> Result<u64, PollError> { Ok(u64::from_le_bytes(take(b, 8)?.try_into().expect("8 bytes"))) };
        let network = h32(&mut b)?;
        let snapshot_block = h32(&mut b)?;
        let snapshot_daa = u64_(&mut b)?;
        let snapshot_leaves = u64_(&mut b)?;
        let snapshot_root = h32(&mut b)?;
        let snapshot_nullifiers = u64_(&mut b)?;
        let snapshot_spent_hash = h32(&mut b)?;
        let register_open = u64_(&mut b)?;
        let register_close = u64_(&mut b)?;
        let lock_until = u64_(&mut b)?;
        let flags = take(&mut b, 1)?[0];
        if flags & !(ROLL_STANDING | ROLL_DELEGATION) != 0 {
            return Err(PollError::BadSetup("unknown roll flags"));
        }
        let title_len = u16::from_le_bytes(take(&mut b, 2)?.try_into().expect("2 bytes")) as usize;
        let title = String::from_utf8(take(&mut b, title_len)?).map_err(|_| PollError::NotUtf8)?;
        if !b.is_empty() {
            return Err(PollError::TrailingBytes);
        }
        let roll = Roll {
            network,
            snapshot_block,
            snapshot_daa,
            snapshot_leaves,
            snapshot_root,
            snapshot_nullifiers,
            snapshot_spent_hash,
            register_open,
            register_close,
            lock_until,
            standing: flags & ROLL_STANDING != 0,
            delegation: flags & ROLL_DELEGATION != 0,
            title,
        };
        roll.validate()?;
        Ok(roll)
    }

    pub fn id(&self) -> [u8; 32] {
        hash32(b"zkas_vote_v2_rid", &[&self.to_bytes()])
    }

    /// The domain registrations on this roll are signed for.
    pub fn register_domain(&self) -> [u8; 32] {
        hash32(b"zkas_vote_v2_reg", &[&self.id()])
    }

    /// The domain transfers inside this roll's pool are signed for.
    pub fn transfer_domain(&self) -> [u8; 32] {
        hash32(b"zkas_vote_v2_xfr", &[&self.id()])
    }

    /// What a transfer names as its anchor block: a tag of the pool, not a chain block.
    pub fn pool_tag(&self) -> [u8; 32] {
        hash32(b"zkas_vote_v2_ptg", &[&self.id()])
    }

    /// See [`crate::vote::Poll::intent_hash`]. A roll without a lock states it as lock 0, since
    /// the snapshot score it would otherwise equal is not known in advance.
    pub fn intent_hash(&self) -> [u8; 32] {
        let mut blank = self.clone();
        if !self.has_lock() {
            blank.lock_until = 0;
        }
        blank.snapshot_block = [0; 32];
        blank.snapshot_daa = 0;
        blank.snapshot_leaves = 0;
        blank.snapshot_root = [0; 32];
        blank.snapshot_nullifiers = 0;
        blank.snapshot_spent_hash = [0; 32];
        hash32(b"zkas_vote_v2_int", &[b"roll", &blank.to_bytes()])
    }

    /// The message that announces the roll.
    pub fn announce(&self) -> BoxMessage {
        BoxMessage { kind: BoxKind::Roll, poll_prefix: self.id()[..8].try_into().expect("8 bytes"), body: self.to_bytes() }
    }

    /// The message that carries a registration bundle.
    pub fn registration_message(&self, bundle: &ShieldedBundle) -> BoxMessage {
        BoxMessage { kind: BoxKind::Registration, poll_prefix: self.id()[..8].try_into().expect("8 bytes"), body: bundle.to_bytes() }
    }

    /// The message that carries a transfer bundle.
    pub fn transfer_message(&self, bundle: &ShieldedBundle) -> BoxMessage {
        BoxMessage { kind: BoxKind::Transfer, poll_prefix: self.id()[..8].try_into().expect("8 bytes"), body: bundle.to_bytes() }
    }
}

/// The seed of a holder's vote key for one roll, derived from the wallet's own seed.
///
/// Only the seed's holder can derive it: a wallet service that holds the viewing key cannot, so it
/// never sees the pool notes or their nullifiers. It is per roll, so pool notes of different rolls
/// share nothing, and it comes back with the seed, so a restored wallet finds its pool notes again.
pub fn vote_seed(wallet_seed: &[u8; 32], roll_id: &[u8; 32]) -> [u8; 32] {
    for counter in 0u32.. {
        let s = hash32(b"zkas_vote_v2_key", &[wallet_seed, roll_id, &counter.to_le_bytes()]);
        if bool::from(orchard::keys::SpendingKey::from_bytes(s).is_some()) {
            return s;
        }
    }
    unreachable!("a valid spending key is found within a few tries")
}

/// Why a registration or a transfer does not count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollError {
    Malformed,
    /// Not anchored at the roll's snapshot (a registration) or at a root the pool has had (a
    /// transfer).
    WrongAnchor,
    /// Moves value in or out: a registration or transfer must have value balance 0.
    NotBalanced,
    HasBurn,
    Invalid,
    /// Accepted outside the registration window, or a transfer before the freeze.
    OutsideWindow,
    SpentAtSnapshot,
    /// One of its coins is in an earlier registration (or its pool note in an earlier transfer).
    AlreadyRegistered,
    /// One of its coins moved before the lock ended (or before the registration was accepted).
    Moved,
    TooManyNotes,
    /// A transfer on a roll that does not allow delegation.
    NoDelegation,
}

impl core::fmt::Display for RollError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "the bundle does not parse",
            Self::WrongAnchor => "the bundle is not anchored where the roll requires",
            Self::NotBalanced => "the bundle's value balance is not zero",
            Self::HasBurn => "the bundle declares a burn",
            Self::Invalid => "the bundle's proof or signatures are invalid for this roll",
            Self::OutsideWindow => "the bundle was posted outside its window",
            Self::SpentAtSnapshot => "a coin was already spent at the snapshot",
            Self::AlreadyRegistered => "a coin (or pool note) is already in an earlier registration (or transfer)",
            Self::Moved => "a coin moved before the lock ended",
            Self::TooManyNotes => "a registration spends at most four coins",
            Self::NoDelegation => "this roll does not allow pool notes to be passed on",
        })
    }
}

impl std::error::Error for RollError {}

fn shape(bundle: &ShieldedBundle) -> Result<(), RollError> {
    if bundle.burn.is_some() {
        return Err(RollError::HasBurn);
    }
    if bundle.value_balance != 0 {
        return Err(RollError::NotBalanced);
    }
    Ok(())
}

/// Parse a registration and check its public fields (anchor, balance). Not verified.
pub fn parse_registration(roll: &Roll, body: &[u8]) -> Result<ShieldedBundle, RollError> {
    let bundle = ShieldedBundle::from_bytes_at(body, true).map_err(|_| RollError::Malformed)?;
    if bundle.anchor != roll.snapshot_root || bundle.anchor_block != Some(roll.snapshot_block) {
        return Err(RollError::WrongAnchor);
    }
    if bundle.actions.len() > MAX_REGISTRATION_NOTES {
        return Err(RollError::TooManyNotes);
    }
    shape(&bundle)?;
    Ok(bundle)
}

/// The hash a registration's spend authorizations sign.
pub fn registration_sighash(roll: &Roll, bundle: &ShieldedBundle) -> [u8; 32] {
    crate::verify::sighash(bundle, &roll.register_domain(), REGISTER_CONTEXT)
}

/// The hash a transfer's spend authorizations sign.
pub fn transfer_sighash(roll: &Roll, bundle: &ShieldedBundle) -> [u8; 32] {
    crate::verify::sighash(bundle, &roll.transfer_domain(), TRANSFER_CONTEXT)
}

/// Parse and fully verify a registration.
#[cfg(feature = "circuit-core")]
pub fn check_registration(roll: &Roll, body: &[u8]) -> Result<ShieldedBundle, RollError> {
    let bundle = parse_registration(roll, body)?;
    crate::verify::verify_bundle(&bundle, &registration_sighash(roll, &bundle)).map_err(|_| RollError::Invalid)?;
    Ok(bundle)
}

/// The pool facts a poll voted from a roll carries in its snapshot fields: the pool after every
/// registration and every transfer accepted up to `block`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolFacts {
    /// A selected-chain block at or after the freeze; votes name it as their anchor block.
    pub block: [u8; 32],
    pub daa: u64,
    pub leaves: u64,
    pub root: [u8; 32],
    /// Pool notes spent by transfers by then, and the hash of their sorted nullifiers.
    pub spent: u64,
    pub spent_hash: [u8; 32],
}

impl PoolFacts {
    /// Write these facts into a poll's snapshot fields and name the roll in its setup.
    pub fn apply_to(&self, roll_id: [u8; 32], poll: &mut crate::vote::Poll) {
        poll.snapshot_block = self.block;
        poll.snapshot_daa = self.daa;
        poll.snapshot_leaves = self.leaves;
        poll.snapshot_root = self.root;
        poll.snapshot_nullifiers = self.spent;
        poll.snapshot_spent_hash = self.spent_hash;
        poll.setup.roll = Some(roll_id);
    }

    /// Whether a poll's snapshot fields are these facts.
    pub fn matches(&self, poll: &crate::vote::Poll) -> bool {
        poll.snapshot_block == self.block
            && poll.snapshot_daa == self.daa
            && poll.snapshot_leaves == self.leaves
            && poll.snapshot_root == self.root
            && poll.snapshot_nullifiers == self.spent
            && poll.snapshot_spent_hash == self.spent_hash
    }
}

#[derive(Clone)]
struct Registration {
    accepted_daa: u64,
    nullifiers: Vec<[u8; 32]>,
    bundle: ShieldedBundle,
}

/// What [`PoolBuilder::offer`] did with a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolOffered {
    /// Not a registration or transfer of this roll.
    Ignored,
    /// A valid registration; it joins the pool at the freeze unless its coins move first.
    Registered,
    /// A valid transfer, applied to the pool.
    Transferred,
    Rejected(RollError),
}

/// The state of one roll's registrations and pool, built from chain data alone. Feed it, in the
/// chain's acceptance order, every ballot-box message ([`Self::offer`]) and every nullifier the
/// chain spends after the snapshot ([`Self::note_spent`]), and call [`Self::freeze`] once the chain
/// is past [`Roll::freeze_daa`].
#[derive(Clone)]
pub struct PoolBuilder {
    roll: Roll,
    id: [u8; 32],
    registrations: Vec<Registration>,
    registered: HashSet<[u8; 32]>,
    /// Nullifiers the chain spent after the snapshot, with the DAA score: up to the freeze, or
    /// for good for a standing roll.
    moved: HashMap<[u8; 32], u64>,
    /// A standing roll's registrations that counted at the freeze, in acceptance order: each
    /// poll's pool is built from those whose coins are still unspent at its pool block.
    kept: Vec<Registration>,
    frozen: bool,
    tree: GlobalTree,
    /// Every root the pool has had since the freeze: a transfer may anchor at any of them.
    roots: HashSet<[u8; 32]>,
    /// Pool notes spent by transfers.
    spent: HashSet<[u8; 32]>,
    /// The pool's bundles in pool order, as compact records: what a voter replays with its vote
    /// key to find its pool notes and their witnesses ([`Self::records`]).
    records: Vec<Vec<CompactActionRecord>>,
    counted: u64,
    dropped: u64,
    refused: u64,
}

impl PoolBuilder {
    pub fn new(roll: Roll) -> Self {
        let id = roll.id();
        PoolBuilder {
            roll,
            id,
            registrations: Vec::new(),
            registered: HashSet::new(),
            moved: HashMap::new(),
            kept: Vec::new(),
            frozen: false,
            tree: GlobalTree::new(),
            roots: HashSet::new(),
            spent: HashSet::new(),
            records: Vec::new(),
            counted: 0,
            dropped: 0,
            refused: 0,
        }
    }

    pub fn roll(&self) -> &Roll {
        &self.roll
    }

    pub fn is_frozen(&self) -> bool {
        self.frozen
    }

    /// Registrations accepted so far (before the freeze: pending; after: counted), registrations
    /// dropped at the freeze because their coins moved, and messages refused when offered.
    pub fn counts(&self) -> (u64, u64, u64) {
        (if self.frozen { self.counted } else { self.registrations.len() as u64 }, self.dropped, self.refused)
    }

    /// Whether a message is for this roll.
    pub fn wants(&self, msg: &BoxMessage) -> bool {
        matches!(msg.kind, BoxKind::Registration | BoxKind::Transfer) && msg.poll_prefix == self.id[..8]
    }

    /// Tell the builder the chain spent `nullifier` in a chain block with DAA score `daa`. A
    /// standing roll needs every spend after the snapshot; a fixed one only those up to the freeze.
    pub fn note_spent(&mut self, nullifier: [u8; 32], daa: u64) {
        let wanted = if self.roll.standing { true } else { !self.frozen && daa <= self.roll.freeze_daa() };
        // After the freeze the registered coins are final, and only their spends can change the
        // pool; before it a spend may come before the registration of its coin.
        if wanted && daa > self.roll.snapshot_daa && (!self.frozen || self.registered.contains(&nullifier)) {
            self.moved.entry(nullifier).or_insert(daa);
        }
    }

    /// Offer a ballot-box message whose carrier a chain block with DAA score `accepted_daa`
    /// accepted. `spent_at_snapshot` answers whether a nullifier was spent at the roll's snapshot.
    #[cfg(feature = "circuit-core")]
    pub fn offer(&mut self, msg: &BoxMessage, accepted_daa: u64, spent_at_snapshot: impl Fn(&[u8; 32]) -> bool) -> PoolOffered {
        if !self.wants(msg) {
            return PoolOffered::Ignored;
        }
        let outcome = match msg.kind {
            BoxKind::Registration => self.offer_registration(&msg.body, accepted_daa, spent_at_snapshot),
            _ => self.offer_transfer(&msg.body, accepted_daa),
        };
        if matches!(outcome, PoolOffered::Rejected(_)) {
            self.refused += 1;
        }
        outcome
    }

    #[cfg(feature = "circuit-core")]
    fn offer_registration(&mut self, body: &[u8], accepted_daa: u64, spent_at_snapshot: impl Fn(&[u8; 32]) -> bool) -> PoolOffered {
        if self.frozen || !(self.roll.register_open..=self.roll.register_close).contains(&accepted_daa) {
            return PoolOffered::Rejected(RollError::OutsideWindow);
        }
        let bundle = match check_registration(&self.roll, body) {
            Ok(b) => b,
            Err(e) => return PoolOffered::Rejected(e),
        };
        let nullifiers: Vec<[u8; 32]> = bundle.actions.iter().map(|a| a.nullifier).collect();
        if nullifiers.iter().any(&spent_at_snapshot) {
            return PoolOffered::Rejected(RollError::SpentAtSnapshot);
        }
        // First registration per coin wins. Only the coin's owner can sign a registration that
        // shows its nullifier, so nobody can take another holder's coin first.
        if nullifiers.iter().any(|n| self.registered.contains(n)) {
            return PoolOffered::Rejected(RollError::AlreadyRegistered);
        }
        self.registered.extend(nullifiers.iter().copied());
        self.registrations.push(Registration { accepted_daa, nullifiers, bundle });
        PoolOffered::Registered
    }

    #[cfg(feature = "circuit-core")]
    fn offer_transfer(&mut self, body: &[u8], accepted_daa: u64) -> PoolOffered {
        if !self.roll.delegation {
            return PoolOffered::Rejected(RollError::NoDelegation);
        }
        if !self.frozen || accepted_daa <= self.roll.freeze_daa() {
            return PoolOffered::Rejected(RollError::OutsideWindow);
        }
        let Ok(bundle) = ShieldedBundle::from_bytes_at(body, true) else { return PoolOffered::Rejected(RollError::Malformed) };
        if bundle.anchor_block != Some(self.roll.pool_tag()) || !self.roots.contains(&bundle.anchor) {
            return PoolOffered::Rejected(RollError::WrongAnchor);
        }
        if let Err(e) = shape(&bundle) {
            return PoolOffered::Rejected(e);
        }
        if crate::verify::verify_bundle(&bundle, &transfer_sighash(&self.roll, &bundle)).is_err() {
            return PoolOffered::Rejected(RollError::Invalid);
        }
        let nullifiers: Vec<[u8; 32]> = bundle.actions.iter().map(|a| a.nullifier).collect();
        if nullifiers.iter().any(|n| self.spent.contains(n)) {
            return PoolOffered::Rejected(RollError::AlreadyRegistered);
        }
        self.spent.extend(nullifiers);
        self.append(&bundle);
        PoolOffered::Transferred
    }

    fn append(&mut self, bundle: &ShieldedBundle) {
        for a in &bundle.actions {
            if let Some(cmx) = Option::<orchard::note::ExtractedNoteCommitment>::from(orchard::note::ExtractedNoteCommitment::from_bytes(&a.cmx)) {
                // A verified bundle's commitments are valid points; the pool is far below the
                // tree's capacity.
                let _ = self.tree.append(cmx);
            }
        }
        self.roots.insert(self.tree.anchor().to_bytes());
        self.records.push(bundle.actions.iter().map(CompactActionRecord::from_wire).collect());
    }

    /// Settle the registrations once the chain is past [`Roll::freeze_daa`]: drop every one
    /// whose coins moved before the later of the lock end and its own acceptance, and build the
    /// pool from the rest, in acceptance order. Idempotent.
    pub fn freeze(&mut self) {
        if self.frozen {
            return;
        }
        self.frozen = true;
        let lock = self.roll.lock_until;
        let regs = std::mem::take(&mut self.registrations);
        for r in regs {
            let limit = lock.max(r.accepted_daa);
            if r.nullifiers.iter().any(|n| self.moved.get(n).is_some_and(|&d| d <= limit)) {
                self.dropped += 1;
                continue;
            }
            self.counted += 1;
            if self.roll.standing {
                self.kept.push(r);
            } else {
                self.append(&r.bundle);
            }
        }
        // The empty pool's root is a root too (a pool nobody registered in).
        self.roots.insert(self.tree.anchor().to_bytes());
        if !self.roll.standing {
            self.moved = HashMap::new();
        }
    }

    /// A standing roll's pool at DAA score `daa`: its kept registrations whose coins have not
    /// moved by then, in acceptance order. Returns the tree and the records.
    fn standing_pool(&self, daa: u64) -> (GlobalTree, Vec<Vec<CompactActionRecord>>) {
        let mut tree = GlobalTree::new();
        let mut records = Vec::new();
        for r in &self.kept {
            if r.nullifiers.iter().any(|n| self.moved.get(n).is_some_and(|&d| d <= daa)) {
                continue;
            }
            for a in &r.bundle.actions {
                if let Some(cmx) = Option::<orchard::note::ExtractedNoteCommitment>::from(orchard::note::ExtractedNoteCommitment::from_bytes(&a.cmx)) {
                    let _ = tree.append(cmx);
                }
            }
            records.push(r.bundle.actions.iter().map(CompactActionRecord::from_wire).collect());
        }
        (tree, records)
    }

    /// A standing roll's registrations that stand at `daa` (counted at the freeze, coins not moved
    /// since), and those that were dropped since the freeze.
    pub fn standing_at(&self, daa: u64) -> (u64, u64) {
        let gone = self.kept.iter().filter(|r| r.nullifiers.iter().any(|n| self.moved.get(n).is_some_and(|&d| d <= daa))).count() as u64;
        (self.kept.len() as u64 - gone, gone)
    }

    /// The pool facts at chain block `block` with DAA score `daa` (the caller has offered
    /// everything, and noted every spend, up to it). A standing roll's pool is the one at `daa`.
    pub fn facts(&self, block: [u8; 32], daa: u64) -> Option<PoolFacts> {
        if !self.frozen {
            return None;
        }
        let mut spent: Vec<[u8; 32]> = self.spent.iter().copied().collect();
        spent.sort_unstable();
        let (leaves, root) = if self.roll.standing {
            let (tree, _) = self.standing_pool(daa);
            (tree.size(), tree.anchor().to_bytes())
        } else {
            (self.tree.size(), self.tree.anchor().to_bytes())
        };
        Some(PoolFacts { block, daa, leaves, root, spent: spent.len() as u64, spent_hash: spent_set_hash(&spent) })
    }

    /// Pool notes spent by transfers, sorted: the spent set a poll voted from the pool counts
    /// against.
    pub fn spent_sorted(&self) -> Vec<[u8; 32]> {
        let mut v: Vec<[u8; 32]> = self.spent.iter().copied().collect();
        v.sort_unstable();
        v
    }

    /// The pool's bundles as compact records, in pool order, at DAA score `daa` (a standing
    /// roll's pool depends on it; a fixed pool is the one the builder holds). A voter's device
    /// replays them with its vote key ([`vote_seed`]) to find its pool notes and build their
    /// witnesses, so it never asks anyone which note is about to vote.
    pub fn records_at(&self, daa: u64) -> Vec<Vec<CompactActionRecord>> {
        if self.roll.standing { self.standing_pool(daa).1 } else { self.records.clone() }
    }
}

/// File form of a pool's records: per bundle, a 4-byte action count, then the records.
pub fn records_to_bytes(records: &[Vec<CompactActionRecord>]) -> Vec<u8> {
    let mut v = Vec::new();
    for b in records {
        v.extend_from_slice(&(b.len() as u32).to_le_bytes());
        for r in b {
            v.extend_from_slice(&r.to_bytes());
        }
    }
    v
}

/// Read [`records_to_bytes`]. The result is checked by its root: replayed into a tree it must
/// give the root a poll states, or the voter's ballot would not count.
pub fn records_from_bytes(mut b: &[u8]) -> Option<Vec<Vec<CompactActionRecord>>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let n = u32::from_le_bytes(b.get(..4)?.try_into().ok()?) as usize;
        b = &b[4..];
        let len = n.checked_mul(CompactActionRecord::SERIALIZED_LEN)?;
        let body = b.get(..len)?;
        out.push(body.chunks_exact(CompactActionRecord::SERIALIZED_LEN).map(CompactActionRecord::from_bytes).collect::<Option<Vec<_>>>()?);
        b = &b[len..];
    }
    Some(out)
}

#[cfg(feature = "circuit-core")]
pub use build::{build_registration, build_transfer, prepare_registration, prepare_registration_parts};

#[cfg(feature = "circuit-core")]
mod build {
    use super::*;
    use crate::wallet::build::{BuildError, PreparedPayment, SendShape, build_wallet_payment_multi_anchored_with, prepare_payment_anchored};
    use orchard::keys::FullViewingKey;
    use orchard::note::Note;
    use orchard::tree::MerklePath;

    /// PROVER role (viewing key only): a registration paying the coins' whole value to one pool
    /// note of `vote_address`. The device signs `spend_auth_requests` over the result's sighash
    /// (it recomputes it with [`registration_sighash`]) and `finalize_payment` completes it.
    ///
    /// A prover that builds a registration learns the registered amount (it chose the inputs) but
    /// not the vote key: the pool note's nullifier, and so the vote it later casts, stay unknown
    /// to it.
    pub fn prepare_registration(fvk: &FullViewingKey, inputs: Vec<(Note, MerklePath)>, roll: &Roll, vote_address: [u8; 43]) -> Result<PreparedPayment, BuildError> {
        if inputs.is_empty() || inputs.len() > MAX_REGISTRATION_NOTES {
            return Err(BuildError::Empty);
        }
        let total: u64 = inputs.iter().map(|(n, _)| n.value().inner()).sum();
        prepare_payment_anchored(
            fvk,
            inputs,
            vote_address,
            total,
            0,
            &roll.register_domain(),
            REGISTER_CONTEXT,
            false,
            [0u8; crate::vote::MEMO_LEN],
            Some(roll.snapshot_block),
        )
    }

    /// [`prepare_registration`] into several pool notes: `parts` (1 to 4, each above zero) must
    /// add up to the coins' value. The device approves the parts and checks them
    /// (`payment_check::check_prepared_multi`).
    pub fn prepare_registration_parts(fvk: &FullViewingKey, inputs: Vec<(Note, MerklePath)>, roll: &Roll, vote_address: [u8; 43], parts: &[u64]) -> Result<PreparedPayment, BuildError> {
        if inputs.is_empty() || inputs.len() > MAX_REGISTRATION_NOTES || parts.is_empty() || parts.len() > MAX_REGISTRATION_NOTES || parts.contains(&0) {
            return Err(BuildError::Empty);
        }
        let total: u64 = inputs.iter().map(|(n, _)| n.value().inner()).sum();
        if parts.iter().try_fold(0u64, |a, p| a.checked_add(*p)) != Some(total) {
            return Err(BuildError::Empty);
        }
        let payees: Vec<([u8; 43], u64, [u8; 512])> = parts.iter().map(|p| (vote_address, *p, [0u8; 512])).collect();
        crate::wallet::build::prepare_payment_multi(fvk, inputs, &payees, 0, &roll.register_domain(), REGISTER_CONTEXT, false, Some(roll.snapshot_block), &mut rand::rng())
    }

    /// A whole registration with the wallet's seed at hand: the coins' value paid, fee 0, to the
    /// roll's vote key in the given `parts` (which must sum to the coins' value; one part per
    /// pool note, at most four: a bundle has one output per action).
    pub fn build_registration(seed: [u8; 32], inputs: Vec<(Note, MerklePath)>, roll: &Roll, parts: &[u64]) -> Result<ShieldedBundle, BuildError> {
        if inputs.is_empty() || inputs.len() > MAX_REGISTRATION_NOTES || parts.is_empty() || parts.len() > MAX_REGISTRATION_NOTES {
            return Err(BuildError::Empty);
        }
        let total: u64 = inputs.iter().map(|(n, _)| n.value().inner()).sum();
        if parts.iter().try_fold(0u64, |a, p| a.checked_add(*p)) != Some(total) {
            return Err(BuildError::Empty);
        }
        let vote = crate::wallet::build::ShieldedKeys::from_seed(vote_seed(&seed, &roll.id())).ok_or(BuildError::Empty)?;
        let address = vote.address().to_raw_address_bytes();
        let payees: Vec<([u8; 43], u64, [u8; 512])> = parts.iter().map(|p| (address, *p, [0u8; 512])).collect();
        let bytes = build_wallet_payment_multi_anchored_with(
            seed,
            inputs,
            &payees,
            0,
            &roll.register_domain(),
            REGISTER_CONTEXT,
            false,
            Some(roll.snapshot_block),
            SendShape::LEGACY,
        )?;
        ShieldedBundle::from_bytes_at(&bytes, true).map_err(|_| BuildError::Empty)
    }

    /// A transfer inside the pool, signed with the vote key's seed: pool notes (witnessed at one
    /// pool root) paid, fee 0, to `payees` (another holder's vote address for a delegation, the
    /// same vote key for a split), any rest back to the vote key.
    pub fn build_transfer(vote_seed: [u8; 32], inputs: Vec<(Note, MerklePath)>, roll: &Roll, payees: &[([u8; 43], u64)]) -> Result<ShieldedBundle, BuildError> {
        let payees: Vec<([u8; 43], u64, [u8; 512])> = payees.iter().map(|(a, v)| (*a, *v, [0u8; 512])).collect();
        let bytes = build_wallet_payment_multi_anchored_with(
            vote_seed,
            inputs,
            &payees,
            0,
            &roll.transfer_domain(),
            TRANSFER_CONTEXT,
            false,
            Some(roll.pool_tag()),
            SendShape::LEGACY,
        )?;
        ShieldedBundle::from_bytes_at(&bytes, true).map_err(|_| BuildError::Empty)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn standard_parts_are_one_two_five_sizes_and_add_up() {
        const Z: u64 = 100_000_000;
        for v in [1_000_000, 2_000_000, 5_000_000, Z, 2 * Z, 5 * Z, 10 * Z, 500 * Z] {
            assert!(is_standard_size(v), "{v}");
        }
        for v in [0, 1, 999_999, 3 * Z, 15 * Z, Z + 1, 4 * Z] {
            assert!(!is_standard_size(v), "{v}");
        }
        // 165.3 ZKAS in four notes: 100 + 50 + 10, and 5.3 left over.
        assert_eq!(standard_parts(16_530_000_000, 4), vec![100 * Z, 50 * Z, 10 * Z, 530_000_000]);
        // A standard amount stays one note; an amount of standard parts has no remainder.
        assert_eq!(standard_parts(50 * Z, 4), vec![50 * Z]);
        assert_eq!(standard_parts(170 * Z, 4), vec![100 * Z, 50 * Z, 20 * Z]);
        assert_eq!(standard_parts(175 * Z, 4), vec![100 * Z, 50 * Z, 20 * Z, 5 * Z]);
        // One note keeps the value whole; dust below the smallest size stays whole too.
        assert_eq!(standard_parts(16_530_000_000, 1), vec![16_530_000_000]);
        assert_eq!(standard_parts(999_999, 4), vec![999_999]);
        // Always adds up, never more than asked, and three standard notes cover most of the value.
        for v in [1u64, 7, 1_234_567, 199 * Z, 999 * Z + 99_999_999, u64::MAX / 3] {
            for n in 1..=4 {
                let parts = standard_parts(v, n);
                assert!(parts.len() <= n && !parts.contains(&0));
                assert_eq!(parts.iter().sum::<u64>(), v);
                assert!(parts[..parts.len() - 1].iter().all(|p| is_standard_size(*p)));
            }
            if v >= 100 * MIN_STANDARD_NOTE {
                let parts = standard_parts(v, 4);
                let standard: u64 = parts.iter().filter(|p| is_standard_size(**p)).sum();
                assert!(standard as u128 * 100 >= v as u128 * 85, "{v}: {parts:?}");
            }
        }
    }

    use super::*;

    fn roll() -> Roll {
        Roll {
            network: [0x55; 32],
            snapshot_block: [0xAB; 32],
            snapshot_daa: 1_000,
            snapshot_leaves: 500,
            snapshot_root: [7; 32],
            snapshot_nullifiers: 20,
            snapshot_spent_hash: [8; 32],
            register_open: 1_001,
            register_close: 5_000,
            lock_until: 8_000,
            standing: true,
            delegation: false,
            title: "Roll of December".into(),
        }
    }

    #[test]
    fn roll_encoding_round_trips_and_rules_hold() {
        let r = roll();
        let bytes = r.to_bytes();
        assert_eq!(Roll::from_bytes(&bytes), Ok(r.clone()));
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(Roll::from_bytes(&longer), Err(PollError::TrailingBytes));
        assert_eq!(r.freeze_daa(), 8_000);
        assert!(r.has_lock());
        let mut no_lock = r.clone();
        no_lock.lock_until = r.snapshot_daa;
        assert!(!no_lock.has_lock());
        assert_eq!(no_lock.freeze_daa(), 5_000);
        assert!(no_lock.validate().is_ok());
        let mut bad = r.clone();
        bad.lock_until = r.snapshot_daa - 1;
        assert!(matches!(bad.validate(), Err(PollError::BadSetup(_))));
        let mut bad = r.clone();
        bad.register_open = r.snapshot_daa;
        assert_eq!(bad.validate(), Err(PollError::BadWindow));
        // A standing roll cannot allow delegation; a fixed one can, and they are different rolls.
        let mut bad = r.clone();
        bad.delegation = true;
        assert!(matches!(bad.validate(), Err(PollError::BadSetup(_))));
        let mut fixed = r.clone();
        fixed.standing = false;
        fixed.delegation = true;
        assert_eq!(Roll::from_bytes(&fixed.to_bytes()), Ok(fixed.clone()));
        assert_ne!(fixed.id(), r.id());
        assert_ne!(fixed.intent_hash(), r.intent_hash());
        let mut unknown = r.to_bytes();
        let flags_at = 1 + 32 * 2 + 8 * 2 + 32 + 8 + 32 + 8 * 3;
        unknown[flags_at] = 0x80;
        assert!(matches!(Roll::from_bytes(&unknown), Err(PollError::BadSetup(_))));
        // Domains are per roll and differ from each other.
        assert_ne!(r.register_domain(), r.transfer_domain());
        assert_ne!(r.register_domain(), no_lock.register_domain());
        // The intent hash ignores the snapshot facts and nothing else.
        let mut later = r.clone();
        later.snapshot_root = [9; 32];
        later.snapshot_daa = 2_000;
        assert_eq!(r.intent_hash(), later.intent_hash());
        assert_ne!(r.intent_hash(), no_lock.intent_hash());
    }

    #[test]
    fn vote_seed_is_per_roll_and_deterministic() {
        let a = vote_seed(&[1; 32], &[2; 32]);
        assert_eq!(a, vote_seed(&[1; 32], &[2; 32]));
        assert_ne!(a, vote_seed(&[1; 32], &[3; 32]));
        assert_ne!(a, vote_seed(&[4; 32], &[2; 32]));
        assert_ne!(a, [1; 32]);
    }

    #[test]
    fn records_file_round_trips() {
        let rec = |s: u8| CompactActionRecord::from_bytes(&[s; CompactActionRecord::SERIALIZED_LEN]).unwrap();
        let recs = vec![vec![rec(1), rec(2)], vec![], vec![rec(3)]];
        let bytes = records_to_bytes(&recs);
        assert_eq!(records_from_bytes(&bytes), Some(recs));
        assert_eq!(records_from_bytes(&bytes[..bytes.len() - 1]), None);
    }
}
