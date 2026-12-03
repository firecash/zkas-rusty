//! Coin-holder voting that needs no consensus change.
//!
//! A **ballot** is an Orchard spend bundle that is never broadcast as a transaction. It spends the
//! voter's notes against the note tree as it stood at the poll's snapshot block, declares their
//! total as its public value balance (the ballot's weight), and is signed for a poll-specific
//! domain with the choice as its context. This is the "statement bundle" technique named in
//! [`crate::message`]: the existing circuit and verifier prove ownership of unspent value, and the
//! domain makes the bundle worthless as a payment (consensus hashes every transaction under the
//! chain's own domain, so the signatures and the binding signature fail there).
//!
//! Ballots are published through ordinary transactions. The ballot is cut into memo-sized chunks
//! and each chunk is sent to the **ballot box**: an Orchard account whose viewing key is a public
//! constant and whose spend key nobody has. The address a chunk is sent to carries the chunk's hash
//! as its diversifier, and that diversifier is recoverable from the 148-byte compact record nodes
//! keep after pruning, so the permanent record still shows that a ballot existed and what it hashed
//! to. All chunks of one ballot travel in one transaction.
//!
//! The **tally** is a pure function of the chain: read every carrier accepted inside the poll
//! window in acceptance order, check each ballot ([`check_ballot`]), drop any whose note was
//! already spent at the snapshot, and count the first ballot seen for each note. Anyone with a node
//! computes the same result.
//!
//! What a ballot reveals: its weight, its choice, and the real nullifiers of the notes it voted
//! with, so a later spend of those notes is linkable to the ballot.
//!
//! A poll's [`Setup`] chooses how it runs: whether it ever closes, whether coins must stay
//! unspent for their ballot to keep counting (and for how long), whether a later ballot replaces
//! an earlier one, whether choices stay sealed until a reveal, and whether the poll is voted with
//! the coins themselves or with notes of a voter roll's pool ([`crate::vote_roll`]), which hides
//! which coins cast which vote.

use crate::bundle::ShieldedBundle;
use crate::wallet::scan::scan_bundle_prepared;
use blake2b_simd::Params;
use orchard::keys::{Diversifier, FullViewingKey, PreparedIncomingViewingKey, Scope};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

/// Version byte of the [`Poll`] encoding of a poll with the default [`Setup`]. Such a poll encodes
/// exactly as before setups existed, so its id is unchanged.
pub const POLL_VERSION: u8 = 1;
/// Version byte of a poll with any other [`Setup`].
pub const POLL_VERSION_SETUP: u8 = 2;
/// A `close_daa` that never comes: the poll runs for as long as anyone counts it.
pub const NEVER: u64 = u64::MAX;
/// The first byte of a sealed ballot's body, in place of a choice index (a poll has at most
/// [`MAX_CHOICES`] choices, so no choice index is this byte).
pub const SEALED: u8 = 0xFF;
/// Length of the secret that seals a ballot's choice.
pub const SALT_LEN: usize = 32;

const POLL_ID_PERSONAL: &[u8; 16] = b"zkas_vote_v1_pid";
const POLL_DOMAIN_PERSONAL: &[u8; 16] = b"zkas_vote_v1_dom";
const BOX_PERSONAL: &[u8; 16] = b"zkas_vote_box_v1";
const CHUNK_PERSONAL: &[u8; 16] = b"zkas_vote_chnk_1";
const CONTEXT_PREFIX: &[u8] = b"zkas-vote-v1/choice/";
const SEALED_CONTEXT_PREFIX: &[u8] = b"zkas-vote-v2/sealed/";
const INTENT_PERSONAL: &[u8; 16] = b"zkas_vote_v2_int";

/// Most choices a poll may offer.
pub const MAX_CHOICES: usize = 32;
/// Longest poll title and longest choice label, in bytes.
pub const MAX_TITLE_LEN: usize = 256;
pub const MAX_CHOICE_LEN: usize = 64;

/// An Orchard memo.
pub const MEMO_LEN: usize = 512;
/// Chunk header: magic(4) ‖ poll id prefix(8) ‖ index(1) ‖ total(1) ‖ payload length(2, LE).
pub const CHUNK_HEADER_LEN: usize = 16;
/// Payload bytes one chunk carries. The length is explicit because wallets strip a memo's
/// trailing zero bytes ([`crate::wallet::trim_memo`]).
pub const CHUNK_PAYLOAD_LEN: usize = MEMO_LEN - CHUNK_HEADER_LEN;
/// Most chunks one carrier transaction holds: a standard transaction is at most 125,000 bytes,
/// which is 38 actions, and one of them is the payer's change.
pub const MAX_CHUNKS: usize = 37;
/// Longest message the ballot box carries.
pub const MAX_BODY_LEN: usize = MAX_CHUNKS * CHUNK_PAYLOAD_LEN;
/// Most notes one ballot votes with: a five-action ballot no longer fits in [`MAX_CHUNKS`].
pub const MAX_BALLOT_NOTES: usize = 4;
/// Snapshots should be selected-chain blocks whose DAA score is a multiple of this.
///
/// A node deletes a chain block's tree frontier when it prunes the block, except at these
/// scores (the node's `SHIELDED_FRONTIER_CHECKPOINT_INTERVAL`), which it keeps for as long as it
/// runs. So any node that was running at such a snapshot, pruned or not, can check a poll's stated
/// root and leaf count itself; for any other block only an archival node can. Measured on mainnet
/// (19 Nov 2026): about 4 in 10 multiples of 1,000 carry a chain block, one every ~2,500 scores.
/// A tool rule, not a validity rule: a poll at another block is still a poll.
pub const SNAPSHOT_CHECKPOINT_INTERVAL: u64 = 1_000;

/// Whether a snapshot at this DAA score is one every node that ran through it still keeps.
pub fn is_checkpoint_snapshot(snapshot_daa: u64) -> bool {
    snapshot_daa.is_multiple_of(SNAPSHOT_CHECKPOINT_INTERVAL)
}
/// Value of the note that carries a chunk. Zero: nothing is burned in the unspendable box.
pub const CHUNK_VALUE: u64 = 0;

fn hash32(personal: &[u8; 16], parts: &[&[u8]]) -> [u8; 32] {
    let mut s = Params::new().hash_length(32).personal(personal).to_state();
    for p in parts {
        s.update(p);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(s.finalize().as_bytes());
    out
}

// ------------------------------------------------------------------------------------------
// Setup: how a poll runs
// ------------------------------------------------------------------------------------------

/// How long a ballot's coins must stay unspent for the ballot to count.
///
/// The ballot shows the coins' real nullifiers, so whether they moved is a lookup in the chain's
/// spent notes. A ballot whose coins move inside the hold stops counting, whenever it was cast.
/// Only a poll voted with the coins themselves can hold them; a roll's [`crate::vote_roll`] lock
/// does the same job before its pool forms.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Hold {
    /// No hold: the coins are free once the snapshot is taken.
    #[default]
    None,
    /// Until the poll closes.
    UntilClose,
    /// Until the chain passes this DAA score.
    UntilDaa(u64),
    /// For as long as the poll is counted: the totals are always the weight of coins that are
    /// still unspent. The natural hold of a poll that never closes.
    WhileUnspent,
}

/// How a poll runs. The default is the first kind built: open ballots, first ballot per coin
/// wins, no hold, weights from coins at one snapshot block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Setup {
    /// A later ballot replaces every earlier ballot that shares a coin with it (each coin counts
    /// with the choice of its latest ballot). Otherwise the first ballot for a coin wins.
    pub revote: bool,
    pub hold: Hold,
    /// Ballots may be anchored at any checkpoint block from the snapshot on, not only at the
    /// snapshot, so coins received after the snapshot vote too. Requires [`Hold::WhileUnspent`]:
    /// a coin that voted and then moved must stop counting, or its weight would count twice.
    pub any_anchor: bool,
    /// Sealed ballots: a ballot is signed over its choice and a secret salt and posted without
    /// either; the voter (or anyone they gave the 33 bytes to) publishes them in a reveal. Reveals
    /// count up to this DAA score, which is after the close. `None`: open ballots.
    pub reveal_until: Option<u64>,
    /// The poll is voted with notes of this voter roll's pool ([`crate::vote_roll`]), not with
    /// coins. The poll's snapshot fields then describe the pool, not the chain's note tree.
    pub roll: Option<[u8; 32]>,
    /// The result stands only if at least this much weight (sompi) is counted, over all choices.
    /// 0: no quorum. The count is the same either way; this is the poll's own statement of when
    /// its result means anything, fixed in its id so nobody can set the bar after the fact.
    pub quorum: u64,
}

impl Setup {
    /// Whether a count of `counted` sompi over all choices meets the quorum. `None`: no quorum.
    pub fn quorum_met(&self, counted: u64) -> Option<bool> {
        (self.quorum > 0).then_some(counted >= self.quorum)
    }

    /// The setup of every poll made before setups existed.
    pub fn is_default(&self) -> bool {
        *self == Setup::default()
    }
}

// ------------------------------------------------------------------------------------------
// Poll
// ------------------------------------------------------------------------------------------

/// A poll: the question, the snapshot the weights are taken at, and the window ballots count in.
///
/// The snapshot fields are facts about the chain that every voter and every tallier checks against
/// their own node (`get_shielded_tree_state` at `snapshot_block`). They are part of the poll's
/// identity, so a poll that states a wrong root is a different poll that no honest ballot can be
/// built for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Poll {
    /// The chain this poll belongs to: the network domain payments are signed for (genesis hash).
    pub network: [u8; 32],
    /// The selected-chain block whose note tree is the snapshot.
    pub snapshot_block: [u8; 32],
    /// DAA score of `snapshot_block`.
    pub snapshot_daa: u64,
    /// Leaves in the note tree after `snapshot_block`.
    pub snapshot_leaves: u64,
    /// Root of the note tree after `snapshot_block`. Every ballot is anchored here.
    pub snapshot_root: [u8; 32],
    /// Spent nullifiers after `snapshot_block`, so a tallier can tell its spent set is complete.
    pub snapshot_nullifiers: u64,
    /// [`spent_set_hash`] of those nullifiers. With it a copy of the spent set obtained from
    /// anyone is checkable against the poll, so counting does not need a node that still serves
    /// the chain from genesis.
    pub snapshot_spent_hash: [u8; 32],
    /// A carrier counts when the DAA score of the chain block that accepted it is in
    /// `open_daa..=close_daa`. `close_daa` is [`NEVER`] for a poll that never closes.
    pub open_daa: u64,
    pub close_daa: u64,
    /// Smallest weight (sompi) a ballot must carry to be counted.
    pub min_weight: u64,
    /// Hash of the full proposal text, which is published elsewhere.
    pub text_hash: [u8; 32],
    pub title: String,
    /// The options, in order. A ballot names one by index.
    pub choices: Vec<String>,
    /// How the poll runs.
    pub setup: Setup,
}

/// Why a poll definition is not usable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollError {
    Truncated,
    TrailingBytes,
    UnknownVersion(u8),
    NotUtf8,
    BadTitle,
    BadChoices,
    BadWindow,
    BadSnapshot,
    /// The setup combines options that do not work together (see [`Poll::validate`]).
    BadSetup(&'static str),
}

impl core::fmt::Display for PollError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Truncated => f.write_str("poll definition is cut short"),
            Self::TrailingBytes => f.write_str("poll definition has bytes after its end"),
            Self::UnknownVersion(v) => write!(f, "poll definition version {v} is not supported"),
            Self::NotUtf8 => f.write_str("poll title or choice is not valid text"),
            Self::BadTitle => write!(f, "poll title must be 1 to {MAX_TITLE_LEN} bytes"),
            Self::BadChoices => write!(f, "a poll needs 2 to {MAX_CHOICES} distinct choices of 1 to {MAX_CHOICE_LEN} bytes"),
            Self::BadWindow => f.write_str("the voting window must open after the snapshot and close after it opens"),
            Self::BadSnapshot => f.write_str("the snapshot has no notes or more spent notes than notes"),
            Self::BadSetup(why) => write!(f, "the poll's setup is not usable: {why}"),
        }
    }
}

impl std::error::Error for PollError {}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], PollError> {
        if self.0.len() < n {
            return Err(PollError::Truncated);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, PollError> {
        Ok(self.take(1)?[0])
    }
    fn u64(&mut self) -> Result<u64, PollError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().expect("8 bytes")))
    }
    fn h32(&mut self) -> Result<[u8; 32], PollError> {
        Ok(self.take(32)?.try_into().expect("32 bytes"))
    }
    fn text(&mut self, n: usize) -> Result<String, PollError> {
        String::from_utf8(self.take(n)?.to_vec()).map_err(|_| PollError::NotUtf8)
    }
}

impl Poll {
    /// The rules every poll obeys. [`Poll::from_bytes`] applies them, and so must anything that
    /// builds a `Poll` by hand before using it.
    pub fn validate(&self) -> Result<(), PollError> {
        if self.title.is_empty() || self.title.len() > MAX_TITLE_LEN {
            return Err(PollError::BadTitle);
        }
        if self.choices.len() < 2 || self.choices.len() > MAX_CHOICES {
            return Err(PollError::BadChoices);
        }
        for (i, c) in self.choices.iter().enumerate() {
            if c.is_empty() || c.len() > MAX_CHOICE_LEN || self.choices[..i].contains(c) {
                return Err(PollError::BadChoices);
            }
        }
        if self.open_daa <= self.snapshot_daa || self.close_daa < self.open_daa {
            return Err(PollError::BadWindow);
        }
        if self.snapshot_leaves == 0 || self.snapshot_nullifiers > self.snapshot_leaves {
            return Err(PollError::BadSnapshot);
        }
        let s = &self.setup;
        let never = self.close_daa == NEVER;
        match s.hold {
            Hold::UntilClose if never => return Err(PollError::BadSetup("a poll that never closes holds coins while they are unspent, not until the close")),
            Hold::UntilDaa(d) if d <= self.snapshot_daa => return Err(PollError::BadSetup("a hold must end after the snapshot")),
            _ => {}
        }
        if s.any_anchor && s.hold != Hold::WhileUnspent {
            return Err(PollError::BadSetup("ballots anchored after the snapshot need the hold while unspent, or a coin that moved would vote twice"));
        }
        if let Some(r) = s.reveal_until
            && (never || r <= self.close_daa)
        {
            return Err(PollError::BadSetup("sealed ballots need a close, and reveals must run past it"));
        }
        if s.roll.is_some() && (s.hold != Hold::None || s.any_anchor) {
            return Err(PollError::BadSetup("a poll voted from a roll's pool cannot hold coins: the roll's lock does that"));
        }
        Ok(())
    }

    /// Whether ballots are sealed until a reveal.
    pub fn is_sealed(&self) -> bool {
        self.setup.reveal_until.is_some()
    }

    /// Whether the poll never closes.
    pub fn never_closes(&self) -> bool {
        self.close_daa == NEVER
    }

    /// The last DAA score up to which a counted ballot's coins must stay unspent, if they must.
    pub fn hold_end(&self) -> Option<u64> {
        match self.setup.hold {
            Hold::None => None,
            Hold::UntilClose => Some(self.close_daa),
            Hold::UntilDaa(d) => Some(d),
            Hold::WhileUnspent => Some(NEVER),
        }
    }

    /// The DAA score after which nothing can change the result any more (the close, the end of
    /// the hold, the end of the reveals, whichever is last). `None` for a poll that never settles:
    /// one that never closes, or holds coins for as long as they are unspent.
    pub fn settles_at(&self) -> Option<u64> {
        let last = [Some(self.close_daa), self.hold_end(), self.setup.reveal_until].into_iter().flatten().max()?;
        (last != NEVER).then_some(last)
    }

    /// The canonical encoding. The poll's id is a hash of exactly these bytes.
    ///
    /// A poll with the default [`Setup`] encodes as version 1, byte for byte as before setups
    /// existed; any other setup adds its fields after the choices under version 2.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(300 + self.title.len() + self.choices.iter().map(|c| 1 + c.len()).sum::<usize>());
        v.push(if self.setup.is_default() { POLL_VERSION } else { POLL_VERSION_SETUP });
        v.extend_from_slice(&self.network);
        v.extend_from_slice(&self.snapshot_block);
        v.extend_from_slice(&self.snapshot_daa.to_le_bytes());
        v.extend_from_slice(&self.snapshot_leaves.to_le_bytes());
        v.extend_from_slice(&self.snapshot_root);
        v.extend_from_slice(&self.snapshot_nullifiers.to_le_bytes());
        v.extend_from_slice(&self.snapshot_spent_hash);
        v.extend_from_slice(&self.open_daa.to_le_bytes());
        v.extend_from_slice(&self.close_daa.to_le_bytes());
        v.extend_from_slice(&self.min_weight.to_le_bytes());
        v.extend_from_slice(&self.text_hash);
        v.extend_from_slice(&(self.title.len() as u16).to_le_bytes());
        v.extend_from_slice(self.title.as_bytes());
        v.push(self.choices.len() as u8);
        for c in &self.choices {
            v.push(c.len() as u8);
            v.extend_from_slice(c.as_bytes());
        }
        if !self.setup.is_default() {
            encode_setup(&self.setup, &mut v);
        }
        v
    }

    /// Decode and validate. Accepts only the canonical encoding, so `to_bytes` of the result is
    /// the input and the id is unambiguous.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PollError> {
        let mut r = Reader(bytes);
        let version = r.u8()?;
        if version != POLL_VERSION && version != POLL_VERSION_SETUP {
            return Err(PollError::UnknownVersion(version));
        }
        let network = r.h32()?;
        let snapshot_block = r.h32()?;
        let snapshot_daa = r.u64()?;
        let snapshot_leaves = r.u64()?;
        let snapshot_root = r.h32()?;
        let snapshot_nullifiers = r.u64()?;
        let snapshot_spent_hash = r.h32()?;
        let open_daa = r.u64()?;
        let close_daa = r.u64()?;
        let min_weight = r.u64()?;
        let text_hash = r.h32()?;
        let title_len = u16::from_le_bytes(r.take(2)?.try_into().expect("2 bytes")) as usize;
        let title = r.text(title_len)?;
        let n = r.u8()? as usize;
        let mut choices = Vec::with_capacity(n.min(MAX_CHOICES));
        for _ in 0..n {
            let len = r.u8()? as usize;
            choices.push(r.text(len)?);
        }
        let setup = if version == POLL_VERSION_SETUP {
            let s = decode_setup(&mut r)?;
            // The default setup has one encoding only: version 1.
            if s.is_default() {
                return Err(PollError::BadSetup("the default setup is encoded as version 1"));
            }
            s
        } else {
            Setup::default()
        };
        if !r.0.is_empty() {
            return Err(PollError::TrailingBytes);
        }
        let poll = Poll {
            network,
            snapshot_block,
            snapshot_daa,
            snapshot_leaves,
            snapshot_root,
            snapshot_nullifiers,
            snapshot_spent_hash,
            open_daa,
            close_daa,
            min_weight,
            text_hash,
            title,
            choices,
            setup,
        };
        poll.validate()?;
        Ok(poll)
    }

    /// The poll's identity: a hash of its canonical encoding.
    pub fn id(&self) -> [u8; 32] {
        hash32(POLL_ID_PERSONAL, &[&self.to_bytes()])
    }

    /// The hash an [`Intent`] announces before the snapshot exists: the poll's encoding with every
    /// snapshot fact blanked (block, DAA score, leaves, root, spent count and hash). Everything a
    /// voter is asked, and every rule, is fixed by it; only facts the chain will decide are not.
    pub fn intent_hash(&self) -> [u8; 32] {
        let mut blank = self.clone();
        blank.snapshot_block = [0; 32];
        blank.snapshot_daa = 0;
        blank.snapshot_leaves = 0;
        blank.snapshot_root = [0; 32];
        blank.snapshot_nullifiers = 0;
        blank.snapshot_spent_hash = [0; 32];
        intent_hash(b"poll", &blank.to_bytes())
    }

    /// The domain this poll's ballots are signed for, in place of the chain's network domain.
    pub fn domain(&self) -> [u8; 32] {
        poll_domain(&self.id())
    }

    /// Whether a carrier accepted at this DAA score is inside the voting window.
    pub fn is_open_at(&self, accepted_daa: u64) -> bool {
        (self.open_daa..=self.close_daa).contains(&accepted_daa)
    }
}

const SETUP_REVOTE: u8 = 1;
const SETUP_ANY_ANCHOR: u8 = 2;
const SETUP_SEALED: u8 = 4;
const SETUP_ROLL: u8 = 8;
const SETUP_QUORUM: u8 = 16;

/// Setup fields, after the choices of a version-2 poll: flags (1) · hold kind (1) · hold end (8,
/// only for [`Hold::UntilDaa`]) · reveal end (8, only when sealed) · roll id (32, only for a roll).
fn encode_setup(s: &Setup, v: &mut Vec<u8>) {
    let mut flags = 0u8;
    if s.revote {
        flags |= SETUP_REVOTE;
    }
    if s.any_anchor {
        flags |= SETUP_ANY_ANCHOR;
    }
    if s.reveal_until.is_some() {
        flags |= SETUP_SEALED;
    }
    if s.roll.is_some() {
        flags |= SETUP_ROLL;
    }
    if s.quorum > 0 {
        flags |= SETUP_QUORUM;
    }
    v.push(flags);
    match s.hold {
        Hold::None => v.push(0),
        Hold::UntilClose => v.push(1),
        Hold::UntilDaa(d) => {
            v.push(2);
            v.extend_from_slice(&d.to_le_bytes());
        }
        Hold::WhileUnspent => v.push(3),
    }
    if let Some(r) = s.reveal_until {
        v.extend_from_slice(&r.to_le_bytes());
    }
    if let Some(roll) = s.roll {
        v.extend_from_slice(&roll);
    }
    if s.quorum > 0 {
        v.extend_from_slice(&s.quorum.to_le_bytes());
    }
}

fn decode_setup(r: &mut Reader<'_>) -> Result<Setup, PollError> {
    let flags = r.u8()?;
    if flags & !(SETUP_REVOTE | SETUP_ANY_ANCHOR | SETUP_SEALED | SETUP_ROLL | SETUP_QUORUM) != 0 {
        return Err(PollError::BadSetup("unknown setup flags"));
    }
    let hold = match r.u8()? {
        0 => Hold::None,
        1 => Hold::UntilClose,
        2 => Hold::UntilDaa(r.u64()?),
        3 => Hold::WhileUnspent,
        _ => return Err(PollError::BadSetup("unknown hold")),
    };
    let reveal_until = if flags & SETUP_SEALED != 0 { Some(r.u64()?) } else { None };
    let roll = if flags & SETUP_ROLL != 0 { Some(r.h32()?) } else { None };
    let quorum = if flags & SETUP_QUORUM != 0 { r.u64()? } else { 0 };
    if flags & SETUP_QUORUM != 0 && quorum == 0 {
        return Err(PollError::BadSetup("a quorum of nothing is no quorum: one encoding only"));
    }
    Ok(Setup { revote: flags & SETUP_REVOTE != 0, hold, any_anchor: flags & SETUP_ANY_ANCHOR != 0, reveal_until, roll, quorum })
}

/// The hash a poll carries of its full proposal text.
pub fn text_hash(text: &[u8]) -> [u8; 32] {
    hash32(b"zkas_vote_v1_txt", &[text])
}

fn intent_hash(kind: &[u8], blank_bytes: &[u8]) -> [u8; 32] {
    hash32(INTENT_PERSONAL, &[kind, blank_bytes])
}

/// An announcement, made before a snapshot exists, of a poll or roll that will take it.
///
/// A creator who defines a poll after its snapshot can pick, among past blocks, the one at which
/// their side held the most. An intent removes that choice: it fixes everything but the snapshot
/// facts ([`Poll::intent_hash`]) and names a future DAA score; the snapshot is then the first
/// checkpoint chain block at or after that score, a block nobody picks. A definition is
/// *pre-announced* when the EARLIEST intent with its hash was accepted on chain before
/// `target_daa` and its snapshot is that block. Only the earliest counts: a creator who posted
/// intents for one definition at several targets could otherwise pick, afterwards, the target whose
/// snapshot suits them. Wallets can list only pre-announced polls.
///
/// What an intent does NOT stop: a creator announcing several definitions that differ in a detail
/// (a word of the title), each with its own target, and following through on one. Every candidate
/// snapshot was still public before it existed, and the unused announcements stay on chain for
/// anyone to see; a lister that shows polls from their intent on turns the trick into visible
/// clutter. No rule on chain data alone can tell one creator's variants from different polls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Intent {
    /// [`Poll::intent_hash`] or [`crate::vote_roll::Roll::intent_hash`].
    pub hash: [u8; 32],
    /// The snapshot is the first checkpoint chain block whose DAA score is at least this.
    pub target_daa: u64,
}

impl Intent {
    pub const LEN: usize = 40;

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = self.hash.to_vec();
        v.extend_from_slice(&self.target_daa.to_le_bytes());
        v
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        (b.len() == Self::LEN).then(|| Intent { hash: b[..32].try_into().expect("32 bytes"), target_daa: u64::from_le_bytes(b[32..].try_into().expect("8 bytes")) })
    }

    /// The message that publishes it.
    pub fn message(&self) -> BoxMessage {
        BoxMessage { kind: BoxKind::Intent, poll_prefix: self.hash[..8].try_into().expect("8 bytes"), body: self.to_bytes() }
    }

    /// Whether a snapshot at `snapshot_daa` is the one this intent names, given the DAA score of
    /// the last checkpoint chain block before it (`None` if there is none at or after the
    /// target). The caller reads that block from its node.
    pub fn names_snapshot(&self, snapshot_daa: u64, previous_checkpoint_daa: Option<u64>) -> bool {
        is_checkpoint_snapshot(snapshot_daa) && snapshot_daa >= self.target_daa && previous_checkpoint_daa.is_none_or(|p| p < self.target_daa)
    }
}

/// The hash a poll carries of the spent set at its snapshot: over the nullifiers in ascending
/// byte order, each once.
pub fn spent_set_hash<'a>(sorted: impl IntoIterator<Item = &'a [u8; 32]>) -> [u8; 32] {
    let mut s = Params::new().hash_length(32).personal(b"zkas_vote_v1_spn").to_state();
    for n in sorted {
        s.update(n);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(s.finalize().as_bytes());
    out
}

/// The signing domain of the poll with this id.
pub fn poll_domain(poll_id: &[u8; 32]) -> [u8; 32] {
    hash32(POLL_DOMAIN_PERSONAL, &[poll_id])
}

/// The context an open ballot for choice number `choice` is signed with.
pub fn choice_context(choice: u8) -> Vec<u8> {
    let mut v = CONTEXT_PREFIX.to_vec();
    v.push(choice);
    v
}

/// The commitment a sealed ballot carries in place of its choice: a hash of the poll, the choice
/// and a secret salt. Without the salt nobody can tell the choice by trying each one; with it,
/// anyone checks a reveal against it.
pub fn seal(poll_id: &[u8; 32], choice: u8, salt: &[u8; SALT_LEN]) -> [u8; 32] {
    hash32(b"zkas_vote_v2_cmt", &[poll_id, &[choice], salt])
}

/// The context a sealed ballot is signed with: its commitment ([`seal`]). The commitment is in
/// the posted ballot, so the tally verifies a sealed ballot's proof and signatures when it is
/// posted, like an open one, and settles which ballot of a coin counts then. A voter therefore
/// cannot post ballots for several choices and later reveal only the one that suits them.
pub fn sealed_context(commitment: &[u8; 32]) -> Vec<u8> {
    let mut v = SEALED_CONTEXT_PREFIX.to_vec();
    v.extend_from_slice(commitment);
    v
}

/// A sealing salt derived from the wallet's seed: unguessable to anyone without the seed, and
/// made again from the seed alone, so a wallet that loses a reveal can still publish it.
/// `tag` tells the wallet's ballots of one poll apart (the positions of the notes it votes with).
pub fn derive_salt(seed: &[u8; 32], poll_id: &[u8; 32], tag: &[u8]) -> [u8; SALT_LEN] {
    hash32(b"zkas_vote_v2_slt", &[seed, poll_id, tag])
}

/// The context a ballot of `poll` is signed with: [`choice_context`] for an open poll,
/// [`sealed_context`] for a sealed one (which needs the salt).
pub fn ballot_context(poll: &Poll, choice: u8, salt: Option<&[u8; SALT_LEN]>) -> Result<Vec<u8>, BallotError> {
    match (poll.is_sealed(), salt) {
        (false, None) => Ok(choice_context(choice)),
        (true, Some(salt)) => Ok(sealed_context(&seal(&poll.id(), choice, salt))),
        (false, Some(_)) => Err(BallotError::NotSealed),
        (true, None) => Err(BallotError::NeedsSalt),
    }
}

// ------------------------------------------------------------------------------------------
// Ballot box: transport of ballots (and poll definitions) in memos
// ------------------------------------------------------------------------------------------

/// The ballot box's full viewing key: a public constant with no spend key.
///
/// `ak` is a hash-to-curve point, so nobody knows its discrete logarithm and nothing sent to the
/// box can ever be spent. `nk` and `rivk` are hash outputs. Counters step past the rare encodings
/// Orchard refuses; the result is pinned by a test.
pub fn ballot_box_fvk() -> &'static FullViewingKey {
    static FVK: OnceLock<FullViewingKey> = OnceLock::new();
    FVK.get_or_init(|| {
        use group::GroupEncoding;
        use pasta_curves::arithmetic::CurveExt;
        use pasta_curves::pallas;
        let hasher = pallas::Point::hash_to_curve("zkas_vote_box_v1");
        for c in 0..=255u8 {
            let ak = hasher(&[c]).to_bytes();
            for k in 0..=255u8 {
                let mut nk = hash32(BOX_PERSONAL, &[b"nk", &[k]]);
                let mut rivk = hash32(BOX_PERSONAL, &[b"rivk", &[k]]);
                // Clear the top two bits so each is below the Pallas base / scalar modulus.
                nk[31] &= 0x3f;
                rivk[31] &= 0x3f;
                let mut raw = [0u8; 96];
                raw[..32].copy_from_slice(&ak);
                raw[32..64].copy_from_slice(&nk);
                raw[64..].copy_from_slice(&rivk);
                if let Some(fvk) = FullViewingKey::from_bytes(&raw) {
                    return fvk;
                }
            }
        }
        unreachable!("a valid ballot-box viewing key exists within the counter range (pinned by test)")
    })
}

fn ballot_box_ivk() -> &'static PreparedIncomingViewingKey {
    static IVK: OnceLock<PreparedIncomingViewingKey> = OnceLock::new();
    IVK.get_or_init(|| ballot_box_fvk().to_ivk(Scope::External).prepare())
}

/// The diversifier of the box address a chunk is sent to: a hash of the whole memo.
pub fn chunk_diversifier(chunk: &[u8; MEMO_LEN]) -> [u8; 11] {
    hash32(CHUNK_PERSONAL, &[chunk])[..11].try_into().expect("11 bytes")
}

/// The raw ballot-box address a chunk is sent to.
pub fn chunk_address(chunk: &[u8; MEMO_LEN]) -> [u8; 43] {
    ballot_box_fvk().address(Diversifier::from_bytes(chunk_diversifier(chunk)), Scope::External).to_raw_address_bytes()
}

/// What a carrier transaction holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoxKind {
    /// A ballot: choice index ‖ bundle bytes.
    Ballot,
    /// A poll definition ([`Poll::to_bytes`]), so wallets can find polls on chain.
    Poll,
    /// An [`Intent`]: a poll or roll announced before its snapshot.
    Intent,
    /// The reveal of a sealed ballot: [`Reveal::to_bytes`].
    Reveal,
    /// A voter roll's definition ([`crate::vote_roll::Roll::to_bytes`]).
    Roll,
    /// A registration on a roll: coins at the roll's snapshot paid into its pool.
    Registration,
    /// A transfer inside a roll's pool (a delegation, a split).
    Transfer,
    /// A poll's full proposal text: the bytes whose [`text_hash`] the poll carries. Anyone may
    /// publish it; a reader keeps it only if it hashes to that value.
    Text,
}

impl BoxKind {
    const ALL: [BoxKind; 8] =
        [BoxKind::Ballot, BoxKind::Poll, BoxKind::Intent, BoxKind::Reveal, BoxKind::Roll, BoxKind::Registration, BoxKind::Transfer, BoxKind::Text];

    fn magic(self) -> &'static [u8; 4] {
        match self {
            BoxKind::Ballot => b"ZKV1",
            BoxKind::Poll => b"ZKP1",
            BoxKind::Intent => b"ZKI1",
            BoxKind::Reveal => b"ZKS1",
            BoxKind::Roll => b"ZKR0",
            BoxKind::Registration => b"ZKR1",
            BoxKind::Transfer => b"ZKT1",
            BoxKind::Text => b"ZKX1",
        }
    }
    fn from_magic(m: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.magic() == m)
    }
}

impl BoxKind {
    /// The kind's name as the wallet API reports it (`history` rows' `vote.kind`).
    pub fn name(self) -> &'static str {
        match self {
            BoxKind::Ballot => "ballot",
            BoxKind::Poll => "poll",
            BoxKind::Intent => "intent",
            BoxKind::Reveal => "reveal",
            BoxKind::Roll => "roll",
            BoxKind::Registration => "registration",
            BoxKind::Transfer => "transfer",
            BoxKind::Text => "text",
        }
    }
}

/// What a memo is when it is one chunk of a ballot-box message: its kind and the first 8 bytes of
/// the poll (or roll) id it is for. `None` for any other memo, a typed one starting "ZKV1"
/// included: the header must hold a chunk index below a count of at most [`MAX_CHUNKS`] and a
/// payload length that fits. How a wallet's history names what a vote transaction did, and for
/// which poll, instead of showing the chunk as text.
pub fn chunk_label(memo: &[u8]) -> Option<(BoxKind, [u8; 8])> {
    if memo.len() < CHUNK_HEADER_LEN || memo.len() > MEMO_LEN {
        return None;
    }
    let kind = BoxKind::from_magic(&memo[..4])?;
    let (i, n) = (memo[12] as usize, memo[13] as usize);
    let len = u16::from_le_bytes([memo[14], memo[15]]) as usize;
    if n == 0 || i >= n || n > MAX_CHUNKS || len == 0 || len > CHUNK_PAYLOAD_LEN {
        return None;
    }
    Some((kind, memo[4..12].try_into().expect("8 bytes")))
}

/// A message read from, or to be sent to, the ballot box.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoxMessage {
    pub kind: BoxKind,
    /// First 8 bytes of the id the message is for: the poll's (ballots, reveals, poll
    /// definitions), the roll's (roll definitions, registrations, transfers), or the intent's hash.
    pub poll_prefix: [u8; 8],
    pub body: Vec<u8>,
}

/// Longest proposal text one carrier publishes ([`BoxMessage::text`]).
pub const MAX_TEXT_LEN: usize = MAX_CHUNKS * CHUNK_PAYLOAD_LEN;

/// One output of a carrier transaction: the box address, the value, the memo (one chunk).
pub type CarrierPayee = ([u8; 43], u64, [u8; MEMO_LEN]);

/// Why a transaction that addresses the ballot box does not carry a readable message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CarrierError {
    /// The body is empty or longer than [`MAX_BODY_LEN`].
    BadLength,
    /// A chunk was sent to an address that does not commit to it.
    AddressMismatch,
    /// A chunk header is malformed.
    BadChunk,
    /// The chunks are not exactly `0..total` of one message.
    Incomplete,
}

impl core::fmt::Display for CarrierError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::BadLength => "the message is empty or too long for one transaction",
            Self::AddressMismatch => "a chunk was sent to an address that does not commit to it",
            Self::BadChunk => "a chunk header is malformed",
            Self::Incomplete => "the transaction does not hold every chunk of exactly one message",
        })
    }
}

impl std::error::Error for CarrierError {}

impl BoxMessage {
    /// Cut the message into memos, in order.
    pub fn chunks(&self) -> Result<Vec<[u8; MEMO_LEN]>, CarrierError> {
        if self.body.is_empty() || self.body.len() > MAX_BODY_LEN {
            return Err(CarrierError::BadLength);
        }
        let parts: Vec<&[u8]> = self.body.chunks(CHUNK_PAYLOAD_LEN).collect();
        Ok(parts
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let mut m = [0u8; MEMO_LEN];
                m[..4].copy_from_slice(self.kind.magic());
                m[4..12].copy_from_slice(&self.poll_prefix);
                m[12] = i as u8;
                m[13] = parts.len() as u8;
                m[14..16].copy_from_slice(&(p.len() as u16).to_le_bytes());
                m[CHUNK_HEADER_LEN..CHUNK_HEADER_LEN + p.len()].copy_from_slice(p);
                m
            })
            .collect())
    }

    /// The payees of the carrier transaction: one zero-value note per chunk, each to the box
    /// address that commits to its chunk. The payer adds its own input, fee and change.
    pub fn payees(&self) -> Result<Vec<CarrierPayee>, CarrierError> {
        Ok(self.chunks()?.into_iter().map(|c| (chunk_address(&c), CHUNK_VALUE, c)).collect())
    }

    /// Rebuild a message from the notes a transaction sent to the ballot box, given as
    /// `(recipient diversifier, memo)` in any order. `None` when none of them is a chunk.
    ///
    /// Memos may arrive with their trailing zeros stripped. A transaction must hold all chunks of
    /// exactly one message: assembling across transactions would let anyone block a ballot by
    /// posting a conflicting chunk first.
    pub fn assemble<'a>(notes: impl IntoIterator<Item = ([u8; 11], &'a [u8])>) -> Option<Result<Self, CarrierError>> {
        let mut found: Option<(BoxKind, [u8; 8], u8)> = None;
        let mut parts: Vec<(u8, Vec<u8>)> = Vec::new();
        for (diversifier, memo) in notes {
            if memo.len() < 4 || memo.len() > MEMO_LEN {
                continue;
            }
            let Some(kind) = BoxKind::from_magic(&memo[..4]) else { continue };
            let mut m = [0u8; MEMO_LEN];
            m[..memo.len()].copy_from_slice(memo);
            if chunk_diversifier(&m) != diversifier {
                return Some(Err(CarrierError::AddressMismatch));
            }
            let prefix: [u8; 8] = m[4..12].try_into().expect("8 bytes");
            let (index, total) = (m[12], m[13]);
            let len = u16::from_le_bytes([m[14], m[15]]) as usize;
            if total == 0 || total as usize > MAX_CHUNKS || index >= total || len == 0 || len > CHUNK_PAYLOAD_LEN {
                return Some(Err(CarrierError::BadChunk));
            }
            // Every chunk but the last is full, so a body has one encoding only.
            if index + 1 < total && len != CHUNK_PAYLOAD_LEN {
                return Some(Err(CarrierError::BadChunk));
            }
            // Bytes after the payload are zero, for the same reason.
            if m[CHUNK_HEADER_LEN + len..].iter().any(|&b| b != 0) {
                return Some(Err(CarrierError::BadChunk));
            }
            match found {
                None => found = Some((kind, prefix, total)),
                Some(f) if f != (kind, prefix, total) => return Some(Err(CarrierError::Incomplete)),
                Some(_) => {}
            }
            parts.push((index, m[CHUNK_HEADER_LEN..CHUNK_HEADER_LEN + len].to_vec()));
        }
        let (kind, poll_prefix, total) = found?;
        parts.sort_by_key(|p| p.0);
        if parts.len() != total as usize || parts.iter().enumerate().any(|(i, p)| p.0 as usize != i) {
            return Some(Err(CarrierError::Incomplete));
        }
        Some(Ok(BoxMessage { kind, poll_prefix, body: parts.into_iter().flat_map(|p| p.1).collect() }))
    }

    /// Read the ballot-box message a transaction carries. `None` for the ordinary transaction that
    /// sends nothing to the box. Needs the full bundle: memos are gone once a block body is pruned.
    pub fn read(carrier: &ShieldedBundle) -> Option<Result<Self, CarrierError>> {
        let notes = scan_bundle_prepared(ballot_box_ivk(), carrier);
        Self::assemble(notes.iter().map(|r| {
            let d: [u8; 11] = r.note.recipient().to_raw_address_bytes()[..11].try_into().expect("11 bytes");
            (d, r.memo.as_slice())
        }))
    }

    /// The message that announces a poll.
    pub fn announce(poll: &Poll) -> Self {
        let id = poll.id();
        BoxMessage { kind: BoxKind::Poll, poll_prefix: id[..8].try_into().expect("8 bytes"), body: poll.to_bytes() }
    }

    /// The message that publishes a poll's proposal text (at most [`MAX_TEXT_LEN`] bytes: one
    /// carrier). `None` when it is longer, or is not the text the poll's hash names.
    pub fn text(poll: &Poll, text: &[u8]) -> Option<Self> {
        (text.len() <= MAX_TEXT_LEN && !text.is_empty() && text_hash(text) == poll.text_hash)
            .then(|| BoxMessage { kind: BoxKind::Text, poll_prefix: poll.id()[..8].try_into().expect("8 bytes"), body: text.to_vec() })
    }

    /// The message that carries a ballot body ([`ballot_body`]) for the poll with this id.
    pub fn ballot(poll_id: &[u8; 32], body: Vec<u8>) -> Self {
        BoxMessage { kind: BoxKind::Ballot, poll_prefix: poll_id[..8].try_into().expect("8 bytes"), body }
    }

    /// The message that reveals a sealed ballot of the poll with this id.
    pub fn reveal(poll_id: &[u8; 32], reveal: &Reveal) -> Self {
        Self::reveals(poll_id, std::slice::from_ref(reveal))
    }

    /// One message revealing several sealed ballots of the poll with this id (at most
    /// [`Reveal::PER_MESSAGE`]): what a relay that holds many voters' reveals posts after the close.
    pub fn reveals(poll_id: &[u8; 32], reveals: &[Reveal]) -> Self {
        BoxMessage { kind: BoxKind::Reveal, poll_prefix: poll_id[..8].try_into().expect("8 bytes"), body: reveals.iter().flat_map(|r| r.to_bytes()).collect() }
    }
}

/// What opens a sealed ballot: which ballot (by [`ballot_id`]), its choice and its salt. 65 bytes,
/// one chunk. Anyone who holds them can publish them; a reveal that does not open the ballot's
/// signatures changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reveal {
    pub ballot: [u8; 32],
    pub choice: u8,
    pub salt: [u8; SALT_LEN],
}

impl Reveal {
    pub const LEN: usize = 32 + 1 + SALT_LEN;
    /// Most reveals one message carries.
    pub const PER_MESSAGE: usize = MAX_BODY_LEN / Self::LEN;

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = self.ballot.to_vec();
        v.push(self.choice);
        v.extend_from_slice(&self.salt);
        v
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        (b.len() == Self::LEN).then(|| Reveal {
            ballot: b[..32].try_into().expect("32 bytes"),
            choice: b[32],
            salt: b[33..].try_into().expect("32 bytes"),
        })
    }
}

/// How many notes of a transaction's compact records were sent to the ballot box. A watcher runs
/// this over the compact records every node serves and fetches the full block only on a hit.
pub fn compact_box_hits(actions: &[crate::wallet::CompactActionRecord]) -> usize {
    crate::wallet::scan_compact_prepared(ballot_box_ivk(), actions).len()
}

// ------------------------------------------------------------------------------------------
// Ballots
// ------------------------------------------------------------------------------------------

/// The identity of a ballot body: a hash of exactly the bytes posted. Two copies of one ballot
/// have one id, so a relay asked to post a ballot it already posted answers with that carrier
/// instead of paying for a second one.
pub fn ballot_id(body: &[u8]) -> [u8; 32] {
    hash32(b"zkas_vote_v1_bid", &[body])
}

/// The bytes posted for an open ballot: the choice index, then the bundle.
pub fn ballot_body(choice: u8, bundle: &ShieldedBundle) -> Vec<u8> {
    let mut v = vec![choice];
    v.extend_from_slice(&bundle.to_bytes());
    v
}

/// The bytes posted for a sealed ballot: [`SEALED`], the commitment ([`seal`]), then the bundle.
/// The choice is not in it.
pub fn sealed_ballot_body(commitment: &[u8; 32], bundle: &ShieldedBundle) -> Vec<u8> {
    let mut v = vec![SEALED];
    v.extend_from_slice(commitment);
    v.extend_from_slice(&bundle.to_bytes());
    v
}

/// Why a ballot is not counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BallotError {
    Malformed,
    UnknownChoice,
    /// Not anchored at the poll's snapshot block and root (or, for a poll that takes ballots
    /// anchored after the snapshot, at a checkpoint block of the chain at or after the snapshot).
    WrongSnapshot,
    /// Declares a burn, which no ballot has.
    HasBurn,
    /// The value balance is not positive, or is below the poll's minimum weight.
    TooLight,
    /// The proof, a spend signature or the binding signature fails under the poll's domain.
    Invalid,
    /// One of its notes was already spent at the snapshot.
    SpentAtSnapshot,
    /// One of its notes is in a ballot counted earlier.
    AlreadyVoted,
    /// Its carrier was accepted outside the voting window.
    OutsideWindow,
    /// A salt was given for a poll whose ballots are open.
    NotSealed,
    /// The poll's ballots are sealed: building or signing one needs its salt.
    NeedsSalt,
    /// One of its coins moved while the poll held them: the ballot no longer counts.
    Moved,
    /// A later ballot of the same coins replaced it (polls that allow voting again).
    Replaced,
    /// A sealed ballot that was never revealed, or not by the end of the reveals.
    NotRevealed,
    /// A reveal for a ballot this poll has not seen.
    UnknownBallot,
    /// The ballot is anchored at a block whose tree this tally's node does not keep (a node that
    /// started after that block). Another node may count it: the tally reports these apart, so a
    /// difference between two counts is visible, not silent.
    AnchorUnchecked,
}

impl core::fmt::Display for BallotError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "the ballot does not parse",
            Self::UnknownChoice => "the ballot names a choice the poll does not have",
            Self::WrongSnapshot => "the ballot is not anchored at the poll's snapshot",
            Self::HasBurn => "the ballot declares a burn",
            Self::TooLight => "the ballot's weight is below the poll's minimum",
            Self::Invalid => "the ballot's proof or signatures are invalid for this poll and choice",
            Self::SpentAtSnapshot => "a note of the ballot was already spent at the snapshot",
            Self::AlreadyVoted => "a note of the ballot has already voted",
            Self::OutsideWindow => "the ballot was posted outside the voting window",
            Self::NotSealed => "the poll's ballots are open; a salt has no place in them",
            Self::NeedsSalt => "the poll's ballots are sealed; building or signing one needs its salt",
            Self::Moved => "a coin of the ballot moved while the poll held it",
            Self::Replaced => "a later ballot of the same coins replaced it",
            Self::NotRevealed => "the sealed ballot was not revealed in time",
            Self::UnknownBallot => "the reveal names no ballot of this poll",
            Self::AnchorUnchecked => "this node keeps no tree for the ballot's anchor block, so it cannot check the ballot",
        })
    }
}

impl std::error::Error for BallotError {}

/// The checks on a ballot's public fields that need no proof verification: the choice exists, the
/// bundle is anchored at the snapshot, and the weight is enough. Returns the weight.
///
/// A signing device runs this on the unsigned bundle before it signs ([`ballot_sighash`]); the
/// tally runs it before the expensive proof check. `choice` may be [`SEALED`] for a sealed poll
/// (a posted ballot, whose choice is not in it).
///
/// For a poll that takes ballots anchored after the snapshot ([`Setup::any_anchor`]) this checks
/// only that an anchor block is named; whether its root is the chain's is the tally's check
/// ([`Tally::offer_with`]), since it needs the chain.
pub fn check_ballot_shape(poll: &Poll, choice: u8, bundle: &ShieldedBundle) -> Result<u64, BallotError> {
    if choice as usize >= poll.choices.len() && !(choice == SEALED && poll.is_sealed()) {
        return Err(BallotError::UnknownChoice);
    }
    if poll.setup.any_anchor {
        if bundle.anchor_block.is_none() {
            return Err(BallotError::WrongSnapshot);
        }
    } else if bundle.anchor != poll.snapshot_root || bundle.anchor_block != Some(poll.snapshot_block) {
        return Err(BallotError::WrongSnapshot);
    }
    if bundle.burn.is_some() {
        return Err(BallotError::HasBurn);
    }
    match u64::try_from(bundle.value_balance) {
        Ok(w) if w > 0 && w >= poll.min_weight => Ok(w),
        _ => Err(BallotError::TooLight),
    }
}

/// The hash a ballot's spend authorizations sign: the bundle under the poll's domain with the
/// choice (and, for a sealed poll, the salt) as context. Computed from the poll definition, never
/// taken from the prover, so a device that signs it cannot be made to authorize a payment: no
/// chain accepts this domain.
pub fn ballot_sighash_with(poll: &Poll, choice: u8, salt: Option<&[u8; SALT_LEN]>, bundle: &ShieldedBundle) -> Result<[u8; 32], BallotError> {
    if choice as usize >= poll.choices.len() {
        return Err(BallotError::UnknownChoice);
    }
    check_ballot_shape(poll, choice, bundle)?;
    Ok(crate::verify::sighash(bundle, &poll.domain(), &ballot_context(poll, choice, salt)?))
}

/// [`ballot_sighash_with`] for an open poll.
pub fn ballot_sighash(poll: &Poll, choice: u8, bundle: &ShieldedBundle) -> Result<[u8; 32], BallotError> {
    ballot_sighash_with(poll, choice, None, bundle)
}

/// Check spend-authorization signatures for a ballot before they are applied: each names an action
/// of `bundle` and must verify under that action's randomized key `rk` for the ballot's hash.
///
/// No proof is involved, so this is cheap. A prover that holds an unsigned ballot runs it before
/// finalizing, so a wrong or malformed signature is refused without using up the proof it built.
pub fn check_ballot_signatures_with(
    poll: &Poll,
    choice: u8,
    salt: Option<&[u8; SALT_LEN]>,
    bundle: &ShieldedBundle,
    sigs: &[(usize, [u8; 64])],
) -> Result<(), BallotError> {
    use orchard::primitives::redpallas::{Signature, SpendAuth, VerificationKey};
    let sighash = ballot_sighash_with(poll, choice, salt, bundle)?;
    for (index, sig) in sigs {
        let action = bundle.actions.get(*index).ok_or(BallotError::Invalid)?;
        let rk = VerificationKey::<SpendAuth>::try_from(action.rk).map_err(|_| BallotError::Invalid)?;
        rk.verify(&sighash, &Signature::<SpendAuth>::from(*sig)).map_err(|_| BallotError::Invalid)?;
    }
    Ok(())
}

/// [`check_ballot_signatures_with`] for an open poll.
pub fn check_ballot_signatures(poll: &Poll, choice: u8, bundle: &ShieldedBundle, sigs: &[(usize, [u8; 64])]) -> Result<(), BallotError> {
    check_ballot_signatures_with(poll, choice, None, bundle, sigs)
}

/// A ballot that passed every check that depends on the ballot alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedBallot {
    /// The choice index, or [`SEALED`] for a sealed ballot not yet revealed.
    pub choice: u8,
    /// A sealed ballot's commitment to its choice ([`seal`]).
    pub commitment: Option<[u8; 32]>,
    pub weight: u64,
    /// Every nullifier in the bundle. Padding actions contribute random ones, which match nothing.
    pub nullifiers: Vec<[u8; 32]>,
}

/// Parse a ballot body for `poll` and run every check that needs no proof verification: it
/// parses, names an existing choice (or is sealed, in a sealed poll), is anchored at the snapshot,
/// burns nothing and weighs enough. The result is NOT verified: its proof and signatures may
/// still be invalid.
///
/// A relay uses this to refuse a ballot whose notes have already voted, or were spent at the
/// snapshot, before paying for the proof check ([`check_ballot`]).
pub fn parse_ballot(poll: &Poll, body: &[u8]) -> Result<(CheckedBallot, ShieldedBundle), BallotError> {
    let (&choice, mut bytes) = body.split_first().ok_or(BallotError::Malformed)?;
    // A sealed poll takes sealed ballots only, and an open poll none: a sealed poll's ballot that
    // named its choice would give away what sealing hides.
    if poll.is_sealed() != (choice == SEALED) {
        return Err(BallotError::Malformed);
    }
    let commitment = if choice == SEALED {
        let (c, rest) = bytes.split_first_chunk::<32>().ok_or(BallotError::Malformed)?;
        bytes = rest;
        Some(*c)
    } else {
        None
    };
    let bundle = ShieldedBundle::from_bytes_at(bytes, true).map_err(|_| BallotError::Malformed)?;
    let weight = check_ballot_shape(poll, choice, &bundle)?;
    let checked = CheckedBallot { choice, commitment, weight, nullifiers: bundle.actions.iter().map(|a| a.nullifier).collect() };
    Ok((checked, bundle))
}

/// The hash a posted ballot's signatures must cover: under the poll's domain, with its choice
/// (open) or its commitment (sealed) as context. Everything needed is in the ballot itself.
fn posted_sighash(poll: &Poll, checked: &CheckedBallot, bundle: &ShieldedBundle) -> [u8; 32] {
    let context = match &checked.commitment {
        Some(c) => sealed_context(c),
        None => choice_context(checked.choice),
    };
    crate::verify::sighash(bundle, &poll.domain(), &context)
}

/// Parse and fully verify a ballot body for `poll`: shape, proof and signatures, open or sealed
/// (a sealed ballot is signed over its commitment, which it carries). What remains for the tally
/// is the state it alone knows: the spent set at the snapshot, earlier ballots, and (for a poll
/// that holds coins) whether the coins moved.
#[cfg(feature = "circuit-core")]
pub fn check_ballot(poll: &Poll, body: &[u8]) -> Result<CheckedBallot, BallotError> {
    let (checked, bundle) = parse_ballot(poll, body)?;
    crate::verify::verify_bundle(&bundle, &posted_sighash(poll, &checked, &bundle)).map_err(|_| BallotError::Invalid)?;
    Ok(checked)
}

/// Verify a sealed ballot body and that a reveal's choice and salt open its commitment. On
/// success the result carries the revealed choice.
#[cfg(feature = "circuit-core")]
pub fn check_sealed_ballot(poll: &Poll, body: &[u8], choice: u8, salt: &[u8; SALT_LEN]) -> Result<CheckedBallot, BallotError> {
    let mut checked = check_ballot(poll, body)?;
    if choice as usize >= poll.choices.len() {
        return Err(BallotError::UnknownChoice);
    }
    if checked.commitment != Some(seal(&poll.id(), choice, salt)) {
        return Err(BallotError::Invalid);
    }
    checked.choice = choice;
    Ok(checked)
}

/// Most ballots a tally keeps early reveals for (reveals mined before the ballot they open).
const MAX_EARLY_REVEALS: usize = 100_000;

/// One ballot the tally holds: everything about it that the count needs.
#[derive(Clone, Debug)]
struct Entry {
    id: [u8; 32],
    /// DAA score of the chain block that accepted the ballot's carrier.
    accepted_daa: u64,
    weight: u64,
    nullifiers: Vec<[u8; 32]>,
    /// `None` while a sealed ballot waits for its reveal.
    choice: Option<u8>,
    /// A sealed ballot's commitment, which a reveal must open.
    commitment: Option<[u8; 32]>,
}

/// Where a ballot stands in the count as it is now. A ballot's standing can change after it was
/// offered: a later ballot can replace it, its coins can move, its reveal can come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    Counted { choice: u8, weight: u64 },
    /// Sealed, not revealed yet; its weight is known, its choice is not.
    Sealed { weight: u64 },
    /// Was valid when offered and is not counted now.
    Out(BallotError),
}

/// The count of a poll as it stands.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Count {
    /// Weight counted for each choice, in the poll's order.
    pub totals: Vec<u64>,
    /// Weight of sealed ballots not revealed yet.
    pub sealed_weight: u64,
    pub counted: u64,
    pub sealed: u64,
    /// Ballots that were valid when offered and no longer count (replaced, moved, never
    /// revealed), plus ballots refused when offered.
    pub out: u64,
}

/// The running count of one poll. Feed it every ballot-box message in the order the chain
/// accepted the carriers, and (for a poll that holds coins) every nullifier the chain spends
/// after the snapshot ([`Tally::note_spent`]); the result depends on nothing else.
#[derive(Clone, Debug)]
pub struct Tally {
    poll: Poll,
    id: [u8; 32],
    entries: Vec<Entry>,
    by_id: HashMap<[u8; 32], usize>,
    /// Reveals seen before their ballot (a reveal's carrier can be mined first).
    early_reveals: HashMap<[u8; 32], Vec<(u8, [u8; SALT_LEN])>>,
    /// Nullifiers the chain spent after the snapshot, while the poll holds coins, with the DAA
    /// score of the first chain block that accepted the spend.
    moved: HashMap<[u8; 32], u64>,
    /// Every nullifier of every ballot held, counted or not.
    held: HashSet<[u8; 32]>,
    /// Ballots refused when offered.
    refused: u64,
}

/// What [`Tally::offer`] did with a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offered {
    /// Not a ballot (or reveal) for this poll.
    Ignored,
    /// A valid ballot; it counts now (until replaced, or until its coins move in a hold).
    Counted { choice: u8, weight: u64 },
    /// A sealed ballot whose shape is valid; it counts once a reveal opens it.
    Sealed { weight: u64 },
    /// A reveal opened a sealed ballot.
    Revealed { choice: u8, weight: u64 },
    /// A message of several reveals opened this many sealed ballots.
    Opened { count: u32 },
    Rejected(BallotError),
}

impl Tally {
    pub fn new(poll: Poll) -> Self {
        let id = poll.id();
        Tally { poll, id, entries: Vec::new(), by_id: HashMap::new(), early_reveals: HashMap::new(), moved: HashMap::new(), held: HashSet::new(), refused: 0 }
    }

    pub fn poll(&self) -> &Poll {
        &self.poll
    }

    pub fn poll_id(&self) -> &[u8; 32] {
        &self.id
    }

    /// Whether the tally needs every nullifier the chain spends after the snapshot
    /// ([`Self::note_spent`]): the poll holds coins.
    pub fn tracks_spends(&self) -> bool {
        self.poll.hold_end().is_some()
    }

    /// Tell the tally that the chain spent `nullifier` in a chain block with DAA score `daa`.
    /// Only spends after the snapshot and within the hold matter; others are ignored.
    pub fn note_spent(&mut self, nullifier: [u8; 32], daa: u64) {
        let Some(end) = self.poll.hold_end() else { return };
        if daa > self.poll.snapshot_daa && daa <= end {
            self.moved.entry(nullifier).or_insert(daa);
        }
    }

    /// The count as it stands, and each ballot's standing in acceptance order.
    ///
    /// Every ballot's standing is decided AS OF ITS OWN ACCEPTANCE, in acceptance order; what
    /// happens later can only take a ballot out, never bring another one in:
    /// 1. A ballot that shares a coin with an earlier ballot that was standing when it was
    ///    accepted is out (first wins), or puts that earlier ballot out (when the poll allows
    ///    voting again). Sealed ballots take part like open ones: they were verified when posted.
    /// 2. A ballot whose coins move inside the hold is out from the move on. Its coins are free
    ///    for ballots accepted AFTER the move only. (Were they free for earlier ballots too, a
    ///    voter could post ballots for two choices on one coin, each with its own dust coin, and
    ///    pick between them after the close by moving one dust coin.)
    /// 3. A sealed ballot that stands counts once revealed; until then its weight is shown apart.
    pub fn standings(&self) -> (Count, Vec<([u8; 32], Standing)>) {
        let n = self.entries.len();
        let hold = self.poll.hold_end();
        // When a ballot's first coin moved inside the hold, if one did.
        let moved_at = |e: &Entry| -> Option<u64> { hold.and_then(|end| e.nullifiers.iter().filter_map(|nf| self.moved.get(nf).copied().filter(|&d| d <= end)).min()) };
        let moves: Vec<Option<u64>> = self.entries.iter().map(moved_at).collect();
        let mut standing: Vec<Standing> = Vec::with_capacity(n);
        // The ballot that holds each coin: the last one that stood on it. It may have moved since;
        // it then still holds the coin against ballots accepted up to its move.
        let mut owner: HashMap<[u8; 32], usize> = HashMap::new();
        for (i, e) in self.entries.iter().enumerate() {
            // A ballot whose coin had already moved when it was accepted never stood.
            if moves[i].is_some_and(|m| m < e.accepted_daa) {
                standing.push(Standing::Out(BallotError::Moved));
                continue;
            }
            // Earlier ballots on these coins that were standing when this one was accepted (a
            // move in the very block that accepted this ballot counts as not yet made).
            let earlier: Vec<usize> = {
                let mut v: Vec<usize> =
                    e.nullifiers.iter().filter_map(|nf| owner.get(nf).copied()).filter(|&k| moves[k].is_none_or(|m| m >= e.accepted_daa)).collect();
                v.sort_unstable();
                v.dedup();
                v
            };
            if !earlier.is_empty() {
                if !self.poll.setup.revote {
                    standing.push(Standing::Out(BallotError::AlreadyVoted));
                    continue;
                }
                for j in earlier {
                    standing[j] = Standing::Out(BallotError::Replaced);
                    for nf in &self.entries[j].nullifiers {
                        if owner.get(nf) == Some(&j) {
                            owner.remove(nf);
                        }
                    }
                }
            }
            for nf in &e.nullifiers {
                owner.insert(*nf, i);
            }
            standing.push(match (moves[i], e.choice) {
                (Some(_), _) => Standing::Out(BallotError::Moved),
                (None, Some(choice)) => Standing::Counted { choice, weight: e.weight },
                // Verified when posted; it holds its coins like any other and counts once revealed.
                (None, None) => Standing::Sealed { weight: e.weight },
            });
        }
        let mut count = Count { totals: vec![0; self.poll.choices.len()], out: self.refused, ..Count::default() };
        for s in &standing {
            match *s {
                Standing::Counted { choice, weight } => {
                    // Weights are bounded by the supply, far below u64::MAX.
                    count.totals[choice as usize] = count.totals[choice as usize].saturating_add(weight);
                    count.counted += 1;
                }
                Standing::Sealed { weight } => {
                    count.sealed_weight = count.sealed_weight.saturating_add(weight);
                    count.sealed += 1;
                }
                Standing::Out(_) => count.out += 1,
            }
        }
        (count, self.entries.iter().map(|e| e.id).zip(standing).collect())
    }

    /// The count as it stands.
    pub fn count(&self) -> Count {
        self.standings().0
    }

    /// Weight counted for each choice, in the poll's order.
    pub fn totals(&self) -> Vec<u64> {
        self.count().totals
    }

    /// Ballots counted, and ballots that do not count (refused when offered, or out since).
    pub fn counts(&self) -> (u64, u64) {
        let c = self.count();
        (c.counted, c.out)
    }

    /// Whether a nullifier belongs to a ballot the tally holds (counted, or sealed and waiting).
    /// A relay asks this before posting another ballot of the same coins; for a poll that takes
    /// a later ballot over an earlier one, the answer is not a reason to refuse.
    pub fn has_voted(&self, nullifier: &[u8; 32]) -> bool {
        self.held.contains(nullifier)
    }

    /// The coins held by ballots that stand now (counted, or sealed and waiting). In a poll where
    /// the first ballot of a coin wins, another ballot with one of them cannot count while that
    /// ballot stands: a relay refuses it before paying. (A ballot whose coins moved no longer
    /// holds them.)
    pub fn taken(&self) -> HashSet<[u8; 32]> {
        let (_, standing) = self.standings();
        self.entries
            .iter()
            .zip(&standing)
            .filter(|(_, (_, s))| matches!(s, Standing::Counted { .. } | Standing::Sealed { .. }))
            .flat_map(|(e, _)| e.nullifiers.iter().copied())
            .collect()
    }

    /// The commitment of a sealed ballot this tally holds: what a reveal for it must open
    /// ([`seal`]). A reveal escrow checks a reveal against it before holding it.
    pub fn commitment_of(&self, ballot: &[u8; 32]) -> Option<[u8; 32]> {
        self.by_id.get(ballot).and_then(|i| self.entries[*i].commitment)
    }

    /// Whether a sealed ballot this tally holds has been opened by a reveal on chain. A reveal
    /// escrow publishes only what is not open yet.
    pub fn is_open(&self, ballot: &[u8; 32]) -> bool {
        self.by_id.get(ballot).is_some_and(|i| self.entries[*i].choice.is_some())
    }

    /// Whether a message is addressed to this poll (by the 8-byte prefix it carries).
    pub fn wants(&self, msg: &BoxMessage) -> bool {
        matches!(msg.kind, BoxKind::Ballot | BoxKind::Reveal) && msg.poll_prefix == self.id[..8]
    }

    /// Count the ballot (or reveal) in `msg`, whose carrier was accepted by a chain block with DAA
    /// score `accepted_daa`. `spent_at_snapshot` answers whether a nullifier was in the chain's
    /// spent set after the snapshot block.
    ///
    /// For a poll that takes ballots anchored after the snapshot use [`Self::offer_with`], which
    /// also checks the anchor against the chain.
    #[cfg(feature = "circuit-core")]
    pub fn offer(&mut self, msg: &BoxMessage, accepted_daa: u64, spent_at_snapshot: impl Fn(&[u8; 32]) -> bool) -> Offered {
        self.offer_with(msg, accepted_daa, spent_at_snapshot, |_| None)
    }

    /// [`Self::offer`] with `anchor_root`, which gives the DAA score and the note-tree root after a
    /// checkpoint chain block, or `None` when the caller's node cannot tell (it keeps no tree for
    /// that block). A block that is not a checkpoint of the selected chain must be answered with a
    /// root that matches nothing. Only a poll with [`Setup::any_anchor`] asks it.
    #[cfg(feature = "circuit-core")]
    pub fn offer_with(
        &mut self,
        msg: &BoxMessage,
        accepted_daa: u64,
        spent_at_snapshot: impl Fn(&[u8; 32]) -> bool,
        anchor_root: impl Fn(&[u8; 32]) -> Option<(u64, [u8; 32])>,
    ) -> Offered {
        if !self.wants(msg) {
            return Offered::Ignored;
        }
        if msg.kind == BoxKind::Reveal {
            return self.offer_reveal(&msg.body, accepted_daa);
        }
        let outcome = self.offer_ballot(&msg.body, accepted_daa, spent_at_snapshot, anchor_root);
        if matches!(outcome, Offered::Rejected(_)) {
            self.refused += 1;
        }
        outcome
    }

    #[cfg(feature = "circuit-core")]
    fn offer_ballot(
        &mut self,
        body: &[u8],
        accepted_daa: u64,
        spent_at_snapshot: impl Fn(&[u8; 32]) -> bool,
        anchor_root: impl Fn(&[u8; 32]) -> Option<(u64, [u8; 32])>,
    ) -> Offered {
        if !self.poll.is_open_at(accepted_daa) {
            return Offered::Rejected(BallotError::OutsideWindow);
        }
        let id = ballot_id(body);
        if self.by_id.contains_key(&id) {
            // The same ballot posted again: the first copy is the one that counts.
            return Offered::Rejected(BallotError::AlreadyVoted);
        }
        let (checked, bundle) = match parse_ballot(&self.poll, body) {
            Ok(p) => p,
            Err(e) => return Offered::Rejected(e),
        };
        if self.poll.setup.any_anchor {
            // The anchor must be the chain's tree at a checkpoint block between the snapshot and
            // the ballot's own acceptance: a root the chain really had, at a time the coins can
            // be checked from (every spend after the snapshot is tracked).
            let block = bundle.anchor_block.expect("shape-checked");
            match anchor_root(&block) {
                Some((daa, root)) if root == bundle.anchor && daa >= self.poll.snapshot_daa && daa <= accepted_daa => {}
                Some(_) => return Offered::Rejected(BallotError::WrongSnapshot),
                None => return Offered::Rejected(BallotError::AnchorUnchecked),
            }
        }
        if crate::verify::verify_bundle(&bundle, &posted_sighash(&self.poll, &checked, &bundle)).is_err() {
            return Offered::Rejected(BallotError::Invalid);
        }
        if checked.nullifiers.iter().any(&spent_at_snapshot) {
            return Offered::Rejected(BallotError::SpentAtSnapshot);
        }
        // Where it can, a first-wins poll refuses a ballot that shares a coin with one it holds at
        // once. A poll that holds coins cannot: a ballot whose coins move frees its other coins.
        if !self.poll.setup.revote && self.poll.hold_end().is_none() && checked.nullifiers.iter().any(|nf| self.held.contains(nf)) {
            // Without a hold no ballot ever leaves the count, so every coin the tally holds is
            // taken for good.
            return Offered::Rejected(BallotError::AlreadyVoted);
        }
        let sealed = checked.choice == SEALED;
        let entry = Entry {
            id,
            accepted_daa,
            weight: checked.weight,
            nullifiers: checked.nullifiers,
            choice: (!sealed).then_some(checked.choice),
            commitment: checked.commitment,
        };
        self.held.extend(entry.nullifiers.iter().copied());
        self.by_id.insert(id, self.entries.len());
        self.entries.push(entry);
        if sealed {
            // A reveal that came before its ballot.
            for (choice, salt) in self.early_reveals.remove(&id).unwrap_or_default() {
                if let Offered::Revealed { choice, weight } = self.open(id, choice, &salt) {
                    return Offered::Revealed { choice, weight };
                }
            }
            return Offered::Sealed { weight: checked.weight };
        }
        Offered::Counted { choice: checked.choice, weight: checked.weight }
    }

    #[cfg(feature = "circuit-core")]
    fn offer_reveal(&mut self, body: &[u8], accepted_daa: u64) -> Offered {
        let Some(until) = self.poll.setup.reveal_until else { return Offered::Rejected(BallotError::NotSealed) };
        if body.is_empty() || !body.len().is_multiple_of(Reveal::LEN) {
            return Offered::Rejected(BallotError::Malformed);
        }
        if accepted_daa < self.poll.open_daa || accepted_daa > until {
            return Offered::Rejected(BallotError::OutsideWindow);
        }
        let reveals: Vec<Reveal> = body.chunks_exact(Reveal::LEN).filter_map(Reveal::from_bytes).collect();
        let single = reveals.len() == 1;
        let mut opened = 0u32;
        let mut last = Offered::Ignored;
        for reveal in reveals {
            last = if self.by_id.contains_key(&reveal.ballot) {
                self.open(reveal.ballot, reveal.choice, &reveal.salt)
            } else {
                // A reveal that came before its ballot waits for it: a few per ballot at most, and
                // a bounded number in all (each costs its poster a share of a carrier fee).
                if self.early_reveals.len() < MAX_EARLY_REVEALS || self.early_reveals.contains_key(&reveal.ballot) {
                    let pending = self.early_reveals.entry(reveal.ballot).or_default();
                    if pending.len() < 8 {
                        pending.push((reveal.choice, reveal.salt));
                    }
                }
                Offered::Rejected(BallotError::UnknownBallot)
            };
            if matches!(last, Offered::Revealed { .. }) {
                opened += 1;
            }
        }
        if single { last } else { Offered::Opened { count: opened } }
    }

    /// Open the sealed ballot `id` with a choice and salt, if they open its commitment.
    #[cfg(feature = "circuit-core")]
    fn open(&mut self, id: [u8; 32], choice: u8, salt: &[u8; SALT_LEN]) -> Offered {
        let i = self.by_id[&id];
        let e = &mut self.entries[i];
        if e.choice.is_some() {
            // Already open; a second reveal changes nothing.
            return Offered::Ignored;
        }
        if choice as usize >= self.poll.choices.len() || e.commitment != Some(seal(&self.id, choice, salt)) {
            return Offered::Rejected(BallotError::Invalid);
        }
        e.choice = Some(choice);
        Offered::Revealed { choice, weight: e.weight }
    }

    /// [`Self::standings`] for a reader past the end of the reveals: sealed ballots that were
    /// never opened are out.
    pub fn final_standings(&self) -> (Count, Vec<([u8; 32], Standing)>) {
        let (mut count, mut s) = self.standings();
        for (_, st) in s.iter_mut() {
            if let Standing::Sealed { weight } = *st {
                *st = Standing::Out(BallotError::NotRevealed);
                count.sealed -= 1;
                count.sealed_weight -= weight;
                count.out += 1;
            }
        }
        (count, s)
    }
}

// ------------------------------------------------------------------------------------------
// Building a ballot
// ------------------------------------------------------------------------------------------

#[cfg(feature = "circuit-core")]
pub use build::{VoteBuildError, build_ballot, build_ballot_with, finalize_ballot, finalize_ballot_with, prepare_ballot, prepare_ballot_with};

#[cfg(feature = "circuit-core")]
mod build {
    use super::*;
    use crate::wallet::build::{BuildError, PreparedPayment, ShieldedKeys, finalize_payment, prepare_payment_anchored, sign_spend_auth};
    use orchard::keys::{SpendAuthorizingKey, SpendingKey};
    use orchard::note::{ExtractedNoteCommitment, Note};
    use orchard::tree::MerklePath;

    /// Why a ballot could not be built.
    #[derive(Debug)]
    pub enum VoteBuildError {
        /// No notes, or more than [`MAX_BALLOT_NOTES`].
        NoteCount(usize),
        UnknownChoice,
        /// A witness does not lead to the poll's snapshot root: the note is not in the snapshot
        /// tree, or the witness was taken at another tree size.
        NotInSnapshot,
        /// The notes weigh less than the poll's minimum.
        TooLight { weight: u64, min: u64 },
        BadSeed,
        /// A sealed poll needs a salt, an open poll takes none; a poll that takes ballots
        /// anchored after the snapshot needs the anchor block and root.
        Setup(BallotError),
        Build(BuildError),
    }

    impl core::fmt::Display for VoteBuildError {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            match self {
                Self::NoteCount(n) => write!(f, "a ballot votes with 1 to {MAX_BALLOT_NOTES} notes, not {n}"),
                Self::UnknownChoice => f.write_str("the poll has no such choice"),
                Self::NotInSnapshot => f.write_str("a note's witness does not lead to the poll's snapshot root"),
                Self::TooLight { weight, min } => write!(f, "the notes weigh {weight} sompi, below the poll's minimum of {min}"),
                Self::BadSeed => f.write_str("the seed is not a valid spending key"),
                Self::Setup(e) => write!(f, "{e}"),
                Self::Build(e) => write!(f, "building the ballot failed: {e:?}"),
            }
        }
    }

    impl std::error::Error for VoteBuildError {}

    /// PROVER role (viewing key only): build and prove an open ballot for `choice` from notes
    /// witnessed at the snapshot tree. See [`prepare_ballot_with`].
    pub fn prepare_ballot(fvk: &FullViewingKey, inputs: Vec<(Note, MerklePath)>, poll: &Poll, choice: u8) -> Result<PreparedPayment, VoteBuildError> {
        prepare_ballot_with(fvk, inputs, poll, choice, None, None)
    }

    /// PROVER role (viewing key only): build and prove a ballot for `choice`. The holder of the
    /// spend key signs the result's `spend_auth_requests` over [`ballot_sighash_with`] (same
    /// choice and salt) and [`finalize_ballot`] completes it.
    ///
    /// `salt` is the sealing secret of a sealed poll ([`sealed_context`]); `None` for an open one.
    /// `anchor` is the `(block, root)` of the checkpoint block the witnesses were taken at, for a
    /// poll that takes ballots anchored after the snapshot; `None` anchors at the snapshot.
    ///
    /// The bundle pays zero to the voter's own address and declares the notes' whole value as its
    /// fee, so the public value balance is the weight. Nothing is spent: the bundle is never a
    /// valid transaction.
    pub fn prepare_ballot_with(
        fvk: &FullViewingKey,
        inputs: Vec<(Note, MerklePath)>,
        poll: &Poll,
        choice: u8,
        salt: Option<&[u8; SALT_LEN]>,
        anchor: Option<([u8; 32], [u8; 32])>,
    ) -> Result<PreparedPayment, VoteBuildError> {
        if inputs.is_empty() || inputs.len() > MAX_BALLOT_NOTES {
            return Err(VoteBuildError::NoteCount(inputs.len()));
        }
        if choice as usize >= poll.choices.len() {
            return Err(VoteBuildError::UnknownChoice);
        }
        let context = ballot_context(poll, choice, salt).map_err(VoteBuildError::Setup)?;
        let (block, root) = match (poll.setup.any_anchor, anchor) {
            (false, None) => (poll.snapshot_block, poll.snapshot_root),
            (true, Some(a)) => a,
            _ => return Err(VoteBuildError::Setup(BallotError::WrongSnapshot)),
        };
        if inputs.iter().any(|(n, p)| p.root(ExtractedNoteCommitment::from(n.commitment())).to_bytes() != root) {
            return Err(VoteBuildError::NotInSnapshot);
        }
        let weight: u64 = inputs.iter().map(|(n, _)| n.value().inner()).sum();
        if weight == 0 || weight < poll.min_weight {
            return Err(VoteBuildError::TooLight { weight, min: poll.min_weight });
        }
        let own = fvk.address_at(0u32, Scope::External).to_raw_address_bytes();
        let prepared = prepare_payment_anchored(fvk, inputs, own, 0, weight, &poll.domain(), &context, false, [0u8; MEMO_LEN], Some(block))
            .map_err(VoteBuildError::Build)?;
        debug_assert_eq!(Ok(prepared.sighash), ballot_sighash_with(poll, choice, salt, &prepared.effects));
        Ok(prepared)
    }

    /// Apply the voter's signatures and give the body of an open ballot to post
    /// ([`BoxMessage::ballot`]).
    pub fn finalize_ballot(prepared: PreparedPayment, choice: u8, signatures: Vec<(usize, [u8; 64])>) -> Result<Vec<u8>, VoteBuildError> {
        let bundle = finalize_payment(prepared, signatures).map_err(VoteBuildError::Build)?;
        Ok(ballot_body(choice, &bundle))
    }

    /// [`finalize_ballot`] for any poll: a sealed ballot's body carries its commitment
    /// ([`seal`]) made from the same choice and salt the ballot was prepared and signed with.
    pub fn finalize_ballot_with(
        prepared: PreparedPayment,
        poll: &Poll,
        choice: u8,
        salt: Option<&[u8; SALT_LEN]>,
        signatures: Vec<(usize, [u8; 64])>,
    ) -> Result<Vec<u8>, VoteBuildError> {
        let bundle = finalize_payment(prepared, signatures).map_err(VoteBuildError::Build)?;
        match (poll.is_sealed(), salt) {
            (true, Some(salt)) => Ok(sealed_ballot_body(&seal(&poll.id(), choice, salt), &bundle)),
            (false, None) => Ok(ballot_body(choice, &bundle)),
            (true, None) => Err(VoteBuildError::Setup(BallotError::NeedsSalt)),
            (false, Some(_)) => Err(VoteBuildError::Setup(BallotError::NotSealed)),
        }
    }

    /// Build a whole open ballot body with the seed at hand (a command-line wallet, a wallet
    /// engine that holds its own seed).
    pub fn build_ballot(seed: [u8; 32], inputs: Vec<(Note, MerklePath)>, poll: &Poll, choice: u8) -> Result<Vec<u8>, VoteBuildError> {
        build_ballot_with(seed, inputs, poll, choice, None, None)
    }

    /// [`build_ballot`] for any setup; see [`prepare_ballot_with`]. A sealed ballot's body does
    /// not name its choice: keep `choice` and `salt` to reveal it ([`Reveal`]).
    pub fn build_ballot_with(
        seed: [u8; 32],
        inputs: Vec<(Note, MerklePath)>,
        poll: &Poll,
        choice: u8,
        salt: Option<&[u8; SALT_LEN]>,
        anchor: Option<([u8; 32], [u8; 32])>,
    ) -> Result<Vec<u8>, VoteBuildError> {
        ShieldedKeys::from_seed(seed).ok_or(VoteBuildError::BadSeed)?;
        let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes(seed)).ok_or(VoteBuildError::BadSeed)?;
        let fvk = FullViewingKey::from(&sk);
        let prepared = prepare_ballot_with(&fvk, inputs, poll, choice, salt, anchor)?;
        let sighash = ballot_sighash_with(poll, choice, salt, &prepared.effects).map_err(VoteBuildError::Setup)?;
        let ask = SpendAuthorizingKey::from(&sk);
        let signatures = prepared
            .spend_auth_requests
            .iter()
            .map(|(i, alpha)| sign_spend_auth(&ask, *alpha, sighash).map(|s| (*i, s)).ok_or(VoteBuildError::BadSeed))
            .collect::<Result<Vec<_>, _>>()?;
        finalize_ballot_with(prepared, poll, choice, salt, signatures)
    }
}

#[cfg(test)]
mod chunk_label_tests {
    use super::*;

    #[test]
    fn a_chunk_is_named_with_its_poll_and_a_typed_memo_is_not() {
        let msg = BoxMessage { kind: BoxKind::Ballot, poll_prefix: [7u8; 8], body: vec![1u8; 700] };
        let chunks = msg.chunks().unwrap();
        assert!(chunks.len() > 1);
        for c in &chunks {
            let (k, p) = chunk_label(c).expect("a chunk");
            assert_eq!(k.name(), "ballot");
            assert_eq!(p, [7u8; 8]);
            // Trailing zeros stripped, as history may hold them.
            let end = c.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1).max(CHUNK_HEADER_LEN);
            assert_eq!(chunk_label(&c[..end]).map(|x| x.0), Some(BoxKind::Ballot));
        }
        assert_eq!(chunk_label(b"ZKV1 thanks for the coffee, see you at the vote"), None);
        assert_eq!(chunk_label(b"hello"), None);
        let mut bad = chunks[0];
        bad[13] = 0;
        assert_eq!(chunk_label(&bad), None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_proposal_text_is_carried_only_for_the_poll_whose_hash_it_has() {
        let text = b"Proposal: raise the widget count from 3 to 5.".to_vec();
        let p = Poll { text_hash: text_hash(&text), ..poll() };
        let msg = BoxMessage::text(&p, &text).expect("the poll's own text");
        assert_eq!((msg.kind, msg.poll_prefix, &msg.body), (BoxKind::Text, p.id()[..8].try_into().unwrap(), &text));
        // It travels like any message, and no count takes it for a ballot.
        let back = BoxMessage::assemble(msg.chunks().unwrap().iter().map(|c| (chunk_diversifier(c), c.as_slice()))).unwrap().unwrap();
        assert_eq!(back, msg);
        assert!(!Tally::new(p.clone()).wants(&back));
        // Another text, an empty one, one too long for a carrier: no message.
        assert!(BoxMessage::text(&p, b"something else").is_none());
        assert!(BoxMessage::text(&Poll { text_hash: text_hash(b""), ..poll() }, b"").is_none());
        let long = vec![7u8; MAX_TEXT_LEN + 1];
        assert!(BoxMessage::text(&Poll { text_hash: text_hash(&long), ..poll() }, &long).is_none());
        let full = vec![7u8; MAX_TEXT_LEN];
        assert_eq!(BoxMessage::text(&Poll { text_hash: text_hash(&full), ..poll() }, &full).unwrap().chunks().unwrap().len(), MAX_CHUNKS);
    }

    fn poll() -> Poll {
        Poll {
            network: [0x55; 32],
            snapshot_block: [0xAB; 32],
            snapshot_daa: 1_000,
            snapshot_leaves: 500,
            snapshot_root: [7; 32],
            snapshot_nullifiers: 20,
            snapshot_spent_hash: [8; 32],
            open_daa: 1_600,
            close_daa: 90_000,
            min_weight: 1,
            text_hash: [9; 32],
            title: "Raise the block size".into(),
            choices: vec!["yes".into(), "no".into(), "abstain".into()],
            setup: Setup::default(),
        }
    }

    #[test]
    fn poll_encoding_round_trips_and_is_canonical() {
        let p = poll();
        let bytes = p.to_bytes();
        assert_eq!(Poll::from_bytes(&bytes), Ok(p.clone()));
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(Poll::from_bytes(&longer), Err(PollError::TrailingBytes));
        assert_eq!(Poll::from_bytes(&bytes[..bytes.len() - 1]), Err(PollError::Truncated));
        // Version 2 is the encoding of a poll with a setup; 3 is unknown.
        let mut v3 = bytes.clone();
        v3[0] = 3;
        assert_eq!(Poll::from_bytes(&v3), Err(PollError::UnknownVersion(3)));
        // Any change to the definition is another poll with another signing domain.
        let mut q = p.clone();
        q.choices[1] = "nope".into();
        assert_ne!(p.id(), q.id());
        assert_ne!(p.domain(), q.domain());
        assert_ne!(p.domain(), p.network, "a ballot domain is never the chain's domain");
    }

    #[test]
    fn poll_rules() {
        let ok = poll();
        let bad = |f: &dyn Fn(&mut Poll)| {
            let mut p = ok.clone();
            f(&mut p);
            p.validate()
        };
        assert_eq!(bad(&|p| p.choices.truncate(1)), Err(PollError::BadChoices));
        assert_eq!(bad(&|p| p.choices[2] = "yes".into()), Err(PollError::BadChoices));
        assert_eq!(bad(&|p| p.choices[0] = String::new()), Err(PollError::BadChoices));
        assert_eq!(bad(&|p| p.title = String::new()), Err(PollError::BadTitle));
        assert_eq!(bad(&|p| p.open_daa = p.snapshot_daa), Err(PollError::BadWindow));
        assert_eq!(bad(&|p| p.close_daa = p.open_daa - 1), Err(PollError::BadWindow));
        assert_eq!(bad(&|p| p.snapshot_leaves = 0), Err(PollError::BadSnapshot));
        assert!(ok.is_open_at(1_600) && ok.is_open_at(90_000) && !ok.is_open_at(1_599) && !ok.is_open_at(90_001));
        // The checkpoint rule is advice to the tools, not a validity rule.
        assert!(is_checkpoint_snapshot(ok.snapshot_daa) && !is_checkpoint_snapshot(1_001));
        assert_eq!(bad(&|p| p.snapshot_daa = 1_001), Ok(()));
    }

    #[test]
    fn setups_encode_canonically_and_the_default_keeps_its_id() {
        let p = poll();
        let v1 = p.to_bytes();
        assert_eq!(v1[0], POLL_VERSION, "a poll with the default setup encodes as before setups existed");
        let valid = [
            Setup { revote: true, hold: Hold::UntilDaa(5_000), reveal_until: Some(95_000), ..Setup::default() },
            Setup { hold: Hold::UntilClose, ..Setup::default() },
            Setup { roll: Some([3; 32]), reveal_until: Some(90_001), ..Setup::default() },
            Setup { revote: true, hold: Hold::WhileUnspent, any_anchor: true, ..Setup::default() },
            Setup { quorum: 7, ..Setup::default() },
            Setup { roll: Some([3; 32]), quorum: u64::MAX, ..Setup::default() },
        ];
        let mut ids = HashSet::from([p.id()]);
        for s in valid {
            let mut q = p.clone();
            q.setup = s;
            if s.hold == Hold::WhileUnspent {
                q.close_daa = NEVER;
            }
            q.validate().unwrap_or_else(|e| panic!("{s:?}: {e}"));
            let bytes = q.to_bytes();
            assert_eq!(bytes[0], POLL_VERSION_SETUP);
            assert_eq!(Poll::from_bytes(&bytes), Ok(q.clone()));
            assert_eq!(Poll::from_bytes(&bytes[..bytes.len() - 1]), Err(PollError::Truncated));
            assert!(ids.insert(q.id()), "every setup is another poll");
        }
        // The default setup has one encoding: version 1. A version-2 copy of it is refused.
        let mut v2 = v1.clone();
        v2[0] = POLL_VERSION_SETUP;
        v2.extend_from_slice(&[0, 0]);
        assert!(matches!(Poll::from_bytes(&v2), Err(PollError::BadSetup(_))));
        let mut unknown = v1.clone();
        unknown[0] = POLL_VERSION_SETUP;
        unknown.extend_from_slice(&[0x20, 0]);
        assert!(matches!(Poll::from_bytes(&unknown), Err(PollError::BadSetup(_))));
        // A quorum of nothing has one encoding (no quorum), and a quorum is met at its own weight.
        let mut zero = v1.clone();
        zero[0] = POLL_VERSION_SETUP;
        zero.extend_from_slice(&[0x10, 0]);
        zero.extend_from_slice(&0u64.to_le_bytes());
        assert!(matches!(Poll::from_bytes(&zero), Err(PollError::BadSetup(_))));
        assert_eq!(Setup::default().quorum_met(0), None);
        let q = Setup { quorum: 7, ..Setup::default() };
        assert_eq!((q.quorum_met(6), q.quorum_met(7)), (Some(false), Some(true)));

        let bad = |f: &dyn Fn(&mut Poll)| {
            let mut q = p.clone();
            f(&mut q);
            q.validate()
        };
        let never = |q: &mut Poll| q.close_daa = NEVER;
        assert!(matches!(bad(&|q| { never(q); q.setup.reveal_until = Some(NEVER) }), Err(PollError::BadSetup(_))), "a sealed poll must close");
        assert!(matches!(bad(&|q| q.setup.reveal_until = Some(q.close_daa)), Err(PollError::BadSetup(_))), "reveals run past the close");
        assert!(matches!(bad(&|q| { never(q); q.setup.hold = Hold::UntilClose }), Err(PollError::BadSetup(_))));
        assert!(matches!(bad(&|q| q.setup.any_anchor = true), Err(PollError::BadSetup(_))), "a later anchor needs the hold while unspent");
        assert!(matches!(bad(&|q| q.setup.hold = Hold::UntilDaa(q.snapshot_daa)), Err(PollError::BadSetup(_))));
        assert!(matches!(bad(&|q| { q.setup.roll = Some([1; 32]); q.setup.hold = Hold::UntilClose }), Err(PollError::BadSetup(_))));
        assert_eq!(bad(&|q| never(q)), Ok(()), "a poll may simply never close");
        assert_eq!(bad(&|q| q.setup.hold = Hold::WhileUnspent), Ok(()), "and may hold coins while unspent with a close");
    }

    #[test]
    fn when_a_poll_settles() {
        let p = poll();
        assert_eq!(p.settles_at(), Some(p.close_daa));
        let mut q = p.clone();
        q.setup.hold = Hold::UntilDaa(200_000);
        assert_eq!(q.settles_at(), Some(200_000));
        q.setup.reveal_until = Some(300_000);
        assert_eq!(q.settles_at(), Some(300_000));
        q.setup.hold = Hold::WhileUnspent;
        assert_eq!(q.settles_at(), None, "coins held while unspent: the count can always change");
        let mut r = p.clone();
        r.close_daa = NEVER;
        assert_eq!(r.settles_at(), None);
        assert!(r.never_closes() && r.is_open_at(u64::MAX - 1));
        assert_eq!(p.hold_end(), None);
    }

    #[test]
    fn an_intent_fixes_everything_but_the_snapshot() {
        let p = poll();
        let mut later = p.clone();
        later.snapshot_block = [1; 32];
        later.snapshot_daa = 7_000;
        later.snapshot_root = [2; 32];
        later.snapshot_leaves = 900;
        later.snapshot_nullifiers = 30;
        later.snapshot_spent_hash = [3; 32];
        assert_eq!(p.intent_hash(), later.intent_hash());
        let mut other = p.clone();
        other.choices[0] = "si".into();
        assert_ne!(p.intent_hash(), other.intent_hash());
        let i = Intent { hash: p.intent_hash(), target_daa: 6_500 };
        assert_eq!(Intent::from_bytes(&i.to_bytes()), Some(i));
        assert_eq!(i.message().kind, BoxKind::Intent);
        // The first checkpoint at or after the target, and no other.
        assert!(i.names_snapshot(7_000, Some(6_000)));
        assert!(i.names_snapshot(7_000, None));
        assert!(!i.names_snapshot(8_000, Some(7_000)), "an earlier checkpoint at or after the target exists");
        assert!(!i.names_snapshot(6_000, None), "before the target");
        assert!(!i.names_snapshot(7_001, Some(6_000)), "not a checkpoint");
        let r = Reveal { ballot: [4; 32], choice: 2, salt: [5; 32] };
        assert_eq!(Reveal::from_bytes(&r.to_bytes()), Some(r));
        assert_eq!(r.to_bytes().len(), Reveal::LEN);
        assert!(r.to_bytes().len() <= CHUNK_PAYLOAD_LEN, "a reveal is one chunk");
    }

    /// The ballot box key is a consensus-like constant of the voting protocol: every wallet and
    /// every tallier must derive the same one.
    #[test]
    fn ballot_box_key_is_pinned() {
        let fvk = ballot_box_fvk().to_bytes();
        let hex: String = fvk.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, BALLOT_BOX_FVK_HEX);
    }
    const BALLOT_BOX_FVK_HEX: &str =
        "7cabcd10bd78f51695a209e4a9468808eba101edb085b80fb6128ace75229c3ad26a3cfaeb3afec1e53c876388193090abad8ed054b64a252649a636667c4d09f674c8f21491159279a9387679d94e6bc23ac3d484ba0b9de82f8b40de74d905";

    #[test]
    fn chunks_round_trip_in_any_order_with_trimmed_memos() {
        let id = poll().id();
        // A body whose last chunk ends in zero bytes, which a scanner strips from the memo.
        let mut body = vec![0xA5u8; CHUNK_PAYLOAD_LEN * 2 + 40];
        let n = body.len();
        body[n - 9..].fill(0);
        let msg = BoxMessage::ballot(&id, body);
        let chunks = msg.chunks().unwrap();
        assert_eq!(chunks.len(), 3);
        let trimmed: Vec<([u8; 11], Vec<u8>)> = chunks.iter().rev().map(|c| (chunk_diversifier(c), crate::wallet::trim_memo(c))).collect();
        assert!(trimmed[0].1.len() < MEMO_LEN);
        let back = BoxMessage::assemble(trimmed.iter().map(|(d, m)| (*d, m.as_slice()))).unwrap().unwrap();
        assert_eq!(back, msg);

        // A missing chunk, a duplicated chunk, a chunk at the wrong address, another message mixed in.
        let all: Vec<([u8; 11], &[u8])> = chunks.iter().map(|c| (chunk_diversifier(c), c.as_slice())).collect();
        assert_eq!(BoxMessage::assemble(all[..2].iter().copied()), Some(Err(CarrierError::Incomplete)));
        let mut dup = all.clone();
        dup.push(all[0]);
        assert_eq!(BoxMessage::assemble(dup), Some(Err(CarrierError::Incomplete)));
        let mut wrong = all.clone();
        wrong[1].0 = [0; 11];
        assert_eq!(BoxMessage::assemble(wrong), Some(Err(CarrierError::AddressMismatch)));
        let other = BoxMessage::announce(&poll()).chunks().unwrap();
        let mut mixed = all.clone();
        mixed.push((chunk_diversifier(&other[0]), other[0].as_slice()));
        assert_eq!(BoxMessage::assemble(mixed), Some(Err(CarrierError::Incomplete)));

        // Ordinary memos are not chunks.
        assert_eq!(BoxMessage::assemble([([0u8; 11], b"thanks for lunch".as_slice())]), None);
        assert_eq!(BoxMessage::assemble(std::iter::empty()), None);
    }

    #[test]
    fn a_body_has_one_encoding() {
        let id = poll().id();
        let msg = BoxMessage::ballot(&id, vec![1u8; CHUNK_PAYLOAD_LEN + 5]);
        let chunks = msg.chunks().unwrap();
        let reads = |cs: &[[u8; MEMO_LEN]]| BoxMessage::assemble(cs.iter().map(|c| (chunk_diversifier(c), c.as_slice())));
        // A short first chunk.
        let mut short = chunks.clone();
        short[0][14..16].copy_from_slice(&10u16.to_le_bytes());
        assert_eq!(reads(&short), Some(Err(CarrierError::BadChunk)));
        // Bytes after the declared payload.
        let mut tail = chunks.clone();
        tail[1][MEMO_LEN - 1] = 1;
        assert_eq!(reads(&tail), Some(Err(CarrierError::BadChunk)));
        // Limits.
        assert_eq!(BoxMessage::ballot(&id, Vec::new()).chunks(), Err(CarrierError::BadLength));
        assert_eq!(BoxMessage::ballot(&id, vec![1; MAX_BODY_LEN + 1]).chunks(), Err(CarrierError::BadLength));
        assert_eq!(BoxMessage::ballot(&id, vec![1; MAX_BODY_LEN]).chunks().unwrap().len(), MAX_CHUNKS);
        // A four-note ballot fits; the announcement of the largest poll fits in one carrier too.
        assert!(1 + crate::bundle::expected_wire_len(MAX_BALLOT_NOTES) + 32 <= MAX_BODY_LEN);
        assert!(1 + crate::bundle::expected_wire_len(MAX_BALLOT_NOTES + 1) + 32 > MAX_BODY_LEN);
    }

    #[test]
    fn shape_checks() {
        let p = poll();
        let mut b = ShieldedBundle::sample_for_test(2);
        b.anchor = p.snapshot_root;
        b.set_anchor_block(p.snapshot_block);
        b.value_balance = 5;
        assert_eq!(check_ballot_shape(&p, 0, &b), Ok(5));
        assert_eq!(check_ballot_shape(&p, 3, &b), Err(BallotError::UnknownChoice));
        let mut other = b.clone();
        other.anchor = [1; 32];
        assert_eq!(check_ballot_shape(&p, 0, &other), Err(BallotError::WrongSnapshot));
        let mut other = b.clone();
        other.set_anchor_block([1; 32]);
        assert_eq!(check_ballot_shape(&p, 0, &other), Err(BallotError::WrongSnapshot));
        for v in [0i64, -5] {
            let mut other = b.clone();
            other.value_balance = v;
            assert_eq!(check_ballot_shape(&p, 0, &other), Err(BallotError::TooLight));
        }
        let mut heavy = p.clone();
        heavy.min_weight = 6;
        assert_eq!(check_ballot_shape(&heavy, 0, &b), Err(BallotError::TooLight));
        // The hash differs per choice and is never the hash a payment would be signed under.
        let h0 = ballot_sighash(&p, 0, &b).unwrap();
        assert_ne!(h0, ballot_sighash(&p, 1, &b).unwrap());
        assert_ne!(h0, crate::verify::sighash(&b, &p.network, &choice_context(0)));
    }
}
