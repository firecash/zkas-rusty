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

use crate::bundle::ShieldedBundle;
use crate::wallet::scan::scan_bundle_prepared;
use blake2b_simd::Params;
use orchard::keys::{Diversifier, FullViewingKey, PreparedIncomingViewingKey, Scope};
use std::collections::HashSet;
use std::sync::OnceLock;

/// Version byte of the [`Poll`] encoding.
pub const POLL_VERSION: u8 = 1;

const POLL_ID_PERSONAL: &[u8; 16] = b"zkas_vote_v1_pid";
const POLL_DOMAIN_PERSONAL: &[u8; 16] = b"zkas_vote_v1_dom";
const BOX_PERSONAL: &[u8; 16] = b"zkas_vote_box_v1";
const CHUNK_PERSONAL: &[u8; 16] = b"zkas_vote_chnk_1";
const CONTEXT_PREFIX: &[u8] = b"zkas-vote-v1/choice/";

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
    /// `open_daa..=close_daa`.
    pub open_daa: u64,
    pub close_daa: u64,
    /// Smallest weight (sompi) a ballot must carry to be counted.
    pub min_weight: u64,
    /// Hash of the full proposal text, which is published elsewhere.
    pub text_hash: [u8; 32],
    pub title: String,
    /// The options, in order. A ballot names one by index.
    pub choices: Vec<String>,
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
        Ok(())
    }

    /// The canonical encoding. The poll's id is a hash of exactly these bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(252 + self.title.len() + self.choices.iter().map(|c| 1 + c.len()).sum::<usize>());
        v.push(POLL_VERSION);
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
        v
    }

    /// Decode and validate. Accepts only the canonical encoding, so `to_bytes` of the result is
    /// the input and the id is unambiguous.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PollError> {
        let mut r = Reader(bytes);
        let version = r.u8()?;
        if version != POLL_VERSION {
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
        };
        poll.validate()?;
        Ok(poll)
    }

    /// The poll's identity: a hash of its canonical encoding.
    pub fn id(&self) -> [u8; 32] {
        hash32(POLL_ID_PERSONAL, &[&self.to_bytes()])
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

/// The hash a poll carries of its full proposal text.
pub fn text_hash(text: &[u8]) -> [u8; 32] {
    hash32(b"zkas_vote_v1_txt", &[text])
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

/// The context a ballot for choice number `choice` is signed with.
pub fn choice_context(choice: u8) -> Vec<u8> {
    let mut v = CONTEXT_PREFIX.to_vec();
    v.push(choice);
    v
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
}

impl BoxKind {
    fn magic(self) -> &'static [u8; 4] {
        match self {
            BoxKind::Ballot => b"ZKV1",
            BoxKind::Poll => b"ZKP1",
        }
    }
    fn from_magic(m: &[u8]) -> Option<Self> {
        [BoxKind::Ballot, BoxKind::Poll].into_iter().find(|k| k.magic() == m)
    }
}

/// A message read from, or to be sent to, the ballot box.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoxMessage {
    pub kind: BoxKind,
    /// First 8 bytes of the poll id the message is for.
    pub poll_prefix: [u8; 8],
    pub body: Vec<u8>,
}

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

    /// The message that carries a ballot body ([`ballot_body`]) for the poll with this id.
    pub fn ballot(poll_id: &[u8; 32], body: Vec<u8>) -> Self {
        BoxMessage { kind: BoxKind::Ballot, poll_prefix: poll_id[..8].try_into().expect("8 bytes"), body }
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

/// The bytes posted for a ballot: the choice index, then the bundle.
pub fn ballot_body(choice: u8, bundle: &ShieldedBundle) -> Vec<u8> {
    let mut v = vec![choice];
    v.extend_from_slice(&bundle.to_bytes());
    v
}

/// Why a ballot is not counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BallotError {
    Malformed,
    UnknownChoice,
    /// Not anchored at the poll's snapshot block and root.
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
        })
    }
}

impl std::error::Error for BallotError {}

/// The checks on a ballot's public fields that need no proof verification: the choice exists, the
/// bundle is anchored at the snapshot, and the weight is enough. Returns the weight.
///
/// A signing device runs this on the unsigned bundle before it signs ([`ballot_sighash`]); the
/// tally runs it before the expensive proof check.
pub fn check_ballot_shape(poll: &Poll, choice: u8, bundle: &ShieldedBundle) -> Result<u64, BallotError> {
    if choice as usize >= poll.choices.len() {
        return Err(BallotError::UnknownChoice);
    }
    if bundle.anchor != poll.snapshot_root || bundle.anchor_block != Some(poll.snapshot_block) {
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
/// choice as context. Computed from the poll definition, never taken from the prover, so a device
/// that signs it cannot be made to authorize a payment: no chain accepts this domain.
pub fn ballot_sighash(poll: &Poll, choice: u8, bundle: &ShieldedBundle) -> Result<[u8; 32], BallotError> {
    check_ballot_shape(poll, choice, bundle)?;
    Ok(crate::verify::sighash(bundle, &poll.domain(), &choice_context(choice)))
}

/// Check spend-authorization signatures for a ballot before they are applied: each names an action
/// of `bundle` and must verify under that action's randomized key `rk` for the ballot's hash.
///
/// No proof is involved, so this is cheap. A prover that holds an unsigned ballot runs it before
/// finalizing, so a wrong or malformed signature is refused without using up the proof it built.
pub fn check_ballot_signatures(poll: &Poll, choice: u8, bundle: &ShieldedBundle, sigs: &[(usize, [u8; 64])]) -> Result<(), BallotError> {
    use orchard::primitives::redpallas::{Signature, SpendAuth, VerificationKey};
    let sighash = ballot_sighash(poll, choice, bundle)?;
    for (index, sig) in sigs {
        let action = bundle.actions.get(*index).ok_or(BallotError::Invalid)?;
        let rk = VerificationKey::<SpendAuth>::try_from(action.rk).map_err(|_| BallotError::Invalid)?;
        rk.verify(&sighash, &Signature::<SpendAuth>::from(*sig)).map_err(|_| BallotError::Invalid)?;
    }
    Ok(())
}

/// A ballot that passed every check that depends on the ballot alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedBallot {
    pub choice: u8,
    pub weight: u64,
    /// Every nullifier in the bundle. Padding actions contribute random ones, which match nothing.
    pub nullifiers: Vec<[u8; 32]>,
}

/// Parse a ballot body for `poll` and run every check that needs no proof verification: it
/// parses, names an existing choice, is anchored at the snapshot, burns nothing and weighs
/// enough. The result is NOT verified: its proof and signatures may still be invalid.
///
/// A relay uses this to refuse a ballot whose notes have already voted, or were spent at the
/// snapshot, before paying for the proof check ([`check_ballot`]).
pub fn parse_ballot(poll: &Poll, body: &[u8]) -> Result<(CheckedBallot, ShieldedBundle), BallotError> {
    let (&choice, bytes) = body.split_first().ok_or(BallotError::Malformed)?;
    let bundle = ShieldedBundle::from_bytes_at(bytes, true).map_err(|_| BallotError::Malformed)?;
    let weight = check_ballot_shape(poll, choice, &bundle)?;
    let checked = CheckedBallot { choice, weight, nullifiers: bundle.actions.iter().map(|a| a.nullifier).collect() };
    Ok((checked, bundle))
}

/// Parse and fully verify a ballot body for `poll`: shape, proof and signatures. What remains for
/// the tally is the state it alone knows: the spent set at the snapshot and earlier ballots.
#[cfg(feature = "circuit-core")]
pub fn check_ballot(poll: &Poll, body: &[u8]) -> Result<CheckedBallot, BallotError> {
    let (checked, bundle) = parse_ballot(poll, body)?;
    let sighash = ballot_sighash(poll, checked.choice, &bundle)?;
    crate::verify::verify_bundle(&bundle, &sighash).map_err(|_| BallotError::Invalid)?;
    Ok(checked)
}

/// The running count of one poll. Feed it every ballot-box message in the order the chain
/// accepted the carriers; the result depends on nothing else.
#[derive(Clone, Debug)]
pub struct Tally {
    poll: Poll,
    id: [u8; 32],
    totals: Vec<u64>,
    counted: u64,
    rejected: u64,
    voted: HashSet<[u8; 32]>,
}

/// What [`Tally::offer`] did with a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offered {
    /// Not a ballot for this poll.
    Ignored,
    Counted { choice: u8, weight: u64 },
    Rejected(BallotError),
}

impl Tally {
    pub fn new(poll: Poll) -> Self {
        let id = poll.id();
        let totals = vec![0; poll.choices.len()];
        Tally { poll, id, totals, counted: 0, rejected: 0, voted: HashSet::new() }
    }

    pub fn poll(&self) -> &Poll {
        &self.poll
    }

    pub fn poll_id(&self) -> &[u8; 32] {
        &self.id
    }

    /// Weight counted for each choice, in the poll's order.
    pub fn totals(&self) -> &[u64] {
        &self.totals
    }

    /// Ballots counted and ballots rejected so far.
    pub fn counts(&self) -> (u64, u64) {
        (self.counted, self.rejected)
    }

    /// Whether a nullifier belongs to a ballot already counted.
    pub fn has_voted(&self, nullifier: &[u8; 32]) -> bool {
        self.voted.contains(nullifier)
    }

    /// Whether a message is addressed to this poll (by the 8-byte prefix it carries).
    pub fn wants(&self, msg: &BoxMessage) -> bool {
        msg.kind == BoxKind::Ballot && msg.poll_prefix == self.id[..8]
    }

    /// Count the ballot in `msg`, whose carrier was accepted by a chain block with DAA score
    /// `accepted_daa`. `spent_at_snapshot` answers whether a nullifier was in the chain's spent
    /// set after the snapshot block.
    ///
    /// The first valid ballot for a note wins. A later ballot that shares any note with a counted
    /// one is rejected whole.
    #[cfg(feature = "circuit-core")]
    pub fn offer(&mut self, msg: &BoxMessage, accepted_daa: u64, spent_at_snapshot: impl Fn(&[u8; 32]) -> bool) -> Offered {
        if !self.wants(msg) {
            return Offered::Ignored;
        }
        let verdict = (|| {
            if !self.poll.is_open_at(accepted_daa) {
                return Err(BallotError::OutsideWindow);
            }
            let ballot = check_ballot(&self.poll, &msg.body)?;
            if ballot.nullifiers.iter().any(|n| self.voted.contains(n)) {
                return Err(BallotError::AlreadyVoted);
            }
            if ballot.nullifiers.iter().any(&spent_at_snapshot) {
                return Err(BallotError::SpentAtSnapshot);
            }
            Ok(ballot)
        })();
        match verdict {
            Ok(ballot) => {
                self.voted.extend(ballot.nullifiers.iter().copied());
                // Weights are bounded by the supply, far below u64::MAX.
                self.totals[ballot.choice as usize] = self.totals[ballot.choice as usize].saturating_add(ballot.weight);
                self.counted += 1;
                Offered::Counted { choice: ballot.choice, weight: ballot.weight }
            }
            Err(e) => {
                self.rejected += 1;
                Offered::Rejected(e)
            }
        }
    }
}

// ------------------------------------------------------------------------------------------
// Building a ballot
// ------------------------------------------------------------------------------------------

#[cfg(feature = "circuit-core")]
pub use build::{VoteBuildError, build_ballot, finalize_ballot, prepare_ballot};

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
                Self::Build(e) => write!(f, "building the ballot failed: {e:?}"),
            }
        }
    }

    impl std::error::Error for VoteBuildError {}

    /// PROVER role (viewing key only): build and prove a ballot for `choice` from notes witnessed
    /// at the snapshot tree. The holder of the spend key signs the result's
    /// `spend_auth_requests` over [`ballot_sighash`] and [`finalize_ballot`] completes it.
    ///
    /// The bundle pays zero to the voter's own address and declares the notes' whole value as its
    /// fee, so the public value balance is the weight. Nothing is spent: the bundle is never a
    /// valid transaction.
    pub fn prepare_ballot(
        fvk: &FullViewingKey,
        inputs: Vec<(Note, MerklePath)>,
        poll: &Poll,
        choice: u8,
    ) -> Result<PreparedPayment, VoteBuildError> {
        if inputs.is_empty() || inputs.len() > MAX_BALLOT_NOTES {
            return Err(VoteBuildError::NoteCount(inputs.len()));
        }
        if choice as usize >= poll.choices.len() {
            return Err(VoteBuildError::UnknownChoice);
        }
        if inputs.iter().any(|(n, p)| p.root(ExtractedNoteCommitment::from(n.commitment())).to_bytes() != poll.snapshot_root) {
            return Err(VoteBuildError::NotInSnapshot);
        }
        let weight: u64 = inputs.iter().map(|(n, _)| n.value().inner()).sum();
        if weight == 0 || weight < poll.min_weight {
            return Err(VoteBuildError::TooLight { weight, min: poll.min_weight });
        }
        let own = fvk.address_at(0u32, Scope::External).to_raw_address_bytes();
        let prepared = prepare_payment_anchored(
            fvk,
            inputs,
            own,
            0,
            weight,
            &poll.domain(),
            &choice_context(choice),
            false,
            [0u8; MEMO_LEN],
            Some(poll.snapshot_block),
        )
        .map_err(VoteBuildError::Build)?;
        debug_assert_eq!(Ok(prepared.sighash), ballot_sighash(poll, choice, &prepared.effects));
        Ok(prepared)
    }

    /// Apply the voter's signatures and give the ballot body to post ([`BoxMessage::ballot`]).
    pub fn finalize_ballot(prepared: PreparedPayment, choice: u8, signatures: Vec<(usize, [u8; 64])>) -> Result<Vec<u8>, VoteBuildError> {
        let bundle = finalize_payment(prepared, signatures).map_err(VoteBuildError::Build)?;
        Ok(ballot_body(choice, &bundle))
    }

    /// Build a whole ballot body with the seed at hand (a command-line wallet, a wallet engine that
    /// holds its own seed).
    pub fn build_ballot(seed: [u8; 32], inputs: Vec<(Note, MerklePath)>, poll: &Poll, choice: u8) -> Result<Vec<u8>, VoteBuildError> {
        ShieldedKeys::from_seed(seed).ok_or(VoteBuildError::BadSeed)?;
        let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes(seed)).ok_or(VoteBuildError::BadSeed)?;
        let fvk = FullViewingKey::from(&sk);
        let prepared = prepare_ballot(&fvk, inputs, poll, choice)?;
        let sighash = ballot_sighash(poll, choice, &prepared.effects).expect("a prepared ballot has a ballot's shape");
        let ask = SpendAuthorizingKey::from(&sk);
        let signatures = prepared
            .spend_auth_requests
            .iter()
            .map(|(i, alpha)| sign_spend_auth(&ask, *alpha, sighash).map(|s| (*i, s)).ok_or(VoteBuildError::BadSeed))
            .collect::<Result<Vec<_>, _>>()?;
        finalize_ballot(prepared, choice, signatures)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let mut v2 = bytes.clone();
        v2[0] = 2;
        assert_eq!(Poll::from_bytes(&v2), Err(PollError::UnknownVersion(2)));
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
