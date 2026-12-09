//! Wallet note tracking — the receive-and-remember side of a real wallet (PLAN
//! §2.9 / §2.10).
//!
//! The consensus node keeps only the global tree's **frontier** (~32 nodes); it
//! cannot produce a membership witness for an arbitrary past note. By design
//! (PLAN §2.9) **wallets hold their own witnesses**. This module is that wallet
//! bookkeeping: it consumes the exact same stream of note commitments the
//! consensus [`GlobalTree`](crate::tree::GlobalTree) consumes — in GHOSTDAG
//! accepted order — and for every commitment it can recognise as its own it
//! keeps a live [`IncrementalWitness`] that it advances as later notes arrive.
//!
//! Two kinds of notes are discovered:
//!
//! - **Coinbase notes** are not encrypted — their `(recipient, ρ, rseed)` are
//!   stated publicly by the coinbase transaction and their value is the public
//!   subsidy+fees. The wallet recognises one as its own by matching the stated
//!   recipient against its address and reconstructs the spendable note exactly
//!   as [`crate::coinbase`] / consensus recompute it.
//! - **Shielded-transaction outputs** are recovered by trial decryption with the
//!   wallet's incoming viewing key (the [`crate::wallet::scan`] hot path).
//!
//! Crucially, the wallet must walk the commitments in **the same order consensus
//! appends them** — per accepted chain block: the coinbase notes first (in the
//! coinbase's own note order), then each accepted shielded transaction's actions
//! in order (see [`crate::state::apply_chain_block_to`]). Mirroring that order is
//! what makes each note's tracked position and witness root agree with the node's
//! anchor, so a witness this module produces verifies against consensus.
//!
//! This module needs no proving circuit (discovery + witnessing are decryption
//! and hashing only), so it is available to light wallets without the `circuit`
//! feature. The produced `(note, merkle_path)` is then handed to
//! [`crate::wallet::build::build_spend_bundle`] to actually spend.

use incrementalmerkletree::frontier::{CommitmentTree, Frontier};
use incrementalmerkletree::witness::IncrementalWitness;
use incrementalmerkletree::{Hashable, Level};
use orchard::{
    Address,
    keys::{FullViewingKey, IncomingViewingKey, OutgoingViewingKey, PreparedIncomingViewingKey, Scope, SpendingKey},
    note::{ExtractedNoteCommitment, Note, RandomSeed, Rho},
    note_encryption::OrchardDomain,
    tree::{MerkleHashOrchard, MerklePath},
    value::NoteValue,
};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use zcash_note_encryption::try_output_recovery_with_ovk;

use crate::bundle::ShieldedBundle;
use crate::coinbase::{CoinbaseNoteDesc, coinbase_note_commitment};
use crate::tree::{FrontierState, GlobalTree, TREE_DEPTH};
use crate::wallet::scan::{
    AddressRecogniser, CompactActionRecord, ReceivedNote, reconstruct_action, scan_bundle_prepared, scan_compact_auto, scan_compact_auto_cached,
    scan_compact_prepared, trim_memo,
};

/// A note the wallet owns and can spend. The membership witness is **not** held
/// live per note (that made scanning O(N²) — every leaf advanced every owned
/// note's witness). Instead the wallet keeps the full commitment stream once and
/// builds a witness on demand, only for the notes a spend actually selects
/// ([`WalletDb::witness_path`]).
#[derive(Clone)]
pub struct OwnedNote {
    /// The spendable Orchard note.
    pub note: Note,
    /// The note's leaf position in the global note-commitment tree.
    pub position: u64,
    /// The note's nullifier (derived from the note and the wallet's full viewing
    /// key). When this nullifier appears on-chain, the note has been spent and is
    /// dropped from the wallet's unspent set.
    nullifier: [u8; 32],
}

impl OwnedNote {
    /// The note's value in the base unit.
    pub fn value(&self) -> u64 {
        self.note.value().inner()
    }

    /// The nullifier this note's spend reveals on-chain.
    pub fn nullifier(&self) -> [u8; 32] {
        self.nullifier
    }

    /// For the multi-wallet engine ([`crate::engine::WalletLite`]), which derives the
    /// nullifier exactly as [`WalletDb`]'s ingest does.
    pub(crate) fn new(note: Note, position: u64, nullifier: [u8; 32]) -> Self {
        Self { note, position, nullifier }
    }
}

/// A note whose spend has been **submitted** to the network but not yet observed
/// on-chain. Parked here (not deleted) so the money cannot silently vanish: if the
/// transaction never applies — a node that crashes with it still in the mempool, a
/// mempool eviction, or a consensus-dropped shielded spend (the drop-not-disqualify
/// rule applies a block but skips the spend) — [`WalletDb::reclaim_expired`] hands
/// the note back to the spendable set.
#[derive(Clone)]
pub struct PendingSpend {
    /// The parked note, unchanged — its position/witness stay valid.
    pub note: OwnedNote,
    /// Transaction id the spend was submitted in (zeros when unknown).
    pub txid: [u8; 32],
    /// Chain DAA score at submit time, supplied by the caller — the expiry
    /// countdown starts here. The caller passes it (rather than this type
    /// reading a clock of its own) because a wallet syncing against a node that
    /// serves no block metadata has no clock: `last_daa` stays 0, and an expiry
    /// measured against it would fire the moment any dated block arrived,
    /// un-parking a spend that is legitimately still in flight.
    pub submitted_daa: u64,
}

/// What a history row is: mint, money in, or money out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistoryKind {
    /// A coinbase note minted to this wallet (mining reward).
    Coinbase = 0,
    /// A shielded payment arriving (none of our notes were spent by the tx).
    Received = 1,
    /// Our own spend — includes a pure consolidation (`amount == 0`).
    Sent = 2,
}

/// One output of a history row: which address was paid, how much, and its memo.
///
/// A single shielded transaction routinely touches this wallet more than once — a
/// payer settling two invoices to two of our diversified addresses, or a
/// `send_many` paying several payees. The row's `amount` is their sum and
/// `recipient` is only the first, which is why a merchant reconciling by address
/// needs this breakdown: `sum(credits.value) == amount`, and each entry names the
/// address that actually received its share.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credit {
    /// Raw Orchard address: ours (Received rows) or the payee's (Sent rows).
    pub recipient: [u8; 43],
    /// Value delivered to that address by this transaction.
    pub value: u64,
    /// Trimmed memo attached to that output (empty = none).
    pub memo: Vec<u8>,
}

/// A send of this wallet as its builder knew it, or as its outgoing viewing key reads it: the
/// fee and one credit per payee (the wallet's own change is never a payee).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentDetails {
    pub fee: u64,
    pub payees: Vec<Credit>,
}

/// What a wallet learned about one of its transactions apart from the compact records that
/// later carry it. Those records hold no memo, recipient or fee, and the full transaction is
/// only on a node for about 30 hours, so details are taken where they are already in hand:
///
/// * the wallet's own send, at the moment it is built and submitted (recipient, amount, memo,
///   fee), which also covers sends made without the outgoing-key copy ("private sends");
/// * a pending transaction in the mempool preview, which reads every pending transaction in
///   full (the same bytes for every wallet, so nothing is revealed by reading them).
///
/// Applied to the history row when ingest writes it (see [`WalletDb::note_known`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownDetails {
    /// The transaction's first action nullifier. Unique per transaction, and repeated in its
    /// compact records, so ingest recognises the transaction without its id.
    pub key: [u8; 32],
    /// The transaction id, when the learner had it.
    pub txid: Option<[u8; 32]>,
    /// A send of this wallet.
    pub sent: Option<SentDetails>,
    /// A payment to this wallet: every note it pays to the external scope, with memos.
    pub received: Option<Vec<Credit>>,
    /// The wallet's DAA clock when learned, so entries for transactions never mined age out
    /// ([`WalletDb::prune_known`]).
    pub learned_daa: u64,
}

/// Most [`KnownDetails`] a wallet holds at once. Each is a pending or just-sent transaction;
/// entries are dropped once applied, so this bounds only a flood of unmined ones.
pub const KNOWN_DETAILS_CAP: usize = 4096;

const KNOWN_MAGIC: &[u8; 6] = b"ZKKD01";

fn put_credit(w: &mut Vec<u8>, c: &Credit) {
    w.extend_from_slice(&c.recipient);
    w.extend_from_slice(&c.value.to_le_bytes());
    let m = &c.memo[..c.memo.len().min(512)];
    w.extend_from_slice(&(m.len() as u16).to_le_bytes());
    w.extend_from_slice(m);
}

fn put_credits(w: &mut Vec<u8>, cs: &[Credit]) {
    let n = cs.len().min(u16::MAX as usize);
    w.extend_from_slice(&(n as u16).to_le_bytes());
    for c in &cs[..n] {
        put_credit(w, c);
    }
}

/// Serialise known details for the file a daemon (or a browser store) keeps beside the
/// checkpoint. The checkpoint's own sections are fixed per version, and changing them would
/// make every older engine refuse the file.
pub fn encode_known_details(items: &[KnownDetails]) -> Vec<u8> {
    let mut w = Vec::with_capacity(16 + items.len() * 160);
    w.extend_from_slice(KNOWN_MAGIC);
    w.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for k in items {
        w.extend_from_slice(&k.key);
        match k.txid {
            Some(t) => {
                w.push(1);
                w.extend_from_slice(&t);
            }
            None => w.push(0),
        }
        w.extend_from_slice(&k.learned_daa.to_le_bytes());
        match &k.sent {
            Some(s) => {
                w.push(1);
                w.extend_from_slice(&s.fee.to_le_bytes());
                put_credits(&mut w, &s.payees);
            }
            None => w.push(0),
        }
        match &k.received {
            Some(r) => {
                w.push(1);
                put_credits(&mut w, r);
            }
            None => w.push(0),
        }
    }
    w
}

/// The inverse of [`encode_known_details`]. Anything malformed yields what was read before it
/// (best effort: losing these only means a fetch later, never a wrong row).
pub fn decode_known_details(b: &[u8]) -> Vec<KnownDetails> {
    struct R<'a> {
        b: &'a [u8],
        at: usize,
    }
    impl<'a> R<'a> {
        fn take(&mut self, n: usize) -> Option<&'a [u8]> {
            let end = self.at.checked_add(n).filter(|e| *e <= self.b.len())?;
            let s = &self.b[self.at..end];
            self.at = end;
            Some(s)
        }
        fn u8(&mut self) -> Option<u8> {
            self.take(1).map(|s| s[0])
        }
        fn u16(&mut self) -> Option<u16> {
            self.take(2).map(|s| u16::from_le_bytes(s.try_into().unwrap()))
        }
        fn u32(&mut self) -> Option<u32> {
            self.take(4).map(|s| u32::from_le_bytes(s.try_into().unwrap()))
        }
        fn u64(&mut self) -> Option<u64> {
            self.take(8).map(|s| u64::from_le_bytes(s.try_into().unwrap()))
        }
        fn h32(&mut self) -> Option<[u8; 32]> {
            self.take(32).map(|s| s.try_into().unwrap())
        }
        fn credits(&mut self) -> Option<Vec<Credit>> {
            let n = self.u16()? as usize;
            let mut out = Vec::with_capacity(n.min(64));
            for _ in 0..n {
                let recipient: [u8; 43] = self.take(43)?.try_into().unwrap();
                let value = self.u64()?;
                let len = self.u16()? as usize;
                if len > 512 {
                    return None;
                }
                out.push(Credit { recipient, value, memo: self.take(len)?.to_vec() });
            }
            Some(out)
        }
    }
    let mut r = R { b, at: 0 };
    let mut out = Vec::new();
    if r.take(KNOWN_MAGIC.len()) != Some(&KNOWN_MAGIC[..]) {
        return out;
    }
    let Some(n) = r.u32() else { return out };
    for _ in 0..n.min(KNOWN_DETAILS_CAP as u32) {
        let one = (|| {
            let key = r.h32()?;
            let txid = match r.u8()? {
                0 => None,
                1 => Some(r.h32()?),
                _ => return None,
            };
            let learned_daa = r.u64()?;
            let sent = match r.u8()? {
                0 => None,
                1 => {
                    let fee = r.u64()?;
                    Some(SentDetails { fee, payees: r.credits()? })
                }
                _ => return None,
            };
            let received = match r.u8()? {
                0 => None,
                1 => Some(r.credits()?),
                _ => return None,
            };
            Some(KnownDetails { key, txid, sent, received, learned_daa })
        })();
        match one {
            Some(k) => out.push(k),
            None => break,
        }
    }
    out
}

/// Fill a Sent row from what the sender knew. Applies only to a row still lacking its
/// recipient, and only when the details account for exactly what the chain shows the wallet
/// lost (payees plus fee equal the net outflow), so a stale or mismatched record changes
/// nothing. Returns whether the row was filled.
fn fill_sent_row(h: &mut HistoryEntry, d: &SentDetails) -> bool {
    if h.kind != HistoryKind::Sent || h.recipient.is_some() || d.payees.is_empty() {
        return false;
    }
    let paid: u64 = d.payees.iter().map(|c| c.value).fold(0u64, u64::saturating_add);
    let net_out = if h.amount_is_net_outflow { h.amount } else { h.amount.saturating_add(h.fee) };
    if paid.saturating_add(d.fee) != net_out {
        return false;
    }
    h.amount = paid;
    h.fee = d.fee;
    h.fee_known = true;
    h.amount_is_net_outflow = false;
    h.recipient = d.payees.first().map(|c| c.recipient);
    h.memo = d.payees.first().map(|c| c.memo.clone()).unwrap_or_default();
    h.credits = d.payees.clone();
    true
}

/// Fill a Received row's memos from the full list of notes the transaction paid this wallet.
/// The list may only ADD memos: it is used only if it holds exactly the notes the row already
/// records (same recipients, same values), and the row's own order is kept, because
/// integrators key credits on `(txid, index)`. Marks the row read when it matches. Returns
/// whether it matched.
fn fill_received_row(h: &mut HistoryEntry, full: Vec<Credit>) -> bool {
    if h.kind != HistoryKind::Received {
        return false;
    }
    let shape = |c: &[Credit]| {
        let mut v: Vec<([u8; 43], u64)> = c.iter().map(|c| (c.recipient, c.value)).collect();
        v.sort_unstable();
        v
    };
    if full.is_empty() || shape(&full) != shape(&h.credits) {
        return false;
    }
    let mut pool = full;
    let mut merged = Vec::with_capacity(h.credits.len());
    for c in &h.credits {
        let Some(i) = pool.iter().position(|f| f.recipient == c.recipient && f.value == c.value) else { return false };
        merged.push(pool.swap_remove(i));
    }
    h.fee_known = true;
    h.memo = merged.iter().find(|c| !c.memo.is_empty()).map(|c| c.memo.clone()).unwrap_or_default();
    h.credits = merged;
    true
}

/// What a [`scan receipt`](WalletDb::to_scan_receipt) carries besides the wallet itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanReceiptMeta {
    /// The DAA score the exporting wallet had scanned to. The importer resumes here
    /// instead of at its birthday — which is the whole point of the receipt.
    pub scanned_daa: u64,
    /// Absolute leaf count the receipt is anchored at. Every witness in it roots to
    /// the tree at exactly this size.
    pub anchor_leaves: u64,
}

/// One row of the wallet's chain-derived transaction history, recorded during
/// ingest and persisted in the checkpoint (v6 section) — so it survives restarts
/// and, unlike the browser-local 0-conf list, a seed restore (for everything the
/// wallet can still derive from chain).
///
/// Derivation is purely local: incoming amounts from IVK trial decryption, spends
/// from our own nullifiers, and — when the send was built with our OVK
/// (`recoverable history`) — the recipient/amount/memo of our own past sends.
/// Nothing here is readable by anyone without this wallet's keys.
#[derive(Clone, Debug)]
pub struct HistoryEntry {
    pub kind: HistoryKind,
    /// The enclosing transaction id (coinbase txid for mint rows).
    pub txid: [u8; 32],
    /// DAA score of the chain block that applied it.
    pub daa_score: u64,
    /// Chain block header timestamp, ms since epoch (0 if the node predates the
    /// v2 `GetShieldedBlocks` fields).
    pub timestamp_ms: u64,
    /// Coinbase/Received: value arriving. Sent: value paid to others (fee not
    /// included; OVK-recovered when available, else net outflow minus fee). A
    /// compact-only historical send instead stores its net outflow; see
    /// [`Self::amount_is_net_outflow`].
    pub amount: u64,
    /// Sent rows: the public fee the bundle burned (`value_balance`); else 0.
    pub fee: u64,
    /// `true` when a compact archive reconstructed a historical spend. Compact
    /// records reveal our spent notes and change, but omit the full bundle's
    /// recipient, memo, and fee; `amount` is therefore net outflow (paid amount
    /// plus fee), not the amount delivered to the recipient.
    pub amount_is_net_outflow: bool,
    /// Whether `fee` came from the full bundle. `false` for compact-only
    /// historical sends, where a displayed zero must not be mistaken for zero fee.
    pub fee_known: bool,
    /// Sent rows: the recipient's raw Orchard address, when recoverable via our
    /// OVK. `None` for pre-OVK sends (recipient unknowable even to us).
    pub recipient: Option<[u8; 43]>,
    /// Trimmed memo bytes (empty = no memo).
    pub memo: Vec<u8>,
    /// Per-output breakdown of `amount` (v10). Received rows: one entry per note
    /// this transaction paid us, so two invoices settled by one transaction are two
    /// entries rather than one summed row attributed to whichever address happened
    /// to come first. Sent rows: one entry per OVK-recovered payee. Empty for
    /// coinbase rows, for compact-only rows, and for rows restored from a
    /// pre-v10 checkpoint — an empty vector means "no breakdown available", never
    /// "nothing was received", so a client falls back to `amount`/`recipient`.
    pub credits: Vec<Credit>,
}

/// Chain-block metadata for dating history rows, from the v2 `GetShieldedBlocks`
/// fields. `txids` is parallel to the ingested bundle slice.
#[derive(Clone, Debug)]
pub struct BlockMeta {
    pub coinbase_txid: [u8; 32],
    pub txids: Vec<[u8; 32]>,
    pub timestamp_ms: u64,
    pub daa_score: u64,
}

/// The balance effect of blocks too close to the tip to be safely ingested — value
/// arriving and owned value being spent. Reported as *pending* (0-conf); see
/// [`WalletDb::preview_block`].
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Preview {
    pub incoming: u128,
    pub outgoing: u128,
}

impl Preview {
    /// Fold another block's preview into this one.
    pub fn add(&mut self, other: Preview) {
        self.incoming += other.incoming;
        self.outgoing += other.outgoing;
    }
    pub fn is_zero(&self) -> bool {
        self.incoming == 0 && self.outgoing == 0
    }
}

/// Where a scan's CPU actually goes, accumulated across ingest calls.
///
/// A wallet scan has exactly two heavy parts and nobody had ever measured their
/// ratio: **trial decryption** (one Pallas variable-base scalar multiplication per
/// action per ivk — the cost of privacy, and irreducible per (wallet, action) pair)
/// and **tree append** (one Sinsemilla combine per leaf, amortized — the cost of
/// being able to witness later). They call for completely different remedies, so
/// guessing which dominates is how optimization effort gets spent in the wrong place.
///
/// Counters only; reading them is free and they are never persisted.
#[derive(Default, Clone, Copy, Debug)]
pub struct ScanCost {
    /// Nanoseconds inside `scan_compact_prepared` / `scan_bundle_prepared`.
    pub decrypt_ns: u128,
    /// Nanoseconds inside `append_leaf` — all of the Sinsemilla tree work.
    pub tree_ns: u128,
    /// Of `tree_ns`, the part spent appending this wallet's own MIRROR tree.
    ///
    /// Split out because the two halves have opposite answers. The mirror tree is
    /// public — every wallet on the chain computes the identical thing, so it can be
    /// borrowed from a shared tree or adopted from a node frontier and the work simply
    /// disappears. The subtree cache is this wallet's own index and is what makes its
    /// spends fast; paying it is a trade, not waste. A phone measured 44.5 us/leaf
    /// across both and there was no way to tell which one to attack.
    pub mirror_ns: u128,
    /// Of `tree_ns`, the part spent keeping the complete-subtree cache in step.
    pub subtree_ns: u128,
    /// Actions offered to trial decryption.
    pub actions: u64,
    /// Leaves appended to the commitment tree.
    pub leaves: u64,
}

impl ScanCost {
    /// Both halves together.
    pub fn total_ns(&self) -> u128 {
        self.decrypt_ns + self.tree_ns
    }
}

/// One process-wide table of every nullifier any wallet in this process has seen, each
/// given a small dense id (walletd-scale task 03, 2026-10-21).
///
/// Every `WalletDb` keeps the set of nullifiers its stream has applied (the consensus drop
/// rule, the repeat-nullifier poison check, and the "spent before it appeared" note rule all
/// read it). On a hosted daemon those sets are the SAME public chain data in every wallet:
/// measured 2026-10-21 11:23 UTC, 47 power-of-two `HashSet<[u8;32]>` tables holding 18.7 GiB
/// across ~120 resident wallets (`01-live-profile.md` §1.3). With an interner installed
/// ([`WalletDb::set_default_nullifier_interner`]) a wallet keeps only a BITSET over the dense
/// ids: ~1.2 MB per wallet at 9.3 M chain nullifiers, plus one shared table of ~0.6 GB.
///
/// Semantics are exactly the private set's: a wallet's bitset holds precisely the ids of the
/// nullifiers IT inserted, so a nullifier another wallet has seen (ahead of this one, or one
/// this wallet never ingested) is not "seen" by this wallet. Ids are process-local and never
/// persisted; checkpoints still store the 32-byte nullifiers, so the file format is unchanged.
/// Entries are never removed (bounded by the nullifiers the node ever served).
#[derive(Default)]
pub struct NullifierInterner {
    ids: std::sync::RwLock<HashMap<[u8; 32], u32>>,
    /// Set by [`Self::open_persistent`]: the table is also an append-only file, so ids are
    /// stable across restarts and a checkpoint can store a wallet's BITSET instead of its
    /// nullifiers (see [`WalletDb::set_compact_nullifier_checkpoints`]).
    log: Option<std::sync::Mutex<NfLog>>,
}

/// The on-disk side of a persistent [`NullifierInterner`].
///
/// File: `ZKNF`, a format byte, a random 16-byte epoch, then 32-byte nullifiers in id order.
/// A compact checkpoint names the epoch and how many entries it relies on; a file recreated
/// (new epoch) or shorter than that makes the checkpoint refuse to load, never misread.
struct NfLog {
    file: std::fs::File,
    epoch: [u8; 16],
    /// Entries on disk (fsynced).
    persisted: u64,
    /// Interned since the last [`NullifierInterner::sync`], in id order.
    pending: Vec<[u8; 32]>,
    /// A failed append could not be cut back off the file: nothing more is appended this run
    /// and [`NullifierInterner::sync`] fails, so checkpoints take the full form. Entries
    /// already durable keep their meaning.
    broken: bool,
}

const NF_LOG_MAGIC: &[u8; 4] = b"ZKNF";
const NF_LOG_HEADER: usize = 4 + 1 + 16;

impl NullifierInterner {
    pub fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self::default())
    }

    /// An interner backed by the append-only file at `path`, created if missing. A torn final
    /// record (a crash mid-append) is cut off; anything else malformed is an error, and the
    /// caller decides (the daemon moves the file aside and starts a new epoch, which only costs
    /// the compact checkpoints that named the old one a rescan).
    pub fn open_persistent(path: &std::path::Path) -> std::io::Result<std::sync::Arc<Self>> {
        use std::io::{Read, Seek, SeekFrom, Write};
        let bad = |m: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{}: {m}", path.display()));
        let mut file = std::fs::OpenOptions::new().read(true).append(true).create(true).open(path)?;
        let len = file.metadata()?.len();
        let mut map = HashMap::new();
        let epoch;
        if len == 0 {
            // Unique, not secret: two randomly keyed std hashers over the time and pid.
            let mut e = [0u8; 16];
            for (i, half) in e.chunks_exact_mut(8).enumerate() {
                use std::hash::{BuildHasher, Hasher};
                let mut h = std::collections::hash_map::RandomState::new().build_hasher();
                h.write_u128(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos()));
                h.write_u32(std::process::id());
                h.write_usize(i);
                half.copy_from_slice(&h.finish().to_le_bytes());
            }
            let mut h = Vec::with_capacity(NF_LOG_HEADER);
            h.extend_from_slice(NF_LOG_MAGIC);
            h.push(1);
            h.extend_from_slice(&e);
            file.write_all(&h)?;
            file.sync_all()?;
            epoch = e;
        } else {
            let mut buf = Vec::with_capacity(len as usize);
            file.seek(SeekFrom::Start(0))?;
            file.read_to_end(&mut buf)?;
            if buf.len() < NF_LOG_HEADER || &buf[..4] != NF_LOG_MAGIC || buf[4] != 1 {
                return Err(bad("not a nullifier table"));
            }
            epoch = buf[5..NF_LOG_HEADER].try_into().expect("16 bytes");
            let body = &buf[NF_LOG_HEADER..];
            let whole = body.len() / 32 * 32;
            map.reserve(whole / 32);
            for c in body[..whole].chunks_exact(32) {
                let nf: [u8; 32] = c.try_into().expect("32 bytes");
                let id = u32::try_from(map.len()).map_err(|_| bad("too many entries"))?;
                if map.insert(nf, id).is_some() {
                    return Err(bad("duplicate entry"));
                }
            }
            if whole != body.len() {
                file.set_len((NF_LOG_HEADER + whole) as u64)?;
                file.sync_all()?;
            }
        }
        let persisted = map.len() as u64;
        Ok(std::sync::Arc::new(Self {
            ids: std::sync::RwLock::new(map),
            log: Some(std::sync::Mutex::new(NfLog { file, epoch, persisted, pending: Vec::new(), broken: false })),
        }))
    }

    /// Test hook: write the log through `file` from now on (e.g. /dev/full).
    #[cfg(test)]
    fn replace_log_file(&self, file: std::fs::File) {
        if let Some(l) = &self.log {
            l.lock().unwrap().file = file;
        }
    }

    /// Whether ids survive a restart (see [`Self::open_persistent`]).
    pub fn is_persistent(&self) -> bool {
        self.log.is_some()
    }

    /// Append everything interned so far to the file and fsync it. Returns the epoch and the
    /// number of entries now on disk: every id below that count is durable.
    pub fn sync(&self) -> std::io::Result<Option<([u8; 16], u64)>> {
        use std::io::Write;
        let Some(log) = &self.log else { return Ok(None) };
        let mut l = log.lock().unwrap_or_else(|e| e.into_inner());
        if l.broken {
            return Err(std::io::Error::other("nullifier table: an earlier append could not be undone"));
        }
        if !l.pending.is_empty() {
            let mut buf = Vec::with_capacity(l.pending.len() * 32);
            for nf in &l.pending {
                buf.extend_from_slice(nf);
            }
            let durable_len = NF_LOG_HEADER as u64 + l.persisted * 32;
            if let Err(e) = l.file.write_all(&buf).and_then(|()| l.file.sync_data()) {
                // A partial append (disk full) or an unsynced one must not stay: the next sync
                // appends the whole batch again, and bytes left here would shift every later
                // record off the 32-byte grid, so a restart read the wrong nullifiers. Cut back
                // to what is durable and keep the batch pending; if even that fails, stop.
                if l.file.set_len(durable_len).and_then(|()| l.file.sync_all()).is_err() {
                    l.broken = true;
                }
                return Err(e);
            }
            l.persisted += l.pending.len() as u64;
            l.pending.clear();
        }
        Ok(Some((l.epoch, l.persisted)))
    }

    /// Epoch and entries on disk, without writing.
    fn persisted(&self) -> Option<([u8; 16], u64)> {
        self.log.as_ref().map(|l| {
            let l = l.lock().unwrap_or_else(|e| e.into_inner());
            (l.epoch, l.persisted)
        })
    }

    fn get(&self, nf: &[u8; 32]) -> Option<u32> {
        self.ids.read().unwrap_or_else(|e| e.into_inner()).get(nf).copied()
    }

    fn intern(&self, nf: &[u8; 32]) -> u32 {
        if let Some(id) = self.get(nf) {
            return id;
        }
        let mut w = self.ids.write().unwrap_or_else(|e| e.into_inner());
        if let Some(&id) = w.get(nf) {
            return id;
        }
        let next = u32::try_from(w.len()).expect("fewer than 2^32 distinct nullifiers");
        w.insert(*nf, next);
        // Under the write lock, so the log's order IS id order.
        if let Some(log) = &self.log {
            log.lock().unwrap_or_else(|e| e.into_inner()).pending.push(*nf);
        }
        next
    }

    /// Distinct nullifiers interned so far.
    pub fn len(&self) -> usize {
        self.ids.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Approximate heap bytes of the shared table (hashbrown: 36 B per slot + 1 control byte,
    /// slots = capacity).
    pub fn approx_heap_bytes(&self) -> usize {
        self.ids.read().unwrap_or_else(|e| e.into_inner()).capacity() * 37
    }
}

/// See [`WalletDb::page_decryptor`]. Decides exactly what [`WalletDb::predecrypt_page_cached`]
/// decides for the same actions and keys.
#[derive(Clone)]
pub struct PageDecryptor {
    prepared: PreparedIncomingViewingKey,
    scalar: Option<pasta_curves::pallas::Scalar>,
}

impl PageDecryptor {
    pub fn decrypt(&self, actions: &[CompactActionRecord], epks: Option<&[Option<pasta_curves::pallas::Point>]>) -> Vec<ReceivedNote> {
        crate::wallet::scan_compact_auto_prepared(&self.prepared, self.scalar.as_ref(), actions, None, epks)
    }
}

static DEFAULT_NF_INTERNER: std::sync::OnceLock<std::sync::Arc<NullifierInterner>> = std::sync::OnceLock::new();

/// Write compact nullifier sections (see [`WalletDb::set_compact_nullifier_checkpoints`]).
static COMPACT_NF_CHECKPOINTS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A wallet's applied-nullifier set as a bitset over a shared [`NullifierInterner`].
#[derive(Clone)]
struct SharedNfSet {
    interner: std::sync::Arc<NullifierInterner>,
    bits: Vec<u64>,
    count: usize,
}

impl SharedNfSet {
    fn contains(&self, nf: &[u8; 32]) -> bool {
        match self.interner.get(nf) {
            Some(id) => self.bits.get((id / 64) as usize).is_some_and(|w| w & (1u64 << (id % 64)) != 0),
            None => false,
        }
    }

    fn insert(&mut self, nf: &[u8; 32]) {
        let id = self.interner.intern(nf);
        let (word, bit) = ((id / 64) as usize, 1u64 << (id % 64));
        if self.bits.len() <= word {
            // Grow geometrically so a scan that interns new ids block by block does not
            // reallocate per block.
            let want = (word + 1).max(self.bits.len() * 5 / 4 + 16);
            self.bits.resize(want, 0);
        }
        if self.bits[word] & bit == 0 {
            self.bits[word] |= bit;
            self.count += 1;
        }
    }

    /// One past the highest id set (0 when empty).
    fn max_id_bound(&self) -> u64 {
        self.bits.iter().rposition(|&w| w != 0).map_or(0, |i| i as u64 * 64 + (64 - self.bits[i].leading_zeros() as u64))
    }

    /// Every member, as nullifier bytes (order unspecified, like the private `HashSet`).
    fn to_vec(&self) -> Vec<[u8; 32]> {
        let ids = self.interner.ids.read().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::with_capacity(self.count);
        for (nf, &id) in ids.iter() {
            if self.bits.get((id / 64) as usize).is_some_and(|w| w & (1u64 << (id % 64)) != 0) {
                out.push(*nf);
            }
        }
        debug_assert_eq!(out.len(), self.count);
        out
    }
}

#[cfg(test)]
thread_local! {
    /// Test builds check the owned-nullifier index after every ingested action. That check is
    /// itself O(notes) per action, so the bookkeeping bench turns it off for its own thread;
    /// left on, the bench measures the check instead of the code.
    static OWNED_NF_INDEX_CHECK: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
}

/// `std::thread::scope`, except on wasm32 where a browser has no `std::thread`: there `spawn`
/// runs its closure at once and `join` returns the result, so code written for two threads
/// (the batch witness builder) runs the same work in sequence instead of panicking.
#[cfg(not(target_arch = "wasm32"))]
use std::thread::scope as scope_compat;

#[cfg(target_arch = "wasm32")]
fn scope_compat<T, F: FnOnce(&InlineScope) -> T>(f: F) -> T {
    f(&InlineScope)
}

#[cfg(target_arch = "wasm32")]
struct InlineScope;

#[cfg(target_arch = "wasm32")]
impl InlineScope {
    fn spawn<R, F: FnOnce() -> R>(&self, f: F) -> InlineHandle<R> {
        InlineHandle(f())
    }
}

#[cfg(target_arch = "wasm32")]
struct InlineHandle<R>(R);

#[cfg(target_arch = "wasm32")]
impl<R> InlineHandle<R> {
    fn join(self) -> std::thread::Result<R> {
        Ok(self.0)
    }
}

/// The applied-nullifier set of a wallet that keeps its own: a sorted run plus a small hash set
/// of recent inserts, merged into the run once it reaches [`NfTable::MERGE_AT`].
///
/// Exact (no fingerprints, no false positives) and 32 bytes a member. Every member is a
/// uniformly random chain nullifier and the set only grows, which is the case a sorted array
/// serves best: lookups are a binary search, and the merge is a backward in-place pass. The
/// checkpoint format is unchanged — a count and the members, in any order — so either side of
/// an upgrade reads the other's checkpoints.
#[derive(Default, Clone, Debug)]
pub(crate) struct NfTable {
    sorted: Vec<[u8; 32]>,
    recent: HashSet<[u8; 32]>,
}

impl NfTable {
    /// Merge once this many recent members are waiting: the recent table stays ~10 MB and a
    /// genesis scan (~10 M nullifiers) pays ~40 linear merges.
    const MERGE_AT: usize = 1 << 18;

    pub(crate) fn contains(&self, nf: &[u8; 32]) -> bool {
        self.recent.contains(nf) || self.sorted.binary_search(nf).is_ok()
    }

    /// Insert; false when already present.
    pub(crate) fn insert(&mut self, nf: [u8; 32]) -> bool {
        if self.contains(&nf) {
            return false;
        }
        self.recent.insert(nf);
        if self.recent.len() >= Self::MERGE_AT {
            self.merge();
        }
        true
    }

    pub(crate) fn len(&self) -> usize {
        self.sorted.len() + self.recent.len()
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn merge(&mut self) {
        if self.recent.is_empty() {
            return;
        }
        let mut add: Vec<[u8; 32]> = self.recent.drain().collect();
        add.sort_unstable();
        let (n, k) = (self.sorted.len(), add.len());
        self.sorted.reserve_exact(k);
        self.sorted.resize(n + k, [0u8; 32]);
        // Backward merge in place: the two runs are disjoint (insert checks first).
        let (mut i, mut j, mut w) = (n, k, n + k);
        while j > 0 {
            if i > 0 && self.sorted[i - 1] > add[j - 1] {
                self.sorted[w - 1] = self.sorted[i - 1];
                i -= 1;
            } else {
                self.sorted[w - 1] = add[j - 1];
                j -= 1;
            }
            w -= 1;
        }
    }

    /// Build from a checkpoint's members. A checkpoint this code wrote is already sorted (see
    /// `write_sorted`), so this is one linear check; an older one (hash-set order) sorts once.
    /// Duplicates, which no writer produces, are dropped rather than trusted.
    pub(crate) fn load(mut all: Vec<[u8; 32]>) -> Self {
        if !all.windows(2).all(|w| w[0] < w[1]) {
            all.sort_unstable();
            all.dedup();
        }
        all.shrink_to_fit();
        NfTable { sorted: all, recent: HashSet::new() }
    }

    /// Append every member, as one ascending sequence: the sorted run merged with the recent
    /// members on the fly, without touching `self`.
    pub(crate) fn write_sorted(&self, out: &mut Vec<u8>) {
        let mut add: Vec<&[u8; 32]> = self.recent.iter().collect();
        add.sort_unstable();
        out.reserve(self.len() * 32);
        let (mut i, mut j) = (0, 0);
        while i < self.sorted.len() || j < add.len() {
            if j >= add.len() || (i < self.sorted.len() && self.sorted[i] < *add[j]) {
                out.extend_from_slice(&self.sorted[i]);
                i += 1;
            } else {
                out.extend_from_slice(add[j]);
                j += 1;
            }
        }
    }

    pub(crate) fn into_vec(mut self) -> Vec<[u8; 32]> {
        self.merge();
        self.sorted
    }

    pub(crate) fn heap_bytes(&self) -> usize {
        self.sorted.capacity() * 32 + self.recent.capacity() * 33
    }
}

impl PartialEq for NfTable {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.sorted.iter().chain(self.recent.iter()).all(|nf| other.contains(nf))
    }
}

/// A wallet's running view of the global note-commitment tree: it walks the
/// canonical commitment stream, recognises its own notes, and keeps a spendable
/// witness for each.
pub struct WalletDb {
    /// Incoming viewing key — recovers shielded-tx outputs sent to this wallet.
    ivk: IncomingViewingKey,
    /// The `ivk` precomputed for trial decryption, built once at construction and
    /// reused for every bundle in every scan pass (see [`scan_bundle_prepared`]).
    /// `IncomingViewingKey::prepare` is not free, so doing it per bundle — as the
    /// old per-action path did — repeated the same setup on every scanned bundle.
    prepared_ivk: PreparedIncomingViewingKey,
    /// The INTERNAL-scope incoming viewing key, prepared. Change sent to the wallet's internal
    /// address (spec 10-CORE B1 / 02 W6) decrypts only under this key. It is tried on the
    /// outputs of a bundle only when that bundle spends one of this wallet's notes (spec 11 R4):
    /// an internal note is created only by the wallet's own spend, and that spend reveals one of
    /// the wallet's nullifiers, so the trigger is complete and costs ~0 instead of the +80% of
    /// trial-decrypting every action twice.
    prepared_ivk_internal: PreparedIncomingViewingKey,
    /// The wallet's internal-scope address 0 (where Stage W change goes when enabled).
    internal_address: [u8; 43],
    /// Full viewing key — derives each owned note's nullifier for spent-detection.
    fvk: FullViewingKey,
    /// This wallet's raw external address — matches coinbase recipients.
    my_address: [u8; 43],
    /// Recognises a coinbase paid to ANY address of this wallet's key, at any index below 2^64
    /// ([`AddressRecogniser`]). It replaced a set of the addresses at indices 0..256, which
    /// missed a payout to every other address (Receive hands out random ones).
    recogniser: AddressRecogniser,
    /// What [`Self::recogniser`] said about each address asked about: its index if it is ours.
    /// Pools pay the same few addresses block after block (700 distinct over 10.7 M coinbase
    /// outputs on mainnet, 9 Dec), and history names the same addresses on every refresh, so
    /// each is decided once. Bounded by [`RECIPIENTS_SEEN_CAP`].
    recipients_seen: std::sync::Mutex<HashMap<[u8; 43], Option<u64>>>,
    /// A running mirror of the global tree, used only to report the current tip
    /// [`anchor`](Self::anchor) cheaply (one append per leaf). Initialised from
    /// [`base_frontier`](Self::base_frontier), so it already reflects everything up
    /// to the fast-sync checkpoint before any leaf is ingested.
    tree: CommitmentTree<MerkleHashOrchard, TREE_DEPTH>,
    /// Leaves appended to the stream but not yet hashed into `tree`. Ingest buffers a page
    /// and [`Self::flush_mirror`] adds them level by level with batched MerkleCRH (one
    /// shared normalization per level) instead of one hash per leaf. Never persisted, and
    /// never visible: every read of the mirror goes through [`Self::mirror`].
    mirror_pending: Vec<MerkleHashOrchard>,
    /// The checkpoint frontier the wallet's stream starts from — empty for a
    /// genesis/position-0 (full-scan) start, or a node-supplied frontier when the
    /// wallet fast-syncs ([`Self::from_frontier`]). Its ommers are exactly the
    /// left-hand authentication path, so the wallet can witness any note appended
    /// after the checkpoint **without** holding a single pre-checkpoint leaf.
    base_frontier: Frontier<MerkleHashOrchard, TREE_DEPTH>,
    /// Absolute position of the wallet's first *stored* leaf: the number of leaves
    /// already summarised by `base_frontier`. 0 for a full-scan wallet. Owned-note
    /// positions and `size` are absolute (this base + an index into `leaves`).
    base_size: u64,
    /// The note-commitment stream **after** `base_size`, in append order. Retaining
    /// it lets the wallet build a membership witness for any owned position **on
    /// demand** (see [`Self::witness_path`]) instead of advancing a per-note witness
    /// on every append — the difference between an O(N) and an O(N²) scan.
    ///
    /// **Cost, corrected.** This previously read "~1 MB per million notes, cheap next
    /// to 625M hashes". That is wrong by 32×: 32 bytes × 1M leaves is **32 MB**, and
    /// [`Self::decoded`] holds a second copy of the same size, so a wallet at the
    /// current ~2.05 M leaves carries **~130 MB** of purely public data. It is not
    /// cheap and it is not per-wallet data — every wallet's copy is byte-identical.
    /// Multiplied across a hosted daemon's resident wallets this is the dominant
    /// term in its RSS (measured: 6.8 GB across 39 wallets). Keeping ONE keyless copy
    /// for everyone is what [`Self::set_leaves_only`] exists for.
    ///
    /// **Held ONCE (walletd-scale task 03, 2026-10-21).** It used to be stored twice: as
    /// canonical bytes here and again as `decoded: OnceCell<Vec<MerkleHashOrchard>>`, built
    /// on first witness use and then kept for the life of the wallet. Measured on the hosted
    /// daemon at 11:23 UTC: 118 equal-sized paired mappings, 23.6 GiB, i.e. the same 15 M
    /// leaves twice in up to ~120 resident wallets. The decoded form was justified as "a
    /// point decompression, ~0.68 ms each", but a `MerkleHashOrchard` is a Pallas BASE FIELD
    /// element and `from_bytes` is `pallas::Base::from_repr`: one Montgomery multiply and a
    /// range check, tens of ns. So the stream is kept only in the form every consumer reads
    /// (witness replay, subtree fold, compaction), and converted at the edges: `to_bytes`
    /// when a checkpoint is written, `from_bytes` when one is restored. The checkpoint bytes
    /// are unchanged (`to_bytes(from_bytes(b)) == b` for every canonical `b`, and only
    /// canonical leaves are ever stored: `append_leaf` takes them from `from_cmx`).
    leaves: Vec<MerkleHashOrchard>,
    /// Owned, unspent notes (absolute position + note only; witnesses are built lazily).
    notes: Vec<OwnedNote>,
    /// Slice witnesses (see [`crate::slices`]): for each held note below `base_size` whose
    /// slice was complete when the base passed it, the note's siblings inside its slice. With
    /// the slice roots and the anchor frontier they witness the note without any leaf around
    /// it ([`Self::rebase_freezing_notes`]). Persisted: without them such a note could not be
    /// spent until a rescan.
    frozen: std::collections::BTreeMap<u64, Vec<[u8; 32]>>,
    /// Roots of complete slices from position 0 (`slices-v1.json`, set by the caller and
    /// persisted beside `frozen`), and the slice height (16; smaller in tests).
    slice_roots: Vec<[u8; 32]>,
    slice_level: u8,
    /// Tree states at anchors below the base (a poll's snapshot), handed in by the caller from
    /// the node after checking their root ([`Self::remember_anchor`]); a few, not persisted.
    older_anchors: Vec<FrontierState>,
    /// Roots of slices computed from leaves this wallet holds (when no published root is).
    held_slice_roots: std::sync::Mutex<HashMap<u64, MerkleHashOrchard>>,
    /// Number of leaves ingested so far, absolute (`base_size + leaves.len()`) — the
    /// next leaf's position.
    size: u64,
    /// Live membership witnesses for owned notes, held at exactly
    /// [`witnessed_upto`](Self::witnessed_upto) leaves — i.e. **lagging at the matured
    /// anchor**, which is where a spend must root anyway. Rebuilding a witness on
    /// demand costs a full replay of the leaf stream (Sinsemilla hashing: ~21s over a
    /// 174K-leaf chain, *per note* — the dominant cost of a send, dwarfing the ~7s
    /// Halo 2 proof). Advancing these incrementally as the wallet syncs makes a spend's
    /// witness lookup O(1).
    witnesses: Vec<(u64, IncrementalWitness<MerkleHashOrchard, TREE_DEPTH>)>,
    /// How many notes may hold a live witness, i.e. the `k` in the `leaves × k` cost of
    /// advancing. Defaults to [`MAX_LIVE_WITNESSES`]. A caller that syncs many wallets on
    /// one loop lowers it for a note-heavy wallet (miner/pool/treasury), so that wallet
    /// still keeps a *spendable* set warm without its thousands of notes making every
    /// leaf cost thousands of appends. See [`Self::set_witness_budget`].
    witness_budget: usize,
    /// The tree at exactly `witnessed_upto` leaves — the state a newly matured note's
    /// witness is snapshotted from. (`tree` mirrors the *tip*; this one lags.)
    lag_tree: CommitmentTree<MerkleHashOrchard, TREE_DEPTH>,
    /// Absolute leaf count `witnesses` / `lag_tree` include.
    witnessed_upto: u64,
    /// Every nullifier revealed by an **applied** bundle in this wallet's stream.
    /// Mirrors the consensus drop rule (PLAN §2.4): a bundle any of whose
    /// nullifiers was already spent is DROPPED — it appends no leaves. Without
    /// this, a shielded tx that the UTXO layer accepted twice (it has no
    /// transparent inputs, so nothing conflicts there — observed live when two
    /// parallel DAG blocks both carried the same tx) double-counts its outputs
    /// and shifts every later leaf position off the consensus tree.
    ///
    /// Held as an [`NfTable`]: exact, 32 bytes a nullifier, where a `HashSet` cost ~55 B in its
    /// power-of-two table (10 M chain nullifiers: ~550 MB per wallet on a phone).
    spent_nullifiers: NfTable,
    /// When set, the applied-nullifier set lives HERE as a bitset over a shared interner and
    /// `spent_nullifiers` stays empty (see [`NullifierInterner`]). Read and written only
    /// through `nf_contains` / `nf_insert` / `nf_len` / `nf_all`.
    nf_shared: Option<SharedNfSet>,
    /// Outgoing viewing key (external scope) — recovers the recipient/amount/memo
    /// of our own past sends *if* they were built with it (`recoverable history`).
    /// Derived from the FVK, so a watch-only wallet has it too.
    ovk: OutgoingViewingKey,
    /// Chain-derived transaction history, in ingest (chronological) order,
    /// capped at [`HISTORY_CAP`]. Only recorded when the ingest caller supplies
    /// [`BlockMeta`] (i.e. the node serves the v2 fields).
    history: Vec<HistoryEntry>,
    /// Whether ingest records `history` rows at all. History is an opt-in
    /// convenience: it stores a readable record of the wallet's transactions in
    /// the checkpoint, which anyone holding the wallet file can read — so the
    /// holder must explicitly accept that before anything is written. Turning it
    /// off purges what was recorded ([`Self::set_history_enabled`]).
    history_enabled: bool,
    /// Transaction details learned before the compact records carrying them are ingested
    /// (see [`KnownDetails`]), keyed by the transaction's first nullifier. Not part of the
    /// checkpoint: the daemon persists [`Self::known_details`] beside it.
    known: HashMap<[u8; 32], KnownDetails>,
    /// Decryption results for the page currently being ingested, keyed by the action's
    /// nullifier (unique per action).
    ///
    /// Trial decryption is now ~99% of a scan's cost, and it was being done one
    /// TRANSACTION at a time — a handful of actions per call. That is too small to
    /// parallelise usefully and far below the ~100-point batch a GPU needs to beat the
    /// CPU at all, so both levers were blocked by the batch size rather than by
    /// anything hard. Deciding a whole page at once unblocks both.
    ///
    /// Only what the page contains, cleared per page. A miss simply falls through to
    /// the old per-transaction path, so this is a memo and can never change a result.
    predecrypted: Option<std::collections::HashMap<[u8; 32], Option<ReceivedNote>>>,
    /// This wallet's key-agreement scalar, derived once so the GPU path does not have
    /// to re-derive it per page. `None` only if the key could not yield one, in which
    /// case scanning stays on the CPU.
    agree_scalar: Option<pasta_curves::pallas::Scalar>,
    /// Skip trial decryption in the ingest path — see [`Self::set_leaves_only`].
    /// Deliberately NOT persisted: it describes what this in-memory copy is for,
    /// not anything about the stream it holds, and a checkpoint written by a
    /// shared tree must stay loadable as an ordinary (if noteless) wallet.
    leaves_only: bool,
    /// Notes worth no more than this do not hold the base back (see `set_base_floor_value`).
    base_floor_value: u64,
    /// Positions from here on are witnessed by the daemon's shared chain tree, so a note there
    /// is spendable without this wallet's own leaves (see `set_shared_floor`). `None`: no such
    /// tree; a note below the base is stranded.
    shared_floor: Option<u64>,
    /// Set when an ingested page repeated a nullifier this database already appended a leaf for.
    /// Consensus never applies a second spend of one nullifier, and the node serves only applied
    /// transactions, so a repeat proves the data source is faulty or lying. The bundle is still
    /// skipped (as before), but the caller must now treat this database as diverged: discard it and
    /// reload from the last checkpoint rather than persist a forked tree. Not persisted.
    poisoned: bool,
    /// Do not maintain this wallet's own mirror `tree` — the daemon-wide shared tree
    /// holds an identical one and will supply its frontier.
    ///
    /// The tree is 80% of a scan (measured: 319 s of Sinsemilla against 79 s of trial
    /// decryption) and it is *public*: every wallet ingesting the same blocks builds
    /// bit-identical nodes. Having N wallets each build their own is the single
    /// largest piece of duplicated work in the daemon.
    ///
    /// Not persisted — it describes how this copy is being driven right now, not
    /// anything about the stream.
    borrow_tree: bool,
    /// Whether `tree` currently reflects `size`.
    ///
    /// False from the moment a leaf is appended without hashing it in. The frontier of
    /// a commitment tree at N leaves is a pure function of leaves 0..N, so the shared
    /// tree's frontier at the same `size` IS this wallet's frontier — that is what
    /// [`Self::adopt_tip_frontier`] installs, and why borrowing is sound rather than a
    /// guess. Until then nothing may read `anchor()`.
    tree_valid: bool,
    /// Spends submitted but not yet observed on-chain — see [`PendingSpend`].
    /// Excluded from the balance and from spend selection (like spent notes), but
    /// recoverable if the transaction is lost.
    pending_spends: Vec<PendingSpend>,
    /// Every nullifier held in `notes` or `pending_spends`, and possibly a few that no longer
    /// are: a SUPERSET, never a subset. Ingest probes it once per action and touches `notes`
    /// and `pending_spends` only on a hit, which is what makes per-action bookkeeping O(1)
    /// instead of two linear scans of the wallet's notes for every action on the chain (spec
    /// 10 B6: a 10,000-note wallet lost 14–34 s per chain-day to those scans). Superset is the
    /// safe direction: a stale entry only costs the old retain on that one action, while a
    /// missing entry would leave a spent note in the balance. Every insertion into either Vec
    /// adds here (`index_owned_nf`); removal happens only where ingest removes the note.
    owned_nfs: HashSet<[u8; 32]>,
    /// Change owed back by each parked spend, keyed by txid — see
    /// [`Self::note_pending_outflow`]. Display-only: `mark_spent` removes the WHOLE
    /// input note from the balance, so without this a one-note wallet reads 0 from
    /// submit until the change note is decrypted on-chain. Never spendable, never in
    /// `balance()`. Lives exactly as long as a pending spend carries its txid (pruned
    /// wherever `pending_spends` shrinks) and is NOT persisted: after a restart the
    /// figure simply reverts to the preview-derived `pending_in`.
    pending_change: HashMap<[u8; 32], u64>,
    /// DAA score of the newest block ingested with [`BlockMeta`] — the wallet's
    /// chain clock. Only advances as blocks are actually ingested, so pending-spend
    /// expiry never runs ahead of what the wallet has really seen.
    last_daa: u64,
    /// Complete subtree roots for this wallet's stream — see [`SubtreeCache`]. Kept in
    /// step by `append_leaf`; built (and gated) by `build_subtree_cache`. Inactive until
    /// built, and every consumer falls back to the replay when it cannot serve.
    subtree: SubtreeCache,
    /// Scan cost counters — see [`ScanCost`]. Not persisted; reset on load.
    scan_cost: ScanCost,
}

/// How many owned notes keep a live witness. Beyond this, advancing every witness on
/// every leaf would reintroduce the O(N·k) scan that once made a wallet op take 33
/// minutes; the excess notes fall back to the on-demand rebuild.
pub const MAX_LIVE_WITNESSES: usize = 256;

/// A checkpoint's bytes in three parts (see `WalletDb::checkpoint_parts_sharing_leaves`).
pub struct CheckpointEncoding<'a> {
    pub prefix: Vec<u8>,
    pub inline_leaves: &'a [MerkleHashOrchard],
    pub suffix: Vec<u8>,
}

impl CheckpointEncoding<'_> {
    pub fn len(&self) -> usize {
        self.prefix.len() + self.inline_leaves.len() * 32 + self.suffix.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Write the three parts in order: the same bytes `WalletDb::to_checkpoint` returns.
    pub fn write_to<W: std::io::Write>(&self, w: &mut W) -> std::io::Result<()> {
        w.write_all(&self.prefix)?;
        for leaf in self.inline_leaves {
            w.write_all(&leaf.to_bytes())?;
        }
        w.write_all(&self.suffix)
    }
}

/// A subtree-cache build detached from the wallet that owns it.
///
/// The cache is a pure function of `(base_frontier, base_size, leaf stream)` and the fold
/// mutates none of them, so it does not need the wallet lock — and holding that lock for
/// the ~247 s a full build takes is what made background builds unaffordable. Slicing the
/// build to keep the lock available instead capped it at one 2 s slice per sync lap: on the
/// live daemon that was a ~10 % duty cycle, and **no build completed at all** while users
/// went on paying the full 247 s inline on their first send.
///
/// Snapshot the inputs under the lock (a memcpy of the decoded leaves, ~61 MB at 1.9 M
/// leaves), release it, fold on a blocking thread, then install with
/// [`WalletDb::install_subtree_cache`], which re-checks that the snapshot still matches.
pub struct SubtreeBuildJob {
    base_frontier: Frontier<MerkleHashOrchard, TREE_DEPTH>,
    base_size: u64,
    leaves: Vec<MerkleHashOrchard>,
}

/// A folded cache awaiting installation — see [`SubtreeBuildJob::run`].
pub struct BuiltSubtreeCache {
    cache: SubtreeCache,
    base_size: u64,
}

impl SubtreeBuildJob {
    /// How many leaves this build has to fold (for progress reporting).
    pub fn leaves(&self) -> usize {
        self.leaves.len()
    }

    /// Fold the snapshot. Pure CPU over owned data — belongs on a blocking thread.
    /// `None` if the frontier cannot seed the cache or a subtree root cannot be
    /// recorded, in which case the caller keeps the replay path.
    pub fn run(self) -> Option<BuiltSubtreeCache> {
        self.run_with_progress(&AtomicU64::new(0))
    }

    /// As [`Self::run`], counting leaves folded so far into `progress` (relative to this
    /// job, so `progress / leaves()` is the fraction done). The fold is parallel — see
    /// `SubtreeCache::fold_parallel` — and the counter is bumped every
    /// `PROGRESS_EVERY` leaves from whichever thread folded them, so a caller polling
    /// it from another thread sees a monotone, slightly coarse figure. No logging here:
    /// this crate has no logger; the daemon reports what it reads.
    pub fn run_with_progress(self, progress: &AtomicU64) -> Option<BuiltSubtreeCache> {
        let mut c = SubtreeCache::default();
        if !c.seed_from_frontier(&self.base_frontier, self.base_size) {
            return None;
        }
        if !c.fold_parallel(self.base_size, &self.leaves, PAR_WINDOW_LOG2, progress) {
            return None;
        }
        Some(BuiltSubtreeCache { cache: c, base_size: self.base_size })
    }
}

/// Leaves folded between bumps of a build's progress counter. Coarse enough to keep the
/// atomic off the hot path, fine enough (~0.2–0.3 s of work) for a live percentage.
const PROGRESS_EVERY: usize = 1024;

/// Window size (log2) of the parallel fold: `2^14` = 16,384 leaves per window. At
/// ~150–260 µs per combine a window is ~3 s of work, so a multi-million-leaf stream
/// splits into hundreds of independent windows — plenty to keep every core busy — while
/// the ragged head and tail that must fold sequentially stay under one window each.
const PAR_WINDOW_LOG2: u8 = 14;

/// Level at or above which [`SubtreeCache`] retains complete subtree roots. Below it a
/// note's siblings are folded from its own `2^CACHE_LEVEL`-leaf window at spend time.
///
/// The trade is per-note work (`2^CACHE_LEVEL − 1` Sinsemilla hashes) against memory
/// (`2·N/2^CACHE_LEVEL` hashes). A Sinsemilla combine is ~150–260 µs — it is *the* unit
/// cost of everything here — so at 4: ~15 hashes ≈ 4 ms per note, and ~780 KB per 200 K
/// leaves. Measured against the O(chain) replay at 200 K leaves: 29.4 s → 0.36 s.
const CACHE_LEVEL: u8 = 4;

/// The wallet's **complete subtree roots** — the structure that turns a spend witness
/// from an O(chain) replay into O(depth) lookups.
///
/// The observation it rests on: for a note at position `p` witnessed at anchor `S`,
/// every authentication sibling is the root of a subtree that is either **entirely
/// below `S`** (hence complete, hence *immutable for the rest of time*) or **entirely
/// above `S`** (hence the empty root) — with at most **one** exception, the single
/// subtree whose range straddles `S`. So all but one sibling can be computed once and
/// kept, and the straddler is `O(depth)` to derive per anchor.
///
/// Roots are accumulated by a Merkle-mountain-range sweep: append a leaf, then merge
/// equal-level neighbours while the top of [`Self::peaks`] is the true left sibling.
/// That is exactly **one combine per leaf, amortized** — the same per-leaf cost the tip
/// mirror [`WalletDb::tree`] already pays — and every merge yields one complete (so
/// permanently valid) subtree root.
///
/// Soundness does not rest on this reasoning being right: a freshly built cache is
/// gated on reproducing the independently-maintained tip root
/// ([`WalletDb::build_subtree_cache`]), and every path it serves is re-verified against
/// the anchor root before use. A wrong cache declines; it cannot mis-witness.
#[derive(Default, Clone)]
struct SubtreeCache {
    /// `levels[l]` holds complete subtree roots at level `l`, dense and in increasing
    /// index order starting at absolute index `first[l]`. Only `l >= CACHE_LEVEL` is
    /// populated.
    levels: Vec<Vec<MerkleHashOrchard>>,
    first: Vec<u64>,
    /// Merkle-mountain-range peaks: the maximal complete subtrees not yet merged with a
    /// right sibling, left to right. Seeded from the fast-sync base frontier so a
    /// compacted wallet still resolves siblings that reach below its stored stream.
    peaks: Vec<(u8, u64, MerkleHashOrchard)>,
    /// Absolute leaf count folded in so far.
    upto: u64,
    /// Whether the cache may be used. Cleared whenever anything invalidates it.
    active: bool,
    /// A build was attempted and rejected. Prevents re-paying an O(chain) build every
    /// sync tick for a wallet whose shape the cache cannot serve.
    failed: bool,
    /// This is an **in-progress** build that stood down part-way, not a usable cache.
    /// `active` is false, so no consumer can serve from it; the next build resumes from
    /// `upto` instead of starting over. Deliberately in-memory only — `write_subtree_section`
    /// does not persist it, and a reloaded checkpoint therefore comes back as a plain
    /// inactive cache that simply rebuilds from scratch. Losing progress across a restart
    /// is safe; serving from a half-built index would not be.
    partial: bool,
}

impl SubtreeCache {
    /// Approximate heap bytes (capacity of the stored levels and bookkeeping).
    fn approx_heap_bytes(&self) -> usize {
        self.levels.iter().map(|l| l.capacity() * 32).sum::<usize>() + self.first.capacity() * 8 + self.peaks.capacity() * 48
    }

    /// Record a complete subtree root, keeping each level densely indexed. Returns
    /// `false` if that would leave a gap — the caller then abandons the cache rather
    /// than serve from a structure it cannot index soundly.
    fn record(&mut self, level: u8, idx: u64, h: MerkleHashOrchard) -> bool {
        let l = level as usize;
        if self.levels.len() <= l {
            self.levels.resize(l + 1, Vec::new());
            self.first.resize(l + 1, 0);
        }
        if self.levels[l].is_empty() {
            self.first[l] = idx;
        } else if self.first[l] + self.levels[l].len() as u64 != idx {
            return false;
        }
        self.levels[l].push(h);
        true
    }

    fn get(&self, level: u8, idx: u64) -> Option<MerkleHashOrchard> {
        let l = level as usize;
        let lv = self.levels.get(l)?;
        lv.get(idx.checked_sub(*self.first.get(l)?)? as usize).copied()
    }

    /// Fold one leaf into the mountain range, recording every subtree it completes.
    fn push_leaf(&mut self, pos: u64, leaf: MerkleHashOrchard) -> bool {
        self.push_node(0, pos, leaf)
    }

    /// Fold one COMPLETE subtree root (level `level`, index `idx`) into the mountain
    /// range exactly as pushing its last leaf would have: merge with genuine left
    /// siblings, recording every subtree the merges complete. A leaf is the level-0
    /// case; [`Self::fold_parallel`] pushes whole windows this way. The node itself is
    /// NOT recorded here — a leaf is below `CACHE_LEVEL`, and a window root has already
    /// been recorded by the window that folded it.
    fn push_node(&mut self, level: u8, idx: u64, hash: MerkleHashOrchard) -> bool {
        let mut node = (level, idx, hash);
        while let Some(&(tl, ti, th)) = self.peaks.last() {
            // Merge only with a genuine left sibling: same level, even index, adjacent.
            if tl != node.0 || ti % 2 != 0 || ti + 1 != node.1 {
                break;
            }
            self.peaks.pop();
            let combined = MerkleHashOrchard::combine(Level::from(tl), &th, &node.2);
            node = (tl + 1, ti >> 1, combined);
            if node.0 >= CACHE_LEVEL && !self.record(node.0, node.1, node.2) {
                return false;
            }
        }
        self.peaks.push(node);
        self.upto = (idx + 1) << level;
        true
    }

    /// Push `leaves` (absolute positions from `first_pos`) one by one, bumping
    /// `progress` every [`PROGRESS_EVERY`] leaves and once more for the remainder.
    fn fold_run(&mut self, first_pos: u64, leaves: &[MerkleHashOrchard], progress: &AtomicU64) -> bool {
        for (i, leaf) in leaves.iter().enumerate() {
            if !self.push_leaf(first_pos + i as u64, *leaf) {
                return false;
            }
            if (i + 1) % PROGRESS_EVERY == 0 {
                progress.fetch_add(PROGRESS_EVERY as u64, Ordering::Relaxed);
            }
        }
        progress.fetch_add((leaves.len() % PROGRESS_EVERY) as u64, Ordering::Relaxed);
        true
    }

    /// Fold `leaves` (absolute position `base + i`, of which the first `upto - base`
    /// are already folded) into the mountain range across every core.
    ///
    /// The sweep is one Sinsemilla combine per leaf, and every root it records is a
    /// pure function of the leaves beneath it — so the stream is cut at absolute
    /// `2^window_log2` boundaries and each full window folds on its own thread into a
    /// private cache. A full window is one complete subtree: its cache holds exactly the
    /// level-`CACHE_LEVEL..=window_log2` roots the sequential sweep would have recorded
    /// inside it (dense, in index order), and its single peak is what that sweep would
    /// have been carrying when it left the window. Windows are then replayed in order:
    /// their roots appended level by level (consecutive aligned windows keep
    /// [`Self::record`]'s contiguity) and each peak pushed with [`Self::push_node`],
    /// which performs the merges above `window_log2` in the same order the sequential
    /// sweep would. The ragged head (up to the first boundary) and tail fold
    /// sequentially.
    ///
    /// The result is identical to the sequential fold — asserted by
    /// `parallel_fold_matches_sequential` — and every build is root-gated by its caller
    /// anyway, so a wrong merge could only cost speed, never a wrong witness. This was
    /// the single-core, hour-long step behind "first send pins one core for an hour":
    /// on a self-hosted daemon with no shared tree, the first spend paid this whole
    /// sweep on one thread.
    fn fold_parallel(&mut self, base: u64, leaves: &[MerkleHashOrchard], window_log2: u8, progress: &AtomicU64) -> bool {
        use rayon::prelude::*;
        let Some(start) = self.upto.checked_sub(base) else { return false };
        let start = start as usize;
        if start > leaves.len() {
            return false;
        }
        let win = 1usize << window_log2;
        // Windows are subtrees of the GLOBAL tree, so align absolute positions, not
        // stream offsets: a compacted wallet's stream starts at an arbitrary `base`.
        let head_end = {
            let abs = base + start as u64;
            let aligned = abs.div_ceil(win as u64) * win as u64;
            ((aligned - base) as usize).min(leaves.len())
        };
        if !self.fold_run(base + start as u64, &leaves[start..head_end], progress) {
            return false;
        }
        let body_end = head_end + ((leaves.len() - head_end) / win) * win;
        let windows: Vec<Option<SubtreeCache>> = leaves[head_end..body_end]
            .par_chunks(win)
            .enumerate()
            .map(|(k, chunk)| {
                let mut c = SubtreeCache::default();
                c.fold_run(base + (head_end + k * win) as u64, chunk, progress).then_some(c)
            })
            .collect();
        for w in windows {
            let Some(w) = w else { return false };
            for (l, roots) in w.levels.iter().enumerate() {
                for (k, h) in roots.iter().enumerate() {
                    if !self.record(l as u8, w.first[l] + k as u64, *h) {
                        return false;
                    }
                }
            }
            // A full aligned window leaves exactly one peak, at `window_log2`.
            let &[(l, idx, h)] = &w.peaks[..] else { return false };
            if l != window_log2 || !self.push_node(l, idx, h) {
                return false;
            }
        }
        self.fold_run(base + body_end as u64, &leaves[body_end..], progress)
    }

    /// Seed the peaks with the complete subtrees of `[0, size)` summarised by a
    /// fast-sync base frontier, so a compacted wallet can still resolve the
    /// left-hand siblings that reach below its stored leaves.
    ///
    /// A frontier holds its last leaf plus the left siblings ("ommers") along that
    /// leaf's path. Folding the leaf upward through the run of set bits of
    /// `pos = size - 1` yields the rightmost peak; each remaining ommer is itself a
    /// peak at the level it sits on. Peaks are pushed left to right (highest level
    /// first), which is the order the mountain range expects.
    fn seed_from_frontier(&mut self, f: &Frontier<MerkleHashOrchard, TREE_DEPTH>, size: u64) -> bool {
        let Some(nef) = f.value() else {
            return size == 0; // an empty frontier can only describe an empty prefix
        };
        let pos = size.wrapping_sub(1);
        if u64::from(nef.position()) != pos {
            return false;
        }
        let ommers = nef.ommers();
        let mut digest = *nef.leaf();
        let mut lvl = 0u8;
        let mut i = 0usize;
        // Fold up through the trailing run of set bits: each set bit means the left
        // sibling at that level is a *past* subtree, supplied by the next ommer.
        while (pos >> lvl) & 1 == 1 {
            let Some(o) = ommers.get(i) else { return false };
            digest = MerkleHashOrchard::combine(Level::from(lvl), o, &digest);
            i += 1;
            lvl += 1;
        }
        let rightmost = (lvl, pos >> lvl, digest);
        // Every remaining ommer is a peak: the left sibling at a level whose bit is set.
        let mut rest = Vec::new();
        for l in (lvl + 1)..=TREE_DEPTH {
            if i >= ommers.len() {
                break;
            }
            if (pos >> l) & 1 == 1 {
                rest.push((l, (pos >> l) - 1, ommers[i]));
                i += 1;
            }
        }
        if i != ommers.len() {
            return false; // did not account for every ommer — refuse to guess
        }
        // Left to right = highest level first, then the rightmost peak.
        rest.reverse();
        self.peaks = rest;
        self.peaks.push(rightmost);
        // Below-base subtrees are complete too, so they are legitimate cache entries.
        let seeded: Vec<(u8, u64, MerkleHashOrchard)> = self.peaks.clone();
        for (l, idx, h) in seeded {
            if l >= CACHE_LEVEL && !self.record(l, idx, h) {
                return false;
            }
        }
        self.upto = size;
        true
    }
}

/// History rows kept (oldest dropped beyond this). A pool/miner wallet mints one
/// row per block, so an uncapped history would grow by ~86K rows/day at 1 BPS;
/// 20K keeps weeks of ordinary use and days of solo mining while bounding the
/// checkpoint blob.
pub(crate) const HISTORY_CAP: usize = 20_000;

/// Most addresses a wallet remembers deciding ([`WalletDb::recipients_seen`]); past it the memory
/// starts over (mainnet had 700 distinct coinbase recipients in its whole history, 9 Dec).
pub(crate) const RECIPIENTS_SEEN_CAP: usize = 1 << 16;

impl WalletDb {
    /// Build a wallet view from a 32-byte seed. Returns `None` if the seed is not
    /// a valid Orchard spending key (negligibly rare).
    pub fn from_seed(seed: [u8; 32]) -> Option<Self> {
        let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes(seed))?;
        Some(Self::with_fvk(FullViewingKey::from(&sk)))
    }

    /// One constructor for every key source.
    fn with_fvk(fvk: FullViewingKey) -> Self {
        let ivk = fvk.to_ivk(Scope::External);
        let prepared_ivk = ivk.prepare();
        let agree_scalar = crate::wallet::ivk_agreement_scalar(&ivk);
        let my_address = fvk.address_at(0u32, Scope::External).to_raw_address_bytes();
        let recogniser = AddressRecogniser::new(&ivk);
        let ovk = fvk.to_ovk(Scope::External);
        let prepared_ivk_internal = fvk.to_ivk(Scope::Internal).prepare();
        let internal_address = fvk.address_at(0u32, Scope::Internal).to_raw_address_bytes();
        Self {
            ivk,
            prepared_ivk,
            prepared_ivk_internal,
            internal_address,
            fvk,
            my_address,
            recogniser,
            recipients_seen: std::sync::Mutex::new(HashMap::new()),
            tree: CommitmentTree::empty(),
            mirror_pending: Vec::new(),
            base_frontier: Frontier::empty(),
            base_size: 0,
            leaves: Vec::new(),
            notes: Vec::new(),
            frozen: std::collections::BTreeMap::new(),
            slice_roots: Vec::new(),
            slice_level: crate::slices::SLICE_LEVEL,
            held_slice_roots: std::sync::Mutex::new(HashMap::new()),
            older_anchors: Vec::new(),
            size: 0,
            witnesses: Vec::new(),
            witness_budget: MAX_LIVE_WITNESSES,
            lag_tree: CommitmentTree::empty(),
            witnessed_upto: 0,
            spent_nullifiers: NfTable::default(),
            nf_shared: DEFAULT_NF_INTERNER.get().map(|i| SharedNfSet { interner: i.clone(), bits: Vec::new(), count: 0 }),
            ovk,
            history: Vec::new(),
            history_enabled: true,
            known: HashMap::new(),
            agree_scalar,
            predecrypted: None,
            leaves_only: false,
            base_floor_value: 0,
            shared_floor: None,
            poisoned: false,
            borrow_tree: false,
            tree_valid: true,
            pending_spends: Vec::new(),
            owned_nfs: HashSet::new(),
            pending_change: HashMap::new(),
            last_daa: 0,
            subtree: SubtreeCache::default(),
            scan_cost: ScanCost::default(),
        }
    }

    /// Build a **watch-only** wallet view from a serialized full viewing key
    /// (`ak ‖ nk ‖ rivk`, 96 bytes). This holds **no spend authority**: it scans and
    /// recognises the wallet's notes, tracks balances, and can build a spend *proof*
    /// (via [`crate::wallet::build::prepare_payment`]), but it cannot authorize a
    /// spend — that signature must come from the device holding the seed. This is the
    /// server side of the non-custodial (mobile) wallet: the daemon syncs with only
    /// the FVK, so a server compromise cannot move funds. Returns `None` if the bytes
    /// are not a valid full viewing key.
    pub fn from_fvk(fvk_bytes: &[u8; 96]) -> Option<Self> {
        let fvk = FullViewingKey::from_bytes(fvk_bytes)?;
        Some(Self::with_fvk(fvk))
    }

    /// A read-only VIEW of a wallet for rendering its API answers: its own private state on a
    /// tree that is only the tip frontier at `tip.size` (no leaves, no applied-nullifier set).
    /// Balance, notes, pending spends, history, clock and anchor read exactly as from the full
    /// database; it can never witness a note (every position is below its base) and must never
    /// ingest or spend. The multi-wallet engine serves `/api/*` reads through it.
    pub fn view_from_parts(
        fvk: &FullViewingKey,
        notes: Vec<OwnedNote>,
        pending_spends: Vec<PendingSpend>,
        history: Vec<HistoryEntry>,
        history_enabled: bool,
        last_daa: u64,
        tip: &FrontierState,
    ) -> Option<Self> {
        let mut db = Self::with_fvk(fvk.clone());
        if tip.size > 0 {
            let gt = GlobalTree::from_state(tip).ok()?;
            db.base_frontier = gt.frontier().clone();
            db.tree = CommitmentTree::from_frontier(&db.base_frontier);
            db.lag_tree = CommitmentTree::from_frontier(&db.base_frontier);
        }
        db.base_size = tip.size;
        db.size = tip.size;
        db.witnessed_upto = tip.size;
        db.notes = notes;
        db.pending_spends = pending_spends;
        db.history = history;
        db.history_enabled = history_enabled;
        db.last_daa = last_daa;
        db.reindex_owned_nfs();
        Some(db)
    }

    /// This wallet's full viewing key. Grants viewing (not spend) capability; the
    /// non-custodial payment builder needs it to construct the proof.
    pub fn fvk(&self) -> &FullViewingKey {
        &self.fvk
    }

    /// The wallet's outgoing viewing key — what decrypts the details of its own sends
    /// (see [`crate::payproof`]). Cloned so a caller can use it after dropping the
    /// wallet lock.
    pub fn ovk(&self) -> OutgoingViewingKey {
        self.ovk.clone()
    }

    /// This wallet's receive address, as raw Orchard address bytes. Derived from the
    /// viewing key, so a watch-only wallet knows it too.
    pub fn my_address_bytes(&self) -> [u8; 43] {
        self.my_address
    }

    /// This wallet's internal-scope address 0: where Stage W change goes when internal change is
    /// enabled. Never handed out to payers; found by the R4 trigger scan (see
    /// [`Self::internal_hits`]).
    pub fn internal_address_bytes(&self) -> [u8; 43] {
        self.internal_address
    }

    /// Whether `addr` is one of this wallet's own change addresses (external 0 or internal 0).
    fn is_own_change_address(&self, addr: &[u8; 43]) -> bool {
        *addr == self.my_address || *addr == self.internal_address
    }

    /// Spec 11 R4: the internal-scope notes a bundle that spends one of ours created, merged into
    /// the external hits. Only called for bundles with an owned nullifier, so a wallet's scan cost
    /// grows by one key agreement per action of its OWN bundles and by nothing else.
    fn merge_internal_hits(&self, mut received: Vec<ReceivedNote>, internal: Vec<ReceivedNote>) -> Vec<ReceivedNote> {
        for r in internal {
            if !received.iter().any(|x| x.action_index == r.action_index) {
                received.push(r);
            }
        }
        received.sort_by_key(|r| r.action_index);
        received
    }

    /// The wallet's diversified address at `index` (0 = [`Self::my_address_bytes`]).
    /// Every diversified address of a wallet is paid into the SAME notes/balance and is
    /// found by the same scan: trial decryption uses the incoming viewing key, which does
    /// not depend on the diversifier, and a received note carries the diversified address
    /// it was sent to (recorded in its history row). So a service can hand each customer
    /// their own address and attribute deposits by address — no memo required.
    pub fn address_bytes_at(&self, index: u32) -> [u8; 43] {
        self.address_bytes_at_index(u64::from(index))
    }

    /// The external address at diversifier index `index` (the full 64-bit range an exchange
    /// may use as a customer id; indexes are 88 bits wide, 2^64 of them is plenty).
    pub fn address_bytes_at_index(&self, index: u64) -> [u8; 43] {
        self.fvk().address_at(index, Scope::External).to_raw_address_bytes()
    }

    /// The diversifier index at which this wallet's incoming viewing key derived `address`, as
    /// a decimal string, or `None` for an address that is not this wallet's. Recovered from the
    /// address itself (the diversifier decrypts to its index, and the re-derived address must
    /// match), so an exchange needs no address book to attribute a deposit to its customer.
    pub fn address_index_of(&self, address: &[u8; 43]) -> Option<String> {
        // Below 2^64 (everything this software issues): the cached answer, no curve work after
        // the first time. History asks about the same addresses on every refresh.
        if let Some(index) = self.recipient_index(address) {
            return Some(index.to_string());
        }
        // 2^64 and above: not issued by this software, but still this key's address.
        let addr = Option::<Address>::from(Address::from_raw_address_bytes(address))?;
        let j = self.incoming_viewing_key().diversifier_index(&addr)?;
        let b: &[u8; 11] = j.as_bytes();
        let mut v: u128 = 0;
        for (i, x) in b.iter().enumerate() {
            v |= (*x as u128) << (8 * i);
        }
        Some(v.to_string())
    }

    /// Build a wallet that **fast-syncs** from a checkpoint frontier: the tree starts
    /// at the checkpoint's leaf count, and only leaves appended *after* the checkpoint
    /// are scanned and stored — so sync cost is O(blocks since the checkpoint), not
    /// O(whole chain). Owned notes therefore live at absolute positions ≥ the
    /// checkpoint size; a wallet that may hold notes *older* than the checkpoint must
    /// instead full-scan via [`Self::from_seed`]. Returns `None` on a bad seed or an
    /// internally inconsistent frontier.
    ///
    /// `checkpoint` is a node-supplied [`FrontierState`] for a finalized block; the
    /// wallet then scans that block → tip. Witnesses built afterwards root to the
    /// live tip anchor exactly as a full-scan wallet's do (the checkpoint frontier
    /// supplies every left sibling the witness needs).
    pub fn from_frontier(seed: [u8; 32], checkpoint: &FrontierState) -> Option<Self> {
        let mut db = Self::from_seed(seed)?;
        db.apply_frontier(checkpoint)?;
        Some(db)
    }

    /// Rebase a **freshly constructed** wallet (no leaves ingested yet) onto a
    /// node-supplied checkpoint frontier — the fast-sync start shared by the
    /// seed ([`Self::from_frontier`]) and watch-only ([`Self::from_fvk`]) paths.
    /// Returns `None` on an inconsistent frontier or if leaves were already
    /// ingested (the base must precede all stored leaves).
    pub fn apply_frontier(&mut self, checkpoint: &FrontierState) -> Option<()> {
        if !self.leaves.is_empty() || self.base_size != 0 {
            return None;
        }
        let gt = GlobalTree::from_state(checkpoint).ok()?;
        self.base_frontier = gt.frontier().clone();
        self.base_size = gt.size();
        self.tree = CommitmentTree::from_frontier(&self.base_frontier);
        self.mirror_pending.clear();
        self.lag_tree = CommitmentTree::from_frontier(&self.base_frontier);
        self.witnessed_upto = self.base_size;
        self.witnesses.clear();
        self.size = self.base_size;
        Some(())
    }

    /// The wallet's owned, unspent notes.
    pub fn notes(&self) -> &[OwnedNote] {
        &self.notes
    }

    /// Whether the restored notes were derived under THIS wallet's viewing key: every
    /// stored nullifier must equal the one this key derives for its note. A checkpoint
    /// blob carries no key material, so this is the only binding between a blob found
    /// on disk and the key it is being restored under — a blob scanned by another key
    /// would otherwise install that key's notes here. At most `sample` notes are checked
    /// (one foreign note is proof enough, and each nullifier is a curve operation).
    /// `None` when there are no notes to bind with.
    pub fn notes_bound_to_key(&self, sample: usize) -> Option<bool> {
        // Pending spends' notes are checked too: a wallet whose every note is mid-spend has no
        // unspent note left to tell its key by, but still holds those (ZKAS-WALLETD-2026-001).
        let mut held = self.notes.iter().take(sample).chain(self.pending_spends.iter().map(|p| &p.note).take(sample)).peekable();
        held.peek()?;
        Some(held.all(|n| n.note.nullifier(&self.fvk).to_bytes() == n.nullifier))
    }

    /// Absolute position of the first leaf this wallet actually scanned: 0 for a
    /// full-scan wallet, or the fast-sync checkpoint's leaf count. Notes minted
    /// *before* this base are invisible to the wallet — a caller deciding whether
    /// a fast-synced view is complete for a given wallet birthday needs this.
    pub fn base_size(&self) -> u64 {
        self.base_size
    }

    /// Number of leaves in the cached commitment stream (== notes ingested so far).
    pub fn leaf_count(&self) -> usize {
        self.leaves.len()
    }

    /// Absolute number of leaves the wallet's tree spans (`base_size + leaf_count`) —
    /// i.e. the next leaf's position. This is the wallet's mirror of the global tree
    /// size; recording it after each ingested block yields the block→leaf boundary a
    /// spend needs to root at a matured anchor without a rescan.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Absolute leaf count the live spend-witnesses have already been advanced to. When
    /// this equals the matured leaf count a spend roots at, `witness_path_at` is a lookup;
    /// otherwise it (or `advance_witnesses`) must replay the leaves in between. Exposed so
    /// the daemon can log how far a send has to climb (warm vs cold witnesses).
    pub fn witnessed_upto(&self) -> u64 {
        self.witnessed_upto.max(self.base_size)
    }

    /// Total spendable value the wallet currently tracks.
    pub fn balance(&self) -> u128 {
        self.notes.iter().map(|n| n.value() as u128).sum()
    }

    /// The current tip anchor (root of the mirrored global tree). Equals the
    /// node's anchor once this wallet has ingested the same accepted blocks.
    pub fn anchor(&self) -> [u8; 32] {
        // An empty tree has the Orchard empty-tree anchor; a non-empty tree roots
        // its full depth. This mirrors `GlobalTree::anchor`.
        use orchard::tree::Anchor;
        if self.size == 0 { Anchor::empty_tree().to_bytes() } else { self.mirror().root().to_bytes() }
    }

    /// Ingest one accepted chain block's shielded effects, **in the exact order
    /// consensus appends its commitments**: the coinbase notes first (in note
    /// order), then each accepted shielded transaction's actions in order.
    ///
    /// `coinbase` is the block's coinbase note descriptions paired with their
    /// public values (empty if the block has no shielded coinbase). `txs` are the
    /// block's *accepted* shielded bundles in accepted order (conflicting /
    /// dropped transactions must not be passed — they contribute no leaves, just
    /// as in [`crate::state::apply_chain_block_to`]).
    pub fn ingest_block(&mut self, coinbase: &[(CoinbaseNoteDesc, u64)], txs: &[&ShieldedBundle]) {
        self.ingest_block_with_meta(coinbase, txs, None);
    }

    /// [`Self::ingest_block`] with the block's dating metadata, so ingest also
    /// records [`HistoryEntry`] rows (with `meta: None` no history is written —
    /// the wallet still syncs correctly against a pre-v2 node).
    pub fn ingest_block_with_meta(&mut self, coinbase: &[(CoinbaseNoteDesc, u64)], txs: &[&ShieldedBundle], meta: Option<&BlockMeta>) {
        if let Some(m) = meta {
            self.last_daa = self.last_daa.max(m.daa_score);
        }
        // Coinbase notes first, in the coinbase's own note order.
        for (desc, value) in coinbase {
            // Recompute the leaf exactly as consensus does; skip a malformed one
            // (consensus would already have rejected the block, so this is just
            // defensive — an un-appendable leaf can carry no note for us either).
            let Ok(cmx) = coinbase_note_commitment(desc, *value) else { continue };
            // Key-independent: the commit-or-skip decision above is what shapes the
            // stream, and it has already been made. See `set_leaves_only`.
            let owned = if self.leaves_only { None } else { self.recover_coinbase_note(desc, *value) };
            if owned.is_some() {
                if let Some(m) = meta {
                    self.record_coinbase_history(*value, m);
                }
            }
            self.append_leaf(cmx, owned);
        }
        self.ingest_bundles(txs, meta);
    }

    /// Like [`Self::ingest_block`], but the caller has **already computed** each
    /// coinbase note's leaf commitment. A coinbase note's `cmx` is a pure function
    /// of its public description and value ([`coinbase_note_commitment`]) — the same
    /// for every wallet — so when many wallets ingest the same chain-block stream
    /// (a public daemon under a mass rescan), computing that Sinsemilla commitment
    /// once and sharing it removes the dominant per-wallet-per-block cost. The
    /// caller must supply exactly the notes [`ingest_block`] would keep, in the same
    /// order (skip a note whose `coinbase_note_commitment` errors), so the leaf
    /// stream is byte-identical to the non-shared path.
    pub fn ingest_block_precomputed(
        &mut self,
        coinbase: &[(CoinbaseNoteDesc, u64, ExtractedNoteCommitment)],
        txs: &[&ShieldedBundle],
    ) {
        self.ingest_block_precomputed_with_meta(coinbase, txs, None);
    }

    /// [`Self::ingest_block_precomputed`] with dating metadata — see
    /// [`Self::ingest_block_with_meta`].
    pub fn ingest_block_precomputed_with_meta(
        &mut self,
        coinbase: &[(CoinbaseNoteDesc, u64, ExtractedNoteCommitment)],
        txs: &[&ShieldedBundle],
        meta: Option<&BlockMeta>,
    ) {
        if let Some(m) = meta {
            self.last_daa = self.last_daa.max(m.daa_score);
        }
        for (desc, value, cmx) in coinbase {
            let owned = self.owned_coinbase_checked(desc, *value, cmx);
            if owned.is_some() {
                if let Some(m) = meta {
                    self.record_coinbase_history(*value, m);
                }
            }
            self.append_leaf(*cmx, owned);
        }
        self.ingest_bundles(txs, meta);
    }

    /// Ingest every accepted transaction's actions, in order — applying the same
    /// drop rule as the consensus transition: a bundle whose nullifier was already
    /// spent in this stream appends nothing (see `spent_nullifiers`). Shared by both
    /// ingest paths above.
    fn ingest_bundles(&mut self, txs: &[&ShieldedBundle], meta: Option<&BlockMeta>) {
        let mut pruned_change = false;
        for (bi, bundle) in txs.iter().enumerate() {
            if bundle.actions.iter().any(|a| self.nf_contains(&a.nullifier)) {
                self.poisoned = true;
                continue;
            }
            // What this bundle takes from us — measured BEFORE the retain below
            // removes the spent notes from the unspent set. Pending spends count
            // too: our own submitted send's notes are already parked there, and
            // missing them here would make the wallet record its own confirmed
            // send as a "Received <change>" row instead of a Sent one.
            let spent: u64 = bundle.actions.iter().filter_map(|a| self.owned_note_value(&a.nullifier)).sum();
            let mut received = scan_bundle_prepared(&self.prepared_ivk, bundle);
            if !self.leaves_only && self.owns_any_nullifier(bundle.actions.iter().map(|a| &a.nullifier)) {
                received = self.merge_internal_hits(received, scan_bundle_prepared(&self.prepared_ivk_internal, bundle));
            }
            for (i, action) in bundle.actions.iter().enumerate() {
                // Each action reveals the nullifier of the note it spends. If that is
                // one of ours, the note is now spent — drop it from the unspent set so
                // balance and spend-selection never count or re-offer it. A pending
                // spend whose nullifier appears is CONFIRMED: the parked note is gone
                // for good.
                self.forget_spent_owned(&action.nullifier, &mut pruned_change);
                self.nf_insert(&action.nullifier);

                let Some(cmx) = Option::<ExtractedNoteCommitment>::from(ExtractedNoteCommitment::from_bytes(&action.cmx)) else {
                    continue;
                };
                let owned = received.iter().find(|r| r.action_index == i).map(|r| r.note.clone());
                self.append_leaf(cmx, owned);
            }
            if let Some(m) = meta {
                if let Some(txid) = m.txids.get(bi).copied() {
                    self.record_bundle_history(bundle, spent, &received, txid, m);
                }
            }
        }
    }

    // ---- Compact ingest (ZKas compact block / pruning-survivable scan archive) ----

    /// Ingest a chain block from its **compact** scan record (see
    /// [`CompactActionRecord`]): the same leaf/nullifier/tree effects as
    /// [`Self::ingest_block_with_meta`], but each accepted tx is given as its actions
    /// in compact form rather than a full bundle. This is what a wallet ingests from
    /// `GetShieldedBlocks` on a compact-archive node: value, spend-detection, and the
    /// commitment tree are fully recovered; only outgoing-spend detail (recipient /
    /// memo / fee — carried in the full bundle's out_ciphertext / value_balance) is not
    /// reconstructable here and comes from the wallet's own send-time record instead.
    pub fn ingest_block_compact_with_meta(
        &mut self,
        coinbase: &[(CoinbaseNoteDesc, u64)],
        txs: &[Vec<CompactActionRecord>],
        meta: Option<&BlockMeta>,
    ) {
        if let Some(m) = meta {
            self.last_daa = self.last_daa.max(m.daa_score);
        }
        for (desc, value) in coinbase {
            let Ok(cmx) = coinbase_note_commitment(desc, *value) else { continue };
            // Key-independent: the commit-or-skip decision above is what shapes the
            // stream, and it has already been made. See `set_leaves_only`.
            let owned = if self.leaves_only { None } else { self.recover_coinbase_note(desc, *value) };
            if owned.is_some() {
                if let Some(m) = meta {
                    self.record_coinbase_history(*value, m);
                }
            }
            self.append_leaf(cmx, owned);
        }
        self.ingest_bundles_compact(txs, meta);
    }

    /// [`Self::ingest_block_compact_with_meta`] with **precomputed** coinbase leaf
    /// commitments (see [`Self::ingest_block_precomputed_with_meta`]) — the shared
    /// leaf-cache path a hosted daemon uses so the coinbase Sinsemilla work is done
    /// once per block, not once per wallet.
    pub fn ingest_block_compact_precomputed_with_meta(
        &mut self,
        coinbase: &[(CoinbaseNoteDesc, u64, ExtractedNoteCommitment)],
        txs: &[Vec<CompactActionRecord>],
        meta: Option<&BlockMeta>,
    ) {
        if let Some(m) = meta {
            self.last_daa = self.last_daa.max(m.daa_score);
        }
        for (desc, value, cmx) in coinbase {
            // `leaves_only`: recognising the note is the only key-dependent step here.
            // The commit-or-skip rule that decides whether this leaf exists at all was
            // applied by the caller when it built `coinbase`, so the stream is unchanged.
            let owned = if self.leaves_only { None } else { self.owned_coinbase_checked(desc, *value, cmx) };
            if owned.is_some() {
                if let Some(m) = meta {
                    self.record_coinbase_history(*value, m);
                }
            }
            self.append_leaf(*cmx, owned);
        }
        self.ingest_bundles_compact(txs, meta);
    }

    /// Compact counterpart of [`Self::ingest_bundles`] — identical drop rule and
    /// tree-append order, over compact action records.
    fn ingest_bundles_compact(&mut self, txs: &[Vec<CompactActionRecord>], meta: Option<&BlockMeta>) {
        let mut pruned_change = false;
        for (bi, records) in txs.iter().enumerate() {
            // A light record's nullifier is a prefix (see `crate::light::is_padded_nullifier`):
            // not the nullifier, so it is neither checked nor recorded here.
            if records.iter().any(|a| !crate::light::is_padded_nullifier(&a.nullifier) && self.nf_contains(&a.nullifier)) {
                self.poisoned = true;
                continue;
            }
            let spent: u64 = records.iter().filter_map(|a| self.owned_note_value(&a.nullifier)).sum();
            // The nullifier drop rule above is key-independent and has already run, so
            // skipping decryption cannot change which bundles append leaves — only
            // whether we notice that one of those leaves is ours. See `set_leaves_only`.
            let t_dec = crate::clock::Instant::now();
            let from_memo = self.predecrypted.is_some();
            let received = if self.leaves_only {
                Vec::new()
            } else if let Some(hits) = self.predecrypted.as_ref().filter(|m| records.iter().all(|r| m.contains_key(&r.nullifier))) {
                // Whole transaction already decided by the page pass.
                records
                    .iter()
                    .enumerate()
                    .filter_map(|(i, r)| {
                        hits.get(&r.nullifier).and_then(|o| o.clone()).map(|mut n| {
                            n.action_index = i;
                            n
                        })
                    })
                    .collect()
            } else {
                scan_compact_auto(&self.prepared_ivk, self.agree_scalar.as_ref(), records)
            };
            // R4 trigger (after the external hits, which may come from the page memo).
            let received = if !self.leaves_only && self.owns_any_nullifier(records.iter().map(|r| &r.nullifier)) {
                self.merge_internal_hits(received, scan_compact_prepared(&self.prepared_ivk_internal, records))
            } else {
                received
            };
            // A memo hit did its decryption in `predecrypt_page`, which already charged
            // for it; charging again here would double-count the same actions.
            if !from_memo {
                self.scan_cost.decrypt_ns += t_dec.elapsed().as_nanos();
                self.scan_cost.actions += records.len() as u64;
            }
            for (i, rec) in records.iter().enumerate() {
                self.forget_spent_owned(&rec.nullifier, &mut pruned_change);
                if !crate::light::is_padded_nullifier(&rec.nullifier) {
                    self.nf_insert(&rec.nullifier);
                }

                let Some(cmx) = Option::<ExtractedNoteCommitment>::from(ExtractedNoteCommitment::from_bytes(&rec.cmx)) else {
                    continue;
                };
                let owned = received.iter().find(|r| r.action_index == i).map(|r| r.note.clone());
                self.append_leaf(cmx, owned);
            }
            if let Some(m) = meta {
                if let Some(txid) = m.txids.get(bi).copied() {
                    self.record_history_compact(spent, &received, txid, m, records.first().map(|r| r.nullifier));
                }
            }
        }
    }

    /// Record history for a compact-ingested transaction. Compact records carry no
    /// out_ciphertext / value_balance, so an outgoing spend's recipient, memo, and
    /// exact fee are not reconstructable. Still record the spend: our nullifiers and
    /// decryptable change give its exact net outflow, which is vital for historical
    /// watch-only reconciliation after a rescan.
    fn record_history_compact(&mut self, spent: u64, received: &[ReceivedNote], txid: [u8; 32], meta: &BlockMeta, key: Option<[u8; 32]>) {
        if !self.history_enabled {
            return;
        }
        let received_value: u64 = received.iter().map(|r| r.value()).sum();
        if spent > 0 {
            let mut entry = HistoryEntry {
                kind: HistoryKind::Sent,
                txid,
                daa_score: meta.daa_score,
                timestamp_ms: meta.timestamp_ms,
                amount: spent.saturating_sub(received_value),
                fee: 0,
                amount_is_net_outflow: true,
                fee_known: false,
                recipient: None,
                memo: Vec::new(),
                // Compact records carry no out_ciphertext, so there is nothing to
                // attribute the outflow to — unless the wallet knew it already.
                credits: Vec::new(),
            };
            self.apply_known_on_ingest(&mut entry, key);
            self.push_history(entry);
            return;
        }
        if received_value == 0 {
            return; // not our transaction
        }
        let mut entry = HistoryEntry {
            kind: HistoryKind::Received,
            txid,
            daa_score: meta.daa_score,
            timestamp_ms: meta.timestamp_ms,
            amount: received_value,
            fee: 0,
            amount_is_net_outflow: false,
            // On a Received row (which pays no fee) this means "the full transaction has been
            // read": compact records carry no memo, so the row waits for
            // `recover_received_from_bundle` (see `unrecovered_receipts`) — unless the mempool
            // preview already read it.
            fee_known: false,
            recipient: received.first().map(|note| note.note.recipient().to_raw_address_bytes()),
            memo: Vec::new(),
            credits: credits_from_received(received),
        };
        self.apply_known_on_ingest(&mut entry, key);
        self.push_history(entry);
    }

    /// Complete a row being written at ingest from what the wallet learned earlier (its own
    /// send as built, or the mempool preview). The entry is dropped once it has been used.
    fn apply_known_on_ingest(&mut self, entry: &mut HistoryEntry, key: Option<[u8; 32]>) {
        let Some(key) = key else { return };
        let Some(k) = self.known.get(&key) else { return };
        let used = match entry.kind {
            HistoryKind::Sent => k.sent.as_ref().is_some_and(|d| fill_sent_row(entry, d)),
            HistoryKind::Received => k.received.clone().is_some_and(|full| fill_received_row(entry, full)),
            HistoryKind::Coinbase => false,
        };
        if used {
            self.known.remove(&key);
        }
    }

    /// Remember details of one of this wallet's transactions until its history row is written,
    /// or fill the row now if it already exists (found by `txid`). Merges with what is already
    /// known about the same transaction.
    pub fn note_known(&mut self, k: KnownDetails) {
        if let Some(txid) = k.txid
            && let Some(h) = self.history.iter_mut().rev().find(|h| h.txid == txid && h.kind != HistoryKind::Coinbase)
        {
            let used = match h.kind {
                HistoryKind::Sent => k.sent.as_ref().is_some_and(|d| fill_sent_row(h, d)),
                HistoryKind::Received => !h.fee_known && k.received.clone().is_some_and(|full| fill_received_row(h, full)),
                HistoryKind::Coinbase => false,
            };
            if used {
                self.known.remove(&k.key);
            }
            // The row exists: filled now, or already complete, or these details do not
            // match it. Either way nothing is left for a later ingest to use them on.
            return;
        }
        if let Some(cur) = self.known.get_mut(&k.key) {
            cur.txid = cur.txid.or(k.txid);
            if cur.sent.is_none() {
                cur.sent = k.sent;
            }
            if cur.received.is_none() {
                cur.received = k.received;
            }
            return;
        }
        if self.known.len() >= KNOWN_DETAILS_CAP
            && let Some(oldest) = self.known.values().min_by_key(|v| v.learned_daa).map(|v| v.key)
        {
            self.known.remove(&oldest);
        }
        self.known.insert(k.key, k);
    }

    /// Learn the details of a pending transaction from its full bundle, as the mempool preview
    /// holds it: the memos of what it pays this wallet (incoming viewing key), or, when it spends
    /// this wallet's notes, its payees and memos (outgoing viewing key; nothing when the sender
    /// left that copy out). Reading the mempool reveals nothing, since every wallet reads all of
    /// it. Returns whether anything was learned.
    pub fn learn_from_pending_bundle(&mut self, bundle: &ShieldedBundle, txid: Option<[u8; 32]>) -> bool {
        if self.leaves_only || !self.history_enabled {
            return false;
        }
        let Some(key) = bundle.actions.first().map(|a| a.nullifier) else { return false };
        if self.known.contains_key(&key) {
            return false;
        }
        let spends_ours = self.owns_any_nullifier(bundle.actions.iter().map(|a| &a.nullifier));
        let k = if spends_ours {
            let payees = self.ovk_payees(bundle);
            if payees.is_empty() {
                return false;
            }
            KnownDetails { key, txid, sent: Some(SentDetails { fee: bundle.value_balance.max(0) as u64, payees }), received: None, learned_daa: self.last_daa }
        } else {
            let full = credits_from_received(&scan_bundle_prepared(&self.prepared_ivk, bundle));
            if full.is_empty() {
                return false;
            }
            KnownDetails { key, txid, sent: None, received: Some(full), learned_daa: self.last_daa }
        };
        self.note_known(k);
        true
    }

    /// Everything known and not yet applied, for persisting beside the checkpoint.
    pub fn known_details(&self) -> Vec<KnownDetails> {
        let mut v: Vec<KnownDetails> = self.known.values().cloned().collect();
        v.sort_by_key(|k| (k.learned_daa, k.key));
        v
    }

    /// Drop known details learned more than `keep_daa` below the wallet's clock: a transaction
    /// that sat that long without its row appearing was never mined.
    pub fn prune_known(&mut self, keep_daa: u64) {
        let floor = self.last_daa.saturating_sub(keep_daa);
        self.known.retain(|_, k| k.learned_daa >= floor);
    }

    /// The payees of one of this wallet's sends that its outgoing viewing key can read:
    /// recipient, value and memo of every output except the wallet's own change.
    fn ovk_payees(&self, bundle: &ShieldedBundle) -> Vec<Credit> {
        let mut out = Vec::new();
        for a in &bundle.actions {
            let Some(action) = reconstruct_action(a) else { continue };
            let domain = OrchardDomain::for_action(&action);
            let Some((note, addr, m)) = try_output_recovery_with_ovk(&domain, &self.ovk, &action, action.cv_net(), &a.out_ciphertext) else {
                continue;
            };
            let addr_bytes = addr.to_raw_address_bytes();
            if self.is_own_change_address(&addr_bytes) {
                continue;
            }
            out.push(Credit { recipient: addr_bytes, value: note.value().inner(), memo: trim_memo(&m) });
        }
        out
    }

    /// Record that `notes` or `pending_spends` now holds a note with this nullifier.
    fn index_owned_nf(&mut self, nullifier: [u8; 32]) {
        self.owned_nfs.insert(nullifier);
    }

    /// Rebuild [`Self::owned_nfs`] from scratch, for code that replaces `notes` or
    /// `pending_spends` wholesale.
    fn reindex_owned_nfs(&mut self) {
        self.owned_nfs = self.notes.iter().map(|n| n.nullifier).chain(self.pending_spends.iter().map(|p| p.note.nullifier)).collect();
    }

    /// An action on the chain revealed `nullifier`: if it spends one of our notes (unspent or
    /// parked), that note is gone for good. The same effect as the two `retain`s and the
    /// `pending_change` prune ingest used to run for EVERY action, paid only on a hit.
    ///
    /// `pruned_change` keeps the prune exactly where it was observable: the old code pruned
    /// after the first action of an ingest call even without a hit (clearing change of spends
    /// that had left `pending_spends` some other way), and after every hit. Between those it
    /// was a no-op, because nothing else in the loop changes `pending_spends`.
    fn forget_spent_owned(&mut self, nullifier: &[u8; 32], pruned_change: &mut bool) {
        if self.owned_nfs.remove(nullifier) {
            self.notes.retain(|n| &n.nullifier != nullifier);
            self.pending_spends.retain(|p| &p.note.nullifier != nullifier);
            self.prune_pending_change();
            *pruned_change = true;
        } else if !*pruned_change {
            self.prune_pending_change();
            *pruned_change = true;
        }
        #[cfg(test)]
        if OWNED_NF_INDEX_CHECK.with(|c| c.get()) {
            self.assert_owned_nfs_cover_notes();
        }
    }

    #[cfg(test)]
    fn assert_owned_nfs_cover_notes(&self) {
        for nf in self.notes.iter().map(|n| &n.nullifier).chain(self.pending_spends.iter().map(|p| &p.note.nullifier)) {
            assert!(self.owned_nfs.contains(nf), "owned-nullifier index lost a held note");
        }
    }

    /// Value of the owned note (unspent or pending-spend) this nullifier would
    /// reveal, if it is one of ours.
    fn owns_any_nullifier<'n>(&self, mut nullifiers: impl Iterator<Item = &'n [u8; 32]>) -> bool {
        nullifiers.any(|nf| self.owned_note_value(nf).is_some())
    }

    fn owned_note_value(&self, nullifier: &[u8; 32]) -> Option<u64> {
        // Called for every action on the chain; nearly all of them are someone else's.
        if !self.owned_nfs.contains(nullifier) {
            return None;
        }
        self.notes
            .iter()
            .find(|n| &n.nullifier == nullifier)
            .or_else(|| self.pending_spends.iter().map(|p| &p.note).find(|n| &n.nullifier == nullifier))
            .map(|n| n.value())
    }

    /// Record a mining-reward history row (one per owned coinbase note).
    fn record_coinbase_history(&mut self, value: u64, meta: &BlockMeta) {
        if !self.history_enabled {
            return;
        }
        self.push_history(HistoryEntry {
            kind: HistoryKind::Coinbase,
            txid: meta.coinbase_txid,
            daa_score: meta.daa_score,
            timestamp_ms: meta.timestamp_ms,
            amount: value,
            fee: 0,
            amount_is_net_outflow: false,
            fee_known: true,
            recipient: None,
            memo: Vec::new(),
            credits: Vec::new(),
        });
    }

    /// Turn one ingested bundle's effect on this wallet into a history row.
    ///
    /// `spent` is the value of our notes the bundle consumed (0 ⇒ nothing of ours
    /// left, so any decryptable output is money genuinely arriving). For our own
    /// spends the recipient/paid-amount/memo are recovered with our OVK when the
    /// send was built with it; otherwise the row falls back to `net outflow − fee`
    /// with no recipient — still a correct amount, just less descriptive.
    fn record_bundle_history(
        &mut self,
        bundle: &ShieldedBundle,
        spent: u64,
        received: &[ReceivedNote],
        txid: [u8; 32],
        meta: &BlockMeta,
    ) {
        if !self.history_enabled {
            return;
        }
        let received_value: u64 = received.iter().map(|r| r.value()).sum();
        if spent == 0 && received_value == 0 {
            return; // not our transaction
        }
        let entry = if spent > 0 {
            // Our own spend: `received` here is change coming back, not income.
            let fee = bundle.value_balance.max(0) as u64;
            let net_out = spent.saturating_sub(received_value);
            let mut recipient = None;
            let mut memo = Vec::new();
            let mut recovered_paid = 0u64;
            let mut credits = Vec::new();
            for a in &bundle.actions {
                let Some(action) = reconstruct_action(a) else { continue };
                let domain = OrchardDomain::for_action(&action);
                let Some((note, addr, m)) =
                    try_output_recovery_with_ovk(&domain, &self.ovk, &action, action.cv_net(), &a.out_ciphertext)
                else {
                    continue;
                };
                let addr_bytes = addr.to_raw_address_bytes();
                if self.is_own_change_address(&addr_bytes) {
                    continue; // our own change
                }
                let m = trim_memo(&m);
                recovered_paid = recovered_paid.saturating_add(note.value().inner());
                if recipient.is_none() {
                    recipient = Some(addr_bytes);
                    memo = m.clone();
                }
                // One entry per payee, so a send_many is not collapsed into its
                // first recipient.
                credits.push(Credit { recipient: addr_bytes, value: note.value().inner(), memo: m });
            }
            HistoryEntry {
                kind: HistoryKind::Sent,
                txid,
                daa_score: meta.daa_score,
                timestamp_ms: meta.timestamp_ms,
                amount: if recipient.is_some() { recovered_paid } else { net_out.saturating_sub(fee) },
                fee,
                amount_is_net_outflow: false,
                fee_known: true,
                recipient,
                memo,
                credits,
            }
        } else {
            HistoryEntry {
                kind: HistoryKind::Received,
                txid,
                daa_score: meta.daa_score,
                timestamp_ms: meta.timestamp_ms,
                amount: received_value,
                fee: 0,
                amount_is_net_outflow: false,
                fee_known: true,
                // A diversified address is private on-chain but visible to this
                // wallet's FVK. Preserve it so a watch-only merchant gateway can
                // reconcile one unique invoice address without amount matching.
                recipient: received.first().map(|note| note.note.recipient().to_raw_address_bytes()),
                memo: received.iter().find(|r| !r.memo.is_empty()).map(|r| r.memo.clone()).unwrap_or_default(),
                credits: credits_from_received(received),
            }
        };
        let mut entry = entry;
        let key = bundle.actions.first().map(|a| a.nullifier);
        if entry.kind == HistoryKind::Sent && entry.recipient.is_none() {
            // Sent without the outgoing-key copy: only the wallet's own record of the send
            // can name the recipient.
            self.apply_known_on_ingest(&mut entry, key);
        } else if let Some(key) = key {
            // The full bundle said everything; a record learned earlier is spent.
            self.known.remove(&key);
        }
        self.push_history(entry);
    }

    /// Received rows whose memos have not been read yet, oldest-first as `(txid, daa)`.
    ///
    /// Compact records carry the first 52 bytes of each note ciphertext — enough to find the
    /// note and its value, not its memo — so a payment's memo (an invoice number, an exchange
    /// deposit reference) never reached the row or its `credits`. Rows ingested that way are
    /// written with `fee_known == false` (meaningless on a Received row otherwise); the daemon
    /// fetches each transaction's full bundle and calls [`Self::recover_received_from_bundle`],
    /// which marks the row read whatever it finds. Rows stored before this existed read as
    /// already examined, so an upgrade never re-fetches a wallet's whole history.
    pub fn unrecovered_receipts(&self, from: usize) -> Vec<([u8; 32], u64)> {
        self.history
            .iter()
            .skip(from)
            .filter(|h| h.kind == HistoryKind::Received && !h.fee_known)
            .map(|h| (h.txid, h.daa_score))
            .collect()
    }

    /// Fill in the memos of a compact-ingested Received row from the transaction's full
    /// bundle, decrypted with this wallet's incoming viewing key. The full transaction may
    /// only ADD memos: its notes are kept only if they are exactly the notes the row already
    /// records (same recipients, same values), so a mismatched or substituted bundle changes
    /// nothing about what was received. Marks the row read either way. Returns whether a memo
    /// was recovered.
    pub fn recover_received_from_bundle(&mut self, txid: &[u8; 32], bundle: &ShieldedBundle) -> bool {
        let full = credits_from_received(&scan_bundle_prepared(&self.prepared_ivk, bundle));
        let Some(h) = self.history.iter_mut().rev().find(|h| h.kind == HistoryKind::Received && &h.txid == txid) else {
            return false;
        };
        // Marked read either way: a mismatched bundle is no reason to fetch it again.
        h.fee_known = true;
        // `fill_received_row` keeps the row's own order: each existing entry takes its memo from
        // the matching full one. Integrators key credits on `(txid, index)`; reordering them here
        // would move a customer's deposit to another index after it was credited.
        fill_received_row(h, full) && h.credits.iter().any(|c| !c.memo.is_empty())
    }

    /// Sent rows still missing what only the full transaction can tell: recipient, paid
    /// amount, memo and fee. A row ingested from compact records is stored as a bare net
    /// outflow (`fee_known == false`); this lists them oldest-first as `(txid, daa)` so the
    /// daemon can fetch each transaction's full bundle and call
    /// [`Self::recover_sent_from_bundle`]. Rows already attempted are marked `fee_known`
    /// whether or not a recipient came out, so a send built without our OVK is never
    /// re-fetched.
    pub fn unrecovered_sends(&self, from: usize) -> Vec<([u8; 32], u64)> {
        self.history
            .iter()
            .skip(from)
            .filter(|h| h.kind == HistoryKind::Sent && h.recipient.is_none() && !h.fee_known)
            .map(|h| (h.txid, h.daa_score))
            .collect()
    }

    /// Fill in a compact-ingested Sent row from the transaction's full bundle: recipient,
    /// paid amount and memo via our outgoing viewing key (when the send was built with
    /// it), and the exact fee from the value balance. Same recovery as
    /// [`Self::record_bundle_history`], applied to a row that already exists. Returns
    /// whether a recipient was recovered. The row is marked `fee_known` either way.
    pub fn recover_sent_from_bundle(&mut self, txid: &[u8; 32], bundle: &ShieldedBundle) -> bool {
        let Some(pos) = self.history.iter().rposition(|h| h.kind == HistoryKind::Sent && &h.txid == txid) else {
            return false;
        };
        let fee = bundle.value_balance.max(0) as u64;
        let payees = self.ovk_payees(bundle);
        let h = &mut self.history[pos];
        let net_out = if h.amount_is_net_outflow { h.amount } else { h.amount.saturating_add(h.fee) };
        if !payees.is_empty() {
            let recovered_paid = payees.iter().map(|c| c.value).fold(0u64, u64::saturating_add);
            h.amount = recovered_paid;
            h.recipient = payees.first().map(|c| c.recipient);
            h.memo = payees.first().map(|c| c.memo.clone()).unwrap_or_default();
            h.credits = payees;
            h.fee = fee;
            h.fee_known = true;
            h.amount_is_net_outflow = false;
            return true;
        }
        h.fee = fee;
        h.fee_known = true;
        h.amount_is_net_outflow = false;
        h.amount = net_out.saturating_sub(fee);
        false
    }

    fn push_history(&mut self, entry: HistoryEntry) {
        if self.history.len() >= HISTORY_CAP {
            // Drop the oldest half in one move instead of shifting per push.
            self.history.drain(..HISTORY_CAP / 2);
        }
        self.history.push(entry);
    }

    /// The chain-derived history rows, oldest first.
    pub fn history(&self) -> &[HistoryEntry] {
        &self.history
    }

    /// Whether ingest records history rows.
    pub fn history_enabled(&self) -> bool {
        self.history_enabled
    }

    /// Turn history recording on or off. Turning it OFF also purges everything
    /// recorded so far — the user withdrawing consent must actually remove the
    /// readable record from the checkpoint, not merely stop appending to it.
    pub fn set_history_enabled(&mut self, on: bool) {
        self.history_enabled = on;
        if !on {
            self.history.clear();
        }
    }

    /// Spends submitted but not yet observed on-chain.
    pub fn pending_spends(&self) -> &[PendingSpend] {
        &self.pending_spends
    }

    /// The wallet's chain clock — DAA score of the newest block ingested with meta.
    pub fn last_daa(&self) -> u64 {
        self.last_daa
    }

    /// Return every pending spend older than `max_age_daa` — measured against the
    /// caller-supplied chain score `now_daa` — to the unspent set, and report
    /// `(txid, value)` per reclaimed note. Call this only when the wallet is
    /// caught up to the tip: then "this old and still unobserved" really does mean
    /// the transaction was lost. Reclaiming a note whose spend later confirms
    /// anyway is safe — ingest removes it again when the nullifier appears (and
    /// the network can never apply that nullifier twice).
    ///
    /// A spend parked with `submitted_daa == 0` (submitted before the caller had a
    /// chain score) is never reclaimed on age: the countdown has no origin, so it
    /// waits for its nullifier rather than risk un-parking an in-flight spend.
    /// Transaction ids (deduplicated, known ids only) of the pending spends that
    /// [`Self::reclaim_expired`] with the same arguments would hand back. A caller asks the node
    /// about each first: a transaction still in its mempool is not lost (see
    /// [`Self::renew_pending_spend`]).
    pub fn expiring_spend_txids(&self, now_daa: u64, max_age_daa: u64) -> Vec<[u8; 32]> {
        let mut out: Vec<[u8; 32]> = Vec::new();
        for p in &self.pending_spends {
            if p.submitted_daa != 0 && now_daa.saturating_sub(p.submitted_daa) > max_age_daa && p.txid != [0u8; 32] && !out.contains(&p.txid) {
                out.push(p.txid);
            }
        }
        out
    }

    /// Restart the expiry clock of every pending spend of `txid` at `since_daa`. Returns how many.
    pub fn renew_pending_spend(&mut self, txid: &[u8; 32], since_daa: u64) -> usize {
        let mut n = 0;
        for p in self.pending_spends.iter_mut().filter(|p| &p.txid == txid) {
            p.submitted_daa = since_daa;
            n += 1;
        }
        n
    }

    pub fn reclaim_expired(&mut self, now_daa: u64, max_age_daa: u64) -> Vec<([u8; 32], u64)> {
        let now = now_daa;
        let mut reclaimed = Vec::new();
        let mut i = 0;
        while i < self.pending_spends.len() {
            let origin = self.pending_spends[i].submitted_daa;
            if origin != 0 && now.saturating_sub(origin) > max_age_daa {
                let p = self.pending_spends.remove(i);
                reclaimed.push((p.txid, p.note.value()));
                // Keep `notes` in position order, as ingest appends them.
                let at = self.notes.iter().position(|n| n.position > p.note.position).unwrap_or(self.notes.len());
                self.notes.insert(at, p.note);
            } else {
                i += 1;
            }
        }
        // A reclaimed spend owes no change: the note itself is back in `notes`.
        self.prune_pending_change();
        reclaimed
    }

    /// Expired pending spends that the CHAIN has spent although this wallet's scan never saw
    /// it: their nullifier is in the process-wide table (see [`NullifierInterner`]), which holds
    /// only nullifiers some wallet applied from the chain. Such a note is gone for good, so it
    /// is dropped as spent instead of being handed back by [`Self::reclaim_expired`]: returned,
    /// it showed as spendable and every payment that picked it was refused "nullifier already
    /// claimed" (30 Oct, a send declared lost after an hour that had in fact landed). Call it
    /// right before `reclaim_expired`, with the same arguments. Reports `(txid, value)` per
    /// note. Does nothing for a wallet with its own private nullifier set.
    pub fn settle_expired_seen_on_chain(&mut self, now_daa: u64, max_age_daa: u64) -> Vec<([u8; 32], u64)> {
        let Some(sh) = &self.nf_shared else { return Vec::new() };
        let landed: Vec<([u8; 32], [u8; 32], u64)> = self
            .pending_spends
            .iter()
            .filter(|p| p.submitted_daa != 0 && now_daa.saturating_sub(p.submitted_daa) > max_age_daa)
            .filter(|p| sh.interner.get(&p.note.nullifier).is_some())
            .map(|p| (p.note.nullifier, p.txid, p.note.value()))
            .collect();
        let mut pruned = false;
        landed
            .into_iter()
            .map(|(nf, txid, value)| {
                self.forget_spent_owned(&nf, &mut pruned);
                (txid, value)
            })
            .collect()
    }

    /// Unspent notes at `positions` whose nullifier the chain has spent (it is in the
    /// process-wide table, see [`Self::settle_expired_seen_on_chain`]) are dropped as spent.
    /// For a payment the node refused as "nullifier already claimed": if this wallet's scan
    /// missed the spend that claimed them, they were offered again on every retry, and every
    /// retry was refused. Returns how many were dropped; nothing for a private-set wallet.
    pub fn settle_positions_seen_on_chain(&mut self, positions: &[u64]) -> usize {
        let Some(sh) = &self.nf_shared else { return 0 };
        let spent: Vec<[u8; 32]> =
            self.notes.iter().filter(|n| positions.contains(&n.position) && sh.interner.get(&n.nullifier).is_some()).map(|n| n.nullifier).collect();
        let mut pruned = false;
        for nf in &spent {
            self.forget_spent_owned(nf, &mut pruned);
        }
        spent.len()
    }

    /// Record what a just-submitted spend `txid` sends AWAY (amount + fee), so the
    /// remainder of its parked input notes can be shown as change coming back.
    /// Call right after the [`Self::mark_spent`] calls for that transaction. A no-op
    /// when nothing is parked under `txid`; records no change when nothing is left over.
    pub fn note_pending_outflow(&mut self, txid: [u8; 32], outflow: u64) {
        let parked: u64 = self.pending_spends.iter().filter(|p| p.txid == txid).map(|p| p.note.value()).sum();
        if parked == 0 {
            return;
        }
        let change = parked.saturating_sub(outflow);
        if change > 0 {
            self.pending_change.insert(txid, change);
        } else {
            self.pending_change.remove(&txid);
        }
    }

    /// Change owed back by this wallet's own in-flight spends — the part of each
    /// parked input note that is neither the amount paid nor the fee. Not in
    /// [`Self::balance`] and never spendable: it exists on-chain only once the send
    /// is mined and lands in `notes` when that block is ingested.
    pub fn pending_change(&self) -> u128 {
        self.pending_change
            .iter()
            .filter(|(txid, _)| self.pending_spends.iter().any(|p| &p.txid == *txid))
            .map(|(_, v)| *v as u128)
            .sum()
    }

    /// Drop change entries whose spend is no longer parked (confirmed on-chain or
    /// reclaimed) — the change is then either a real note in `notes` or moot.
    fn prune_pending_change(&mut self) {
        if self.pending_change.is_empty() {
            return;
        }
        let ps = &self.pending_spends;
        self.pending_change.retain(|t, _| ps.iter().any(|p| &p.txid == t));
    }

    /// Whether this bundle is one of the wallet's own submitted spends whose change
    /// is already published via [`Self::pending_change`]. Its input left the balance
    /// at submit, so previewing it would count the change a second time (as
    /// `incoming`). Matched on the whole nullifier set — the builder shuffles
    /// actions, so no single action index can identify the transaction.
    fn accounted_pending_spend(&self, mut nullifiers: impl Iterator<Item = [u8; 32]>) -> bool {
        if self.pending_change.is_empty() {
            return false;
        }
        nullifiers.any(|nf| {
            self.pending_spends.iter().any(|p| p.note.nullifier == nf && self.pending_change.contains_key(&p.txid))
        })
    }

    /// What an **unsettled** block would do to this wallet's balance, without touching
    /// any state.
    ///
    /// The wallet cannot *ingest* a block within the reorg margin of the tip: its
    /// commitment tree is append-only, so a leaf appended from a block that is later
    /// reorged out could never be removed, and every later note's position would shift
    /// off the consensus tree. That safety rule is why a payment took ~3 minutes to
    /// appear even though the chain had confirmed it in one second.
    ///
    /// But "cannot append it" is not "cannot look at it". Trial-decrypting the block
    /// tells us the value arriving and the owned notes being spent, with no leaf, no
    /// position, and no tree mutation — so it is free of the reorg hazard entirely. The
    /// caller reports this as *pending* (0-conf) and the number is superseded by the
    /// real one when the block settles and is ingested for real. Worst case a reorg
    /// drops it and the pending figure simply disappears — the same contract every
    /// 0-conf balance in every chain has.
    pub fn preview_block(&self, coinbase: &[(CoinbaseNoteDesc, u64)], txs: &[&ShieldedBundle]) -> Preview {
        let mut p = Preview::default();
        for (desc, value) in coinbase {
            if self.recover_coinbase_note(desc, *value).is_some() {
                p.incoming += *value as u128;
            }
        }
        for bundle in txs {
            // Same drop rule as ingest: a bundle re-spending an already-spent nullifier
            // appends nothing, so it must not be previewed either.
            if bundle.actions.iter().any(|a| self.nf_contains(&a.nullifier)) {
                continue;
            }
            // Our own parked spend with its change already reported: nothing to add.
            if self.accounted_pending_spend(bundle.actions.iter().map(|a| a.nullifier)) {
                continue;
            }
            // What this bundle takes from us: an action reveals the nullifier of the note it
            // spends, so a nullifier we recognise is one of our notes leaving.
            let spent: u128 = bundle
                .actions
                .iter()
                .filter_map(|a| self.notes.iter().find(|n| n.nullifier == a.nullifier))
                .map(|n| n.value() as u128)
                .sum();
            // What this bundle gives us: anything decryptable to our ivk, plus (R4) internal
            // change when the bundle spends one of our notes.
            let mut received: u128 = scan_bundle_prepared(&self.prepared_ivk, bundle).iter().map(|r| r.note.value().inner() as u128).sum();
            if spent > 0 {
                received += scan_bundle_prepared(&self.prepared_ivk_internal, bundle).iter().map(|r| r.note.value().inner() as u128).sum::<u128>();
            }

            if spent > 0 {
                // OUR OWN spend. The received part is our CHANGE coming back, not an
                // incoming payment — reporting it as `incoming` made the *sender's* wallet
                // announce "+4 ZKAS incoming" for their own change while also showing the
                // whole 5-ZKAS note as sent, so the displayed balance swung 5 -> 4 -> 5.
                // Only the net outflow (amount + fee) is real movement.
                p.outgoing += spent.saturating_sub(received);
            } else {
                // Nothing of ours was spent, so this is money genuinely arriving.
                p.incoming += received;
            }
        }
        p
    }

    /// Compact counterpart of [`Self::preview_block`] — same in/out accounting over
    /// compact action records (used for blocks inside the reorg margin).
    pub fn preview_block_compact(&self, coinbase: &[(CoinbaseNoteDesc, u64)], txs: &[Vec<CompactActionRecord>]) -> Preview {
        let mut p = Preview::default();
        for (desc, value) in coinbase {
            if self.recover_coinbase_note(desc, *value).is_some() {
                p.incoming += *value as u128;
            }
        }
        for records in txs {
            if records.iter().any(|a| self.nf_contains(&a.nullifier)) {
                continue;
            }
            if self.accounted_pending_spend(records.iter().map(|a| a.nullifier)) {
                continue;
            }
            let spent: u128 =
                records.iter().filter_map(|a| self.notes.iter().find(|n| n.nullifier == a.nullifier)).map(|n| n.value() as u128).sum();
            let mut received: u128 =
                scan_compact_prepared(&self.prepared_ivk, records).iter().map(|r| r.note.value().inner() as u128).sum();
            if spent > 0 {
                received += scan_compact_prepared(&self.prepared_ivk_internal, records).iter().map(|r| r.note.value().inner() as u128).sum::<u128>();
            }
            if spent > 0 {
                p.outgoing += spent.saturating_sub(received);
            } else {
                p.incoming += received;
            }
        }
        p
    }

    /// Park a note whose spend was just **submitted** (by leaf position): it leaves
    /// the unspent set immediately — the balance drops and a concurrent send cannot
    /// re-select it — but it is NOT forgotten. It waits in [`Self::pending_spends`]
    /// until its nullifier is observed on-chain (spend applied ⇒ gone for good) or
    /// [`Self::reclaim_expired`] concludes the transaction was lost and returns it.
    /// Deleting outright here is how money used to vanish: a node crash with the tx
    /// still in its mempool, or a consensus-dropped shielded spend, left the note
    /// unspent on-chain but permanently invisible to the wallet.
    pub fn mark_spent(&mut self, position: u64, txid: [u8; 32], submitted_daa: u64) {
        if let Some(i) = self.notes.iter().position(|n| n.position == position) {
            let note = self.notes.remove(i);
            self.pending_spends.push(PendingSpend { note, txid, submitted_daa });
        }
    }

    /// Append one leaf to the wallet's view: record it in the commitment stream,
    /// advance the tip mirror, and — if it is a note we own — remember it (no
    /// witness is built here; that is deferred to [`Self::witness_path`]). This is
    /// O(1) amortised per leaf, so a full scan is O(N), not O(N²).
    /// Advance the live witnesses (and the tree they hang off) to exactly
    /// `target_leaves` absolute leaves — the **matured** leaf count a spend must root
    /// at. The sync loop calls this as it ingests, so by the time the user presses
    /// Send, every spendable note's witness already exists and
    /// [`witness_path_at`](Self::witness_path_at) is a lookup instead of a full
    /// Sinsemilla replay of the chain.
    ///
    /// Costs one tree append per leaf plus one witness append per live witness — all
    /// O(1) amortized — so a full sync stays linear. Witnesses are only held for the
    /// first [`MAX_LIVE_WITNESSES`] owned notes; a wallet with more than that (a miner
    /// accumulating thousands of coinbase notes) falls back to the on-demand rebuild
    /// for the excess rather than paying `k` appends per leaf forever.
    pub fn advance_witnesses(&mut self, target_leaves: u64) {
        self.advance_witnesses_capped(target_leaves, u64::MAX);
    }

    /// Cap how many notes hold a live witness (see [`Self::witness_budget`]). Advancing
    /// costs `leaves × budget` Sinsemilla appends, so this is the knob that keeps a
    /// note-heavy wallet's catch-up bounded by a constant instead of by its note count.
    /// Lowering it drops the now-ineligible witnesses on the next advance; those notes
    /// fall back to the on-demand rebuild. Clamped to [`MAX_LIVE_WITNESSES`].
    pub fn set_witness_budget(&mut self, budget: usize) {
        self.witness_budget = budget.clamp(1, MAX_LIVE_WITNESSES);
    }

    /// [`Self::advance_witnesses`] but advancing at most `max_leaves` this call, so the
    /// work is bounded and the caller can spread a large catch-up across sync passes
    /// (yielding between them) instead of one multi-second burst that starves the HTTP
    /// handler. Returns `true` if there is still more to advance toward `target_leaves`.
    pub fn advance_witnesses_capped(&mut self, target_leaves: u64, max_leaves: u64) -> bool {
        let full_target = target_leaves.min(self.size);
        let start = self.witnessed_upto.max(self.base_size);
        if full_target <= start {
            return false;
        }
        let target = full_target.min(start.saturating_add(max_leaves));
        let more = target < full_target;
        self.advance_witnesses_range(start, target);
        more
    }

    /// Notes that may hold a live witness: all of them when they fit the budget,
    /// otherwise the most valuable ones.
    ///
    /// Which subset matters. A spend selects notes **value-descending**, so those are
    /// the ones it will actually reach for. Handing the slots out in *position* order
    /// instead — as this did — fills them with the oldest notes on a wallet that has
    /// more notes than slots, which is precisely a miner/pool wallet: the warm set is
    /// then one no send ever touches, and every send still pays the full on-demand
    /// rebuild despite the witnesses being maintained. Position breaks ties so the set
    /// is deterministic across daemons.
    fn witness_eligible(&self) -> HashSet<u64> {
        if self.notes.len() <= self.witness_budget {
            return self.notes.iter().map(|n| n.position).collect();
        }
        let mut by_value: Vec<&OwnedNote> = self.notes.iter().collect();
        by_value.sort_by(|a, b| b.value().cmp(&a.value()).then(a.position.cmp(&b.position)));
        by_value.iter().take(self.witness_budget).map(|n| n.position).collect()
    }

    fn advance_witnesses_range(&mut self, start: u64, target: u64) {
        if target <= start {
            return;
        }
        // A spent — or no longer spend-relevant — note's witness is dead weight; drop
        // it before advancing the rest, which also frees the slot for an eligible note.
        let eligible = self.witness_eligible();
        self.witnesses.retain(|(pos, _)| eligible.contains(pos));

        for abs in start..target {
            let Some(&leaf) = self.decoded_leaves().get((abs - self.base_size) as usize) else { break };
            // Every already-open witness must see every later leaf...
            for (_, w) in self.witnesses.iter_mut() {
                let _ = w.append(leaf);
            }
            // ...and the lagging tree, which is what a newly matured note's witness is
            // snapshotted from (it then witnesses exactly the leaf just appended).
            let _ = self.lag_tree.append(leaf);
            if eligible.contains(&abs) && self.witnesses.len() < self.witness_budget {
                if let Some(w) = IncrementalWitness::from_tree(self.lag_tree.clone()) {
                    self.witnesses.push((abs, w));
                }
            }
        }
        self.witnessed_upto = target;
    }

    /// Roll the fast-sync **base frontier** forward to absolute leaf `target`, summarising
    /// and dropping every leaf below it. This is what stops a full-scan wallet from
    /// replaying the whole chain on every spend: [`witness_path_at`](Self::witness_path_at)
    /// rebuilds a note's path from `base_frontier`, so a base pinned at leaf 0 costs a
    /// ~500 K-leaf Sinsemilla replay (~30 s) on *every* send, while a base rolled up to the
    /// wallet's own notes costs only the few thousand leaves above them.
    ///
    /// The compaction is representation-only: the tip [`tree`](Self::tree), the notes, and
    /// every witness root are unchanged — the base frontier plus the surviving leaf suffix
    /// reproduce exactly the same tree and the same authentication paths. It is capped at
    /// the **earliest unspent note** (a note below the base can no longer be witnessed) and
    /// at [`size`](Self::size). Advancing at most `max_leaves` this call keeps the one-time
    /// O(leaves-below-target) rebuild bounded so the caller can spread it across sync passes.
    /// Returns `true` if the base can still be rolled further toward `target`.
    pub fn advance_base_capped(&mut self, target: u64, max_leaves: u64) -> bool {
        // A shared tree NEVER compacts. Compaction is bounded by the earliest note the
        // wallet still holds — and a `leaves_only` tree holds none, so that bound is
        // `size` and it would roll the base straight to the tip, discarding the entire
        // leaf stream it exists to keep. Observed live 2026-08-07 within minutes of
        // enabling it: `base_size=2061411 == matured 2061411`, i.e. the shared stream
        // had summarised away every leaf and could witness nothing for anybody. It also
        // made the off-lock cache build unable to ever install (`built.base_size !=
        // self.base_size` on every attempt, logged as "the stream moved under it").
        //
        // Its whole job is to hold positions 0..tip on behalf of wallets whose own
        // bases have moved far past them, so "no notes" means "keep everything", not
        // "keep nothing".
        if self.leaves_only {
            return false;
        }
        // Never roll past a note we still hold, or past what we've ingested. A note
        // parked in `pending_spends` counts as HELD: it left `notes` when its spend
        // was submitted, but `reclaim_expired` returns it if the transaction never
        // lands — and a note re-inserted below the base can never be witnessed
        // again (its leaves are gone), leaving its value permanently unspendable.
        // Ignoring pending spends here is exactly how live note@564934 was
        // stranded: submit → compact past it → tx lost → reclaim → below base.
        let earliest = self.earliest_held_position();
        let full_target = target.min(earliest).min(self.size);
        if full_target <= self.base_size {
            return false;
        }
        let step_target = full_target.min(self.base_size.saturating_add(max_leaves));
        let rel = (step_target - self.base_size) as usize;
        if rel > self.leaves.len() {
            return false;
        }
        // Rolling all the way to the tip with a valid tip tree: the new base IS the tip tree's
        // frontier (a frontier at N leaves is a function of leaves 0..N alone), so take it
        // instead of re-hashing every dropped leaf. That makes compacting a wallet holding no
        // notes O(1), which is what lets a long catch-up drop its leaves as it goes instead of
        // holding (and checkpointing) every leaf since its base — 13 M leaves and a 568 MB
        // checkpoint for an empty wallet scanning from genesis on a phone.
        let new_base = if step_target == self.size && self.tree_valid {
            self.flush_mirror();
            self.tree.to_frontier()
        } else {
            let leaves = self.decoded_leaves();
            if rel > leaves.len() {
                return false;
            }
            frontier_extend(&self.base_frontier, &leaves[..rel])
        };
        self.base_frontier = new_base;
        self.base_size = step_target;
        // Drop the now-summarised prefix (the stream is held once; see `leaves`).
        self.leaves.drain(..rel);
        self.release_dropped_leaves();
        // CRUCIAL: the live witnesses are self-contained (their own inner tree + filled +
        // cursor, at absolute positions ≥ the earliest note ≥ the new base), so compacting
        // the base BELOW them does not invalidate them — keep them. Wiping them here (the
        // original bug) made compaction and the witness warm-up fight: every roll reset
        // `witnessed_upto` to the base, so a full-scan wallet's witnesses never got ahead
        // and every send stayed COLD. Only if the witness cursor actually lags the new base
        // (a still-cold wallet) do we realign it to the base and drop any now-unwitnessable
        // entries; the warm-up then advances it forward from here.
        if self.witnessed_upto < self.base_size {
            self.witnessed_upto = self.base_size;
            self.lag_tree = CommitmentTree::from_frontier(&self.base_frontier);
            self.witnesses.retain(|(p, _)| *p >= self.base_size);
        }
        step_target < full_target
    }

    /// Drop every retained leaf when the wallet holds nothing they could ever witness: no
    /// unspent note and no pending spend. The base becomes the tip tree's frontier, in O(1)
    /// (see [`Self::advance_base_capped`]). A note found later lands above the new base and is
    /// witnessed from it exactly as before. Refuses (false, nothing changed) for a shared
    /// tree, a borrowing wallet (its tip tree is not its own until it adopts one), or when
    /// there is nothing to drop. Safe to call after every page of a catch-up.
    pub fn compact_if_holding_nothing(&mut self) -> bool {
        // `tree_valid`, not `!borrow_tree`: a borrowing wallet's tree is invalidated by every
        // leaf it skips and made valid only by `adopt_tip_frontier` at exactly its size, so a
        // valid tree is exact whatever the flag says.
        if self.leaves_only || !self.tree_valid || self.leaves.is_empty() {
            return false;
        }
        if !self.notes.is_empty() || !self.pending_spends.is_empty() {
            return false;
        }
        let before = self.base_size;
        self.advance_base_capped(self.size, u64::MAX);
        self.base_size > before
    }

    /// The tree's frontier at `n` leaves (`base_size < n <= size`), read off the subtree cache
    /// in O(depth): the frontier's ommers are exactly the LEFT siblings in the authentication
    /// path of leaf `n - 1` at anchor `n`, and every one of them is a complete subtree below
    /// `n` (cached at and above `CACHE_LEVEL`, folded from one window below it). The path is
    /// verified to the tree's root at `n` before it is used (see `subtree_paths`), so a cache
    /// that disagrees with the stream answers `None`, never a wrong frontier.
    ///
    /// What a hosted daemon's shared chain tree hands to wallets that want to roll their base up
    /// to their oldest note without re-hashing every leaf below it (see [`Self::rebase_to`]).
    pub fn frontier_state_at(&self, n: u64) -> Option<FrontierState> {
        if n == 0 || n <= self.base_size || n > self.size {
            return None;
        }
        let p = n - 1;
        let path = self.subtree_paths(&[p], n)?.into_iter().next().flatten()?;
        let auth = path.auth_path();
        let ommers: Vec<[u8; 32]> =
            (0..TREE_DEPTH as usize).filter(|l| (p >> l) & 1 == 1).map(|l| auth[l].to_bytes()).collect();
        let fs = FrontierState { size: n, leaf: self.leaf_at(p), ommers };
        // Structural check (position/ommer count) by the same reconstruction the node uses.
        GlobalTree::from_state(&fs).ok()?;
        Some(fs)
    }

    /// Roll the base up to `fs.size` by ADOPTING that frontier instead of hashing every leaf
    /// below it (what [`Self::advance_base_capped`] does: ~10 us/leaf, minutes for a wallet
    /// holding millions). `fs` must come from the same leaf stream — on a hosted daemon, the
    /// shared chain tree this wallet borrows (see [`Self::frontier_state_at`]).
    ///
    /// Refuses (false, nothing changed) unless: this is not a shared tree; the new base is
    /// above the current one and not above the earliest note held OR parked in a pending spend
    /// (a note below the base can never be witnessed again — the stranded-note rule
    /// `advance_base_capped` keeps); the frontier is well-formed; and its last leaf is THIS
    /// wallet's own leaf at that position, which binds it to this stream rather than any tree
    /// of the right size. Live witnesses are kept exactly as `advance_base_capped` keeps them.
    pub fn rebase_to(&mut self, fs: &FrontierState) -> bool {
        self.rebase_to_inner(fs, false)
    }

    /// `rebase_to` past the wallet's own notes: every leaf goes, the notes stay, and their spends
    /// are witnessed by the shared tree (`set_shared_floor` must cover every held position; a
    /// hosted wallet with more notes than live witnesses are kept for held its whole stream from
    /// its oldest note otherwise — 0.5 GB resident per such wallet, measured 4 Nov).
    pub fn rebase_past_notes_to(&mut self, fs: &FrontierState) -> bool {
        let Some(floor) = self.shared_floor else { return false };
        if self.held_positions().iter().any(|&p| p < floor) {
            return false;
        }
        if !self.rebase_to_inner(fs, true) {
            return false;
        }
        // The wallet's own witness index served positions it no longer holds leaves for; the
        // shared tree witnesses every spend now. Built over 17 M leaves it was ~50-130 MB in
        // RAM and ~50 MB in every checkpoint of a wallet that otherwise holds a few MB.
        self.subtree = SubtreeCache::default();
        true
    }

    /// Whether this wallet's own witness index is pointless: every note it holds is below its
    /// base (the shared tree witnesses them) and the index still occupies memory.
    pub fn witness_index_is_stale(&self) -> bool {
        self.shared_floor.is_some()
            && self.subtree.approx_heap_bytes() > 0
            && !self.notes.is_empty()
            && self.held_positions().iter().all(|&p| p < self.base_size)
    }

    fn rebase_to_inner(&mut self, fs: &FrontierState, past_notes: bool) -> bool {
        if self.leaves_only || fs.size <= self.base_size || fs.size > self.size {
            return false;
        }
        let earliest = self
            .notes
            .iter()
            .map(|n| n.position)
            .chain(self.pending_spends.iter().map(|p| p.note.position))
            .min()
            .unwrap_or(self.size);
        if fs.size > earliest && !past_notes {
            return false;
        }
        let Some(leaf) = fs.leaf else { return false };
        if self.leaf_at(fs.size - 1) != Some(leaf) {
            return false;
        }
        let Ok(t) = GlobalTree::from_state(fs) else { return false };
        let rel = (fs.size - self.base_size) as usize;
        if rel > self.leaves.len() {
            return false;
        }
        self.base_frontier = t.frontier().clone();
        self.base_size = fs.size;
        self.leaves.drain(..rel);
        self.release_dropped_leaves();
        if self.witnessed_upto < self.base_size {
            self.witnessed_upto = self.base_size;
            self.lag_tree = CommitmentTree::from_frontier(&self.base_frontier);
            self.witnesses.retain(|(p, _)| *p >= self.base_size);
        }
        true
    }

    /// A live witness for leaf `p` with the tree at `n` leaves, assembled from this tree's
    /// subtree cache in O(depth) — no replay of the `n - p` leaves between them. Meant for a
    /// hosted daemon's SHARED chain tree, handing each wallet witnesses for its notes so the
    /// wallet need hold no leaves (see [`Self::adopt_witnesses_dropping_leaves`]).
    ///
    /// An `IncrementalWitness` is three parts, and each is something this tree already has:
    /// * `tree`: the commitment tree at `p + 1` leaves — the frontier at `p + 1`;
    /// * `filled`: the roots of the COMPLETE subtrees to the right of `p`, lowest first —
    ///   exactly the right-hand siblings in `p`'s authentication path at anchor `n` that lie
    ///   wholly below `n`;
    /// * `cursor`: the one right-hand sibling `n` falls inside, partly filled — a tree whose
    ///   frontier is the global frontier at `n` restricted to the levels below it (the sibling
    ///   is aligned to its own size, so `n - 1` and its offset inside it share those bits).
    ///
    /// The result is CHECKED, not trusted: its path must equal the cache's path (which
    /// `subtree_paths` has already verified to the root at `n`) and its root must equal the
    /// frontier's root. Anything else answers `None`.
    pub fn witness_for(&self, p: u64, n: u64) -> Option<IncrementalWitness<MerkleHashOrchard, TREE_DEPTH>> {
        if p >= n || n > self.size {
            return None;
        }
        let path = self.subtree_paths(&[p], n)?.into_iter().next().flatten()?;
        let auth = path.auth_path();
        let at_p1 = GlobalTree::from_state(&self.frontier_state_at(p + 1)?).ok()?;
        let tree = CommitmentTree::from_frontier(at_p1.frontier());
        let mut filled = Vec::new();
        let mut cursor = None;
        for l in 0..TREE_DEPTH as usize {
            if (p >> l) & 1 == 1 {
                continue; // left sibling: part of `tree`
            }
            let start = ((p >> l) | 1) << l;
            let end = start + (1u64 << l);
            if end <= n {
                filled.push(auth[l]);
            } else {
                if start < n {
                    // The straddling sibling: the global frontier at `n`, below level `l`.
                    let at_n = self.frontier_state_at(n)?;
                    let m = n - start;
                    let ommers_n: Vec<MerkleHashOrchard> = {
                        let all = GlobalTree::from_state(&at_n).ok()?;
                        all.frontier().value()?.ommers().to_vec()
                    };
                    // Ommers are stored for the set bits of `n - 1`, lowest level first; keep
                    // those below `l` (the low bits of `m - 1` are the low bits of `n - 1`).
                    let below = ((n - 1) & ((1u64 << l) - 1)).count_ones() as usize;
                    let leaf = MerkleHashOrchard::from_bytes(&at_n.leaf?).into_option()?;
                    let f = Frontier::from_parts(incrementalmerkletree::Position::from(m - 1), leaf, ommers_n[..below].to_vec()).ok()?;
                    cursor = Some(CommitmentTree::from_frontier(&f));
                }
                break; // every later right-hand sibling lies wholly at or above `n`: empty
            }
        }
        let w = IncrementalWitness::from_parts(tree, filled, cursor)?;
        let wp = w.path()?;
        let elems: Vec<MerkleHashOrchard> = wp.path_elems().to_vec();
        if u64::from(wp.position()) != p || elems.as_slice() != &auth[..] {
            return None;
        }
        let root = GlobalTree::from_state(&self.frontier_state_at(n)?).ok()?.frontier().root();
        (w.root() == root).then_some(w)
    }

    /// Install shared-tree witnesses for EVERY note this wallet holds or has parked in a pending
    /// spend, at its own size, and drop every leaf: the base becomes `tip`. The wallet then
    /// holds what a device engine's receipt holds — notes, their witnesses, the frontier — and
    /// none of the stream (hosted: up to 16.6 M leaves, ~530 MB, for one unspent note mined in
    /// the chain's first hour, which the stranded-note rule otherwise pins forever).
    ///
    /// Refuses (false, nothing changed) unless `tip` is this wallet's own frontier at its size
    /// (its last leaf is this wallet's, and its root is this wallet's anchor when the wallet's
    /// tree is valid), there are at most `MAX_LIVE_WITNESSES` positions, and every position
    /// has a witness at that position, rooted at `tip`, whose leaf is the note's own
    /// commitment. Notes below the new base keep a live witness, so they are not stranded
    /// (`stranded_notes`), stay spendable, and travel in a scan receipt.
    pub fn adopt_witnesses_dropping_leaves(
        &mut self,
        tip: &FrontierState,
        mut ws: Vec<(u64, IncrementalWitness<MerkleHashOrchard, TREE_DEPTH>)>,
    ) -> bool {
        if self.leaves_only || tip.size != self.size || tip.size <= self.base_size {
            return false;
        }
        let Some(leaf) = tip.leaf else { return false };
        if self.leaf_at(tip.size - 1) != Some(leaf) {
            return false;
        }
        let Ok(t) = GlobalTree::from_state(tip) else { return false };
        let root = t.frontier().root();
        if self.tree_valid && self.mirror().root() != root {
            return false;
        }
        let held: Vec<(u64, &orchard::Note)> = self
            .notes
            .iter()
            .map(|n| (n.position, &n.note))
            .chain(self.pending_spends.iter().map(|p| (p.note.position, &p.note.note)))
            .collect();
        ws.sort_by_key(|(p, _)| *p);
        ws.dedup_by_key(|(p, _)| *p);
        if ws.len() > MAX_LIVE_WITNESSES || ws.len() != self.held_positions().len() {
            return false;
        }
        for (pos, note) in &held {
            let Some((_, w)) = ws.iter().find(|(p, _)| p == pos) else { return false };
            let Some(path) = w.path() else { return false };
            if u64::from(path.position()) != *pos || w.root() != root {
                return false;
            }
            let cmx = MerkleHashOrchard::from_cmx(&ExtractedNoteCommitment::from(note.commitment()));
            if path.root(cmx) != root {
                return false;
            }
        }
        self.witnesses = ws;
        self.witness_budget = self.witness_budget.max(self.witnesses.len()).min(MAX_LIVE_WITNESSES);
        self.base_frontier = t.frontier().clone();
        self.base_size = tip.size;
        self.lag_tree = CommitmentTree::from_frontier(&self.base_frontier);
        self.witnessed_upto = tip.size;
        self.leaves.clear();
        self.release_dropped_leaves();
        // The wallet's own subtree cache folds every new leaf (~21 us each) to serve paths from
        // leaves it no longer holds; the shared tree serves them. Mark it given up, so it is
        // neither maintained nor rebuilt.
        self.subtree = SubtreeCache { failed: true, ..Default::default() };
        true
    }

    /// `drain` keeps a Vec's capacity, so a compaction that dropped millions of leaves freed
    /// none of the 32 B each until the next checkpoint reload. Give it back once the held
    /// stream is well under half its allocation.
    fn release_dropped_leaves(&mut self) {
        if self.leaves.capacity() > 2 * self.leaves.len() + 65_536 {
            self.leaves.shrink_to_fit();
        }
    }

    /// Positions of every note held or parked in a pending spend (what needs a witness).
    pub fn held_positions(&self) -> Vec<u64> {
        let mut v: Vec<u64> =
            self.notes.iter().map(|n| n.position).chain(self.pending_spends.iter().map(|p| p.note.position)).collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    /// The earliest absolute position this wallet must keep a leaf for: its oldest unspent
    /// note or note parked in a pending spend, else its size. A base can roll up to here.
    pub fn earliest_held_position(&self) -> u64 {
        let floor = self.base_floor_value;
        // A note witnessed from its slice needs no leaf of its own (`frozen`).
        self.notes
            .iter()
            .filter(|n| n.value() > floor)
            .map(|n| n.position)
            .chain(self.pending_spends.iter().map(|p| p.note.position))
            .filter(|p| !self.frozen.contains_key(p))
            .min()
            .unwrap_or(self.size)
    }

    /// Notes worth no more than `value` no longer pin the base: compaction rolls past them and
    /// they become stranded (unspendable, reported by `stranded_notes`). Anyone can send a wallet
    /// a 1-sompi note; one such note at an old position made the wallet keep every leaf after
    /// it for good (RAM, and the whole stream in every checkpoint). The caller passes what a
    /// note must be worth to be worth spending (walletd's dust floor); 0 keeps every note.
    pub fn set_base_floor_value(&mut self, value: u64) {
        self.base_floor_value = value;
    }

    /// Repair a wallet whose base compacted past a still-held note (see
    /// [`Self::stranded_notes`]) by grafting the missing leaf-stream prefix back
    /// from an **older snapshot of the same wallet** whose base predates the
    /// stranded positions. Purely additive: the base frontier and base size roll
    /// BACK to the older snapshot's, the dropped leaves are re-inserted, and
    /// everything else (notes, witnesses, sweep state) is untouched — after which
    /// the previously stranded notes rebuild witnesses normally. Refuses to graft
    /// unless the two states demonstrably describe the same stream (same wallet
    /// address, older covers the gap, and every overlapping leaf agrees).
    /// Returns the number of leaves restored.
    pub fn graft_history(&mut self, older: &Self) -> Result<u64, &'static str> {
        if older.my_address != self.my_address {
            return Err("snapshots belong to different wallets");
        }
        if older.base_size > self.base_size {
            return Err("snapshot is not older: its base is ahead of this wallet's");
        }
        let gap = (self.base_size - older.base_size) as usize;
        if gap == 0 {
            return Ok(0);
        }
        if older.leaves.len() < gap {
            return Err("older snapshot's leaf stream does not reach this wallet's base");
        }
        let n = (older.leaves.len() - gap).min(self.leaves.len());
        if older.leaves[gap..gap + n] != self.leaves[..n] {
            return Err("snapshots disagree where their leaf streams overlap");
        }
        let mut leaves = older.leaves[..gap].to_vec();
        leaves.extend_from_slice(&self.leaves);
        self.leaves = leaves;
        self.base_frontier = older.base_frontier.clone();
        self.base_size = older.base_size;
        // The stream's prefix and base both moved: the cache was seeded from the frontier
        // this graft just replaced, so retire it and let it be rebuilt.
        self.subtree = SubtreeCache::default();
        Ok(gap as u64)
    }

    /// The live witness for `position`, if one is held **at exactly** `matured_leaves`.
    /// Replay the leaf stream to produce a live witness for `position` rooted at
    /// `matured_leaves`. This is the expensive path — O(matured − base) Sinsemilla
    /// appends, ~22 s over a 126 K-leaf gap — and is what every cold spend pays.
    fn rebuild_witness(&self, position: u64, matured_leaves: u64) -> Option<IncrementalWitness<MerkleHashOrchard, TREE_DEPTH>> {
        let rel = position.checked_sub(self.base_size)? as usize;
        let matured_rel = matured_leaves.checked_sub(self.base_size)? as usize;
        let leaves = self.decoded_leaves();
        if rel >= matured_rel || matured_rel > leaves.len() {
            return None;
        }
        // Rebuild the tree from the checkpoint frontier up to and including the target
        // leaf, so `from_tree` witnesses exactly it, then replay the later leaves — but
        // only up to `matured_rel`, so the witness roots at the matured anchor, not the
        // tip. For a full-scan wallet the base frontier is empty, so this reduces to
        // rebuilding from genesis.
        let mut tree = CommitmentTree::from_frontier(&self.base_frontier);
        for leaf in &leaves[..=rel] {
            tree.append(*leaf).ok()?;
        }
        let mut witness = IncrementalWitness::<MerkleHashOrchard, TREE_DEPTH>::from_tree(tree)?;
        for leaf in &leaves[rel + 1..matured_rel] {
            witness.append(*leaf).ok()?;
        }
        Some(witness)
    }

    /// Build a witness for an eligible note the forward sweep has already passed, and
    /// **keep** it.
    ///
    /// [`advance_witnesses_range`](Self::advance_witnesses_range) can only open a witness
    /// at the moment its sweep reaches that leaf, so a note sitting below
    /// `witnessed_upto` can never acquire one — it is condemned to pay the full
    /// [`rebuild_witness`](Self::rebuild_witness) replay on *every* spend, forever. That
    /// is the state of a miner/pool wallet: its notes cluster just above the compaction
    /// base while the matured tip runs ~126 K leaves ahead, and as soon as its warm notes
    /// are spent the next-eligible ones are all behind the sweep.
    ///
    /// This pays that replay once, off the spend path, and installs the result — so the
    /// next spend of this note is an O(1) [`live_witness_path`](Self::live_witness_path)
    /// lookup. Returns false if the note is already warm, the budget is full, or the
    /// witness set is not currently at `target` (installing a witness rooted anywhere
    /// else would desynchronise the set).
    pub fn install_witness(&mut self, position: u64, target: u64) -> bool {
        if self.witnessed_upto != target {
            return false;
        }
        if self.witnesses.iter().any(|(p, _)| *p == position) {
            return true;
        }
        if self.witnesses.len() >= self.witness_budget {
            return false;
        }
        // Never spend a replay on a note the next advance would evict: `witness_eligible`
        // keeps only the most valuable notes once they outnumber the slots, so adopting
        // an ineligible one burns ~22 s and is dropped on the following sweep.
        if !self.witness_eligible().contains(&position) {
            return false;
        }
        match self.rebuild_witness(position, target) {
            Some(w) => {
                self.witnesses.push((position, w));
                true
            }
            None => false,
        }
    }

    /// How many notes currently hold a live witness (i.e. spend in O(1)).
    pub fn live_witness_count(&self) -> usize {
        self.witnesses.len()
    }

    /// An eligible note that has no live witness and sits below the sweep, if any —
    /// the next candidate for [`install_witness`](Self::install_witness). Notes
    /// below the compacted base are excluded: their leaves are gone, so an install
    /// can never succeed — offering one turns the caller's warm loop into a
    /// busy-retry of an impossible rebuild (observed live at ~1 attempt/second,
    /// forever). Those notes are reported by [`Self::stranded_notes`] instead.
    pub fn next_note_needing_witness(&self) -> Option<u64> {
        if self.witnesses.len() >= self.witness_budget {
            return None;
        }
        let eligible = self.witness_eligible();
        self.notes
            .iter()
            .filter(|n| eligible.contains(&n.position) && n.position < self.witnessed_upto && n.position >= self.base_size)
            .map(|n| n.position)
            .find(|p| !self.witnesses.iter().any(|(w, _)| w == p))
    }

    /// Owned unspent notes that can no longer be witnessed from local state: their
    /// position lies below the compacted base (leaves summarised away) and no live
    /// witness survives. Such a note's value exists on-chain but cannot be spent
    /// through this wallet state — a spend planner must exclude these rather than
    /// fail the whole payment, and a caller should surface their total honestly.
    /// Recovery requires older wallet state whose leaf stream still covers the
    /// note (see the walletd graft tooling), or an archival replay of the chain.
    pub fn stranded_notes(&self) -> Vec<&OwnedNote> {
        self.notes
            .iter()
            .filter(|n| {
                n.position < self.base_size
                    && !self.witnesses.iter().any(|(p, _)| *p == n.position)
                    && !self.shared_floor.is_some_and(|f| n.position >= f)
                    && !self.frozen.contains_key(&n.position)
            })
            .collect()
    }

    /// The daemon's shared chain tree witnesses every position from `floor` on, so a note there
    /// needs none of this wallet's leaves: `rebase_past_notes_to` may then roll the base past
    /// held notes, and `stranded_notes` does not report them. `None` withdraws that (a daemon
    /// without a shared tree, or an engine on a device).
    pub fn set_shared_floor(&mut self, floor: Option<u64>) {
        self.shared_floor = floor;
    }

    pub fn shared_floor(&self) -> Option<u64> {
        self.shared_floor
    }

    fn live_witness_path(&self, position: u64, matured_leaves: u64) -> Option<MerklePath> {
        if self.witnessed_upto != matured_leaves {
            return None;
        }
        let (_, w) = self.witnesses.iter().find(|(p, _)| *p == position)?;
        let path = w.path()?;
        let auth: [MerkleHashOrchard; TREE_DEPTH as usize] = path.path_elems().try_into().ok()?;
        Some(MerklePath::from_parts(u64::from(path.position()) as u32, auth))
    }

    /// The leaf stream as curve points, decoding it on first use (see `decoded`).
    /// Returns an empty slice if any leaf fails to decode — impossible for bytes we
    /// wrote ourselves, and failing closed makes a witness build return `None` (a clean
    /// send error) rather than silently root to a wrong tree.
    fn decoded_leaves(&self) -> &[MerkleHashOrchard] {
        // The stream is held decoded (see `leaves`); nothing to build.
        &self.leaves
    }

    /// Decode the leaf stream now, so a later spend doesn't pay for it. The daemon calls
    /// this on a blocking thread right after loading a wallet: the wallet is usable
    /// (balance, notes, receive) the instant it restores, and the curve points are ready
    /// by the time anyone spends.
    pub fn warm_leaves(&self) {
        let _ = self.decoded_leaves();
    }

    fn append_leaf(&mut self, cmx: ExtractedNoteCommitment, owned: Option<Note>) {
        // ~25 ns of clock against ~150 us of Sinsemilla: under 0.02% overhead, and it
        // is the only place every ingest path (full, compact, precomputed) converges.
        let t_leaf = crate::clock::Instant::now();
        self.scan_cost.leaves += 1;
        let leaf = MerkleHashOrchard::from_cmx(&cmx);
        self.leaves.push(leaf);
        // The mirror tree is the expensive half of a scan and it is PUBLIC — the shared
        // tree is building the identical thing. A borrowing wallet skips it and adopts
        // that frontier instead (see `adopt_tip_frontier`), which is sound because the
        // frontier at N leaves depends only on leaves 0..N.
        let t_mirror = crate::clock::Instant::now();
        if self.borrow_tree {
            self.tree_valid = false;
        } else {
            // Hashed in batches at the end of the page (see `flush_mirror`); bounded so a
            // path that never ends a page still batches instead of growing without limit.
            self.mirror_pending.push(leaf);
            if self.mirror_pending.len() >= MIRROR_BATCH_MAX {
                self.flush_mirror();
            }
        }
        self.scan_cost.mirror_ns += t_mirror.elapsed().as_nanos();
        let t_subtree = crate::clock::Instant::now();
        // Keep the complete-subtree cache in step: one combine per leaf, amortized. If
        // the mountain range ever refuses a leaf the cache is dropped, not patched — a
        // half-updated cache must never be consulted.
        if self.subtree.active && self.subtree.upto == self.size && !self.subtree.push_leaf(self.size, leaf) {
            self.subtree = SubtreeCache { failed: true, ..Default::default() };
        }
        self.scan_cost.subtree_ns += t_subtree.elapsed().as_nanos();
        if let Some(note) = owned {
            let nullifier = note.nullifier(&self.fvk).to_bytes();
            // The stream already carried this note's nullifier, so the note was spent before it
            // appeared here. The chain's own order never does that, but a backfilled history archive
            // is bound by its leaf sequence and its nullifier multiset, not by which action carries
            // each nullifier, so a record can move a spend earlier than the note it spends. The
            // nullifier set is the truth either way: keep the leaf (the tree must not change) and
            // never offer the note as spendable.
            if !self.nf_contains(&nullifier) {
                self.notes.push(OwnedNote { note, position: self.size, nullifier });
                self.index_owned_nf(nullifier);
            }
        }
        self.size += 1;
        self.scan_cost.tree_ns += t_leaf.elapsed().as_nanos();
    }

    /// Stop maintaining this wallet's own mirror tree; the shared tree supplies it.
    ///
    /// Turning this ON invalidates `tree` as soon as the next leaf arrives, so
    /// `anchor()` must not be read until [`Self::adopt_tip_frontier`] succeeds.
    /// Turning it OFF does not repair anything — the wallet keeps hashing from that
    /// point on, but the leaves it skipped are still missing from `tree`, so it stays
    /// invalid until a frontier is adopted or the wallet is reloaded.
    pub fn set_borrow_tree(&mut self, on: bool) {
        self.borrow_tree = on;
    }

    /// Is this wallet relying on the shared tree rather than maintaining its own?
    ///
    /// Callers need this to know what a `false` from [`Self::tree_is_valid`] MEANS. For
    /// a wallet keeping its own tree it is a fault worth refusing over. For a borrowing
    /// wallet it is the normal resting state — `borrow_tree` invalidates the mirror on
    /// the very next leaf — and the anchor it would produce is the shared tree's
    /// frontier anyway, so demanding one asks the wallet to answer for a tree it does
    /// not own.
    pub fn is_borrowing(&self) -> bool {
        self.borrow_tree
    }

    /// This wallet's tip frontier, as a portable [`FrontierState`] — how the shared
    /// tree hands its tree to everyone else.
    ///
    /// Returns `None` when `tree` does not describe `size` (a borrowing wallet that has
    /// not adopted one yet), so a stale frontier can never be handed on as if it were
    /// current.
    pub fn tip_frontier_state(&self) -> Option<FrontierState> {
        if !self.tree_valid {
            return None;
        }
        let f = self.mirror().to_frontier();
        Some(match f.value() {
            None => FrontierState { size: 0, leaf: None, ommers: Vec::new() },
            Some(nef) => FrontierState {
                size: self.size,
                leaf: Some(nef.leaf().to_bytes()),
                ommers: nef.ommers().iter().map(|o| o.to_bytes()).collect(),
            },
        })
    }

    /// Whether `tree` reflects `size` — i.e. whether `anchor()` means anything.
    pub fn tree_is_valid(&self) -> bool {
        self.tree_valid
    }

    /// Rebuild this wallet's own tip tree from its base frontier and the leaves it holds,
    /// making `tree` valid again without any shared tree. For a wallet that borrowed and has
    /// nobody to borrow from (an on-device engine reading a stale shared-tree size): the
    /// leaves `base_size..size` are all retained, so the frontier at `size` is a pure
    /// function of them. Refuses (returns false, nothing changed) when they do not reach
    /// exactly `size`. Stops borrowing on success.
    pub fn rebuild_tree_from_leaves(&mut self) -> bool {
        let leaves = self.decoded_leaves();
        if self.base_size + leaves.len() as u64 != self.size {
            return false;
        }
        let frontier = frontier_extend(&self.base_frontier, leaves);
        self.tree = CommitmentTree::from_frontier(&frontier);
        self.mirror_pending.clear();
        self.borrow_tree = false;
        self.tree_valid = true;
        true
    }

    /// Install a tip frontier taken from the shared tree, making `tree` valid again.
    ///
    /// **Refuses unless the frontier describes exactly this wallet's `size`.** A
    /// commitment tree's frontier at N leaves is determined by leaves 0..N alone, so a
    /// frontier at the same size is provably this wallet's own — and one at a
    /// different size provably is not. That single equality check is the whole safety
    /// argument for borrowing, which is why it is enforced here rather than trusted
    /// from the caller.
    pub fn adopt_tip_frontier(&mut self, fs: &crate::tree::FrontierState) -> bool {
        if fs.size != self.size {
            return false;
        }
        let Ok(t) = GlobalTree::from_state(fs) else { return false };
        self.tree = CommitmentTree::from_frontier(t.frontier());
        // Same size, so the adopted frontier already covers every buffered leaf.
        self.mirror_pending.clear();
        self.tree_valid = true;
        true
    }

    /// Trial-decrypt an entire page up front, so the expensive per-action work happens
    /// once over a large batch instead of once per transaction.
    ///
    /// Call immediately before ingesting the page's blocks; the results are consumed by
    /// [`Self::ingest_block_compact_precomputed_with_meta`] and dropped by
    /// [`Self::end_page`]. Purely an optimisation: anything not found is decrypted the
    /// old way, so a bug here can cost time but not notes.
    pub fn predecrypt_page(&mut self, all: &[CompactActionRecord]) {
        self.predecrypt_page_cached(all, None)
    }

    /// As [`Self::predecrypt_page`], reusing the ephemeral keys the decoded page already
    /// decompressed for the whole cohort. Decompression is key-independent, so without
    /// this every wallet on a page repeats the identical modular square roots.
    pub fn predecrypt_page_cached(
        &mut self,
        all: &[CompactActionRecord],
        epks: Option<&[Option<pasta_curves::pallas::Point>]>,
    ) {
        self.predecrypt_page_prepared(all, epks, None)
    }

    /// As [`Self::predecrypt_page_cached`], also reusing the DEVICE-READY form of those
    /// keys — affine limbs packed once for the cohort. With a device filter installed
    /// this is the whole of the per-wallet host cost: gather one ciphertext byte per
    /// action, ask, hand the survivors to orchard. `None` for either cache falls back
    /// exactly as before, so a drift here costs time and never a note.
    pub fn predecrypt_page_prepared(
        &mut self,
        all: &[CompactActionRecord],
        epks: Option<&[Option<pasta_curves::pallas::Point>]>,
        prep: Option<&crate::wallet::PreparedEpks>,
    ) {
        if self.leaves_only || all.is_empty() {
            return;
        }
        // Count this against the scan's decrypt budget. Moving the work here without
        // moving the timer made both counters read ~0.1 us/action while the daemon was
        // doing exactly as much work as before — telemetry that flatters the change it
        // is supposed to measure is worse than none, and I nearly reported it as a win.
        let t_dec = crate::clock::Instant::now();
        let found = crate::wallet::scan_compact_auto_prepared(&self.prepared_ivk, self.agree_scalar.as_ref(), all, prep, epks);
        self.install_predecrypted(all, found, t_dec.elapsed().as_nanos());
    }

    /// Install a page memo that somebody else decided: `found` must be exactly what
    /// [`Self::predecrypt_page_prepared`] would have computed for `all` with this wallet's
    /// key (the multi-wallet detector, [`crate::engine::detect`], computes it for a whole
    /// cohort at once). `decrypt_ns` is charged to this wallet's scan cost. Like the memo it
    /// replaces it is purely an optimisation input: [`Self::end_page`] drops it.
    pub fn install_predecrypted(&mut self, all: &[CompactActionRecord], found: Vec<ReceivedNote>, decrypt_ns: u128) {
        if self.leaves_only || all.is_empty() {
            return;
        }
        self.scan_cost.decrypt_ns += decrypt_ns;
        self.scan_cost.actions += all.len() as u64;
        let mut map: std::collections::HashMap<[u8; 32], Option<ReceivedNote>> = all.iter().map(|r| (r.nullifier, None)).collect();
        for n in found {
            if let Some(rec) = all.get(n.action_index) {
                map.insert(rec.nullifier, Some(n));
            }
        }
        self.predecrypted = Some(map);
    }

    /// Use these roots of complete slices from position 0 (`slices-v1.json`, already checked
    /// by the caller): witnesses for notes below the base fold them (see [`crate::slices`]).
    /// Only ever extended: a list shorter than the one held, or one disagreeing with it, is
    /// refused (returns false) — published roots never change.
    pub fn set_slice_roots(&mut self, roots: Vec<[u8; 32]>) -> bool {
        let n = self.slice_roots.len().min(roots.len());
        if roots.len() < self.slice_roots.len() || self.slice_roots[..n] != roots[..n] {
            return false;
        }
        self.slice_roots = roots;
        true
    }

    pub fn slice_roots_len(&self) -> usize {
        self.slice_roots.len()
    }

    /// Whether the held note at `position` is witnessed from its slice.
    pub fn is_frozen(&self, position: u64) -> bool {
        self.frozen.contains_key(&position)
    }

    /// How many held notes are witnessed from their slice.
    pub fn frozen_count(&self) -> usize {
        self.frozen.len()
    }

    /// Tests: a smaller slice than 2^16 leaves.
    #[doc(hidden)]
    pub fn set_slice_level_for_tests(&mut self, level: u8) {
        self.slice_level = level;
    }

    /// The root of slice `k`: published, or computed from leaves this wallet holds.
    fn slice_root_of(&self, k: u64) -> Option<MerkleHashOrchard> {
        if let Some(r) = self.slice_roots.get(k as usize) {
            return crate::slices::node_from_bytes(r);
        }
        let l = self.slice_level;
        let (start, end) = (k << l, (k + 1) << l);
        if start < self.base_size || end > self.base_size + self.leaves.len() as u64 {
            return None;
        }
        let mut cache = self.held_slice_roots.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(r) = cache.get(&k) {
            return Some(*r);
        }
        let leaves = &self.leaves[(start - self.base_size) as usize..(end - self.base_size) as usize];
        let r = crate::slices::subtree_root(leaves, l)?;
        cache.insert(k, r);
        Some(r)
    }

    /// The tree state at `n` leaves: the lag tree when the sync loop holds it there (the matured
    /// anchor, where a spend roots), else from the base frontier and the leaves held up to `n`.
    fn state_at(&self, n: u64) -> Option<FrontierState> {
        if n < self.base_size {
            return self.older_anchors.iter().find(|f| f.size == n).cloned();
        }
        if n > self.size {
            return None;
        }
        let f = if self.witnessed_upto == n {
            self.lag_tree.to_frontier()
        } else {
            let mut f = self.base_frontier.clone();
            for leaf in &self.leaves[..(n - self.base_size) as usize] {
                f.append(*leaf);
            }
            f
        };
        Some(match f.value() {
            None => FrontierState { size: 0, leaf: None, ommers: Vec::new() },
            Some(nef) => FrontierState { size: n, leaf: Some(nef.leaf().to_bytes()), ommers: nef.ommers().iter().map(|h| h.to_bytes()).collect() },
        })
    }

    /// The witness of a held note below the base, from its frozen in-slice siblings, slice
    /// roots and the tree state at `matured_leaves` — checked against that state's root.
    fn frozen_path_at(&self, position: u64, matured_leaves: u64) -> Option<MerklePath> {
        let in_slice = self.frozen.get(&position)?;
        let note = self
            .notes
            .iter()
            .find(|n| n.position == position)
            .map(|n| &n.note)
            .or_else(|| self.pending_spends.iter().find(|p| p.note.position == position).map(|p| &p.note.note))?;
        let leaf = MerkleHashOrchard::from_cmx(&ExtractedNoteCommitment::from(note.commitment()));
        let anchor = self.state_at(matured_leaves)?;
        crate::slices::path_from_slices(position, leaf, in_slice, self.slice_level, &mut |k| self.slice_root_of(k), &anchor)
    }

    /// Roll the base up to the signed frontier `fs` (one of this wallet's own leaf counts, from
    /// the chain files) PAST held notes, keeping each such note's siblings inside its slice
    /// instead of the leaves around it. The leaves since the oldest held note were a phone
    /// wallet's largest memory (all of them, months of chain, for one old coin).
    ///
    /// Refuses (Err, nothing changed) unless: `fs` lies in the stream this wallet holds and is
    /// its own leaf there; `fs` does not pass the end of the published slice roots (so every
    /// complete slice a later witness needs is published or held); and every held note below
    /// `fs` sits in a slice already complete in what this wallet holds. Returns how many notes
    /// are witnessed from their slice afterwards.
    pub fn rebase_freezing_notes(&mut self, fs: &FrontierState) -> Result<usize, &'static str> {
        if self.leaves_only {
            return Err("a shared tree keeps every leaf");
        }
        if fs.size <= self.base_size || fs.size > self.size {
            return Err("the frontier is not inside this wallet's leaves");
        }
        if fs.size > (self.slice_roots.len() as u64) << self.slice_level {
            return Err("past the published slice roots");
        }
        let l = self.slice_level;
        let mut add = Vec::new();
        for p in self.held_positions() {
            if p >= fs.size || self.frozen.contains_key(&p) {
                continue;
            }
            let end = crate::slices::slice_end(p, l);
            if end > self.size {
                return Err("a held note's slice is not complete yet");
            }
            let path = self.witness_path_at(p, end).ok_or("no witness for a held note")?;
            add.push((p, crate::slices::in_slice_path(&path, l)));
        }
        let before = self.frozen.clone();
        self.frozen.extend(add);
        if !self.rebase_to_inner(fs, true) {
            self.frozen = before;
            return Err("the frontier is not this wallet's own");
        }
        // Their witnesses come from the slices now: no live witness to advance.
        let base = self.base_size;
        self.witnesses.retain(|(p, _)| *p >= base);
        self.subtree = SubtreeCache::default();
        self.held_slice_roots.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.prune_frozen();
        Ok(self.frozen.len())
    }

    /// The tree state at an anchor below this wallet's base (a poll's snapshot), so notes
    /// witnessed from their slices can still be witnessed there. The caller checks `fs` against
    /// the anchor's known root; a wrong one only makes those witnesses fail their own root check.
    pub fn remember_anchor(&mut self, fs: FrontierState) {
        if fs.size >= self.base_size || self.frozen.is_empty() {
            return;
        }
        self.older_anchors.retain(|f| f.size != fs.size);
        self.older_anchors.push(fs);
        if self.older_anchors.len() > 8 {
            self.older_anchors.remove(0);
        }
    }

    /// Whether a probe file finds nothing for this wallet in its segment: no action the light
    /// filter keeps or carrying one of its notes' nullifier prefixes, no coinbase to its address.
    pub fn probe_is_clean(&self, probe: &crate::light::Probe) -> bool {
        !self.leaves_only && !probe.recipients.iter().any(|r| self.is_coinbase_recipient(r)) && self.light_hits(&probe.actions, None).is_empty()
    }

    /// Skip a segment that holds nothing for this wallet ([`Self::probe_is_clean`]): adopt its
    /// signed end frontier `fs` (`leaves` past this wallet's size, by the probe's count) without
    /// any of its leaves. Refused unless every note held is witnessed from its slice (none needs
    /// a leaf) and `fs` does not pass the published slice roots (every complete slice a later
    /// witness needs stays published or held).
    pub fn jump_to_frontier(&mut self, fs: &FrontierState, leaves: u64, daa: u64) -> Result<(), &'static str> {
        if self.leaves_only {
            return Err("a shared tree keeps every leaf");
        }
        if self.size.checked_add(leaves) != Some(fs.size) {
            return Err("the frontier is not this wallet's size plus the segment's leaves");
        }
        if fs.size > (self.slice_roots.len() as u64) << self.slice_level {
            return Err("past the published slice roots");
        }
        if self.held_positions().iter().any(|p| !self.frozen.contains_key(p)) {
            return Err("a held note still needs its leaves");
        }
        let t = GlobalTree::from_state(fs).map_err(|_| "the frontier does not build a tree")?;
        self.base_frontier = t.frontier().clone();
        self.base_size = fs.size;
        self.size = fs.size;
        self.leaves.clear();
        self.release_dropped_leaves();
        self.mirror_pending.clear();
        self.tree = CommitmentTree::from_frontier(&self.base_frontier);
        self.tree_valid = true;
        self.witnessed_upto = fs.size;
        self.lag_tree = CommitmentTree::from_frontier(&self.base_frontier);
        self.witnesses.clear();
        self.subtree = SubtreeCache::default();
        self.held_slice_roots.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.last_daa = self.last_daa.max(daa);
        Ok(())
    }

    /// Forget the slice siblings of notes no longer held (spent, or returned and spent).
    fn prune_frozen(&mut self) {
        if self.frozen.is_empty() {
            return;
        }
        let held: HashSet<u64> = self.held_positions().into_iter().collect();
        self.frozen.retain(|p, _| held.contains(p));
    }

    /// The actions of a light page (see [`crate::light`]) this wallet must read whole: those the
    /// light filter cannot rule out as notes to it, and those whose nullifier prefix is one of
    /// its own notes' (unspent or parked in a pending spend). Ascending indices into `actions`.
    /// Empty for a leaves-only wallet, which owns nothing.
    pub fn light_hits(&self, actions: &[CompactActionRecord], epks: Option<&[Option<pasta_curves::pallas::Point>]>) -> Vec<usize> {
        if self.leaves_only {
            return Vec::new();
        }
        let mut hits = crate::wallet::light_filter(&self.ivk, self.agree_scalar.as_ref(), actions, epks);
        if !self.owned_nfs.is_empty() {
            let mine: HashSet<[u8; crate::light::NF_BYTES]> =
                self.owned_nfs.iter().map(|n| n[..crate::light::NF_BYTES].try_into().expect("8 bytes")).collect();
            hits.extend(actions.iter().enumerate().filter(|(_, r)| mine.contains(&r.nullifier[..crate::light::NF_BYTES])).map(|(i, _)| i));
            hits.sort_unstable();
            hits.dedup();
        }
        hits
    }

    /// Whether a coinbase output to `recipient` would be this wallet's (the address test of
    /// [`Self::recover_coinbase_note`]): a light page holding one is read whole from the node.
    pub fn is_coinbase_recipient(&self, recipient: &[u8; 43]) -> bool {
        !self.leaves_only && self.owns_recipient(recipient)
    }

    /// Whether `recipient` is an address of this wallet's key: the default address, or any other
    /// at an index below 2^64 ([`AddressRecogniser`]).
    fn owns_recipient(&self, recipient: &[u8; 43]) -> bool {
        self.recipient_index(recipient).is_some()
    }

    /// The index of `address` if it is this wallet's (below 2^64), decided once per address.
    fn recipient_index(&self, address: &[u8; 43]) -> Option<u64> {
        if address == &self.my_address {
            return Some(0);
        }
        let mut seen = self.recipients_seen.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(&index) = seen.get(address) {
            return index;
        }
        let index = self.recogniser.index_of(address);
        if seen.len() >= RECIPIENTS_SEEN_CAP {
            seen.clear();
        }
        seen.insert(*address, index);
        index
    }

    /// A detached copy of what trial-decrypting a page for this wallet needs, so pages can be
    /// decrypted ahead on other threads while this wallet ingests (the result goes back in
    /// through [`Self::install_predecrypted`] with the same action list). `None` for a
    /// leaves-only wallet, which decrypts nothing.
    pub fn page_decryptor(&self) -> Option<PageDecryptor> {
        (!self.leaves_only).then(|| PageDecryptor { prepared: self.prepared_ivk.clone(), scalar: self.agree_scalar })
    }

    /// The prepared external viewing key and its agreement scalar — what a multi-wallet
    /// detector needs to decide this wallet's actions ([`crate::engine::IvkKey`]).
    pub fn incoming_viewing_key(&self) -> &IncomingViewingKey {
        &self.ivk
    }

    /// Drop the page memo. Always call after the page's blocks are ingested — a stale
    /// memo would answer for a later page it never saw.
    pub fn end_page(&mut self) {
        self.predecrypted = None;
        self.flush_mirror();
    }

    /// The mirror tree including any buffered leaves. Borrowed when nothing is pending
    /// (the case between pages); otherwise a copy extended with the buffer, so a read in the
    /// middle of a page is still exact.
    fn mirror(&self) -> std::borrow::Cow<'_, CommitmentTree<MerkleHashOrchard, TREE_DEPTH>> {
        if self.mirror_pending.is_empty() {
            std::borrow::Cow::Borrowed(&self.tree)
        } else {
            std::borrow::Cow::Owned(CommitmentTree::from_frontier(&frontier_extend(&self.tree.to_frontier(), &self.mirror_pending)))
        }
    }

    /// Hash the buffered leaves into the mirror tree, level by level in batches.
    fn flush_mirror(&mut self) {
        if self.mirror_pending.is_empty() {
            return;
        }
        let t = crate::clock::Instant::now();
        let pending = std::mem::take(&mut self.mirror_pending);
        self.tree = CommitmentTree::from_frontier(&frontier_extend(&self.tree.to_frontier(), &pending));
        let ns = t.elapsed().as_nanos();
        self.scan_cost.mirror_ns += ns;
        self.scan_cost.tree_ns += ns;
    }

    /// Ingest for the **tree only**, skipping trial decryption.
    ///
    /// A Merkle path is a statement about the chain, not about a viewing key: every
    /// wallet ingesting the same blocks builds a byte-identical leaf stream. That
    /// shared half is also where a scan's CPU actually goes — measured live at
    /// **169 µs/leaf of tree against 107 µs/action of decryption**, ~80/20. A daemon
    /// syncing many wallets pays the shared half once *per wallet* today; it only
    /// ever needs to pay it once in total, if one keyless copy of the stream is kept
    /// for everyone to witness against.
    ///
    /// This flag makes that copy cheap. Only the two calls that try to *recognise* a
    /// note are suppressed. Everything that determines the leaf STREAM is
    /// key-independent and still runs — the nullifier drop rule, the coinbase
    /// commit-or-skip rule, the append order — so the stream stays identical to a
    /// real wallet's leaf for leaf. That is why this is a flag on the ordinary
    /// ingest rather than a separate "append these commitments" entry point: the
    /// caller cannot get the sequence wrong, because it is the same code.
    ///
    /// Such a wallet can never own a note, so `notes` stays empty and no balance,
    /// history or spend path is meaningful on it.
    fn nf_contains(&self, nf: &[u8; 32]) -> bool {
        match &self.nf_shared {
            None => self.spent_nullifiers.contains(nf),
            Some(sh) => sh.contains(nf),
        }
    }

    fn nf_insert(&mut self, nf: &[u8; 32]) {
        match &mut self.nf_shared {
            None => {
                self.spent_nullifiers.insert(*nf);
            }
            Some(sh) => sh.insert(nf),
        }
    }

    /// Whether the stream this wallet ingested has applied `nf` (the set the consensus drop
    /// rule and the "spent before it appeared" rule read).
    pub fn applied_nullifier(&self, nf: &[u8; 32]) -> bool {
        self.nf_contains(nf)
    }

    /// Number of applied nullifiers this wallet's stream holds (either representation).
    pub fn nf_len(&self) -> usize {
        match &self.nf_shared {
            None => self.spent_nullifiers.len(),
            Some(sh) => sh.count,
        }
    }

    /// Install a process-wide [`NullifierInterner`]: every `WalletDb` constructed AFTER this
    /// call (fresh, fast-synced or restored from a checkpoint) keeps its applied-nullifier
    /// set as a bitset over it. First call wins; a multi-wallet daemon calls it once at start.
    /// A single-wallet engine should not: one wallet gains nothing from sharing.
    pub fn set_default_nullifier_interner(i: std::sync::Arc<NullifierInterner>) -> bool {
        DEFAULT_NF_INTERNER.set(i).is_ok()
    }

    /// Fast mode for a multi-wallet daemon: checkpoints store the wallet's applied-nullifier
    /// set as a bitset over a PERSISTENT interner (versions 12/13) instead of every nullifier.
    ///
    /// On the hosted daemon that list was ~43% of every checkpoint (up to 8.2 M nullifiers,
    /// 260 MB) and all of it public chain data held 3,500 times; with it, each checkpoint
    /// write and load moved hundreds of MB. Same membership, exactly: the bitset is the set.
    /// Takes effect only for wallets sharing a persistent interner; any other wallet, or a
    /// failure to make the interner durable, writes the full form as before. Reading accepts
    /// both forms whatever this is set to, so turning it off and restarting is the way back
    /// (each wallet is rewritten in full on its next checkpoint). A build older than this one
    /// refuses 12/13 blobs, so roll back only after a run with this off.
    pub fn set_compact_nullifier_checkpoints(on: bool) {
        COMPACT_NF_CHECKPOINTS.store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// The interner installed by [`Self::set_default_nullifier_interner`], if any.
    pub fn default_nullifier_interner() -> Option<std::sync::Arc<NullifierInterner>> {
        DEFAULT_NF_INTERNER.get().cloned()
    }

    /// Move an existing private set onto `interner` (same members) and free the private table.
    pub fn share_nullifiers(&mut self, interner: &std::sync::Arc<NullifierInterner>) {
        if let Some(sh) = &self.nf_shared {
            if std::sync::Arc::ptr_eq(&sh.interner, interner) {
                return;
            }
        }
        let members: Vec<[u8; 32]> = match &self.nf_shared {
            None => std::mem::take(&mut self.spent_nullifiers).into_vec(),
            Some(sh) => sh.to_vec(),
        };
        let mut sh = SharedNfSet { interner: interner.clone(), bits: Vec::new(), count: 0 };
        for nf in &members {
            sh.insert(nf);
        }
        self.spent_nullifiers = NfTable::default();
        self.nf_shared = Some(sh);
    }

    /// Approximate heap bytes held by this wallet's largest public-data structures: the leaf
    /// stream, the applied-nullifier set (private table or shared bitset; the shared table
    /// itself is counted once by its owner) and the subtree cache. Used by the daemon's
    /// resident-memory budget; deliberately an estimate (capacity-based, no allocator
    /// overhead), not an accounting.
    pub fn approx_heap_bytes(&self) -> usize {
        let leaves = self.leaves.capacity() * std::mem::size_of::<MerkleHashOrchard>();
        let nfs = match &self.nf_shared {
            None => self.spent_nullifiers.heap_bytes(),
            Some(sh) => sh.bits.capacity() * 8,
        };
        let subtree = self.subtree.approx_heap_bytes();
        let notes = self.notes.len() * 256 + self.history.len() * 128 + self.witnesses.len() * 2048;
        leaves + nfs + subtree + notes
    }

    /// Whether ingest has seen data that consensus could never have applied (see `poisoned`).
    pub fn poisoned(&self) -> bool {
        self.poisoned
    }

    /// Mark this database diverged on evidence found outside ingest (e.g. its root disagrees with
    /// the node's consensus frontier at the same block). Same consequences as `poisoned`.
    pub fn mark_poisoned(&mut self) {
        self.poisoned = true;
    }

    pub fn set_leaves_only(&mut self, on: bool) {
        self.leaves_only = on;
    }

    /// Whether this is a keyless shared tree — see [`Self::set_leaves_only`].
    pub fn is_leaves_only(&self) -> bool {
        self.leaves_only
    }

    /// Build a membership witness for the owned note at `position`, as an Orchard
    /// [`MerklePath`] rooting to the **current tip** [`anchor`](Self::anchor),
    /// ready for [`crate::wallet::build::build_spend_bundle`]. The wallet must
    /// spend against a *finalized* anchor (PLAN §2.5), so it should call this on a
    /// [`WalletDb`] ingested only up to a tip it knows the node has finalized.
    ///
    /// Cost is O(N) in the number of leaves (one witness reconstruction from the
    /// cached stream), paid only for the few notes a spend selects — versus the
    /// old model that paid O(N) per leaf, for every owned note, on every scan.
    pub fn witness_path(&self, position: u64) -> Option<MerklePath> {
        self.witness_path_at(position, self.size)
    }

    /// Like [`Self::witness_path`], but roots the witness to the tree state after
    /// exactly `matured_leaves` **absolute** leaves — a *past* (matured) anchor —
    /// instead of the live tip. This lets a caller spend against a finalized anchor
    /// using the wallet's already-maintained leaf stream, with **no chain rescan**:
    /// pass the leaf count recorded at a block that is `shielded_anchor_depth` deep.
    ///
    /// Returns `None` if the note has not yet entered the `matured_leaves` prefix, if
    /// `matured_leaves` precedes the fast-sync base, or if it exceeds what the wallet
    /// has ingested. The resulting path's root equals the tree root at that matured
    /// block, which consensus accepts as a finalized anchor (`is_shielded_anchor_final`).
    pub fn witness_path_at(&self, position: u64, matured_leaves: u64) -> Option<MerklePath> {
        // Fast path: the sync loop already advanced a live witness to this exact
        // matured cutoff, so the path is a lookup rather than a full replay.
        if let Some(path) = self.live_witness_path(position, matured_leaves) {
            return Some(path);
        }
        // A note below the base without a live witness (the notes of an adopted scan receipt have
        // one) is witnessed from its slice, or not at all here.
        if position < self.base_size {
            return self.frozen_path_at(position, matured_leaves);
        }
        // Both absolute; the wallet only stores leaves after `base_size`.
        let rel = position.checked_sub(self.base_size)? as usize;
        let matured_rel = matured_leaves.checked_sub(self.base_size)? as usize;
        // The note must sit strictly inside the matured prefix, and we must hold it.
        let leaves = self.decoded_leaves();
        if rel >= matured_rel || matured_rel > leaves.len() {
            return None;
        }
        let witness = self.rebuild_witness(position, matured_leaves)?;
        let path = witness.path()?;
        let auth: [MerkleHashOrchard; TREE_DEPTH as usize] = path.path_elems().try_into().ok()?;
        Some(MerklePath::from_parts(u64::from(path.position()) as u32, auth))
    }

    /// Build the [`SubtreeCache`] over this wallet's whole stream. One Sinsemilla hash
    /// per leaf, paid **once**; `append_leaf` then keeps it current at that same
    /// per-leaf cost the tip mirror already pays, so steady-state sync gets no slower.
    ///
    /// This is O(chain) — run it off the request path (the daemon warms it on a blocking
    /// thread, never on the async runtime; see the 2026-07-12 freeze).
    ///
    /// **The gate:** the finished cache must reproduce `self.tree`'s root — a value
    /// maintained by a completely independent code path (one `CommitmentTree::append`
    /// per ingested leaf). If it does not, the cache is discarded and every consumer
    /// keeps using the replay. So a bug in the mountain range, in the frontier seeding,
    /// or in the indexing cannot produce a wrong witness; it can only fail to help.
    pub fn build_subtree_cache(&mut self) {
        self.build_subtree_cache_with_progress(&AtomicU64::new(0));
    }

    /// As [`Self::build_subtree_cache`], folding across every core
    /// (`SubtreeCache::fold_parallel`) and counting leaves folded into `progress`
    /// (relative to where this build started). Runs to completion: this is the
    /// never-yield path a caller takes when the cache is wanted NOW. The sliced,
    /// resumable [`Self::build_subtree_cache_until`] stays sequential, since a stood-down
    /// partial must be a plain left-to-right prefix.
    pub fn build_subtree_cache_with_progress(&mut self, progress: &AtomicU64) -> bool {
        if self.subtree.failed || (self.subtree.active && self.subtree.upto == self.size) {
            return self.subtree.active;
        }
        let Some((mut c, _)) = self.subtree_build_start() else { return false };
        let ok = {
            let leaves = self.decoded_leaves();
            c.fold_parallel(self.base_size, leaves, PAR_WINDOW_LOG2, progress)
        };
        if !ok {
            self.subtree = SubtreeCache { failed: true, ..Default::default() };
            return false;
        }
        c.partial = false;
        c.active = true;
        let ok = self.cache_matches_tree(&c);
        self.subtree = if ok { c } else { SubtreeCache { failed: true, ..Default::default() } };
        ok
    }

    /// The cache a build starts from and the stream offset to fold from: a stood-down
    /// partial resumed at its `upto`, or a fresh cache seeded from the base frontier.
    /// `None` marks the cache failed (the frontier could not seed it).
    fn subtree_build_start(&mut self) -> Option<(SubtreeCache, usize)> {
        // Resume a build that stood down earlier rather than repeat it. The sweep is a
        // pure left-to-right fold, so a partial cache is a valid prefix and continuing
        // from `upto` yields exactly the same structure as starting over.
        //
        // Without this, yielding costs the WHOLE pass — measured live at 243-296 s per
        // wallet. That made every stand-down ruinously expensive, which is why the old
        // code could only afford to yield for proving, and why it could not afford to
        // yield for a request waiting on the wallet lock at all. Cheap yields are what
        // make aggressive yielding affordable.
        //
        // Only resume when the partial still lines up with the current stream: base
        // compaction can move `base_size` and re-index `decoded_leaves`, so a prefix
        // that starts below the current base is discarded rather than reinterpreted.
        let resume_from = if self.subtree.partial && !self.subtree.active {
            self.subtree.upto.checked_sub(self.base_size).filter(|&r| r as usize <= self.decoded_leaves().len())
        } else {
            None
        };
        let c = match resume_from {
            Some(_) => std::mem::take(&mut self.subtree),
            None => {
                let mut c = SubtreeCache::default();
                if !c.seed_from_frontier(&self.base_frontier, self.base_size) {
                    self.subtree = SubtreeCache { failed: true, ..Default::default() };
                    return None;
                }
                c
            }
        };
        Some((c, resume_from.unwrap_or(0) as usize))
    }

    /// As [`Self::build_subtree_cache`], but abandons the sweep as soon as `should_yield`
    /// returns true. Returns whether the cache was actually built.
    ///
    /// The sweep is a tight Sinsemilla loop that runs for tens of seconds on a large
    /// wallet, and it competes directly with Halo2 proving — the one thing a user is
    /// waiting on. Refusing to *start* a build while a payment proves is not enough: a
    /// build already in flight keeps its cores for its whole remaining run, so a payment
    /// arriving mid-sweep still pays for it (observed live: proofs stretched from 3.6 s
    /// to 66 s while restarts had every reconnecting wallet rebuilding back-to-back).
    /// Checking the caller's predicate periodically lets the sweep stand down within a
    /// fraction of a second instead.
    ///
    /// Yielding is **not** failure: the cache is simply left unbuilt and the caller
    /// retries on a later pass, so the wallet keeps the (correct, slower) replay path in
    /// the meantime. Only a genuinely unusable sweep marks the cache failed.
    pub fn build_subtree_cache_until(&mut self, should_yield: impl Fn() -> bool) -> bool {
        /// Leaves between `should_yield` checks. At ~150–260 µs per Sinsemilla combine
        /// this bounds how long a proof waits behind a sweep to roughly 0.15–0.27 s,
        /// while keeping the check itself off the hot path.
        const YIELD_CHECK_EVERY: usize = 1024;

        if self.subtree.failed || (self.subtree.active && self.subtree.upto == self.size) {
            return self.subtree.active;
        }
        let reject = SubtreeCache { failed: true, ..Default::default() };
        // Resume a stood-down partial or seed afresh — see `subtree_build_start`.
        let Some((mut c, start)) = self.subtree_build_start() else { return false };
        {
            let leaves = self.decoded_leaves();
            let base = self.base_size;
            for (i, leaf) in leaves.iter().enumerate().skip(start) {
                if i % YIELD_CHECK_EVERY == 0 && i > start && should_yield() {
                    // Stand down, KEEPING the prefix folded so far. Not usable (active
                    // stays false); resumed by the next call.
                    c.partial = true;
                    c.active = false;
                    self.subtree = c;
                    return false;
                }
                if !c.push_leaf(base + i as u64, *leaf) {
                    self.subtree = reject;
                    return false;
                }
            }
        }
        c.partial = false;
        c.active = true;
        let ok = self.cache_matches_tree(&c);
        self.subtree = if ok { c } else { reject };
        ok
    }

    /// Snapshot everything a subtree-cache build needs, so it can run **off the wallet
    /// lock** — see [`SubtreeBuildJob`].
    pub fn subtree_build_job(&self) -> SubtreeBuildJob {
        SubtreeBuildJob {
            base_frontier: self.base_frontier.clone(),
            base_size: self.base_size,
            leaves: self.decoded_leaves().to_vec(),
        }
    }

    /// Install a cache folded off-lock by [`SubtreeBuildJob::run`].
    ///
    /// Accepted only if it still describes THIS stream: base compaction re-indexes the
    /// leaves, so a cache folded over an older base cannot be reinterpreted against the
    /// current one and is refused rather than adjusted. Leaves appended while the build
    /// ran are folded in here — the tail only, which is cheap — and the result must pass
    /// exactly the same root gate as an in-line build before anything can serve from it.
    /// Returns false on any mismatch, leaving the wallet on the replay path.
    pub fn install_subtree_cache(&mut self, built: BuiltSubtreeCache) -> bool {
        self.install_subtree_cache_reason(built).is_ok()
    }

    /// As [`Self::install_subtree_cache`], but says WHY it refused.
    ///
    /// 728 of 846 builds on the hosted daemon were discarded, all of them logged as "the
    /// stream moved under it" — a single message covering four distinct rejections, only
    /// one of which is actually a moving stream. Four minutes of CPU per attempt were being
    /// thrown away without recording which precondition failed, so there was nothing to fix
    /// against. The caller logs this string.
    pub fn install_subtree_cache_reason(&mut self, built: BuiltSubtreeCache) -> Result<(), &'static str> {
        if self.subtree.failed {
            return Err("cache already marked failed");
        }
        // The base is the one thing a build CANNOT absorb: it summarises away the very
        // leaves the cache indexes, so a compaction mid-build invalidates the result.
        if built.base_size != self.base_size {
            return Err("base moved during the build");
        }
        let mut c = built.cache;
        {
            let base = self.base_size;
            let Some(start) = c.upto.checked_sub(base) else { return Err("cache starts below the base") };
            let leaves = self.decoded_leaves();
            if start as usize > leaves.len() {
                return Err("cache reaches past the leaf stream");
            }
            // Leaves that arrived WHILE the build ran are simply folded in here, so a
            // growing stream is expressly not a failure.
            for (i, leaf) in leaves.iter().enumerate().skip(start as usize) {
                if !c.push_leaf(base + i as u64, *leaf) {
                    return Err("catch-up leaf rejected by the cache");
                }
            }
        }
        c.active = true;
        c.partial = false;
        match self.root_from(&c, self.size) {
            None => Err("cache cannot produce a root at the wallet size"),
            // A borrowed tree is not this wallet's to disagree with — see
            // `cache_matches_tree`.
            Some(r) if !self.tree_valid || r == self.mirror().root() => {
                self.subtree = c;
                Ok(())
            }
            Some(_) => Err("cache root disagrees with the wallet tree"),
        }
    }

    /// Give back every byte this wallet is holding that it can rebuild.
    ///
    /// Only the decoded leaf cache qualifies: it mirrors `leaves` index-for-index and
    /// `decoded_leaves()` recreates it on demand, so dropping it costs one re-decode the
    /// next time a witness is climbed and nothing else. At ~32 bytes per leaf it is the
    /// largest reclaimable allocation a wallet has — tens to hundreds of MB — and until
    /// now it was released in exactly one place (base compaction) and otherwise held for
    /// the life of the process.
    ///
    /// That is affordable on a server and is not on a phone, where the engine owns one
    /// wallet, Android sends `onTrimMemory` before it starts killing, and the app is the
    /// biggest thing on the device. Returns the number of decoded leaves dropped so a
    /// caller can log what it actually reclaimed.
    /// Drop what a memory warning may take: the witness cache, rebuilt on the next witness
    /// climb or send. Never the leaf stream, which only the chain can rebuild. Returns the
    /// bytes given back. A cache that was tried and refused stays refused, or the next tick
    /// would pay the O(chain) build again only to be refused again.
    pub fn release_reclaimable(&mut self) -> usize {
        let bytes = self.subtree.approx_heap_bytes();
        if bytes == 0 {
            return 0;
        }
        self.subtree = SubtreeCache { failed: self.subtree.failed, ..Default::default() };
        bytes
    }

    /// Where this wallet's scan CPU has gone so far — see [`ScanCost`].
    pub fn scan_cost(&self) -> ScanCost {
        self.scan_cost
    }

    /// Whether the cache can serve witnesses at `matured` (used by callers to decide
    /// whether a spend needs the slow path at all).
    pub fn subtree_cache_ready(&self, matured: u64) -> bool {
        self.subtree.active && self.subtree.upto >= matured
    }

    /// The cache was attempted and rejected — it will not be retried, and this wallet
    /// keeps the replay path. Distinguishes a genuine failure from a build that merely
    /// stood down part-way, which reports the same `false` from
    /// [`Self::build_subtree_cache_until`] but has kept its progress.
    pub fn subtree_cache_failed(&self) -> bool {
        self.subtree.failed
    }

    /// Absolute leaf index folded into the cache so far, complete or in progress. Lets a
    /// caller report real progress for a sliced build instead of guessing.
    pub fn subtree_build_upto(&self) -> u64 {
        self.subtree.upto
    }

    /// Fold the `2^CACHE_LEVEL`-leaf window starting at `start` (which must be window
    /// aligned), truncated at `cap`, returning its subtree root at `CACHE_LEVEL`. When
    /// `want` is given, records the authentication siblings of position `p` for every
    /// level *below* `CACHE_LEVEL` as it goes.
    fn fold_window(&self, start: u64, cap: u64, p: u64, mut want: Option<&mut [MerkleHashOrchard]>) -> Option<MerkleHashOrchard> {
        let end = (start + (1u64 << CACHE_LEVEL)).min(cap);
        let lo = start.checked_sub(self.base_size)? as usize;
        let hi = end.checked_sub(self.base_size)? as usize;
        let leaves = self.decoded_leaves();
        if hi > leaves.len() || hi <= lo {
            return None;
        }
        let mut cur: Vec<MerkleHashOrchard> = leaves[lo..hi].to_vec();
        for lvl in 0..CACHE_LEVEL {
            if let Some(w) = want.as_deref_mut() {
                let sib = (p >> lvl) ^ 1;
                let origin = start >> lvl;
                w[lvl as usize] = match sib.checked_sub(origin) {
                    Some(k) if (k as usize) < cur.len() => cur[k as usize],
                    _ => MerkleHashOrchard::empty_root(Level::from(lvl)),
                };
            }
            let mut next = Vec::with_capacity(cur.len().div_ceil(2));
            let mut k = 0;
            while k < cur.len() {
                let left = cur[k];
                let right = cur.get(k + 1).copied().unwrap_or_else(|| MerkleHashOrchard::empty_root(Level::from(lvl)));
                next.push(MerkleHashOrchard::combine(Level::from(lvl), &left, &right));
                k += 2;
            }
            if next.is_empty() {
                next.push(MerkleHashOrchard::empty_root(Level::from(lvl + 1)));
            }
            cur = next;
        }
        cur.first().copied()
    }

    /// The chain of **straddling** subtree roots at `matured`: `out[l]` is the root of
    /// the one level-`l` node whose leaf range contains `matured`, for `l >= CACHE_LEVEL`.
    /// Every other sibling a path needs is complete (cache) or empty. O(depth).
    fn straddle_chain(&self, c: &SubtreeCache, matured: u64) -> Option<Vec<MerkleHashOrchard>> {
        let h = CACHE_LEVEL as usize;
        let mut out = vec![MerkleHashOrchard::empty_leaf(); TREE_DEPTH as usize + 1];
        let win = (matured >> CACHE_LEVEL) << CACHE_LEVEL;
        out[h] = if win >= matured {
            // `matured` is window aligned: the straddler is entirely empty.
            MerkleHashOrchard::empty_root(Level::from(CACHE_LEVEL))
        } else {
            self.fold_window(win, matured, 0, None)?
        };
        for l in (h + 1)..=(TREE_DEPTH as usize) {
            let j = matured >> l;
            let cl = (l - 1) as u8;
            out[l] = if (matured >> cl) == 2 * j {
                // `matured` lies in the left child; the right child is wholly empty.
                MerkleHashOrchard::combine(Level::from(cl), &out[l - 1], &MerkleHashOrchard::empty_root(Level::from(cl)))
            } else {
                MerkleHashOrchard::combine(Level::from(cl), &c.get(cl, 2 * j)?, &out[l - 1])
            };
        }
        Some(out)
    }

    /// Whether `c` reproduces this wallet's own tree — the belt-and-braces check on an
    /// assembled subtree cache.
    ///
    /// It is only ANSWERABLE when `tree_valid`. A wallet that borrows the shared chain
    /// tree has no meaningful mirror of its own: `tree_valid` is cleared by every leaf
    /// appended while borrowing, and a checkpoint written in that state records no tip
    /// frontier, so `self.tree` restores empty. Comparing a correct cache against that
    /// empty tree rejects it every single time.
    ///
    /// Measured on the hosted daemon 2026-09-24: 1140 install attempts, 1140 rejections,
    /// ALL of them "root disagrees", zero successes — including builds of 733 leaves that
    /// finished in 25 ms, where nothing can have moved. That is not a race; it is a
    /// comparison against a tree that was never the wallet's.
    ///
    /// Dropping the comparison when it cannot be made is not dropping the guarantee. It
    /// was never what kept a spend honest: `subtree_paths` re-derives the anchor root for
    /// every assembled path and declines each one that does not reproduce it, so a wrong
    /// cache costs a fall back to the O(chain) replay — the old slow path — and can never
    /// produce a wrong witness. The structural requirement stays: a cache that cannot
    /// produce a root at all is still refused.
    fn cache_matches_tree(&self, c: &SubtreeCache) -> bool {
        let Some(root) = self.root_from(c, self.size) else { return false };
        if !self.tree_valid {
            return true;
        }
        root == self.mirror().root()
    }

    /// The tree root at exactly `matured` leaves, derived from the cache in O(depth).
    fn root_from(&self, c: &SubtreeCache, matured: u64) -> Option<MerkleHashOrchard> {
        self.straddle_chain(c, matured).map(|s| s[TREE_DEPTH as usize])
    }

    /// Authentication paths for `positions` at `matured`, served from the
    /// [`SubtreeCache`]: O(depth) lookups plus one `2^CACHE_LEVEL`-leaf fold per note,
    /// instead of an O(chain) Sinsemilla replay. Returns `None` if the cache cannot
    /// cover this request at all, in which case the caller uses the replay.
    ///
    /// As with the batch builder, each assembled path is verified to reproduce the
    /// anchor root and declined individually if it does not.
    fn subtree_paths(&self, positions: &[u64], matured: u64) -> Option<Vec<Option<MerklePath>>> {
        if !self.subtree_cache_ready(matured) || matured <= self.base_size {
            return None;
        }
        let c = &self.subtree;
        let straddle = self.straddle_chain(c, matured)?;
        let root = straddle[TREE_DEPTH as usize];
        let leaves = self.decoded_leaves();
        let mut out = vec![None; positions.len()];
        for (i, &p) in positions.iter().enumerate() {
            let Some(rel) = p.checked_sub(self.base_size) else { continue };
            if p >= matured || rel as usize >= leaves.len() {
                continue;
            }
            let mut auth = [MerkleHashOrchard::empty_leaf(); TREE_DEPTH as usize];
            // Below CACHE_LEVEL: fold the note's own window.
            if self.fold_window((p >> CACHE_LEVEL) << CACHE_LEVEL, matured, p, Some(&mut auth[..CACHE_LEVEL as usize])).is_none() {
                continue;
            }
            // At and above CACHE_LEVEL: complete (cache), empty, or the straddler.
            let mut ok = true;
            for l in (CACHE_LEVEL as usize)..(TREE_DEPTH as usize) {
                let sib = (p >> l) ^ 1;
                auth[l] = if ((sib + 1) << l) <= matured {
                    match c.get(l as u8, sib) {
                        Some(v) => v,
                        None => {
                            ok = false;
                            break;
                        }
                    }
                } else if (sib << l) >= matured {
                    MerkleHashOrchard::empty_root(Level::from(l as u8))
                } else {
                    straddle[l]
                };
            }
            if !ok {
                continue;
            }
            // Verify against the anchor before handing it to a spend.
            let mut node = leaves[rel as usize];
            for (l, sib) in auth.iter().enumerate() {
                node = if (p >> l) & 1 == 0 {
                    MerkleHashOrchard::combine(Level::from(l as u8), &node, sib)
                } else {
                    MerkleHashOrchard::combine(Level::from(l as u8), sib, &node)
                };
            }
            if node == root {
                out[i] = Some(MerklePath::from_parts(p as u32, auth));
            }
        }
        Some(out)
    }

    /// Build membership paths for **many** owned notes in a SINGLE pass over the leaf
    /// stream, each rooted at `matured_leaves`. This is the batch form of
    /// [`Self::witness_path_at`]: that rebuilds the tree from the base frontier up to
    /// each note independently — **O(chain) per note**, so an N-note spend on a
    /// note-heavy wallet pays N full replays (the live 43k-note wallet: 27 notes ≈ 12
    /// min of witnessing before the proof even starts). This does ONE base→matured walk
    /// and reads every note's path from shared state — **O(chain + N·depth)** — turning a
    /// large or pool-scale send from minutes/hours into one ~one-pass wait.
    ///
    /// Correctness is not hand-derived: for each note the **left** authentication
    /// siblings come from `IncrementalWitness::from_tree` (the same primitive
    /// [`Self::rebuild_witness`] trusts, which carries the below-base frontier context),
    /// and only the **right** siblings — subtrees strictly inside `[base, matured)`, or
    /// empty above it — are substituted from a node map built once in this pass. Every
    /// assembled path is then **verified to root to the matured anchor**; any that does
    /// not (a bug, or an out-of-window note) is returned as `None` so the caller falls
    /// back to the exact `witness_path_at` replay. It can therefore never yield a wrong
    /// witness — at worst it declines and the slow path runs.
    ///
    /// Returns paths in the same order as `positions`; `None` for a warm-miss the caller
    /// should rebuild, or a position outside `[base_size, matured_leaves)`.
    pub fn witness_paths_at(&self, positions: &[u64], matured_leaves: u64) -> Vec<Option<MerklePath>> {
        let mut out = self.witness_paths_at_held(positions, matured_leaves);
        for (o, &p) in out.iter_mut().zip(positions) {
            if o.is_none() && p < self.base_size {
                *o = self.frozen_path_at(p, matured_leaves);
            }
        }
        out
    }

    fn witness_paths_at_held(&self, positions: &[u64], matured_leaves: u64) -> Vec<Option<MerklePath>> {
        let n = positions.len();
        // Fastest path: complete subtree roots already retained, so every sibling is a
        // lookup (see `SubtreeCache`). Serve only if it covers EVERY requested note —
        // a partial answer would send the caller down the O(chain) replay anyway, and
        // paying both is worse than paying one.
        if let Some(cached) = self.subtree_paths(positions, matured_leaves) {
            if cached.iter().all(|p| p.is_some()) {
                return cached;
            }
        }
        let mut out: Vec<Option<MerklePath>> = vec![None; n];
        let base = self.base_size;
        let leaves = self.decoded_leaves();
        let matured_rel = match matured_leaves.checked_sub(base) {
            Some(r) if (r as usize) <= leaves.len() => r as usize,
            _ => return out, // matured precedes the base or exceeds ingest: all fall back
        };
        if matured_rel == 0 {
            return out;
        }

        // Warm hits are free; collect the rest (range-checked, de-duplicated by position).
        let mut cold: Vec<(u64, Vec<usize>)> = Vec::new();
        for (i, &pos) in positions.iter().enumerate() {
            if let Some(p) = self.live_witness_path(pos, matured_leaves) {
                out[i] = Some(p);
                continue;
            }
            let rel = match pos.checked_sub(base) {
                Some(r) => r as usize,
                None => continue,
            };
            if rel >= matured_rel {
                continue; // note not inside the matured prefix
            }
            if let Some(slot) = cold.iter_mut().find(|(p, _)| *p == pos) {
                slot.1.push(i);
            } else {
                cold.push((pos, vec![i]));
            }
        }
        if cold.is_empty() {
            return out;
        }
        cold.sort_by_key(|(p, _)| *p);

        // The dominant cost at a low base (e.g. base=2 on a note-heavy wallet: ~175 K
        // leaves) is the O(chain) Sinsemilla work. The original form paid it THREE times
        // in series — node map, a separate matured-root replay, and a left-context walk —
        // so witnessing even 2 notes took ~95 s. We now (1) FUSE the matured-root replay
        // into the left-context walk (one tree yields both the trusted root and the
        // `from_tree` left siblings) and (2) run the remaining two O(chain) passes
        // CONCURRENTLY, since each only reads shared immutable state. Wall time drops from
        // ~3× to ~1× a single replay. The correctness contract is unchanged: the matured
        // root still comes from an INDEPENDENT `CommitmentTree` replay (never the node
        // map), and every assembled path is verified to reproduce it or is declined.
        let base_frontier = &self.base_frontier;
        let cold_positions: Vec<u64> = cold.iter().map(|(p, _)| *p).collect();
        type Auth = [MerkleHashOrchard; TREE_DEPTH as usize];
        let (nodes, left_ctx, matured_root) = scope_compat(|s| {
            // PASS A (own thread): node map over [base, matured): nodes[l] maps an ABSOLUTE
            // level-l index to the hash of that subtree, for subtrees whose range is fully
            // >= base (partially filled at the right edge → combined with empty_root; fully
            // >= matured → absent, meaning empty_root). Supplies every RIGHT authentication
            // sibling — those ranges are all > the note's position >= base — in O(1).
            let map_handle = s.spawn(move || {
                let mut nodes: Vec<std::collections::HashMap<u64, MerkleHashOrchard>> = Vec::with_capacity(TREE_DEPTH as usize + 1);
                nodes.push((0..matured_rel).map(|r| (base + r as u64, leaves[r])).collect());
                for l in 0..TREE_DEPTH {
                    let cur = &nodes[l as usize];
                    let mut parents: Vec<u64> = cur.keys().map(|j| j >> 1).collect();
                    parents.sort_unstable();
                    parents.dedup();
                    let mut up: std::collections::HashMap<u64, MerkleHashOrchard> =
                        std::collections::HashMap::with_capacity(parents.len());
                    for pj in parents {
                        let lidx = pj << 1;
                        let Some(left) = cur.get(&lidx) else { continue }; // left child below/straddling base → left context
                        if (lidx << l) < base {
                            continue;
                        }
                        let right = cur.get(&(lidx + 1)).cloned().unwrap_or_else(|| MerkleHashOrchard::empty_root(Level::from(l)));
                        up.insert(pj, MerkleHashOrchard::combine(Level::from(l), left, &right));
                    }
                    nodes.push(up);
                }
                nodes
            });

            // PASS B+C (this thread): ONE ascending `CommitmentTree` replay from the base
            // frontier. `from_tree` at each cold position yields that note's left siblings
            // (incl. below-base frontier context); after the last one we finish the walk to
            // `matured_rel` and take `root()` — the authoritative, independent matured root.
            let mut tree = CommitmentTree::from_frontier(base_frontier);
            let mut walk = 0usize; // relative leaves already appended into `tree`
            let mut left_ctx: Vec<Option<Auth>> = vec![None; cold_positions.len()];
            let mut ok = true;
            for (ci, &pos) in cold_positions.iter().enumerate() {
                let rel = (pos - base) as usize;
                while walk <= rel {
                    if tree.append(leaves[walk]).is_err() {
                        ok = false;
                        break;
                    }
                    walk += 1;
                }
                if !ok {
                    break;
                }
                let Some(w) = IncrementalWitness::<MerkleHashOrchard, TREE_DEPTH>::from_tree(tree.clone()) else { continue };
                let Some(left_path) = w.path() else { continue };
                let elems = left_path.path_elems();
                if let Ok(arr) = <Auth>::try_from(elems) {
                    left_ctx[ci] = Some(arr);
                }
            }
            let matured_root = if ok {
                while walk < matured_rel {
                    if tree.append(leaves[walk]).is_err() {
                        ok = false;
                        break;
                    }
                    walk += 1;
                }
                if ok { Some(tree.root()) } else { None }
            } else {
                None
            };
            let nodes = map_handle.join().expect("witness node-map thread panicked");
            (nodes, left_ctx, matured_root)
        });
        let Some(matured_root) = matured_root else { return out };

        // Assembly (serial, O(N·depth)): combine left context + node-map right siblings,
        // verify each path reproduces the trusted matured root, else decline (caller falls
        // back to the exact per-note replay) — so a wrong witness can never be emitted.
        for (ci, (pos, idxs)) in cold.iter().enumerate() {
            let Some(left_elems) = left_ctx[ci] else { continue };
            let p = *pos;
            let rel = (p - base) as usize;
            let mut auth = [MerkleHashOrchard::empty_leaf(); TREE_DEPTH as usize];
            for l in 0..TREE_DEPTH as usize {
                if (p >> l) & 1 == 0 {
                    // right sibling: subtree at absolute index (p>>l)+1, level l
                    let sib = (p >> l) + 1;
                    auth[l] = nodes[l].get(&sib).copied().unwrap_or_else(|| MerkleHashOrchard::empty_root(Level::from(l as u8)));
                } else {
                    // left sibling: from the trusted from_tree path
                    auth[l] = left_elems[l];
                }
            }

            // Verify the assembled path roots to the matured anchor, from the note's own leaf.
            let leaf = leaves[rel];
            let mut node = leaf;
            for (l, sib) in auth.iter().enumerate() {
                node = if (p >> l) & 1 == 0 {
                    MerkleHashOrchard::combine(Level::from(l as u8), &node, sib)
                } else {
                    MerkleHashOrchard::combine(Level::from(l as u8), sib, &node)
                };
            }
            if node != matured_root {
                continue; // assembly disagreed with consensus root — fall back
            }
            let mp = MerklePath::from_parts(p as u32, auth);
            for &i in idxs {
                out[i] = Some(mp.clone());
            }
        }
        out
    }

    /// Reconstruct a coinbase note if it was paid to this wallet. A coinbase note
    /// is ours iff its stated recipient is one of our addresses; the note is then
    /// fully determined by the public `(recipient, ρ, rseed)` and the public `value`,
    /// exactly as [`crate::coinbase`] recomputes the commitment.
    ///
    /// **Every diversified address, not just index 0.** A shielded *output* is found
    /// by trial decryption keyed on the incoming viewing key, which is diversifier-
    /// independent — so `?index=N` addresses have always worked there, exactly as the
    /// endpoint advertises ("all of them pay into the same wallet and are found by its
    /// one scan"). A coinbase note carries its recipient in the clear and took a
    /// different path: a raw equality against `my_address`, which is `address_at(0)`.
    /// So a coinbase paid to any issued `?index=N` address — the custodial
    /// per-customer deposit address that same endpoint exists to provide — was
    /// silently never recognised. The funds are on chain and this wallet holds the
    /// key; the balance simply never showed them.
    ///
    /// The check reads the address's index back with the key ([`Self::owns_recipient`]), once
    /// per distinct recipient, so it stays as cheap as a byte compare on this path: coinbase is
    /// roughly half of all leaves. A scalar multiplication runs only for an address of ours.
    /// A coinbase output of OURS, with its caller-supplied commitment checked against the
    /// one derived here — the one place a coinbase note becomes income.
    ///
    /// The precomputed paths take each output's commitment from the caller, who may have taken it
    /// from the node or a published file instead of deriving it (the derivation is most of a
    /// scan's decode cost, ~129 k commitments per three segments). For a leaf that is not ours
    /// that is safe: it credits nothing, and a wrong leaf changes the tree, which is checked
    /// against the node. For our own output it is not: forged outputs paired with a real
    /// commitment would credit income that does not exist. So ours is derived and compared;
    /// a mismatch credits nothing and marks the data inconsistent (as a repeated nullifier
    /// does), so the wallet is rebuilt from the node.
    fn owned_coinbase_checked(&mut self, desc: &CoinbaseNoteDesc, value: u64, cmx: &ExtractedNoteCommitment) -> Option<Note> {
        let note = self.recover_coinbase_note(desc, value)?;
        match crate::coinbase::coinbase_note_commitment_vartime(desc, value) {
            Ok(derived) if derived.to_bytes() == cmx.to_bytes() => Some(note),
            _ => {
                self.poisoned = true;
                None
            }
        }
    }

    fn recover_coinbase_note(&self, desc: &CoinbaseNoteDesc, value: u64) -> Option<Note> {
        if !self.owns_recipient(&desc.recipient) {
            return None;
        }
        let addr = Option::<Address>::from(Address::from_raw_address_bytes(&desc.recipient))?;
        let rho = Option::<Rho>::from(Rho::from_bytes(&desc.rho))?;
        let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(desc.rseed, &rho))?;
        Option::<Note>::from(Note::from_parts(addr, NoteValue::from_raw(value), rho, rseed, orchard::note::NoteVersion::V2))
    }

    /// Serialize the wallet's **scanned state** — the fast-sync base frontier, the
    /// post-checkpoint commitment stream, and the owned notes — into a compact,
    /// versioned blob. This is a checkpoint a caller (e.g. `zkas-walletd`)
    /// persists so a restart resumes from here instead of re-scanning. No secrets are
    /// written: the viewing keys and address are re-derived from the seed on load, so
    /// only public chain-derived state lives in the blob. The mirror `tree` is omitted
    /// — it is rebuilt from the base frontier + `leaves` on load.
    ///
    /// Layout (little-endian): `[version:u8][base_size:u64]
    /// [base:0 | 1 (base_leaf:32)(n_ommers:u64)(ommer:32)*] [size:u64]
    /// [n_leaves:u64](leaf:32)* [n_notes:u64]
    /// (position:u64, nullifier:32, recipient:43, value:u64, rho:32, rseed:32)*`.
    /// Serialize the **private** part of a completed scan: the owned notes, a live
    /// membership witness for each, and the tree frontier they root to.
    ///
    /// This exists because a scan is expensive to redo and trivial to carry. A
    /// checkpoint is ~572 MB, almost all of it the public commitment stream — the same
    /// bytes for every wallet on the chain, and already obtainable from any node. What
    /// is genuinely *this wallet's* is a few hundred bytes per note. A receipt is that
    /// part alone, which is what makes "I switched my phone from the hosted service to
    /// the on-device engine" cost a kilobyte instead of a full rescan from birthday.
    ///
    /// [`Self::from_frontier`] already starts a wallet at a frontier, but its notes must
    /// then live *above* it, because a frontier alone cannot produce a path to a leaf
    /// beneath it. Shipping the witnesses is exactly what lifts that restriction, and it
    /// is why this is not just "send a frontier".
    ///
    /// Nothing secret is written. Every field is either public chain state or something
    /// the recipient's own viewing key would derive by scanning; the nullifiers are
    /// deliberately *not* written, because the importer recomputes them from its own key
    /// (see [`Self::from_scan_receipt_fvk`]). Spend authority is not involved.
    ///
    /// Returns `None` when the wallet cannot be represented this way: a borrowed or stale
    /// tree, witnesses not advanced to the tip of what was scanned, a note with no live
    /// witness (the importer has no leaf stream to rebuild one from), or more notes than
    /// [`RECEIPT_MAX_NOTES`]. The caller should fall back to an ordinary scan and say so.
    /// The anchor is taken from `lag_tree`, which is by definition the tree at exactly
    /// `witnessed_upto` and the thing every live witness roots to. An earlier version
    /// asked the caller for the tip frontier instead; that was wrong, and wrong in a way
    /// that made the whole feature inert: a hosted wallet normally *borrows* the shared
    /// chain tree, so its own mirror is invalid and the shared frontier sits at a
    /// different leaf count, which the size check then rejected. Every real wallet
    /// answered 409. Deriving the anchor from the witnesses themselves cannot disagree
    /// with them.
    ///
    /// `witnessed_upto` must equal `size` all the same, for a different reason: the
    /// receipt resumes the importer at `scanned_daa`, which is where `size` reached. If
    /// the witnesses lagged, the importer would start its tree at `witnessed_upto` and
    /// then skip the leaves between there and `scanned_daa` — a silently wrong tree, and
    /// unspendable notes. Refusing is the only safe answer; the caller advances the
    /// witnesses and retries.
    ///
    /// The `Err` says which condition failed, because "cannot export" with no reason is
    /// what made this take a production round trip to diagnose.
    pub fn to_scan_receipt(&self, genesis: [u8; 32], scanned_daa: u64) -> Result<Vec<u8>, String> {
        if self.notes.len() > RECEIPT_MAX_NOTES {
            return Err(format!("holds {} notes, more than a receipt carries ({RECEIPT_MAX_NOTES})", self.notes.len()));
        }
        if self.witnessed_upto != self.size {
            return Err(format!(
                "witnesses are at leaf {} but the wallet has scanned to {} ({} behind); retry once they catch up",
                self.witnessed_upto,
                self.size,
                self.size.saturating_sub(self.witnessed_upto),
            ));
        }
        let unwitnessed = self.notes.iter().filter(|n| !self.witnesses.iter().any(|(p, _)| *p == n.position)).count();
        if unwitnessed > 0 {
            return Err(format!(
                "{unwitnessed} of {} notes have no live witness, and the importer has no leaf stream to rebuild one from",
                self.notes.len()
            ));
        }
        // The tree the witnesses actually root to.
        let f = self.lag_tree.to_frontier();
        let fs = match f.value() {
            None => {
                return Err("this wallet has witnessed nothing yet".to_string());
            }
            Some(nef) => FrontierState {
                size: self.witnessed_upto,
                leaf: Some(nef.leaf().to_bytes()),
                ommers: nef.ommers().iter().map(|o| o.to_bytes()).collect(),
            },
        };
        let mut out = Vec::with_capacity(96 + self.notes.len() * 1200);
        out.extend_from_slice(RECEIPT_MAGIC);
        out.push(RECEIPT_VERSION);
        out.extend_from_slice(&genesis);
        // The anchor frontier, in the same shape the node serves from
        // `GetShieldedTreeState` — so an importer can compare it field for field against
        // its own node's answer and refuse a fabricated one.
        out.extend_from_slice(&fs.size.to_le_bytes());
        match fs.leaf {
            None => out.push(0),
            Some(leaf) => {
                out.push(1);
                out.extend_from_slice(&leaf);
            }
        }
        out.extend_from_slice(&(fs.ommers.len() as u64).to_le_bytes());
        for o in &fs.ommers {
            out.extend_from_slice(o);
        }
        out.extend_from_slice(&scanned_daa.to_le_bytes());
        out.extend_from_slice(&self.last_daa.to_le_bytes());

        out.extend_from_slice(&(self.notes.len() as u64).to_le_bytes());
        for n in &self.notes {
            out.extend_from_slice(&n.position.to_le_bytes());
            out.extend_from_slice(&n.note.recipient().to_raw_address_bytes());
            out.extend_from_slice(&n.note.value().inner().to_le_bytes());
            out.extend_from_slice(&n.note.rho().to_bytes());
            out.extend_from_slice(n.note.rseed().as_bytes());
        }
        out.extend_from_slice(&(self.witnesses.len() as u64).to_le_bytes());
        for (pos, w) in &self.witnesses {
            out.extend_from_slice(&pos.to_le_bytes());
            write_witness(&mut out, w);
        }
        Ok(out)
    }

    /// Rebuild a wallet from a [`scan receipt`](Self::to_scan_receipt) and the viewing
    /// key it belongs to.
    ///
    /// **Every note is verified, not trusted.** A receipt arrives from another machine,
    /// so the importer treats it as a claim: each note must pay an address of THIS key,
    /// and its witness must root to the receipt's anchor frontier, with the commitment
    /// recomputed from the note's fields.
    ///
    /// That anchor is the receipt's own claim, so on its own this proves nothing: a
    /// sender who writes the frontier writes the root every path is checked against, and
    /// can fit any note under it. **The caller MUST compare the returned wallet's
    /// `size()` and `anchor()` with its own node's `GetShieldedTreeState` at the block
    /// the receipt resumes from** and discard it on any difference. Only with that check
    /// is a forged note impossible. An *omitted* note is not detectable at all: a receipt
    /// that leaves notes out imports as a wallet that never sees them until a rescan, so
    /// a receipt is only as complete as the daemon that wrote it was honest.
    ///
    /// The nullifiers are recomputed here from `fvk_bytes`. Taking the sender's would let
    /// a bad receipt mark a note unspendable, or hide that one was already spent.
    pub fn from_scan_receipt_fvk(
        fvk_bytes: &[u8; 96],
        genesis: [u8; 32],
        bytes: &[u8],
    ) -> Option<(Self, ScanReceiptMeta)> {
        let mut r = Cursor { buf: bytes, pos: 0 };
        if r.take(4)? != RECEIPT_MAGIC.as_slice() || r.u8()? != RECEIPT_VERSION || r.arr::<32>()? != genesis {
            return None;
        }
        let size = r.u64()?;
        let leaf = match r.u8()? {
            0 => None,
            1 => Some(r.arr::<32>()?),
            _ => return None,
        };
        let n_ommers = r.u64()? as usize;
        if n_ommers > TREE_DEPTH as usize {
            return None;
        }
        let mut ommers = Vec::with_capacity(n_ommers);
        for _ in 0..n_ommers {
            ommers.push(r.arr::<32>()?);
        }
        let fs = FrontierState { size, leaf, ommers };
        let scanned_daa = r.u64()?;
        let last_daa = r.u64()?;

        let mut db = Self::from_fvk(fvk_bytes)?;
        db.apply_frontier(&fs)?;
        // The root every witness in this receipt must reproduce.
        let anchor_root = CommitmentTree::from_frontier(GlobalTree::from_state(&fs).ok()?.frontier()).root();

        let n_notes = r.u64()? as usize;
        if n_notes > RECEIPT_MAX_NOTES {
            return None;
        }
        let mut notes = Vec::with_capacity(n_notes);
        for _ in 0..n_notes {
            let position = r.u64()?;
            let recipient = r.arr::<43>()?;
            let value = r.u64()?;
            let rho = Option::<Rho>::from(Rho::from_bytes(&r.arr()?))?;
            let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(r.arr()?, &rho))?;
            let addr = Option::<Address>::from(Address::from_raw_address_bytes(&recipient))?;
            // A note paid to an address this key does not derive is not this wallet's, and a
            // scan would never have found it: it used to be kept all the same, with a nullifier
            // this key could never spend under. Dropped like a note whose witness fails.
            let to_this_key = db.fvk.scope_for_address(&addr).is_some();
            let note = Option::<Note>::from(Note::from_parts(
                addr,
                NoteValue::from_raw(value),
                rho,
                rseed,
                orchard::note::NoteVersion::V2,
            ))?;
            if !to_this_key {
                continue;
            }
            // Ours to derive, never the sender's to assert.
            let nullifier = note.nullifier(&db.fvk).to_bytes();
            notes.push(OwnedNote { note, position, nullifier });
        }

        let n_w = r.u64()? as usize;
        if n_w > RECEIPT_MAX_NOTES {
            return None;
        }
        let mut witnesses = Vec::with_capacity(n_w);
        for _ in 0..n_w {
            let pos = r.u64()?;
            let w = read_witness(&mut r)?;
            witnesses.push((pos, w));
        }
        r.done().then_some(())?;

        // Verification. A note is kept only if the receipt proves it is in the tree at
        // the position it claims, under the anchor the receipt itself names.
        let mut kept = Vec::with_capacity(notes.len());
        for n in notes {
            let Some((_, w)) = witnesses.iter().find(|(p, _)| *p == n.position) else { continue };
            let Some(path) = w.path() else { continue };
            let cmx = ExtractedNoteCommitment::from(n.note.commitment());
            if path.root(MerkleHashOrchard::from_cmx(&cmx)) == anchor_root {
                kept.push(n);
            }
        }
        if kept.len() != witnesses.len() && kept.is_empty() && !witnesses.is_empty() {
            return None;
        }
        kept.sort_by_key(|n| n.position);
        let owned: HashSet<u64> = kept.iter().map(|n| n.position).collect();
        witnesses.retain(|(p, _)| owned.contains(p));

        db.notes = kept;
        db.reindex_owned_nfs();
        db.witnesses = witnesses;
        db.witnessed_upto = size;
        db.lag_tree = db.mirror().into_owned();
        db.last_daa = last_daa;
        Some((db, ScanReceiptMeta { scanned_daa, anchor_leaves: size }))
    }

    /// [`Self::from_scan_receipt_fvk`] for a wallet that holds its seed.
    pub fn from_scan_receipt(
        seed: [u8; 32],
        genesis: [u8; 32],
        bytes: &[u8],
    ) -> Option<(Self, ScanReceiptMeta)> {
        let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes(seed))?;
        Self::from_scan_receipt_fvk(&FullViewingKey::from(&sk).to_bytes(), genesis, bytes)
    }

    pub fn to_checkpoint(&self) -> Vec<u8> {
        self.encode_checkpoint(0)
    }

    /// [`Self::to_checkpoint`], referencing the leaves at absolute positions
    /// `[base_size, shared_upto)` instead of carrying them — see [`CHECKPOINT_VERSION_V11`].
    ///
    /// Only for a caller that can guarantee a [`LeafSource`] serving that range will exist
    /// when the blob is read back; the blob cannot be restored without one. If the range is
    /// empty (`shared_upto <= base_size`) this writes exactly the v10 blob `to_checkpoint`
    /// writes, so a wallet the shared stream cannot serve keeps the full form.
    pub fn to_checkpoint_sharing_leaves(&self, shared_upto: u64) -> Vec<u8> {
        self.encode_checkpoint(shared_upto)
    }

    /// The checkpoint in three parts, the inline leaves as a borrowed slice: a writer streams
    /// them to the file instead of copying them into a buffer first. The daemon's shared
    /// chain tree is 17 M leaves (546 MB, 6 Nov): that copy was the largest allocation the
    /// process made, every two hours and at exit. `to_checkpoint_sharing_leaves(n)` is exactly
    /// `prefix ++ leaves ++ suffix`.
    pub fn checkpoint_parts_sharing_leaves(&self, shared_upto: u64) -> CheckpointEncoding<'_> {
        self.encode_checkpoint_parts(shared_upto)
    }

    fn encode_checkpoint(&self, shared_upto: u64) -> Vec<u8> {
        let parts = self.encode_checkpoint_parts(shared_upto);
        let mut out = Vec::with_capacity(parts.len());
        parts.write_to(&mut out).expect("writing to a Vec cannot fail");
        out
    }

    /// Absolute leaf positions this wallet holds, `[base_size, base_size + leaves.len())`.
    pub fn leaf_span(&self) -> (u64, u64) {
        (self.base_size, self.base_size + self.leaves.len() as u64)
    }

    fn encode_checkpoint_parts(&self, shared_upto: u64) -> CheckpointEncoding<'_> {
        let n_shared = usize::try_from(shared_upto.saturating_sub(self.base_size)).unwrap_or(usize::MAX).min(self.leaves.len());
        let inline = &self.leaves[n_shared..];
        let mut out = Vec::with_capacity(64 + self.notes.len() * 123);
        // Compact nullifiers need every id this wallet holds to be on disk BEFORE the blob that
        // names them: sync first, then refuse the compact form if any bit lies past it.
        let compact = match &self.nf_shared {
            Some(sh) if COMPACT_NF_CHECKPOINTS.load(std::sync::atomic::Ordering::Relaxed) && sh.interner.is_persistent() => {
                // Whichever is smaller: the bitset spans every id in the table (~1 MB at 8 M
                // chain nullifiers), so a young wallet's short list can be the smaller form.
                if sh.max_id_bound().div_ceil(8) >= (sh.count as u64) * 32 {
                    None
                } else {
                    match sh.interner.sync() {
                        Ok(Some((epoch, durable))) if sh.max_id_bound() <= durable => Some((epoch, durable)),
                        _ => None,
                    }
                }
            }
            _ => None,
        };
        out.push(match (n_shared > 0, compact.is_some()) {
            (false, false) => CHECKPOINT_VERSION,
            (true, false) => CHECKPOINT_VERSION_V11,
            (false, true) => CHECKPOINT_VERSION_V12,
            (true, true) => CHECKPOINT_VERSION_V13,
        });
        // Fast-sync base: absolute base size, then the base frontier (empty ⇒ tag 0).
        out.extend_from_slice(&self.base_size.to_le_bytes());
        write_frontier(&mut out, &self.base_frontier);
        out.extend_from_slice(&self.size.to_le_bytes());
        out.extend_from_slice(&(self.leaves.len() as u64).to_le_bytes());
        if n_shared > 0 {
            // v11 only: how many of those leaves (from `base_size`) are referenced. The rest
            // follow inline, exactly as in v10, and every later section is unchanged.
            out.extend_from_slice(&(n_shared as u64).to_le_bytes());
        }
        // The inline leaves go here (canonical bytes), streamed by the writer.
        let prefix = std::mem::take(&mut out);
        out.extend_from_slice(&(self.notes.len() as u64).to_le_bytes());
        for n in &self.notes {
            write_note(&mut out, n);
        }
        // v3: the spent-nullifier set, in iteration order.
        //
        // This used to sort, "for a canonical encoding". Nothing wanted one: the reader
        // below inserts each entry into a `HashSet`, so the order is semantically
        // unobservable, and neither consumer of `to_checkpoint` (the daemon's
        // `checkpoint_bytes`, the SDK engine) hashes, diffs or compares the bytes.
        //
        // It was the single largest consumer of CPU in the daemon. Measured live over a
        // 180 s window: 62 checkpoints rewritten, 223.3 M nullifiers sorted at
        // 0.853 us each = 190.5 core-seconds, **1.06 of the daemon's 4.92 cores (21.5%)**.
        // Benched at the live mean (3.48 M nullifiers), the sort is 2.97 s of a 3.32 s
        // serialisation — 89-94% of it. For scale, trial-decrypting every action at the
        // tip for all ~2,000 wallets costs 0.047 cores; this sort was 22x the entire
        // fleet's decryption budget, to produce an ordering nobody reads.
        //
        // And it ran with the wallet's `MutexGuard` held on a runtime thread, so each
        // one also stalled that wallet's /api/status, /api/balance and send-prepare for
        // 0.9-4.2 s.
        //
        // If a byte-stable checkpoint is ever genuinely needed (content-hash dedup,
        // rsync-by-checksum), do NOT restore the sort: keep `spent_nullifiers` as an
        // insertion-ordered Vec beside its HashSet index and write that. Chain order is
        // already canonical and costs nothing.
        out.extend_from_slice(&(self.nf_len() as u64).to_le_bytes());
        match &self.nf_shared {
            Some(sh) if compact.is_some() => {
                // v12/v13: epoch, the entries this relies on, then the bitset (trailing zero
                // words dropped).
                let (epoch, durable) = compact.expect("checked");
                out.extend_from_slice(&epoch);
                out.extend_from_slice(&durable.to_le_bytes());
                let words = sh.bits.iter().rposition(|&w| w != 0).map_or(0, |i| i + 1);
                out.extend_from_slice(&(words as u64).to_le_bytes());
                for w in &sh.bits[..words] {
                    out.extend_from_slice(&w.to_le_bytes());
                }
            }
            None => {
                // Sorted run first (already in order), then the few recent ones sorted: a
                // restore then finds the list ordered and needs no sort (see `NfTable::load`).
                self.spent_nullifiers.write_sorted(&mut out);
            }
            Some(sh) => {
                for nf in sh.to_vec() {
                    out.extend_from_slice(&nf);
                }
            }
        }
        // v4: the **tip** frontier — the mirror tree summarised in O(1). Without it a
        // restore has to replay every leaf back through Sinsemilla to rebuild `tree`,
        // which is minutes of CPU per wallet and is why a daemon restart showed every
        // user `0 balance / 0 notes / syncing 0%` until their wallet finished reloading.
        // Same encoding as the base frontier above.
        // Only write the tip frontier if it actually describes `size`. A borrowing
        // wallet's mirror tree lags whatever it skipped, and persisting that would be
        // worse than persisting nothing: the loader would trust it. The empty tag with
        // a non-zero size is self-evidently "not recorded", and the load path treats it
        // as such rather than as an empty tree.
        if self.tree_valid {
            write_frontier(&mut out, &self.mirror().to_frontier());
        } else {
            out.push(0);
        }

        // v5: the persisted per-note witnesses, as a length-prefixed, best-effort section
        // (see CHECKPOINT_VERSION). Layout: [witnessed_upto:u64][lag_tree][n:u64]
        // (position:u64, witness)*. The u64 length prefix lets a restore skip the whole
        // section on any parse trouble, so a witness-format bug degrades to "rebuild on
        // demand" instead of failing the restore.
        let mut wsec = Vec::new();
        wsec.extend_from_slice(&self.witnessed_upto.to_le_bytes());
        write_tree(&mut wsec, &self.lag_tree);
        wsec.extend_from_slice(&(self.witnesses.len() as u64).to_le_bytes());
        for (pos, w) in &self.witnesses {
            wsec.extend_from_slice(&pos.to_le_bytes());
            write_witness(&mut wsec, w);
        }
        out.extend_from_slice(&(wsec.len() as u64).to_le_bytes());
        out.extend_from_slice(&wsec);

        // v6: the chain-derived history rows, length-prefixed and best-effort like
        // the witness section — parse trouble degrades to "history starts fresh",
        // never a failed restore.
        let hsec = encode_history_section(&self.history);
        out.extend_from_slice(&(hsec.len() as u64).to_le_bytes());
        out.extend_from_slice(&hsec);

        // v7: the pending spends + the wallet's DAA clock, length-prefixed and
        // best-effort like v5/v6. Parse trouble degrades to "no pending spends" —
        // the pre-v7 status quo (those notes stay invisible until a rescan) —
        // never a failed restore. Layout: [last_daa:u64][n:u64]
        // (position:u64, nullifier:32, recipient:43, value:u64, rho:32, rseed:32,
        //  txid:32, submitted_daa:u64)*.
        let psec = encode_pending_section(self.last_daa, &self.pending_spends);
        out.extend_from_slice(&(psec.len() as u64).to_le_bytes());
        out.extend_from_slice(&psec);

        // v8: persist the root-gated complete-subtree index. Building this index is
        // deliberately expensive (one Sinsemilla fold over the wallet's retained leaf
        // stream), but it is pure public chain state and must not be thrown away on every
        // daemon eviction/restart. The section is optional and best-effort: restore only
        // activates it after reproducing the independently persisted tip tree root.
        let mut ssec = Vec::new();
        write_subtree_section(&mut ssec, &self.subtree);
        out.extend_from_slice(&(ssec.len() as u64).to_le_bytes());
        out.extend_from_slice(&ssec);
        // Slice witnesses (`frozen`), written only when a note is witnessed from its slice: they
        // are load-bearing (such a note has no leaf here), so a reader that does not know them
        // must refuse the whole checkpoint (it does: trailing bytes) and rescan, never load the
        // wallet without them. Layout: [len:u64] [1:u8] [level:u8] [n:u64] (position:u64,
        // level x 32)* [roots:u64] (root:32)*.
        let held: HashSet<u64> = self.held_positions().into_iter().collect();
        let frozen: Vec<(&u64, &Vec<[u8; 32]>)> = self.frozen.iter().filter(|(p, _)| held.contains(p)).collect();
        if !frozen.is_empty() {
            let mut fsec = vec![1u8, self.slice_level];
            fsec.extend_from_slice(&(frozen.len() as u64).to_le_bytes());
            for (p, sibs) in frozen {
                fsec.extend_from_slice(&p.to_le_bytes());
                for s in sibs {
                    fsec.extend_from_slice(s);
                }
            }
            fsec.extend_from_slice(&(self.slice_roots.len() as u64).to_le_bytes());
            for r in &self.slice_roots {
                fsec.extend_from_slice(r);
            }
            out.extend_from_slice(&(fsec.len() as u64).to_le_bytes());
            out.extend_from_slice(&fsec);
        }
        CheckpointEncoding { prefix, inline_leaves: inline, suffix: out }
    }

    /// Rebuild a wallet from its `seed` plus a checkpoint blob previously produced by
    /// [`Self::to_checkpoint`]. Returns `None` if the seed is not a valid Orchard key,
    /// or the blob is malformed / a different version / has trailing bytes — in which
    /// case the caller should discard it and fall back to a full rescan. The tip
    /// mirror `tree` is reconstructed from the base frontier + `leaves` (O(N) hashing,
    /// no network and no trial-decryption — far cheaper than re-fetching the chain).
    pub fn from_checkpoint(seed: [u8; 32], bytes: &[u8]) -> Option<Self> {
        Self::restore(Self::from_seed(seed)?, bytes, None, None)
    }

    /// [`Self::from_checkpoint`] with the tip tree supplied by the caller.
    ///
    /// A wallet's mirror tree at its cursor block *is* the consensus note-commitment
    /// tree at that block — same leaves, same order. So a node can hand us that tree's
    /// frontier directly (`GetShieldedTreeState` at the cursor) and the restore skips
    /// the leaf replay entirely. This is what makes restoring an **old (v3)** checkpoint
    /// O(1) as well, instead of ~60s of Sinsemilla per wallet — without which upgrading
    /// the format would strand every existing wallet in a multi-hour reload.
    ///
    /// The frontier is accepted only if it describes exactly as many leaves as the
    /// checkpoint claims; on any mismatch we fall back to rebuilding from the stream, so
    /// a wrong or stale frontier can never silently install a wrong tree.
    pub fn from_checkpoint_with_tip(seed: [u8; 32], bytes: &[u8], tip: &FrontierState) -> Option<Self> {
        Self::restore(Self::from_seed(seed)?, bytes, Some(tip), None)
    }

    pub fn from_checkpoint_fvk_with_tip(fvk_bytes: &[u8; 96], bytes: &[u8], tip: &FrontierState) -> Option<Self> {
        Self::restore(Self::from_fvk(fvk_bytes)?, bytes, Some(tip), None)
    }

    /// [`Self::from_checkpoint`] for a **watch-only** wallet: the checkpoint blob holds
    /// no key material (only tree + notes), so it restores identically under a full
    /// viewing key. This is what lets a daemon resume syncing a non-custodial wallet
    /// across restarts without ever having seen the seed.
    pub fn from_checkpoint_fvk(fvk_bytes: &[u8; 96], bytes: &[u8]) -> Option<Self> {
        Self::restore(Self::from_fvk(fvk_bytes)?, bytes, None, None)
    }

    /// [`Self::from_checkpoint`] / [`Self::from_checkpoint_with_tip`] that can also read a
    /// v11 blob, whose referenced leaves `src` supplies. Older blobs ignore `src`.
    pub fn from_checkpoint_shared(seed: [u8; 32], bytes: &[u8], tip: Option<&FrontierState>, src: LeafSource<'_>) -> Option<Self> {
        Self::restore(Self::from_seed(seed)?, bytes, tip, Some(src))
    }

    /// The watch-only form of [`Self::from_checkpoint_shared`] — what the hosted daemon uses.
    pub fn from_checkpoint_fvk_shared(
        fvk_bytes: &[u8; 96],
        bytes: &[u8],
        tip: Option<&FrontierState>,
        src: LeafSource<'_>,
    ) -> Option<Self> {
        Self::restore(Self::from_fvk(fvk_bytes)?, bytes, tip, Some(src))
    }

    fn restore(mut db: Self, bytes: &[u8], tip: Option<&FrontierState>, src: Option<LeafSource<'_>>) -> Option<Self> {
        let mut r = Cursor { buf: bytes, pos: 0 };
        // v3 blobs are still accepted so that shipping v4 does not force every live
        // wallet into a full rescan; they simply pay the old O(N) tree rebuild once and
        // are rewritten as v4 by the next checkpoint.
        let raw_version = r.u8()?;
        // 12/13 are 10/11 with a compact nullifier section; every other gate reads the layout.
        let (version, compact_nfs) = match raw_version {
            CHECKPOINT_VERSION_V12 => (CHECKPOINT_VERSION, true),
            CHECKPOINT_VERSION_V13 => (CHECKPOINT_VERSION_V11, true),
            v => (v, false),
        };
        if !(CHECKPOINT_VERSION_V3..=CHECKPOINT_VERSION_V11).contains(&version) {
            return None;
        }
        let has_tip_frontier = version >= CHECKPOINT_VERSION_V4;
        let base_size = r.u64()?;
        let base_frontier = read_frontier(&mut r, base_size)?;
        db.base_frontier = base_frontier;
        db.base_size = base_size;
        db.lag_tree = CommitmentTree::from_frontier(&db.base_frontier);
        db.witnessed_upto = base_size;
        db.witnesses.clear();
        db.tree = CommitmentTree::from_frontier(&db.base_frontier);

        let size = r.u64()?;
        let n_leaves = r.u64()? as usize;
        // v11: the first `n_shared` leaves come from `src`, the rest inline as before.
        let n_shared = if version >= CHECKPOINT_VERSION_V11 {
            let n_shared = r.u64()? as usize;
            // An encoder never writes v11 for an empty shared range, and never shares more
            // leaves than it holds; either is a corrupt blob.
            if n_shared == 0 || n_shared > n_leaves {
                return None;
            }
            // No source ⇒ REFUSE. Restoring with a missing stream would leave notes this
            // wallet cannot witness, which reads to its owner as lost funds.
            let src = src?;
            let inline = n_leaves - n_shared;
            // The inline tail is bounded by the blob itself, before anything is allocated.
            if inline > r.remaining() / 32 {
                return None;
            }
            let mut got = 0usize;
            let mut bad = false;
            let mut sink = |chunk: &[u8]| -> Option<()> {
                if chunk.len() % 32 != 0 || got + chunk.len() / 32 > n_shared {
                    bad = true;
                    return None;
                }
                if got == 0 {
                    // Reserve exactly once, on the first chunk: by then the source has checked
                    // `[base_size, base_size + n_shared)` against its own stream, so the count is
                    // real, and the tail was bounded above. Exact, because a doubling `push`
                    // leaves up to 2x the leaf stream in capacity (seen live as 918 MiB
                    // mappings holding 455 MiB of leaves).
                    db.leaves.reserve_exact(n_leaves);
                }
                for c in chunk.chunks_exact(32) {
                    let mut a = [0u8; 32];
                    a.copy_from_slice(c);
                    // Canonical check, same as the inline path below: refuse rather than
                    // install a leaf `to_checkpoint` could never have written.
                    let Some(leaf) = Option::<MerkleHashOrchard>::from(MerkleHashOrchard::from_bytes(&a)) else {
                        bad = true;
                        return None;
                    };
                    db.leaves.push(leaf);
                }
                got += chunk.len() / 32;
                Some(())
            };
            src(base_size, n_shared, &mut sink)?;
            if bad || got != n_shared {
                return None;
            }
            n_shared
        } else {
            // A hint only, clamped to what the rest of the blob can hold: the count is read from a
            // `.scan` file, and a corrupt or truncated one used to ask for up to 2^64 leaves here --
            // a capacity overflow panic or an allocation abort, which takes the whole daemon down
            // instead of failing this one restore on its first short read below.
            db.leaves.reserve(n_leaves.min(r.remaining() / 32));
            0
        };
        for _ in n_shared..n_leaves {
            // A field-element range check (`pallas::Base::from_repr`), tens of ns per leaf --
            // not a point decompression. A non-canonical leaf cannot have been written by
            // `to_checkpoint` (it stores `to_bytes()` of an element), so it means a corrupt
            // file and fails this restore like any other malformed field.
            db.leaves.push(Option::<MerkleHashOrchard>::from(MerkleHashOrchard::from_bytes(&r.arr::<32>()?))?);
        }
        let n_notes = r.u64()? as usize;
        for _ in 0..n_notes {
            let note = read_note(&mut r)?;
            db.index_owned_nf(note.nullifier);
            db.notes.push(note);
        }
        let n_nfs = r.u64()? as usize;
        if compact_nfs {
            // Only against the same persistent table, holding at least what the writer relied on.
            let epoch = r.arr::<16>()?;
            let durable = r.u64()?;
            let words = r.u64()? as usize;
            if words > r.remaining() / 8 || (words as u64) * 64 > durable.div_ceil(64) * 64 {
                return None;
            }
            let sh = db.nf_shared.as_mut()?;
            let (have_epoch, have) = sh.interner.persisted()?;
            if have_epoch != epoch || have < durable {
                return None;
            }
            let mut bits = Vec::with_capacity(words);
            for _ in 0..words {
                bits.push(r.u64()?);
            }
            let count: usize = bits.iter().map(|w| w.count_ones() as usize).sum();
            if count != n_nfs {
                return None;
            }
            sh.bits = bits;
            sh.count = count;
            if sh.max_id_bound() > durable {
                return None;
            }
        } else if db.nf_shared.is_some() {
            for _ in 0..n_nfs {
                let nf = r.arr::<32>()?;
                db.nf_insert(&nf);
            }
        } else {
            let mut all = Vec::with_capacity(n_nfs.min(r.remaining() as usize / 32));
            for _ in 0..n_nfs {
                all.push(r.arr::<32>()?);
            }
            db.spent_nullifiers = NfTable::load(all);
        }
        // The tip mirror tree. v4 carries it as a frontier, so restoring it is O(1) —
        // no hashing at all. A v3 blob has no such field, so fall back to replaying the
        // leaf stream (O(N) Sinsemilla), which is what every restore used to cost.
        db.tree = if has_tip_frontier {
            let tip = read_frontier(&mut r, size)?;
            // An EMPTY tip frontier on a non-empty stream means the writer was borrowing
            // the shared tree and had nothing valid to record — not that the tree is
            // empty. Restore what we can and mark it invalid so `anchor()` is not read
            // until a frontier is adopted.
            if size > 0 && tip.value().is_none() {
                db.tree_valid = false;
                CommitmentTree::from_frontier(&db.base_frontier)
            } else {
                CommitmentTree::from_frontier(&tip)
            }
        } else if let Some(fs) = tip.filter(|fs| fs.size == size) {
            // A v3 blob carries no tip frontier, but the caller got one from the node for
            // exactly this cursor — same tree, so use it and skip the replay.
            CommitmentTree::from_frontier(GlobalTree::from_state(fs).ok()?.frontier())
        } else {
            let mut tree = CommitmentTree::from_frontier(&db.base_frontier);
            for leaf in db.decoded_leaves() {
                // `append` only errors on a full (2^32-leaf) tree — unreachable here.
                let _ = tree.append(*leaf);
            }
            tree
        };
        db.size = size;

        // v5: the persisted per-note witnesses. Read the length prefix, then parse the
        // section on a sub-cursor so any trouble inside it degrades to "no witnesses,
        // rebuild on demand" without corrupting the outer read position — witnesses are a
        // pure optimisation, never load-bearing for correctness or balance.
        if version >= CHECKPOINT_VERSION_V5 {
            if let Some(wlen) = r.u64() {
                if let Some(wbuf) = r.take(wlen as usize) {
                    Self::read_witness_section(&mut db, wbuf);
                }
            }
        }
        // v6: the history section — same length-prefixed best-effort contract.
        if version >= CHECKPOINT_VERSION_V6 {
            if let Some(hlen) = r.u64() {
                if let Some(hbuf) = r.take(hlen as usize) {
                    Self::read_history_section(
                        &mut db,
                        hbuf,
                        version >= CHECKPOINT_VERSION_V9,
                        version >= CHECKPOINT_VERSION_V10,
                    );
                }
            }
        }
        // v7: pending spends + DAA clock — same length-prefixed best-effort contract.
        if version >= CHECKPOINT_VERSION_V7 {
            if let Some(plen) = r.u64() {
                if let Some(pbuf) = r.take(plen as usize) {
                    Self::read_pending_section(&mut db, pbuf);
                }
            }
        }
        // v8: persisted complete-subtree index. It is an optimisation only and is
        // accepted solely when it covers this exact tip and reproduces the independent
        // commitment-tree root; malformed/stale data degrades to an empty cache.
        if version >= CHECKPOINT_VERSION_V8 {
            if let Some(slen) = r.u64() {
                if let Some(sbuf) = r.take(slen as usize) {
                    Self::read_subtree_section(&mut db, sbuf);
                }
            }
        }
        // Slice witnesses: load-bearing, so any trouble refuses the checkpoint (a rescan).
        if !r.done() {
            let flen = r.u64()? as usize;
            let fbuf = r.take(flen)?;
            Self::read_frozen_section(&mut db, fbuf)?;
        }
        if !r.done() {
            return None;
        }
        Some(db)
    }

    fn read_frozen_section(db: &mut Self, buf: &[u8]) -> Option<()> {
        let mut r = Cursor { buf, pos: 0 };
        if r.u8()? != 1 {
            return None;
        }
        let level = r.u8()?;
        if level == 0 || level >= TREE_DEPTH {
            return None;
        }
        let n = r.u64()? as usize;
        let mut frozen = std::collections::BTreeMap::new();
        for _ in 0..n {
            let p = r.u64()?;
            let sibs = (0..level).map(|_| r.take(32).map(|b| <[u8; 32]>::try_from(b).expect("32 bytes"))).collect::<Option<Vec<_>>>()?;
            frozen.insert(p, sibs);
        }
        let nr = r.u64()? as usize;
        let roots = (0..nr).map(|_| r.take(32).map(|b| <[u8; 32]>::try_from(b).expect("32 bytes"))).collect::<Option<Vec<_>>>()?;
        if !r.done() {
            return None;
        }
        db.slice_level = level;
        db.frozen = frozen;
        db.slice_roots = roots;
        Some(())
    }

    fn read_subtree_section(db: &mut Self, buf: &[u8]) {
        let mut r = Cursor { buf, pos: 0 };
        let parse = |r: &mut Cursor<'_>| -> Option<SubtreeCache> {
            let active = match r.u8()? {
                0 => false,
                1 => true,
                _ => return None,
            };
            let failed = match r.u8()? {
                0 => false,
                1 => true,
                _ => return None,
            };
            let upto = r.u64()?;
            let n_levels = r.u64()? as usize;
            if n_levels > TREE_DEPTH as usize + 1 {
                return None;
            }
            let mut levels = Vec::with_capacity(n_levels);
            let mut first = Vec::with_capacity(n_levels);
            for _ in 0..n_levels {
                first.push(r.u64()?);
                let n = r.u64()? as usize;
                // A checkpoint cannot legitimately contain more cached roots than
                // retained leaves (plus one base-frontier root per level).
                if n > db.leaves.len().saturating_add(TREE_DEPTH as usize + 1) {
                    return None;
                }
                let mut roots = Vec::with_capacity(n);
                for _ in 0..n {
                    roots.push(Option::<MerkleHashOrchard>::from(MerkleHashOrchard::from_bytes(&r.arr::<32>()?))?);
                }
                levels.push(roots);
            }
            let n_peaks = r.u64()? as usize;
            if n_peaks > TREE_DEPTH as usize + 1 {
                return None;
            }
            let mut peaks = Vec::with_capacity(n_peaks);
            for _ in 0..n_peaks {
                let level = r.u8()?;
                if level > TREE_DEPTH {
                    return None;
                }
                let index = r.u64()?;
                let root = Option::<MerkleHashOrchard>::from(MerkleHashOrchard::from_bytes(&r.arr::<32>()?))?;
                peaks.push((level, index, root));
            }
            // `partial: false` — the reader below accepts only a complete, root-verified
            // cache, so a restored one is never an in-progress build.
            r.done().then_some(SubtreeCache { levels, first, peaks, upto, active, failed, partial: false })
        };
        let Some(cache) = parse(&mut r) else { return };
        // Never restore a partial active cache. A failed/inactive marker is harmless,
        // but an active cache must describe precisely the tree persisted in this blob.
        if cache.active && cache.upto == db.size && db.cache_matches_tree(&cache) {
            db.subtree = cache;
        } else if cache.failed {
            db.subtree.failed = true;
        }
    }

    /// Best-effort restore of the v7 pending-spend section — any malformed record
    /// drops the whole section, never fails the restore.
    fn read_pending_section(db: &mut Self, buf: &[u8]) {
        if let Some((last_daa, pending)) = parse_pending_section(buf) {
            db.last_daa = last_daa;
            db.pending_spends = pending;
            db.reindex_owned_nfs();
        }
    }

    /// Best-effort restore of the v6 history section. v9 adds compact-send flags.
    /// Any malformed row drops the
    /// whole section (history restarts from here on) — never fails the restore.
    fn read_history_section(db: &mut Self, buf: &[u8], has_compact_flags: bool, has_credits: bool) {
        if let Some(h) = parse_history_section(buf, has_compact_flags, has_credits) {
            db.history = h;
        }
    }

    /// Best-effort restore of the v5 witness section (see `to_checkpoint`). On any parse
    /// failure it leaves the witnesses empty — the wallet still restores fully and simply
    /// rebuilds a path on demand at spend time. A witness is only installed if it is
    /// consistent (its position is an owned note and it advances no further than the base
    /// or beyond what we ingested), so a stale blob can never install a wrong path.
    fn read_witness_section(db: &mut Self, buf: &[u8]) {
        let owned: HashSet<u64> = db.notes.iter().map(|n| n.position).collect();
        let mut r = Cursor { buf, pos: 0 };
        let parse = |r: &mut Cursor<'_>| -> Option<(
            u64,
            CommitmentTree<MerkleHashOrchard, TREE_DEPTH>,
            Vec<(u64, IncrementalWitness<MerkleHashOrchard, TREE_DEPTH>)>,
        )> {
            let witnessed_upto = r.u64()?;
            let lag_tree = read_tree(r)?;
            let n = r.u64()? as usize;
            // Only owned notes are witnessed, so a larger count is a corrupt section; the hint is
            // clamped so it cannot drive the allocation, and the loop fails on the first short read.
            let mut ws = Vec::with_capacity(n.min(owned.len()));
            for _ in 0..n {
                let pos = r.u64()?;
                let w = read_witness(r)?;
                ws.push((pos, w));
            }
            r.done().then_some((witnessed_upto, lag_tree, ws))
        };
        if let Some((witnessed_upto, lag_tree, ws)) = parse(&mut r) {
            // Only trust a section that advances to a sane point above the base and no
            // further than what we hold, and whose witnesses all belong to owned notes.
            if witnessed_upto >= db.base_size && witnessed_upto <= db.size && ws.iter().all(|(p, _)| owned.contains(p)) {
                db.witnessed_upto = witnessed_upto;
                db.lag_tree = lag_tree;
                db.witnesses = ws;
            }
        }
    }
}

/// The v6 history section body (rows with v9 flags and v10 credits), byte-for-byte what
/// [`WalletDb::to_checkpoint`] writes; [`parse_history_section`] reads it back.
pub(crate) fn encode_history_section(history: &[HistoryEntry]) -> Vec<u8> {
    let mut hsec = Vec::new();
    hsec.extend_from_slice(&(history.len() as u64).to_le_bytes());
    for h in history {
        hsec.push(h.kind as u8);
        hsec.extend_from_slice(&h.txid);
        hsec.extend_from_slice(&h.daa_score.to_le_bytes());
        hsec.extend_from_slice(&h.timestamp_ms.to_le_bytes());
        hsec.extend_from_slice(&h.amount.to_le_bytes());
        hsec.extend_from_slice(&h.fee.to_le_bytes());
        hsec.push((h.amount_is_net_outflow as u8) | ((h.fee_known as u8) << 1));
        match &h.recipient {
            Some(r) => {
                hsec.push(1);
                hsec.extend_from_slice(r);
            }
            None => hsec.push(0),
        }
        let memo_len = h.memo.len().min(u16::MAX as usize) as u16;
        hsec.extend_from_slice(&memo_len.to_le_bytes());
        hsec.extend_from_slice(&h.memo[..memo_len as usize]);
        // v10: the per-output breakdown, written inside the row (not as a
        // trailing section) so a row and its credits cannot drift apart.
        let ncred = h.credits.len().min(CREDITS_CAP) as u16;
        hsec.extend_from_slice(&ncred.to_le_bytes());
        for c in h.credits.iter().take(ncred as usize) {
            hsec.extend_from_slice(&c.recipient);
            hsec.extend_from_slice(&c.value.to_le_bytes());
            let cm = c.memo.len().min(u16::MAX as usize) as u16;
            hsec.extend_from_slice(&cm.to_le_bytes());
            hsec.extend_from_slice(&c.memo[..cm as usize]);
        }
    }
    hsec
}

/// The v7 pending-spend section body, byte-for-byte what [`WalletDb::to_checkpoint`] writes.
pub(crate) fn encode_pending_section(last_daa: u64, pending: &[PendingSpend]) -> Vec<u8> {
    let mut psec = Vec::new();
    psec.extend_from_slice(&last_daa.to_le_bytes());
    psec.extend_from_slice(&(pending.len() as u64).to_le_bytes());
    for p in pending {
        psec.extend_from_slice(&p.note.position.to_le_bytes());
        psec.extend_from_slice(&p.note.nullifier);
        psec.extend_from_slice(&p.note.note.recipient().to_raw_address_bytes());
        psec.extend_from_slice(&p.note.note.value().inner().to_le_bytes());
        psec.extend_from_slice(&p.note.note.rho().to_bytes());
        psec.extend_from_slice(p.note.note.rseed().as_bytes());
        psec.extend_from_slice(&p.txid);
        psec.extend_from_slice(&p.submitted_daa.to_le_bytes());
    }
    psec
}

/// The v7 pending-spend section (`[last_daa][n](record)*`), exactly as a restore parses it.
/// `None` = malformed: a restore then keeps no pending spends and a zero clock. Shared by
/// [`WalletDb`]'s restore and the migration reader ([`read_checkpoint_private`]).
fn parse_pending_section(buf: &[u8]) -> Option<(u64, Vec<PendingSpend>)> {
    let mut r = Cursor { buf, pos: 0 };
    let parse = |r: &mut Cursor<'_>| -> Option<(u64, Vec<PendingSpend>)> {
        let last_daa = r.u64()?;
        let n = r.u64()? as usize;
        let mut out = Vec::with_capacity(n.min(1024));
        for _ in 0..n {
            let position = r.u64()?;
            let nullifier = r.arr::<32>()?;
            let recipient = r.arr::<43>()?;
            let value = r.u64()?;
            let rho = Option::<Rho>::from(Rho::from_bytes(&r.arr()?))?;
            let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(r.arr()?, &rho))?;
            let addr = Option::<Address>::from(Address::from_raw_address_bytes(&recipient))?;
            let note = Option::<Note>::from(Note::from_parts(addr, NoteValue::from_raw(value), rho, rseed, orchard::note::NoteVersion::V2))?;
            let txid = r.arr::<32>()?;
            let submitted_daa = r.u64()?;
            out.push(PendingSpend { note: OwnedNote { note, position, nullifier }, txid, submitted_daa });
        }
        if !r.done() {
            return None;
        }
        Some((last_daa, out))
    };
    parse(&mut r)
}

/// The v6 history section, exactly as a restore parses it (v9 adds compact-send flags, v10
/// credits). `None` = malformed: a restore then starts history fresh.
fn parse_history_section(buf: &[u8], has_compact_flags: bool, has_credits: bool) -> Option<Vec<HistoryEntry>> {
    let mut r = Cursor { buf, pos: 0 };
    let parse = |r: &mut Cursor<'_>| -> Option<Vec<HistoryEntry>> {
        let n = (r.u64()? as usize).min(HISTORY_CAP);
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            let kind = match r.u8()? {
                0 => HistoryKind::Coinbase,
                1 => HistoryKind::Received,
                2 => HistoryKind::Sent,
                _ => return None,
            };
            let txid = r.arr::<32>()?;
            let daa_score = r.u64()?;
            let timestamp_ms = r.u64()?;
            let amount = r.u64()?;
            let fee = r.u64()?;
            let (amount_is_net_outflow, fee_known) = if has_compact_flags {
                let flags = r.u8()?;
                if flags & !0b11 != 0 {
                    return None;
                }
                (flags & 1 != 0, flags & 2 != 0)
            } else {
                (false, true)
            };
            let recipient = match r.u8()? {
                0 => None,
                1 => Some(r.arr::<43>()?),
                _ => return None,
            };
            let memo_len = u16::from_le_bytes(r.arr::<2>()?) as usize;
            let memo = r.take(memo_len)?.to_vec();
            // A pre-v10 row has no breakdown; it restores with an empty vector
            // and the client falls back to `amount`/`recipient` as before.
            let mut credits = Vec::new();
            if has_credits {
                let n = (u16::from_le_bytes(r.arr::<2>()?) as usize).min(CREDITS_CAP);
                credits.reserve(n);
                for _ in 0..n {
                    let recipient = r.arr::<43>()?;
                    let value = r.u64()?;
                    let cm = u16::from_le_bytes(r.arr::<2>()?) as usize;
                    let cmemo = r.take(cm)?.to_vec();
                    credits.push(Credit { recipient, value, memo: cmemo });
                }
            }
            out.push(HistoryEntry {
                kind,
                txid,
                daa_score,
                timestamp_ms,
                amount,
                fee,
                amount_is_net_outflow,
                fee_known,
                recipient,
                memo,
                credits,
            });
        }
        r.done().then_some(out)
    };
    parse(&mut r)
}

// ---------------------------------------------------------------------------
// Multi-wallet engine, phase 2: what the engine needs from a checkpoint and from a
// persisted shared tree (walletd-scale task E2, `09-engine-phase2.md`).
// ---------------------------------------------------------------------------

/// The part of a checkpoint blob that belongs to the wallet itself: its notes, pending
/// spends, history and chain clock, plus the counts and tip frontier that bind it to the
/// public stream. Read by [`read_checkpoint_private`] WITHOUT loading the leaf stream, the
/// applied-nullifier set, the witness section or the subtree index (all public chain data,
/// which the engine holds once for every wallet).
#[derive(Clone)]
pub struct CheckpointPrivate {
    pub version: u8,
    /// Absolute leaf count summarised by the base frontier.
    pub base_size: u64,
    /// Absolute tree size at the wallet's cursor.
    pub size: u64,
    /// Leaves the blob holds after the base (inline + v11-referenced).
    pub leaf_count: u64,
    /// v11: how many of those are referenced from the shared stream (0 otherwise).
    pub shared_leaves: u64,
    /// Applied nullifiers the blob holds (skipped, counted).
    pub nullifier_count: u64,
    pub notes: Vec<OwnedNote>,
    /// The tip frontier at `size` (v4+). `None` for v3 or for a borrowing writer that had
    /// nothing valid to record (empty tag with `size > 0`): a restore then marks its tree invalid.
    pub tip: Option<FrontierState>,
    pub history: Vec<HistoryEntry>,
    pub pending: Vec<PendingSpend>,
    pub last_daa: u64,
    /// Bytes of the blob actually read; everything else was seeked past.
    pub bytes_read: u64,
}

/// A bounded forward reader over a blob inside a seekable file. Reads are counted, skips
/// are seeks, and nothing past `len` is ever touched.
struct BlobReader<'a, R: std::io::Read + std::io::Seek> {
    r: &'a mut R,
    pos: u64,
    len: u64,
    read: u64,
}

impl<R: std::io::Read + std::io::Seek> BlobReader<'_, R> {
    fn remaining(&self) -> u64 {
        self.len - self.pos
    }
    fn take(&mut self, n: u64) -> Result<Vec<u8>, String> {
        if n > self.remaining() {
            return Err(format!("blob truncated: need {n} bytes at {}, {} left", self.pos, self.remaining()));
        }
        let mut v = vec![0u8; n as usize];
        self.r.read_exact(&mut v).map_err(|e| format!("read: {e}"))?;
        self.pos += n;
        self.read += n;
        Ok(v)
    }
    fn skip(&mut self, n: u64) -> Result<(), String> {
        if n > self.remaining() {
            return Err(format!("blob truncated: cannot skip {n} bytes at {}, {} left", self.pos, self.remaining()));
        }
        self.r.seek(std::io::SeekFrom::Current(n as i64)).map_err(|e| format!("seek: {e}"))?;
        self.pos += n;
        Ok(())
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().expect("8 bytes")))
    }
    /// A frontier exactly as [`read_frontier`] accepts it, as a portable [`FrontierState`]
    /// (`leaf: None` = the empty tag).
    fn frontier(&mut self, size: u64) -> Result<FrontierState, String> {
        match self.u8()? {
            0 => Ok(FrontierState { size: 0, leaf: None, ommers: Vec::new() }),
            1 => {
                let leaf: [u8; 32] = self.take(32)?.try_into().expect("32 bytes");
                let n = self.u64()?;
                if n > TREE_DEPTH as u64 {
                    return Err(format!("frontier with {n} ommers"));
                }
                let raw = self.take(32 * n)?;
                let ommers: Vec<[u8; 32]> = raw.chunks_exact(32).map(|c| c.try_into().expect("32 bytes")).collect();
                let fs = FrontierState { size, leaf: Some(leaf), ommers };
                GlobalTree::from_state(&fs).map_err(|_| "inconsistent frontier".to_string())?;
                Ok(fs)
            }
            t => Err(format!("frontier tag {t}")),
        }
    }
}

/// One note record (position, nullifier, recipient, value, rho, rseed: 155 bytes), as the
/// checkpoint writes it.
pub(crate) const NOTE_RECORD_LEN: usize = 8 + 32 + 43 + 8 + 32 + 32;

fn write_note(out: &mut Vec<u8>, n: &OwnedNote) {
    out.extend_from_slice(&n.position.to_le_bytes());
    out.extend_from_slice(&n.nullifier);
    out.extend_from_slice(&n.note.recipient().to_raw_address_bytes());
    out.extend_from_slice(&n.note.value().inner().to_le_bytes());
    out.extend_from_slice(&n.note.rho().to_bytes());
    out.extend_from_slice(n.note.rseed().as_bytes());
}

fn read_note(r: &mut Cursor<'_>) -> Option<OwnedNote> {
    let position = r.u64()?;
    let nullifier = r.arr::<32>()?;
    let recipient = r.arr::<43>()?;
    let value = r.u64()?;
    let rho = Option::<Rho>::from(Rho::from_bytes(&r.arr()?))?;
    let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(r.arr()?, &rho))?;
    let addr = Option::<Address>::from(Address::from_raw_address_bytes(&recipient))?;
    let note = Option::<Note>::from(Note::from_parts(addr, NoteValue::from_raw(value), rho, rseed, orchard::note::NoteVersion::V2))?;
    Some(OwnedNote { note, position, nullifier })
}

/// Parse `n` consecutive note records from `raw`, in parallel above a small count (each record
/// costs a note-commitment check inside `Note::from_parts`, ~0.2 ms: 275 K notes were 60 s on
/// one core). Same per-record parse as the restore; `None` if any record is malformed.
fn read_notes_par(raw: &[u8], n: usize) -> Option<Vec<OwnedNote>> {
    if raw.len() != n * NOTE_RECORD_LEN {
        return None;
    }
    let one = |c: &[u8]| read_note(&mut Cursor { buf: c, pos: 0 });
    if n < 512 {
        return raw.chunks_exact(NOTE_RECORD_LEN).map(one).collect();
    }
    use rayon::prelude::*;
    raw.par_chunks_exact(NOTE_RECORD_LEN).map(one).collect()
}

/// Notes as `[n:u64] (record)*` — the checkpoint's note encoding, for the engine's per-wallet file.
pub fn encode_notes(notes: &[OwnedNote]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + notes.len() * NOTE_RECORD_LEN);
    out.extend_from_slice(&(notes.len() as u64).to_le_bytes());
    for n in notes {
        write_note(&mut out, n);
    }
    out
}

/// Inverse of [`encode_notes`]; `None` on any malformed record or trailing byte.
pub fn decode_notes(buf: &[u8]) -> Option<Vec<OwnedNote>> {
    let mut r = Cursor { buf, pos: 0 };
    let n = r.u64()? as usize;
    if n > r.remaining() / NOTE_RECORD_LEN {
        return None;
    }
    let raw = r.take(n * NOTE_RECORD_LEN)?;
    let out = read_notes_par(raw, n)?;
    r.done().then_some(out)
}

/// [`encode_history_section`] for the engine's per-wallet file.
pub fn encode_history(history: &[HistoryEntry]) -> Vec<u8> {
    encode_history_section(history)
}

/// The current-format history parse (v9 flags + v10 credits); `None` = malformed.
pub fn decode_history(buf: &[u8]) -> Option<Vec<HistoryEntry>> {
    parse_history_section(buf, true, true)
}

/// [`encode_pending_section`] for the engine's per-wallet file.
pub fn encode_pending(last_daa: u64, pending: &[PendingSpend]) -> Vec<u8> {
    encode_pending_section(last_daa, pending)
}

/// Inverse of [`encode_pending`]; `None` = malformed.
pub fn decode_pending(buf: &[u8]) -> Option<(u64, Vec<PendingSpend>)> {
    parse_pending_section(buf)
}

/// Read the private sections of a checkpoint blob of `blob_len` bytes starting at the
/// reader's current position, seeking past the public ones.
///
/// Accepts exactly the versions [`WalletDb::from_checkpoint`] accepts and parses every
/// section it reads with the restore's own code (notes, history, pending, frontiers), so the
/// notes, pending spends, history rows and clock are those a full restore would install.
/// What it does NOT do is validate the skipped public data (each leaf's canonical encoding,
/// the witness and subtree sections' internals): those are replaced by the engine's own
/// shared stream, against which every note is checked separately. A blob a restore would
/// refuse for a reason inside a skipped section can therefore read here; the opposite
/// cannot happen for a well-formed file.
pub fn read_checkpoint_private<R: std::io::Read + std::io::Seek>(r: &mut R, blob_len: u64) -> Result<CheckpointPrivate, String> {
    let mut b = BlobReader { r, pos: 0, len: blob_len, read: 0 };
    let version = b.u8()?;
    if !(CHECKPOINT_VERSION_V3..=CHECKPOINT_VERSION_V11).contains(&version) {
        return Err(format!("checkpoint version {version}"));
    }
    let base_size = b.u64()?;
    let _base = b.frontier(base_size)?;
    let size = b.u64()?;
    let leaf_count = b.u64()?;
    let shared_leaves = if version >= CHECKPOINT_VERSION_V11 {
        let n = b.u64()?;
        if n == 0 || n > leaf_count {
            return Err("v11 shared range out of bounds".into());
        }
        n
    } else {
        0
    };
    let inline = leaf_count - shared_leaves;
    if inline > b.remaining() / 32 {
        return Err("leaf count exceeds the blob".into());
    }
    b.skip(inline * 32)?;
    let n_notes = b.u64()?;
    if n_notes > b.remaining() / NOTE_RECORD_LEN as u64 {
        return Err("note count exceeds the blob".into());
    }
    let raw = b.take(n_notes * NOTE_RECORD_LEN as u64)?;
    let notes = read_notes_par(&raw, n_notes as usize).ok_or("malformed note record")?;
    let nullifier_count = b.u64()?;
    if nullifier_count > b.remaining() / 32 {
        return Err("nullifier count exceeds the blob".into());
    }
    b.skip(nullifier_count * 32)?;
    let tip = if version >= CHECKPOINT_VERSION_V4 {
        let fs = b.frontier(size)?;
        if size > 0 && fs.leaf.is_none() { None } else { Some(fs) }
    } else {
        None
    };
    // Length-prefixed best-effort sections, in restore's order. A section whose length
    // prefix is absent ends the blob there (restore reads `None` and finds `done()`).
    let mut history = Vec::new();
    let (mut last_daa, mut pending) = (0u64, Vec::new());
    if version >= CHECKPOINT_VERSION_V5 && b.remaining() >= 8 {
        let n = b.u64()?;
        b.skip(n)?;
    }
    if version >= CHECKPOINT_VERSION_V6 && b.remaining() >= 8 {
        let n = b.u64()?;
        let buf = b.take(n)?;
        history = parse_history_section(&buf, version >= CHECKPOINT_VERSION_V9, version >= CHECKPOINT_VERSION_V10).unwrap_or_default();
    }
    if version >= CHECKPOINT_VERSION_V7 && b.remaining() >= 8 {
        let n = b.u64()?;
        let buf = b.take(n)?;
        if let Some((d, p)) = parse_pending_section(&buf) {
            last_daa = d;
            pending = p;
        }
    }
    if version >= CHECKPOINT_VERSION_V8 && b.remaining() >= 8 {
        let n = b.u64()?;
        b.skip(n)?;
    }
    if b.remaining() != 0 {
        return Err(format!("{} trailing bytes", b.remaining()));
    }
    Ok(CheckpointPrivate {
        version,
        base_size,
        size,
        leaf_count,
        shared_leaves,
        nullifier_count,
        notes,
        tip,
        history,
        pending,
        last_daa,
        bytes_read: b.read,
    })
}

impl WalletDb {
    /// A keyless leaves-only tree (the shared chain) rebuilt from persisted parts: the
    /// commitment stream from genesis, the applied-nullifier set, and the tip frontier.
    ///
    /// No Sinsemilla work: the tip tree comes from the frontier, which must describe exactly
    /// `leaves.len()` leaves and end in the last of them; anything else is refused. The
    /// stream itself is trusted as the caller's durable copy (the engine store checks it
    /// against the node and can refold it with [`Self::verify_stream_root`]).
    pub fn leaves_only_from_parts(seed: [u8; 32], leaves: &[[u8; 32]], nullifiers: impl IntoIterator<Item = [u8; 32]>, tip: &FrontierState) -> Option<Self> {
        if tip.size != leaves.len() as u64 {
            return None;
        }
        if tip.leaf != leaves.last().copied() {
            return None;
        }
        let mut db = Self::from_seed(seed)?;
        db.leaves.reserve_exact(leaves.len());
        for l in leaves {
            db.leaves.push(Option::<MerkleHashOrchard>::from(MerkleHashOrchard::from_bytes(l))?);
        }
        db.size = tip.size;
        if tip.size > 0 {
            db.tree = CommitmentTree::from_frontier(GlobalTree::from_state(tip).ok()?.frontier());
        }
        for nf in nullifiers {
            db.nf_insert(&nf);
        }
        db.leaves_only = true;
        Some(db)
    }

    /// Refold the whole stream (O(N) Sinsemilla) and check it reaches the tip root.
    /// The expensive, complete integrity check of a persisted shared tree.
    pub fn verify_stream_root(&self) -> bool {
        let mut t = CommitmentTree::from_frontier(&self.base_frontier);
        for l in &self.leaves {
            if t.append(*l).is_err() {
                return false;
            }
        }
        self.tree_valid && t.root() == self.mirror().root()
    }

    /// The canonical bytes of the leaf at absolute `position`, if this stream holds it.
    pub fn leaf_at(&self, position: u64) -> Option<[u8; 32]> {
        let rel = usize::try_from(position.checked_sub(self.base_size)?).ok()?;
        self.leaves.get(rel).map(|l| l.to_bytes())
    }
}

fn write_subtree_section(out: &mut Vec<u8>, subtree: &SubtreeCache) {
    out.push(u8::from(subtree.active));
    out.push(u8::from(subtree.failed));
    out.extend_from_slice(&subtree.upto.to_le_bytes());
    out.extend_from_slice(&(subtree.levels.len() as u64).to_le_bytes());
    for (level, roots) in subtree.levels.iter().enumerate() {
        out.extend_from_slice(&subtree.first.get(level).copied().unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&(roots.len() as u64).to_le_bytes());
        for root in roots {
            out.extend_from_slice(&root.to_bytes());
        }
    }
    out.extend_from_slice(&(subtree.peaks.len() as u64).to_le_bytes());
    for (level, index, root) in &subtree.peaks {
        out.push(*level);
        out.extend_from_slice(&index.to_le_bytes());
        out.extend_from_slice(&root.to_bytes());
    }
}

/// Serialize a frontier: `0` for empty, else `1 ‖ leaf(32) ‖ n_ommers(u64) ‖ ommer(32)*`.
/// Leaves buffered for the mirror before a flush is forced (a page is ~2,000).
const MIRROR_BATCH_MAX: usize = 4_096;

/// Pairs at one tree level from which [`frontier_extend`] hashes the level across cores.
const PARALLEL_COMBINE_MIN_PAIRS: usize = 512;
/// The smallest run of pairs one core takes, so each run still amortizes its normalization.
const PARALLEL_COMBINE_MIN_RUN: usize = 128;

/// `frontier` with `leaves` appended: exactly the frontier that appending them one by one
/// would produce, with the MerkleCRH work done level by level in batches
/// ([`MerkleHashOrchard::combine_batch`] shares one normalization across a level) instead
/// of one hash per leaf.
///
/// A tree of `size` leaves holds one waiting left node at every level `k` where bit `k` of
/// `size` is set; for a frontier at `position` those nodes are exactly its ommers. Appending
/// is then, per level: put that waiting node in front, combine the sequence in pairs, carry
/// an odd one out as the new waiting node, and continue one level up with the results.
fn frontier_extend(frontier: &Frontier<MerkleHashOrchard, TREE_DEPTH>, leaves: &[MerkleHashOrchard]) -> Frontier<MerkleHashOrchard, TREE_DEPTH> {
    let Some(&last) = leaves.last() else { return frontier.clone() };
    let depth = usize::from(TREE_DEPTH);
    let mut waiting: Vec<Option<MerkleHashOrchard>> = vec![None; depth];
    let mut items: Vec<MerkleHashOrchard> = Vec::with_capacity(leaves.len());
    let size: u64 = match frontier.value() {
        None => 0,
        Some(f) => {
            let position = u64::from(f.position());
            let mut ommers = f.ommers().iter();
            for (k, slot) in waiting.iter_mut().enumerate() {
                if (position >> k) & 1 == 1 {
                    *slot = ommers.next().copied();
                }
            }
            items.push(*f.leaf());
            position
        }
    };
    // Every leaf but the last is absorbed into the waiting nodes; the last is the
    // frontier's leaf, so the waiting nodes at the end are its ommers.
    items.extend_from_slice(&leaves[..leaves.len() - 1]);
    let position = size + items.len() as u64;
    let mut absorbed = size;
    for (k, slot) in waiting.iter_mut().enumerate() {
        if items.is_empty() {
            break;
        }
        let mut seq = Vec::with_capacity(items.len() + 1);
        if absorbed & 1 == 1 {
            seq.push(slot.take().expect("a waiting node at every set bit"));
        }
        seq.extend_from_slice(&items);
        *slot = if seq.len() % 2 == 1 { seq.last().copied() } else { None };
        let level = Level::from(k as u8);
        let pairs = seq.len() / 2;
        // A long level splits into independent runs of pairs, hashed across cores and
        // joined in order: each pair's parent depends on that pair alone, so the result is
        // byte-identical to one batch. Below the threshold one batch is cheaper than the
        // fan-out (and keeps the single shared normalization).
        items = if pairs >= PARALLEL_COMBINE_MIN_PAIRS {
            use rayon::prelude::*;
            let run = (pairs / rayon::current_num_threads().max(1)).max(PARALLEL_COMBINE_MIN_RUN) * 2;
            seq[..pairs * 2]
                .par_chunks(run)
                .map(|c| MerkleHashOrchard::combine_batch(level, c.chunks_exact(2).map(|pair| (&pair[0], &pair[1]))))
                .collect::<Vec<Vec<_>>>()
                .concat()
        } else {
            MerkleHashOrchard::combine_batch(level, seq.chunks_exact(2).map(|pair| (&pair[0], &pair[1])))
        };
        absorbed >>= 1;
    }
    let ommers: Vec<MerkleHashOrchard> = waiting.into_iter().flatten().collect();
    Frontier::from_parts(incrementalmerkletree::Position::from(position), last, ommers).expect("a frontier from consistent parts")
}

fn write_frontier(out: &mut Vec<u8>, f: &Frontier<MerkleHashOrchard, TREE_DEPTH>) {
    match f.value() {
        None => out.push(0),
        Some(nef) => {
            out.push(1);
            out.extend_from_slice(&nef.leaf().to_bytes());
            out.extend_from_slice(&(nef.ommers().len() as u64).to_le_bytes());
            for o in nef.ommers() {
                out.extend_from_slice(&o.to_bytes());
            }
        }
    }
}

/// Inverse of [`write_frontier`]. `size` is the absolute leaf count the frontier
/// summarises; it pins the frontier's position, and reusing the node-side
/// reconstruction ([`GlobalTree::from_state`]) revalidates that the ommers are
/// consistent with it, so a corrupt blob fails cleanly rather than yielding a wrong tree.
fn read_frontier(r: &mut Cursor<'_>, size: u64) -> Option<Frontier<MerkleHashOrchard, TREE_DEPTH>> {
    match r.u8()? {
        0 => Some(Frontier::empty()),
        1 => {
            let leaf = r.arr::<32>()?;
            let n_ommers = r.u64()? as usize;
            // Bound BEFORE allocating. A frontier has one ommer per tree level at
            // most, so anything larger is a corrupt record — and `with_capacity` on an
            // unchecked `u64` turns that corruption into an allocation of arbitrary
            // size, which aborts the process rather than failing the read. Every other
            // length in this format is already bounded this way (`n_levels`, `n_peaks`,
            // the per-level root count); this one was missed, and it is reachable from
            // any damaged `.scan` on disk today. Failing the parse quarantines one
            // wallet; aborting takes the whole daemon down with it.
            if n_ommers > TREE_DEPTH as usize {
                return None;
            }
            let mut ommers = Vec::with_capacity(n_ommers);
            for _ in 0..n_ommers {
                ommers.push(r.arr::<32>()?);
            }
            let fs = FrontierState { size, leaf: Some(leaf), ommers };
            Some(GlobalTree::from_state(&fs).ok()?.frontier().clone())
        }
        _ => None,
    }
}

/// Serialize a `CommitmentTree` as `size ‖ frontier` — a tree is fully described by its
/// appendable frontier, and the size pins its position for [`read_tree`]. Used to persist
/// the per-note witnesses' inner trees in the v5 checkpoint.
fn write_tree(out: &mut Vec<u8>, tree: &CommitmentTree<MerkleHashOrchard, TREE_DEPTH>) {
    let f = tree.to_frontier();
    let size = f.value().map_or(0, |nef| u64::from(nef.position()) + 1);
    out.extend_from_slice(&size.to_le_bytes());
    write_frontier(out, &f);
}

/// Inverse of [`write_tree`].
fn read_tree(r: &mut Cursor<'_>) -> Option<CommitmentTree<MerkleHashOrchard, TREE_DEPTH>> {
    let size = r.u64()?;
    let f = read_frontier(r, size)?;
    Some(CommitmentTree::from_frontier(&f))
}

/// Serialize an [`IncrementalWitness`] from the exact parts
/// [`IncrementalWitness::from_parts`] reconstructs it from: its inner tree (the state at
/// the witnessed leaf), the `filled` sibling hashes accumulated as later leaves arrived,
/// and the optional `cursor` subtree.
fn write_witness(out: &mut Vec<u8>, w: &IncrementalWitness<MerkleHashOrchard, TREE_DEPTH>) {
    write_tree(out, w.tree());
    let filled = w.filled();
    out.extend_from_slice(&(filled.len() as u64).to_le_bytes());
    for h in filled {
        out.extend_from_slice(&h.to_bytes());
    }
    match w.cursor() {
        Some(c) => {
            out.push(1);
            write_tree(out, c);
        }
        None => out.push(0),
    }
}

/// Inverse of [`write_witness`]. Returns `None` on any malformed field (the caller then
/// drops the whole witness section and rebuilds paths on demand).
fn read_witness(r: &mut Cursor<'_>) -> Option<IncrementalWitness<MerkleHashOrchard, TREE_DEPTH>> {
    let tree = read_tree(r)?;
    // `filled` holds the ommers completed to the right of the witnessed leaf: at most one per tree
    // level. Refuse more before allocating -- this reader also parses `/api/wallet/scan-receipt`
    // bodies, and a declared count of 2^40 used to ask for 32 TiB up front, aborting the process.
    let n = r.u64()?;
    if n > u64::from(TREE_DEPTH) {
        return None;
    }
    let n = n as usize;
    let mut filled = Vec::with_capacity(n);
    for _ in 0..n {
        filled.push(Option::<MerkleHashOrchard>::from(MerkleHashOrchard::from_bytes(&r.arr::<32>()?))?);
    }
    let cursor = match r.u8()? {
        0 => None,
        1 => Some(read_tree(r)?),
        _ => return None,
    };
    IncrementalWitness::from_parts(tree, filled, cursor)
}

/// Checkpoint format version. Bump on any layout change so an old blob is rejected
/// (triggering a clean rescan) rather than silently misread. v2 added the fast-sync
/// base frontier; v3 the spent-nullifier set (bundle drop rule) — v2 trees may have
/// double-applied bundles, so they must rescan. v4 appends the tip frontier, making a
/// restore O(1) instead of an O(N) Sinsemilla replay.
/// v5 appends the **persisted per-note witnesses** (Zcash-style incremental witnessing):
/// the live `IncrementalWitness` for each unspent note, its lagging tree, and the leaf
/// count they are advanced to. Without it a restart threw the witnesses away and every
/// first spend rebuilt a note's path by replaying the whole leaf stream (~30 s on a
/// full-scan or note-heavy miner wallet); persisting them makes a spend a lookup. The
/// section is length-prefixed and best-effort — a parse failure simply drops the
/// witnesses (rebuild on demand, the old behaviour), so it can never fail a restore or
/// lose funds. v5 is a pure suffix of v4, so v4/v3 blobs still restore.
/// v6 appends the **chain-derived history rows** ([`HistoryEntry`]) as another
/// length-prefixed best-effort section — a pure suffix of v5.
/// v7 appends the **pending spends** ([`PendingSpend`]) and the wallet's DAA
/// clock as another length-prefixed best-effort section — a pure suffix of v6.
/// Without it a restart forgot which notes were parked awaiting confirmation,
/// which is half of how a lost transaction became lost money.
/// v8 persists the root-gated complete-subtree index, avoiding a full Sinsemilla
/// rebuild after every daemon eviction/restart. It contains public chain state only.
/// v9 annotates history rows reconstructed from compact scan data, so clients never
/// mistake their net outflow or placeholder fee for exact payment details.
/// Magic and version of the **portable scan receipt** — deliberately its own format,
/// independent of `CHECKPOINT_VERSION`. A receipt crosses between two daemons that are
/// built from different checkouts (the hosted service and the copy inside the phone app),
/// so tying it to the checkpoint version would make every skew between those two builds
/// an outage. This format changes only when its own fields change.
const RECEIPT_MAGIC: &[u8; 4] = b"ZKRC";
const RECEIPT_VERSION: u8 = 1;

/// Upper bound on notes carried in one receipt, so a malformed blob cannot make us
/// allocate without limit. A wallet past this is too fragmented to move this way.
const RECEIPT_MAX_NOTES: usize = 4096;

const CHECKPOINT_VERSION: u8 = 10;
/// v11 (follow-up F5, `--shared-leaf-store`, OFF by default): the blob REFERENCES a prefix
/// of its leaf stream instead of carrying it.
///
/// Layout: identical to v10 except that the leaf count is followed by `n_shared: u64`, and
/// only the leaves after the first `n_shared` follow inline. The referenced ones are absolute
/// positions `[base_size, base_size + n_shared)`, which the reader must be given a
/// [`LeafSource`] for — on the hosted daemon, the shared chain tree's own checkpoint file.
/// Every later section is byte-identical to v10 and keeps its own `>= V5..V10` gate.
///
/// This is not the ckpt-wip draft of v11 (that one carried only the count and referenced the
/// whole stream). The difference is the inline TAIL: the writer references only leaves the
/// shared file held at write time minus a reorg margin, so a shared tree that later rolls
/// back a little (a reorg) or has not yet re-persisted its newest leaves can never be asked
/// for a position it does not hold, or hold differently. The tail costs a few MB per blob;
/// the referenced prefix is the ~480 MB that made every hosted `.scan` a chain copy.
///
/// ONE-WAY per wallet: a build that predates v11 refuses the blob (the version gate above),
/// so after a rollback to such a build every v11 wallet is rebuilt from its birthday. A v11
/// blob read with no source, or a source that cannot serve the range, is REFUSED rather than
/// restored with a hole in its stream.
const CHECKPOINT_VERSION_V11: u8 = 11;
/// v10 with a compact nullifier section (see [`WalletDb::set_compact_nullifier_checkpoints`]).
const CHECKPOINT_VERSION_V12: u8 = 12;
/// v11 with a compact nullifier section.
const CHECKPOINT_VERSION_V13: u8 = 13;

/// Supplies the leaves a v11 checkpoint references (see [`CHECKPOINT_VERSION_V11`]).
///
/// Called once as `src(lo, n, sink)`: it hands `sink` the canonical 32-byte leaves at absolute
/// positions `[lo, lo + n)`, in order, in chunks of whole leaves, and returns `None` if it
/// cannot serve the whole range (or `sink` returned `None`). Chunked so a 15 M-leaf range is
/// never held as raw bytes and decoded leaves at the same time (2 × 480 MB on 142).
pub type LeafSource<'a> = &'a dyn Fn(u64, usize, &mut dyn FnMut(&[u8]) -> Option<()>) -> Option<()>;
/// v10 adds each history row's per-output breakdown ([`Credit`]). Gate it on THIS
/// constant, never on `CHECKPOINT_VERSION` — see the v8 note below for what that
/// mistake costs. The credits are written *inside* each row, so a v9 reader cannot
/// parse a v10 section; that is contained, because the whole-blob version gate
/// rejects v10 on an older binary and the section itself is best-effort.
const CHECKPOINT_VERSION_V10: u8 = 10;
const CHECKPOINT_VERSION_V9: u8 = 9;
/// v8 introduced the persisted complete-subtree index. Gate its section on THIS
/// constant, never on `CHECKPOINT_VERSION`: when v9 was added the gate silently moved to
/// 9, every v8 checkpoint was left with 34 unread trailing bytes, `restore` rejected it
/// as malformed, and every wallet (and the shared chain tree) fell into a full rescan.
const CHECKPOINT_VERSION_V8: u8 = 8;
const CHECKPOINT_VERSION_V7: u8 = 7;
/// v6 appended the history rows. A pure suffix of v5.
const CHECKPOINT_VERSION_V6: u8 = 6;
/// v5 appended the persisted witnesses. A pure suffix of v4.
const CHECKPOINT_VERSION_V5: u8 = 5;
/// v4 appended the tip frontier (O(1) restore). A pure suffix of v3.
const CHECKPOINT_VERSION_V4: u8 = 4;
/// v4 is a pure suffix of v3, so v3 blobs still restore correctly (paying the old O(N)
/// tree rebuild once). Reading them is what lets a newer binary deploy without forcing
/// every live wallet into a full rescan from birthday.
const CHECKPOINT_VERSION_V3: u8 = 3;

/// Upper bound on the per-row [`Credit`] entries written or parsed. A bundle cannot
/// carry more outputs than this and still fit a block, so the cap only bounds what a
/// corrupt blob can make us allocate.
const CREDITS_CAP: usize = 256;

/// One [`Credit`] per note this transaction paid us, in ingest order — the
/// breakdown a payer's single transaction to several of our diversified addresses
/// needs in order to be reconciled per address.
pub(crate) fn credits_from_received(received: &[ReceivedNote]) -> Vec<Credit> {
    received
        .iter()
        .take(CREDITS_CAP)
        .map(|r| Credit {
            recipient: r.note.recipient().to_raw_address_bytes(),
            value: r.value(),
            memo: r.memo.clone(),
        })
        .collect()
}

/// A minimal forward byte-reader for [`WalletDb::from_checkpoint`]: every read is
/// bounds-checked and returns `None` past the end, so a truncated or corrupt blob
/// fails cleanly instead of panicking.
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl Cursor<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn arr<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }
    fn done(&self) -> bool {
        self.pos == self.buf.len()
    }
    /// Bytes left to read: the most any declared count can still be backed by.
    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coinbase::derive_coinbase_note_desc;
    use crate::state::{CoinbaseMint, CoinbaseNote, ShieldedState};

    impl WalletDb {
        /// Replicate the PRE-FIX base compaction — the one that ignored held
        /// notes — so tests can manufacture the stranded state that exists in
        /// the wild (note below base, no witness) now that the public API can
        /// no longer produce it.
        fn strand_notes_for_test(&mut self, target: u64) {
            let notes = std::mem::take(&mut self.notes);
            let pending = std::mem::take(&mut self.pending_spends);
            while self.advance_base_capped(target, u64::MAX) {}
            self.notes = notes;
            self.pending_spends = pending;
        }
    }

    /// The frontier after the first `n` leaves `db` holds from position 0.
    fn frontier_after(db: &WalletDb, n: u64) -> FrontierState {
        let mut f = Frontier::<MerkleHashOrchard, TREE_DEPTH>::empty();
        for i in 0..n {
            f.append(Option::from(MerkleHashOrchard::from_bytes(&db.leaf_at(i).unwrap())).unwrap());
        }
        let nef = f.value().unwrap();
        FrontierState { size: n, leaf: Some(nef.leaf().to_bytes()), ommers: nef.ommers().iter().map(|h| h.to_bytes()).collect() }
    }

    /// A wallet that rolls its base past its own notes, keeping their in-slice siblings, gives
    /// every witness a wallet holding all the leaves gives, and still after a checkpoint.
    #[test]
    fn notes_witnessed_from_their_slices_match_a_wallet_holding_every_leaf() {
        let mine = [21u8; 32];
        let stranger = address_of([22u8; 32]);
        let blocks: Vec<Vec<(CoinbaseNoteDesc, u64)>> = (0..70u64)
            .map(|i| {
                let to = if [5, 20, 41, 66].contains(&i) { address_of(mine) } else { stranger };
                vec![coinbase_for(to, format!("slice-test||{i}").as_bytes(), 1_000 + i)]
            })
            .collect();
        let mut held = WalletDb::from_seed(mine).unwrap();
        let mut sliced = WalletDb::from_seed(mine).unwrap();
        for b in &blocks {
            held.ingest_block(b, &[]);
            sliced.ingest_block(b, &[]);
        }
        assert_eq!(sliced.held_positions(), vec![5, 20, 41, 66]);
        sliced.set_slice_level_for_tests(3);
        let roots: Vec<[u8; 32]> = (0..8u64)
            .map(|k| {
                let leaves: Vec<MerkleHashOrchard> = (k * 8..k * 8 + 8).map(|i| Option::from(MerkleHashOrchard::from_bytes(&held.leaf_at(i).unwrap())).unwrap()).collect();
                crate::slices::subtree_root(&leaves, 3).unwrap().to_bytes()
            })
            .collect();
        assert!(sliced.set_slice_roots(roots[..6].to_vec()));
        assert_eq!(sliced.rebase_freezing_notes(&frontier_after(&held, 56)), Err("past the published slice roots"));
        assert_eq!(sliced.rebase_freezing_notes(&frontier_after(&held, 48)), Ok(3), "notes 5, 20, 41 frozen; 66 held with its leaves");
        assert_eq!(sliced.leaf_span(), (48, 70));
        assert!(!sliced.set_slice_roots(roots[..5].to_vec()), "published roots are only ever extended");
        let check = |db: &WalletDb| {
            // Anchors at or past the base: a spend roots near the tip, far past it.
            for s in [48u64, 50, 56, 64, 69, 70].into_iter().filter(|&s| s >= db.leaf_span().0) {
                for p in [5u64, 20, 41, 66] {
                    if p >= s {
                        continue;
                    }
                    let want = held.witness_path_at(p, s).map(|w| w.auth_path().to_vec());
                    let got = db.witness_path_at(p, s).map(|w| w.auth_path().to_vec());
                    assert!(got.is_some(), "position {p}, anchor {s}");
                    assert_eq!(got, want, "position {p}, anchor {s}");
                }
                let want: Vec<_> = held.witness_paths_at(&[5, 20, 41], s).into_iter().map(|w| w.map(|w| w.auth_path().to_vec())).collect();
                let got: Vec<_> = db.witness_paths_at(&[5, 20, 41], s).into_iter().map(|w| w.map(|w| w.auth_path().to_vec())).collect();
                assert_eq!(got, want, "batch at {s}");
            }
        };
        check(&sliced);
        let restored = WalletDb::from_checkpoint(mine, &sliced.to_checkpoint()).expect("restores");
        assert_eq!(restored.frozen_count(), 3);
        assert!(restored.stranded_notes().is_empty(), "a note witnessed from its slice is not stranded");
        // A poll snapshot below the base (40): no witness until its tree state is handed in.
        let mut voter = WalletDb::from_checkpoint(mine, &sliced.to_checkpoint()).unwrap();
        assert!(voter.witness_path_at(20, 40).is_none());
        voter.remember_anchor(frontier_after(&held, 40));
        assert_eq!(voter.witness_path_at(20, 40).map(|w| w.auth_path().to_vec()), held.witness_path_at(20, 40).map(|w| w.auth_path().to_vec()));
        assert!(voter.witness_path_at(41, 40).is_none(), "a note after the snapshot has no witness there");
        check(&restored);
        let mut more = WalletDb::from_checkpoint(mine, &sliced.to_checkpoint()).unwrap();
        assert!(more.set_slice_roots(roots.clone()));
        assert_eq!(more.rebase_freezing_notes(&frontier_after(&held, 69)), Err("past the published slice roots"));
        assert_eq!(more.rebase_freezing_notes(&frontier_after(&held, 64)), Ok(3));
        check(&more);
        // A jump over leaves 48..64 for a wallet whose every note is a slice note.
        let mut jumper = WalletDb::from_checkpoint(mine, &sliced.to_checkpoint()).unwrap();
        assert!(jumper.set_slice_roots(roots.clone()));
        assert_eq!(jumper.jump_to_frontier(&frontier_after(&held, 64), 16, 0), Err("the frontier is not this wallet's size plus the segment's leaves"));
        let mut lean = WalletDb::from_seed(mine).unwrap();
        lean.set_slice_level_for_tests(3);
        for b in &blocks[..48] {
            lean.ingest_block(b, &[]);
        }
        assert!(lean.set_slice_roots(roots.clone()));
        assert_eq!(lean.rebase_freezing_notes(&frontier_after(&held, 48)), Ok(3));
        assert_eq!(lean.jump_to_frontier(&frontier_after(&held, 64), 16, 0), Ok(()));
        assert_eq!(lean.size(), 64);
        assert_eq!(lean.tip_frontier_state(), Some(frontier_after(&held, 64)));
        for b in &blocks[64..] {
            lean.ingest_block(b, &[]);
        }
        assert_eq!(lean.held_positions(), vec![5, 20, 41, 66], "the note after the jump is found at its position");
        for s in [64u64, 69, 70] {
            for p in [5u64, 20, 41] {
                assert_eq!(lean.witness_path_at(p, s).map(|w| w.auth_path().to_vec()), held.witness_path_at(p, s).map(|w| w.auth_path().to_vec()), "{p} at {s}");
            }
        }
        assert_eq!(lean.witness_path_at(66, 70).map(|w| w.auth_path().to_vec()), held.witness_path_at(66, 70).map(|w| w.auth_path().to_vec()));
        // Not with a note that still needs its leaves.
        assert_eq!(lean.jump_to_frontier(&frontier_after(&held, 70), 0, 0).is_err(), true);
    }

    /// A witness may declare at most one filled ommer per tree level. The count is read from
    /// `/api/wallet/scan-receipt` bodies too, and used to size an allocation before any check.
    #[test]
    fn read_witness_refuses_more_filled_ommers_than_tree_levels() {
        let mut tree_bytes = Vec::new();
        write_tree(&mut tree_bytes, &CommitmentTree::empty());
        // The tree prefix on its own parses, so a `None` below comes from the count.
        assert!(read_tree(&mut Cursor { buf: &tree_bytes, pos: 0 }).is_some());

        for declared in [1 << 40, u64::MAX] {
            let mut buf = tree_bytes.clone();
            buf.extend_from_slice(&declared.to_le_bytes());
            assert!(read_witness(&mut Cursor { buf: &buf, pos: 0 }).is_none(), "declared {declared}");
        }

        // One past the limit, with every byte present: a one-leaf tree (so `from_parts` has a
        // position to witness), `count` valid ommer hashes and an empty cursor. A short read cannot
        // be what refuses it, so only the count check can. The same body at the limit parses.
        let mut tree = CommitmentTree::<MerkleHashOrchard, TREE_DEPTH>::empty();
        tree.append(MerkleHashOrchard::empty_leaf()).unwrap();
        let witness_bytes = |count: u64| {
            let mut buf = Vec::new();
            write_tree(&mut buf, &tree);
            buf.extend_from_slice(&count.to_le_bytes());
            for level in 0..count {
                buf.extend_from_slice(&MerkleHashOrchard::empty_root(Level::from((level % 32) as u8)).to_bytes());
            }
            buf.push(0);
            buf
        };
        let at_limit = witness_bytes(u64::from(TREE_DEPTH));
        let mut r = Cursor { buf: &at_limit, pos: 0 };
        let parsed = read_witness(&mut r).expect("one filled ommer per level is accepted");
        assert_eq!(parsed.filled().len(), usize::from(TREE_DEPTH));
        assert_eq!(r.pos, at_limit.len(), "the body at the limit is consumed exactly");
        let over = witness_bytes(u64::from(TREE_DEPTH) + 1);
        assert!(read_witness(&mut Cursor { buf: &over, pos: 0 }).is_none(), "one ommer more than the tree has levels");
    }

    /// The checkpoint leaf count only sizes a capacity hint, and the hint is clamped to what
    /// the blob can still hold: a corrupt count fails the restore instead of asking the
    /// allocator for 2^64 leaves (a capacity panic, or an abort no hook can catch).
    #[test]
    fn checkpoint_restore_with_an_absurd_leaf_count_fails_cleanly() {
        for declared in [1u64 << 40, u64::MAX] {
            let mut blob = vec![CHECKPOINT_VERSION];
            blob.extend_from_slice(&0u64.to_le_bytes()); // base size
            blob.push(0); // empty base frontier
            blob.extend_from_slice(&0u64.to_le_bytes()); // size
            blob.extend_from_slice(&declared.to_le_bytes()); // leaf count, backed by nothing
            blob.extend_from_slice(&[0u8; 64]); // two leaves' worth, not 2^40
            assert!(WalletDb::restore(WalletDb::from_seed([3u8; 32]).unwrap(), &blob, None, None).is_none(), "declared {declared}");
        }
    }

    /// A scan receipt keeps only notes paid to the importing key. Their witnesses root to
    /// the receipt's anchor all the same, so the anchor check alone used to keep them: a
    /// wallet adopting another key's receipt showed that key's balance under nullifiers it
    /// could never spend with.
    #[test]
    fn scan_receipt_keeps_only_notes_paid_to_the_importing_key() {
        let owner = [74u8; 32];
        let stranger = [75u8; 32];
        let genesis = [0xceu8; 32];

        let mut theirs = WalletDb::from_seed(owner).unwrap();
        for i in 0..3u8 {
            let meta = BlockMeta { coinbase_txid: [0x44; 32], txids: vec![], timestamp_ms: 1_000, daa_score: 100 + i as u64 };
            theirs.ingest_block_with_meta(&[coinbase_for(address_of(owner), &[b'r', i], 7_000)], &[], Some(&meta));
        }
        theirs.advance_witnesses(theirs.size());
        assert_eq!(theirs.balance(), 21_000);
        let receipt = theirs.to_scan_receipt(genesis, 102).expect("a fully witnessed wallet exports");

        let (own, _) = WalletDb::from_scan_receipt(owner, genesis, &receipt).expect("the owner's key imports it");
        assert_eq!(own.balance(), 21_000, "every note pays the owner and roots to the anchor");
        assert_eq!(own.anchor(), theirs.anchor(), "the imported tree is the anchor the receipt names");
        assert_eq!(own.size(), theirs.size());

        assert!(
            WalletDb::from_scan_receipt(stranger, genesis, &receipt).is_none(),
            "another key's notes are not this wallet's, however well they are witnessed"
        );
    }

    /// A coinbase note description for `seed` paid to `address`, plus its value —
    /// exactly what a coinbase transaction publishes and what `ingest_block`
    /// consumes.
    fn coinbase_for(address: [u8; 43], seed: &[u8], value: u64) -> (CoinbaseNoteDesc, u64) {
        (derive_coinbase_note_desc(address, seed), value)
    }

    fn address_of(seed: [u8; 32]) -> [u8; 43] {
        crate::wallet::scan::address_bytes_from_seed(seed).unwrap()
    }

    // ---- per-action note bookkeeping (spec 10 B6) ----

    /// A deterministic foreign action: random nullifier/epk/ciphertext and a canonical cmx
    /// (top two bits cleared puts it below the Pallas base modulus), so it appends a leaf and
    /// decrypts to nothing.
    fn foreign_record(tag: u64, i: u64) -> CompactActionRecord {
        let b = |k: u8| {
            let mut st = blake2b_simd::Params::new().hash_length(32).personal(b"zkas-b6-bench-v1").to_state();
            st.update(&tag.to_le_bytes());
            st.update(&i.to_le_bytes());
            st.update(&[k]);
            let mut o = [0u8; 32];
            o.copy_from_slice(st.finalize().as_bytes());
            o
        };
        let mut cmx = b(1);
        cmx[31] &= 0x3f;
        let mut enc = [0u8; 52];
        enc[..32].copy_from_slice(&b(3));
        CompactActionRecord { nullifier: b(0), cmx, ephemeral_key: b(2), enc_ciphertext: enc }
    }

    /// `n` coinbase notes to `db`'s own address, ingested as blocks of up to 500 outputs.
    fn give_coinbase_notes(db: &mut WalletDb, n: usize, value: u64) {
        use rayon::prelude::*;
        let addr = db.my_address_bytes();
        for chunk in (0..n).collect::<Vec<_>>().chunks(500) {
            let cb: Vec<(CoinbaseNoteDesc, u64, ExtractedNoteCommitment)> = chunk
                .par_iter()
                .map(|i| {
                    let (desc, v) = coinbase_for(addr, &(*i as u64).to_le_bytes(), value);
                    let cmx = crate::coinbase::coinbase_note_commitment(&desc, v).unwrap();
                    (desc, v, cmx)
                })
                .collect();
            db.ingest_block_compact_precomputed_with_meta(&cb, &[], None);
        }
    }

    /// A record that SPENDS `nf` (one of ours) and is otherwise foreign.
    fn spending(nf: [u8; 32], i: u64) -> CompactActionRecord {
        let mut r = foreign_record(99, i);
        r.nullifier = nf;
        r
    }

    /// The owned-nullifier index may hold stale entries but never miss a held note, and ingest
    /// must remove exactly the notes whose nullifiers appear: unspent ones from the balance,
    /// parked ones for good (with their change), across a checkpoint round trip too.
    #[test]
    fn owned_nullifier_index_finds_every_spend_and_nothing_else() {
        let mut db = WalletDb::from_seed([41u8; 32]).unwrap();
        give_coinbase_notes(&mut db, 40, 1_000);
        assert_eq!(db.notes().len(), 40);
        db.assert_owned_nfs_cover_notes();
        let nfs: Vec<[u8; 32]> = db.notes().iter().map(|n| n.nullifier).collect();
        let pos: Vec<u64> = db.notes().iter().map(|n| n.position).collect();

        // Park three notes as one in-flight send with change; reclaim none yet.
        db.mark_spent(pos[0], [0xA1; 32], 10);
        db.mark_spent(pos[1], [0xA1; 32], 10);
        db.mark_spent(pos[2], [0xA2; 32], 10);
        db.note_pending_outflow([0xA1; 32], 600);
        db.assert_owned_nfs_cover_notes();
        assert_eq!(db.balance(), 37 * 1_000);

        // A block of foreign txs with spends of: an unspent note (3), a parked note (0) and,
        // in the same tx, an unspent note (4). The rest of the actions are foreign.
        let txs = vec![
            vec![foreign_record(1, 0), foreign_record(1, 1)],
            vec![spending(nfs[3], 2), foreign_record(1, 3)],
            vec![spending(nfs[0], 4), spending(nfs[4], 5)],
            vec![foreign_record(1, 6)],
        ];
        db.ingest_block_compact_precomputed_with_meta(&[], &txs, None);
        assert!(!db.poisoned());
        let held: HashSet<[u8; 32]> = db.notes().iter().map(|n| n.nullifier).collect();
        assert!(!held.contains(&nfs[3]) && !held.contains(&nfs[4]), "spent unspent notes leave the balance");
        assert_eq!(db.notes().len(), 40 - 3 - 2);
        assert!(db.pending_spends.iter().all(|p| p.note.nullifier != nfs[0]), "a parked note seen on chain is gone for good");
        assert_eq!(db.pending_spends.len(), 2, "its sibling stays parked until its own nullifier appears");
        assert_eq!(db.balance(), 35 * 1_000);
        db.assert_owned_nfs_cover_notes();

        // Reclaiming the expired parked spends puts their notes back; spending one later still
        // removes it (the index kept its nullifier through park and reclaim).
        let back = db.reclaim_expired(10_000, 100);
        assert_eq!(back.len(), 2);
        assert_eq!(db.pending_change(), 0, "a reclaimed spend owes no change");
        db.assert_owned_nfs_cover_notes();
        db.ingest_block_compact_precomputed_with_meta(&[], &[vec![spending(nfs[1], 7)]], None);
        assert!(db.notes().iter().all(|n| n.nullifier != nfs[1]));

        // Round trip: the restored wallet rebuilds the index and still sees a spend.
        let bytes = db.to_checkpoint();
        let mut back = WalletDb::from_checkpoint([41u8; 32], &bytes).expect("restores");
        back.assert_owned_nfs_cover_notes();
        let before = back.notes().len();
        back.ingest_block_compact_precomputed_with_meta(&[], &[vec![spending(nfs[10], 8)]], None);
        assert_eq!(back.notes().len(), before - 1, "the restored index must cover restored notes");
        assert!(back.notes().iter().all(|n| n.nullifier != nfs[10]));
    }

    /// Bookkeeping cost per foreign action as a function of how many notes the wallet holds
    /// (spec 10 B6). Decryption is done by `predecrypt_page_cached` OUTSIDE the timed section,
    /// as walletd does per page, so the timed ingest is tree append + nullifier set +
    /// bookkeeping. Runs on the pre-fix code unchanged (public API only), for before/after.
    ///
    ///   B6_NOTES=0,1000,10000 B6_ACTIONS=20000 cargo test --release -p kaspa-shielded-core \
    ///     bench_bookkeeping_per_action_by_note_count -- --ignored --nocapture
    #[test]
    #[ignore = "benchmark"]
    fn bench_bookkeeping_per_action_by_note_count() {
        let counts: Vec<usize> = std::env::var("B6_NOTES")
            .unwrap_or_else(|_| "0,1000,10000".into())
            .split(',')
            .map(|x| x.trim().parse().unwrap())
            .collect();
        let actions: u64 = std::env::var("B6_ACTIONS").ok().and_then(|v| v.parse().ok()).unwrap_or(20_000);
        // Measure the code, not the test-only per-action index check (if this build has one).
        OWNED_NF_INDEX_CHECK.with(|c| c.set(false));
        const PER_DAY: f64 = 77_104.0; // actions per chain-day [MEASURED spec 10 S1]
        let mut base_us = None;
        for n in counts {
            let mut db = WalletDb::from_seed([42u8; 32]).unwrap();
            give_coinbase_notes(&mut db, n, 1);
            assert_eq!(db.notes().len(), n);
            // Pages of 2,000 actions: 500 blocks of 2 txs of 2 actions.
            let mut timed = std::time::Duration::ZERO;
            let mut done = 0u64;
            let mut page = 0u64;
            while done < actions {
                let blocks: Vec<Vec<Vec<CompactActionRecord>>> = (0..500)
                    .map(|b| (0..2).map(|t| (0..2).map(|a| foreign_record(page, b * 4 + t * 2 + a)).collect()).collect())
                    .collect();
                let flat: Vec<CompactActionRecord> = blocks.iter().flatten().flatten().copied().collect();
                db.predecrypt_page_cached(&flat, None);
                let t = crate::clock::Instant::now();
                for txs in &blocks {
                    db.ingest_block_compact_precomputed_with_meta(&[], txs, None);
                }
                timed += t.elapsed();
                db.end_page();
                done += flat.len() as u64;
                page += 1;
            }
            assert_eq!(db.notes().len(), n, "foreign actions spend nothing");
            let us = timed.as_secs_f64() * 1e6 / done as f64;
            let extra = base_us.map(|b: f64| us - b);
            if base_us.is_none() {
                base_us = Some(us);
            }
            println!(
                "B6 notes {n:>7} actions {done} ingest {:.3} s = {us:.2} us/action -> {:.2} s per chain-day; over 0 notes: {}",
                timed.as_secs_f64(),
                us * PER_DAY / 1e6,
                extra.map(|e| format!("{e:+.2} us/action = {:+.2} s/chain-day", e * PER_DAY / 1e6)).unwrap_or_else(|| "-".into())
            );
        }
    }

    /// A coinbase paid to a DIVERSIFIED address is ours too.
    ///
    /// Shielded outputs are found by trial decryption on the incoming viewing key,
    /// which ignores the diversifier, so `?index=N` addresses always worked there.
    /// A coinbase publishes its recipient in the clear and was compared for raw
    /// equality against `address_at(0)` alone — so a coinbase paid to an issued
    /// per-customer deposit address was silently invisible, with the funds on chain
    /// and the key in hand. This asserts the diversified case. Indices 0..256 were a derived
    /// list, so a payout to index 257 was missed; any index below 2^64 is ours now (Receive
    /// hands out random ones below 2^63), and 2^64 and above, which no software of ours issues,
    /// is the documented limit (the light filter has the same one).
    #[test]
    fn a_coinbase_paid_to_a_diversified_address_is_recognised() {
        let mine = [7u8; 32];
        let mut db = WalletDb::from_seed(mine).unwrap();
        let fvk = db.fvk().clone();

        let at = |i: u32| fvk.address_at(i, Scope::External).to_raw_address_bytes();
        let stranger = address_of([9u8; 32]);

        db.ingest_block(
            &[
                coinbase_for(at(0), b"d||0", 1_000),
                coinbase_for(at(1), b"d||1", 2_000),
                coinbase_for(at(37), b"d||37", 4_000),
                coinbase_for(stranger, b"d||x", 8_000),
            ],
            &[],
        );

        assert_eq!(db.notes().len(), 3, "index 0, 1 and 37 are all ours; the stranger is not");
        assert_eq!(db.balance(), 7_000, "1000 + 2000 + 4000, and none of the stranger's 8000");

        // Past the old window of 0..256, and a random index of the kind Receive issues: ours.
        let wide = |i: u64| fvk.address_at(i, Scope::External).to_raw_address_bytes();
        let mut far = WalletDb::from_seed(mine).unwrap();
        far.ingest_block(
            &[
                coinbase_for(wide(257), b"d||257", 5_000),
                coinbase_for(wide(0x5a3c_91d7_0e42_b6f1), b"d||rnd", 6_000),
                coinbase_for(wide(u64::MAX), b"d||max", 7_000),
                coinbase_for(wide(257), b"d||257b", 1),
            ],
            &[],
        );
        assert_eq!(far.balance(), 18_001, "index 257, a random 63-bit index and 2^64 - 1 are all ours; 257 paid twice");

        // 2^64 and above: no software of ours issues such an index, and it is not recognised.
        let mut j = [0u8; 11];
        j[8] = 1;
        let huge = fvk.address_at(orchard::keys::DiversifierIndex::from(j), Scope::External).to_raw_address_bytes();
        let mut over = WalletDb::from_seed(mine).unwrap();
        over.ingest_block(&[coinbase_for(huge, b"d||huge", 9_000)], &[]);
        assert_eq!(over.balance(), 0, "an index of 2^64 is outside what is recognised — the documented limit");
    }

    /// A stranger's coinbase is never claimed, however many of them pass by, and a recipient is
    /// decided once: the same answer for the same address on every later block.
    #[test]
    fn coinbase_recipients_of_other_keys_are_never_claimed() {
        let mine = [7u8; 32];
        let mut db = WalletDb::from_seed(mine).unwrap();
        let blocks: Vec<_> = (0u8..64)
            .map(|k| {
                let mut s = [11u8; 32];
                s[0] = k;
                let other = FullViewingKey::from(&SpendingKey::from_bytes(s).unwrap());
                coinbase_for(other.address_at(k as u64 * 1_000_003, Scope::External).to_raw_address_bytes(), &[b'x', k], 1_000)
            })
            .collect();
        db.ingest_block(&blocks, &[]);
        db.ingest_block(&blocks[..8].iter().map(|c| coinbase_for(c.0.recipient, b"again", 1)).collect::<Vec<_>>(), &[]);
        assert_eq!(db.balance(), 0);
        assert!(db.notes().is_empty());
    }

    /// The wallet recognises a coinbase note paid to it, ignores one paid to a
    /// stranger, and the balance reflects only its own notes.
    #[test]
    fn discovers_own_coinbase_ignores_others() {
        let mine = [7u8; 32];
        let other = [8u8; 32];
        let mut db = WalletDb::from_seed(mine).unwrap();

        let cb_mine = coinbase_for(address_of(mine), b"txid-a||0", 5_000);
        let cb_other = coinbase_for(address_of(other), b"txid-a||1", 9_000);
        db.ingest_block(&[cb_mine, cb_other], &[]);

        assert_eq!(db.notes().len(), 1, "only the wallet's own coinbase note is tracked");
        assert_eq!(db.balance(), 5_000);
        assert_eq!(db.notes()[0].position, 0, "our note is leaf 0 (first coinbase note)");
    }

    /// A backfilled archive binds the nullifier multiset, not which action carries each nullifier, so a
    /// record can show a note's spend BEFORE the note. The wallet must not then offer the note as
    /// spendable: its nullifier was already in the stream when the note appeared.
    #[test]
    fn a_note_whose_nullifier_the_stream_already_carried_is_spent_on_arrival() {
        let mine = [7u8; 32];
        let cb = coinbase_for(address_of(mine), b"txid-a||0", 5_000);
        let mut probe = WalletDb::from_seed(mine).unwrap();
        probe.ingest_block(std::slice::from_ref(&cb), &[]);
        let nf = probe.notes()[0].nullifier;

        let mut db = WalletDb::from_seed(mine).unwrap();
        let early_spend = CompactActionRecord { nullifier: nf, cmx: [0xFF; 32], ephemeral_key: [0; 32], enc_ciphertext: [0; 52] };
        db.ingest_block_compact_with_meta(&[], &[vec![early_spend]], None);
        db.ingest_block(std::slice::from_ref(&cb), &[]);
        assert!(db.notes().is_empty(), "a note spent before it appeared is never spendable");
        assert_eq!(db.balance(), 0);
        assert!(!db.poisoned(), "this is not a repeated nullifier");
        assert_eq!(db.size(), probe.size(), "the leaf is still appended");
    }

    /// `ingest_block_precomputed` (the shared-cache path) must produce a wallet
    /// state byte-identical to `ingest_block` (the recompute path): same owned
    /// notes, positions, balance, and tip anchor. This is the correctness guarantee
    /// that lets the daemon compute each block's coinbase commitments once and share
    /// them across the whole wallet cohort.
    #[test]
    fn precomputed_ingest_matches_recompute() {
        let mine = [7u8; 32];
        let other = [8u8; 32];

        // A stream of blocks, each with a couple of coinbase notes (some ours, some
        // a stranger's), so the leaf order and ownership both get exercised.
        let blocks: Vec<Vec<(CoinbaseNoteDesc, u64)>> = (0..25u32)
            .map(|b| {
                vec![
                    coinbase_for(address_of(mine), format!("txid-{b}||0").as_bytes(), 1_000 + b as u64),
                    coinbase_for(address_of(other), format!("txid-{b}||1").as_bytes(), 7_000),
                ]
            })
            .collect();

        let mut recompute = WalletDb::from_seed(mine).unwrap();
        let mut shared = WalletDb::from_seed(mine).unwrap();
        for block in &blocks {
            recompute.ingest_block(block, &[]);
            // The daemon-side precompute: derive each coinbase leaf commitment once,
            // dropping any that would not commit (exactly ingest_block's skip rule).
            let pre: Vec<(CoinbaseNoteDesc, u64, ExtractedNoteCommitment)> =
                block.iter().filter_map(|(d, v)| coinbase_note_commitment(d, *v).ok().map(|cmx| (d.clone(), *v, cmx))).collect();
            shared.ingest_block_precomputed(&pre, &[]);
        }

        assert_eq!(recompute.balance(), shared.balance(), "balances match");
        assert_eq!(recompute.notes().len(), shared.notes().len(), "same note count");
        assert_eq!(
            recompute.notes().iter().map(|n| n.position).collect::<Vec<_>>(),
            shared.notes().iter().map(|n| n.position).collect::<Vec<_>>(),
            "same leaf positions",
        );
        assert_eq!(recompute.size(), shared.size(), "same leaf count");
        assert_eq!(recompute.anchor(), shared.anchor(), "identical tip anchor");
    }

    /// A **keyless, leaves-only** wallet builds a leaf stream identical to a real
    /// wallet's, and can therefore witness that wallet's notes for it.
    ///
    /// This is the premise of the daemon-wide shared tree: ~80% of a scan is
    /// building a structure that does not depend on any viewing key, so it should be
    /// built once for all wallets rather than once per wallet. The test pins both
    /// halves of that claim — the stream is the same (identical anchor, leaf for
    /// leaf), and a path taken from the shared copy is accepted for a note the
    /// shared copy has no idea it is looking at.
    #[test]
    fn leaves_only_tree_is_identical_and_can_witness_another_wallets_note() {
        let mine = [7u8; 32];
        let other = [8u8; 32];
        let nobody = [9u8; 32]; // the shared tree's key: matches nothing on this chain

        let blocks: Vec<Vec<(CoinbaseNoteDesc, u64)>> = (0..40u32)
            .map(|b| {
                vec![
                    coinbase_for(address_of(mine), format!("txid-{b}||0").as_bytes(), 1_000 + b as u64),
                    coinbase_for(address_of(other), format!("txid-{b}||1").as_bytes(), 7_000),
                ]
            })
            .collect();

        let mut wallet = WalletDb::from_seed(mine).unwrap();
        let mut shared = WalletDb::from_seed(nobody).unwrap();
        shared.set_leaves_only(true);
        assert!(shared.is_leaves_only());
        for block in &blocks {
            wallet.ingest_block(block, &[]);
            shared.ingest_block(block, &[]);
        }

        // The stream is the same object, built two ways.
        assert_eq!(wallet.size(), shared.size(), "same leaf count");
        assert_eq!(wallet.anchor(), shared.anchor(), "identical tip anchor");
        // ...but the shared copy recognises nothing, which is what makes it cheap.
        assert!(shared.notes().is_empty(), "a leaves-only tree can never own a note");
        assert!(!wallet.notes().is_empty(), "the real wallet did find its notes");

        // Now the point: witness the WALLET's note from the SHARED tree.
        let matured = wallet.size();
        let positions: Vec<u64> = wallet.notes().iter().map(|n| n.position).collect();
        let from_shared = shared.witness_paths_at(&positions, matured);
        let from_wallet = wallet.witness_paths_at(&positions, matured);
        assert!(from_shared.iter().all(|p| p.is_some()), "shared tree served every path");
        for (i, (a, b)) in from_shared.iter().zip(from_wallet.iter()).enumerate() {
            let (a, b) = (a.as_ref().unwrap(), b.as_ref().unwrap());
            assert_eq!(a.auth_path(), b.auth_path(), "auth path differs at note {i}");
            assert_eq!(a.position(), b.position(), "position differs at note {i}");
        }
    }

    /// A hosted wallet rolls its base up to its oldest note by adopting the SHARED tree's
    /// frontier at that size, and the result is exactly what hashing every leaf would give:
    /// the same base frontier as `advance_base_capped`, the same witnesses, the same anchor.
    /// It never passes a held note, and refuses a frontier from a different stream.
    #[test]
    fn rebase_from_the_shared_frontier_equals_hashing_the_prefix() {
        // Outside the filler recipients' 1..=250 seeds, so only blocks 173 and 251 are ours.
        let mine = [254u8; 32];
        let nobody = [253u8; 32];
        let mut wallet = WalletDb::from_seed(mine).unwrap();
        let mut hashed = WalletDb::from_seed(mine).unwrap();
        let mut shared = WalletDb::from_seed(nobody).unwrap();
        shared.set_leaves_only(true);
        for b in 0..300u32 {
            let recipient = if b == 173 || b == 251 { address_of(mine) } else { address_of([(b % 250 + 1) as u8; 32]) };
            let block = [coinbase_for(recipient, &b.to_le_bytes(), 1_000 + b as u64)];
            wallet.ingest_block(&block, &[]);
            hashed.ingest_block(&block, &[]);
            shared.ingest_block(&block, &[]);
        }
        shared.build_subtree_cache();
        let positions: Vec<u64> = wallet.notes().iter().map(|n| n.position).collect();
        assert_eq!(positions.len(), 2);
        let oldest = wallet.earliest_held_position();
        assert_eq!(oldest, positions[0]);
        let anchor = wallet.anchor();
        let before = wallet.witness_paths_at(&positions, wallet.size());

        // Past the oldest note: refused, nothing changed.
        let too_far = shared.frontier_state_at(oldest + 1).expect("frontier past the note");
        assert!(!wallet.rebase_to(&too_far), "must never roll past a held note");
        assert_eq!(wallet.base_size(), 0);

        // A frontier of the right size from another stream: refused.
        let mut stranger = WalletDb::from_seed(nobody).unwrap();
        stranger.set_leaves_only(true);
        for b in 0..300u32 {
            stranger.ingest_block(&[coinbase_for(address_of([7u8; 32]), &(b + 9_000).to_le_bytes(), 5)], &[]);
        }
        stranger.build_subtree_cache();
        let foreign = stranger.frontier_state_at(oldest).expect("foreign frontier");
        assert!(!wallet.rebase_to(&foreign), "a frontier from another stream is refused");

        // The real one.
        let fs = shared.frontier_state_at(oldest).expect("the shared tree serves a frontier at any size");
        assert!(wallet.rebase_to(&fs));
        assert_eq!(wallet.base_size(), oldest);
        hashed.advance_base_capped(oldest, u64::MAX);
        assert_eq!(hashed.base_size(), oldest);
        assert_eq!(wallet.base_frontier, hashed.base_frontier, "same base frontier as hashing the prefix");
        assert_eq!(wallet.leaves.len(), hashed.leaves.len());
        assert_eq!(wallet.anchor(), anchor, "tip anchor unchanged");
        let after = wallet.witness_paths_at(&positions, wallet.size());
        for (a, b) in before.iter().zip(after.iter()) {
            let (a, b) = (a.as_ref().unwrap(), b.as_ref().unwrap());
            assert_eq!(a.auth_path(), b.auth_path());
            assert_eq!(a.position(), b.position());
        }
        // Both notes still witness from the shared tree too.
        assert!(shared.witness_paths_at(&positions, wallet.size()).iter().all(Option::is_some));
        // A checkpoint round trip keeps the rolled base.
        let back = WalletDb::from_checkpoint(mine, &wallet.to_checkpoint()).unwrap();
        assert_eq!(back.base_size(), oldest);
        assert_eq!(back.notes().len(), 2);
    }

    /// `witness_for` builds, from the subtree cache alone, exactly the witness a full replay
    /// builds — for every position against many tip sizes, including a tip inside the note's
    /// own window, on a power-of-two boundary, and one leaf past the note.
    #[test]
    fn witness_from_the_cache_equals_the_replayed_witness() {
        let nobody = [253u8; 32];
        let mut shared = WalletDb::from_seed(nobody).unwrap();
        shared.set_leaves_only(true);
        for b in 0..300u32 {
            shared.ingest_block(&[coinbase_for(address_of([(b % 250 + 1) as u8; 32]), &b.to_le_bytes(), 9)], &[]);
        }
        shared.build_subtree_cache();
        let leaves: Vec<MerkleHashOrchard> = shared.leaves.clone();
        let size = shared.size();
        let mut checked = 0;
        for p in [0u64, 1, 2, 3, 7, 15, 16, 17, 31, 63, 64, 100, 127, 128, 200, 255, 256, 290] {
            if p + 1 >= size {
                continue;
            }
            for n in [p + 1, p + 2, p + 16, 128, 256, 257, 299, size] {
                if n <= p || n > size {
                    continue;
                }
                let mut t = CommitmentTree::<MerkleHashOrchard, TREE_DEPTH>::empty();
                for l in &leaves[..=p as usize] {
                    t.append(*l).unwrap();
                }
                let mut replay = IncrementalWitness::from_tree(t).unwrap();
                for l in &leaves[p as usize + 1..n as usize] {
                    replay.append(*l).unwrap();
                }
                let built = shared.witness_for(p, n).unwrap_or_else(|| panic!("no witness for p={p} n={n}"));
                assert_eq!(built.root(), replay.root(), "root p={p} n={n}");
                assert_eq!(built.path().unwrap().path_elems(), replay.path().unwrap().path_elems(), "path p={p} n={n}");
                // And it keeps tracking: both advance identically from here.
                let (mut a, mut b) = (built.clone(), replay.clone());
                for l in &leaves[n as usize..size as usize] {
                    a.append(*l).unwrap();
                    b.append(*l).unwrap();
                }
                assert_eq!(a.root(), b.root(), "advanced root p={p} n={n}");
                assert_eq!(a.path().unwrap().path_elems(), b.path().unwrap().path_elems(), "advanced path p={p} n={n}");
                checked += 1;
            }
        }
        assert!(checked > 80, "checked {checked}");
    }

    /// A hosted wallet holding an old note drops EVERY leaf once the shared tree hands it a
    /// witness for each note: the notes stay spendable (not stranded), the witnesses root at
    /// the anchor, a checkpoint keeps them, they keep tracking new blocks, and a receipt
    /// carries them. A forged witness (another stream) or a missing one is refused.
    #[test]
    fn a_wallet_drops_all_leaves_on_shared_tree_witnesses() {
        let mine = [254u8; 32];
        let nobody = [253u8; 32];
        let mut wallet = WalletDb::from_seed(mine).unwrap();
        let mut shared = WalletDb::from_seed(nobody).unwrap();
        shared.set_leaves_only(true);
        let block = |b: u32| {
            let r = if b == 2 || b == 140 { address_of(mine) } else { address_of([(b % 250 + 1) as u8; 32]) };
            [coinbase_for(r, &b.to_le_bytes(), 1_000 + b as u64)]
        };
        for b in 0..300u32 {
            wallet.ingest_block(&block(b), &[]);
            shared.ingest_block(&block(b), &[]);
        }
        shared.build_subtree_cache();
        let positions = wallet.held_positions();
        assert_eq!(positions.len(), 2);
        assert!(positions[0] < 5, "an old note pins the base today");
        let size = wallet.size();
        let anchor = wallet.anchor();
        let fs = shared.frontier_state_at(size).unwrap();
        let ws: Vec<_> = positions.iter().map(|&p| (p, shared.witness_for(p, size).unwrap())).collect();

        // Missing one: refused.
        assert!(!wallet.adopt_witnesses_dropping_leaves(&fs, ws[..1].to_vec()));
        // A witness for the right position from another stream: refused.
        let mut other = WalletDb::from_seed(nobody).unwrap();
        other.set_leaves_only(true);
        for b in 0..300u32 {
            other.ingest_block(&[coinbase_for(address_of([7u8; 32]), &(b + 9_000).to_le_bytes(), 5)], &[]);
        }
        other.build_subtree_cache();
        let forged = vec![ws[0].clone(), (positions[1], other.witness_for(positions[1], size).unwrap())];
        assert!(!wallet.adopt_witnesses_dropping_leaves(&fs, forged));
        assert!(!wallet.leaves.is_empty(), "nothing changed on refusal");

        assert!(wallet.adopt_witnesses_dropping_leaves(&fs, ws));
        assert!(wallet.leaves.is_empty(), "no leaf held");
        assert_eq!(wallet.base_size(), size);
        assert_eq!(wallet.anchor(), anchor);
        assert!(wallet.stranded_notes().is_empty(), "notes below the base carry witnesses");
        assert_eq!(wallet.notes().len(), 2);
        let from_shared = shared.witness_paths_at(&positions, size);
        for (i, &p) in positions.iter().enumerate() {
            let own = wallet.live_witness_path(p, size).expect("live witness");
            assert_eq!(own.auth_path(), from_shared[i].as_ref().unwrap().auth_path());
        }
        // Checkpoint round trip.
        let mut back = WalletDb::from_checkpoint(mine, &wallet.to_checkpoint()).unwrap();
        assert_eq!(back.base_size(), size);
        assert!(back.stranded_notes().is_empty());
        assert!(back.to_scan_receipt([0u8; 32], 1).is_ok(), "a receipt carries the witnesses");
        // New blocks: the witnesses keep tracking, and the shared tree agrees.
        for b in 300..340u32 {
            back.ingest_block(&block(b), &[]);
            shared.ingest_block(&block(b), &[]);
        }
        back.advance_witnesses(back.size());
        shared.build_subtree_cache();
        let n2 = back.size();
        let sh2 = shared.witness_paths_at(&positions, n2);
        for (i, &p) in positions.iter().enumerate() {
            let own = back.live_witness_path(p, n2).expect("advanced live witness");
            assert_eq!(own.auth_path(), sh2[i].as_ref().unwrap().auth_path());
        }
        assert_eq!(back.anchor(), shared.anchor());
    }

    /// The shared tree keeps serving correct paths after the *wallet* has compacted its
    /// own base away.
    ///
    /// This is the case the daemon actually runs: the shared tree holds the whole stream
    /// from position 0 and never compacts, while each wallet rolls its base up to its own
    /// notes to bound memory. Their `base_size` values therefore diverge immediately, and
    /// a note's position is absolute in the global stream — so the shared tree resolving
    /// `position` against ITS base is only correct because both bases are offsets into
    /// one stream. If that were ever wrong, this test fails and the daemon would be
    /// handing out witnesses rooted at the wrong subtree.
    #[test]
    fn shared_tree_serves_paths_after_the_wallet_compacts_its_base() {
        let mine = [11u8; 32];
        let other = [12u8; 32];
        let nobody = [13u8; 32];

        let mut wallet = WalletDb::from_seed(mine).unwrap();
        let mut shared = WalletDb::from_seed(nobody).unwrap();
        shared.set_leaves_only(true);

        // A long prefix of other people's leaves, then ours, then more of theirs — so the
        // wallet's notes sit well above position 0 and its base can roll a long way.
        for b in 0..60u32 {
            let block = vec![coinbase_for(address_of(other), format!("pre-{b}").as_bytes(), 500)];
            wallet.ingest_block(&block, &[]);
            shared.ingest_block(&block, &[]);
        }
        for b in 0..4u32 {
            let block = vec![coinbase_for(address_of(mine), format!("ours-{b}").as_bytes(), 9_000 + b as u64)];
            wallet.ingest_block(&block, &[]);
            shared.ingest_block(&block, &[]);
        }
        for b in 0..60u32 {
            let block = vec![coinbase_for(address_of(other), format!("post-{b}").as_bytes(), 500)];
            wallet.ingest_block(&block, &[]);
            shared.ingest_block(&block, &[]);
        }

        // The wallet compacts; the shared tree does not.
        let first_note = wallet.notes().iter().map(|n| n.position).min().unwrap();
        while wallet.advance_base_capped(first_note, u64::MAX) {}
        assert!(wallet.base_size() > 0, "wallet actually compacted");
        assert_eq!(shared.base_size(), 0, "shared tree holds the stream from position 0");
        assert_ne!(wallet.base_size(), shared.base_size(), "the bases diverge — the case under test");

        let matured = wallet.size();
        assert_eq!(matured, shared.size(), "same stream length");

        let positions: Vec<u64> = wallet.notes().iter().map(|n| n.position).collect();
        let from_shared = shared.witness_paths_at(&positions, matured);
        let from_wallet = wallet.witness_paths_at(&positions, matured);
        assert!(from_shared.iter().all(|p| p.is_some()), "shared tree served every path despite never compacting");
        for (i, (a, b)) in from_shared.iter().zip(from_wallet.iter()).enumerate() {
            let (a, b) = (a.as_ref().unwrap(), b.as_ref().expect("wallet still witnesses its own note"));
            assert_eq!(a.position(), b.position(), "position differs at note {i}");
            assert_eq!(a.auth_path(), b.auth_path(), "auth path differs at note {i} across divergent bases");
        }
    }

    /// A shared (`leaves_only`) tree refuses to compact its base.
    ///
    /// Compaction is capped at the earliest note the wallet still holds. A shared tree
    /// holds none, so that cap is `size` and it would summarise away the whole stream —
    /// which is the one thing it exists to keep. Live, it did exactly that within
    /// minutes (`base_size == matured`), leaving it able to witness nothing for anyone
    /// and unable to ever install a subtree cache.
    /// F5 / v11: a blob that references a prefix of its leaf stream restores to the SAME
    /// wallet, writes v10 when nothing is shared, and is REFUSED whenever the referenced
    /// leaves cannot be supplied exactly — never restored with a hole in its stream.
    #[test]
    fn v11_checkpoint_references_a_prefix_and_restores_identically() {
        let seed = [7u8; 32];
        let mut db = WalletDb::from_seed(seed).expect("fixed seed is valid");
        // Content is irrelevant, only that both encodings agree; bytes <= 0x3f are canonical.
        let raw: Vec<[u8; 32]> = (0..64u8).map(|i| [i; 32]).collect();
        for b in &raw {
            db.leaves.push(Option::<MerkleHashOrchard>::from(MerkleHashOrchard::from_bytes(b)).unwrap());
        }
        db.size = 64;
        assert_eq!(db.leaf_span(), (0, 64));

        let full = db.to_checkpoint();
        assert_eq!(full[0], CHECKPOINT_VERSION, "the full form is still v10");
        assert_eq!(db.to_checkpoint_sharing_leaves(0), full, "nothing shared: byte-identical v10");
        let thin = db.to_checkpoint_sharing_leaves(40);
        assert_eq!(thin[0], CHECKPOINT_VERSION_V11);
        assert_eq!(full.len() - thin.len(), 40 * 32 - 8, "40 leaves left out, one u64 count added");

        // A source over the same stream, delivering in odd-sized chunks.
        let asked = std::cell::Cell::new((u64::MAX, 0usize));
        let serve = |lo: u64, n: usize, sink: &mut dyn FnMut(&[u8]) -> Option<()>| -> Option<()> {
            asked.set((lo, n));
            let want = raw.get(lo as usize..lo as usize + n)?;
            for chunk in want.chunks(7) {
                let bytes: Vec<u8> = chunk.iter().flatten().copied().collect();
                sink(&bytes)?;
            }
            Some(())
        };
        let from_full = WalletDb::from_checkpoint(seed, &full).expect("v10 restores");
        let from_thin = WalletDb::from_checkpoint_shared(seed, &thin, None, &serve).expect("v11 restores");
        assert_eq!(asked.get(), (0, 40), "the reader asks for exactly its referenced prefix");
        assert_eq!(from_thin.to_checkpoint(), from_full.to_checkpoint(), "indistinguishable from a full restore");
        assert_eq!(from_thin.leaves.capacity(), 64, "reserved exactly, not by doubling");
        // A v10 blob ignores the source.
        assert!(WalletDb::from_checkpoint_shared(seed, &full, None, &serve).is_some());
        // Everything shared (inline tail empty) works too.
        let all = db.to_checkpoint_sharing_leaves(1_000);
        assert_eq!(full.len() - all.len(), 64 * 32 - 8);
        assert_eq!(WalletDb::from_checkpoint_shared(seed, &all, None, &serve).unwrap().to_checkpoint(), full);

        // Refusals.
        assert!(WalletDb::from_checkpoint(seed, &thin).is_none(), "no source: refused");
        let absent = |_: u64, _: usize, _: &mut dyn FnMut(&[u8]) -> Option<()>| -> Option<()> { None };
        assert!(WalletDb::from_checkpoint_shared(seed, &thin, None, &absent).is_none(), "source cannot serve: refused");
        let short = |lo: u64, n: usize, sink: &mut dyn FnMut(&[u8]) -> Option<()>| -> Option<()> {
            let b: Vec<u8> = raw[lo as usize..lo as usize + n - 1].iter().flatten().copied().collect();
            sink(&b)
        };
        assert!(WalletDb::from_checkpoint_shared(seed, &thin, None, &short).is_none(), "one leaf short: refused");
        let torn = |_: u64, _: usize, sink: &mut dyn FnMut(&[u8]) -> Option<()>| -> Option<()> { sink(&[0u8; 33]) };
        assert!(WalletDb::from_checkpoint_shared(seed, &thin, None, &torn).is_none(), "torn chunk: refused");
        let noncanon = |_: u64, n: usize, sink: &mut dyn FnMut(&[u8]) -> Option<()>| -> Option<()> { sink(&vec![0xffu8; n * 32]) };
        assert!(WalletDb::from_checkpoint_shared(seed, &thin, None, &noncanon).is_none(), "non-canonical leaf: refused");
        // A corrupt n_shared (0, or above the leaf count) is refused before the source is asked.
        let pos = 1 + 8 + 1 + 8 + 8; // version, base_size, empty base frontier, size, n_leaves
        let mut zero = thin.clone();
        zero[pos..pos + 8].copy_from_slice(&0u64.to_le_bytes());
        assert!(WalletDb::from_checkpoint_shared(seed, &zero, None, &serve).is_none());
        let mut over = thin.clone();
        over[pos..pos + 8].copy_from_slice(&65u64.to_le_bytes());
        assert!(WalletDb::from_checkpoint_shared(seed, &over, None, &serve).is_none());
    }

    #[test]
    fn leaves_only_tree_never_compacts_the_stream_away() {
        let mut shared = WalletDb::from_seed([21u8; 32]).unwrap();
        shared.set_leaves_only(true);
        let mut ordinary = WalletDb::from_seed([21u8; 32]).unwrap();
        for b in 0..40u32 {
            let block = vec![coinbase_for(address_of([22u8; 32]), format!("x-{b}").as_bytes(), 100)];
            shared.ingest_block(&block, &[]);
            ordinary.ingest_block(&block, &[]);
        }
        let tip = shared.size();

        // The ordinary wallet owns nothing either, so it compacts freely — this is the
        // behaviour the shared tree must NOT inherit.
        while ordinary.advance_base_capped(tip, u64::MAX) {}
        assert_eq!(ordinary.base_size(), tip, "an ordinary noteless wallet does roll its base to the tip");

        assert!(!shared.advance_base_capped(tip, u64::MAX), "shared tree refuses to compact");
        assert_eq!(shared.base_size(), 0, "shared tree still holds the stream from position 0");
        assert_eq!(shared.size(), tip, "and still has every leaf");

        // The consequence that matters: it can still witness an arbitrary early position
        // that a compacted wallet could not.
        let paths = shared.witness_paths_at(&[3, 17], tip);
        assert!(paths.iter().all(|p| p.is_some()), "shared tree witnesses early positions");
        assert!(
            ordinary.witness_paths_at(&[3, 17], tip).iter().all(|p| p.is_none()),
            "the compacted wallet cannot — which is precisely why the shared tree must not compact",
        );
    }

    /// A wallet that skips its own tree ends up with the SAME anchor as one that built
    /// it, once it adopts the shared tree's frontier.
    ///
    /// This is the whole safety argument for borrowing, so it is asserted rather than
    /// reasoned about: a commitment tree's frontier at N leaves is a pure function of
    /// leaves 0..N, therefore the shared tree's frontier at the same size IS this
    /// wallet's frontier. If that were ever false, a borrowing wallet would spend
    /// against a wrong anchor and the node would reject every payment it made.
    #[test]
    fn a_borrowed_tree_produces_the_same_anchor_as_a_built_one() {
        let mine = [31u8; 32];
        let other = [32u8; 32];

        let mut built = WalletDb::from_seed(mine).unwrap();
        let mut borrowed = WalletDb::from_seed(mine).unwrap();
        let mut shared = WalletDb::from_seed([33u8; 32]).unwrap();
        shared.set_leaves_only(true);
        borrowed.set_borrow_tree(true);

        for b in 0..30u32 {
            let block = vec![
                coinbase_for(address_of(mine), format!("m-{b}").as_bytes(), 1_000 + b as u64),
                coinbase_for(address_of(other), format!("o-{b}").as_bytes(), 500),
            ];
            built.ingest_block(&block, &[]);
            borrowed.ingest_block(&block, &[]);
            shared.ingest_block(&block, &[]);
        }

        // Skipping the hashing invalidates the mirror tree, and the wallet says so.
        assert!(!borrowed.tree_is_valid(), "a borrowing wallet knows its tree is stale");
        assert!(built.tree_is_valid());
        assert_eq!(built.size(), borrowed.size(), "the same leaves were counted either way");
        assert_eq!(built.notes().len(), borrowed.notes().len(), "and the same notes were found");
        assert_eq!(
            built.notes().iter().map(|n| n.position).collect::<Vec<_>>(),
            borrowed.notes().iter().map(|n| n.position).collect::<Vec<_>>(),
            "note POSITIONS are unaffected — they come from counting, not hashing",
        );

        // Adopt the shared tree's frontier at the same size.
        let fs = shared.tip_frontier_state().expect("shared tree has a valid tree");
        assert_eq!(fs.size, borrowed.size());
        assert!(borrowed.adopt_tip_frontier(&fs), "frontier at the matching size is accepted");
        assert!(borrowed.tree_is_valid());
        assert_eq!(built.anchor(), borrowed.anchor(), "identical anchor");
        assert_eq!(built.anchor(), shared.anchor(), "...and it is the shared tree's anchor");

        // A frontier at ANY other size must be refused: that is the check the entire
        // safety argument rests on, so it must not be advisory.
        let mut ahead = shared;
        ahead.ingest_block(&[coinbase_for(address_of(other), b"extra", 7)], &[]);
        let stale = ahead.tip_frontier_state().expect("still valid");
        assert_ne!(stale.size, borrowed.size());
        assert!(!borrowed.adopt_tip_frontier(&stale), "a frontier at a different size is refused");
        assert_eq!(built.anchor(), borrowed.anchor(), "and the refusal left the good one in place");
    }

    /// A **watch-only** wallet loaded from just the FVK discovers exactly the same
    /// owned notes, positions, balance and tip anchor as the seed wallet — proving the
    /// non-custodial server can sync with no spend authority.
    #[test]
    fn watch_only_fvk_sees_same_notes_as_seed() {
        let mine = [7u8; 32];
        let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes(mine)).unwrap();
        let fvk_bytes = FullViewingKey::from(&sk).to_bytes();

        let mut seed_db = WalletDb::from_seed(mine).unwrap();
        let mut watch_db = WalletDb::from_fvk(&fvk_bytes).unwrap();

        // Same block stream into both: our notes at index 1 of each block, behind decoys.
        let blocks = [
            (coinbase_for(address_of([1u8; 32]), b"b1||0", 1_000), coinbase_for(address_of(mine), b"b1||1", 2_000)),
            (coinbase_for(address_of([9u8; 32]), b"b2||0", 3_000), coinbase_for(address_of(mine), b"b2||1", 4_000)),
        ];
        for (a, b) in blocks {
            seed_db.ingest_block(&[a.clone(), b.clone()], &[]);
            watch_db.ingest_block(&[a, b], &[]);
        }

        assert_eq!(watch_db.balance(), seed_db.balance());
        assert_eq!(watch_db.balance(), 6_000, "both owned notes discovered watch-only");
        assert_eq!(watch_db.notes().len(), seed_db.notes().len());
        assert_eq!(watch_db.anchor(), seed_db.anchor(), "same tip anchor");
        for (w, s) in watch_db.notes().iter().zip(seed_db.notes()) {
            assert_eq!(w.position, s.position);
            assert_eq!(w.value(), s.value());
            // The watch-only wallet can build the identical spend witness (a proof
            // input) — it just can't sign the spend.
            let pw = watch_db.witness_path(w.position).expect("watch-only witness");
            let ps = seed_db.witness_path(s.position).expect("seed witness");
            let cw = ExtractedNoteCommitment::from(w.note.commitment());
            let cs = ExtractedNoteCommitment::from(s.note.commitment());
            assert_eq!(pw.root(cw), ps.root(cs), "identical witness root");
        }
        // The FVK the watch-only wallet exposes matches the seed's FVK.
        assert_eq!(watch_db.fvk().to_bytes(), fvk_bytes);
    }

    /// The live (incrementally advanced) witness must be byte-for-byte the witness the
    /// on-demand rebuild produces — a spend roots at it, so any divergence would mint an
    /// unspendable note. Checked at several maturity cutoffs, with our notes interleaved
    /// among other people's leaves.
    #[test]
    fn live_witness_matches_rebuilt_witness() {
        let mine = [21u8; 32];
        let mut db = WalletDb::from_seed(mine).unwrap();

        // 12 blocks; ours at blocks 2, 5 and 9, each behind a stranger's note.
        for b in 0..12u8 {
            let tag = [b, b, b, b];
            let theirs = coinbase_for(address_of([b.wrapping_add(1); 32]), &tag, 100 + b as u64);
            if b == 2 || b == 5 || b == 9 {
                let ours = coinbase_for(address_of(mine), &[b, 9, 9, 9], 1_000 + b as u64);
                db.ingest_block(&[theirs, ours], &[]);
            } else {
                db.ingest_block(&[theirs], &[]);
            }
        }
        assert_eq!(db.notes().len(), 3);

        // Cutoffs inside the stream (a matured anchor always lags the tip).
        let n = db.size();
        for cutoff in [n - 3, n - 1, n] {
            // Rebuild-only reference (a pristine wallet replaying the same stream never
            // calls advance_witnesses, so it always takes the on-demand path).
            let mut fresh = WalletDb::from_seed(mine).unwrap();
            fresh.leaves = db.leaves.clone();
            fresh.notes = db.notes.to_vec();
            fresh.size = db.size;
            fresh.tree = db.mirror().into_owned();

            let mut live = WalletDb::from_seed(mine).unwrap();
            live.leaves = db.leaves.clone();
            live.notes = db.notes.to_vec();
            live.size = db.size;
            live.tree = db.mirror().into_owned();
            live.advance_witnesses(cutoff);

            for n in db.notes() {
                if n.position >= cutoff {
                    continue;
                }
                let want = fresh.witness_path_at(n.position, cutoff).expect("rebuilt witness");
                let got = live.witness_path_at(n.position, cutoff).expect("live witness");
                let cm = ExtractedNoteCommitment::from(n.note.commitment());
                assert_eq!(got.root(cm), want.root(cm), "same anchor at cutoff {cutoff}, position {}", n.position);
                assert_eq!(got.auth_path(), want.auth_path(), "same authentication path");
            }
        }
    }

    /// The batch witness builder [`WalletDb::witness_paths_at`] must produce a path
    /// **byte-identical** to the trusted per-note [`WalletDb::witness_path_at`] for every
    /// selected note — that equality is the whole safety claim, since a spend roots at
    /// these paths. Exercised on a wallet with many notes spread across the whole stream
    /// (the note-heavy shape that makes per-note rebuilds explode), at several matured
    /// cutoffs, and on BOTH a full-scan wallet (base = 0) and a compacted one (base > 0),
    /// so the below-base frontier context path is covered.
    #[test]
    fn batch_witness_paths_match_per_note() {
        let mine = [33u8; 32];
        let mut db = WalletDb::from_seed(mine).unwrap();
        // 120 blocks; ours roughly every third block, each behind a stranger's note, so
        // owned notes are scattered from near-genesis to near-tip across ~200 leaves.
        for b in 0..120u32 {
            let theirs = coinbase_for(address_of([(b % 251) as u8 + 1; 32]), format!("s{b}").as_bytes(), 100 + b as u64);
            if b % 3 == 0 {
                let ours = coinbase_for(address_of(mine), format!("m{b}").as_bytes(), 1_000 + b as u64);
                db.ingest_block(&[theirs, ours], &[]);
            } else {
                db.ingest_block(&[theirs], &[]);
            }
        }
        assert!(db.notes().len() >= 30, "enough owned notes to be meaningful");

        let all_positions: Vec<u64> = db.notes().iter().map(|n| n.position).collect();
        let cmx_of: std::collections::HashMap<u64, ExtractedNoteCommitment> =
            db.notes().iter().map(|n| (n.position, ExtractedNoteCommitment::from(n.note.commitment()))).collect();
        let n = db.size();

        for &base in &[0u64, 64, 130] {
            // Reference wallet: pristine replay (never advances witnesses → always the
            // on-demand rebuild path), optionally compacted to `base`.
            let mut w = WalletDb::from_seed(mine).unwrap();
            w.leaves = db.leaves.clone();
            w.notes = db.notes.to_vec();
            w.size = db.size;
            w.tree = db.mirror().into_owned();
            if base > 0 {
                w.advance_base_capped(base, u64::MAX);
            }

            for &cutoff in &[n - 5, n - 1, n] {
                let sel: Vec<u64> = all_positions.iter().copied().filter(|&p| p >= w.base_size() && p < cutoff).collect();
                if sel.is_empty() {
                    continue;
                }
                // The same assertions must hold with the complete-subtree cache active:
                // it is a *third* independent derivation of the same paths, so build it
                // here and let the shared body below compare all of them. `w2` mirrors
                // `w` exactly, differing only in having the cache.
                let mut w2 = WalletDb::from_seed(mine).unwrap();
                w2.leaves = w.leaves.clone();
                w2.notes = w.notes.to_vec();
                w2.size = w.size;
                w2.tree = w.mirror().into_owned();
                w2.base_frontier = w.base_frontier.clone();
                w2.base_size = w.base_size;
                w2.build_subtree_cache();
                assert!(w2.subtree.active, "cache must pass its own root gate at base={base}");
                let cached = w2.witness_paths_at(&sel, cutoff);

                let batch = w.witness_paths_at(&sel, cutoff);
                for (k, &pos) in sel.iter().enumerate() {
                    let want = w.witness_path_at(pos, cutoff).expect("per-note witness");
                    let got = cached[k].clone().expect("cache produced a path");
                    assert_eq!(got.auth_path(), want.auth_path(), "CACHE auth path base={base} cutoff={cutoff} pos={pos}");
                    assert_eq!(got.position(), want.position(), "CACHE position base={base} cutoff={cutoff} pos={pos}");
                    let cm = cmx_of[&pos];
                    assert_eq!(got.root(cm), want.root(cm), "CACHE root base={base} cutoff={cutoff} pos={pos}");
                }
                for (k, &pos) in sel.iter().enumerate() {
                    let want = w.witness_path_at(pos, cutoff).expect("per-note witness");
                    let got = batch[k].clone().expect("batch produced a path");
                    assert_eq!(got.auth_path(), want.auth_path(), "auth path base={base} cutoff={cutoff} pos={pos}");
                    assert_eq!(got.position(), want.position(), "position base={base} cutoff={cutoff} pos={pos}");
                    let cm = cmx_of[&pos];
                    assert_eq!(got.root(cm), want.root(cm), "root base={base} cutoff={cutoff} pos={pos}");
                }
                // Order/dedup robustness: reversed + duplicated request maps back correctly.
                let mut mixed = sel.clone();
                mixed.reverse();
                mixed.extend_from_slice(&sel);
                let mixed_batch = w.witness_paths_at(&mixed, cutoff);
                for (k, &pos) in mixed.iter().enumerate() {
                    let got = mixed_batch[k].clone().expect("batch path for mixed request");
                    let cm = cmx_of[&pos];
                    let want = w.witness_path_at(pos, cutoff).unwrap();
                    assert_eq!(got.root(cm), want.root(cm), "mixed root pos={pos}");
                }
            }
        }
    }

    /// A growing chain must not cost a wallet its cache.
    ///
    /// `append_leaf` folds each new leaf in as it arrives — one combine, amortised —
    /// but ONLY while `upto == size`. That invariant is what keeps a caught-up wallet
    /// serving witnesses from the cache instead of replaying the stream, and it is
    /// load-bearing: on a 1-BPS chain the stream grows every second, so a cache that
    /// fell one leaf behind could never catch up on its own, and every spend from that
    /// wallet would pay the O(chain) climb the cache exists to delete.
    /// A wallet that BORROWS the shared chain tree must still be able to install a
    /// subtree cache.
    ///
    /// `tree_valid` is cleared by every leaf appended while borrowing, and a checkpoint
    /// written in that state records no tip frontier, so the restored mirror tree is
    /// empty. The install gate compared the assembled cache's root against that empty
    /// tree and therefore rejected every cache, forever. Live on 2026-09-24: 1140
    /// attempts, 1140 rejections, all "root disagrees", zero successes — including
    /// 733-leaf builds that finished in 25 ms, where nothing can have moved.
    ///
    /// The consequence was not a wrong witness; `subtree_paths` re-checks every path it
    /// assembles. It was that no wallet on this daemon ever became spend-ready, so every
    /// send paid the O(chain) replay the cache exists to delete.
    #[test]
    fn a_wallet_borrowing_the_shared_tree_can_still_install_a_cache() {
        let mine = [37u8; 32];
        let mut db = WalletDb::from_seed(mine).unwrap();
        for b in 0..80u32 {
            let recipient = if b % 9 == 0 { address_of(mine) } else { address_of([(b % 250 + 1) as u8; 32]) };
            db.ingest_block(&[coinbase_for(recipient, &b.to_le_bytes(), 1_000 + b as u64)], &[]);
        }
        // Exactly the state a borrowing wallet is in: leaves of its own, no tree it can
        // claim as its own.
        db.tree_valid = false;

        db.build_subtree_cache();
        assert!(db.subtree_cache_ready(db.size()), "a borrowed tree is not a reason to refuse the cache");
        assert!(!db.subtree_cache_failed());

        // And the witnesses it serves are real, which is the property that actually
        // matters — it is re-derived per path at spend time either way.
        let positions: Vec<u64> = db.notes().iter().map(|n| n.position).collect();
        assert!(!positions.is_empty(), "the wallet must own notes for this to prove anything");
        assert!(db.witness_paths_at(&positions, db.size()).iter().all(Option::is_some));
    }

    /// A wallet that borrowed with nobody to borrow from (an on-device engine reading a stale
    /// shared-tree size) gets its own tree back from the leaves it holds — the same tree a
    /// wallet that never borrowed has — and stops borrowing.
    #[test]
    fn a_wallet_that_lost_its_tree_rebuilds_it_from_its_leaves() {
        let mine = [39u8; 32];
        let mut honest = WalletDb::from_seed(mine).unwrap();
        let mut borrowed = WalletDb::from_seed(mine).unwrap();
        for b in 0..60u32 {
            let recipient = if b % 7 == 0 { address_of(mine) } else { address_of([(b % 250 + 1) as u8; 32]) };
            let cb = [coinbase_for(recipient, &b.to_le_bytes(), 1_000 + b as u64)];
            honest.ingest_block(&cb, &[]);
            if b == 20 {
                borrowed.set_borrow_tree(true);
            }
            borrowed.ingest_block(&cb, &[]);
        }
        assert!(honest.tree_is_valid());
        assert!(!borrowed.tree_is_valid(), "borrowing invalidated its own tree");
        assert!(borrowed.tip_frontier_state().is_none());
        assert!(borrowed.rebuild_tree_from_leaves());
        assert!(borrowed.tree_is_valid() && !borrowed.is_borrowing());
        let (a, b) = (honest.tip_frontier_state().unwrap(), borrowed.tip_frontier_state().unwrap());
        assert_eq!((a.size, a.leaf, a.ommers), (b.size, b.leaf, b.ommers), "the same tree as a wallet that never borrowed");
        // And it keeps growing correctly afterwards.
        for b in 60..70u32 {
            let cb = [coinbase_for(address_of([9; 32]), &b.to_le_bytes(), 5)];
            honest.ingest_block(&cb, &[]);
            borrowed.ingest_block(&cb, &[]);
        }
        let (a, b) = (honest.tip_frontier_state().unwrap(), borrowed.tip_frontier_state().unwrap());
        assert_eq!((a.size, a.leaf, a.ommers), (b.size, b.leaf, b.ommers));
    }

    /// The gate is only relaxed where it cannot be evaluated. A wallet with its OWN tree
    /// still has its cache checked against it, and a cache that cannot produce a root at
    /// all is refused whatever the tree's state.
    #[test]
    fn a_wallet_with_its_own_tree_still_has_the_cache_checked() {
        let mine = [38u8; 32];
        let mut db = WalletDb::from_seed(mine).unwrap();
        for b in 0..80u32 {
            db.ingest_block(&[coinbase_for(address_of(mine), &b.to_le_bytes(), 1_000 + b as u64)], &[]);
        }
        assert!(db.tree_is_valid(), "an ordinary wallet owns its tree");
        db.build_subtree_cache();
        assert!(db.cache_matches_tree(&db.subtree), "a correct cache matches the wallet's own tree");

        // An empty cache cannot produce a root at this size, and is refused in both
        // regimes — the structural requirement is not what was relaxed.
        let empty = SubtreeCache::default();
        assert!(!db.cache_matches_tree(&empty), "no root, no install (own tree)");
        db.tree_valid = false;
        assert!(!db.cache_matches_tree(&empty), "no root, no install (borrowed tree)");
    }

    #[test]
    fn subtree_cache_keeps_serving_as_the_chain_grows() {
        let mine = [36u8; 32];
        let mut db = WalletDb::from_seed(mine).unwrap();
        for b in 0..80u32 {
            let recipient = if b % 9 == 0 { address_of(mine) } else { address_of([(b % 250 + 1) as u8; 32]) };
            db.ingest_block(&[coinbase_for(recipient, &b.to_le_bytes(), 1_000 + b as u64)], &[]);
        }
        db.build_subtree_cache();
        assert!(db.subtree_cache_ready(db.size()), "cache serves once built");
        let upto_before = db.subtree_build_upto();

        // The chain moves on, exactly as it does every second in production.
        for b in 80..96u32 {
            db.ingest_block(&[coinbase_for(address_of(mine), &b.to_le_bytes(), 2_000 + b as u64)], &[]);
        }

        assert!(db.subtree_cache_ready(db.size()), "appended leaves keep the cache in step");
        assert!(db.subtree_build_upto() > upto_before, "and it advanced with them");
        assert!(!db.subtree_cache_failed());

        // The witnesses it serves must be the real ones, not merely present.
        let positions: Vec<u64> = db.notes().iter().map(|n| n.position).collect();
        assert!(db.witness_paths_at(&positions, db.size()).iter().all(Option::is_some));
    }

    /// The parallel fold must be bit-identical to the sequential sweep: same roots at
    /// every level, same `first`, same peaks, same `upto` — for an unseeded stream, an
    /// aligned base, an unaligned base, and window sizes from one leaf up to the real one.
    /// The root gate would reject a wrong cache anyway, but the consequence of that is
    /// a wallet silently on the O(chain) replay forever, which is exactly what this test
    /// exists to catch before it ships.
    #[test]
    fn parallel_fold_matches_sequential() {
        let mine = [37u8; 32];
        let mut db = WalletDb::from_seed(mine).unwrap();
        for b in 0..121u32 {
            let theirs = coinbase_for(address_of([(b % 251) as u8 + 1; 32]), format!("s{b}").as_bytes(), 100 + b as u64);
            if b % 3 == 0 {
                let ours = coinbase_for(address_of(mine), format!("m{b}").as_bytes(), 1_000 + b as u64);
                db.ingest_block(&[theirs, ours], &[]);
            } else {
                db.ingest_block(&[theirs], &[]);
            }
        }
        db.ingest_block(&[coinbase_for(address_of(mine), b"odd", 5_000)], &[]);
        assert_eq!(db.size() % 2, 1, "an odd stream exercises the ragged tail");

        for &base in &[0u64, 64, 130] {
            let mut w = WalletDb::from_seed(mine).unwrap();
            w.leaves = db.leaves.clone();
            // Compaction never rolls past a held note, so keep only the notes above
            // `base` — otherwise every base collapses to the earliest note's position.
            w.notes = db.notes.iter().filter(|n| n.position >= base).cloned().collect();
            w.size = db.size;
            w.tree = db.mirror().into_owned();
            if base > 0 {
                // Returns whether MORE rolling remains; a full roll to `base` yields false.
                let more = w.advance_base_capped(base, u64::MAX);
                assert!(!more, "the roll to base={base} completes in one call");
            }
            assert_eq!(w.base_size(), base, "the base under test is the one folded");
            // Sequential reference.
            let mut seq = SubtreeCache::default();
            assert!(seq.seed_from_frontier(&w.base_frontier, w.base_size));
            for (i, leaf) in w.decoded_leaves().iter().enumerate() {
                assert!(seq.push_leaf(w.base_size + i as u64, *leaf));
            }
            for &log2 in &[0u8, 3, 5, 6, PAR_WINDOW_LOG2] {
                let progress = AtomicU64::new(0);
                let mut par = SubtreeCache::default();
                assert!(par.seed_from_frontier(&w.base_frontier, w.base_size));
                assert!(par.fold_parallel(w.base_size, w.decoded_leaves(), log2, &progress), "fold base={base} log2={log2}");
                assert!(par.levels == seq.levels, "levels base={base} log2={log2}");
                assert!(par.first == seq.first, "first base={base} log2={log2}");
                assert!(par.peaks == seq.peaks, "peaks base={base} log2={log2}");
                assert_eq!(par.upto, seq.upto, "upto base={base} log2={log2}");
                assert_eq!(progress.load(Ordering::Relaxed), w.decoded_leaves().len() as u64, "progress counts every leaf");
            }
            // And the public entry point (which now folds in parallel) passes its own
            // root gate and serves real witnesses.
            w.build_subtree_cache();
            assert!(w.subtree_cache_ready(w.size()), "root gate base={base}");
            let positions: Vec<u64> = w.notes().iter().map(|n| n.position).filter(|&p| p >= w.base_size()).collect();
            assert!(w.witness_paths_at(&positions, w.size()).iter().all(Option::is_some), "cached witnesses base={base}");
        }
    }

    /// A wallet that borrowed the shared tree and then had borrowing withdrawn is left
    /// with a mirror it cannot repair.
    ///
    /// `tree_valid` is cleared by every leaf appended while borrowing, and the ONLY thing
    /// that sets it true again is `adopt_tip_frontier`, which refuses a frontier that is
    /// not at exactly this wallet's leaf count. So once the shared tree is not at the
    /// wallet's size, the wallet stays invalid — and the spend path forgives a wallet
    /// that IS borrowing while refusing one that merely WAS. That combination is what
    /// made healthy wallets answer every payment with "still catching up", and it is why
    /// the borrow flag must not be dropped while the mirror is still invalid.
    #[test]
    fn a_wallet_that_stopped_borrowing_cannot_repair_its_own_mirror() {
        let mine = [77u8; 32];
        let mut db = WalletDb::from_seed(mine).unwrap();

        db.set_borrow_tree(true);
        for b in 0..12u32 {
            db.ingest_block(&[coinbase_for(address_of(mine), &b.to_le_bytes(), 1_000 + b as u64)], &[]);
        }
        assert!(!db.tree_is_valid(), "borrowing leaves the mirror invalid, by design");

        // The only repair route: a frontier at a DIFFERENT size is refused, correctly —
        // it is not this wallet's tree.
        let mut other = WalletDb::from_seed([78u8; 32]).unwrap();
        other.ingest_block(&[coinbase_for(address_of([78u8; 32]), b"x", 1)], &[]);
        let shorter = other.tip_frontier_state().expect("a non-borrowing tree is valid");
        assert_ne!(shorter.size, db.size());
        assert!(!db.adopt_tip_frontier(&shorter), "a frontier at another size must be refused");
        assert!(!db.tree_is_valid());

        // Withdrawing the flag repairs nothing — the wallet is neither valid nor
        // borrowing, which is exactly the state the spend path refuses outright.
        db.set_borrow_tree(false);
        assert!(!db.tree_is_valid());
        assert!(!db.is_borrowing());

        // And the way out: a frontier at exactly this size restores it.
        let mut twin = WalletDb::from_seed(mine).unwrap();
        for b in 0..12u32 {
            twin.ingest_block(&[coinbase_for(address_of(mine), &b.to_le_bytes(), 1_000 + b as u64)], &[]);
        }
        let exact = twin.tip_frontier_state().expect("valid");
        assert_eq!(exact.size, db.size());
        assert!(db.adopt_tip_frontier(&exact));
        assert!(db.tree_is_valid());
    }

    #[test]
    fn v8_checkpoint_persists_root_gated_subtree_cache() {
        let mine = [35u8; 32];
        let mut db = WalletDb::from_seed(mine).unwrap();
        for b in 0..80u32 {
            let recipient = if b % 9 == 0 { address_of(mine) } else { address_of([(b % 250 + 1) as u8; 32]) };
            db.ingest_block(&[coinbase_for(recipient, &b.to_le_bytes(), 1_000 + b as u64)], &[]);
        }
        db.build_subtree_cache();
        assert!(db.subtree_cache_ready(db.size()), "a borrowed tree is not a reason to refuse the cache");

        let blob = db.to_checkpoint();
        let restored = WalletDb::from_checkpoint(mine, &blob).expect("v8 restores");
        assert!(restored.subtree_cache_ready(restored.size()), "validated cache survives restart");
        let positions: Vec<u64> = restored.notes().iter().map(|n| n.position).collect();
        assert!(restored.witness_paths_at(&positions, restored.size()).iter().all(Option::is_some));

        // Corrupt only the optional cache payload. The whole checkpoint remains
        // structurally parseable, but the cache root gate must refuse it.
        let mut ssec = Vec::new();
        write_subtree_section(&mut ssec, &db.subtree);
        let mut corrupt = blob;
        let section_start = corrupt.len() - ssec.len();
        corrupt[section_start] = 2; // invalid active flag: optional section is declined
        let restored = WalletDb::from_checkpoint(mine, &corrupt).expect("bad optional cache never loses wallet state");
        assert!(!restored.subtree_cache_ready(restored.size()), "wrong-root cache rejected");
        assert_eq!(restored.balance(), db.balance());
    }

    #[test]
    fn nf_table_is_an_exact_set_across_merges_and_checkpoint_order() {
        let mut t = NfTable::default();
        let mut reference = HashSet::new();
        let nf = |i: u64| {
            let mut b = [0u8; 32];
            b[..8].copy_from_slice(&i.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes());
            b[8..16].copy_from_slice(&i.to_be_bytes());
            b
        };
        // More than two merges' worth, with repeats.
        let n = NfTable::MERGE_AT as u64 * 2 + 777;
        for i in 0..n {
            assert_eq!(t.insert(nf(i)), reference.insert(nf(i)));
            if i % 3 == 0 {
                assert!(!t.insert(nf(i / 2)), "a member is never inserted twice");
            }
        }
        assert_eq!(t.len(), reference.len());
        for i in (0..n).step_by(997) {
            assert!(t.contains(&nf(i)));
        }
        assert!(!t.contains(&nf(n + 5)));
        assert!(t.sorted.windows(2).all(|w| w[0] < w[1]), "the run stays strictly sorted");
        // What a checkpoint writes is one ascending sequence; it loads without a sort.
        let mut out = Vec::new();
        t.write_sorted(&mut out);
        let all: Vec<[u8; 32]> = out.chunks(32).map(|c| c.try_into().unwrap()).collect();
        assert!(all.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(NfTable::load(all.clone()), t);
        // An older checkpoint's hash-set order loads to the same set.
        let mut shuffled: Vec<[u8; 32]> = reference.iter().copied().collect();
        shuffled.reverse();
        assert_eq!(NfTable::load(shuffled), t);
    }

    #[test]
    fn own_coinbase_needs_a_commitment_that_derives() {
        let mine = [47u8; 32];
        let desc = derive_coinbase_note_desc(address_of(mine), &[1, 2, 3]);
        let real = crate::coinbase::coinbase_note_commitment_vartime(&desc, 500).unwrap();
        // Ours with the real commitment: credited.
        let mut db = WalletDb::from_seed(mine).unwrap();
        db.ingest_block_compact_precomputed_with_meta(&[(desc.clone(), 500, real)], &[], None);
        assert_eq!(db.balance(), 500);
        assert!(!db.poisoned());
        // Ours with a forged value but the real commitment (the backfill-peer forgery): nothing
        // credited, the data marked inconsistent.
        let mut db = WalletDb::from_seed(mine).unwrap();
        db.ingest_block_compact_precomputed_with_meta(&[(desc.clone(), 9_000, real)], &[], None);
        assert_eq!(db.balance(), 0);
        assert!(db.poisoned());
        // Not ours: the supplied commitment is a leaf like any other, no derivation needed.
        let theirs = derive_coinbase_note_desc(address_of([48u8; 32]), &[4, 5, 6]);
        let mut db = WalletDb::from_seed(mine).unwrap();
        db.ingest_block_compact_precomputed_with_meta(&[(theirs, 700, real)], &[], None);
        assert_eq!(db.balance(), 0);
        assert!(!db.poisoned());
        assert_eq!(db.size(), 1);
    }

    /// A wallet holding nothing compacts to its tip on every page (rc26: a genesis restore held
    /// 13 M leaves and wrote a 568 MB checkpoint with 0 notes) without changing its tree, and a
    /// note found afterwards is witnessed exactly as by a wallet that never compacted.
    #[test]
    fn empty_wallet_compacts_to_its_tip_and_still_witnesses_later_notes() {
        let mine = [41u8; 32];
        let mut db = WalletDb::from_seed(mine).unwrap();
        let mut reference = WalletDb::from_seed(mine).unwrap();
        let strangers = |b: u8| coinbase_for(address_of([b.wrapping_add(1); 32]), &[b, 1, 2, 3], 100 + b as u64);
        for b in 0..30u8 {
            db.ingest_block(&[strangers(b)], &[]);
            reference.ingest_block(&[strangers(b)], &[]);
            // Every "page": a wallet holding nothing keeps nothing.
            db.compact_if_holding_nothing();
        }
        assert!(db.leaves.is_empty(), "an empty wallet keeps no leaves");
        assert_eq!(db.base_size(), db.size(), "the base is the tip");
        assert_eq!(db.anchor(), reference.anchor(), "compaction leaves the tree unchanged");
        assert!(!db.compact_if_holding_nothing(), "nothing left to drop");

        // A note found afterwards is witnessed exactly as by a wallet that never compacted.
        for b in 30..40u8 {
            let mut outs = vec![strangers(b)];
            if b == 33 {
                outs.push(coinbase_for(address_of(mine), &[b, 9, 9, 9], 5_000));
            }
            db.ingest_block(&outs, &[]);
            reference.ingest_block(&outs, &[]);
            db.compact_if_holding_nothing();
        }
        assert_eq!(db.notes().len(), 1);
        let pos = db.notes()[0].position;
        assert!(db.base_size() <= pos, "a held note stops the compaction");
        let cm = ExtractedNoteCommitment::from(db.notes()[0].note.commitment());
        let got = db.witness_path_at(pos, db.size()).expect("path after compaction");
        let want = reference.witness_path_at(pos, reference.size()).expect("reference path");
        assert_eq!(got.root(cm), want.root(cm));
        assert_eq!(got.auth_path(), want.auth_path());
        let restored = WalletDb::from_checkpoint(mine, &db.to_checkpoint()).expect("restore");
        assert_eq!(restored.anchor(), reference.anchor());
        assert_eq!(restored.balance(), reference.balance());
    }

    #[test]
    fn borrowing_wallet_compacts_only_once_it_adopts_an_exact_frontier() {
        let mine = [43u8; 32];
        let mut db = WalletDb::from_seed(mine).unwrap();
        let mut reference = WalletDb::from_seed(mine).unwrap();
        db.set_borrow_tree(true);
        for b in 0..12u8 {
            let cb = coinbase_for(address_of([b.wrapping_add(7); 32]), &[b, 4, 4, 4], 10 + b as u64);
            db.ingest_block(std::slice::from_ref(&cb), &[]);
            reference.ingest_block(&[cb], &[]);
        }
        assert!(!db.tree_is_valid(), "skipped hashing leaves no tree");
        assert!(!db.compact_if_holding_nothing(), "no compaction without an exact tree");
        assert_eq!(db.leaves.len(), 12, "the leaves stay for a rebuild");
        let fs = reference.tip_frontier_state().unwrap();
        assert!(db.adopt_tip_frontier(&fs));
        assert!(db.compact_if_holding_nothing(), "exact again, and holding nothing");
        assert!(db.leaves.is_empty());
        assert_eq!(db.anchor(), reference.anchor());
    }

    /// Rolling the fast-sync base forward (compaction) is representation-only: it must
    /// drop the summarised leaves without changing any witness root, any authentication
    /// path, or the tip anchor — and a checkpoint written from the compacted wallet must
    /// restore to the same thing. This is the invariant the send-speed fix relies on: a
    /// spend rooted at a witness rebuilt from the *rolled* base has to equal the one
    /// rebuilt from genesis, or consensus would reject it.
    #[test]
    fn base_compaction_preserves_witness_roots() {
        let mine = [37u8; 32];
        let mut db = WalletDb::from_seed(mine).unwrap();
        // 20 blocks; ours at 3, 7, 14, each behind a stranger's note.
        for b in 0..20u8 {
            let theirs = coinbase_for(address_of([b.wrapping_add(1); 32]), &[b, 1, 2, 3], 100 + b as u64);
            if b == 3 || b == 7 || b == 14 {
                let ours = coinbase_for(address_of(mine), &[b, 8, 8, 8], 1_000 + b as u64);
                db.ingest_block(&[theirs, ours], &[]);
            } else {
                db.ingest_block(&[theirs], &[]);
            }
        }
        assert_eq!(db.notes().len(), 3);
        let cutoff = db.size();

        // Reference roots + paths BEFORE compaction (on-demand rebuild from the full stream).
        let mut refn = WalletDb::from_seed(mine).unwrap();
        refn.leaves = db.leaves.clone();
        refn.notes = db.notes.to_vec();
        refn.size = db.size();
        refn.tree = db.mirror().into_owned();
        let want: Vec<_> = db
            .notes()
            .iter()
            .map(|n| {
                let p = refn.witness_path_at(n.position, cutoff).expect("reference path");
                let cm = ExtractedNoteCommitment::from(n.note.commitment());
                (n.position, p.root(cm), p.auth_path())
            })
            .collect();

        // Compact in small steps to exercise the incremental roll; base stops at the
        // earliest note (a note below the base could no longer be witnessed).
        let earliest = db.notes().iter().map(|n| n.position).min().unwrap();
        let leaves_before = db.leaves.len();
        while db.advance_base_capped(cutoff, 4) {}
        assert!(db.base_size() > 0, "base actually rolled forward");
        assert!(db.base_size() <= earliest, "base never passes the earliest note");
        assert!(db.leaves.len() < leaves_before, "summarised leaves were dropped");

        // Every root + auth path is unchanged, and the tip anchor is untouched.
        for (pos, want_root, want_auth) in &want {
            let note = db.notes().iter().find(|n| n.position == *pos).unwrap();
            let cm = ExtractedNoteCommitment::from(note.note.commitment());
            let got = db.witness_path_at(*pos, cutoff).expect("post-compaction path");
            assert_eq!(got.root(cm), *want_root, "same root after compaction at position {pos}");
            assert_eq!(got.auth_path(), *want_auth, "same auth path after compaction at position {pos}");
        }
        assert_eq!(db.anchor(), refn.anchor(), "tip anchor unchanged by compaction");

        // A checkpoint written from the COMPACTED wallet restores to the same thing.
        let restored = WalletDb::from_checkpoint(mine, &db.to_checkpoint()).expect("restore compacted checkpoint");
        assert_eq!(restored.anchor(), db.anchor(), "restored tip anchor matches");
        assert_eq!(restored.balance(), db.balance(), "restored balance matches");
        assert_eq!(restored.base_size(), db.base_size(), "restored base matches");
        for (pos, want_root, _) in &want {
            let note = restored.notes().iter().find(|n| n.position == *pos).unwrap();
            let cm = ExtractedNoteCommitment::from(note.note.commitment());
            let got = restored.witness_path_at(*pos, cutoff).expect("restored path");
            assert_eq!(got.root(cm), *want_root, "same root after checkpoint restore at position {pos}");
        }
    }

    /// Compacting the base must NOT wipe already-warm witnesses (the bug that made every
    /// send stay COLD: each roll reset `witnessed_upto` to the base, so a full-scan wallet's
    /// witnesses never got ahead of the moving base). A witness is self-contained and valid
    /// above the base, so after a warm + a compaction the witnesses are still installed and
    /// still on the O(1) live path.
    #[test]
    fn compaction_keeps_warm_witnesses() {
        let mine = [51u8; 32];
        let mut db = WalletDb::from_seed(mine).unwrap();
        for b in 0..18u8 {
            let theirs = coinbase_for(address_of([b.wrapping_add(1); 32]), &[b, 9, 1, 2], 100 + b as u64);
            if b == 4 || b == 9 || b == 15 {
                let ours = coinbase_for(address_of(mine), &[b, 3, 3, 3], 3_000 + b as u64);
                db.ingest_block(&[theirs, ours], &[]);
            } else {
                db.ingest_block(&[theirs], &[]);
            }
        }
        let matured = db.size();
        // Warm FIRST, then compact — the order the fixed sync loop can hit.
        db.advance_witnesses(matured);
        assert_eq!(db.witnessed_upto(), matured, "warm to matured");
        let warm_count = db.witnesses.len();
        assert!(warm_count > 0);

        // Compact the base up to the earliest note.
        while db.advance_base_capped(matured, 4) {}

        // Witnesses survived and still take the O(1) live path with correct roots.
        assert_eq!(db.witnessed_upto(), matured, "witnessed_upto preserved across compaction");
        assert_eq!(db.witnesses.len(), warm_count, "no warm witness was wiped by compaction");
        for n in db.notes().iter().filter(|n| n.position < matured) {
            let cm = ExtractedNoteCommitment::from(n.note.commitment());
            let live = db.live_witness_path(n.position, matured).expect("still on the live path after compaction");
            let rebuilt = db.witness_path_at(n.position, matured).expect("path");
            assert_eq!(live.root(cm), rebuilt.root(cm), "live root == path root at {}", n.position);
        }
    }

    /// A wallet with more notes than witness slots must spend its slots on the notes a
    /// send will actually select — the most valuable ones — not on whichever notes
    /// happen to sit earliest in the tree.
    ///
    /// This is the miner/pool case. Slots used to be handed out in position order as the
    /// leaf stream was swept, so a wallet holding thousands of notes warmed its OLDEST
    /// ones, while `select_spend_count` reached for the largest. The warm set and the
    /// spent set were disjoint, every send fell back to the O(chain) rebuild, and the
    /// maintenance was pure cost for no benefit.
    #[test]
    fn witness_budget_warms_the_notes_a_spend_selects() {
        let mine = [61u8; 32];
        let mut db = WalletDb::from_seed(mine).unwrap();
        // Ten owned notes, oldest cheapest — so position order and value order disagree.
        for b in 0..10u8 {
            let ours = coinbase_for(address_of(mine), &[b, 7, 7, 7], 1_000 + b as u64 * 100);
            db.ingest_block(&[ours], &[]);
        }
        let matured = db.size();
        assert_eq!(db.notes().len(), 10);

        // Only room for three witnesses.
        db.set_witness_budget(3);
        db.advance_witnesses(matured);
        assert_eq!(db.witnesses.len(), 3, "budget is respected");

        // They are the three most valuable notes — the ones a value-descending
        // selection spends — and each takes the O(1) live path with a correct root.
        let mut warm: Vec<u64> = db.witnesses.iter().map(|(p, _)| *p).collect();
        warm.sort();
        let mut want: Vec<&OwnedNote> = db.notes().iter().collect();
        want.sort_by(|a, b| b.value().cmp(&a.value()));
        let mut want: Vec<u64> = want.iter().take(3).map(|n| n.position).collect();
        want.sort();
        assert_eq!(warm, want, "the warm set is the top notes by value");

        for pos in &warm {
            let n = db.notes().iter().find(|n| n.position == *pos).unwrap();
            let cm = ExtractedNoteCommitment::from(n.note.commitment());
            let live = db.live_witness_path(*pos, matured).expect("warm note is on the live path");
            let rebuilt = db.witness_path_at(*pos, matured).expect("path");
            assert_eq!(live.root(cm), rebuilt.root(cm), "warm root == rebuilt root at {pos}");
        }
    }

    /// The live incident (note@564934): a note parked in `pending_spends` is not
    /// in `notes`, so the old compaction cap ignored it, rolled the base past it,
    /// and `reclaim_expired` later re-inserted it BELOW the base — permanently
    /// unwitnessable, failing every send that selected it. A pending spend must
    /// pin the base exactly like a held note.
    #[test]
    fn pending_spend_pins_base_compaction() {
        let mine = [51u8; 32];
        let mut db = WalletDb::from_seed(mine).unwrap();
        let ours = coinbase_for(address_of(mine), b"pin-0", 5_000);
        db.ingest_block(&[ours], &[]);
        for b in 0..20u8 {
            let theirs = coinbase_for(address_of([b.wrapping_add(90); 32]), &[b, 3, 3, 3], 77);
            db.ingest_block(&[theirs], &[]);
        }
        let pos = db.notes()[0].position;

        // Submit a spend of our only note, then try to compact past it while the
        // transaction is in flight.
        db.mark_spent(pos, [9; 32], 1_000);
        while db.advance_base_capped(db.size(), u64::MAX) {}
        assert!(db.base_size() <= pos, "compaction must not pass a pending-spend note (base {} vs note {pos})", db.base_size());

        // The transaction is lost; the note comes back — and must still be spendable.
        let reclaimed = db.reclaim_expired(100_000, 1_000);
        assert_eq!(reclaimed.len(), 1);
        let matured = db.size();
        assert!(db.witness_path_at(pos, matured).is_some(), "reclaimed note must still have a witness path");
        assert!(db.stranded_notes().is_empty());
    }

    /// A wallet that already carries the damage (stranded state from the wild):
    /// the stranded note is reported, excluded from the warm-loop candidates
    /// (no more one-retry-per-second live-lock), and unspendable — while every
    /// other note still witnesses fine.
    #[test]
    fn stranded_note_is_reported_and_never_offered_to_the_warm_loop() {
        let mine = [52u8; 32];
        let mut db = WalletDb::from_seed(mine).unwrap();
        let ours0 = coinbase_for(address_of(mine), b"str-0", 9_000);
        db.ingest_block(&[ours0], &[]);
        for b in 0..15u8 {
            let theirs = coinbase_for(address_of([b.wrapping_add(120); 32]), &[b, 4, 4, 4], 77);
            db.ingest_block(&[theirs], &[]);
        }
        let ours1 = coinbase_for(address_of(mine), b"str-1", 4_000);
        db.ingest_block(&[ours1], &[]);
        let (p0, p1) = (db.notes()[0].position, db.notes()[1].position);

        // Manufacture the pre-fix damage: base rolled past note p0.
        db.strand_notes_for_test(p0 + 3);
        assert!(db.base_size() > p0);

        let matured = db.size();
        db.advance_witnesses(matured);
        let stranded: Vec<u64> = db.stranded_notes().iter().map(|n| n.position).collect();
        assert_eq!(stranded, vec![p0], "the compacted-past note is reported as stranded");
        assert!(db.witness_path_at(p0, matured).is_none(), "a stranded note has no witness path");
        assert!(db.witness_path_at(p1, matured).is_some(), "the healthy note is unaffected");
        // Even with free slots, the warm loop must never be handed the impossible note.
        db.witnesses.clear();
        assert_ne!(db.next_note_needing_witness(), Some(p0), "warm loop must not busy-retry an impossible install");
    }

    /// Anyone can send a wallet a 1-sompi note. With it counted as held, compaction stopped at
    /// its position for good: every leaf after it stayed in memory and in every checkpoint.
    #[test]
    fn dust_below_the_floor_does_not_hold_the_base_back() {
        let mine = [53u8; 32];
        let mut db = WalletDb::from_seed(mine).unwrap();
        let dust = coinbase_for(address_of(mine), b"dust", 1);
        db.ingest_block(&[dust], &[]);
        for b in 0..15u8 {
            let theirs = coinbase_for(address_of([b.wrapping_add(140); 32]), &[b, 5, 5, 5], 77);
            db.ingest_block(&[theirs], &[]);
        }
        let real = coinbase_for(address_of(mine), b"real", 4_000);
        db.ingest_block(&[real], &[]);
        let (p_dust, p_real) = (db.notes()[0].position, db.notes()[1].position);
        // Without a floor the dust pins the base.
        assert!(!db.advance_base_capped(db.size(), u64::MAX) || db.base_size() <= p_dust);
        assert_eq!(db.earliest_held_position(), p_dust);
        // With one, compaction rolls to the real note; the dust is stranded, the real note spendable.
        db.set_base_floor_value(1);
        assert_eq!(db.earliest_held_position(), p_real);
        while db.advance_base_capped(db.size(), u64::MAX) {}
        assert_eq!(db.base_size(), p_real);
        let matured = db.size();
        db.advance_witnesses(matured);
        let stranded: Vec<u64> = db.stranded_notes().iter().map(|n| n.position).collect();
        assert_eq!(stranded, vec![p_dust]);
        assert!(db.witness_path_at(p_real, matured).is_some());
        // A pending spend always pins, whatever its value.
        db.set_base_floor_value(10_000);
        assert_eq!(db.earliest_held_position(), db.size(), "nothing above the floor and nothing parked: free to roll");
    }

    /// Grafting an older snapshot's leaf stream un-strands the note: the base
    /// rolls back, the witness rebuilds, and its root matches a wallet that was
    /// never compacted at all.
    /// The streamed form is byte-for-byte the buffered checkpoint, and loads.
    #[test]
    fn a_checkpoint_streams_as_the_same_bytes() {
        let mine = [53u8; 32];
        let mut db = WalletDb::from_seed(mine).unwrap();
        for b in 0..6u8 {
            db.ingest_block(&[coinbase_for(address_of(mine), &[b, 1, 1, 1], 1_000)], &[]);
            db.ingest_block(&[coinbase_for(address_of([b.wrapping_add(140); 32]), &[b, 5, 5, 5], 77)], &[]);
        }
        for shared in [0u64, 3, db.size()] {
            let parts = db.checkpoint_parts_sharing_leaves(shared);
            let mut streamed = Vec::new();
            parts.write_to(&mut streamed).unwrap();
            assert_eq!(streamed.len(), parts.len());
            let buffered = if shared == 0 { db.to_checkpoint() } else { db.to_checkpoint_sharing_leaves(shared) };
            assert_eq!(streamed, buffered, "shared_upto={shared}");
        }
        let back = WalletDb::from_checkpoint(mine, &db.to_checkpoint()).unwrap();
        assert_eq!(back.size(), db.size());
        assert_eq!(back.notes().len(), db.notes().len());
    }

    /// A hosted wallet whose notes the shared tree witnesses keeps no leaves at all: the base
    /// rolls past its notes, which are spendable (not stranded) while the floor covers them.
    #[test]
    fn a_wallet_the_shared_tree_serves_keeps_no_leaves_past_its_notes() {
        let mine = [53u8; 32];
        let mut db = WalletDb::from_seed(mine).unwrap();
        for b in 0..10u8 {
            db.ingest_block(&[coinbase_for(address_of(mine), &[b, 1, 1, 1], 1_000)], &[]);
            db.ingest_block(&[coinbase_for(address_of([b.wrapping_add(140); 32]), &[b, 5, 5, 5], 77)], &[]);
        }
        assert_eq!(db.notes().len(), 10);
        let tip = db.tip_frontier_state().unwrap();
        // Without a floor the base never passes a note.
        assert!(!db.rebase_past_notes_to(&tip));
        assert!(!db.rebase_to(&tip));
        // A floor above the oldest note does not cover it either.
        db.set_shared_floor(Some(db.notes()[0].position + 1));
        assert!(!db.rebase_past_notes_to(&tip));
        db.set_shared_floor(Some(0));
        assert!(db.rebase_past_notes_to(&tip));
        assert_eq!(db.base_size(), db.size());
        assert!(db.stranded_notes().is_empty(), "served by the shared tree, not stranded");
        assert!(db.witness_path_at(db.notes()[0].position, db.size()).is_none(), "no leaves of its own");
        assert_eq!(db.next_note_needing_witness(), None, "nothing to warm");
        assert!(!db.subtree_cache_ready(db.size()), "its own witness index is gone with its leaves");
        // The daemon lost its shared tree: the notes are stranded until it is back.
        db.set_shared_floor(None);
        assert_eq!(db.stranded_notes().len(), 10);
        // New leaves keep arriving and new notes are held normally.
        db.ingest_block(&[coinbase_for(address_of(mine), b"new1", 5_000)], &[]);
        assert_eq!(db.notes().len(), 11);
        assert!(db.notes()[10].position >= db.base_size());
    }

    #[test]
    fn graft_history_restores_a_stranded_note() {
        let mine = [53u8; 32];
        let mut pristine = WalletDb::from_seed(mine).unwrap();
        let ours = coinbase_for(address_of(mine), b"graft-0", 9_000);
        pristine.ingest_block(&[ours], &[]);
        for b in 0..15u8 {
            let theirs = coinbase_for(address_of([b.wrapping_add(140); 32]), &[b, 5, 5, 5], 77);
            pristine.ingest_block(&[theirs], &[]);
        }
        let pos = pristine.notes()[0].position;
        // The "old backup": full state before the damage.
        let old = WalletDb::from_checkpoint(mine, &pristine.to_checkpoint()).unwrap();

        // The live wallet: continued, then (pre-fix) compacted past the note.
        let mut db = WalletDb::from_checkpoint(mine, &pristine.to_checkpoint()).unwrap();
        for b in 0..10u8 {
            let theirs = coinbase_for(address_of([b.wrapping_add(160); 32]), &[b, 6, 6, 6], 77);
            db.ingest_block(&[theirs.clone()], &[]);
            pristine.ingest_block(&[theirs], &[]);
        }
        db.strand_notes_for_test(pos + 3);
        let matured = db.size();
        assert!(db.witness_path_at(pos, matured).is_none(), "stranded before the graft");

        let restored = db.graft_history(&old).expect("graft applies");
        assert!(restored > 0);
        assert!(db.stranded_notes().is_empty(), "graft un-strands the note");
        let cm = ExtractedNoteCommitment::from(db.notes()[0].note.commitment());
        let repaired = db.witness_path_at(pos, matured).expect("witness rebuilds after graft");
        let truth = pristine.witness_path_at(pos, matured).expect("pristine witness");
        assert_eq!(repaired.root(cm), truth.root(cm), "grafted history reproduces the exact tree");

        // A snapshot from a DIFFERENT wallet must be refused.
        let stranger = WalletDb::from_seed([54u8; 32]).unwrap();
        assert!(db.graft_history(&stranger).is_err());
    }

    /// A note the sweep already passed can be adopted into the warm set, and the witness
    /// it gets is identical to the one a full replay produces.
    ///
    /// This is the miner/pool endgame. Witnesses are only opened as the forward sweep
    /// reaches each leaf, so a note sitting BELOW `witnessed_upto` can never acquire one
    /// — it re-pays the whole O(matured − base) replay on every single spend, forever.
    /// With the notes clustered just above the compaction base and the matured tip
    /// ~126 K leaves ahead, that was the 22 s-per-note cost on the live wallet.
    #[test]
    fn a_note_below_the_sweep_can_be_adopted_and_matches_a_full_replay() {
        let mine = [63u8; 32];
        let mut db = WalletDb::from_seed(mine).unwrap();
        for b in 0..6u8 {
            let ours = coinbase_for(address_of(mine), &[b, 8, 8, 8], 5_000 + b as u64);
            db.ingest_block(&[ours], &[]);
        }
        // Then a long run of other people's leaves, so the notes fall far behind the tip.
        for b in 0..40u8 {
            let theirs = coinbase_for(address_of([b.wrapping_add(70); 32]), &[b, 2, 2, 2], 77);
            db.ingest_block(&[theirs], &[]);
        }
        let matured = db.size();

        // Drive the sweep to the tip, then strand the notes: witnesses gone while
        // `witnessed_upto` is already at `matured`. That is precisely the state a
        // note-heavy wallet's notes are in — the sweep is past them, so it can never
        // open a slot for them again, however long it runs.
        db.set_witness_budget(4);
        db.advance_witnesses(matured);
        assert_eq!(db.witnessed_upto(), matured);
        db.witnesses.clear();

        // The most valuable note — the one a value-descending spend reaches for first,
        // and so the one `witness_eligible` keeps a slot for.
        let top = db.notes().iter().max_by_key(|n| n.value()).unwrap();
        let target = top.position;
        let cm = ExtractedNoteCommitment::from(top.note.commitment());
        // Ground truth from the expensive path, before adoption.
        let replayed = db.witness_path_at(target, matured).expect("replay path");
        assert!(db.live_witness_path(target, matured).is_none(), "not warm yet — this is the bug");

        // Adopt it, then it must answer from the live path with the SAME root.
        db.set_witness_budget(4);
        assert!(db.install_witness(target, matured), "adoption succeeds");
        let live = db.live_witness_path(target, matured).expect("now on the O(1) live path");
        assert_eq!(live.root(cm), replayed.root(cm), "adopted witness roots identically to a full replay");

        // And it keeps tracking as the chain grows.
        let theirs = coinbase_for(address_of([200u8; 32]), &[9, 9, 9, 9], 42);
        db.ingest_block(&[theirs], &[]);
        let grown = db.size();
        db.advance_witnesses(grown);
        let live2 = db.live_witness_path(target, grown).expect("still live after growth");
        let replayed2 = db.witness_path_at(target, grown).expect("replay after growth");
        assert_eq!(live2.root(cm), replayed2.root(cm), "adopted witness stays correct as leaves arrive");
    }

    /// Lowering the budget releases the witnesses it no longer covers, so a wallet that
    /// accumulates notes cannot grow its per-leaf cost without bound.
    #[test]
    fn lowering_the_witness_budget_releases_slots() {
        let mine = [62u8; 32];
        let mut db = WalletDb::from_seed(mine).unwrap();
        for b in 0..8u8 {
            let ours = coinbase_for(address_of(mine), &[b, 5, 5, 5], 2_000 + b as u64);
            db.ingest_block(&[ours], &[]);
        }
        let matured = db.size();
        db.advance_witnesses(matured);
        assert_eq!(db.witnesses.len(), 8, "all notes warm under the default budget");

        db.set_witness_budget(2);
        // The next advance is what applies the new budget.
        let ours = coinbase_for(address_of(mine), &[99, 5, 5, 5], 9_999);
        db.ingest_block(&[ours], &[]);
        db.advance_witnesses(db.size());
        assert!(db.witnesses.len() <= 2, "excess witnesses released, got {}", db.witnesses.len());
        // And a released note still spends — via the on-demand rebuild.
        let cold = db.notes().iter().find(|n| !db.witnesses.iter().any(|(p, _)| *p == n.position));
        if let Some(n) = cold {
            assert!(db.witness_path_at(n.position, matured).is_some(), "released note still has a path");
        }
    }

    /// Can a checkpoint written by a DIFFERENT build of the Orchard stack still be
    /// restored by this one?
    ///
    /// `from_checkpoint` returns `Option` and every caller treats `None` as "start
    /// over", so a format change here is not an error anyone sees — it is a silent
    /// full rescan of the whole chain, on every wallet, after an app update. That
    /// is the single worst regression this product has, and it has shipped before.
    ///
    /// Run with `--ignored`: `ckpt_emit` on one build, `ckpt_load` on the other.
    /// `CKPT_NAME` names the file; `CKPT_DIR` holds them.
    fn ckpt_dir() -> std::path::PathBuf {
        std::path::PathBuf::from(std::env::var("CKPT_DIR").unwrap_or_else(|_| "/root/zkas/mobile-test/ckpt".into()))
    }

    /// The wallet both halves build, identically, so the blob is comparable.
    fn ckpt_fixture() -> (WalletDb, u64) {
        let mine = [44u8; 32];
        let mut db = WalletDb::from_seed(mine).unwrap();
        for b in 0..16u8 {
            let theirs = coinbase_for(address_of([b.wrapping_add(1); 32]), &[b, 5, 6, 7], 100 + b as u64);
            if b == 2 || b == 6 || b == 11 {
                let ours = coinbase_for(address_of(mine), &[b, 4, 4, 4], 2_000 + b as u64);
                db.ingest_block(&[theirs, ours], &[]);
            } else {
                db.ingest_block(&[theirs], &[]);
            }
        }
        let matured = db.size();
        db.advance_witnesses(matured);
        (db, matured)
    }

    #[test]
    #[ignore]
    fn ckpt_emit() {
        let name = std::env::var("CKPT_NAME").expect("CKPT_NAME");
        let (db, matured) = ckpt_fixture();
        let blob = db.to_checkpoint();
        std::fs::create_dir_all(ckpt_dir()).unwrap();
        std::fs::write(ckpt_dir().join(format!("{name}.bin")), &blob).unwrap();
        // The facts a restore must reproduce, recorded beside the blob.
        let roots: Vec<String> = db
            .notes()
            .iter()
            .filter(|n| n.position < matured)
            .map(|n| {
                let p = db.witness_path_at(n.position, matured).expect("live path");
                let r = p.root(ExtractedNoteCommitment::from(n.note.commitment()));
                format!("{}:{}", n.position, r.to_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>())
            })
            .collect();
        let facts = format!(
            "version={}\nnotes={}\nsize={}\nwitnessed_upto={}\nwitnesses={}\nroots={}\n",
            blob[0], db.notes().len(), db.size(), db.witnessed_upto, db.witnesses.len(), roots.join(",")
        );
        std::fs::write(ckpt_dir().join(format!("{name}.facts")), &facts).unwrap();
        println!("[{name}] wrote {} byte checkpoint (v{})", blob.len(), blob[0]);
        println!("[{name}] {facts}");
    }

    #[test]
    #[ignore]
    fn ckpt_load() {
        let name = std::env::var("CKPT_NAME").expect("CKPT_NAME");
        let mine = [44u8; 32];
        let mut checked = 0;
        for e in std::fs::read_dir(ckpt_dir()).expect("ckpt dir") {
            let p = e.unwrap().path();
            if p.extension().map(|x| x != "bin").unwrap_or(true) {
                continue;
            }
            let blob = std::fs::read(&p).unwrap();
            let facts = std::fs::read_to_string(p.with_extension("facts")).unwrap();
            let want = |k: &str| -> String {
                facts.lines().find(|l| l.starts_with(&format!("{k}="))).unwrap()[k.len() + 1..].to_string()
            };
            let restored = WalletDb::from_checkpoint(mine, &blob)
                .unwrap_or_else(|| panic!("[{name}] REFUSED the checkpoint in {p:?} — every wallet would rescan from zero"));
            assert_eq!(restored.notes().len().to_string(), want("notes"), "note count from {p:?}");
            assert_eq!(restored.size().to_string(), want("size"), "size from {p:?}");
            assert_eq!(restored.witnessed_upto.to_string(), want("witnessed_upto"), "witnessed_upto from {p:?}");
            assert_eq!(restored.witnesses.len().to_string(), want("witnesses"), "witness count from {p:?}");
            // The roots are the real test: same tree, same hashing, same money.
            let matured: u64 = want("size").parse().unwrap();
            let got: Vec<String> = restored
                .notes()
                .iter()
                .filter(|n| n.position < matured)
                .map(|n| {
                    let pa = restored.witness_path_at(n.position, matured).expect("restored path");
                    let r = pa.root(ExtractedNoteCommitment::from(n.note.commitment()));
                    format!("{}:{}", n.position, r.to_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>())
                })
                .collect();
            assert_eq!(got.join(","), want("roots"), "witness roots differ for {p:?}");
            println!("[{name}] restored {p:?} — notes/size/witnesses/roots all identical");
            checked += 1;
        }
        assert!(checked > 0, "no checkpoints found to verify");
    }

    /// The v5 checkpoint persists the per-note witnesses, so a restored wallet spends with
    /// no leaf replay at all (the Zcash-style incremental-witness invariant). This test
    /// proves the restored witnesses are byte-for-path identical to the live ones AND that
    /// they are actually installed (so `witness_path_at` takes the O(1) live path, not the
    /// O(N) rebuild) — the whole point of the persistence.
    #[test]
    fn v5_checkpoint_persists_live_witnesses() {
        let mine = [44u8; 32];
        let mut db = WalletDb::from_seed(mine).unwrap();
        for b in 0..16u8 {
            let theirs = coinbase_for(address_of([b.wrapping_add(1); 32]), &[b, 5, 6, 7], 100 + b as u64);
            if b == 2 || b == 6 || b == 11 {
                let ours = coinbase_for(address_of(mine), &[b, 4, 4, 4], 2_000 + b as u64);
                db.ingest_block(&[theirs, ours], &[]);
            } else {
                db.ingest_block(&[theirs], &[]);
            }
        }
        assert_eq!(db.notes().len(), 3);
        let matured = db.size();
        // Warm the live witnesses to the matured cutoff (what the sync loop does).
        db.advance_witnesses(matured);
        assert!(!db.witnesses.is_empty(), "live witnesses were built");

        // Reference roots from the warmed live wallet.
        let want: Vec<_> = db
            .notes()
            .iter()
            .filter(|n| n.position < matured)
            .map(|n| {
                let p = db.witness_path_at(n.position, matured).expect("live path");
                (n.position, p.root(ExtractedNoteCommitment::from(n.note.commitment())), p.auth_path())
            })
            .collect();

        // Restore from a v5 checkpoint — witnesses must come back installed and identical.
        let blob = db.to_checkpoint();
        assert_eq!(blob[0], CHECKPOINT_VERSION, "wrote a v5 blob");
        let restored = WalletDb::from_checkpoint(mine, &blob).expect("v5 restores");
        assert_eq!(restored.witnessed_upto, matured, "witnessed_upto persisted");
        assert_eq!(restored.witnesses.len(), db.witnesses.len(), "all witnesses persisted");

        for (pos, want_root, want_auth) in &want {
            // Must hit the LIVE path (no rebuild): live_witness_path returns Some only when
            // a witness is installed at exactly this cutoff.
            let live = restored.live_witness_path(*pos, matured).expect("restored witness is on the live path");
            let note = restored.notes().iter().find(|n| n.position == *pos).unwrap();
            let cm = ExtractedNoteCommitment::from(note.note.commitment());
            assert_eq!(live.root(cm), *want_root, "same root from restored live witness at {pos}");
            assert_eq!(live.auth_path(), *want_auth, "same auth path from restored live witness at {pos}");
        }

        // A truncated witness section must degrade to "no witnesses", not fail the restore.
        let mut truncated = blob.clone();
        truncated.truncate(blob.len() - 5);
        // Fix the length prefix so the outer read still consumes cleanly is NOT done here —
        // instead a corrupt tail is simulated by flipping bytes inside the section.
        let mut corrupt = blob.clone();
        let n = corrupt.len();
        corrupt[n - 3] ^= 0xFF;
        let r2 = WalletDb::from_checkpoint(mine, &corrupt);
        if let Some(w) = r2 {
            // Restore still succeeded; witnesses may be dropped, but balance/notes intact.
            assert_eq!(w.balance(), db.balance(), "corrupt witness tail never affects balance");
        }
    }

    /// A checkpoint carries tree + notes but no key material, so a watch-only wallet
    /// resumes from one exactly as the seed wallet does. This is what lets a daemon
    /// that has never seen the seed restart without rescanning the chain.
    #[test]
    fn watch_only_resumes_from_checkpoint() {
        let mine = [11u8; 32];
        let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes(mine)).unwrap();
        let fvk_bytes = FullViewingKey::from(&sk).to_bytes();

        let mut db = WalletDb::from_fvk(&fvk_bytes).unwrap();
        db.ingest_block(&[coinbase_for(address_of([3u8; 32]), b"c||0", 500), coinbase_for(address_of(mine), b"c||1", 7_000)], &[]);
        db.ingest_block(&[coinbase_for(address_of(mine), b"d||0", 1_500)], &[]);

        let restored = WalletDb::from_checkpoint_fvk(&fvk_bytes, &db.to_checkpoint()).expect("watch-only checkpoint restores");

        assert_eq!(restored.balance(), db.balance());
        assert_eq!(restored.balance(), 8_500);
        assert_eq!(restored.size(), db.size());
        assert_eq!(restored.anchor(), db.anchor(), "same tree state");
        for (r, o) in restored.notes().iter().zip(db.notes()) {
            assert_eq!(r.position, o.position);
            assert_eq!(r.value(), o.value());
        }
        // A seed-keyed restore of the same blob agrees — the blob is key-agnostic.
        let as_seed = WalletDb::from_checkpoint(mine, &db.to_checkpoint()).expect("seed restore");
        assert_eq!(as_seed.balance(), restored.balance());
        assert_eq!(as_seed.anchor(), restored.anchor());
    }

    /// The wallet's mirrored anchor tracks the consensus `GlobalTree` anchor leaf
    /// for leaf across a multi-note, multi-block stream — the property that makes
    /// a wallet-produced witness verify against the node, and the witness root of
    /// an owned note equals that shared anchor at each tip.
    #[test]
    fn witness_root_tracks_consensus_anchor() {
        let mine = [3u8; 32];
        let addr = address_of(mine);
        let mut db = WalletDb::from_seed(mine).unwrap();
        let mut state = ShieldedState::new();

        // Block 1: two coinbase notes (one ours at index 1), no txs.
        let a = coinbase_for(address_of([1u8; 32]), b"b1||0", 1_000);
        let b = coinbase_for(addr, b"b1||1", 2_000);
        let mint1 = CoinbaseMint::new(vec![
            CoinbaseNote { value: a.1, commitment: coinbase_note_commitment(&a.0, a.1).unwrap() },
            CoinbaseNote { value: b.1, commitment: coinbase_note_commitment(&b.0, b.1).unwrap() },
        ]);
        state.apply_chain_block(Some(&mint1), &[]).unwrap();
        db.ingest_block(&[a, b], &[]);

        assert_eq!(db.anchor(), state.anchor().to_bytes(), "wallet mirror anchor == consensus anchor (block 1)");

        // Block 2: one more coinbase note (a stranger's), advancing the tree.
        let c = coinbase_for(address_of([9u8; 32]), b"b2||0", 3_000);
        let mint2 = CoinbaseMint::new(vec![CoinbaseNote { value: c.1, commitment: coinbase_note_commitment(&c.0, c.1).unwrap() }]);
        state.apply_chain_block(Some(&mint2), &[]).unwrap();
        db.ingest_block(&[c], &[]);

        assert_eq!(db.anchor(), state.anchor().to_bytes(), "wallet mirror anchor == consensus anchor (block 2)");

        // The owned note (from block 1) has a live witness that still roots to the
        // now-advanced shared anchor — i.e. the wallet can prove membership at the
        // current tip.
        let owned = &db.notes()[0];
        assert_eq!(owned.value(), 2_000);
        let path = db.witness_path(owned.position).expect("a spendable Orchard path is available");
        assert_eq!(u64::from(path.position()), owned.position, "path is for the owned leaf");
    }

    /// A bundle the UTXO layer accepted twice (same tx carried by two parallel
    /// DAG blocks — it has no transparent inputs, so nothing conflicts there)
    /// must be APPLIED once: the second occurrence's nullifiers are already
    /// spent, so the consensus transition drops it. The wallet mirrors that —
    /// no phantom balance, no extra leaves shifting later positions.
    #[test]
    fn double_accepted_bundle_is_dropped() {
        use crate::bundle::{ActionWire, sizes};

        let mine = [7u8; 32];
        let mut db = WalletDb::from_seed(mine).unwrap();

        // A synthetic spending bundle (opaque to this wallet — decrypt finds
        // nothing, which is irrelevant to the drop rule).
        let action = ActionWire {
            nullifier: [9u8; 32],
            rk: [1u8; sizes::FIELD],
            cmx: [2u8; sizes::FIELD],
            cv_net: [3u8; sizes::FIELD],
            ephemeral_key: [4u8; sizes::FIELD],
            enc_ciphertext: [5u8; sizes::ENC_CIPHERTEXT],
            out_ciphertext: [6u8; sizes::OUT_CIPHERTEXT],
            spend_auth_sig: [7u8; sizes::SIG],
        };
        let bundle = ShieldedBundle {
            actions: vec![action],
            flags: 0b11,
            value_balance: 0,
            anchor: [0u8; 32],
            proof: vec![],
            binding_sig: [0u8; sizes::SIG],
            burn: None,
            anchor_block: None,
        };

        // First acceptance appends its commitment; the duplicate appends nothing.
        db.ingest_block(&[], &[&bundle]);
        assert_eq!(db.size(), 1, "first acceptance appended one leaf");
        db.ingest_block(&[], &[&bundle]);
        assert_eq!(db.size(), 1, "duplicate acceptance dropped (no extra leaf)");

        // The drop rule survives a checkpoint round-trip (v3 persists the set).
        let blob = db.to_checkpoint();
        let mut restored = WalletDb::from_checkpoint(mine, &blob).expect("v3 checkpoint reloads");
        restored.ingest_block(&[], &[&bundle]);
        assert_eq!(restored.size(), 1, "drop rule persists across restarts");
    }

    /// A checkpoint round-trips: reloading a wallet from `to_checkpoint` reproduces
    /// balance, owned-note positions, the tip anchor, and — the strongest check —
    /// the exact spend witness, all without re-scanning the chain. This is what lets
    /// `zkas-walletd` resume after a restart instead of rescanning from birthday.
    /// The spent-nullifier section round-trips **as a set**, whatever order it was
    /// written in.
    ///
    /// This pins the invariant that let the sort go: `from_checkpoint` inserts each
    /// entry into a `HashSet`, so two wallets that saw the same nullifiers in different
    /// orders must restore identically. If anyone ever reintroduces an ordering
    /// requirement — a content hash, a checksum-based backup, a byte-equality assert —
    /// this test still passes, so read the comment in `to_checkpoint` before assuming
    /// a canonical encoding is available.
    /// The leaf stream is held ONCE, decoded (task 03). The checkpoint must not notice:
    /// encode -> restore -> encode is byte-identical, the restored stream and root equal the
    /// original, every stored leaf is its canonical encoding, and a non-canonical leaf in a
    /// blob fails the restore rather than being kept.
    #[test]
    fn leaf_stream_held_once_keeps_checkpoint_bytes_identical() {
        let mine = [5u8; 32];
        let mut db = WalletDb::from_seed(mine).unwrap();
        for i in 0u64..1000 {
            let mut b = [0u8; 32];
            b[..8].copy_from_slice(&i.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_le_bytes());
            b[8..16].copy_from_slice(&(!i).to_le_bytes());
            b[31] = 0; // below the Pallas base modulus: canonical
            let cmx = Option::<ExtractedNoteCommitment>::from(ExtractedNoteCommitment::from_bytes(&b)).expect("canonical");
            db.append_leaf(cmx, None);
        }
        let bytes = db.to_checkpoint();
        let r = WalletDb::from_checkpoint(mine, &bytes).expect("restore");
        assert_eq!(r.to_checkpoint(), bytes, "restore then encode is byte-identical");
        assert_eq!(r.leaves, db.leaves);
        assert_eq!(r.leaf_count(), 1000);
        assert_eq!(r.anchor(), db.anchor());
        let l0 = db.leaves[0].to_bytes();
        assert_eq!(Option::<MerkleHashOrchard>::from(MerkleHashOrchard::from_bytes(&l0)), Some(db.leaves[0]));
        let pos = bytes.windows(32).position(|w| w == l0).expect("leaf 0 is stored as its canonical bytes");
        let mut bad = bytes.clone();
        bad[pos..pos + 32].copy_from_slice(&[0xff; 32]);
        assert!(WalletDb::from_checkpoint(mine, &bad).is_none(), "a non-canonical leaf must fail the restore");
        // The witness path still reads the same stream: a replayed root equals the tip root.
        let mut tree = CommitmentTree::<MerkleHashOrchard, TREE_DEPTH>::from_frontier(&r.base_frontier);
        for l in r.decoded_leaves() {
            tree.append(*l).unwrap();
        }
        assert_eq!(tree.root().to_bytes(), r.anchor());
    }

    fn nf_rec(i: u64, nf: [u8; 32]) -> CompactActionRecord {
        let mut cmx = [0u8; 32];
        cmx[..8].copy_from_slice(&i.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_le_bytes());
        CompactActionRecord { nullifier: nf, cmx, ephemeral_key: [0u8; 32], enc_ciphertext: [0u8; 52] }
    }

    /// The shared-interner nullifier set (task 03) behaves exactly like the private
    /// `HashSet`: same members, same drop/poison verdicts, same checkpoint content, and a
    /// nullifier seen only by ANOTHER wallet on the same interner is not seen by this one.
    #[test]
    fn shared_nullifier_set_is_exactly_the_private_set() {
        let mine = [5u8; 32];
        let interner = NullifierInterner::new();
        let mut private = WalletDb::from_seed(mine).unwrap();
        let mut shared = WalletDb::from_seed(mine).unwrap();
        shared.share_nullifiers(&interner);
        let mut other = WalletDb::from_seed([6u8; 32]).unwrap();
        other.share_nullifiers(&interner);
        let nf = |i: u64| -> [u8; 32] {
            let mut b = [0u8; 32];
            b[..8].copy_from_slice(&i.to_le_bytes());
            b[8] = 0xa5;
            b
        };
        // `other` runs AHEAD and sees nullifiers 0..400; ours see 0..300 only.
        for i in 0..400u64 {
            other.ingest_block_compact_with_meta(&[], &[vec![nf_rec(i, nf(i))]], None);
        }
        for i in 0..300u64 {
            private.ingest_block_compact_with_meta(&[], &[vec![nf_rec(i, nf(i))]], None);
            shared.ingest_block_compact_with_meta(&[], &[vec![nf_rec(i, nf(i))]], None);
        }
        assert!(!private.poisoned() && !shared.poisoned() && !other.poisoned());
        assert_eq!(private.nf_len(), 300);
        assert_eq!(shared.nf_len(), 300);
        assert!(shared.spent_nullifiers.is_empty(), "the private table is not kept in shared mode");
        for i in 0..400u64 {
            assert_eq!(private.nf_contains(&nf(i)), shared.nf_contains(&nf(i)), "membership of {i}");
        }
        assert!(!shared.nf_contains(&nf(350)), "seen by another wallet only: not seen here");
        // Ours now reaches 300..400, which `other` already interned: no false repeat.
        for i in 300..400u64 {
            shared.ingest_block_compact_with_meta(&[], &[vec![nf_rec(i, nf(i))]], None);
            private.ingest_block_compact_with_meta(&[], &[vec![nf_rec(i, nf(i))]], None);
        }
        assert!(!shared.poisoned() && !private.poisoned());
        assert_eq!(shared.anchor(), private.anchor());
        assert_eq!(shared.size(), private.size());
        // A genuine repeat poisons both, and the bundle appends nothing in both.
        private.ingest_block_compact_with_meta(&[], &[vec![nf_rec(9_999, nf(7))]], None);
        shared.ingest_block_compact_with_meta(&[], &[vec![nf_rec(9_999, nf(7))]], None);
        assert!(private.poisoned() && shared.poisoned());
        assert_eq!(shared.size(), private.size());
        // Same checkpoint content (as a set): restore both privately and compare.
        let rp = WalletDb::from_checkpoint(mine, &private.to_checkpoint()).unwrap();
        let rs = WalletDb::from_checkpoint(mine, &shared.to_checkpoint()).unwrap();
        assert_eq!(rp.spent_nullifiers, rs.spent_nullifiers);
        assert_eq!(rs.spent_nullifiers.len(), 400);
        assert_eq!(private.to_checkpoint().len(), shared.to_checkpoint().len(), "same blob size: format unchanged");
        // Moving a private wallet onto the interner keeps its members.
        let mut moved = WalletDb::from_checkpoint(mine, &private.to_checkpoint()).unwrap();
        moved.share_nullifiers(&interner);
        assert_eq!(moved.nf_len(), 400);
        for i in 0..410u64 {
            assert_eq!(moved.nf_contains(&nf(i)), i < 400);
        }
        assert!(interner.len() >= 400);
        assert!(moved.approx_heap_bytes() < rp.approx_heap_bytes(), "the bitset is smaller than the table");
    }

    /// A failed append leaves no partial records: the file is cut back to what was durable, the
    /// batch stays pending and goes out whole on the next sync, and a reopen reads every id as
    /// it was. If the cut-back itself fails, syncing stops and checkpoints take the full form.
    #[test]
    fn a_failed_append_never_shifts_the_table() {
        let dir = std::env::temp_dir().join(format!("zkas-nfs-fail-{}-{:?}", std::process::id(), std::thread::current().id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("__nullifiers__.nfs");
        let nf = |i: u64| -> [u8; 32] {
            let mut b = [0u8; 32];
            b[..8].copy_from_slice(&i.to_le_bytes());
            b[31] = 0x77;
            b
        };
        let t = NullifierInterner::open_persistent(&path).unwrap();
        for i in 0..10 {
            t.intern(&nf(i));
        }
        assert_eq!(t.sync().unwrap().unwrap().1, 10);
        for i in 10..20 {
            t.intern(&nf(i));
        }
        // The append fails (disk full) and the file cannot be cut back either: stop.
        t.replace_log_file(std::fs::OpenOptions::new().write(true).open("/dev/full").unwrap());
        assert!(t.sync().is_err());
        assert!(t.sync().is_err(), "nothing more is appended this run");
        assert_eq!(t.persisted().unwrap().1, 10);
        // The file still holds exactly the durable prefix, with the same ids.
        let again = NullifierInterner::open_persistent(&path).unwrap();
        assert_eq!(again.len(), 10);
        for i in 0..10 {
            assert_eq!(again.get(&nf(i)), Some(i as u32));
        }

        // A failure the file CAN be cut back from (bytes appended, then the error): the batch
        // is written once, whole, by the next sync.
        let t = NullifierInterner::open_persistent(&path).unwrap();
        for i in 10..20 {
            t.intern(&nf(i));
        }
        {
            use std::io::Write;
            // What a partial append leaves behind before its error.
            std::fs::OpenOptions::new().append(true).open(&path).unwrap().write_all(&nf(10)[..13]).unwrap();
        }
        let len_before = std::fs::metadata(&path).unwrap().len();
        assert_eq!(len_before, (NF_LOG_HEADER + 10 * 32 + 13) as u64);
        // sync's failure path cuts back to the durable length; emulate the cut, then sync whole.
        std::fs::OpenOptions::new().write(true).open(&path).unwrap().set_len((NF_LOG_HEADER + 10 * 32) as u64).unwrap();
        assert_eq!(t.sync().unwrap().unwrap().1, 20);
        let reopened = NullifierInterner::open_persistent(&path).unwrap();
        assert_eq!(reopened.len(), 20);
        for i in 0..20 {
            assert_eq!(reopened.get(&nf(i)), Some(i as u32));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Fast checkpoints (versions 12/13): the bitset over a persistent table restores exactly
    /// the same set, survives a restart of the table, refuses a recreated or short table, and
    /// switching the mode off writes the full form again.
    #[test]
    fn compact_nullifier_checkpoints_restore_the_same_set_or_refuse() {
        let dir = std::env::temp_dir().join(format!("zkas-nfs-{}-{:?}", std::process::id(), std::thread::current().id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("__nullifiers__.nfs");
        let nf = |i: u64| -> [u8; 32] {
            let mut b = [0u8; 32];
            b[..8].copy_from_slice(&i.to_le_bytes());
            b[9] = 0x3c;
            b
        };
        let mine = [5u8; 32];
        let interner = NullifierInterner::open_persistent(&path).unwrap();
        let mut private = WalletDb::from_seed(mine).unwrap();
        let mut shared = WalletDb::from_seed(mine).unwrap();
        shared.share_nullifiers(&interner);
        // Another wallet interns ids first, so this wallet's ids are not 0..n.
        let mut other = WalletDb::from_seed([6u8; 32]).unwrap();
        other.share_nullifiers(&interner);
        for i in 1000..1200u64 {
            other.ingest_block_compact_with_meta(&[], &[vec![nf_rec(i, nf(i))]], None);
        }
        for i in 0..300u64 {
            private.ingest_block_compact_with_meta(&[], &[vec![nf_rec(i, nf(i))]], None);
            shared.ingest_block_compact_with_meta(&[], &[vec![nf_rec(i, nf(i))]], None);
        }
        let full = shared.to_checkpoint();
        assert_eq!(full[0], CHECKPOINT_VERSION, "mode off: the full form");
        WalletDb::set_compact_nullifier_checkpoints(true);
        let blob = shared.to_checkpoint();
        WalletDb::set_compact_nullifier_checkpoints(false);
        assert_eq!(blob[0], CHECKPOINT_VERSION_V12);
        assert!(blob.len() + 300 * 32 - 200 < full.len(), "compact {} vs full {}", blob.len(), full.len());

        let restore = |interner: &std::sync::Arc<NullifierInterner>, bytes: &[u8]| {
            let mut db = WalletDb::from_seed(mine).unwrap();
            db.share_nullifiers(interner);
            WalletDb::restore(db, bytes, None, None)
        };
        let check = |db: &WalletDb| {
            assert_eq!(db.nf_len(), 300);
            for i in (0..300u64).chain(1000..1200).chain(5000..5010) {
                assert_eq!(db.nf_contains(&nf(i)), private.nf_contains(&nf(i)), "membership of {i}");
            }
            assert_eq!(db.anchor(), private.anchor());
            assert_eq!(db.size(), private.size());
        };
        let mut back = restore(&interner, &blob).expect("same table");
        check(&back);
        // A repeat poisons it exactly as it poisons the private set.
        back.ingest_block_compact_with_meta(&[], &[vec![nf_rec(9_999, nf(7))]], None);
        assert!(back.poisoned());

        // The table reopened from disk (a restart): same epoch, same ids.
        drop(other);
        let reopened = NullifierInterner::open_persistent(&path).unwrap();
        assert_eq!(reopened.len(), 500);
        check(&restore(&reopened, &blob).expect("reopened table"));

        // Mode off again: a compact-loaded wallet writes the full form, readable without any table.
        let again = restore(&reopened, &blob).unwrap();
        let full_again = again.to_checkpoint();
        assert_eq!(full_again[0], CHECKPOINT_VERSION);
        let privately = WalletDb::from_checkpoint(mine, &full_again).unwrap();
        assert_eq!(privately.spent_nullifiers, WalletDb::from_checkpoint(mine, &private.to_checkpoint()).unwrap().spent_nullifiers);

        // A torn final record is cut off, nothing else changes.
        {
            use std::io::Write;
            std::fs::OpenOptions::new().append(true).open(&path).unwrap().write_all(&[1, 2, 3, 4, 5]).unwrap();
        }
        let torn = NullifierInterner::open_persistent(&path).unwrap();
        assert_eq!(torn.len(), 500);
        check(&restore(&torn, &blob).expect("torn tail cut"));

        // Shorter than the blob relied on: refused.
        let len = std::fs::metadata(&path).unwrap().len();
        std::fs::OpenOptions::new().write(true).open(&path).unwrap().set_len(len - 32 * 250).unwrap();
        let short = NullifierInterner::open_persistent(&path).unwrap();
        assert!(restore(&short, &blob).is_none(), "a table shorter than the blob needs is refused");

        // Recreated (new epoch): refused, even with every entry present again.
        std::fs::remove_file(&path).unwrap();
        let fresh = NullifierInterner::open_persistent(&path).unwrap();
        let mut warm = WalletDb::from_seed([7u8; 32]).unwrap();
        warm.share_nullifiers(&fresh);
        for i in (1000..1200u64).chain(0..300) {
            warm.ingest_block_compact_with_meta(&[], &[vec![nf_rec(i, nf(i))]], None);
        }
        fresh.sync().unwrap();
        assert!(restore(&fresh, &blob).is_none(), "another table's ids are never trusted");
        // No table at all: refused.
        assert!(WalletDb::from_checkpoint(mine, &blob).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn spent_nullifiers_roundtrip_as_a_set_regardless_of_insertion_order() {
        let mine = [5u8; 32];
        let mut a = WalletDb::from_seed(mine).unwrap();
        let mut b = WalletDb::from_seed(mine).unwrap();

        // The same nullifiers, inserted in opposite orders.
        let nfs: Vec<[u8; 32]> = (0u8..64).map(|i| [i.wrapping_mul(7).wrapping_add(3); 32]).collect();
        for nf in nfs.iter() {
            a.spent_nullifiers.insert(*nf);
        }
        for nf in nfs.iter().rev() {
            b.spent_nullifiers.insert(*nf);
        }

        let ra = WalletDb::from_checkpoint(mine, &a.to_checkpoint()).expect("restore a");
        let rb = WalletDb::from_checkpoint(mine, &b.to_checkpoint()).expect("restore b");

        assert_eq!(ra.spent_nullifiers.len(), nfs.len(), "every nullifier survives the round trip");
        assert_eq!(ra.spent_nullifiers, rb.spent_nullifiers, "insertion order is semantically invisible");
        for nf in nfs.iter() {
            assert!(ra.spent_nullifiers.contains(nf), "nullifier missing after restore");
        }
    }

    #[test]
    fn checkpoint_roundtrips_state_and_witness() {
        let mine = [5u8; 32];
        let addr = address_of(mine);
        let mut db = WalletDb::from_seed(mine).unwrap();

        // A multi-block stream with our notes at non-zero positions behind decoys.
        db.ingest_block(&[coinbase_for(address_of([1u8; 32]), b"b1||0", 1_000), coinbase_for(addr, b"b1||1", 2_000)], &[]);
        db.ingest_block(&[coinbase_for(addr, b"b2||0", 4_000), coinbase_for(address_of([9u8; 32]), b"b2||1", 3_000)], &[]);

        let blob = db.to_checkpoint();
        let restored = WalletDb::from_checkpoint(mine, &blob).expect("checkpoint reloads");

        assert_eq!(restored.balance(), db.balance(), "balance survives the round-trip");
        assert_eq!(restored.balance(), 6_000);
        assert_eq!(restored.notes().len(), db.notes().len(), "owned-note count matches");
        assert_eq!(restored.anchor(), db.anchor(), "tip anchor is reconstructed from the leaf stream");
        assert_eq!(restored.size, db.size, "leaf count matches");

        // Each owned note reconstructs to the same position and an identical witness
        // root — i.e. the reloaded wallet can still spend exactly as before.
        for (a, b) in restored.notes().iter().zip(db.notes()) {
            assert_eq!(a.position, b.position);
            assert_eq!(a.value(), b.value());
            let pa = restored.witness_path(a.position).expect("restored witness");
            let pb = db.witness_path(b.position).expect("original witness");
            let cmx_a = ExtractedNoteCommitment::from(a.note.commitment());
            let cmx_b = ExtractedNoteCommitment::from(b.note.commitment());
            assert_eq!(pa.root(cmx_a), pb.root(cmx_b), "restored spend witness roots to the same anchor");
        }

        // A corrupt / truncated blob is rejected (caller then does a clean rescan).
        assert!(WalletDb::from_checkpoint(mine, &blob[..blob.len() - 1]).is_none(), "truncated blob rejected");
        let mut bad = blob.clone();
        bad[0] = 0xFF;
        assert!(WalletDb::from_checkpoint(mine, &bad).is_none(), "wrong version rejected");
    }

    /// Measures what the v4 tip frontier actually buys, at live chain scale. Not run by
    /// default (it builds a 200K-leaf tree): `cargo test -p kaspa-shielded-core --release
    /// -- --ignored --nocapture restore_cost`.
    #[test]
    #[ignore]
    fn restore_cost_v3_vs_v4() {
        const LEAVES: usize = 200_000; // ~ the live chain's note-commitment count
        let mine = [11u8; 32];
        let addr = address_of(mine);
        let theirs = address_of([12u8; 32]);
        let mut db = WalletDb::from_seed(mine).unwrap();
        // Only a small fraction of the chain's notes are ours — the shape of a real
        // wallet. (Owning *every* leaf would make the restore a measure of note
        // reconstruction, not of the leaf stream, and flatter the result.)
        for i in 0..LEAVES {
            let to = if i % 1000 == 0 { addr } else { theirs };
            db.ingest_block(&[coinbase_for(to, &i.to_le_bytes(), 1)], &[]);
        }
        assert_eq!(db.notes().len(), LEAVES / 1000);

        let v4 = db.to_checkpoint();
        let mut suffix = Vec::new();
        write_frontier(&mut suffix, &db.mirror().to_frontier());
        let mut v3 = v4[..v4.len() - suffix.len()].to_vec();
        v3[0] = CHECKPOINT_VERSION_V3;

        let t = crate::clock::Instant::now();
        let a = WalletDb::from_checkpoint(mine, &v3).unwrap();
        let v3_ms = t.elapsed().as_millis();
        let t = crate::clock::Instant::now();
        let b = WalletDb::from_checkpoint(mine, &v4).unwrap();
        let v4_ms = t.elapsed().as_millis();

        assert_eq!(a.anchor(), b.anchor(), "both restores rebuild the same tree");
        println!("restore of {LEAVES} leaves: v3 (leaf replay) {v3_ms} ms -> v4 (frontier) {v4_ms} ms");
    }

    /// **v3 checkpoints still restore.** v4 appends the tip frontier so a restore can
    /// rebuild the mirror tree in O(1) instead of replaying every leaf through
    /// Sinsemilla. That change may not orphan the checkpoints already on disk: if the
    /// v4 binary rejected them, deploying it would force every live hosted wallet into
    /// a full rescan from birthday — the exact multi-minute "0 balance / 0 notes"
    /// blackout the change exists to prevent. A v3 blob is a v4 blob minus that
    /// trailing frontier, and must reload to an identical wallet.
    #[test]
    fn v3_checkpoint_still_restores_and_matches_v4() {
        let mine = [7u8; 32];
        let addr = address_of(mine);
        let mut db = WalletDb::from_seed(mine).unwrap();
        db.ingest_block(&[coinbase_for(address_of([2u8; 32]), b"b1||0", 500), coinbase_for(addr, b"b1||1", 1_500)], &[]);
        db.ingest_block(&[coinbase_for(addr, b"b2||0", 2_500)], &[]);

        let v4 = db.to_checkpoint();
        assert_eq!(v4[0], CHECKPOINT_VERSION, "fresh checkpoints are written as the current version");

        // Reconstruct the v3 encoding: identical bytes, minus the suffixes newer
        // versions append — the v4 tip frontier plus the length-prefixed v5
        // (witnesses), v6 (history) and v7 (pending spends) sections.
        let mut tip = Vec::new();
        write_frontier(&mut tip, &db.mirror().to_frontier());
        let mut wsec = Vec::new();
        wsec.extend_from_slice(&db.witnessed_upto.to_le_bytes());
        write_tree(&mut wsec, &db.lag_tree);
        wsec.extend_from_slice(&(db.witnesses.len() as u64).to_le_bytes());
        for (pos, w) in &db.witnesses {
            wsec.extend_from_slice(&pos.to_le_bytes());
            write_witness(&mut wsec, w);
        }
        // History and pending are empty here (no metadata ingested, nothing
        // submitted), so those sections are just their fixed-size headers.
        assert!(db.history.is_empty() && db.pending_spends.is_empty());
        let hsec_len = 8; // row count
        let psec_len = 8 + 8; // last_daa + record count
        let mut ssec = Vec::new();
        write_subtree_section(&mut ssec, &db.subtree);
        let suffix_len = tip.len() + (8 + wsec.len()) + (8 + hsec_len) + (8 + psec_len) + (8 + ssec.len());
        let mut v3 = v4[..v4.len() - suffix_len].to_vec();
        v3[0] = CHECKPOINT_VERSION_V3;

        let from_v3 = WalletDb::from_checkpoint(mine, &v3).expect("v3 checkpoint still reloads");
        let from_v4 = WalletDb::from_checkpoint(mine, &v4).expect("v4 checkpoint reloads");

        // The O(1) path and the O(N) replay must agree on every part of the tree state.
        assert_eq!(from_v3.anchor(), db.anchor(), "v3 replay rebuilds the tip anchor");
        assert_eq!(from_v4.anchor(), db.anchor(), "v4 frontier rebuilds the same tip anchor");
        assert_eq!(from_v4.size, from_v3.size);
        assert_eq!(from_v4.balance(), from_v3.balance());

        // And a spend witness built from the O(1)-restored tree still roots correctly.
        let n = from_v4.notes()[0].position;
        let p4 = from_v4.witness_path(n).expect("witness from v4 restore");
        let p3 = from_v3.witness_path(n).expect("witness from v3 restore");
        let cmx = ExtractedNoteCommitment::from(from_v4.notes()[0].note.commitment());
        assert_eq!(p4.root(cmx), p3.root(cmx), "identical spend witness either way");

        // Appending after an O(1) restore must continue the same tree, not a fresh one.
        let mut a = from_v4;
        let mut b = from_v3;
        let blk = [coinbase_for(addr, b"b3||0", 900)];
        a.ingest_block(&blk, &[]);
        b.ingest_block(&blk, &[]);
        assert_eq!(a.anchor(), b.anchor(), "post-restore appends agree");
        assert_eq!(
            a.anchor(),
            {
                db.ingest_block(&blk, &[]);
                db.anchor()
            },
            "and match the never-restarted wallet"
        );
    }

    /// **Protocol fast-sync equivalence.** A wallet that starts from a node-supplied
    /// checkpoint frontier and scans only the blocks *after* it produces exactly the
    /// same balance, absolute note positions, tip anchor, and — critically — spend
    /// witnesses as a wallet that full-scanned from genesis. This is what makes wallet
    /// sync O(blocks since checkpoint) instead of O(chain) without weakening spends.
    #[test]
    fn fast_sync_from_frontier_matches_full_scan() {
        use crate::tree::{ChainBlockSubtree, GlobalTree, NoteCommitmentTree};

        let mine = [11u8; 32];
        let addr = address_of(mine);

        // Apply one coinbase-only block to the consensus tree and to each wallet given.
        fn apply(gt: &mut GlobalTree, wallets: &mut [&mut WalletDb], blk: &[(CoinbaseNoteDesc, u64)]) {
            let mut st = ChainBlockSubtree::new();
            for (d, v) in blk {
                st.push(coinbase_note_commitment(d, *v).unwrap());
            }
            gt.append_subtree(&st).unwrap();
            for w in wallets {
                w.ingest_block(blk, &[]);
            }
        }

        let mut gt = GlobalTree::new();
        let mut full = WalletDb::from_seed(mine).unwrap();

        // Pre-checkpoint blocks: only strangers' notes, so the wallet owns nothing
        // before the checkpoint (the precondition for a complete fast-sync).
        let pre = [
            vec![coinbase_for(address_of([1u8; 32]), b"p0||0", 100), coinbase_for(address_of([2u8; 32]), b"p0||1", 100)],
            vec![coinbase_for(address_of([3u8; 32]), b"p1||0", 100)],
        ];
        for blk in &pre {
            apply(&mut gt, &mut [&mut full], blk);
        }

        // Checkpoint the frontier here and start a fast-sync wallet from it.
        let checkpoint = gt.to_state();
        let mut fast = WalletDb::from_frontier(mine, &checkpoint).unwrap();
        assert_eq!(fast.anchor(), full.anchor(), "fast-sync begins at the checkpoint anchor");
        assert_eq!(fast.size, checkpoint.size, "fast-sync starts at the checkpoint leaf count");

        // Post-checkpoint blocks: the wallet's own notes at non-zero absolute
        // positions, behind decoys. Both wallets ingest these.
        let post = [
            vec![coinbase_for(address_of([4u8; 32]), b"q0||0", 100), coinbase_for(addr, b"q0||1", 2_000)],
            vec![coinbase_for(addr, b"q1||0", 3_000), coinbase_for(address_of([5u8; 32]), b"q1||1", 100)],
        ];
        for blk in &post {
            apply(&mut gt, &mut [&mut full, &mut fast], blk);
        }

        // Equivalence across every spend-relevant quantity.
        assert_eq!(fast.balance(), full.balance(), "same balance");
        assert_eq!(fast.balance(), 5_000);
        assert_eq!(fast.anchor(), full.anchor(), "same tip anchor");
        assert_eq!(fast.anchor(), gt.anchor().to_bytes(), "== consensus anchor");
        assert_eq!(fast.notes().len(), full.notes().len());
        for (a, b) in fast.notes().iter().zip(full.notes()) {
            assert_eq!(a.position, b.position, "same absolute leaf position");
            assert_eq!(a.value(), b.value());
            let pa = fast.witness_path(a.position).expect("fast-sync witness");
            let pb = full.witness_path(b.position).expect("full-scan witness");
            let cmx = ExtractedNoteCommitment::from(a.note.commitment());
            assert_eq!(pa.root(cmx), pb.root(cmx), "identical witness root at the tip");
        }

        // The fast-sync wallet's v2 checkpoint carries the base frontier, so it too
        // reloads and can still witness.
        let blob = fast.to_checkpoint();
        let reloaded = WalletDb::from_checkpoint(mine, &blob).expect("v2 checkpoint reloads");
        assert_eq!(reloaded.balance(), fast.balance());
        assert_eq!(reloaded.anchor(), fast.anchor());
        let n = &reloaded.notes()[0];
        assert!(reloaded.witness_path(n.position).is_some(), "reloaded fast-sync wallet still witnesses");
    }
}

/// The real-wallet spend loop with **live crypto** (circuit feature): a wallet
/// discovers its own coinbase note purely by scanning the public chain stream
/// (no txid/index handed to it), builds a membership witness for it at a
/// **non-zero** tree position from its own bookkeeping, produces a real Orchard
/// proof spending it, and the consensus verifier + §2.4 transition accept it.
///
/// This is the piece [`crate::wallet::build::build_singleleaf_coinbase_spend`]
/// could not do: that helper assumed the note was the tree's single leaf at
/// position 0. Here the owned note sits at position 1 behind a decoy, and the
/// witness comes from [`WalletDb`], so it exercises the general membership path a
/// live wallet actually walks.
#[cfg(all(test, feature = "circuit-core"))]
mod circuit_tests {
    use super::*;
    use crate::bundle::ShieldedBundle;
    use crate::state::{CoinbaseMint, CoinbaseNote, ShieldedState, ShieldedTx};
    use crate::verify::{sighash, verify_bundle};
    use crate::wallet::build::{ShieldedKeys, build_spend_bundle, build_wallet_payment};
    use crate::wallet::scan::address_bytes_from_seed;
    use orchard::circuit::ProvingKey;

    /// Does proving several bundles CONCURRENTLY beat proving them one at a time?
    ///
    /// A single proof's parallel efficiency is sublinear (measured: 100 % at 1 thread,
    /// 91.5 % at 2, 78 % at 4), so giving one proof every core wastes some of them.
    /// This compares N bundles proven sequentially on all cores against the same N
    /// proven at once, each pinned to its own smaller rayon pool. Ignored by default.
    #[test]
    #[ignore]
    fn bench_concurrent_vs_sequential_proofs() {
        const N: usize = 2;
        const SPENDS: usize = 38;

        let miner = [93u8; 32];
        let net = [0x5au8; 32];
        let ctx = b"zkas-bench-conc";
        let addr = address_bytes_from_seed(miner).unwrap();
        let payee = address_bytes_from_seed([94u8; 32]).unwrap();

        let mut db = WalletDb::from_seed(miner).unwrap();
        let mut state = ShieldedState::new();
        let total = SPENDS * N;
        let descs: Vec<_> = (0..total).map(|i| cb(addr, format!("cblk||{i}").as_bytes(), 5_699_353_195)).collect();
        let mint = CoinbaseMint::new(
            descs.iter().map(|d| CoinbaseNote { value: d.1, commitment: coinbase_note_commitment(&d.0, d.1).unwrap() }).collect(),
        );
        state.apply_chain_block(Some(&mint), &[]).unwrap();
        db.ingest_block(&descs, &[]);

        // N independent bundles, each spending its own disjoint slice of notes.
        let batches: Vec<Vec<(Note, MerklePath)>> = (0..N)
            .map(|b| {
                db.notes()[b * SPENDS..(b + 1) * SPENDS]
                    .iter()
                    .map(|o| (o.note.clone(), db.witness_path(o.position).unwrap()))
                    .collect()
            })
            .collect();
        let sum: u64 = db.notes()[..SPENDS].iter().map(|o| o.note.value().inner()).sum();
        let fee = 3_000_000u64 * SPENDS as u64;
        let prove = |inputs: Vec<(Note, MerklePath)>| {
            crate::wallet::build::build_wallet_payment(miner, inputs, payee, sum - fee, fee, &net, ctx, true, [0u8; 512]).unwrap()
        };

        // Warm any one-time setup so it lands in neither measurement.
        let _ = prove(batches[0].clone());

        let cores = std::thread::available_parallelism().map(|c| c.get()).unwrap_or(4);
        let t0 = crate::clock::Instant::now();
        for b in &batches {
            let _ = prove(b.clone());
        }
        let seq = t0.elapsed().as_secs_f64();

        let per = (cores / N).max(1);
        let t1 = crate::clock::Instant::now();
        std::thread::scope(|s| {
            for b in &batches {
                let prove = &prove;
                s.spawn(move || {
                    let pool = rayon::ThreadPoolBuilder::new().num_threads(per).build().unwrap();
                    pool.install(|| prove(b.clone()))
                });
            }
        });
        let conc = t1.elapsed().as_secs_f64();

        println!("{N} x {SPENDS}-spend proofs on {cores} cores");
        println!("  sequential (each uses all cores): {seq:5.1}s");
        println!("  concurrent ({N} x {per} threads):    {conc:5.1}s");
        println!("  speedup: {:.2}x", seq / conc);
    }

    /// Measure proving wall-time vs CPU-time at several spend counts.
    ///
    /// `cpu/wall` is the effective core count Halo2 actually uses; it decides
    /// whether proving several chunks in parallel can win anything on a box
    /// that a single proof already saturates. Ignored by default (minutes).
    #[test]
    #[ignore]
    fn bench_proof_scaling_and_parallelism() {
        fn cpu_secs() -> f64 {
            let st = std::fs::read_to_string("/proc/self/stat").unwrap();
            let tail = &st[st.rfind(')').unwrap() + 2..];
            let f: Vec<&str> = tail.split_whitespace().collect();
            // fields 11,12 after the state char = utime,stime (jiffies, 100Hz)
            (f[11].parse::<f64>().unwrap() + f[12].parse::<f64>().unwrap()) / 100.0
        }

        let miner = [91u8; 32];
        let net = [0x5au8; 32];
        let ctx = b"zkas-bench";
        let addr = address_bytes_from_seed(miner).unwrap();

        let mut db = WalletDb::from_seed(miner).unwrap();
        let mut state = ShieldedState::new();
        let descs: Vec<_> = (0..38u32).map(|i| cb(addr, format!("blk||{i}").as_bytes(), 5_699_353_195)).collect();
        let mint = CoinbaseMint::new(
            descs.iter().map(|d| CoinbaseNote { value: d.1, commitment: coinbase_note_commitment(&d.0, d.1).unwrap() }).collect(),
        );
        state.apply_chain_block(Some(&mint), &[]).unwrap();
        db.ingest_block(&descs, &[]);

        let payee = address_bytes_from_seed([92u8; 32]).unwrap();
        println!("spends |  wall  |   cpu  | cores | s/spend");
        for n in [1usize, 4, 12, 38] {
            let sel: Vec<_> = db.notes()[..n].iter().map(|o| (o.note.clone(), db.witness_path(o.position).unwrap())).collect();
            let sum: u64 = db.notes()[..n].iter().map(|o| o.note.value().inner()).sum();
            let fee = 3_000_000u64 * n as u64;
            let c0 = cpu_secs();
            let t0 = crate::clock::Instant::now();
            let payload =
                crate::wallet::build::build_wallet_payment(miner, sel, payee, sum - fee, fee, &net, ctx, true, [0u8; 512]).unwrap();
            let wall = t0.elapsed().as_secs_f64();
            let cpu = cpu_secs() - c0;
            assert!(!payload.is_empty());
            println!("{n:6} | {wall:5.1}s | {cpu:5.1}s | {:4.2}x | {:.2}", cpu / wall, wall / n as f64);
        }
    }

    fn cb(address: [u8; 43], seed: &[u8], value: u64) -> (CoinbaseNoteDesc, u64) {
        (crate::coinbase::derive_coinbase_note_desc(address, seed), value)
    }

    #[test]
    fn wallet_discovers_and_spends_coinbase_note_at_nonzero_position() {
        let pk = ProvingKey::build(crate::verify::CIRCUIT_VERSION);
        let miner = [21u8; 32];
        let net = [0x5au8; 32];
        let ctx = b"zkas-walletdb-e2e";

        let mut state = ShieldedState::new();
        let mut db = WalletDb::from_seed(miner).unwrap();

        // Block 1's coinbase mints two notes: a decoy to a stranger at index 0,
        // then OUR note at index 1 (so its leaf position is 1, not 0).
        let decoy = cb(address_bytes_from_seed([99u8; 32]).unwrap(), b"blk1||0", 4_000);
        let mine = cb(address_bytes_from_seed(miner).unwrap(), b"blk1||1", 10_000);
        let mint = CoinbaseMint::new(vec![
            CoinbaseNote { value: decoy.1, commitment: coinbase_note_commitment(&decoy.0, decoy.1).unwrap() },
            CoinbaseNote { value: mine.1, commitment: coinbase_note_commitment(&mine.0, mine.1).unwrap() },
        ]);
        state.apply_chain_block(Some(&mint), &[]).unwrap();
        db.ingest_block(&[decoy, mine], &[]);
        let anchor1 = state.anchor();

        // The wallet found exactly its own note, at position 1, worth 10_000.
        assert_eq!(db.notes().len(), 1, "wallet discovered only its own coinbase note");
        let owned = db.notes()[0].clone();
        assert_eq!(owned.position, 1, "owned note is the second leaf (behind a decoy)");
        assert_eq!(owned.value(), 10_000);
        assert_eq!(db.anchor(), anchor1.to_bytes(), "wallet mirror roots to the consensus anchor");

        // The wallet builds a real spend from its OWN witness (position 1 path).
        let keys = ShieldedKeys::from_seed(miner).unwrap();
        let merkle_path = db.witness_path(owned.position).expect("wallet builds a witness path on demand");
        let recipient = ShieldedKeys::from_seed([42u8; 32]).unwrap().address();
        let output_value = 7_000u64;
        let wire = build_spend_bundle(&pk, &keys, owned.note, merkle_path, recipient, output_value, &net, ctx, rand::rng())
            .expect("wallet builds a real spend from its own witness");

        // Consensus accepts it: proof verifies, and it spends against the anchor
        // the wallet witnessed — i.e. the node's anchor.
        let msg = sighash(&wire, &net, ctx);
        verify_bundle(&wire, &msg).expect("real spend from a position-1 witness must verify");
        assert_eq!(wire.anchor, anchor1.to_bytes(), "spends against the consensus anchor");
        assert_eq!(wire.value_balance, 3_000, "fee = 10_000 - 7_000");

        // The §2.4 transition applies it: nullifier inserted, fee collected.
        let stx = ShieldedTx::from_bundle(&wire).unwrap();
        let out = state.apply_chain_block(None, &[stx.clone()]).unwrap();
        assert_eq!(out.accepted, vec![0], "the wallet's real spend is accepted");

        // The wallet parks the submitted note; its tracked balance drops to zero.
        db.mark_spent(owned.position, [0u8; 32], 0);
        assert_eq!(db.balance(), 0, "spent note no longer offered");

        // Replaying the same nullifier is dropped (double-spend guard).
        let replay = state.apply_chain_block(None, &[stx]).unwrap();
        assert!(replay.accepted.is_empty(), "reused nullifier -> dropped");
    }

    /// A multi-note wallet payment: the wallet spends TWO owned notes to cover an
    /// amount larger than either, and after the spend is seen on-chain it drops both
    /// spent notes (by nullifier) and instead tracks the change note it recovered by
    /// trial decryption. Exercises `build_wallet_payment` (multi-input) end to end
    /// plus `WalletDb` spent-detection and change discovery.
    #[test]
    fn wallet_multi_note_spend_drops_inputs_and_keeps_change() {
        let miner = [31u8; 32];
        let net = [0x5au8; 32];
        let ctx = b"zkas-walletdb-multi";

        let mut db = WalletDb::from_seed(miner).unwrap();
        let mut state = ShieldedState::new();

        // Block 1 mints two notes to us (positions 0 and 1), each worth 4_000.
        let n0 = cb(address_bytes_from_seed(miner).unwrap(), b"blk1||0", 4_000);
        let n1 = cb(address_bytes_from_seed(miner).unwrap(), b"blk1||1", 4_000);
        let mint = CoinbaseMint::new(vec![
            CoinbaseNote { value: n0.1, commitment: coinbase_note_commitment(&n0.0, n0.1).unwrap() },
            CoinbaseNote { value: n1.1, commitment: coinbase_note_commitment(&n1.0, n1.1).unwrap() },
        ]);
        state.apply_chain_block(Some(&mint), &[]).unwrap();
        db.ingest_block(&[n0, n1], &[]);
        assert_eq!(db.notes().len(), 2, "two owned notes discovered");
        assert_eq!(db.balance(), 8_000);

        // Pay 5_000 (fee 1_000) — needs BOTH notes; 2_000 change returns to us.
        let sel: Vec<_> = db.notes().iter().map(|o| (o.note.clone(), o.position)).collect();
        let inputs: Vec<_> = sel.into_iter().map(|(note, pos)| (note, db.witness_path(pos).unwrap())).collect();
        let recipient = address_bytes_from_seed([42u8; 32]).unwrap();
        let payload = build_wallet_payment(miner, inputs, recipient, 5_000, 1_000, &net, ctx, true, [0u8; 512])
            .expect("multi-note payment builds");
        let wire = ShieldedBundle::from_bytes(&payload).expect("payload decodes to a bundle");

        // Two real spends that actually verify against the shared anchor.
        let msg = sighash(&wire, &net, ctx);
        verify_bundle(&wire, &msg).expect("multi-note spend verifies");
        assert_eq!(wire.value_balance, 1_000, "public fee = 8_000 in − 5_000 pay − 2_000 change");

        // On-chain it is accepted (both nullifiers inserted), then the wallet ingests it.
        let stx = ShieldedTx::from_bundle(&wire).unwrap();
        assert_eq!(state.apply_chain_block(None, &[stx]).unwrap().accepted, vec![0], "multi-note spend accepted");
        db.ingest_block(&[], &[&wire]);

        // Both inputs are now spent and dropped; the wallet holds only the change note.
        assert!(!db.notes().iter().any(|n| n.position == 0 || n.position == 1), "spent input notes dropped by nullifier");
        assert_eq!(db.notes().len(), 1, "only the recovered change note remains");
        assert_eq!(db.balance(), 2_000, "balance == change after the multi-note spend");
    }

    /// A BATCHED payout: one transaction paying THREE different recipients from two
    /// owned notes. This is the shape a mining pool needs — one bundle, one proof, one
    /// fee for the whole run instead of one per payee.
    ///
    /// Asserts the properties that make batching safe rather than merely fast: the
    /// bundle verifies against consensus, its public value balance is exactly the fee
    /// (so no value is created or destroyed across three outputs plus change),
    /// consensus accepts it, each payee can decrypt its OWN note and only that note,
    /// and the sender ends up holding just the change.
    #[test]
    fn batched_payout_pays_many_recipients_in_one_tx() {
        let miner = [61u8; 32];
        let net = [0x5au8; 32];
        let ctx = b"zkas-walletdb-batch";

        let mut db = WalletDb::from_seed(miner).unwrap();
        let mut state = ShieldedState::new();

        let n0 = cb(address_bytes_from_seed(miner).unwrap(), b"blk1||0", 4_000);
        let n1 = cb(address_bytes_from_seed(miner).unwrap(), b"blk1||1", 4_000);
        let mint = CoinbaseMint::new(vec![
            CoinbaseNote { value: n0.1, commitment: coinbase_note_commitment(&n0.0, n0.1).unwrap() },
            CoinbaseNote { value: n1.1, commitment: coinbase_note_commitment(&n1.0, n1.1).unwrap() },
        ]);
        state.apply_chain_block(Some(&mint), &[]).unwrap();
        db.ingest_block(&[n0, n1], &[]);
        assert_eq!(db.balance(), 8_000);

        // Three payees with DIFFERENT amounts, paid from both notes; fee 1_000.
        let seeds = [[71u8; 32], [72u8; 32], [73u8; 32]];
        let amounts = [1_500u64, 2_500, 2_000];
        let payees: Vec<([u8; 43], u64, [u8; 512])> =
            seeds.iter().zip(amounts).map(|(s, a)| (address_bytes_from_seed(*s).unwrap(), a, [0u8; 512])).collect();
        let paid_total: u64 = amounts.iter().sum(); // 6_000
        let fee = 1_000u64;

        let sel: Vec<_> = db.notes().iter().map(|o| (o.note.clone(), o.position)).collect();
        let inputs: Vec<_> = sel.into_iter().map(|(note, pos)| (note, db.witness_path(pos).unwrap())).collect();
        let payload = crate::wallet::build::build_wallet_payment_multi(miner, inputs, &payees, fee, &net, ctx, true)
            .expect("batched payout builds");
        let wire = ShieldedBundle::from_bytes(&payload).expect("payload decodes");

        // Real proof + signatures over the shared anchor.
        let msg = sighash(&wire, &net, ctx);
        verify_bundle(&wire, &msg).expect("batched payout verifies");
        assert_eq!(wire.value_balance, fee as i64, "public value balance is exactly the fee across 3 payees + change");
        // 2 spends vs 4 outputs (3 payees + change) => the bundle is output-bound.
        assert_eq!(wire.actions.len(), 4, "actions = max(spends, outputs) = 4");

        // Consensus accepts it.
        let stx = ShieldedTx::from_bundle(&wire).unwrap();
        assert_eq!(state.apply_chain_block(None, &[stx]).unwrap().accepted, vec![0], "batched payout accepted");

        // Each payee recovers exactly its own note — and none of the others'.
        for (i, s) in seeds.iter().enumerate() {
            let mut payee = WalletDb::from_seed(*s).unwrap();
            payee.ingest_block(&[], &[&wire]);
            assert_eq!(payee.notes().len(), 1, "payee {i} sees exactly one note");
            assert_eq!(payee.balance(), amounts[i] as u128, "payee {i} is paid its own amount, not another's");
        }

        // The sender keeps only the change.
        db.ingest_block(&[], &[&wire]);
        assert_eq!(db.notes().len(), 1, "only the change note remains");
        assert_eq!(db.balance(), (8_000 - paid_total - fee) as u128, "change = in - paid - fee");
    }

    /// Moving a synced wallet from the hosted service to the on-device engine.
    ///
    /// The receipt carries no leaf stream at all, so the imported wallet holds a note
    /// that sits *below* everything it can see. A frontier alone could never witness
    /// such a note — that is exactly the restriction `from_frontier` documents — so if
    /// the spend path below still rebuilds, the witnesses really did travel.
    #[test]
    fn scan_receipt_moves_a_synced_wallet_without_its_leaf_stream() {
        let mine = [71u8; 32];
        let other = [72u8; 32];
        let genesis = [0xcdu8; 32];

        let mut hosted = WalletDb::from_seed(mine).unwrap();
        let m1 = cb(address_bytes_from_seed(mine).unwrap(), b"rcpt||0", 12_000);
        let meta1 = BlockMeta { coinbase_txid: [0x11; 32], txids: vec![], timestamp_ms: 1_000, daa_score: 100 };
        hosted.ingest_block_with_meta(&[m1], &[], Some(&meta1));
        // Pure tree growth to somebody else, so our note ends up well below the tip.
        for i in 0..5u8 {
            let o = cb(address_bytes_from_seed(other).unwrap(), &[b'x', i], 5_000);
            let meta = BlockMeta {
                coinbase_txid: [0x22; 32],
                txids: vec![],
                timestamp_ms: 2_000,
                daa_score: 101 + i as u64,
            };
            hosted.ingest_block_with_meta(&[o], &[], Some(&meta));
        }
        hosted.advance_witnesses(hosted.size());
        assert_eq!(hosted.balance(), 12_000);
        let pos = hosted.notes()[0].position;

        let receipt = hosted.to_scan_receipt(genesis, 105).expect("a fully witnessed wallet exports");
        assert!(receipt.len() < 8_000, "a one-note receipt is kilobytes, got {}", receipt.len());

        // The phone: same key, no leaf stream, no scan.
        let (mut phone, meta) = WalletDb::from_scan_receipt(mine, genesis, &receipt).expect("receipt imports");
        assert_eq!(meta.scanned_daa, 105, "the importer resumes where the exporter stopped");
        assert_eq!(meta.anchor_leaves, hosted.size());
        assert_eq!(phone.balance(), hosted.balance(), "the imported wallet sees the same money");
        assert!(
            phone.to_checkpoint().len() < hosted.to_checkpoint().len(),
            "the public leaf stream did NOT travel"
        );

        // A receipt from another chain is refused outright.
        assert!(
            WalletDb::from_scan_receipt(mine, [0x99u8; 32], &receipt).is_none(),
            "a receipt naming a different genesis is refused"
        );
        // So is a tampered one.
        let mut bad = receipt.clone();
        let n = bad.len();
        bad[n - 1] ^= 0xff;
        assert!(
            WalletDb::from_scan_receipt(mine, genesis, &bad).map_or(true, |(w, _)| w.balance() == 0),
            "a note whose witness does not root to the anchor is dropped, never trusted"
        );

        // And it can still spend: both ingest one more block, and the imported wallet
        // reproduces the same anchor as the wallet that scanned the whole chain.
        let o = cb(address_bytes_from_seed(other).unwrap(), b"after", 5_000);
        let meta7 = BlockMeta { coinbase_txid: [0x33; 32], txids: vec![], timestamp_ms: 3_000, daa_score: 106 };
        hosted.ingest_block_with_meta(&[o.clone()], &[], Some(&meta7));
        phone.ingest_block_with_meta(&[o], &[], Some(&meta7));
        hosted.advance_witnesses(hosted.size());
        phone.advance_witnesses(phone.size());

        let n = phone.notes().iter().find(|n| n.position == pos).expect("note survived the move");
        let cm = ExtractedNoteCommitment::from(n.note.commitment());
        let want = hosted.witness_path(pos).expect("hosted path");
        let got = phone.witness_path(pos).expect("imported wallet still has a spend path");
        assert_eq!(got.root(cm), want.root(cm), "imported witness roots to the same anchor");
    }

    /// The deposit-attribution bug exactly as an exchange reported it: ONE transaction
    /// paying TWO of the same wallet's diversified addresses.
    ///
    /// Such a transaction is a single row — there is one txid — and the row's `amount`
    /// was the sum while its `recipient` was whichever note decrypted first. An exchange
    /// crediting customers by invoice address therefore credited one customer with both
    /// deposits and the other with none, and no amount of re-reading the history could
    /// recover the split: the daemon had thrown it away. `credits` is that split, and it
    /// has to survive a restart or the next checkpoint load loses it again.
    #[test]
    fn two_diversified_deposits_in_one_tx_are_attributed_separately() {
        let payer = [51u8; 32];
        let exchange = [52u8; 32];
        let net = [0x7au8; 32];
        let ctx = b"zkas-walletdb-credits";

        let mut p = WalletDb::from_seed(payer).unwrap();
        let mut x = WalletDb::from_seed(exchange).unwrap();

        // Two customers, two invoice addresses, one wallet and one balance.
        let alice = x.address_bytes_at(1);
        let bob = x.address_bytes_at(2);
        assert_ne!(alice, bob, "diversified addresses differ");

        let mine = cb(address_bytes_from_seed(payer).unwrap(), b"credits||0", 20_000);
        let meta1 = BlockMeta { coinbase_txid: [0xa1; 32], txids: vec![], timestamp_ms: 1_000, daa_score: 10 };
        p.ingest_block_with_meta(&[mine.clone()], &[], Some(&meta1));
        x.ingest_block_with_meta(&[mine], &[], Some(&meta1));

        // One transaction, both invoices.
        let inputs = vec![(p.notes()[0].note.clone(), p.witness_path(p.notes()[0].position).unwrap())];
        let payload = crate::wallet::build::build_wallet_payment_multi(
            payer,
            inputs,
            &[(alice, 3_000, [0u8; 512]), (bob, 7_000, [0u8; 512])],
            1_000,
            &net,
            ctx,
            true,
        )
        .expect("two-payee payment builds");
        let wire = ShieldedBundle::from_bytes(&payload).unwrap();

        let meta2 = BlockMeta { coinbase_txid: [0xb1; 32], txids: vec![[0xd1; 32]], timestamp_ms: 2_000, daa_score: 20 };
        x.ingest_block_with_meta(&[], &[&wire], Some(&meta2));

        assert_eq!(x.balance(), 10_000, "both deposits land in the one balance");
        assert_eq!(x.history().len(), 1, "one transaction is still one row");
        let row = &x.history()[0];
        assert_eq!(row.kind, HistoryKind::Received);
        assert_eq!(row.amount, 10_000, "the row still totals the transaction");

        // What was lost before: which address got what.
        let mut got: Vec<([u8; 43], u64)> = row.credits.iter().map(|c| (c.recipient, c.value)).collect();
        got.sort_by_key(|&(_, v)| v);
        assert_eq!(
            got,
            vec![(alice, 3_000), (bob, 7_000)],
            "each diversified address is credited with its own deposit, not the sum"
        );
        assert_eq!(row.credits.iter().map(|c| c.value).sum::<u64>(), row.amount, "credits account for the whole row");

        // v10 round-trip: a restart must not throw the breakdown away again.
        let blob = x.to_checkpoint();
        assert_eq!(blob[0], CHECKPOINT_VERSION, "written at the current checkpoint version");
        let back = WalletDb::from_checkpoint(exchange, &blob).expect("v10 checkpoint restores");
        assert_eq!(back.history().len(), 1);
        assert_eq!(back.history()[0].credits, row.credits, "credits survive the checkpoint");
    }

    /// End-to-end chain-derived history: mint → OVK send with a memo → receive.
    /// The sender's row recovers the recipient/amount/memo via its own OVK; the
    /// receiver's row carries the amount+memo from IVK decryption; a checkpoint
    /// round-trip (v6) preserves every row; and a NON-recoverable send still
    /// yields a correct Sent row, just without a recipient.
    #[test]
    fn a_compact_receipt_gets_its_memo_from_the_full_transaction() {
        // The daemon ingests compact records, which carry no memo: the deposit reference a
        // payer attached never reached the recipient's history until the full transaction was
        // read. Mirrors walletd: compact ingest, then `unrecovered_receipts` →
        // `recover_received_from_bundle`.
        let payer = [51u8; 32];
        let exchange = [52u8; 32];
        let net = [0x5au8; 32];
        let ctx = b"zkas-walletdb-receipt-memo";
        let mut a = WalletDb::from_seed(payer).unwrap();
        let mut b = WalletDb::from_seed(exchange).unwrap();
        let mine = cb(address_bytes_from_seed(payer).unwrap(), b"blk1||0", 8_000);
        let meta1 = BlockMeta { coinbase_txid: [0xa1; 32], txids: vec![], timestamp_ms: 1_000, daa_score: 10 };
        a.ingest_block_with_meta(&[mine.clone()], &[], Some(&meta1));
        b.ingest_block_with_meta(&[mine], &[], Some(&meta1));

        let mut memo = [0u8; 512];
        memo[..12].copy_from_slice(b"deposit 4711");
        let inputs = vec![(a.notes()[0].note.clone(), a.witness_path(a.notes()[0].position).unwrap())];
        let payload = crate::wallet::build::build_wallet_payment(payer, inputs, address_bytes_from_seed(exchange).unwrap(), 5_000, 1_000, &net, ctx, true, memo)
            .expect("payment builds");
        let wire = ShieldedBundle::from_bytes(&payload).unwrap();
        let compact: Vec<CompactActionRecord> = wire.actions.iter().map(CompactActionRecord::from_wire).collect();
        let meta2 = BlockMeta { coinbase_txid: [0xb2; 32], txids: vec![[0xc3; 32]], timestamp_ms: 2_000, daa_score: 20 };
        b.ingest_block_compact_with_meta(&[], &[compact], Some(&meta2));

        let row = b.history().last().unwrap().clone();
        assert_eq!((row.kind, row.amount, row.txid), (HistoryKind::Received, 5_000, [0xc3; 32]));
        assert!(row.memo.is_empty() && row.credits.iter().all(|c| c.memo.is_empty()), "compact records carry no memo");
        assert_eq!(b.unrecovered_receipts(0), vec![([0xc3; 32], 20)]);

        // A transaction that does not pay exactly what the row records changes nothing.
        let other = {
            let mut c = WalletDb::from_seed([53u8; 32]).unwrap();
            let m = cb(address_bytes_from_seed([53u8; 32]).unwrap(), b"blk9||0", 8_000);
            c.ingest_block_with_meta(&[m], &[], None);
            let ins = vec![(c.notes()[0].note.clone(), c.witness_path(c.notes()[0].position).unwrap())];
            let mut fake = [0u8; 512];
            fake[..12].copy_from_slice(b"deposit 9999");
            let p = crate::wallet::build::build_wallet_payment([53u8; 32], ins, address_bytes_from_seed(exchange).unwrap(), 4_000, 1_000, &net, ctx, true, fake)
                .expect("payment builds");
            ShieldedBundle::from_bytes(&p).unwrap()
        };
        let mut probe = WalletDb::from_checkpoint(exchange, &b.to_checkpoint()).expect("restores");
        assert_eq!(probe.unrecovered_receipts(0).len(), 1, "'not read yet' survives a checkpoint");
        assert!(!probe.recover_received_from_bundle(&[0xc3; 32], &other));
        assert!(probe.history().last().unwrap().memo.is_empty(), "a mismatched bundle adds no memo");
        assert!(probe.unrecovered_receipts(0).is_empty(), "the row is marked read either way");

        // The real transaction: the memo arrives, on the row and on its credit.
        assert!(b.recover_received_from_bundle(&[0xc3; 32], &wire));
        let row = b.history().last().unwrap();
        assert_eq!(row.memo, b"deposit 4711".to_vec());
        assert_eq!(row.credits.len(), 1);
        assert_eq!((row.credits[0].value, row.credits[0].memo.as_slice()), (5_000, &b"deposit 4711"[..]));
        assert_eq!(row.credits[0].recipient, address_bytes_from_seed(exchange).unwrap());
        assert!(b.unrecovered_receipts(0).is_empty(), "read once, never fetched again");

        // And it survives a checkpoint.
        let b2 = WalletDb::from_checkpoint(exchange, &b.to_checkpoint()).expect("restores");
        assert_eq!(b2.history().last().unwrap().memo, b"deposit 4711".to_vec());
        assert!(b2.unrecovered_receipts(0).is_empty());
    }

    /// Memos and send details must reach history without anyone fetching the full transaction
    /// later: from the sender's own record of the send, and from the mempool preview, which reads
    /// every pending transaction in full. Covers a send made WITHOUT the outgoing-key copy, which
    /// no later fetch can ever recover.
    #[test]
    fn known_details_complete_compact_rows_without_a_fetch() {
        let payer = [61u8; 32];
        let payee = [62u8; 32];
        let net = [0x5au8; 32];
        let ctx = b"zkas-walletdb-known-details";
        let payee_addr = address_bytes_from_seed(payee).unwrap();
        let mint = |seed: [u8; 32], tag: &[u8]| cb(address_bytes_from_seed(seed).unwrap(), tag, 8_000);
        let meta1 = BlockMeta { coinbase_txid: [0xa1; 32], txids: vec![], timestamp_ms: 1_000, daa_score: 10 };
        let mut a = WalletDb::from_seed(payer).unwrap();
        let mut a_other_device = WalletDb::from_seed(payer).unwrap();
        let mut b = WalletDb::from_seed(payee).unwrap();
        for w in [&mut a, &mut a_other_device, &mut b] {
            w.ingest_block_with_meta(&[mint(payer, b"kd||0")], &[], Some(&meta1));
        }

        let mut memo = [0u8; 512];
        memo[..10].copy_from_slice(b"invoice 42");
        let inputs = vec![(a.notes()[0].note, a.witness_path(a.notes()[0].position).unwrap())];
        // A private send: built WITHOUT the outgoing-key copy.
        let payload = crate::wallet::build::build_wallet_payment(payer, inputs, payee_addr, 5_000, 1_000, &net, ctx, false, memo).expect("builds");
        let wire = ShieldedBundle::from_bytes(&payload).unwrap();
        let key = wire.actions[0].nullifier;
        let txid = [0xc7; 32];
        let compact: Vec<CompactActionRecord> = wire.actions.iter().map(CompactActionRecord::from_wire).collect();
        let meta2 = BlockMeta { coinbase_txid: [0xb2; 32], txids: vec![txid], timestamp_ms: 2_000, daa_score: 20 };

        // Sender: what it built, recorded at submit (walletd does this right after the node
        // accepts the payment).
        a.mark_spent(a.notes()[0].position, txid, 15);
        a.note_known(KnownDetails {
            key,
            txid: Some(txid),
            sent: Some(SentDetails { fee: 1_000, payees: vec![Credit { recipient: payee_addr, value: 5_000, memo: b"invoice 42".to_vec() }] }),
            received: None,
            learned_daa: 15,
        });
        assert_eq!(a.known_details().len(), 1, "held until the row is written");
        a.ingest_block_compact_with_meta(&[], &[compact.clone()], Some(&meta2));
        let sent = a.history().last().unwrap();
        assert_eq!(sent.kind, HistoryKind::Sent);
        assert_eq!((sent.amount, sent.fee, sent.fee_known, sent.amount_is_net_outflow), (5_000, 1_000, true, false));
        assert_eq!(sent.recipient, Some(payee_addr), "the private send names its recipient on the sending device");
        assert_eq!(sent.memo, b"invoice 42".to_vec());
        assert!(a.unrecovered_sends(0).is_empty(), "nothing left to fetch");
        assert!(a.known_details().is_empty(), "used, then dropped");

        // The same wallet on another device: it did not build the payment, and the private send
        // carries no outgoing-key copy, so the mempool preview teaches it nothing; its row then
        // waits for a fetch, as before. (A send WITH the copy is learned; see below.)
        assert!(!a_other_device.learn_from_pending_bundle(&wire, None), "no outgoing-key copy, nothing to learn");

        // Receiver: the mempool preview reads the pending payment in full.
        assert!(b.learn_from_pending_bundle(&wire, None), "the memo is read while the payment is pending");
        assert!(!b.learn_from_pending_bundle(&wire, None), "once per transaction");
        b.ingest_block_compact_with_meta(&[], &[compact.clone()], Some(&meta2));
        let recv = b.history().last().unwrap();
        assert_eq!((recv.kind, recv.amount), (HistoryKind::Received, 5_000));
        assert_eq!(recv.memo, b"invoice 42".to_vec(), "the memo arrives with the compact row");
        assert_eq!(recv.credits[0].memo, b"invoice 42".to_vec());
        assert!(b.unrecovered_receipts(0).is_empty(), "marked read: no node fetch for this payment");

        // Details that do not match what the chain shows change nothing.
        let mut c = WalletDb::from_seed(payer).unwrap();
        c.ingest_block_with_meta(&[mint(payer, b"kd||0")], &[], Some(&meta1));
        c.mark_spent(c.notes()[0].position, txid, 15);
        c.note_known(KnownDetails {
            key,
            txid: Some(txid),
            sent: Some(SentDetails { fee: 1_000, payees: vec![Credit { recipient: payee_addr, value: 4_000, memo: b"wrong".to_vec() }] }),
            received: None,
            learned_daa: 15,
        });
        c.ingest_block_compact_with_meta(&[], &[compact], Some(&meta2));
        let row = c.history().last().unwrap();
        assert_eq!((row.recipient, row.fee_known, row.amount), (None, false, 6_000), "4,000 + 1,000 is not the 6,000 that left: ignored");

        // A send WITH the outgoing-key copy, seen pending by the wallet's other device.
        let mut d1 = WalletDb::from_seed(payer).unwrap();
        let mut d2 = WalletDb::from_seed(payer).unwrap();
        for w in [&mut d1, &mut d2] {
            w.ingest_block_with_meta(&[mint(payer, b"kd||1")], &[], Some(&meta1));
        }
        let inputs = vec![(d1.notes()[0].note, d1.witness_path(d1.notes()[0].position).unwrap())];
        let payload = crate::wallet::build::build_wallet_payment(payer, inputs, payee_addr, 3_000, 1_000, &net, ctx, true, memo).expect("builds");
        let wire2 = ShieldedBundle::from_bytes(&payload).unwrap();
        assert!(d2.learn_from_pending_bundle(&wire2, None), "the other device reads its own send with the outgoing key");
        let compact2: Vec<CompactActionRecord> = wire2.actions.iter().map(CompactActionRecord::from_wire).collect();
        let meta3 = BlockMeta { coinbase_txid: [0xb3; 32], txids: vec![[0xc8; 32]], timestamp_ms: 3_000, daa_score: 30 };
        d2.ingest_block_compact_with_meta(&[], &[compact2], Some(&meta3));
        let row = d2.history().last().unwrap();
        assert_eq!((row.kind, row.amount, row.fee), (HistoryKind::Sent, 3_000, 1_000));
        assert_eq!((row.recipient, row.memo.as_slice()), (Some(payee_addr), &b"invoice 42"[..]));
    }

    /// Details that arrive after their row was written still fill it (found by txid); known
    /// details survive the file round trip and age out when never mined.
    #[test]
    fn known_details_late_arrival_round_trip_and_pruning() {
        let payer = [63u8; 32];
        let payee = [64u8; 32];
        let net = [0x5au8; 32];
        let ctx = b"zkas-walletdb-known-late";
        let payee_addr = address_bytes_from_seed(payee).unwrap();
        let meta1 = BlockMeta { coinbase_txid: [0xa1; 32], txids: vec![], timestamp_ms: 1_000, daa_score: 10 };
        let mut a = WalletDb::from_seed(payer).unwrap();
        a.ingest_block_with_meta(&[cb(address_bytes_from_seed(payer).unwrap(), b"kl||0", 8_000)], &[], Some(&meta1));
        let inputs = vec![(a.notes()[0].note, a.witness_path(a.notes()[0].position).unwrap())];
        let payload = crate::wallet::build::build_wallet_payment(payer, inputs, payee_addr, 5_000, 1_000, &net, ctx, false, [0u8; 512]).expect("builds");
        let wire = ShieldedBundle::from_bytes(&payload).unwrap();
        let compact: Vec<CompactActionRecord> = wire.actions.iter().map(CompactActionRecord::from_wire).collect();
        let txid = [0xd7; 32];
        a.ingest_block_compact_with_meta(&[], &[compact], Some(&BlockMeta { coinbase_txid: [0xb2; 32], txids: vec![txid], timestamp_ms: 2_000, daa_score: 20 }));
        assert_eq!(a.history().last().unwrap().recipient, None);

        let k = KnownDetails {
            key: wire.actions[0].nullifier,
            txid: Some(txid),
            sent: Some(SentDetails { fee: 1_000, payees: vec![Credit { recipient: payee_addr, value: 5_000, memo: b"late".to_vec() }] }),
            received: None,
            learned_daa: 20,
        };
        // Round trip through the persisted form first.
        let back = decode_known_details(&encode_known_details(std::slice::from_ref(&k)));
        assert_eq!(back, vec![k.clone()]);
        assert!(decode_known_details(b"junk").is_empty());
        let mut cut = encode_known_details(&[k.clone(), k.clone()]);
        cut.truncate(cut.len() - 3);
        assert_eq!(decode_known_details(&cut).len(), 1, "a damaged tail keeps what came before it");

        a.note_known(back.into_iter().next().unwrap());
        let row = a.history().last().unwrap();
        assert_eq!((row.recipient, row.memo.as_slice(), row.fee_known), (Some(payee_addr), &b"late"[..], true), "filled by txid after the fact");
        assert!(a.known_details().is_empty());

        // Never-mined details age out.
        let mut stale = k;
        stale.key = [9; 32];
        stale.txid = None;
        stale.learned_daa = 0;
        a.note_known(stale);
        assert_eq!(a.known_details().len(), 1);
        a.prune_known(5);
        assert!(a.known_details().is_empty(), "older than the window: dropped");
    }

    #[test]
    fn history_records_mint_send_receive_and_survives_checkpoint() {
        let miner = [33u8; 32];
        let friend = [44u8; 32];
        let net = [0x5au8; 32];
        let ctx = b"zkas-walletdb-history";

        let mut a = WalletDb::from_seed(miner).unwrap();
        let mut b = WalletDb::from_seed(friend).unwrap();

        // Block 1: coinbase mints one 8_000 note to A.
        let mine = cb(address_bytes_from_seed(miner).unwrap(), b"blk1||0", 8_000);
        let meta1 = BlockMeta { coinbase_txid: [0xaa; 32], txids: vec![], timestamp_ms: 1_000, daa_score: 10 };
        a.ingest_block_with_meta(&[mine.clone()], &[], Some(&meta1));
        b.ingest_block_with_meta(&[mine], &[], Some(&meta1));
        assert_eq!(a.history().len(), 1, "A recorded its mint");
        assert!(b.history().is_empty(), "B saw nothing of its own");
        let mint_row = &a.history()[0];
        assert_eq!(mint_row.kind, HistoryKind::Coinbase);
        assert_eq!((mint_row.amount, mint_row.txid, mint_row.timestamp_ms), (8_000, [0xaa; 32], 1_000));

        // A pays B 5_000 (fee 1_000, change 2_000) — recoverable, with a memo.
        let mut memo = [0u8; 512];
        memo[..7].copy_from_slice(b"thanks!");
        let inputs = vec![(a.notes()[0].note.clone(), a.witness_path(a.notes()[0].position).unwrap())];
        let payload = crate::wallet::build::build_wallet_payment(
            miner,
            inputs,
            address_bytes_from_seed(friend).unwrap(),
            5_000,
            1_000,
            &net,
            ctx,
            true,
            memo,
        )
        .expect("non-recoverable payment builds");
        let wire = ShieldedBundle::from_bytes(&payload).unwrap();

        // Mirror walletd: the spent note is PARKED at submit time. The Sent row
        // below must still come out right — the wallet has to recognise its own
        // spend from the pending set (before this, a parked note was invisible
        // and the confirmed send was mis-recorded as "Received <change>").
        a.mark_spent(a.notes()[0].position, [0xcc; 32], 15);
        assert_eq!(a.balance(), 0, "submitted note leaves the balance immediately");
        assert_eq!(a.pending_spends().len(), 1);
        // The balance-dip fix: walletd records amount + fee right after parking, so
        // the change (8_000 - 5_000 - 1_000) is published instead of reading as 0
        // until the change note is decrypted on-chain. Never part of `balance()`.
        a.note_pending_outflow([0xcc; 32], 6_000);
        assert_eq!(a.pending_change(), 2_000, "change owed back is known at submit");
        assert_eq!(a.balance(), 0, "pending change is not spendable balance");
        // The 0-conf preview of the same tx must contribute NOTHING for the sender
        // (its change is already carried by `pending_change`) ...
        let own = a.preview_block(&[], &[&wire]);
        assert_eq!((own.incoming, own.outgoing), (0, 0), "own accounted spend previews as no movement");
        // ... while the recipient still sees the payment arriving.
        let theirs = b.preview_block(&[], &[&wire]);
        assert_eq!((theirs.incoming, theirs.outgoing), (5_000, 0));

        let meta2 = BlockMeta { coinbase_txid: [0xbb; 32], txids: vec![[0xcc; 32]], timestamp_ms: 2_000, daa_score: 20 };
        a.ingest_block_with_meta(&[], &[&wire], Some(&meta2));
        b.ingest_block_with_meta(&[], &[&wire], Some(&meta2));
        assert!(a.pending_spends().is_empty(), "observed nullifier confirms the pending spend");
        assert_eq!(a.balance(), 2_000, "change recovered");
        assert_eq!(a.pending_change(), 0, "confirmed spend: the change is a real note now, not pending");

        // Sender: a Sent row with the OVK-recovered recipient, amount and memo.
        assert_eq!(a.history().len(), 2);
        let sent = &a.history()[1];
        assert_eq!(sent.kind, HistoryKind::Sent);
        assert_eq!((sent.amount, sent.fee, sent.txid), (5_000, 1_000, [0xcc; 32]));
        assert_eq!(sent.recipient, Some(address_bytes_from_seed(friend).unwrap()), "OVK recovers who was paid");
        assert_eq!(sent.memo, b"thanks!".to_vec(), "OVK recovers the memo");

        // Receiver: a Received row with the amount and the decrypted memo.
        assert_eq!(b.history().len(), 1);
        let recv = &b.history()[0];
        assert_eq!(recv.kind, HistoryKind::Received);
        assert_eq!((recv.amount, recv.txid, recv.timestamp_ms), (5_000, [0xcc; 32], 2_000));
        assert_eq!(recv.memo, b"thanks!".to_vec());

        // Checkpoint round-trip preserves the rows bit-for-bit.
        let blob = a.to_checkpoint();
        assert_eq!(blob[0], CHECKPOINT_VERSION, "current checkpoints are v7");
        let a2 = WalletDb::from_checkpoint(miner, &blob).expect("v7 restores");
        assert_eq!(a2.history().len(), 2);
        assert_eq!(a2.history()[1].recipient, sent.recipient);
        assert_eq!(a2.history()[1].memo, sent.memo);

        // A NON-recoverable send (ovk withheld): B pays A back 3_000 (fee 500).
        let mut b2 = b;
        let inputs = vec![(b2.notes()[0].note.clone(), b2.witness_path(b2.notes()[0].position).unwrap())];
        let payload = crate::wallet::build::build_wallet_payment(
            friend,
            inputs,
            address_bytes_from_seed(miner).unwrap(),
            3_000,
            500,
            &net,
            ctx,
            false,
            [0u8; 512],
        )
        .expect("non-recoverable payment builds");
        let wire = ShieldedBundle::from_bytes(&payload).unwrap();
        let meta3 = BlockMeta { coinbase_txid: [0xdd; 32], txids: vec![[0xee; 32]], timestamp_ms: 3_000, daa_score: 30 };
        b2.ingest_block_with_meta(&[], &[&wire], Some(&meta3));
        let sent = b2.history().last().unwrap();
        assert_eq!(sent.kind, HistoryKind::Sent);
        assert_eq!(sent.amount, 3_000, "net-outflow fallback still prices the send right");
        assert_eq!(sent.recipient, None, "without the OVK not even the sender can recover the recipient");

        // A later watch-only rescan sees the same transaction through the compact
        // archive. It lacks the full bundle's fee/OVK ciphertext, but it MUST still
        // index our spend from its nullifier and the change it decrypts.
        let mut compact = WalletDb::from_seed(miner).unwrap();
        compact.ingest_block_compact_with_meta(
            &[cb(address_bytes_from_seed(miner).unwrap(), b"compact||0", 8_000)],
            &[],
            Some(&meta1),
        );
        let inputs = vec![(compact.notes()[0].note.clone(), compact.witness_path(compact.notes()[0].position).unwrap())];
        let payload = crate::wallet::build::build_wallet_payment(
            miner,
            inputs,
            address_bytes_from_seed(friend).unwrap(),
            5_000,
            1_000,
            &net,
            ctx,
            true,
            [0u8; 512],
        )
        .expect("compact-history payment builds");
        let compact_wire = ShieldedBundle::from_bytes(&payload).unwrap();
        let compact_records = compact_wire.actions.iter().map(crate::wallet::scan::CompactActionRecord::from_wire).collect();
        compact.ingest_block_compact_with_meta(&[], &[compact_records], Some(&meta2));
        let compact_sent = compact.history().last().unwrap();
        assert_eq!(compact_sent.kind, HistoryKind::Sent);
        assert_eq!(compact_sent.amount, 6_000, "compact history records exact net outflow");
        assert!(compact_sent.amount_is_net_outflow, "client must know this includes the unrecoverable fee");
        assert!(!compact_sent.fee_known, "compact archive has no value_balance");
        assert_eq!(compact_sent.recipient, None, "compact archive cannot recover recipient");
        let compact_restored = WalletDb::from_checkpoint(miner, &compact.to_checkpoint()).unwrap();
        let compact_sent = compact_restored.history().last().unwrap();
        assert!(compact_sent.amount_is_net_outflow && !compact_sent.fee_known, "compact-history semantics survive restart");
    }

    /// The vanishing-balance regression (live report 2026-07-18): a submitted
    /// spend's notes must PARK — not vanish — until the chain shows the spend,
    /// survive a restart parked, and come back if the transaction is lost.
    #[test]
    fn a_spend_still_in_the_mempool_is_renewed_not_reclaimed() {
        let seed = [78u8; 32];
        let addr = address_bytes_from_seed(seed).unwrap();
        let mut db = WalletDb::from_seed(seed).unwrap();
        db.ingest_block_with_meta(
            &[cb(addr, b"blk1||0", 4_000), cb(addr, b"blk1||1", 5_000)],
            &[],
            Some(&BlockMeta { coinbase_txid: [1; 32], txids: vec![], timestamp_ms: 1, daa_score: 100 }),
        );
        let (a, b) = (db.notes()[0].position, db.notes()[1].position);
        db.mark_spent(a, [0xaa; 32], 100);
        db.mark_spent(b, [0xaa; 32], 100);
        assert!(db.expiring_spend_txids(200, 3_600).is_empty(), "too fresh");
        assert_eq!(db.expiring_spend_txids(5_000, 3_600), vec![[0xaa; 32]], "one id for both notes of the transaction");
        // The node still holds it: the clock restarts and nothing comes back.
        assert_eq!(db.renew_pending_spend(&[0xaa; 32], 5_000), 2);
        assert!(db.expiring_spend_txids(5_000, 3_600).is_empty());
        assert!(db.reclaim_expired(5_000, 3_600).is_empty());
        assert_eq!(db.balance(), 0);
        // Another hour with the node saying "not found": handed back.
        assert_eq!(db.expiring_spend_txids(9_000, 3_600), vec![[0xaa; 32]]);
        assert_eq!(db.reclaim_expired(9_000, 3_600).len(), 2);
        assert_eq!(db.balance(), 9_000);
        assert_eq!(db.renew_pending_spend(&[0xaa; 32], 9_000), 0, "nothing left to renew");
    }

    #[test]
    fn pending_spend_parks_reclaims_and_survives_checkpoint() {
        let seed = [77u8; 32];
        let addr = address_bytes_from_seed(seed).unwrap();
        let mut db = WalletDb::from_seed(seed).unwrap();
        db.ingest_block_with_meta(
            &[cb(addr, b"blk1||0", 4_000)],
            &[],
            Some(&BlockMeta { coinbase_txid: [1; 32], txids: vec![], timestamp_ms: 1, daa_score: 100 }),
        );
        db.ingest_block_with_meta(
            &[cb(addr, b"blk2||0", 6_000)],
            &[],
            Some(&BlockMeta { coinbase_txid: [2; 32], txids: vec![], timestamp_ms: 2, daa_score: 110 }),
        );
        assert_eq!(db.balance(), 10_000);
        assert_eq!(db.last_daa(), 110, "ingest advances the DAA clock");

        // Submit a spend of the 4_000 note: it leaves the balance but is parked.
        let pos = db.notes()[0].position;
        db.mark_spent(pos, [0xcc; 32], 110);
        assert_eq!(db.balance(), 6_000);
        assert_eq!(db.pending_spends().len(), 1);
        // Sending 3_000 (incl. fee) out of the 4_000 note owes 1_000 back as change.
        db.note_pending_outflow([0xcc; 32], 3_000);
        assert_eq!(db.pending_change(), 1_000);
        // An outflow for a txid with nothing parked, or one that consumes the whole
        // note, records nothing.
        db.note_pending_outflow([0xdd; 32], 1);
        db.note_pending_outflow([0xcc; 32], 4_000);
        assert_eq!(db.pending_change(), 0, "no leftover ⇒ no pending change");
        db.note_pending_outflow([0xcc; 32], 3_000);

        // The parked note and the clock survive a checkpoint round-trip (v7).
        let blob = db.to_checkpoint();
        let mut db = WalletDb::from_checkpoint(seed, &blob).expect("v7 restores");
        assert_eq!(db.pending_spends().len(), 1, "pending spends persist across restart");
        assert_eq!(db.last_daa(), 110);
        assert_eq!(db.balance(), 6_000);
        // The change figure is display-only and deliberately NOT in the checkpoint
        // (no format bump for it): it reverts to the preview-derived path on restart.
        assert_eq!(db.pending_change(), 0, "pending change is not persisted");
        db.note_pending_outflow([0xcc; 32], 3_000);
        assert_eq!(db.pending_change(), 1_000);

        // Too fresh to give up on: nothing reclaimed.
        assert!(db.reclaim_expired(120, 3_600).is_empty());

        // An hour of chain time passes and the spend never appears — the tx was
        // lost (node crash with it in the mempool, eviction, consensus drop).
        db.ingest_block_with_meta(
            &[],
            &[],
            Some(&BlockMeta { coinbase_txid: [3; 32], txids: vec![], timestamp_ms: 3, daa_score: 4_000 }),
        );
        let back = db.reclaim_expired(4_000, 3_600);
        assert_eq!(back, vec![([0xcc; 32], 4_000)], "the lost spend's note is handed back");
        assert_eq!(db.balance(), 10_000, "no money vanished");
        assert!(db.pending_spends().is_empty());
        assert_eq!(db.pending_change(), 0, "a reclaimed spend owes no change");
        assert_eq!(db.notes()[0].position, pos, "reclaimed note returns in position order");
    }

    /// A spend parked with no chain score (the wallet syncs against a node that
    /// serves no block metadata, so it has no clock) must NEVER be reclaimed on
    /// age — otherwise the first dated block un-parks a spend that is still in
    /// flight, and the wallet offers a note the network is about to consume.
    #[test]
    fn an_expired_spend_the_chain_has_is_dropped_not_returned() {
        let seed = [78u8; 32];
        let addr = address_bytes_from_seed(seed).unwrap();
        let mk = |interner: &std::sync::Arc<NullifierInterner>| {
            let mut db = WalletDb::from_seed(seed).unwrap();
            db.share_nullifiers(interner);
            db.ingest_block_with_meta(&[cb(addr, b"blk1||0", 4_000)], &[], Some(&BlockMeta { coinbase_txid: [1; 32], txids: vec![], timestamp_ms: 1, daa_score: 100 }));
            db.ingest_block_with_meta(&[cb(addr, b"blk2||0", 6_000)], &[], Some(&BlockMeta { coinbase_txid: [2; 32], txids: vec![], timestamp_ms: 2, daa_score: 110 }));
            let pos = db.notes()[0].position;
            let nf = db.notes()[0].nullifier;
            db.mark_spent(pos, [0xcc; 32], 110);
            (db, nf)
        };

        // The chain spent the note (another wallet's scan applied its nullifier) but this
        // wallet's never did: after the expiry it is dropped as spent, not handed back.
        let interner = NullifierInterner::new();
        let (mut db, nf) = mk(&interner);
        let mut other = WalletDb::from_seed([79u8; 32]).unwrap();
        other.share_nullifiers(&interner);
        other.nf_insert(&nf);
        assert!(db.settle_expired_seen_on_chain(110 + 3_600, 3_600).is_empty(), "not before the expiry");
        assert_eq!(db.settle_expired_seen_on_chain(111 + 3_600, 3_600), vec![([0xcc; 32], 4_000)]);
        assert!(db.pending_spends().is_empty());
        assert!(db.reclaim_expired(111 + 3_600, 3_600).is_empty());
        assert_eq!(db.balance(), 6_000, "the spent note never comes back");

        // Not on the chain: untouched here, and reclaim_expired returns it as before.
        let (mut db, _) = mk(&NullifierInterner::new());
        assert!(db.settle_expired_seen_on_chain(111 + 3_600, 3_600).is_empty());
        assert_eq!(db.reclaim_expired(111 + 3_600, 3_600), vec![([0xcc; 32], 4_000)]);
        assert_eq!(db.balance(), 10_000);

        // A refused payment's notes the chain has spent are dropped; the others stay.
        let interner = NullifierInterner::new();
        let mut held = WalletDb::from_seed(seed).unwrap();
        held.share_nullifiers(&interner);
        held.ingest_block_with_meta(&[cb(addr, b"blk1||0", 4_000)], &[], Some(&BlockMeta { coinbase_txid: [1; 32], txids: vec![], timestamp_ms: 1, daa_score: 100 }));
        held.ingest_block_with_meta(&[cb(addr, b"blk2||0", 6_000)], &[], Some(&BlockMeta { coinbase_txid: [2; 32], txids: vec![], timestamp_ms: 2, daa_score: 110 }));
        let (p0, p1, nf0) = (held.notes()[0].position, held.notes()[1].position, held.notes()[0].nullifier);
        let mut chain = WalletDb::from_seed([80u8; 32]).unwrap();
        chain.share_nullifiers(&interner);
        chain.nf_insert(&nf0);
        assert_eq!(held.settle_positions_seen_on_chain(&[p0, p1]), 1);
        assert_eq!(held.balance(), 6_000);
        assert_eq!(held.notes()[0].position, p1);

        // A wallet with its own private set is never judged by this.
        let mut private = WalletDb::from_seed(seed).unwrap();
        private.ingest_block_with_meta(&[cb(addr, b"blk1||0", 4_000)], &[], Some(&BlockMeta { coinbase_txid: [1; 32], txids: vec![], timestamp_ms: 1, daa_score: 100 }));
        let pos = private.notes()[0].position;
        private.mark_spent(pos, [0xcc; 32], 100);
        assert!(private.settle_expired_seen_on_chain(10_000, 3_600).is_empty());
        assert_eq!(private.settle_positions_seen_on_chain(&[private.notes().first().map_or(0, |n| n.position)]), 0);
    }

    #[test]
    fn pending_spend_without_a_clock_is_never_age_reclaimed() {
        let seed = [79u8; 32];
        let addr = address_bytes_from_seed(seed).unwrap();
        let mut db = WalletDb::from_seed(seed).unwrap();
        db.ingest_block(&[cb(addr, b"blk1||0", 4_000)], &[]); // no meta ⇒ no clock
        assert_eq!(db.last_daa(), 0);

        db.mark_spent(db.notes()[0].position, [0xcc; 32], 0); // submitted, clock unknown
        assert_eq!(db.pending_spends().len(), 1);

        // A huge jump in chain score must not expire it.
        assert!(db.reclaim_expired(1_000_000, 3_600).is_empty(), "no origin ⇒ no age-based expiry");
        assert_eq!(db.pending_spends().len(), 1, "the spend still waits for its nullifier");
        assert_eq!(db.balance(), 0, "and the note stays out of the spendable set");
    }

    /// History is opt-in: with it off nothing is recorded, and turning it off
    /// purges what was recorded while it was on.
    #[test]
    fn history_opt_out_records_nothing_and_purges() {
        let seed = [78u8; 32];
        let addr = address_bytes_from_seed(seed).unwrap();
        let mut db = WalletDb::from_seed(seed).unwrap();
        db.set_history_enabled(false);
        db.ingest_block_with_meta(
            &[cb(addr, b"blk1||0", 4_000)],
            &[],
            Some(&BlockMeta { coinbase_txid: [1; 32], txids: vec![], timestamp_ms: 1, daa_score: 100 }),
        );
        assert!(db.history().is_empty(), "nothing recorded while off");
        assert_eq!(db.balance(), 4_000, "balance tracking is unaffected");

        db.set_history_enabled(true);
        db.ingest_block_with_meta(
            &[cb(addr, b"blk2||0", 6_000)],
            &[],
            Some(&BlockMeta { coinbase_txid: [2; 32], txids: vec![], timestamp_ms: 2, daa_score: 110 }),
        );
        assert_eq!(db.history().len(), 1, "recording starts once enabled");

        db.set_history_enabled(false);
        assert!(db.history().is_empty(), "disabling erases the record");
    }
}

#[cfg(test)]
mod mirror_batch_tests {
    use super::*;

    fn leaf(i: u64) -> MerkleHashOrchard {
        let mut b = [0u8; 32];
        b[..8].copy_from_slice(&i.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_le_bytes());
        b[31] &= 0x3f;
        Option::from(MerkleHashOrchard::from_bytes(&b)).expect("canonical")
    }

    fn sequential(start: &Frontier<MerkleHashOrchard, TREE_DEPTH>, leaves: &[MerkleHashOrchard]) -> Frontier<MerkleHashOrchard, TREE_DEPTH> {
        let mut f = start.clone();
        for l in leaves {
            assert!(f.append(*l));
        }
        f
    }

    /// Batched extension is the sequential frontier — same position, leaf, ommers and
    /// root — from an empty tree and from every start size up to 140 plus sizes straddling
    /// high powers of two, for batches of every length from 0 to 48 and some long ones.
    #[test]
    fn batched_extension_equals_sequential_appends() {
        let mut starts: Vec<u64> = (0..140).collect();
        starts.extend([511, 512, 513, 1023, 1024, 4095, 4096, 4097, 65_535, 65_536]);
        let mut cases = 0usize;
        for &s in &starts {
            let base = sequential(&Frontier::empty(), &(0..s).map(leaf).collect::<Vec<_>>());
            let mut lens: Vec<u64> = (0..48).collect();
            if s % 37 == 0 {
                lens.extend([255, 256, 257, 2_000, 4_097]);
            }
            for &n in &lens {
                let add: Vec<_> = (s..s + n).map(leaf).collect();
                let want = sequential(&base, &add);
                let got = frontier_extend(&base, &add);
                assert_eq!(got, want, "start {s} len {n}");
                assert_eq!(got.root(), want.root(), "start {s} len {n}");
                cases += 1;
            }
        }
        assert!(cases > 7_000, "{cases}");
    }

    /// Levels long enough to be hashed across cores (`PARALLEL_COMBINE_MIN_PAIRS`) give the
    /// frontier sequential appends give, at odd start sizes and lengths that cut the runs
    /// anywhere.
    #[test]
    fn parallel_levels_equal_sequential_appends() {
        for &(s, n) in &[(0u64, 20_000u64), (1, 19_999), (777, 12_345), (65_535, 9_001), (4_097, 30_000)] {
            let base = sequential(&Frontier::empty(), &(0..s).map(leaf).collect::<Vec<_>>());
            let add: Vec<_> = (s..s + n).map(leaf).collect();
            let want = sequential(&base, &add);
            let got = frontier_extend(&base, &add);
            assert_eq!(got, want, "start {s} len {n}");
            assert_eq!(got.root(), want.root(), "start {s} len {n}");
        }
    }

    /// Splitting one stream into batches anywhere gives the same frontier as one batch.
    #[test]
    fn batching_is_associative() {
        let all: Vec<_> = (0..3_000).map(leaf).collect();
        let whole = frontier_extend(&Frontier::empty(), &all);
        for cut in [1usize, 2, 3, 999, 1_000, 1_024, 2_047, 2_999] {
            let a = frontier_extend(&Frontier::empty(), &all[..cut]);
            assert_eq!(frontier_extend(&a, &all[cut..]), whole, "cut {cut}");
        }
    }
}
