//! Coin-holder voting against a running node.
//!
//! The protocol (polls, ballots, the ballot box, the counting rules) is
//! [`kaspa_shielded_core::vote`] and needs no node. This crate is the part that talks to one:
//!
//! - the **snapshot facts** a poll is defined with, and their check against the node;
//! - a **snapshot view** of a wallet: its notes as they stood at the snapshot block, whatever it
//!   has spent since, each with a witness that leads to the snapshot root;
//! - **posting** a ballot (or a poll definition) to the ballot box with an ordinary payment;
//! - the **tally**: every carrier accepted in the poll's window, in chain order.
//!
//! Nothing here needs a consensus change. A ballot is never submitted as a transaction; only the
//! carrier that publishes it is.

use std::collections::HashSet;

use kaspa_consensus_core::config::params::Params;
use kaspa_consensus_core::tx::{TX_VERSION_SHIELDED, Transaction};
use kaspa_grpc_client::GrpcClient;
use kaspa_rpc_core::{
    GetShieldedTreeStateRequest, GetShieldedTreeStateResponse, RpcHash, RpcShieldedChainBlock, RpcTransaction, api::rpc::RpcApi,
    notify::mode::NotificationMode,
};
use kaspa_shielded_core::bundle::ShieldedBundle;
use kaspa_shielded_core::coinbase::{CoinbaseNoteDesc, derive_coinbase_note_desc};
use kaspa_shielded_core::tree::{FrontierState, GlobalTree, NoteCommitmentTree};
use kaspa_shielded_core::vote::{
    BoxKind, BoxMessage, CarrierError, Count, Intent, MAX_BALLOT_NOTES, NEVER, Offered, Poll, SALT_LEN, Standing, Tally, ballot_id, build_ballot_with,
    compact_box_hits, is_checkpoint_snapshot, parse_ballot, spent_set_hash,
};
use kaspa_shielded_core::vote_roll::{PoolBuilder, PoolFacts, Roll};
use kaspa_shielded_core::wallet::CompactActionRecord;
use kaspa_shielded_core::wallet::build::{SendShape, build_wallet_payment_multi_anchored_with};
use kaspa_shielded_core::walletdb::WalletDb;
use kaspa_shielded_core::{MerklePath, Note};
use kaspa_shielded_wallet::{payment_tx, payment_tx_context};
use zkas_wallet_engine::payment::min_relay_fee_for_actions;

pub mod serve;

/// Raw Orchard address length: what a shielded coinbase output carries in its script.
const ORCHARD_SCRIPT_LEN: usize = 43;
/// Chain blocks per `GetShieldedBlocks` page.
const PAGE: u64 = 1000;
/// Blue-score units held back, beyond the consensus anchor depth, when choosing the anchor of a
/// carrier payment, so the anchor is still deep enough when the transaction is mined.
const ANCHOR_SLACK: u64 = 30;
/// How long a note stays set aside after a carrier spent it without the spend being seen on
/// chain. Past the anchor age bound a carrier can no longer be mined, so the note is free again.
const HOLD: std::time::Duration = std::time::Duration::from_secs(8 * 3600);
/// Longest one node call may take. The gRPC client fails a call only at its own 500 s timeout,
/// so without this a half-open connection stalls a tally pass or a relay request for minutes
/// (walletd bounds its node calls the same way).
const CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
/// Most selected-chain checkpoints [`Node::checkpoint_below`] steps back through before giving up.
const CHECKPOINT_SEARCH: u64 = 64;

/// Run one node call under [`CALL_TIMEOUT`].
async fn deadline<T, E: std::fmt::Display>(what: &str, call: impl std::future::Future<Output = Result<T, E>>) -> Result<T, String> {
    match tokio::time::timeout(CALL_TIMEOUT, call).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(format!("{what} failed: {e}")),
        Err(_) => Err(format!("{what} did not answer within {} s", CALL_TIMEOUT.as_secs())),
    }
}

/// Whether a full bundle is the one the chain's permanent compact records describe for its
/// transaction: the same actions, field for field. The memos are not in the records, but every
/// chunk the ballot box reads is bound to its memo by the note's diversifier
/// ([`kaspa_shielded_core::vote::chunk_diversifier`]), and the diversifier is in the records.
/// So a carrier body that passes this, from any source, reads to the same message the chain holds.
fn matches_records(bundle: &ShieldedBundle, records: &[CompactActionRecord]) -> bool {
    bundle.actions.len() == records.len() && bundle.actions.iter().zip(records).all(|(a, r)| CompactActionRecord::from_wire(a) == *r)
}

/// The note tree and spent set after one selected-chain block, as the node reports them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub block: [u8; 32],
    pub daa: u64,
    pub leaves: u64,
    pub root: [u8; 32],
    /// `None` when the node keeps no count for that block (validated by an older build).
    pub nullifiers: Option<u64>,
}

fn snapshot_of(ts: &GetShieldedTreeStateResponse) -> Result<Snapshot, String> {
    let fs = FrontierState {
        size: ts.size,
        leaf: (ts.size > 0).then(|| ts.leaf.as_bytes()),
        ommers: ts.ommers.iter().map(|h| h.as_bytes()).collect(),
    };
    let tree = GlobalTree::from_state(&fs).map_err(|e| format!("the node served an inconsistent tree frontier: {e:?}"))?;
    Ok(Snapshot {
        block: ts.block_hash.as_bytes(),
        daa: ts.daa_score,
        leaves: ts.size,
        root: tree.anchor().to_bytes(),
        nullifiers: ts.nullifier_count,
    })
}

/// A sorted set of nullifiers: the chain's spent set after a poll's snapshot block.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpentSet(Vec<[u8; 32]>);

impl SpentSet {
    pub fn from_unsorted(mut v: Vec<[u8; 32]>) -> Self {
        v.sort_unstable();
        v.dedup();
        SpentSet(v)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn contains(&self, nullifier: &[u8; 32]) -> bool {
        self.0.binary_search(nullifier).is_ok()
    }

    /// The hash a poll carries of its snapshot's spent set (`vote::spent_set_hash`).
    pub fn hash(&self) -> [u8; 32] {
        spent_set_hash(&self.0)
    }

    /// Whether this is the spent set the poll names: the same count and the same hash. For a poll
    /// voted from a roll's pool that is the set of pool notes spent by transfers.
    pub fn matches(&self, poll: &Poll) -> bool {
        self.matches_facts(poll.snapshot_nullifiers, &poll.snapshot_spent_hash)
    }

    /// Whether this set has `count` members and hashes to `hash`.
    pub fn matches_facts(&self, count: u64, hash: &[u8; 32]) -> bool {
        self.0.len() as u64 == count && self.hash() == *hash
    }

    /// The nullifiers, sorted.
    pub fn as_slice(&self) -> &[[u8; 32]] {
        &self.0
    }

    /// File form: the sorted nullifiers, 32 bytes each.
    pub fn to_file_bytes(&self) -> Vec<u8> {
        self.0.concat()
    }

    /// Read a file written by [`Self::to_file_bytes`], from any source. `None` unless it is
    /// sorted, distinct and exactly the set `poll` names, so a copy of the set is never a
    /// different answer than the replay, only a shortcut for it.
    pub fn from_file_bytes(bytes: &[u8], poll: &Poll) -> Option<Self> {
        Self::from_file_bytes_for(bytes, poll.snapshot_nullifiers, &poll.snapshot_spent_hash)
    }

    /// [`Self::from_file_bytes`] against a count and hash (a roll's snapshot, say).
    pub fn from_file_bytes_for(bytes: &[u8], count: u64, hash: &[u8; 32]) -> Option<Self> {
        if !bytes.len().is_multiple_of(32) {
            return None;
        }
        let v: Vec<[u8; 32]> = bytes.chunks_exact(32).map(|c| c.try_into().expect("32 bytes")).collect();
        let set = SpentSet(v);
        (set.0.windows(2).all(|w| w[0] < w[1]) && set.matches_facts(count, hash)).then_some(set)
    }
}

/// One ballot (or reveal) the tally looked at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BallotRecord {
    pub txid: [u8; 32],
    /// DAA score of the chain block that accepted the carrier.
    pub accepted_daa: u64,
    /// What the tally said when it was offered. Its standing now may differ (a later ballot may
    /// have replaced it, its coins may have moved, a reveal may have opened it): see
    /// [`TallyReport::standings`].
    pub outcome: Offered,
    /// The ballot's id ([`ballot_id`]); for a reveal, the id of the message body.
    pub ballot: [u8; 32],
    pub reveal: bool,
}

/// The result of counting a poll up to some point of the chain.
#[derive(Clone, Debug)]
pub struct TallyReport {
    /// Weight per choice, in the poll's order.
    pub totals: Vec<u64>,
    /// The whole count: totals, sealed weight, ballots in and out.
    pub count: Count,
    /// Each ballot the count holds, by id, with its standing now.
    pub standings: Vec<([u8; 32], Standing)>,
    pub ballots: Vec<BallotRecord>,
    /// Carriers addressed to the ballot box in the window whose chunks do not form a message.
    pub unreadable: u64,
    /// DAA score of the last chain block counted.
    pub counted_to_daa: u64,
    /// The chain has passed the poll's closing score.
    pub closed: bool,
    /// The closing score is deeper than the finality depth: the result can no longer change.
    pub is_final: bool,
    /// This node checked the poll's snapshot against its own chain ([`Node::check_poll`]).
    pub facts_checked: bool,
}

/// A poll's count in progress: feed it to [`Node::advance_tally`] as the chain grows.
#[derive(Clone, Debug)]
pub struct TallyRun {
    pub tally: Tally,
    /// The last chain block counted.
    pub cursor: Option<[u8; 32]>,
    pub counted_to_daa: u64,
    pub ballots: Vec<BallotRecord>,
    pub unreadable: u64,
    /// The chain has passed the last score that can change the count (the close, the end of a
    /// hold, the end of the reveals); nothing more will be counted. Never for a poll that never
    /// settles.
    pub closed: bool,
    /// Every counted ballot by its id ([`ballot_id`]), with the carrier that brought it. A wallet
    /// that hands in a ballot already counted is answered with that carrier.
    pub counted_ids: std::collections::HashMap<[u8; 32], [u8; 32]>,
}

impl TallyRun {
    pub fn new(poll: Poll) -> Self {
        TallyRun {
            tally: Tally::new(poll),
            cursor: None,
            counted_to_daa: 0,
            ballots: Vec::new(),
            unreadable: 0,
            closed: false,
            counted_ids: std::collections::HashMap::new(),
        }
    }
}

struct BoxBlocks {
    hits: Vec<RpcShieldedChainBlock>,
    last: Option<(RpcHash, u64)>,
    passed: bool,
    /// Every nullifier the visited blocks spent, with the block's DAA score (when asked for).
    spends: Vec<([u8; 32], u64)>,
}

/// The nullifiers a chain block's accepted transactions spent.
fn block_spends(b: &RpcShieldedChainBlock) -> impl Iterator<Item = [u8; 32]> + '_ {
    b.accepted_actions
        .iter()
        .flat_map(|tx| tx.chunks_exact(CompactActionRecord::SERIALIZED_LEN).map(|rec| <[u8; 32]>::try_from(&rec[..32]).expect("32 bytes")))
}

/// A wallet that pays for carriers: its notes up to the newest block a payment may anchor at.
pub struct PayingWallet {
    seed: [u8; 32],
    db: WalletDb,
    /// The last chain block ingested: the anchor block of the next payment.
    cursor: RpcHash,
    /// Notes spent by a carrier this process submitted, and when. A note leaves the wallet once
    /// its carrier is mined and scanned; one whose carrier never was is freed after [`HOLD`].
    held: Vec<(u64, std::time::Instant)>,
    /// Nullifiers spent in the chain blocks above `cursor`, which the wallet's tree does not
    /// hold yet: a note of this wallet among them is already spent (by an earlier run, or by
    /// another program using the same seed).
    recent_spent: HashSet<[u8; 32]>,
    /// Notes (by nullifier) that must not pay: a vote depends on them staying unspent (a ballot
    /// in a poll that holds its coins, a registration on a roll). See [`Node::post_keeping`].
    keep: HashSet<[u8; 32]>,
    /// Tests of the hold and lock rules only: pay with a note IN `keep` (the opposite of what a
    /// wallet should do), so the vote that depends on it is seen to stop counting.
    pay_from_keep: bool,
    /// Sompi paid on top of the relay minimum by every carrier of this wallet. An announcement
    /// pays it so that services which list announced polls take it ([`Node::post_paying`]).
    extra_fee: u64,
}

impl PayingWallet {
    /// The wallet's receive address (raw), to fund it.
    pub fn address(&self) -> [u8; 43] {
        self.db.my_address_bytes()
    }

    /// Matured notes not yet used by a carrier, and their total value.
    pub fn free_notes(&self) -> (usize, u64) {
        let free = self.db.notes().iter().filter(|n| !self.held.iter().any(|(p, _)| *p == n.position) && !self.recent_spent.contains(&n.nullifier()));
        free.fold((0, 0), |(c, v), n| (c + 1, v + n.value()))
    }
}

/// A poll definition found on chain.
#[derive(Clone, Debug)]
pub struct Announcement {
    pub poll: Poll,
    pub txid: [u8; 32],
    pub accepted_daa: u64,
    /// The fee its carrier paid, in sompi: what announcing it cost its author.
    pub fee: u64,
}

/// A ballot body, and for a sealed poll the salt that reveals it.
pub type BuiltBallot = (Vec<u8>, Option<[u8; SALT_LEN]>);

/// A wallet's notes at a poll's snapshot.
pub struct SnapshotView {
    pub db: WalletDb,
}

impl SnapshotView {
    /// The wallet's weight: everything it held unspent at the snapshot.
    pub fn weight(&self) -> u64 {
        self.db.notes().iter().map(|n| n.value()).sum()
    }

    /// Ballot inputs: the notes, largest first, in groups of at most [`MAX_BALLOT_NOTES`], each
    /// with its witness at the snapshot root. One group is one ballot. Notes below `min_note` are
    /// left out (a ballot costs a carrier fee; dust is not worth one).
    ///
    /// Notes whose nullifier is in `voted` are left out too: a ballot that shares a note with an
    /// earlier one is rejected whole, so a wallet voting again must not repeat a note
    /// ([`Node::posted_nullifiers`]).
    pub fn ballot_groups(&self, min_note: u64, voted: &HashSet<[u8; 32]>) -> Result<Vec<Vec<(Note, MerklePath)>>, String> {
        self.ballot_groups_ordered(min_note, voted, false)
    }

    /// The nullifiers of the notes in the first `groups` groups [`Self::ballot_groups_ordered`]
    /// gives for the same arguments: the coins a ballot (or registration) built from them depends
    /// on.
    pub fn group_nullifiers(&self, min_note: u64, voted: &HashSet<[u8; 32]>, smallest_first: bool, groups: usize) -> Vec<[u8; 32]> {
        let mut notes: Vec<_> = self.db.notes().iter().filter(|n| n.value() >= min_note.max(1) && !voted.contains(&n.nullifier())).collect();
        notes.sort_by(|a, b| b.value().cmp(&a.value()).then(a.position.cmp(&b.position)));
        if smallest_first {
            notes.reverse();
        }
        notes.iter().take(groups.saturating_mul(MAX_BALLOT_NOTES)).map(|n| n.nullifier()).collect()
    }

    /// [`Self::ballot_groups`], smallest notes first when `smallest_first`.
    pub fn ballot_groups_ordered(&self, min_note: u64, voted: &HashSet<[u8; 32]>, smallest_first: bool) -> Result<Vec<Vec<(Note, MerklePath)>>, String> {
        let mut notes: Vec<_> = self.db.notes().iter().filter(|n| n.value() >= min_note.max(1) && !voted.contains(&n.nullifier())).collect();
        notes.sort_by(|a, b| b.value().cmp(&a.value()).then(a.position.cmp(&b.position)));
        if smallest_first {
            notes.reverse();
        }
        let mut inputs = Vec::with_capacity(notes.len());
        for n in notes {
            let path = self.db.witness_path(n.position).ok_or_else(|| format!("no witness for the note at position {}", n.position))?;
            inputs.push((n.note, path));
        }
        Ok(inputs.chunks(MAX_BALLOT_NOTES).map(|c| c.to_vec()).collect())
    }
}

/// A connection to a node, with the parameters of the network it serves.
pub struct Node {
    client: GrpcClient,
    params: Params,
    /// Where carrier bodies are kept once read ([`Node::with_archive`]).
    archive: Option<std::path::PathBuf>,
    /// Where replayed wallet states are kept ([`Node::with_wallet_cache`]).
    wallet_cache: Option<std::path::PathBuf>,
}

/// First bytes of a wallet cache file.
const CACHE_MAGIC: &[u8; 8] = b"ZKVCACH1";

/// The name a wallet's cache files carry: a hash of its viewing key, so the name gives away
/// neither the seed nor the address.
fn cache_id(db: &WalletDb) -> String {
    let h = blake2b_simd::Params::new().hash_length(12).personal(b"zkas_vote_cache_").hash(&db.fvk().to_bytes());
    hex(h.as_bytes())
}

/// A wallet state read back from a cache file: the chain block it was replayed to.
struct Cached {
    cursor: RpcHash,
    daa: u64,
    partial: bool,
    db: WalletDb,
}

/// Write a wallet state replayed to `cursor`. The file holds the wallet's notes and tree (no
/// key), so it is private to its owner: mode 0600, written whole or not at all.
fn cache_write(path: &std::path::Path, cursor: RpcHash, daa: u64, partial: bool, db: &WalletDb) {
    let mut out = CACHE_MAGIC.to_vec();
    out.extend_from_slice(&cursor.as_bytes());
    out.extend_from_slice(&daa.to_le_bytes());
    out.push(partial as u8);
    out.extend_from_slice(&db.to_checkpoint());
    // A hash of all of it: a file damaged on disk is replayed, never read as a wallet.
    let sum = blake2b_simd::Params::new().hash_length(32).personal(b"zkas_vote_cache_").hash(&out);
    out.extend_from_slice(sum.as_bytes());
    let tmp = path.with_extension("tmp");
    let written = (|| {
        std::fs::write(&tmp, &out)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::rename(&tmp, path)
    })();
    if let Err(e) = written {
        log::warn!("cannot write the wallet cache {}: {e}", path.display());
    }
}

fn cache_read(path: &std::path::Path, seed: [u8; 32]) -> Option<Cached> {
    let bytes = std::fs::read(path).ok()?;
    let (body, sum) = bytes.split_at_checked(bytes.len().checked_sub(32)?)?;
    if blake2b_simd::Params::new().hash_length(32).personal(b"zkas_vote_cache_").hash(body).as_bytes() != sum {
        return None;
    }
    let rest = body.strip_prefix(CACHE_MAGIC.as_slice())?;
    if rest.len() < 41 {
        return None;
    }
    let cursor = RpcHash::from_bytes(rest[..32].try_into().ok()?);
    let daa = u64::from_le_bytes(rest[32..40].try_into().ok()?);
    let partial = rest[40] != 0;
    let db = WalletDb::from_checkpoint(seed, &rest[41..])?;
    Some(Cached { cursor, daa, partial, db })
}

impl Node {
    /// Connect to a node's gRPC endpoint (`host:port`).
    pub async fn connect(address: &str) -> Result<Self, String> {
        let client = deadline(
            &format!("connecting to {address}"),
            GrpcClient::connect_with_args(
                NotificationMode::Direct,
                format!("grpc://{address}"),
                None,
                true,
                None,
                false,
                Some(500_000),
                Default::default(),
            ),
        )
        .await?;
        let dag = deadline("get_block_dag_info", client.get_block_dag_info()).await?;
        Ok(Node { client, params: Params::from(dag.network), archive: None, wallet_cache: None })
    }

    /// Keep every carrier body this node reads in `dir`, and read it from there first.
    ///
    /// A pruned node drops block bodies after about 30 hours, and with them the memos a ballot
    /// travels in; the permanent compact records keep only what proves which carriers existed. With
    /// an archive, a count can start again (after a restart, or a reorganization) on a pruned node.
    /// A body read back from the archive is used only if it matches the chain's records for its
    /// transaction (see `matches_records`), so a copied or damaged archive cannot change a count.
    pub fn with_archive(mut self, dir: std::path::PathBuf) -> Result<Self, String> {
        std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create the carrier archive {}: {e}", dir.display()))?;
        self.archive = Some(dir);
        Ok(self)
    }

    /// Keep replayed wallet states in `dir` and start later replays from them.
    ///
    /// Without it every command replays its wallet from the start of the chain (minutes on a
    /// long chain; long enough to miss a registration window). A cached state is used only if the
    /// block it was replayed to is still on this node's selected chain and, where the node keeps
    /// that block's tree, only if the trees agree; anything else is discarded and replayed. The
    /// files hold the wallet's notes (no key): keep the directory private.
    pub fn with_wallet_cache(mut self, dir: std::path::PathBuf) -> Result<Self, String> {
        std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create the wallet cache {}: {e}", dir.display()))?;
        self.wallet_cache = Some(dir);
        Ok(self)
    }

    /// Whether a cached wallet state is still a state of this chain: its block is on the selected
    /// chain, and its tree is the one the node has for that block when the node can say.
    async fn cache_holds(&self, c: &Cached) -> bool {
        match tokio::time::timeout(CALL_TIMEOUT, self.client.get_shielded_blocks(c.cursor, 1)).await {
            Ok(Ok(page)) if !page.reorged => {}
            _ => return false,
        }
        match self.snapshot_at(c.cursor.as_bytes()).await {
            Ok(Some(s)) => s.daa == c.daa && s.leaves == c.db.size() && s.root == c.db.anchor(),
            // The node keeps no tree for that block: the chain check above is all there is.
            Ok(None) => true,
            Err(_) => false,
        }
    }

    /// Where a replay of `seed` starts: the cached state, if it was replayed to a block before
    /// `upto_daa`, else as far back as the node serves ([`Self::start_db`]).
    async fn replay_start(&self, seed: [u8; 32], upto_daa: u64) -> Result<(WalletDb, RpcHash, bool), String> {
        let fresh = WalletDb::from_seed(seed).ok_or("the seed is not a valid spending key")?;
        if let Some(dir) = &self.wallet_cache {
            let path = dir.join(format!("{}.paying", cache_id(&fresh)));
            if let Some(c) = cache_read(&path, seed)
                // Strictly before: a replay walks the blocks after its start.
                && c.daa < upto_daa
            {
                if self.cache_holds(&c).await {
                    return Ok((c.db, c.cursor, c.partial));
                }
                log::warn!("the wallet cache {} is not a state of this chain any more; replaying", path.display());
            }
        }
        self.start_db(fresh).await
    }

    pub fn params(&self) -> &Params {
        &self.params
    }

    /// The domain payments on this network are signed for (the genesis hash). A poll names it.
    pub fn network_domain(&self) -> [u8; 32] {
        self.params.genesis.hash.as_bytes()
    }

    /// The node's virtual DAA score.
    pub async fn tip_daa(&self) -> Result<u64, String> {
        Ok(deadline("get_block_dag_info", self.client.get_block_dag_info()).await?.virtual_daa_score)
    }

    /// The last selected-chain block strictly below `daa` that this node keeps a tree frontier
    /// for, with its facts. A pruned node keeps one block per ~1,000 below its pruning point, so
    /// the block it names can be older than the newest one below `daa`; the facts are those of
    /// the block named.
    pub async fn snapshot_below(&self, daa: u64) -> Result<Snapshot, String> {
        let req = GetShieldedTreeStateRequest { block_hash: None, below_daa_score: Some(daa) };
        let ts = deadline("get_shielded_tree_state", self.client.get_shielded_tree_state_call(None, req)).await?;
        if ts.daa_score >= daa {
            return Err("the node ignored the DAA locator (update the node)".into());
        }
        snapshot_of(&ts)
    }

    /// The facts of the last selected-chain block strictly below `daa` whose DAA score is a
    /// multiple of [`kaspa_shielded_core::vote::SNAPSHOT_CHECKPOINT_INTERVAL`]: a block whose tree
    /// every node that ran through it keeps, so a poll at it can be checked by pruned nodes too.
    /// About 4 in 10 multiples carry a chain block, so this steps back a few multiples at most.
    pub async fn checkpoint_below(&self, daa: u64) -> Result<Snapshot, String> {
        use kaspa_shielded_core::vote::SNAPSHOT_CHECKPOINT_INTERVAL as STEP;
        let mut k = daa.saturating_sub(1) / STEP;
        for _ in 0..CHECKPOINT_SEARCH {
            if k == 0 {
                break;
            }
            // The last chain block at or below k*STEP; a checkpoint only if it sits exactly on it.
            let s = self.snapshot_below(k * STEP + 1).await?;
            if s.daa == k * STEP {
                return Ok(s);
            }
            k = s.daa / STEP;
        }
        Err(format!("no chain block sits on a multiple of {STEP} below daa {daa} within {CHECKPOINT_SEARCH} tries; pass --any-block"))
    }

    /// The facts of one named block, or `None` when this node keeps no frontier for exactly that
    /// block (a pruned node keeps one per ~1,000 blocks below its pruning point and would answer
    /// with a later one).
    pub async fn snapshot_at(&self, block: [u8; 32]) -> Result<Option<Snapshot>, String> {
        let hash = RpcHash::from_bytes(block);
        match tokio::time::timeout(CALL_TIMEOUT, self.client.get_shielded_tree_state(Some(hash))).await {
            Ok(Ok(ts)) if ts.block_hash == hash => snapshot_of(&ts).map(Some),
            Ok(_) => Ok(None),
            Err(_) => Err(format!("get_shielded_tree_state did not answer within {} s", CALL_TIMEOUT.as_secs())),
        }
    }

    /// Check a poll against this node: it is for this network, and its snapshot block has the
    /// tree the poll states. `Ok(true)` when checked. `Ok(false)` when this node no longer keeps
    /// that block's tree and cannot tell: such a node takes the poll's facts from whoever listed
    /// the poll (anyone with an archival node can check them). `Err` when the poll is wrong.
    ///
    /// The facts matter: a ballot is a proof against the STATED root, so a poll with a false
    /// root would count ballots for coins that never existed.
    ///
    /// A poll voted from a roll's pool states the pool, not the chain's tree: it is checked with its
    /// roll ([`Self::check_roll_poll`]), and this answers `Ok(false)` for it.
    pub async fn check_poll(&self, poll: &Poll) -> Result<bool, String> {
        poll.validate().map_err(|e| e.to_string())?;
        if poll.network != self.network_domain() {
            return Err("the poll belongs to another network".into());
        }
        if poll.setup.roll.is_some() {
            return Ok(false);
        }
        let Some(s) = self.snapshot_at(poll.snapshot_block).await? else { return Ok(false) };
        if s.daa != poll.snapshot_daa || s.leaves != poll.snapshot_leaves || s.root != poll.snapshot_root {
            return Err(format!(
                "the poll's snapshot does not match the chain: block {} has daa {}, {} leaves, root {}",
                hex(&s.block),
                s.daa,
                s.leaves,
                hex(&s.root)
            ));
        }
        match s.nullifiers {
            Some(n) if n != poll.snapshot_nullifiers => {
                Err(format!("the poll states {} spent notes at the snapshot, the chain has {n}", poll.snapshot_nullifiers))
            }
            _ => Ok(true),
        }
    }

    /// Whether this node serves shielded history from genesis.
    async fn serves_genesis(&self) -> Result<bool, String> {
        let genesis = self.params.genesis.hash;
        match tokio::time::timeout(CALL_TIMEOUT, self.client.get_shielded_tree_state(Some(genesis))).await {
            Ok(r) => Ok(matches!(r, Ok(ts) if ts.block_hash == genesis)),
            Err(_) => Err(format!("get_shielded_tree_state did not answer within {} s", CALL_TIMEOUT.as_secs())),
        }
    }

    /// Visit the selected-chain blocks after `start`, oldest first, until `visit` returns `false`
    /// or the tip is reached. Returns whether `visit` stopped the walk. `visit` also gets the
    /// sink's blue score as of the page the block came in.
    pub async fn walk(&self, start: RpcHash, mut visit: impl FnMut(&RpcShieldedChainBlock, u64) -> bool) -> Result<bool, String> {
        let mut low = start;
        // Whether the last page came back short: the walk had then reached the tip.
        let mut at_tip = false;
        loop {
            let page = deadline(&format!("get_shielded_blocks from {low}"), self.client.get_shielded_blocks(low, PAGE)).await?;
            if page.reorged {
                // A walk ends with one more request, from the last block it saw: at the tip, where
                // at 1 block a second that block has often just left the selected chain. That is
                // the tip moving, not the scanned history changing, so the walk ends there (the
                // same as reaching the tip a moment earlier; callers re-read from below the tip on
                // their next pass). Failing here threw every pass away: a service walking three
                // times per pass (rolls, polls, texts) listed no announced poll for hours.
                // A reorganization deeper in the chain still fails the walk.
                if at_tip {
                    return Ok(false);
                }
                return Err("the chain reorganized during the scan; run again".into());
            }
            let Some(last) = page.blocks.last() else { return Ok(false) };
            at_tip = (page.blocks.len() as u64) < PAGE;
            low = last.hash;
            for b in &page.blocks {
                if !visit(b, page.sink_blue_score) {
                    return Ok(true);
                }
            }
        }
    }

    /// Rebuild the spent set after a snapshot block by replaying every accepted action from
    /// genesis. The replayed leaf count must equal the snapshot's, which ties the set to that
    /// block. Needs a node that serves shielded history from genesis (`--archival`).
    pub async fn spent_set_at(&self, snapshot: &Snapshot, mut progress: impl FnMut(u64, u64)) -> Result<SpentSet, String> {
        if !self.serves_genesis().await? {
            return Err("this node does not serve shielded history from genesis; ask an archival node".into());
        }
        let mut nullifiers: Vec<[u8; 32]> = Vec::with_capacity(snapshot.nullifiers.unwrap_or(0) as usize);
        let (mut leaves, mut blocks, mut bad, mut found) = (0u64, 0u64, false, false);
        let target = RpcHash::from_bytes(snapshot.block);
        self.walk(self.params.genesis.hash, |b, _| {
            if b.daa_score > snapshot.daa {
                return false;
            }
            leaves += b.coinbase_outputs.len() as u64;
            for tx in &b.accepted_actions {
                if tx.len() % CompactActionRecord::SERIALIZED_LEN != 0 {
                    bad = true;
                    return false;
                }
                for rec in tx.chunks_exact(CompactActionRecord::SERIALIZED_LEN) {
                    nullifiers.push(rec[..32].try_into().expect("32 bytes"));
                    leaves += 1;
                }
            }
            blocks += 1;
            if blocks % 100_000 == 0 {
                progress(b.daa_score, snapshot.daa);
            }
            found = b.hash == target;
            !found
        })
        .await?;
        if bad {
            return Err("the node served a malformed action record".into());
        }
        if !found || leaves != snapshot.leaves {
            return Err(format!("the replay arrived at {leaves} leaves, the snapshot block has {}", snapshot.leaves));
        }
        let actions = nullifiers.len();
        let set = SpentSet::from_unsorted(nullifiers);
        // Consensus accepts a nullifier once; a repeat means the node served bad data.
        if set.len() != actions || snapshot.nullifiers.is_some_and(|n| n != set.len() as u64) {
            return Err("the replayed spent set does not match the node's own count".into());
        }
        Ok(set)
    }

    /// The spent set a poll names, rebuilt from this node and checked against the poll's count
    /// and hash.
    pub async fn spent_at_snapshot(&self, poll: &Poll, progress: impl FnMut(u64, u64)) -> Result<SpentSet, String> {
        let snapshot = Snapshot { block: poll.snapshot_block, daa: poll.snapshot_daa, leaves: poll.snapshot_leaves, root: poll.snapshot_root, nullifiers: None };
        let set = self.spent_set_at(&snapshot, progress).await?;
        if !set.matches(poll) {
            return Err(format!(
                "the chain's spent set at the snapshot ({} notes) is not the one the poll states ({} notes): the poll's facts are wrong",
                set.len(),
                poll.snapshot_nullifiers
            ));
        }
        Ok(set)
    }

    /// The full bundle of an accepted transaction. Its body sits in the accepting chain block or
    /// in one of that block's mergeset blocks.
    async fn accepted_bundle(&self, chain_block: RpcHash, txid: &RpcHash) -> Result<ShieldedBundle, String> {
        let pruned = |e: String| format!("{e}; the node no longer holds this block body: use an archival node, or a carrier archive (--archive)");
        let first = deadline("get_block", self.client.get_block(chain_block, true)).await.map_err(pruned)?;
        let mut hashes = Vec::new();
        if let Some(v) = &first.verbose_data {
            hashes.extend(v.merge_set_blues_hashes.iter().copied());
            hashes.extend(v.merge_set_reds_hashes.iter().copied());
        }
        let find = |b: &kaspa_rpc_core::RpcBlock| -> Option<ShieldedBundle> {
            b.transactions
                .iter()
                .filter(|t| t.version == TX_VERSION_SHIELDED)
                // Recompute the id from the transaction itself: the label the node attaches is not
                // evidence, and a substituted body would be a different ballot under this id.
                .find(|t| Transaction::try_from((*t).clone()).is_ok_and(|tx| tx.id() == *txid))
                .and_then(|t| ShieldedBundle::from_bytes(&t.payload).ok())
        };
        if let Some(b) = find(&first) {
            return Ok(b);
        }
        for h in hashes {
            if h == chain_block {
                continue;
            }
            let block = deadline("get_block", self.client.get_block(h, true)).await.map_err(pruned)?;
            if let Some(b) = find(&block) {
                return Ok(b);
            }
        }
        Err(format!("transaction {txid} was accepted by {chain_block} but its body is in none of that block's mergeset"))
    }

    /// Every ballot-box message the transactions accepted by `block` carry, in acceptance order.
    /// The compact records the block already came with say which transactions address the box;
    /// only those are fetched in full.
    pub async fn box_messages(&self, block: &RpcShieldedChainBlock) -> Result<Vec<([u8; 32], Result<BoxMessage, CarrierError>)>, String> {
        Ok(self.box_carriers(block).await?.into_iter().map(|(txid, _, msg)| (txid, msg)).collect())
    }

    /// [`Self::box_messages`] with the fee each carrier paid (its bundle's public value balance).
    pub async fn box_carriers(&self, block: &RpcShieldedChainBlock) -> Result<Vec<([u8; 32], u64, Result<BoxMessage, CarrierError>)>, String> {
        let mut out = Vec::new();
        for (i, actions) in block.accepted_actions.iter().enumerate() {
            let records: Option<Vec<CompactActionRecord>> =
                actions.chunks(CompactActionRecord::SERIALIZED_LEN).map(CompactActionRecord::from_bytes).collect();
            let records = records.ok_or("the node served a malformed action record")?;
            if compact_box_hits(&records) == 0 {
                continue;
            }
            let txid = block.accepted_txids.get(i).ok_or("the node did not name the accepted transactions (update the node)")?;
            let bundle = self.carrier_bundle(block.hash, txid, &records).await?;
            if let Some(msg) = BoxMessage::read(&bundle) {
                out.push((txid.as_bytes(), u64::try_from(bundle.value_balance).unwrap_or(0), msg));
            }
        }
        Ok(out)
    }

    /// The full body of a carrier: from the archive when one is kept and its copy matches the
    /// chain's records, else from the node (then archived). A body the node serves that does not
    /// match its own records is refused.
    async fn carrier_bundle(&self, chain_block: RpcHash, txid: &RpcHash, records: &[CompactActionRecord]) -> Result<ShieldedBundle, String> {
        let path = self.archive.as_ref().map(|dir| dir.join(format!("{txid}.carrier")));
        if let Some(path) = &path
            && let Ok(bytes) = std::fs::read(path)
        {
            match ShieldedBundle::from_bytes(&bytes) {
                Ok(b) if matches_records(&b, records) => return Ok(b),
                _ => log::warn!("the archived carrier {txid} does not match the chain's records; reading it from the node"),
            }
        }
        let bundle = self.accepted_bundle(chain_block, txid).await?;
        if !matches_records(&bundle, records) {
            return Err(format!("the node served a body for {txid} that does not match its own compact records"));
        }
        if let Some(path) = &path {
            // Written whole or not at all: a reader never sees half a file.
            let tmp = path.with_extension("carrier.tmp");
            if let Err(e) = std::fs::write(&tmp, bundle.to_bytes()).and_then(|()| std::fs::rename(&tmp, path)) {
                log::warn!("cannot archive the carrier {txid}: {e}");
            }
        }
        Ok(bundle)
    }

    /// The chain blocks after `start` with a DAA score in `from_daa..=hits_to` that accepted a
    /// transaction to the ballot box, walking no further than `walk_to` and stopping `settle`
    /// blue-score units below the sink. Returns them with the last block visited (hash, DAA
    /// score), whether the walk went past `walk_to`, and (with `spends`) every nullifier the
    /// visited blocks spent.
    async fn box_blocks(&self, start: RpcHash, from_daa: u64, hits_to: u64, walk_to: u64, settle: u64, spends: bool) -> Result<BoxBlocks, String> {
        let mut out = BoxBlocks { hits: Vec::new(), last: None, passed: false, spends: Vec::new() };
        self.walk(start, |b, sink_blue| {
            if b.daa_score > walk_to {
                out.passed = true;
                return false;
            }
            if b.blue_score.saturating_add(settle) > sink_blue {
                return false;
            }
            out.last = Some((b.hash, b.daa_score));
            if spends {
                out.spends.extend(block_spends(b).map(|n| (n, b.daa_score)));
            }
            let addressed = (from_daa..=hits_to).contains(&b.daa_score)
                && b.accepted_actions.iter().any(|a| {
                    a.chunks(CompactActionRecord::SERIALIZED_LEN)
                        .map(CompactActionRecord::from_bytes)
                        .collect::<Option<Vec<_>>>()
                        .is_some_and(|r| compact_box_hits(&r) > 0)
                });
            if addressed {
                out.hits.push(b.clone());
            }
            true
        })
        .await?;
        Ok(out)
    }

    /// The DAA score and note-tree root after a checkpoint chain block: what a ballot anchored
    /// after the snapshot ([`kaspa_shielded_core::vote::Setup::any_anchor`]) may name. `None` when
    /// this node keeps no tree for the block (it cannot tell). A block it knows that is not a
    /// checkpoint is answered with an all-zero root, which matches no ballot: only checkpoints stay
    /// checkable once the block is pruned, so only they are accepted.
    pub async fn anchor_root(&self, block: [u8; 32]) -> Result<Option<(u64, [u8; 32])>, String> {
        Ok(self.snapshot_at(block).await?.map(|s| (s.daa, if is_checkpoint_snapshot(s.daa) { s.root } else { [0; 32] })))
    }

    /// Count further: every ballot (and reveal) whose carrier a chain block accepted since the
    /// last call, up to `settle` blue-score units below the sink (0 = to the tip). `spent` is the
    /// spent set after the snapshot block ([`Self::spent_at_snapshot`]; for a poll voted from a
    /// roll's pool, the pool notes spent by transfers, [`Self::check_roll_poll`]).
    ///
    /// A poll that holds coins is walked from its snapshot, so every spend after it is seen. A
    /// poll that never settles is never closed: each call counts what the chain added.
    ///
    /// On an error nothing is lost but the count may be part-way through a batch; a caller that
    /// keeps a running count starts again from [`TallyRun::new`] (a reorganization below the
    /// settle depth reports itself as an error here).
    pub async fn advance_tally(&self, run: &mut TallyRun, spent: &SpentSet, settle: u64) -> Result<(), String> {
        if run.closed {
            return Ok(());
        }
        let poll = run.tally.poll().clone();
        let tracks = run.tally.tracks_spends();
        let start = match run.cursor {
            Some(h) => RpcHash::from_bytes(h),
            None if tracks => RpcHash::from_bytes(poll.snapshot_block),
            None => RpcHash::from_bytes(self.snapshot_below(poll.open_daa).await?.block),
        };
        let hits_to = poll.close_daa.max(poll.setup.reveal_until.unwrap_or(0));
        let walk_to = poll.settles_at().unwrap_or(NEVER);
        let found = self.box_blocks(start, poll.open_daa, hits_to, walk_to, settle, tracks).await?;
        for (nf, daa) in found.spends {
            run.tally.note_spent(nf, daa);
        }
        for b in &found.hits {
            for (txid, msg) in self.box_messages(b).await? {
                let msg = match msg {
                    Err(_) => {
                        run.unreadable += 1;
                        continue;
                    }
                    Ok(m) => m,
                };
                if !run.tally.wants(&msg) {
                    continue;
                }
                // A poll that takes ballots anchored after the snapshot: look the anchor up first.
                let mut anchor = None;
                if poll.setup.any_anchor
                    && msg.kind == BoxKind::Ballot
                    && let Ok((_, bundle)) = parse_ballot(&poll, &msg.body)
                    && let Some(block) = bundle.anchor_block
                {
                    anchor = self.anchor_root(block).await?.map(|r| (block, r));
                }
                let outcome = run.tally.offer_with(&msg, b.daa_score, |n| spent.contains(n), |blk| anchor.filter(|(a, _)| a == blk).map(|(_, r)| r));
                if outcome == Offered::Ignored {
                    continue;
                }
                let id = ballot_id(&msg.body);
                if matches!(outcome, Offered::Counted { .. } | Offered::Sealed { .. } | Offered::Revealed { .. }) && msg.kind == BoxKind::Ballot {
                    run.counted_ids.insert(id, txid);
                }
                run.ballots.push(BallotRecord { txid, accepted_daa: b.daa_score, outcome, ballot: id, reveal: msg.kind == BoxKind::Reveal });
            }
        }
        if let Some((hash, daa)) = found.last {
            run.cursor = Some(hash.as_bytes());
            run.counted_to_daa = daa;
        }
        run.closed = found.passed;
        Ok(())
    }

    /// Whether a poll's result can no longer change: the last score that can change it is deeper
    /// than the finality depth. Never for a poll that never settles.
    pub async fn is_final(&self, poll: &Poll) -> Result<bool, String> {
        match poll.settles_at() {
            None => Ok(false),
            Some(s) => Ok(self.tip_daa().await? > s.saturating_add(self.params.finality_depth())),
        }
    }

    /// Count a poll from scratch up to the tip.
    pub async fn tally(&self, poll: &Poll, spent: &SpentSet) -> Result<TallyReport, String> {
        let facts_checked = self.check_poll(poll).await?;
        if !spent.matches(poll) {
            return Err("this is not the spent set the poll names".into());
        }
        let mut run = TallyRun::new(poll.clone());
        self.advance_tally(&mut run, spent, 0).await?;
        let is_final = run.closed && self.is_final(poll).await?;
        Ok(report(run, is_final, facts_checked))
    }

    /// The shielded bundles waiting in this node's mempool.
    async fn mempool_bundles(&self) -> Result<Vec<ShieldedBundle>, String> {
        let entries = deadline("get_mempool_entries", self.client.get_mempool_entries(false, false)).await?;
        Ok(entries
            .into_iter()
            .filter(|e| e.transaction.version == TX_VERSION_SHIELDED)
            .filter_map(|e| ShieldedBundle::from_bytes(&e.transaction.payload).ok())
            .collect())
    }

    /// Transactions that are in a block but not yet in the selected chain's
    /// accepted list: a transaction leaves the mempool when a block includes it, and shows among
    /// the accepted actions only when the next chain block accepts that block. In between it is
    /// in neither place, and a wallet that looked only there would spend its note a second time
    /// (the second payment is then dropped without a word), or post a second ballot of coins
    /// whose first is one block from being accepted. Read from the blocks the virtual block
    /// builds on.
    async fn unaccepted_bundles(&self) -> Result<Vec<ShieldedBundle>, String> {
        let dag = deadline("get_block_dag_info", self.client.get_block_dag_info()).await?;
        let mut hashes = dag.virtual_parent_hashes.clone();
        hashes.extend(dag.tip_hashes.iter().copied().filter(|h| !dag.virtual_parent_hashes.contains(h)));
        let mut out = Vec::new();
        for hash in hashes {
            let block = deadline(&format!("get_block({hash})"), self.client.get_block(hash, true)).await?;
            out.extend(block.transactions.iter().filter(|t| t.version == TX_VERSION_SHIELDED).filter_map(|t| ShieldedBundle::from_bytes(&t.payload).ok()));
        }
        Ok(out)
    }

    /// Shielded transactions on their way to the accepted chain: waiting in the mempool, or in a
    /// block not accepted yet ([`Self::unaccepted_bundles`]).
    async fn pending_bundles(&self) -> Result<Vec<ShieldedBundle>, String> {
        let mut all = self.mempool_bundles().await?;
        all.extend(self.unaccepted_bundles().await?);
        Ok(all)
    }

    /// Whether a carrier of exactly this ballot is waiting in this node's mempool.
    pub async fn ballot_in_mempool(&self, poll: &Poll, body: &[u8]) -> Result<bool, String> {
        let id = poll.id();
        Ok(self
            .pending_bundles()
            .await?
            .iter()
            .any(|b| matches!(BoxMessage::read(b), Some(Ok(m)) if m.kind == BoxKind::Ballot && m.poll_prefix == id[..8] && m.body == body)))
    }

    /// Every nullifier that appears in a ballot already posted for `poll`: in a carrier accepted
    /// since the poll opened, or waiting in the mempool. Nothing is verified, so this is a
    /// superset of the notes that have voted: what a wallet must leave out of its next ballots.
    /// (Nobody can put another wallet's unvoted note here: a note's nullifier is secret until
    /// its owner votes or spends.)
    pub async fn posted_nullifiers(&self, poll: &Poll) -> Result<HashSet<[u8; 32]>, String> {
        let id = poll.id();
        let mut out = HashSet::new();
        let mut take = |msg: &BoxMessage| {
            // The ballot parser knows both layouts (a sealed body carries its commitment before the
            // bundle); nothing is verified, so this stays a superset.
            if msg.kind == BoxKind::Ballot
                && msg.poll_prefix == id[..8]
                && let Ok((checked, _)) = parse_ballot(poll, &msg.body)
            {
                out.extend(checked.nullifiers);
            }
        };
        let start = RpcHash::from_bytes(self.snapshot_below(poll.open_daa).await?.block);
        let found = self.box_blocks(start, poll.open_daa, poll.close_daa, poll.close_daa, 0, false).await?;
        for b in &found.hits {
            for (_, msg) in self.box_messages(b).await? {
                if let Ok(msg) = msg {
                    take(&msg);
                }
            }
        }
        for bundle in self.pending_bundles().await? {
            if let Some(Ok(msg)) = BoxMessage::read(&bundle) {
                take(&msg);
            }
        }
        Ok(out)
    }

    /// Poll definitions announced on chain in `from_daa..=tip` for this network.
    pub async fn announced_polls(&self, from_daa: u64) -> Result<Vec<Announcement>, String> {
        let start = RpcHash::from_bytes(self.snapshot_below(from_daa).await?.block);
        let found = self.box_blocks(start, from_daa, NEVER, NEVER, 0, false).await?;
        let mut out = Vec::new();
        for b in &found.hits {
            for (txid, fee, msg) in self.box_carriers(b).await? {
                let Ok(msg) = msg else { continue };
                if msg.kind != BoxKind::Poll {
                    continue;
                }
                let Ok(poll) = Poll::from_bytes(&msg.body) else { continue };
                if poll.network == self.network_domain() && msg.poll_prefix == poll.id()[..8] {
                    out.push(Announcement { poll, txid, accepted_daa: b.daa_score, fee });
                }
            }
        }
        Ok(out)
    }

    /// Proposal texts published on chain in `from_daa..=tip`: (the 8-byte prefix of the poll id
    /// each names, the text). A reader keeps one only for a poll whose hash it matches.
    pub async fn announced_texts(&self, from_daa: u64) -> Result<Vec<([u8; 8], Vec<u8>)>, String> {
        let start = RpcHash::from_bytes(self.snapshot_below(from_daa.max(1)).await?.block);
        let found = self.box_blocks(start, from_daa, NEVER, NEVER, 0, false).await?;
        let mut out = Vec::new();
        for b in &found.hits {
            for (_, msg) in self.box_messages(b).await? {
                if let Ok(msg) = msg
                    && msg.kind == BoxKind::Text
                {
                    out.push((msg.poll_prefix, msg.body));
                }
            }
        }
        Ok(out)
    }

    fn ingest(&self, db: &mut WalletDb, b: &RpcShieldedChainBlock) -> Result<(), String> {
        let with_block_hash = self.params.shielded_coinbase_seed_activation.is_active(b.daa_score);
        let mut coinbase: Vec<(CoinbaseNoteDesc, u64)> = Vec::with_capacity(b.coinbase_outputs.len());
        for (i, out) in b.coinbase_outputs.iter().enumerate() {
            // Consensus reads the first 43 bytes of the script as the recipient and refuses a
            // block with a shorter one, so a node can never have applied anything else.
            let recipient: [u8; ORCHARD_SCRIPT_LEN] =
                out.script_public_key.get(..ORCHARD_SCRIPT_LEN).and_then(|s| s.try_into().ok()).ok_or("the node served a short coinbase script")?;
            let mut seed = Vec::with_capacity(68);
            if with_block_hash {
                seed.extend_from_slice(&b.hash.as_bytes());
            }
            seed.extend_from_slice(&b.coinbase_txid.as_bytes());
            seed.extend_from_slice(&(i as u32).to_le_bytes());
            coinbase.push((derive_coinbase_note_desc(recipient, &seed), out.value));
        }
        let mut compact = Vec::with_capacity(b.accepted_actions.len());
        for tx in &b.accepted_actions {
            let records: Option<Vec<CompactActionRecord>> = tx.chunks(CompactActionRecord::SERIALIZED_LEN).map(CompactActionRecord::from_bytes).collect();
            compact.push(records.ok_or("the node served a malformed action record")?);
        }
        db.ingest_block_compact_with_meta(&coinbase, &compact, None);
        Ok(())
    }

    /// Start a fresh wallet database as far back as this node serves: genesis, else its pruning
    /// point (notes received before that are then invisible; `partial` says so).
    async fn start_db(&self, mut db: WalletDb) -> Result<(WalletDb, RpcHash, bool), String> {
        if self.serves_genesis().await? {
            return Ok((db, self.params.genesis.hash, false));
        }
        let dag = deadline("get_block_dag_info", self.client.get_block_dag_info()).await?;
        let start = dag.pruning_point_hash;
        let ts = deadline(&format!("get_shielded_tree_state({start})"), self.client.get_shielded_tree_state(Some(start))).await?;
        if ts.block_hash != start {
            return Err("the node keeps no tree frontier at its pruning point".into());
        }
        let fs = FrontierState { size: ts.size, leaf: (ts.size > 0).then(|| ts.leaf.as_bytes()), ommers: ts.ommers.iter().map(|h| h.as_bytes()).collect() };
        db.apply_frontier(&fs).ok_or("the node served an inconsistent tree frontier")?;
        Ok((db, start, true))
    }

    /// Replay a wallet to the poll's snapshot block and stop there. The result holds every note
    /// the wallet had unspent at the snapshot, including notes it has spent since, each with a
    /// witness to the snapshot root. Its tree is checked against the poll, so a view is only
    /// ever returned for the snapshot the poll names.
    ///
    /// `partial` in the result is true when the node could not serve history from genesis: notes
    /// received before its pruning point are then missing from the view.
    pub async fn snapshot_view(&self, seed: [u8; 32], poll: &Poll) -> Result<(SnapshotView, bool), String> {
        if poll.setup.roll.is_some() {
            return Err("this poll is voted from a roll's pool, with the wallet's vote key: see pool_view".into());
        }
        // Whatever the node can say about the snapshot block, the replay below must itself
        // arrive at the poll's leaf count and root.
        self.check_poll(poll).await?;
        let s = Snapshot { block: poll.snapshot_block, daa: poll.snapshot_daa, leaves: poll.snapshot_leaves, root: poll.snapshot_root, nullifiers: None };
        self.view_at(seed, &s).await
    }

    /// Replay a wallet to a chain block and stop there: its notes as they stood after that block,
    /// each with a witness to the block's root. The replay must arrive at the block's leaf count
    /// and root. `partial` as for [`Self::snapshot_view`].
    pub async fn view_at(&self, seed: [u8; 32], at: &Snapshot) -> Result<(SnapshotView, bool), String> {
        // A view of exactly this block kept by an earlier command: used if its tree is the
        // block's (the root commits to every leaf).
        let view_path = match &self.wallet_cache {
            Some(dir) => {
                let fresh = WalletDb::from_seed(seed).ok_or("the seed is not a valid spending key")?;
                Some(dir.join(format!("{}-{}.view", cache_id(&fresh), hex(&at.block[..8]))))
            }
            None => None,
        };
        if let Some(path) = &view_path
            && let Some(c) = cache_read(path, seed)
            && c.cursor.as_bytes() == at.block
            && c.db.size() == at.leaves
            && c.db.anchor() == at.root
        {
            return Ok((SnapshotView { db: c.db }, c.partial));
        }
        let (mut db, start, partial) = self.replay_start(seed, at.daa).await?;
        let target = RpcHash::from_bytes(at.block);
        let mut failed = None;
        let mut found = start == target;
        if !found {
            self.walk(start, |b, _| {
                if b.daa_score > at.daa {
                    return false;
                }
                if let Err(e) = self.ingest(&mut db, b) {
                    failed = Some(e);
                    return false;
                }
                found = b.hash == target;
                !found
            })
            .await?;
        }
        if let Some(e) = failed {
            return Err(e);
        }
        if !found || db.size() != at.leaves || db.anchor() != at.root {
            return Err("the replay did not arrive at the snapshot (is the snapshot block older than this node's history?)".into());
        }
        if let Some(path) = &view_path {
            cache_write(path, target, at.daa, partial, &db);
        }
        Ok((SnapshotView { db }, partial))
    }

    /// Build one ballot body per group of inputs from [`SnapshotView::ballot_groups`]. For a
    /// sealed poll each ballot gets a fresh random salt, returned with it: keep it, or nobody can
    /// reveal the ballot. `anchor` is the checkpoint `(block, root)` the inputs were witnessed at,
    /// for a poll that takes ballots anchored after the snapshot.
    pub fn build_ballots(
        seed: [u8; 32],
        poll: &Poll,
        choice: u8,
        groups: Vec<Vec<(Note, MerklePath)>>,
        anchor: Option<([u8; 32], [u8; 32])>,
    ) -> Result<Vec<BuiltBallot>, String> {
        groups
            .into_iter()
            .map(|inputs| {
                let salt: Option<[u8; SALT_LEN]> = poll.is_sealed().then(rand::random);
                build_ballot_with(seed, inputs, poll, choice, salt.as_ref(), anchor).map(|b| (b, salt)).map_err(|e| e.to_string())
            })
            .collect()
    }

    /// Bring a paying wallet up to the newest block a payment may anchor at (the consensus anchor
    /// depth below the sink).
    pub async fn advance_wallet(&self, wallet: &mut PayingWallet) -> Result<(), String> {
        let depth = self.params.shielded_anchor_depth() + ANCHOR_SLACK;
        let mut failed = None;
        let (db, cursor) = (&mut wallet.db, &mut wallet.cursor);
        self.walk(*cursor, |b, sink_blue| {
            if b.blue_score > sink_blue.saturating_sub(depth) {
                return false;
            }
            if let Err(e) = self.ingest(db, b) {
                failed = Some(e);
                return false;
            }
            *cursor = b.hash;
            true
        })
        .await?;
        if let Some(e) = failed {
            return Err(e);
        }
        // The blocks above the anchor are not in the wallet's tree, but a spend of one of its
        // notes may already sit in them. Without this a second payment within the anchor depth
        // (about ten minutes on mainnet) would pick the note the first one spent.
        let mut recent = HashSet::new();
        self.walk(wallet.cursor, |b, _| {
            for tx in &b.accepted_actions {
                recent.extend(tx.chunks_exact(CompactActionRecord::SERIALIZED_LEN).map(|rec| <[u8; 32]>::try_from(&rec[..32]).expect("32 bytes")));
            }
            true
        })
        .await?;
        wallet.recent_spent = recent;
        Ok(())
    }

    /// A wallet to pay carriers with, replayed to the newest anchorable block.
    pub async fn paying_wallet(&self, seed: [u8; 32]) -> Result<PayingWallet, String> {
        // A cached state was itself replayed to an anchorable block, and the chain only grows:
        // it never lies past the block this replay stops at.
        let (db, cursor, partial) = self.replay_start(seed, u64::MAX).await?;
        let started_at = cursor;
        let mut wallet = PayingWallet { seed, db, cursor, held: Vec::new(), recent_spent: HashSet::new(), keep: HashSet::new(), pay_from_keep: false, extra_fee: 0 };
        self.advance_wallet(&mut wallet).await?;
        if let Some(dir) = &self.wallet_cache
            && wallet.cursor != started_at
        {
            // The block it stopped at is the consensus anchor depth below the tip: deep enough
            // that the next command almost always finds it still on the chain.
            let daa = match self.snapshot_at(wallet.cursor.as_bytes()).await {
                Ok(Some(s)) => Some(s.daa),
                _ => None,
            };
            if let Some(daa) = daa {
                cache_write(&dir.join(format!("{}.paying", cache_id(&wallet.db))), wallet.cursor, daa, partial, &wallet.db);
            }
        }
        Ok(wallet)
    }

    /// Publish one message to the ballot box with an ordinary payment from `wallet`, which must
    /// have been advanced ([`Self::advance_wallet`]). The carrier spends one matured note that
    /// covers the fee and returns the rest to the wallet as change (spendable again once it
    /// matures). The note is set aside so the next carrier takes another. Returns the
    /// transaction id.
    ///
    /// The payer is visible on chain like the sender of any payment, and it need not be the
    /// voter: a ballot is complete on its own, so anyone can post it.
    pub async fn post_one(&self, wallet: &mut PayingWallet, message: &BoxMessage) -> Result<[u8; 32], String> {
        let payees = message.payees().map_err(|e| e.to_string())?;
        let fee = min_relay_fee_for_actions(payees.len() + 1).saturating_add(wallet.extra_fee);
        let tip = self.tip_daa().await?;
        // A note whose spend is waiting in the mempool (from another run of this wallet) is taken,
        // and so is one whose spend sits in a block the chain has not accepted yet.
        let in_mempool: HashSet<[u8; 32]> = self.pending_bundles().await?.iter().flat_map(|b| b.actions.iter().map(|a| a.nullifier)).collect();
        // Forget a held note the chain has since spent (it is gone from the wallet), and free
        // one whose carrier was never mined.
        wallet.held.retain(|(p, at)| at.elapsed() < HOLD && wallet.db.notes().iter().any(|n| n.position == *p));
        let note = wallet
            .db
            .notes()
            .iter()
            .filter(|n| n.value() >= fee && !wallet.held.iter().any(|(p, _)| *p == n.position))
            .filter(|n| !in_mempool.contains(&n.nullifier()) && !wallet.recent_spent.contains(&n.nullifier()))
            .filter(|n| wallet.keep.contains(&n.nullifier()) == wallet.pay_from_keep)
            .min_by_key(|n| n.value())
            .ok_or_else(|| {
                if wallet.db.notes().iter().any(|n| n.value() >= fee && wallet.keep.contains(&n.nullifier())) {
                    format!(
                        "the only matured notes that could pay the {fee} sompi fee are ones a vote depends on (spending one would drop that vote); \
                         keep a small note out of the vote to pay fees, or hand the ballot to a relay"
                    )
                } else {
                    format!("the paying wallet has no free matured note of at least {fee} sompi")
                }
            })?;
        let position = note.position;
        let path = wallet.db.witness_path(position).ok_or("the paying note has no witness")?;
        // The rule applies by the DAA score of the block that will include the payment.
        let anchor_block = self.params.security_fork_activation.is_active(tip).then_some(wallet.cursor.as_bytes());
        let (seed, input, network, ctx) = (wallet.seed, (note.note, path), self.network_domain(), payment_tx_context());
        // Proving takes seconds on every core: off the async runtime.
        let payload = tokio::task::spawn_blocking(move || {
            build_wallet_payment_multi_anchored_with(seed, vec![input], &payees, fee, &network, &ctx, false, anchor_block, SendShape::LEGACY)
        })
        .await
        .map_err(|e| format!("the proving task failed: {e}"))?
        .map_err(|e| format!("building the carrier failed: {e:?}"))?;
        let tx = payment_tx(payload);
        // A submit that times out may still have reached the node: the note stays held (below)
        // either way, so it is never offered to a second carrier while the first may be mined.
        let submitted = deadline("submit_transaction", self.client.submit_transaction(RpcTransaction::from(&tx), false)).await;
        if submitted.as_ref().is_err_and(|e| e.contains("did not answer")) {
            wallet.held.push((position, std::time::Instant::now()));
        }
        let id = submitted.map_err(|e| format!("the carrier was not confirmed as submitted: {e}"))?;
        wallet.held.push((position, std::time::Instant::now()));
        Ok(id.as_bytes())
    }

    /// Publish messages to the ballot box, one payment each, paid by the wallet `seed`. Each
    /// carrier spends its own matured note, so the wallet needs one note that covers the fee per
    /// message. Returns the transaction ids in order; stops at the first failure.
    pub async fn post(&self, seed: [u8; 32], messages: &[BoxMessage]) -> Result<Vec<[u8; 32]>, String> {
        self.post_keeping(seed, messages, &HashSet::new()).await
    }

    /// [`Self::post`], never paying with a note whose nullifier is in `keep`: notes a vote depends
    /// on staying unspent. A carrier that spent one would take that vote out (in a poll that
    /// holds its coins) or drop that registration (on a roll).
    pub async fn post_keeping(&self, seed: [u8; 32], messages: &[BoxMessage], keep: &HashSet<[u8; 32]>) -> Result<Vec<[u8; 32]>, String> {
        self.post_with(seed, messages, keep, false).await
    }

    /// [`Self::post`] with every carrier paying a fee of at least `fee_at_least` sompi (never less
    /// than the relay minimum). A service that lists polls announced on chain takes only
    /// announcements that paid its price; the fee goes to miners.
    pub async fn post_paying(&self, seed: [u8; 32], messages: &[BoxMessage], fee_at_least: u64) -> Result<Vec<[u8; 32]>, String> {
        let mut wallet = self.paying_wallet(seed).await?;
        let mut txids = Vec::with_capacity(messages.len());
        for m in messages {
            let floor = min_relay_fee_for_actions(m.payees().map_err(|e| e.to_string())?.len() + 1);
            wallet.extra_fee = fee_at_least.saturating_sub(floor);
            let id = self.post_one(&mut wallet, m).await.map_err(|e| format!("{e} ({} of {} posted)", txids.len(), messages.len()))?;
            txids.push(id);
        }
        Ok(txids)
    }

    /// [`Self::post_keeping`]; with `pay_from_keep`, the reverse: every carrier is paid with a
    /// note in `keep`. Only for tests that show a vote stops counting when its coin is spent.
    pub async fn post_with(&self, seed: [u8; 32], messages: &[BoxMessage], keep: &HashSet<[u8; 32]>, pay_from_keep: bool) -> Result<Vec<[u8; 32]>, String> {
        let mut wallet = self.paying_wallet(seed).await?;
        wallet.keep = keep.clone();
        wallet.pay_from_keep = pay_from_keep;
        let mut txids = Vec::with_capacity(messages.len());
        for m in messages {
            let id = self.post_one(&mut wallet, m).await.map_err(|e| format!("{e} ({} of {} posted)", txids.len(), messages.len()))?;
            txids.push(id);
        }
        Ok(txids)
    }
}

fn report(run: TallyRun, is_final: bool, facts_checked: bool) -> TallyReport {
    // Past the end of the reveals a ballot still sealed will never open.
    let (count, standings) = if run.closed && run.tally.poll().is_sealed() { run.tally.final_standings() } else { run.tally.standings() };
    TallyReport {
        totals: count.totals.clone(),
        count,
        standings,
        ballots: run.ballots,
        unreadable: run.unreadable,
        counted_to_daa: run.counted_to_daa,
        closed: run.closed,
        is_final,
        facts_checked,
    }
}

/// A roll's pool, built from the chain up to some block ([`Node::build_pool`]).
pub struct PoolRun {
    pub pool: PoolBuilder,
    /// The last chain block offered, and its DAA score.
    pub last: Option<([u8; 32], u64)>,
    /// The walk reached the block it was asked to stop at.
    pub reached: bool,
}

/// An intent found on chain.
#[derive(Clone, Debug)]
pub struct IntentRecord {
    pub intent: Intent,
    pub txid: [u8; 32],
    pub accepted_daa: u64,
}

impl Node {
    /// The facts of the first checkpoint chain block at or after `daa` (the snapshot an
    /// [`Intent`] with that target names). The chain must have passed it.
    pub async fn checkpoint_at_or_after(&self, daa: u64) -> Result<Snapshot, String> {
        use kaspa_shielded_core::vote::SNAPSHOT_CHECKPOINT_INTERVAL as STEP;
        let tip = self.tip_daa().await?;
        let mut k = daa.div_ceil(STEP);
        while k * STEP < tip {
            let s = self.snapshot_below(k * STEP + 1).await?;
            if s.daa == k * STEP {
                return Ok(s);
            }
            k += 1;
        }
        Err(format!("no chain block sits on a multiple of {STEP} between daa {daa} and the tip yet"))
    }

    /// Intents announced on chain with an accepting DAA score in `from_daa..=to_daa`.
    pub async fn intents(&self, from_daa: u64, to_daa: u64) -> Result<Vec<IntentRecord>, String> {
        let start = RpcHash::from_bytes(self.snapshot_below(from_daa.max(1)).await?.block);
        let found = self.box_blocks(start, from_daa, to_daa, to_daa, 0, false).await?;
        let mut out = Vec::new();
        for b in &found.hits {
            for (txid, msg) in self.box_messages(b).await? {
                let Ok(msg) = msg else { continue };
                if msg.kind != BoxKind::Intent {
                    continue;
                }
                if let Some(intent) = Intent::from_bytes(&msg.body).filter(|i| msg.poll_prefix == i.hash[..8]) {
                    out.push(IntentRecord { intent, txid, accepted_daa: b.daa_score });
                }
            }
        }
        Ok(out)
    }

    /// Whether a definition whose [`Poll::intent_hash`] (or [`Roll::intent_hash`]) is `hash` and
    /// whose snapshot is at `snapshot_daa` was announced in advance: the EARLIEST intent with that
    /// hash (searching from `since_daa`) was accepted before its target, and the snapshot is the
    /// first checkpoint chain block at or after that target. Later intents with the same hash are
    /// ignored, so a creator cannot announce several targets and keep the one that suits them.
    /// Returns the intent that counts.
    pub async fn preannounced(&self, hash: [u8; 32], snapshot_daa: u64, since_daa: u64) -> Result<Option<IntentRecord>, String> {
        let previous = match self.checkpoint_below(snapshot_daa).await {
            Ok(s) => Some(s.daa),
            Err(_) => None,
        };
        // `intents` lists them in the chain's acceptance order.
        let first = self.intents(since_daa, snapshot_daa).await?.into_iter().find(|r| r.intent.hash == hash);
        Ok(first.filter(|r| r.accepted_daa < r.intent.target_daa && r.intent.names_snapshot(snapshot_daa, previous)))
    }

    /// Check a roll against this node, as [`Self::check_poll`] does a poll.
    pub async fn check_roll(&self, roll: &Roll) -> Result<bool, String> {
        roll.validate().map_err(|e| e.to_string())?;
        if roll.network != self.network_domain() {
            return Err("the roll belongs to another network".into());
        }
        let Some(s) = self.snapshot_at(roll.snapshot_block).await? else { return Ok(false) };
        if s.daa != roll.snapshot_daa || s.leaves != roll.snapshot_leaves || s.root != roll.snapshot_root {
            return Err(format!("the roll's snapshot does not match the chain: block {} has daa {}, {} leaves, root {}", hex(&s.block), s.daa, s.leaves, hex(&s.root)));
        }
        match s.nullifiers {
            Some(n) if n != roll.snapshot_nullifiers => Err(format!("the roll states {} spent notes at the snapshot, the chain has {n}", roll.snapshot_nullifiers)),
            _ => Ok(true),
        }
    }

    /// The spent set at a roll's snapshot, rebuilt from this node and checked against the roll.
    pub async fn spent_at_roll_snapshot(&self, roll: &Roll, progress: impl FnMut(u64, u64)) -> Result<SpentSet, String> {
        let snapshot = Snapshot { block: roll.snapshot_block, daa: roll.snapshot_daa, leaves: roll.snapshot_leaves, root: roll.snapshot_root, nullifiers: None };
        let set = self.spent_set_at(&snapshot, progress).await?;
        if !set.matches_facts(roll.snapshot_nullifiers, &roll.snapshot_spent_hash) {
            return Err("the chain's spent set at the snapshot is not the one the roll states: the roll's facts are wrong".into());
        }
        Ok(set)
    }

    /// Build a roll's pool from the chain: every registration accepted in its window, every spend
    /// after the snapshot up to the freeze, the freeze, then every transfer, up to the chain block
    /// `stop_at` (inclusive) or the tip.
    pub async fn build_pool(&self, roll: &Roll, spent: &SpentSet, stop_at: Option<[u8; 32]>) -> Result<PoolRun, String> {
        let freeze = roll.freeze_daa();
        let stop = stop_at.map(RpcHash::from_bytes);
        let mut spends: Vec<([u8; 32], u64)> = Vec::new();
        let mut hits: Vec<RpcShieldedChainBlock> = Vec::new();
        let mut last = None;
        let mut reached = false;
        let id = roll.id();
        self.walk(RpcHash::from_bytes(roll.snapshot_block), |b, _| {
            // A standing roll's pool depends on every spend of a registered coin, not only those
            // before the freeze.
            if roll.standing || b.daa_score <= freeze {
                spends.extend(block_spends(b).map(|n| (n, b.daa_score)));
            }
            // Only registrations (in their window) and, where the roll allows them, transfers after
            // the freeze can change the pool. Nothing else is read, so a pool can be rebuilt later
            // from the carriers of those spans alone.
            let relevant = (roll.register_open..=roll.register_close).contains(&b.daa_score) || (roll.delegation && b.daa_score > freeze);
            let addressed = relevant
                && b.accepted_actions.iter().any(|a| {
                    a.chunks(CompactActionRecord::SERIALIZED_LEN)
                        .map(CompactActionRecord::from_bytes)
                        .collect::<Option<Vec<_>>>()
                        .is_some_and(|r| compact_box_hits(&r) > 0)
                });
            if addressed {
                hits.push(b.clone());
            }
            last = Some((b.hash.as_bytes(), b.daa_score));
            reached = stop == Some(b.hash);
            !reached
        })
        .await?;
        let mut pool = PoolBuilder::new(roll.clone());
        // Spends up to the freeze first (any of them may drop a registration); a standing roll's
        // later spends after the freeze, when the registered coins are known.
        for (n, daa) in spends.iter().filter(|(_, d)| *d <= freeze) {
            pool.note_spent(*n, *daa);
        }
        let past_freeze = last.is_some_and(|(_, d)| d > freeze);
        let mut froze = false;
        for b in &hits {
            if b.daa_score > freeze && !froze {
                pool.freeze();
                froze = true;
            }
            for (_, msg) in self.box_messages(b).await? {
                if let Ok(msg) = msg
                    && msg.poll_prefix == id[..8]
                {
                    pool.offer(&msg, b.daa_score, |n| spent.contains(n));
                }
            }
        }
        if past_freeze && !froze {
            pool.freeze();
        }
        for (n, daa) in spends.into_iter().filter(|(_, d)| *d > freeze) {
            pool.note_spent(n, daa);
        }
        Ok(PoolRun { pool, last, reached: stop.is_none() || reached })
    }

    /// Check a poll voted from a roll's pool: the roll is the poll's, and the pool built from the
    /// chain up to the poll's stated block has the facts the poll states. Returns the spent set
    /// the poll counts against (pool notes spent by transfers) and the pool.
    pub async fn check_roll_poll(&self, poll: &Poll, roll: &Roll, roll_spent: &SpentSet) -> Result<(SpentSet, PoolBuilder), String> {
        poll.validate().map_err(|e| e.to_string())?;
        if poll.setup.roll != Some(roll.id()) {
            return Err("the poll is not voted from this roll".into());
        }
        if poll.network != roll.network || poll.network != self.network_domain() {
            return Err("the poll belongs to another network".into());
        }
        let run = self.build_pool(roll, roll_spent, Some(poll.snapshot_block)).await?;
        let Some((block, daa)) = run.last.filter(|_| run.reached) else {
            return Err("the poll's pool block is not on this node's selected chain after the roll's snapshot".into());
        };
        let facts = run.pool.facts(block, daa).ok_or("the poll's pool block is before the roll's freeze")?;
        if !facts.matches(poll) {
            return Err(format!(
                "the poll's pool does not match the chain: at that block the pool has {} leaves, root {}, {} spent",
                facts.leaves,
                hex(&facts.root),
                facts.spent
            ));
        }
        Ok((SpentSet::from_unsorted(run.pool.spent_sorted()), run.pool))
    }

    /// The pool facts at the last chain block strictly below `daa`, for a poll voted from it.
    pub async fn pool_facts_below(&self, roll: &Roll, roll_spent: &SpentSet, daa: u64) -> Result<(PoolFacts, PoolBuilder), String> {
        let at = self.snapshot_below(daa).await?;
        let run = self.build_pool(roll, roll_spent, Some(at.block)).await?;
        if !run.reached {
            return Err("the chain does not reach that block from the roll's snapshot".into());
        }
        let facts = run.pool.facts(at.block, at.daa).ok_or("that block is before the roll's freeze")?;
        Ok((facts, run.pool))
    }

    /// Every nullifier that appears in a registration already posted on `roll`: accepted in its
    /// window, or waiting in the mempool. Nothing is verified, so this is a superset of the
    /// registered coins: what a wallet leaves out of its next registration, and never pays with.
    pub async fn registered_nullifiers(&self, roll: &Roll) -> Result<HashSet<[u8; 32]>, String> {
        let id = roll.id();
        let mut out = HashSet::new();
        let mut take = |msg: &BoxMessage| {
            if msg.kind == BoxKind::Registration
                && msg.poll_prefix == id[..8]
                && let Ok(bundle) = kaspa_shielded_core::vote_roll::parse_registration(roll, &msg.body)
            {
                out.extend(bundle.actions.iter().map(|a| a.nullifier));
            }
        };
        let start = RpcHash::from_bytes(self.snapshot_below(roll.register_open).await?.block);
        let found = self.box_blocks(start, roll.register_open, roll.register_close, roll.register_close, 0, false).await?;
        for b in &found.hits {
            for (_, msg) in self.box_messages(b).await? {
                if let Ok(msg) = msg {
                    take(&msg);
                }
            }
        }
        for bundle in self.pending_bundles().await? {
            if let Some(Ok(msg)) = BoxMessage::read(&bundle) {
                take(&msg);
            }
        }
        Ok(out)
    }

    /// The value held in shielded notes after a chain block (every block commits the totals it is
    /// derived from): the whole supply a poll at that snapshot could count, so turnout is an exact
    /// share. `None` when this node no longer answers for that block.
    pub async fn supply_at(&self, block: [u8; 32]) -> Option<u64> {
        let hash = RpcHash::from_bytes(block);
        match tokio::time::timeout(CALL_TIMEOUT, self.client.get_shielded_supply(Some(hash))).await {
            Ok(Ok(s)) if s.block_hash == hash => Some(s.pool_value),
            _ => None,
        }
    }

    /// Rolls announced on chain since a DAA score.
    pub async fn announced_rolls(&self, from_daa: u64) -> Result<Vec<(Roll, [u8; 32], u64)>, String> {
        Ok(self.announced_rolls_with_fee(from_daa).await?.into_iter().map(|(r, t, d, _)| (r, t, d)).collect())
    }

    /// [`Self::announced_rolls`] with the fee each announcement's carrier paid.
    pub async fn announced_rolls_with_fee(&self, from_daa: u64) -> Result<Vec<(Roll, [u8; 32], u64, u64)>, String> {
        let start = RpcHash::from_bytes(self.snapshot_below(from_daa.max(1)).await?.block);
        let found = self.box_blocks(start, from_daa, NEVER, NEVER, 0, false).await?;
        let mut out = Vec::new();
        for b in &found.hits {
            for (txid, fee, msg) in self.box_carriers(b).await? {
                let Ok(msg) = msg else { continue };
                if msg.kind != BoxKind::Roll {
                    continue;
                }
                if let Ok(roll) = Roll::from_bytes(&msg.body)
                    && roll.network == self.network_domain()
                    && msg.poll_prefix == roll.id()[..8]
                {
                    out.push((roll, txid, b.daa_score, fee));
                }
            }
        }
        Ok(out)
    }
}

/// A wallet's pool notes for one roll: replay the pool's records with the vote key. The result's
/// tree must end at the root the poll states, so a wrong record set yields no ballot.
pub fn pool_view(vote_seed: [u8; 32], records: &[Vec<CompactActionRecord>], poll: &Poll) -> Result<SnapshotView, String> {
    let mut db = WalletDb::from_seed(vote_seed).ok_or("not a valid vote key")?;
    for r in records {
        db.ingest_block_compact_with_meta(&[], std::slice::from_ref(r), None);
    }
    if db.size() != poll.snapshot_leaves || db.anchor() != poll.snapshot_root {
        return Err("the pool records do not lead to the poll's pool root".into());
    }
    Ok(SnapshotView { db })
}

/// Lower-case hex.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Decode hex; `None` on an odd length or a non-hex digit.
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spent_set_file_round_trips_and_rejects_anything_else() {
        let set = SpentSet::from_unsorted(vec![[3; 32], [1; 32], [2; 32], [1; 32]]);
        assert_eq!(set.len(), 3);
        assert!(set.contains(&[2; 32]) && !set.contains(&[4; 32]));
        let poll = Poll {
            network: [0; 32],
            snapshot_block: [9; 32],
            snapshot_daa: 5,
            snapshot_leaves: 10,
            snapshot_root: [0; 32],
            snapshot_nullifiers: 3,
            snapshot_spent_hash: set.hash(),
            open_daa: 6,
            close_daa: 7,
            min_weight: 1,
            text_hash: [0; 32],
            title: "t".into(),
            choices: vec!["a".into(), "b".into()],
            setup: Default::default(),
        };
        let bytes = set.to_file_bytes();
        assert_eq!(SpentSet::from_file_bytes(&bytes, &poll), Some(set.clone()));
        assert_eq!(SpentSet::from_file_bytes(&bytes[..bytes.len() - 1], &poll), None, "cut short");
        assert_eq!(SpentSet::from_file_bytes(&bytes[..64], &poll), None, "a nullifier missing");
        let mut other = bytes.clone();
        other[95] ^= 1;
        assert_eq!(SpentSet::from_file_bytes(&other, &poll), None, "another set of the same size");
        let mut unsorted = bytes.clone();
        unsorted.swap(0, 32);
        assert_eq!(SpentSet::from_file_bytes(&unsorted, &poll), None, "not sorted");
        let mut wrong_count = poll.clone();
        wrong_count.snapshot_nullifiers = 4;
        assert_eq!(SpentSet::from_file_bytes(&bytes, &wrong_count), None);
        assert_eq!(SpentSet::default().hash(), spent_set_hash([]));
    }

    /// A carrier body is accepted from an archive only if it is, action for action, the body the
    /// chain's records describe. The memo part of a ciphertext is not in the records; a change
    /// there is caught later, by the chunk's diversifier, when the message is read.
    #[test]
    fn an_archived_carrier_must_match_the_records() {
        use kaspa_shielded_core::bundle::{ActionWire, sizes};
        let action = |seed: u8| ActionWire {
            nullifier: [seed; 32],
            rk: [seed.wrapping_add(1); 32],
            cmx: [seed.wrapping_add(2); 32],
            cv_net: [seed.wrapping_add(3); 32],
            ephemeral_key: [seed.wrapping_add(4); 32],
            enc_ciphertext: [seed.wrapping_add(5); sizes::ENC_CIPHERTEXT],
            out_ciphertext: [seed.wrapping_add(6); sizes::OUT_CIPHERTEXT],
            spend_auth_sig: [seed.wrapping_add(7); sizes::SIG],
        };
        let bundle = ShieldedBundle {
            actions: vec![action(10), action(20)],
            flags: 0,
            value_balance: 1,
            anchor: [0; 32],
            proof: vec![],
            binding_sig: [0; 64],
            burn: None,
            anchor_block: None,
        };
        let records: Vec<CompactActionRecord> = bundle.actions.iter().map(CompactActionRecord::from_wire).collect();
        assert!(matches_records(&bundle, &records));
        // Another action, one action fewer, a changed nullifier, a changed compact ciphertext prefix.
        let mut other = bundle.clone();
        other.actions[1] = action(30);
        assert!(!matches_records(&other, &records));
        assert!(!matches_records(&bundle, &records[..1]));
        let mut nf = bundle.clone();
        nf.actions[0].nullifier[0] ^= 1;
        assert!(!matches_records(&nf, &records));
        let mut enc = bundle.clone();
        enc.actions[0].enc_ciphertext[0] ^= 1;
        assert!(!matches_records(&enc, &records));
    }

    #[test]
    fn hex_round_trips() {
        assert_eq!(unhex(&hex(&[0, 1, 0xab, 0xff])), Some(vec![0, 1, 0xab, 0xff]));
        assert_eq!(unhex("abc"), None);
        assert_eq!(unhex("zz"), None);
    }
}
