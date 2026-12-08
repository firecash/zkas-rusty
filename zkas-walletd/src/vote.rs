//! Coin-holder voting in walletd (`kaspa_shielded_core::vote`).
//!
//! The daemon builds **ballots**; it never publishes one and never spends anything for a vote. A
//! ballot is an Orchard bundle proved against the note tree at a poll's snapshot and signed for
//! that poll's own domain, so it cannot be mined as a payment. Whoever holds the finished ballot
//! posts it to the ballot box with an ordinary payment (the `zkas-vote` relay, or any wallet).
//!
//! - `POST /api/vote/weight`: what a tracked wallet can vote with in a poll, as groups of note
//!   positions, one group per ballot.
//! - `POST /api/vote/prepare`: prove one ballot from the wallet's viewing key (non-custodial).
//!   The caller names the notes by position (one group from `/weight`), so the ballots of a
//!   wallet stay disjoint even while its note set changes.
//!   Returns the unsigned bundle for the device to sign, exactly as `/api/wallet/prepare` does
//!   for a payment, plus a `zkas-prepared-ballot` envelope for the SDK signer.
//! - `POST /api/vote/finish`: apply the device's signatures and return the ballot bytes.
//! - `POST /api/vote/ballot`: build a whole ballot for a custodial wallet (seed on this daemon).
//!
//! Witnesses are taken at the snapshot's leaf count from the trees the daemon already keeps (the
//! shared chain tree answers for any past size in O(depth)), so no rescan runs. The view is the
//! wallet as it is NOW: a note the wallet spent after the snapshot is no longer in it and is not
//! voted here, although the protocol counts it. `zkas-vote cast` replays a wallet to the
//! snapshot and votes with those notes too; the response says when that applies.
//!
//! Setups ([`kaspa_shielded_core::vote::Setup`]): a sealed poll's ballots are built with the
//! salt the device made (`salt_hex`); the daemon learns the choice, as it does for any ballot it
//! proves, and the finished ballot comes back with its reveal. A poll that takes ballots anchored
//! after the snapshot is voted at the newest checkpoint block the wallet has synced past, with the
//! notes it holds then. A poll voted from a roll's pool is refused: it is signed with a vote key
//! that only the device derives, and proving it here would show this daemon which pool notes vote.
//!
//! The client supplies the poll definition. The daemon checks that it is for this network and,
//! when its node still keeps the snapshot block's frontier, that the stated tree matches; the
//! ballot builder then refuses any witness that does not lead to the poll's stated root. A poll
//! with false facts therefore yields no ballot. Which polls a user is SHOWN is the application's
//! decision: building a ballot reveals the voting notes' nullifiers to whoever receives it.

use super::*;
use kaspa_shielded_core::vote::{
    MAX_BALLOT_NOTES, Poll, Reveal, SALT_LEN, SNAPSHOT_CHECKPOINT_INTERVAL, VoteBuildError, ballot_id, build_ballot_with, check_ballot,
    check_ballot_signatures_with, check_sealed_ballot, finalize_ballot_with, prepare_ballot_with,
};
use zkas_sdk::{PreparedBallot as SdkPreparedBallot, PreparedBallotEnvelope};

type ApiError = (StatusCode, Json<serde_json::Value>);

/// A ballot proved and awaiting the device's spend-auth signatures.
struct BallotSession {
    prepared: PreparedPayment,
    poll: Poll,
    choice: u8,
    salt: Option<[u8; SALT_LEN]>,
    created: std::time::Instant,
    /// The wallet it was proved for (its viewing key, hex).
    wallet: String,
}

/// Open ballot sessions. Each pins a proved bundle (about 16 KB) for [`PREPARED_TTL`], so the
/// count is capped, and capped per wallet so one wallet cannot use up the room of all.
static BALLOT_SESSIONS: Mutex<Option<HashMap<String, BallotSession>>> = Mutex::const_new(None);
const MAX_BALLOT_SESSIONS: usize = 1024;
/// A device signs one ballot at a time; the second slot covers a retry after a lost answer.
const MAX_BALLOT_SESSIONS_PER_WALLET: usize = 2;
/// Most ballot groups `/api/vote/weight` lists.
const MAX_GROUPS_LISTED: usize = 256;
/// Most positions `/api/vote/weight` takes in `exclude` (every note of the listed groups).
const MAX_EXCLUDED: usize = MAX_GROUPS_LISTED * MAX_BALLOT_NOTES;

#[derive(Deserialize)]
pub(crate) struct VoteReq {
    /// The wallet's full viewing key (hex). Required by `/prepare`; `/weight` and `/ballot` read
    /// the key from the wallet the token addresses.
    #[serde(default)]
    fvk_hex: Option<String>,
    /// The poll definition (`Poll::to_bytes`, hex).
    poll_hex: String,
    /// Index of the choice in the poll's list.
    #[serde(default)]
    choice: u8,
    /// Tree positions of the notes this ballot votes with: one group from `/api/vote/weight`
    /// (1 to 4 notes the wallet holds from the snapshot). Positions never change, so ballots
    /// built from different groups never share a note.
    #[serde(default)]
    positions: Vec<u64>,
    /// `/weight` only: positions to leave out of `groups` (the notes the caller already voted
    /// with). The grouping shifts when the wallet spends a note, so a caller that casts its
    /// ballots over time names what it has used instead of remembering old groups.
    #[serde(default)]
    exclude: Vec<u64>,
    /// `/weight` only: positions that vote but may never pay a fee (coins the caller keeps for a
    /// vote: in a poll that takes a new vote, the coins of the earlier one). `fee_coin` is never
    /// one of them.
    #[serde(default)]
    keep: Vec<u64>,
    /// Sealed polls: the 32-byte salt that seals the choice (hex), made on the device. Required
    /// by `/prepare`; `/ballot` makes one when it is missing and returns it in the reveal.
    #[serde(default)]
    salt_hex: Option<String>,
}

/// The tree a ballot is built at: the poll's snapshot, or (for a poll that takes ballots anchored
/// after it) a later checkpoint block.
#[derive(Clone, Copy)]
struct At {
    block: [u8; 32],
    daa: u64,
    leaves: u64,
    root: [u8; 32],
    /// The ballot names this anchor (it is not the poll's own snapshot).
    later: bool,
}

impl At {
    fn snapshot(poll: &Poll) -> Self {
        At { block: poll.snapshot_block, daa: poll.snapshot_daa, leaves: poll.snapshot_leaves, root: poll.snapshot_root, later: false }
    }
    /// The snapshot as the anchor a ballot names: a poll that takes later anchors wants every
    /// ballot to name its anchor block, the snapshot's included.
    fn snapshot_named(poll: &Poll) -> Self {
        At { later: poll.setup.any_anchor, ..At::snapshot(poll) }
    }
    fn anchor(&self) -> Option<([u8; 32], [u8; 32])> {
        self.later.then_some((self.block, self.root))
    }
}

fn parse_salt(poll: &Poll, salt_hex: &Option<String>, make: bool) -> Result<Option<[u8; SALT_LEN]>, ApiError> {
    match (poll.is_sealed(), salt_hex) {
        (false, None) => Ok(None),
        (false, Some(_)) => Err(err(StatusCode::BAD_REQUEST, "this poll's ballots are open; send no salt")),
        (true, Some(h)) => unhex(h).and_then(|b| <[u8; SALT_LEN]>::try_from(b.as_slice()).ok()).map(Some).ok_or_else(|| err(StatusCode::BAD_REQUEST, "salt_hex must be 32 bytes of hex")),
        (true, None) if make => {
            use rand::RngCore;
            let mut salt = [0u8; SALT_LEN];
            rand::rngs::OsRng.fill_bytes(&mut salt);
            Ok(Some(salt))
        }
        (true, None) => Err(err(StatusCode::BAD_REQUEST, "this poll's ballots are sealed: send the salt the device made (salt_hex)")),
    }
}

/// The reveal of a sealed ballot (hex), for the device to keep and publish after the close.
fn reveal_hex(body: &[u8], choice: u8, salt: Option<[u8; SALT_LEN]>) -> Option<String> {
    salt.map(|salt| hex(&Reveal { ballot: ballot_id(body), choice, salt }.to_bytes()))
}

#[derive(Serialize)]
pub(crate) struct WeightResp {
    poll_id: String,
    /// Value of every note the wallet still holds from the snapshot, in sompi.
    weight_sompi: String,
    notes: usize,
    /// Ballots needed to vote with all of them (all but the excluded ones).
    ballots: usize,
    /// The notes as ballots: groups of at most 4 tree positions, largest notes first. Pass one
    /// group to `/api/vote/prepare` (or `/api/vote/ballot`) per ballot. At most
    /// [`MAX_GROUPS_LISTED`] are listed (the heaviest); a wallet with more notes than that
    /// should merge them before a snapshot rather than post hundreds of ballots.
    groups: Vec<VoteGroup>,
    /// The wallet has sent since the snapshot. Notes it spent after the snapshot still count in
    /// the poll but are not in `weight_sompi`.
    spent_since_snapshot: bool,
    /// The DAA score of the tree the groups are taken at: the snapshot, or for a poll that takes
    /// ballots anchored after it, the newest checkpoint block the wallet has synced past.
    at_daa: u64,
    /// Settled coins that are not in the tree the groups are taken at (they arrived after it), so
    /// they vote nothing here and can pay the fee of a vote transaction this wallet posts itself
    /// (`/api/vote/carrier`) without costing a vote. Smallest first, at most
    /// [`MAX_PAYERS_LISTED`]. Coins a payment session holds are left out.
    payers: Vec<VoteCoin>,
    /// The smallest coin of `groups` that covers `carrier_fee_sompi`: the one to keep out of a
    /// vote to pay with, in a poll that holds voted coins when `payers` is empty. Absent when
    /// no coin of the groups covers the fee.
    fee_coin: Option<VoteCoin>,
    /// The most a vote transaction's fee can be (a carrier of the largest ballot), in sompi.
    carrier_fee_sompi: String,
    /// Coins this wallet holds that are newer than the tree the groups are taken at (change of a
    /// recent payment, a recent arrival), in sompi, and how many.
    later_sompi: String,
    later_notes: usize,
    /// Polls that take ballots anchored after the snapshot: about how many seconds until the
    /// newest of those coins is in a checkpoint this wallet can vote at. Absent for a poll voted
    /// at its snapshot (later coins never vote there) and when there are none.
    later_ready_secs: Option<u64>,
}

/// Most settled fee-paying coins `/api/vote/weight` lists.
const MAX_PAYERS_LISTED: usize = 16;

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub(crate) struct VoteCoin {
    position: u64,
    value_sompi: String,
}

/// The DAA score from which a coin that arrived at `arrival_daa` can vote in a poll that takes
/// ballots anchored after its snapshot: it is in the tree of the first checkpoint at or after
/// its arrival, and [`ballot_tree`] takes only checkpoints at least one interval below the tip.
fn later_ready_daa(arrival_daa: u64) -> u64 {
    let step = SNAPSHOT_CHECKPOINT_INTERVAL;
    arrival_daa.div_ceil(step).saturating_mul(step).saturating_add(step)
}

/// The settled coins that may pay a vote transaction's fee without costing a vote: newer than the
/// ballot tree (`leaves`), below the settled point (`matured`), not held by a session, smallest
/// first.
fn fee_payers(notes: &[(u64, u64)], leaves: u64, matured: u64, held: &dyn Fn(u64) -> bool) -> Vec<VoteCoin> {
    let mut out: Vec<(u64, u64)> = notes.iter().copied().filter(|&(p, v)| v > 0 && p >= leaves && p < matured && !held(p)).collect();
    out.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
    out.into_iter().take(MAX_PAYERS_LISTED).map(|(position, v)| VoteCoin { position, value_sompi: v.to_string() }).collect()
}

/// The smallest of `free` (voting candidates, as (position, value)) that covers `fee`.
fn smallest_covering(free: &[(u64, u64)], fee: u64) -> Option<VoteCoin> {
    free.iter().filter(|n| n.1 >= fee).min_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0))).map(|&(position, v)| VoteCoin { position, value_sompi: v.to_string() })
}

#[derive(Serialize)]
pub(crate) struct VoteGroup {
    positions: Vec<u64>,
    weight_sompi: String,
}

#[derive(Serialize)]
pub(crate) struct VotePrepareResp {
    session: String,
    poll_id: String,
    choice: u8,
    /// Weight of THIS ballot, in sompi.
    weight_sompi: String,
    notes: usize,
    spent_since_snapshot: bool,
    /// The unsigned ballot bundle (hex).
    bundle_hex: String,
    spend_auth: Vec<SpendAuthReq>,
    /// Portable envelope for the SDK signer (`SoftwareSigner::sign_ballot`).
    prepared_ballot: PreparedBallotEnvelope,
}

#[derive(Serialize)]
pub(crate) struct BallotResp {
    poll_id: String,
    choice: u8,
    weight_sompi: String,
    notes: usize,
    spent_since_snapshot: bool,
    /// The finished ballot: choice byte and bundle (hex). Post it to the ballot box.
    ballot_hex: String,
    /// Sealed polls: the ballot's reveal (hex). Keep it: the ballot counts only once it is
    /// published, after the close.
    #[serde(skip_serializing_if = "Option::is_none")]
    reveal_hex: Option<String>,
}

fn parse_poll(state: &AppState, poll_hex: &str) -> Result<Poll, ApiError> {
    let bytes = unhex(poll_hex).ok_or_else(|| err(StatusCode::BAD_REQUEST, "poll_hex is not hex"))?;
    let poll = Poll::from_bytes(&bytes).map_err(|e| err(StatusCode::BAD_REQUEST, format!("invalid poll: {e}")))?;
    if poll.network != state.genesis.as_bytes() {
        return Err(err(StatusCode::BAD_REQUEST, "this poll belongs to another network"));
    }
    if poll.setup.roll.is_some() {
        return Err(err(
            StatusCode::CONFLICT,
            "this poll is voted from a voter roll's pool, with a vote key only the device derives; vote on the device (zkas-vote cast --roll)",
        ));
    }
    Ok(poll)
}

/// The tree a ballot of `poll` is built at for a wallet synced to `synced_leaves`: the poll's
/// snapshot, or for a poll that takes ballots anchored after it, the newest checkpoint chain block
/// (a DAA score that is a multiple of 1,000) after the snapshot that the wallet has synced past.
/// Only checkpoints are taken: every node keeps their trees, so the count can check the anchor.
async fn ballot_tree(state: &AppState, poll: &Poll, synced_leaves: u64) -> Result<At, ApiError> {
    if !poll.setup.any_anchor {
        return Ok(At::snapshot(poll));
    }
    let client = state.request_client().await.ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "no node connection"))?;
    let tip = match tokio::time::timeout(SYNC_RPC_TIMEOUT, client.get_block_dag_info()).await {
        Ok(Ok(d)) => d.virtual_daa_score,
        _ => return Err(err(StatusCode::SERVICE_UNAVAILABLE, "the node did not answer")),
    };
    const STEP: u64 = SNAPSHOT_CHECKPOINT_INTERVAL;
    let mut k = tip.saturating_sub(STEP) / STEP;
    for _ in 0..64 {
        if k * STEP <= poll.snapshot_daa {
            break;
        }
        let req = kaspa_rpc_core::GetShieldedTreeStateRequest { block_hash: None, below_daa_score: Some(k * STEP + 1) };
        let Ok(Ok(ts)) = tokio::time::timeout(SYNC_RPC_TIMEOUT, client.get_shielded_tree_state_call(None, req)).await else {
            return Err(err(StatusCode::SERVICE_UNAVAILABLE, "the node did not answer"));
        };
        if ts.daa_score == k * STEP && ts.size <= synced_leaves {
            let fs = FrontierState { size: ts.size, leaf: (ts.size > 0).then(|| ts.leaf.as_bytes()), ommers: ts.ommers.iter().map(|h| h.as_bytes()).collect() };
            let root = GlobalTree::from_state(&fs).map_err(|_| err(StatusCode::BAD_GATEWAY, "the node served an inconsistent tree frontier"))?.anchor().to_bytes();
            return Ok(At { block: ts.block_hash.as_bytes(), daa: ts.daa_score, leaves: ts.size, root, later: true });
        }
        k = if ts.daa_score == k * STEP { k - 1 } else { ts.daa_score / STEP };
    }
    // No checkpoint since the snapshot that this wallet has passed (the first 17-33 minutes of a
    // new poll): vote at the snapshot itself, naming it as the anchor, as every ballot of such a
    // poll must. Without the name the builder refused every ballot ("not anchored at the poll's
    // snapshot") until a checkpoint passed.
    Ok(At::snapshot_named(poll))
}

/// Check the poll's snapshot against the node when the node still keeps that block's frontier.
/// A pruned node keeps one frontier per ~1,000 blocks below its pruning point and answers for a
/// later block instead; that is "cannot tell", and the witness-root check in the ballot builder
/// remains the gate.
async fn check_snapshot(state: &AppState, poll: &Poll) -> Result<(), ApiError> {
    let Some(client) = state.request_client().await else { return Ok(()) };
    let hash = RpcHash::from_bytes(poll.snapshot_block);
    let Ok(Ok(ts)) = tokio::time::timeout(SYNC_RPC_TIMEOUT, client.get_shielded_tree_state(Some(hash))).await else { return Ok(()) };
    if ts.block_hash != hash {
        return Ok(());
    }
    let fs = FrontierState { size: ts.size, leaf: (ts.size > 0).then(|| ts.leaf.as_bytes()), ommers: ts.ommers.iter().map(|h| h.as_bytes()).collect() };
    let root = GlobalTree::from_state(&fs).ok().map(|t| t.anchor().to_bytes());
    if ts.daa_score != poll.snapshot_daa || ts.size != poll.snapshot_leaves || root != Some(poll.snapshot_root) {
        return Err(err(StatusCode::CONFLICT, "the poll's snapshot does not match the chain; do not vote in it"));
    }
    Ok(())
}

/// The node's tree state at `at`'s block, when it is exactly `at` (leaf count and root).
async fn snapshot_state(state: &AppState, at: &At) -> Option<FrontierState> {
    let client = state.request_client().await?;
    let hash = RpcHash::from_bytes(at.block);
    let ts = tokio::time::timeout(SYNC_RPC_TIMEOUT, client.get_shielded_tree_state(Some(hash))).await.ok()?.ok()?;
    let fs = FrontierState { size: ts.size, leaf: (ts.size > 0).then(|| ts.leaf.as_bytes()), ommers: ts.ommers.iter().map(|h| h.as_bytes()).collect() };
    let root = GlobalTree::from_state(&fs).ok().map(|t| t.anchor().to_bytes());
    (ts.block_hash == hash && ts.size == at.leaves && root == Some(at.root)).then_some(fs)
}

/// What a wallet can vote with, read under its lock.
struct Selection {
    /// The chosen notes with their witnesses at the snapshot (empty when none were asked for).
    inputs: Vec<(kaspa_shielded_core::Note, kaspa_shielded_core::MerklePath)>,
    /// Weight of the chosen notes.
    weight: u64,
    /// Every note the wallet still holds from the snapshot, largest first: (position, value).
    all: Vec<(u64, u64)>,
    all_weight: u64,
    spent_since_snapshot: bool,
}

/// The wallet's notes that were already in the tree at `at` (the snapshot, or a later checkpoint),
/// largest first, and the notes at `positions` with their witnesses at that tree's leaf count.
async fn select(state: &Arc<AppState>, w: &Wallet, at: &At, positions: &[u64]) -> Result<Selection, ApiError> {
    if positions.len() > MAX_BALLOT_NOTES {
        return Err(err(StatusCode::BAD_REQUEST, format!("a ballot votes with at most {MAX_BALLOT_NOTES} notes")));
    }
    if positions.iter().enumerate().any(|(i, p)| positions[..i].contains(p)) {
        return Err(err(StatusCode::BAD_REQUEST, "a note position is named twice"));
    }
    // A wallet whose base passed the snapshot witnesses its notes there from their slices, with
    // the node's tree state at the snapshot block (checked against the snapshot root).
    let older = if w.lock().await.db.base_size() > at.leaves { snapshot_state(state, at).await } else { None };
    let mut e = w.lock().await;
    if let Some(fs) = older {
        e.db.remember_anchor(fs);
    }
    if e.db.poisoned() {
        return Err(err(StatusCode::CONFLICT, "this wallet received inconsistent data from its node and is being rebuilt"));
    }
    if e.db.size() < at.leaves {
        return Err(err(StatusCode::CONFLICT, "this wallet has not synced past the poll's snapshot yet; retry when it is synced"));
    }
    let mut notes: Vec<&OwnedNote> = e.db.notes().iter().filter(|n| n.position < at.leaves && n.value() > 0).collect();
    notes.sort_by(|a, b| b.value().cmp(&a.value()).then(a.position.cmp(&b.position)));
    let all: Vec<(u64, u64)> = notes.iter().map(|n| (n.position, n.value())).collect();
    let all_weight = sum_note_values(all.iter().map(|n| n.1))?;
    // A vote transaction of this wallet (its memos are ballot-box chunks) moves only its fee: it
    // is not a coin spent away from the vote. Counting it told every wallet that had just posted
    // its own ballot that it had "spent coins since the poll began".
    let spent_since_snapshot =
        e.db.history().iter().any(|h| matches!(h.kind, HistoryKind::Sent) && h.daa_score > at.daa && kaspa_shielded_core::vote::chunk_label(&h.memo).is_none());
    let mut chosen: Vec<&OwnedNote> = Vec::with_capacity(positions.len());
    for p in positions {
        chosen.push(notes.iter().copied().find(|n| n.position == *p).ok_or_else(|| {
            err(
                StatusCode::CONFLICT,
                format!("this wallet holds no note from the poll's snapshot at position {p} (it may have been spent since); ask /api/vote/weight again"),
            )
        })?);
    }
    let weight = chosen.iter().map(|n| n.value()).sum();
    let mut inputs = Vec::with_capacity(chosen.len());
    if !chosen.is_empty() {
        let paths = tokio::task::block_in_place(|| state.batch_witness_paths(&e.db, positions, at.leaves));
        for (n, path) in chosen.iter().zip(paths) {
            let path = match path {
                Some(p) => p,
                None => tokio::task::block_in_place(|| e.db.witness_path_at(n.position, at.leaves)).ok_or_else(|| {
                    err(
                        StatusCode::CONFLICT,
                        "this wallet's stored tree no longer reaches the poll's snapshot, so the daemon cannot build its ballot; vote with zkas-vote, which replays the wallet to the snapshot",
                    )
                })?,
            };
            inputs.push((n.note, path));
        }
    }
    Ok(Selection { inputs, weight, all, all_weight, spent_since_snapshot })
}

/// The wallet's synced tree size, for [`ballot_tree`].
async fn synced_leaves(w: &Wallet) -> u64 {
    w.lock().await.db.size()
}

fn build_error(e: VoteBuildError) -> ApiError {
    match e {
        VoteBuildError::NotInSnapshot => err(StatusCode::CONFLICT, "the poll's snapshot root is not this chain's; do not vote in it"),
        VoteBuildError::TooLight { .. } | VoteBuildError::NoteCount(_) | VoteBuildError::UnknownChoice | VoteBuildError::Setup(_) => {
            err(StatusCode::CONFLICT, e.to_string())
        }
        other => err(StatusCode::INTERNAL_SERVER_ERROR, format!("failed to build the ballot: {other}")),
    }
}

/// Common checks before any proving: notes were named and they clear the poll's minimum.
fn check_selection(sel: &Selection, poll: &Poll) -> Result<(), ApiError> {
    if sel.all.is_empty() {
        return Err(err(
            StatusCode::CONFLICT,
            if sel.spent_since_snapshot {
                "this wallet holds no note from the poll's snapshot any more; notes it spent after the snapshot still count, and zkas-vote can vote with them"
            } else {
                "this wallet held nothing at the poll's snapshot"
            },
        ));
    }
    if sel.inputs.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "name the notes to vote with: positions = one group from /api/vote/weight"));
    }
    if sel.weight < poll.min_weight {
        return Err(err(
            StatusCode::CONFLICT,
            format!("this ballot would weigh {} ZKAS, below the poll's minimum of {} ZKAS", fmt_fc(sel.weight as u128), fmt_fc(poll.min_weight as u128)),
        ));
    }
    Ok(())
}

async fn tracked_wallet(state: &Arc<AppState>, headers: &HeaderMap) -> Result<Wallet, ApiError> {
    let token = token_from(headers, state.allow_default_token)?;
    state.get_wallet(&token).await.ok_or_else(|| err(StatusCode::NOT_FOUND, "no wallet loaded for this token; register the key (watch) first"))
}

/// One ballot build per wallet at a time, shared with payments: both prove with the wallet's key
/// and a second proof for the same wallet only queues behind the first.
fn preparing_guard(state: &Arc<AppState>, fvk: &[u8; FVK_LEN]) -> Result<PreparingGuard, ApiError> {
    let mut set = state.preparing.lock().map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "prepare tracker poisoned"))?;
    let key = hex(fvk);
    if set.contains_key(&key) {
        return Err(err(StatusCode::TOO_MANY_REQUESTS, "this wallet is already preparing a payment or a ballot; retry when it finishes"));
    }
    set.insert(key.clone(), (std::time::Instant::now(), false));
    Ok(PreparingGuard { state: state.clone(), key })
}

async fn proving_slot(state: &AppState) -> Result<tokio::sync::SemaphorePermit<'_>, ApiError> {
    tokio::time::timeout(PREPARE_QUEUE_WAIT, state.prepare_gate.acquire())
        .await
        .map_err(|_| err(StatusCode::SERVICE_UNAVAILABLE, "The daemon is still preparing other payments; try again in a moment."))?
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "prepare gate closed"))
}

pub(crate) async fn weight(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<VoteReq>,
) -> Result<Json<WeightResp>, ApiError> {
    if req.exclude.len() > MAX_EXCLUDED || req.keep.len() > MAX_EXCLUDED {
        return Err(err(StatusCode::BAD_REQUEST, "too many excluded positions"));
    }
    let poll = parse_poll(&state, &req.poll_hex)?;
    let w = tracked_wallet(&state, &headers).await?;
    let at = ballot_tree(&state, &poll, synced_leaves(&w).await).await?;
    let sel = select(&state, &w, &at, &[]).await?;
    let free: Vec<_> = sel.all.iter().filter(|n| !req.exclude.contains(&n.0)).collect();
    let groups = free
        .chunks(MAX_BALLOT_NOTES)
        .take(MAX_GROUPS_LISTED)
        .map(|g| VoteGroup { positions: g.iter().map(|n| n.0).collect(), weight_sompi: g.iter().map(|n| n.1).sum::<u64>().to_string() })
        .collect();
    let carrier_fee = min_relay_fee_for_actions(kaspa_shielded_core::vote::MAX_CHUNKS + 1);
    let free_coins: Vec<(u64, u64)> = free.iter().map(|n| **n).filter(|n| !req.keep.contains(&n.0)).collect();
    let fee_coin = smallest_covering(&free_coins, carrier_fee);
    // What else the wallet holds: coins that can pay a vote transaction's fee without costing a
    // vote, and coins too new to vote yet (with, for a poll that takes later anchors, when).
    let (payers, later_sompi, later_notes, later_ready_secs) = {
        let e = w.lock().await;
        let cutoff_blue = e.sink_blue.saturating_sub(DEFAULT_ANCHOR_DEPTH + ANCHOR_SLACK);
        let matured = e.boundaries.iter().rev().find(|(bs, _)| *bs <= cutoff_blue).map(|&(_, lc)| lc).unwrap_or(0);
        let now = std::time::Instant::now();
        let held = |p: u64| e.reserved.get(&p).is_some_and(|until| *until > now) || e.soft_held.get(&p).is_some_and(|until| *until > now);
        let pending: std::collections::HashSet<u64> = e.db.pending_spends().iter().map(|p| p.note.position).collect();
        let notes: Vec<(u64, u64)> = e.db.notes().iter().filter(|n| !pending.contains(&n.position)).map(|n| (n.position, n.value())).collect();
        let payers = fee_payers(&notes, at.leaves, matured, &held);
        let later: Vec<(u64, u64)> = notes.iter().copied().filter(|&(p, v)| v > 0 && p >= at.leaves).collect();
        let later_sompi: u128 = later.iter().map(|n| n.1 as u128).sum::<u128>() + e.db.pending_change() as u128;
        let later_notes = later.len() + usize::from(e.db.pending_change() > 0);
        let ready = (poll.setup.any_anchor && later_sompi > 0).then(|| {
            // The newest later coin's arrival, from the wallet's (blue score, leaf count) ring; a
            // coin past the ring's newest entry (or change not mined yet) arrives about now.
            let newest = later.iter().map(|n| n.0).max();
            let arrival_blue = newest.and_then(|p| e.boundaries.iter().find(|(_, lc)| *lc > p).map(|&(b, _)| b)).filter(|_| e.db.pending_change() == 0).unwrap_or(e.sink_blue);
            let tip = e.chain_len;
            let arrival_daa = tip.saturating_sub(e.sink_blue.saturating_sub(arrival_blue));
            // DAA and blue score advance together, one per block: the blue-score clock times it.
            blue_eta_secs(later_ready_daa(arrival_daa), tip)
        });
        (payers, later_sompi, later_notes, ready)
    };
    Ok(Json(WeightResp {
        poll_id: hex(&poll.id()),
        weight_sompi: sel.all_weight.to_string(),
        notes: sel.all.len(),
        ballots: free.len().div_ceil(MAX_BALLOT_NOTES),
        groups,
        spent_since_snapshot: sel.spent_since_snapshot,
        at_daa: at.daa,
        payers,
        fee_coin,
        carrier_fee_sompi: carrier_fee.to_string(),
        later_sompi: later_sompi.to_string(),
        later_notes,
        later_ready_secs,
    }))
}

pub(crate) async fn prepare(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<VoteReq>,
) -> Result<Json<VotePrepareResp>, ApiError> {
    use rand::RngCore;
    let fvk_bytes = req
        .fvk_hex
        .as_deref()
        .and_then(unhex)
        .and_then(|b| <[u8; FVK_LEN]>::try_from(b.as_slice()).ok())
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "fvk_hex must be 96 bytes of hex"))?;
    let fvk = fvk_from_bytes(&fvk_bytes).ok_or_else(|| err(StatusCode::BAD_REQUEST, "fvk_hex is not a valid full viewing key"))?;
    let poll = parse_poll(&state, &req.poll_hex)?;
    if req.choice as usize >= poll.choices.len() {
        return Err(err(StatusCode::BAD_REQUEST, "the poll has no such choice"));
    }
    let salt = parse_salt(&poll, &req.salt_hex, false)?;
    let w = tracked_wallet(&state, &headers).await?;
    // The token names a wallet; the key proves the caller holds that wallet's viewing key.
    if w.lock().await.db.fvk().to_bytes() != fvk_bytes {
        return Err(err(StatusCode::FORBIDDEN, "fvk_hex is not the key of the wallet this token addresses"));
    }
    check_snapshot(&state, &poll).await?;
    let _preparing = preparing_guard(&state, &fvk_bytes)?;
    let at = ballot_tree(&state, &poll, synced_leaves(&w).await).await?;
    let sel = select(&state, &w, &at, &req.positions).await?;
    check_selection(&sel, &poll)?;
    let (weight, notes) = (sel.weight, sel.inputs.len());

    let _slot = proving_slot(&state).await?;
    let t = std::time::Instant::now();
    let (poll_for_proof, choice, inputs) = (poll.clone(), req.choice, sel.inputs);
    let prepared = tokio::task::spawn_blocking(move || {
        let _proving = ProvingGuard::new();
        prepare_ballot_with(&fvk, inputs, &poll_for_proof, choice, salt.as_ref(), at.anchor())
    })
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, format!("proof task failed: {e}")))?
    .map_err(build_error)?;
    log::info!("vote prepare: ballot proved in {:.1?}", t.elapsed());

    let spend_auth: Vec<SpendAuthReq> = prepared.spend_auth_requests.iter().map(|(i, alpha)| SpendAuthReq { index: *i, alpha: hex(alpha) }).collect();
    let bundle_hex = hex(&prepared.effects.to_bytes());
    let prepared_ballot = PreparedBallotEnvelope::from_typed(&SdkPreparedBallot {
        version: SdkPreparedBallot::VERSION,
        poll: poll.to_bytes(),
        choice,
        bundle: prepared.effects.clone(),
        spend_auth: prepared.spend_auth_requests.iter().map(|(action_index, alpha)| SdkSpendAuthRequest { action_index: *action_index, alpha: *alpha }).collect(),
    });

    let mut sid = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut sid);
    let session = hex(&sid);
    {
        let now = std::time::Instant::now();
        let mut guard = BALLOT_SESSIONS.lock().await;
        let map = guard.get_or_insert_with(HashMap::new);
        map.retain(|_, s| now.duration_since(s.created) < PREPARED_TTL);
        // A wallet's newest sessions stay; its older ones make room.
        let wallet = hex(&fvk_bytes);
        let mut own: Vec<(std::time::Instant, String)> = map.iter().filter(|(_, s)| s.wallet == wallet).map(|(id, s)| (s.created, id.clone())).collect();
        own.sort();
        for (_, id) in own.iter().take((own.len() + 1).saturating_sub(MAX_BALLOT_SESSIONS_PER_WALLET)) {
            map.remove(id);
        }
        if map.len() >= MAX_BALLOT_SESSIONS {
            return Err(err(StatusCode::SERVICE_UNAVAILABLE, "too many ballots are waiting for their signatures; retry in a few minutes"));
        }
        map.insert(session.clone(), BallotSession { prepared, poll: poll.clone(), choice, salt, created: now, wallet });
    }
    Ok(Json(VotePrepareResp {
        session,
        poll_id: hex(&poll.id()),
        choice,
        weight_sompi: weight.to_string(),
        notes,
        spent_since_snapshot: sel.spent_since_snapshot,
        bundle_hex,
        spend_auth,
        prepared_ballot,
    }))
}

#[derive(Serialize)]
pub(crate) struct FinishResp {
    poll_id: String,
    choice: u8,
    weight_sompi: String,
    ballot_hex: String,
    /// Sealed polls: the ballot's reveal (hex); see [`BallotResp`].
    #[serde(skip_serializing_if = "Option::is_none")]
    reveal_hex: Option<String>,
}

pub(crate) async fn finish(Json(req): Json<SubmitReq>) -> Result<Json<FinishResp>, ApiError> {
    let mut sigs: Vec<(usize, [u8; SIG_LEN])> = Vec::with_capacity(req.sigs.len());
    for s in &req.sigs {
        let sig = unhex(&s.sig)
            .and_then(|b| <[u8; SIG_LEN]>::try_from(b.as_slice()).ok())
            .ok_or_else(|| err(StatusCode::BAD_REQUEST, "each sig must be 64 bytes of hex"))?;
        sigs.push((s.index, sig));
    }
    // The session is taken only for signatures that will finalize: a malformed, missing or wrong
    // signature is refused while the proved ballot stays, so the device can sign again without the
    // daemon proving again. The check is a few signature verifications, no proof.
    let session = {
        let now = std::time::Instant::now();
        let mut guard = BALLOT_SESSIONS.lock().await;
        let map = guard.get_or_insert_with(HashMap::new);
        map.retain(|_, s| now.duration_since(s.created) < PREPARED_TTL);
        let s = map.get(&req.session).ok_or_else(|| err(StatusCode::NOT_FOUND, "no such prepared ballot (expired or already finished)"))?;
        let mut wanted: Vec<usize> = s.prepared.spend_auth_requests.iter().map(|(i, _)| *i).collect();
        let mut given: Vec<usize> = sigs.iter().map(|(i, _)| *i).collect();
        wanted.sort_unstable();
        given.sort_unstable();
        if given != wanted {
            return Err(err(StatusCode::BAD_REQUEST, format!("this ballot needs exactly one signature for each of actions {wanted:?}, got {given:?}")));
        }
        check_ballot_signatures_with(&s.poll, s.choice, s.salt.as_ref(), &s.prepared.effects, &sigs)
            .map_err(|_| err(StatusCode::BAD_REQUEST, "a signature does not verify for this ballot; nothing was used up, sign again"))?;
        map.remove(&req.session).expect("present: looked up under the same lock")
    };
    let BallotSession { prepared, poll, choice, salt, .. } = session;
    // Finalizing and the check below verify a Halo 2 proof: off the async runtime.
    let body = tokio::task::spawn_blocking(move || {
        let body = finalize_ballot_with(prepared, &poll, choice, salt.as_ref(), sigs).map_err(|e| format!("{e}"))?;
        // Never hand out a ballot the tally would reject for its own content.
        let checked = match &salt {
            Some(salt) => check_sealed_ballot(&poll, &body, choice, salt),
            None => check_ballot(&poll, &body),
        }
        .map_err(|e| format!("{e}"))?;
        Ok::<_, String>((body, checked.weight, poll.id()))
    })
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, format!("ballot task failed: {e}")))?
    .map_err(|e| err(StatusCode::BAD_REQUEST, format!("the ballot could not be completed with these signatures: {e}")))?;
    let reveal_hex = reveal_hex(&body.0, choice, salt);
    Ok(Json(FinishResp { poll_id: hex(&body.2), choice, weight_sompi: body.1.to_string(), ballot_hex: hex(&body.0), reveal_hex }))
}

/// Build a whole ballot for a wallet whose seed this daemon holds.
pub(crate) async fn ballot(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<VoteReq>,
) -> Result<Json<BallotResp>, ApiError> {
    require_custodial(&state)?;
    let token = token_from(&headers, state.allow_default_token)?;
    require_strong_token(&token)?;
    let poll = parse_poll(&state, &req.poll_hex)?;
    if req.choice as usize >= poll.choices.len() {
        return Err(err(StatusCode::BAD_REQUEST, "the poll has no such choice"));
    }
    let salt = parse_salt(&poll, &req.salt_hex, true)?;
    let w = state.get_wallet(&token).await.ok_or_else(|| err(StatusCode::NOT_FOUND, "no wallet loaded"))?;
    let (seed, fvk_bytes) = {
        let e = w.lock().await;
        (e.key.seed()?, e.db.fvk().to_bytes())
    };
    check_snapshot(&state, &poll).await?;
    let _preparing = preparing_guard(&state, &fvk_bytes)?;
    let at = ballot_tree(&state, &poll, synced_leaves(&w).await).await?;
    let sel = select(&state, &w, &at, &req.positions).await?;
    check_selection(&sel, &poll)?;
    let (weight, notes) = (sel.weight, sel.inputs.len());

    let _slot = proving_slot(&state).await?;
    let (poll_for_proof, choice, inputs) = (poll.clone(), req.choice, sel.inputs);
    let body = tokio::task::spawn_blocking(move || {
        let _proving = ProvingGuard::new();
        build_ballot_with(seed, inputs, &poll_for_proof, choice, salt.as_ref(), at.anchor())
    })
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, format!("proof task failed: {e}")))?
    .map_err(build_error)?;
    Ok(Json(BallotResp {
        poll_id: hex(&poll.id()),
        choice,
        weight_sompi: weight.to_string(),
        notes,
        spent_since_snapshot: sel.spent_since_snapshot,
        reveal_hex: reveal_hex(&body, choice, salt),
        ballot_hex: hex(&body),
    }))
}

// ---------------------------------------------------------------------------------------------
// Voter rolls: registrations.
//
// A registration is a proof that spends up to four of the wallet's coins at a roll's snapshot,
// under the roll's own domain (no chain takes it as a payment), into one pool note for a vote
// key. The daemon proves it from the viewing key, as it does a ballot; the device gives the
// address of its vote key for the roll (derived from the seed, never sent here), checks that the
// whole value goes to that address, and signs. The daemon learns which coins registered, which
// the chain shows anyway to whoever knows the wallet's coins; it does not get the vote key, so
// it cannot tell which pool note is the wallet's or how it votes. Votes from the pool are built
// on the device.
// ---------------------------------------------------------------------------------------------

use kaspa_shielded_core::vote_roll::{MAX_REGISTRATION_NOTES, Roll, check_registration};

#[derive(Deserialize)]
pub(crate) struct RollReq {
    /// The wallet's full viewing key (hex). Required by `/prepare`.
    #[serde(default)]
    fvk_hex: Option<String>,
    /// The roll definition (`Roll::to_bytes`, hex).
    roll_hex: String,
    /// `/prepare`: tree positions of the coins to register (one group from `/weight`).
    #[serde(default)]
    positions: Vec<u64>,
    /// `/weight`: positions to leave out (coins already registered on this roll).
    #[serde(default)]
    exclude: Vec<u64>,
    /// `/prepare`: the raw address (43 bytes, hex) of the wallet's vote key for this roll.
    #[serde(default)]
    vote_address_hex: Option<String>,
    /// `/prepare`: the pool notes to register into, in sompi as decimal strings (1 to 4, adding
    /// up to the coins' value). The device chooses them (standard sizes hide whose vote a pool
    /// note casts) and checks the result against them. Left out: one note of the whole value.
    #[serde(default)]
    parts_sompi: Option<Vec<String>>,
}

struct RegistrationSession {
    prepared: PreparedPayment,
    roll: Roll,
    weight: u64,
    created: std::time::Instant,
    wallet: String,
}

static REGISTRATION_SESSIONS: Mutex<Option<HashMap<String, RegistrationSession>>> = Mutex::const_new(None);

fn parse_roll(state: &AppState, roll_hex: &str) -> Result<Roll, ApiError> {
    let bytes = unhex(roll_hex).ok_or_else(|| err(StatusCode::BAD_REQUEST, "roll_hex is not hex"))?;
    let roll = Roll::from_bytes(&bytes).map_err(|e| err(StatusCode::BAD_REQUEST, format!("invalid roll: {e}")))?;
    if roll.network != state.genesis.as_bytes() {
        return Err(err(StatusCode::BAD_REQUEST, "this roll belongs to another network"));
    }
    Ok(roll)
}

fn roll_snapshot(roll: &Roll) -> At {
    At { block: roll.snapshot_block, daa: roll.snapshot_daa, leaves: roll.snapshot_leaves, root: roll.snapshot_root, later: false }
}

/// [`check_snapshot`] for a roll's snapshot.
async fn check_roll_snapshot(state: &AppState, roll: &Roll) -> Result<(), ApiError> {
    let Some(client) = state.request_client().await else { return Ok(()) };
    let hash = RpcHash::from_bytes(roll.snapshot_block);
    let Ok(Ok(ts)) = tokio::time::timeout(SYNC_RPC_TIMEOUT, client.get_shielded_tree_state(Some(hash))).await else { return Ok(()) };
    if ts.block_hash != hash {
        return Ok(());
    }
    let fs = FrontierState { size: ts.size, leaf: (ts.size > 0).then(|| ts.leaf.as_bytes()), ommers: ts.ommers.iter().map(|h| h.as_bytes()).collect() };
    let root = GlobalTree::from_state(&fs).ok().map(|t| t.anchor().to_bytes());
    if ts.daa_score != roll.snapshot_daa || ts.size != roll.snapshot_leaves || root != Some(roll.snapshot_root) {
        return Err(err(StatusCode::CONFLICT, "the roll's snapshot does not match the chain; do not register on it"));
    }
    Ok(())
}

/// `POST /api/vote/roll/weight`: the coins a tracked wallet holds from a roll's snapshot, as
/// groups of at most four tree positions (one registration each), without `exclude`.
pub(crate) async fn roll_weight(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(req): Json<RollReq>) -> Result<Json<serde_json::Value>, ApiError> {
    if req.exclude.len() > MAX_EXCLUDED {
        return Err(err(StatusCode::BAD_REQUEST, "too many excluded positions"));
    }
    let roll = parse_roll(&state, &req.roll_hex)?;
    let w = tracked_wallet(&state, &headers).await?;
    let sel = select(&state, &w, &roll_snapshot(&roll), &[]).await?;
    let free: Vec<_> = sel.all.iter().filter(|n| !req.exclude.contains(&n.0)).collect();
    let groups: Vec<serde_json::Value> = free
        .chunks(MAX_REGISTRATION_NOTES)
        .take(MAX_GROUPS_LISTED)
        .map(|g| serde_json::json!({ "positions": g.iter().map(|n| n.0).collect::<Vec<_>>(), "weight_sompi": g.iter().map(|n| n.1).sum::<u64>().to_string() }))
        .collect();
    Ok(Json(serde_json::json!({ "roll_id": hex(&roll.id()), "weight_sompi": sel.all_weight.to_string(), "notes": sel.all.len(), "groups": groups })))
}

/// `POST /api/vote/roll/prepare`: prove one registration from the wallet's viewing key, paying
/// the registered coins' whole value to the vote address the device names. Returns the unsigned
/// bundle, the plaintext of its actions (for the device to check where the value goes) and the
/// spends to sign.
pub(crate) async fn roll_prepare(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(req): Json<RollReq>) -> Result<Json<serde_json::Value>, ApiError> {
    use rand::RngCore;
    let fvk_bytes = req
        .fvk_hex
        .as_deref()
        .and_then(unhex)
        .and_then(|b| <[u8; FVK_LEN]>::try_from(b.as_slice()).ok())
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "fvk_hex must be 96 bytes of hex"))?;
    let fvk = fvk_from_bytes(&fvk_bytes).ok_or_else(|| err(StatusCode::BAD_REQUEST, "fvk_hex is not a valid full viewing key"))?;
    let roll = parse_roll(&state, &req.roll_hex)?;
    let vote_address = req
        .vote_address_hex
        .as_deref()
        .and_then(unhex)
        .and_then(|b| <[u8; 43]>::try_from(b.as_slice()).ok())
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "vote_address_hex must be 43 bytes of hex"))?;
    if req.positions.is_empty() || req.positions.len() > MAX_REGISTRATION_NOTES {
        return Err(err(StatusCode::BAD_REQUEST, format!("a registration takes 1 to {MAX_REGISTRATION_NOTES} coins")));
    }
    let w = tracked_wallet(&state, &headers).await?;
    if w.lock().await.db.fvk().to_bytes() != fvk_bytes {
        return Err(err(StatusCode::FORBIDDEN, "fvk_hex is not the key of the wallet this token addresses"));
    }
    check_roll_snapshot(&state, &roll).await?;
    let _preparing = preparing_guard(&state, &fvk_bytes)?;
    let sel = select(&state, &w, &roll_snapshot(&roll), &req.positions).await?;
    let (weight, notes) = (sel.weight, sel.inputs.len());
    if weight == 0 {
        return Err(err(StatusCode::CONFLICT, "these coins hold nothing to register"));
    }
    let parts: Vec<u64> = match &req.parts_sompi {
        None => vec![weight],
        Some(p) => p.iter().map(|s| s.trim().parse::<u64>()).collect::<Result<_, _>>().map_err(|_| err(StatusCode::BAD_REQUEST, "parts_sompi must be amounts in sompi"))?,
    };
    if parts.is_empty() || parts.len() > MAX_REGISTRATION_NOTES || parts.contains(&0) || parts.iter().try_fold(0u64, |a, p| a.checked_add(*p)) != Some(weight) {
        return Err(err(StatusCode::CONFLICT, format!("parts_sompi must be 1 to {MAX_REGISTRATION_NOTES} amounts above zero that add up to the coins' value ({weight} sompi)")));
    }

    let _slot = proving_slot(&state).await?;
    let t = std::time::Instant::now();
    let (roll_for_proof, inputs) = (roll.clone(), sel.inputs);
    let prepared = tokio::task::spawn_blocking(move || {
        let _proving = ProvingGuard::new();
        kaspa_shielded_core::vote_roll::prepare_registration_parts(&fvk, inputs, &roll_for_proof, vote_address, &parts)
    })
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, format!("proof task failed: {e}")))?
    .map_err(|e| err(StatusCode::BAD_REQUEST, format!("the registration could not be built: {e:?}")))?;
    log::info!("vote roll prepare: registration proved in {:.1?}", t.elapsed());

    let spend_auth: Vec<SpendAuthReq> = prepared.spend_auth_requests.iter().map(|(i, alpha)| SpendAuthReq { index: *i, alpha: hex(alpha) }).collect();
    let disclosure: Vec<ActionDisclosureJson> = prepared
        .disclosure
        .iter()
        .map(|d| ActionDisclosureJson { spend_value: d.spend_value, out_value: d.out_value, out_recipient: hex(&d.out_recipient), out_rseed: hex(&d.out_rseed), rcv: hex(&d.rcv) })
        .collect();
    let bundle_hex = hex(&prepared.effects.to_bytes());
    let mut sid = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut sid);
    let session = hex(&sid);
    {
        let now = std::time::Instant::now();
        let mut guard = REGISTRATION_SESSIONS.lock().await;
        let map = guard.get_or_insert_with(HashMap::new);
        map.retain(|_, s| now.duration_since(s.created) < PREPARED_TTL);
        let wallet = hex(&fvk_bytes);
        let mut own: Vec<(std::time::Instant, String)> = map.iter().filter(|(_, s)| s.wallet == wallet).map(|(id, s)| (s.created, id.clone())).collect();
        own.sort();
        for (_, id) in own.iter().take((own.len() + 1).saturating_sub(MAX_BALLOT_SESSIONS_PER_WALLET)) {
            map.remove(id);
        }
        if map.len() >= MAX_BALLOT_SESSIONS {
            return Err(err(StatusCode::SERVICE_UNAVAILABLE, "too many registrations are waiting for their signatures; retry in a few minutes"));
        }
        map.insert(session.clone(), RegistrationSession { prepared, roll: roll.clone(), weight, created: now, wallet });
    }
    Ok(Json(serde_json::json!({
        "session": session,
        "roll_id": hex(&roll.id()),
        "weight_sompi": weight.to_string(),
        "notes": notes,
        "bundle_hex": bundle_hex,
        "disclosure": disclosure,
        "spend_auth": spend_auth,
    })))
}

/// `POST /api/vote/roll/finish`: apply the device's signatures and return the registration, to
/// post to the ballot box (`/api/vote/carrier`, kind `registration`).
pub(crate) async fn roll_finish(Json(req): Json<SubmitReq>) -> Result<Json<serde_json::Value>, ApiError> {
    let mut sigs: Vec<(usize, [u8; SIG_LEN])> = Vec::with_capacity(req.sigs.len());
    for s in &req.sigs {
        let sig = unhex(&s.sig)
            .and_then(|b| <[u8; SIG_LEN]>::try_from(b.as_slice()).ok())
            .ok_or_else(|| err(StatusCode::BAD_REQUEST, "each sig must be 64 bytes of hex"))?;
        sigs.push((s.index, sig));
    }
    let session = {
        let now = std::time::Instant::now();
        let mut guard = REGISTRATION_SESSIONS.lock().await;
        let map = guard.get_or_insert_with(HashMap::new);
        map.retain(|_, s| now.duration_since(s.created) < PREPARED_TTL);
        let s = map.get(&req.session).ok_or_else(|| err(StatusCode::NOT_FOUND, "no such prepared registration (expired or already finished)"))?;
        let mut wanted: Vec<usize> = s.prepared.spend_auth_requests.iter().map(|(i, _)| *i).collect();
        let mut given: Vec<usize> = sigs.iter().map(|(i, _)| *i).collect();
        wanted.sort_unstable();
        given.sort_unstable();
        if given != wanted {
            return Err(err(StatusCode::BAD_REQUEST, format!("this registration needs exactly one signature for each of actions {wanted:?}, got {given:?}")));
        }
        map.remove(&req.session).expect("present: looked up under the same lock")
    };
    let RegistrationSession { prepared, roll, weight, .. } = session;
    let body = tokio::task::spawn_blocking(move || {
        let bundle = finalize_payment(prepared, sigs).map_err(|e| format!("{e:?}"))?;
        let body = bundle.to_bytes();
        // Never hand out a registration the count would refuse for its own content.
        check_registration(&roll, &body).map_err(|e| format!("{e}"))?;
        Ok::<_, String>((body, roll.id()))
    })
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, format!("registration task failed: {e}")))?
    .map_err(|e| err(StatusCode::BAD_REQUEST, format!("the registration could not be completed with these signatures: {e}")))?;
    Ok(Json(serde_json::json!({ "roll_id": hex(&body.1), "weight_sompi": weight.to_string(), "registration_hex": hex(&body.0) })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_later_anchor_poll_voted_at_its_snapshot_names_the_snapshot_as_anchor() {
        // The poll the devnet run made (any anchor, hold unspent), read back from its bytes.
        let mut poll = Poll::from_bytes(&hex::decode(include_str!("../tests/data/any_anchor.poll").trim()).unwrap()).unwrap();
        assert!(poll.setup.any_anchor);
        assert_eq!(At::snapshot_named(&poll).anchor(), Some((poll.snapshot_block, poll.snapshot_root)));
        poll.setup.any_anchor = false;
        assert_eq!(At::snapshot_named(&poll).anchor(), None);
    }

    #[test]
    fn a_later_coin_votes_one_interval_after_the_checkpoint_that_takes_it() {
        let step = SNAPSHOT_CHECKPOINT_INTERVAL;
        assert_eq!(later_ready_daa(5 * step), 6 * step);
        assert_eq!(later_ready_daa(5 * step + 1), 7 * step);
        assert_eq!(later_ready_daa(6 * step - 1), 7 * step);
    }

    #[test]
    fn fee_payers_are_settled_coins_newer_than_the_ballot_tree_smallest_first() {
        // (position, value): 10 and 20 are in the ballot tree (vote there), 30..60 are newer.
        let notes = [(10, 900), (20, 5), (30, 700), (40, 300), (50, 0), (60, 100)];
        let none = |_: u64| false;
        // Settled up to leaf 55: 60 is too new to pay; 50 is worth nothing.
        let p = fee_payers(&notes, 25, 55, &none);
        assert_eq!(p.iter().map(|c| c.position).collect::<Vec<_>>(), vec![40, 30]);
        // A coin a session holds is not offered.
        let p = fee_payers(&notes, 25, 55, &|pos| pos == 40);
        assert_eq!(p.iter().map(|c| c.position).collect::<Vec<_>>(), vec![30]);
        // Nothing settled after the tree: nothing pays without costing a vote.
        assert!(fee_payers(&notes, 25, 25, &none).is_empty());
    }

    #[test]
    fn the_fee_coin_is_the_smallest_voting_coin_that_covers_the_fee() {
        let free = [(1, 500), (2, 30), (3, 80), (4, 80)];
        assert_eq!(smallest_covering(&free, 50), Some(VoteCoin { position: 3, value_sompi: "80".into() }));
        assert_eq!(smallest_covering(&free, 600), None);
    }
}
