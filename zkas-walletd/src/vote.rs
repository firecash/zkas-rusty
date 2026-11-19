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
//! The client supplies the poll definition. The daemon checks that it is for this network and,
//! when its node still keeps the snapshot block's frontier, that the stated tree matches; the
//! ballot builder then refuses any witness that does not lead to the poll's stated root. A poll
//! with false facts therefore yields no ballot. Which polls a user is SHOWN is the application's
//! decision: building a ballot reveals the voting notes' nullifiers to whoever receives it.

use super::*;
use kaspa_shielded_core::vote::{
    MAX_BALLOT_NOTES, Poll, VoteBuildError, build_ballot, check_ballot, check_ballot_signatures, finalize_ballot, prepare_ballot,
};
use zkas_sdk::{PreparedBallot as SdkPreparedBallot, PreparedBallotEnvelope};

type ApiError = (StatusCode, Json<serde_json::Value>);

/// A ballot proved and awaiting the device's spend-auth signatures.
struct BallotSession {
    prepared: PreparedPayment,
    poll: Poll,
    choice: u8,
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
}

fn parse_poll(state: &AppState, poll_hex: &str) -> Result<Poll, ApiError> {
    let bytes = unhex(poll_hex).ok_or_else(|| err(StatusCode::BAD_REQUEST, "poll_hex is not hex"))?;
    let poll = Poll::from_bytes(&bytes).map_err(|e| err(StatusCode::BAD_REQUEST, format!("invalid poll: {e}")))?;
    if poll.network != state.genesis.as_bytes() {
        return Err(err(StatusCode::BAD_REQUEST, "this poll belongs to another network"));
    }
    Ok(poll)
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

/// The wallet's notes that were already in the tree at the snapshot, largest first, and the
/// notes at `positions` with their witnesses at the snapshot's leaf count.
async fn select(state: &Arc<AppState>, w: &Wallet, poll: &Poll, positions: &[u64]) -> Result<Selection, ApiError> {
    if positions.len() > MAX_BALLOT_NOTES {
        return Err(err(StatusCode::BAD_REQUEST, format!("a ballot votes with at most {MAX_BALLOT_NOTES} notes")));
    }
    if positions.iter().enumerate().any(|(i, p)| positions[..i].contains(p)) {
        return Err(err(StatusCode::BAD_REQUEST, "a note position is named twice"));
    }
    let e = w.lock().await;
    if e.db.poisoned() {
        return Err(err(StatusCode::CONFLICT, "this wallet received inconsistent data from its node and is being rebuilt"));
    }
    if e.db.size() < poll.snapshot_leaves {
        return Err(err(StatusCode::CONFLICT, "this wallet has not synced past the poll's snapshot yet; retry when it is synced"));
    }
    let mut notes: Vec<&OwnedNote> = e.db.notes().iter().filter(|n| n.position < poll.snapshot_leaves && n.value() > 0).collect();
    notes.sort_by(|a, b| b.value().cmp(&a.value()).then(a.position.cmp(&b.position)));
    let all: Vec<(u64, u64)> = notes.iter().map(|n| (n.position, n.value())).collect();
    let all_weight = sum_note_values(all.iter().map(|n| n.1))?;
    let spent_since_snapshot = e.db.history().iter().any(|h| matches!(h.kind, HistoryKind::Sent) && h.daa_score > poll.snapshot_daa);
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
        let paths = tokio::task::block_in_place(|| state.batch_witness_paths(&e.db, positions, poll.snapshot_leaves));
        for (n, path) in chosen.iter().zip(paths) {
            let path = match path {
                Some(p) => p,
                None => tokio::task::block_in_place(|| e.db.witness_path_at(n.position, poll.snapshot_leaves)).ok_or_else(|| {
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

fn build_error(e: VoteBuildError) -> ApiError {
    match e {
        VoteBuildError::NotInSnapshot => err(StatusCode::CONFLICT, "the poll's snapshot root is not this chain's; do not vote in it"),
        VoteBuildError::TooLight { .. } | VoteBuildError::NoteCount(_) | VoteBuildError::UnknownChoice => err(StatusCode::CONFLICT, e.to_string()),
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
    if req.exclude.len() > MAX_EXCLUDED {
        return Err(err(StatusCode::BAD_REQUEST, "too many excluded positions"));
    }
    let poll = parse_poll(&state, &req.poll_hex)?;
    let w = tracked_wallet(&state, &headers).await?;
    let sel = select(&state, &w, &poll, &[]).await?;
    let free: Vec<_> = sel.all.iter().filter(|n| !req.exclude.contains(&n.0)).collect();
    let groups = free
        .chunks(MAX_BALLOT_NOTES)
        .take(MAX_GROUPS_LISTED)
        .map(|g| VoteGroup { positions: g.iter().map(|n| n.0).collect(), weight_sompi: g.iter().map(|n| n.1).sum::<u64>().to_string() })
        .collect();
    Ok(Json(WeightResp {
        poll_id: hex(&poll.id()),
        weight_sompi: sel.all_weight.to_string(),
        notes: sel.all.len(),
        ballots: free.len().div_ceil(MAX_BALLOT_NOTES),
        groups,
        spent_since_snapshot: sel.spent_since_snapshot,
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
    let w = tracked_wallet(&state, &headers).await?;
    // The token names a wallet; the key proves the caller holds that wallet's viewing key.
    if w.lock().await.db.fvk().to_bytes() != fvk_bytes {
        return Err(err(StatusCode::FORBIDDEN, "fvk_hex is not the key of the wallet this token addresses"));
    }
    check_snapshot(&state, &poll).await?;
    let _preparing = preparing_guard(&state, &fvk_bytes)?;
    let sel = select(&state, &w, &poll, &req.positions).await?;
    check_selection(&sel, &poll)?;
    let (weight, notes) = (sel.weight, sel.inputs.len());

    let _slot = proving_slot(&state).await?;
    let t = std::time::Instant::now();
    let (poll_for_proof, choice, inputs) = (poll.clone(), req.choice, sel.inputs);
    let prepared = tokio::task::spawn_blocking(move || {
        let _proving = ProvingGuard::new();
        prepare_ballot(&fvk, inputs, &poll_for_proof, choice)
    })
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, format!("proof task failed: {e}")))?
    .map_err(build_error)?;
    log::info!("vote prepare: ballot of {notes} note(s) proved in {:.1?}", t.elapsed());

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
        map.insert(session.clone(), BallotSession { prepared, poll: poll.clone(), choice, created: now, wallet });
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
        check_ballot_signatures(&s.poll, s.choice, &s.prepared.effects, &sigs)
            .map_err(|_| err(StatusCode::BAD_REQUEST, "a signature does not verify for this ballot; nothing was used up, sign again"))?;
        map.remove(&req.session).expect("present: looked up under the same lock")
    };
    let BallotSession { prepared, poll, choice, .. } = session;
    // Finalizing and the check below verify a Halo 2 proof: off the async runtime.
    let body = tokio::task::spawn_blocking(move || {
        let body = finalize_ballot(prepared, choice, sigs).map_err(|e| format!("{e}"))?;
        // Never hand out a ballot the tally would reject for its own content.
        let checked = check_ballot(&poll, &body).map_err(|e| format!("{e}"))?;
        Ok::<_, String>((body, checked.weight, poll.id()))
    })
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, format!("ballot task failed: {e}")))?
    .map_err(|e| err(StatusCode::BAD_REQUEST, format!("the ballot could not be completed with these signatures: {e}")))?;
    Ok(Json(FinishResp { poll_id: hex(&body.2), choice, weight_sompi: body.1.to_string(), ballot_hex: hex(&body.0) }))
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
    let w = state.get_wallet(&token).await.ok_or_else(|| err(StatusCode::NOT_FOUND, "no wallet loaded"))?;
    let (seed, fvk_bytes) = {
        let e = w.lock().await;
        (e.key.seed()?, e.db.fvk().to_bytes())
    };
    check_snapshot(&state, &poll).await?;
    let _preparing = preparing_guard(&state, &fvk_bytes)?;
    let sel = select(&state, &w, &poll, &req.positions).await?;
    check_selection(&sel, &poll)?;
    let (weight, notes) = (sel.weight, sel.inputs.len());

    let _slot = proving_slot(&state).await?;
    let (poll_for_proof, choice, inputs) = (poll.clone(), req.choice, sel.inputs);
    let body = tokio::task::spawn_blocking(move || {
        let _proving = ProvingGuard::new();
        build_ballot(seed, inputs, &poll_for_proof, choice)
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
        ballot_hex: hex(&body),
    }))
}
