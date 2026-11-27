//! `zkas-vote serve`: a small HTTP service for the polls an operator lists.
//!
//! - It keeps a running **tally** of every listed poll, recomputable by anyone with
//!   `zkas-vote tally`: this service is a convenience, not an authority.
//! - Optionally it is a **relay**: it accepts a finished ballot and posts it to the ballot box
//!   from its own funded wallet, so a voter needs no second signature and no fee note of their
//!   own on the carrier. A ballot is complete and self-authenticating, so the relay cannot change
//!   a vote; it can only decline to post one, and then any other wallet can.
//!
//! Polls are listed by placing `<name>.poll` files (the poll definition as hex) in the polls
//! directory; a poll voted from a roll's pool also needs its roll as a `<name>.roll` file there.
//! Each is checked against the node before it is served, and a poll the node cannot
//! check is not listed unless the operator says so (`--list-unchecked`). A poll's spent set is
//! read from `<poll id>.spent` in the same directory when that file is the set the poll names,
//! else rebuilt and written there. Every carrier the count reads is archived in `carriers/`
//! there, so the count can start again after a restart on a node that has pruned the bodies.
//!
//! For a sealed poll the relay is also a **reveal escrow**: a voter hands in the reveal (choice
//! and salt) with the ballot, or alone for a ballot posted elsewhere; after the close the relay
//! publishes every reveal it holds, many per carrier. An escrow can leak a choice early (it knows
//! it); it cannot change one (a reveal only opens the ballot it was signed for). A voter may give
//! the same reveal to several escrows, and can always publish it alone.
//!
//!   GET  /health
//!   GET  /polls                 every listed poll with its running count
//!   GET  /polls/:id             one poll, with every ballot seen
//!   GET  /rolls                 the voter rolls listed, with their windows
//!   GET  /polls/:id/pool        a roll poll's pool records (binary), for voters to build witnesses
//!   POST /polls/:id/ballot      {"ballot_hex": "...", "reveal_hex"?: "..."} -> {"txid": "..."}   (relay)
//!   POST /polls/:id/reveal      {"reveal_hex": "..."} -> {"held": n}                            (escrow)
//!   GET  /polls/:id/text        a poll's full proposal text, when it is the text its hash names
//!   GET  /rolls/:id/pool        a delegation roll's pool records as of now (binary)
//!   POST /rolls/:id/transfer    {"transfer_hex": "..."} -> {"txid": "..."}                      (relay)
//!   GET  /snapshot              the snapshot offered to make polls at (`--offer-snapshots-every-daa`)
//!   GET  /rolls/:id/snapshot    the same for a poll voted from a roll's pool: the pool's facts

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
};
use kaspa_shielded_core::vote::{BoxMessage, Offered, Poll, Reveal, SEALED, Standing, ballot_id, check_ballot, check_sealed_ballot, parse_ballot, seal};
use kaspa_shielded_core::vote_roll::{Roll, records_to_bytes};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{Mutex, RwLock, Semaphore};

use crate::{Node, PayingWallet, SpentSet, TallyRun, hex, unhex};

/// Blue-score units below the sink the running tally stays, so a shallow reorganization never
/// has to be undone.
const SETTLE: u64 = 30;
/// How long a relayed ballot's notes stay reserved while its carrier is not yet counted.
const RELAY_RESERVE: Duration = Duration::from_secs(1800);
/// Ballot proofs the relay checks at once. A flood of submissions waits for these instead of
/// taking every core of the box.
const VERIFY_SLOTS: usize = 2;
/// How long a relay request waits for a verification slot before it is told to retry.
const VERIFY_WAIT: Duration = Duration::from_secs(10);
/// The relay posts only while the count is current: no older than this (or four passes, if that
/// is longer). A count that is behind (just started, recounting, node failing) does not know
/// which notes have voted, and the relay would pay for ballots the tally then rejects.
const COUNT_FRESH: Duration = Duration::from_secs(120);
/// A poll voted from a roll's pool, taken from the chain and not listed yet: the relay posts
/// ballots of at least the listing weight divided by this, so at most this many stand before the
/// poll is listed.
const SECONDING_BALLOTS: u64 = 8;

/// Most reveals the escrow holds per poll.
const MAX_REVEALS: usize = 100_000;

pub struct ServeConfig {
    pub listen: std::net::SocketAddr,
    pub polls_dir: PathBuf,
    /// Seconds between passes over the chain.
    pub tick: Duration,
    /// Seed of the wallet that pays for relayed ballots; `None` = no relay.
    pub relay_seed: Option<[u8; 32]>,
    /// Smallest ballot weight the relay pays for, in sompi.
    pub relay_min_weight: u64,
    /// Most ballots the relay pays for per poll.
    pub relay_max_per_poll: u64,
    /// List a poll whose snapshot this node cannot check (it no longer keeps that block's tree).
    /// Off by default: a poll with a false snapshot root would count forged ballots here.
    pub list_unchecked: bool,
    /// List only polls (and their rolls) announced by an intent in this many days of blocks
    /// before the snapshot (`Node::preannounced`).
    pub require_intent_days: Option<u64>,
    /// Also list the polls and rolls announced on chain (`announce`, `roll-announce`) at or
    /// after this DAA score: nobody has to ask the operator. Each goes through the same checks
    /// as a file in the directory (it is written there as `chain-<id>.poll`).
    pub announced_since: Option<u64>,
    /// A poll taken from the chain shows in the list, and gets the relay, once ballots of at
    /// least this weight, in sompi, stand in it: holders second it by voting, which they can do
    /// with its id alone (`GET /polls/<id>` answers for it meanwhile; a wallet posts its own
    /// ballot). 0 lists it at once.
    pub announced_min_weight: u64,
    /// Most polls and rolls taken from the chain.
    pub announced_max: usize,
    /// An announcement is taken only if its carrier paid at least this fee, in sompi. Taking a
    /// poll costs this service a count and, for a snapshot it has not seen, a replay of the spent
    /// set; without a price anyone could fill `announced_max` and stall the service for the cost
    /// of minimum-fee transactions.
    pub announced_min_fee: u64,
    /// Offer a snapshot to make polls at (`GET /snapshot`): the facts of the latest checkpoint
    /// block that is past the depth below, with its spent set prepared, taken anew once the chain
    /// is this many DAA further. A wallet makes a poll from them without a node of its own; the
    /// spent set is then already here when that poll is announced. `None`: not offered.
    pub offer_snapshots: Option<u64>,
    /// How deep the offered snapshot block is. `None`: the network's finality depth, below which
    /// a reorganization could remove the block and void every poll made at it.
    pub snapshot_depth: Option<u64>,
}

/// The snapshot this service offers to make polls at.
#[derive(Clone, Copy)]
struct OfferedSnapshot {
    block: [u8; 32],
    daa: u64,
    leaves: u64,
    root: [u8; 32],
    nullifiers: u64,
    spent_hash: [u8; 32],
}

/// A ballot this relay posted, so the same ballot handed in again gets the same answer.
#[derive(Clone, Copy)]
struct Posted {
    txid: [u8; 32],
    weight: u64,
    choice: u8,
    /// When it was posted, or last seen waiting in the mempool.
    at: std::time::Instant,
}

struct Listed {
    poll: Poll,
    /// `None` until the snapshot's spent set is rebuilt (minutes on mainnet, then cached).
    spent: Option<Arc<SpentSet>>,
    /// The last good count: what clients see, and what the relay checks duplicates against.
    run: TallyRun,
    /// A count started again from the opening after an error (a reorganization, a node that
    /// failed mid-pass). It replaces `run` once it has caught up with it; until then `run` stays
    /// on show, so a recount never shows the totals dropping to zero.
    recount: Option<TallyRun>,
    is_final: bool,
    /// Last problem seen for this poll, shown to clients.
    problem: Option<String>,
    /// Nullifiers of ballots this relay posted that the tally has not counted yet, and when. A
    /// reservation lapses after [`RELAY_RESERVE`]: if the carrier was never mined, the voter can
    /// hand the ballot in again.
    relayed: HashMap<[u8; 32], std::time::Instant>,
    relayed_count: u64,
    /// The ballots this relay posted in the last [`RELAY_RESERVE`], by ballot id. The count
    /// answers for a ballot once its carrier is mined; this answers until then. An entry lapses
    /// like the reservation does, so a carrier that was never mined does not answer for its
    /// ballot for ever.
    posted: HashMap<[u8; 32], Posted>,
    /// When the shown count last caught up with the chain with nothing wrong.
    current_at: Option<std::time::Instant>,
    /// Sealed polls: the reveals this escrow holds, by ballot id, and when it last published each
    /// (after the close). What needs publishing is read from the count: a ballot not opened on
    /// chain yet, never published or published longer ago than a carrier takes to be mined. So a
    /// restart publishes nothing twice and a carrier that was dropped is replaced.
    reveals: BTreeMap<[u8; 32], Reveal>,
    published: HashMap<[u8; 32], std::time::Instant>,
    /// Roll polls: the pool's records, served to voters.
    pool_records: Option<Arc<Vec<u8>>>,
    /// The value held in shielded notes at the snapshot (a roll poll: at the roll's snapshot):
    /// what turnout is measured against. `None` when the node no longer answers for that block.
    supply: Option<u64>,
    /// The proposal text, when a file beside the definition holds the text the poll's hash names.
    text: Option<Arc<Vec<u8>>>,
    /// Taken from the chain, not placed by the operator: listed once it is seconded.
    from_chain: bool,
    /// Its spent set is being prepared in the background.
    preparing: bool,
}

/// Largest proposal text served.
const MAX_TEXT: u64 = 256 * 1024;

/// The proposal text of a listed poll: `<name>.txt` beside `<name>.poll`, served only if it is
/// the text whose hash the poll carries (a voter's device checks that again).
fn load_text(path: &std::path::Path, poll: &Poll) -> Option<Arc<Vec<u8>>> {
    // The operator's file, else the text this service took from the chain ([`attach_texts`]).
    let named = path.with_extension("txt");
    let file = if named.exists() { named } else { path.with_file_name(format!("{}.text", hex(&poll.id()))) };
    let meta = std::fs::metadata(&file).ok()?;
    if meta.len() > MAX_TEXT {
        log::warn!("{}: not served: larger than {MAX_TEXT} bytes", file.display());
        return None;
    }
    let bytes = std::fs::read(&file).ok()?;
    if kaspa_shielded_core::vote::text_hash(&bytes) != poll.text_hash {
        log::warn!("{}: not served: it is not the text this poll's hash names", file.display());
        return None;
    }
    Some(Arc::new(bytes))
}

impl Listed {
    fn new(poll: Poll) -> Self {
        Listed {
            run: TallyRun::new(poll.clone()),
            poll,
            spent: None,
            recount: None,
            is_final: false,
            problem: None,
            relayed: HashMap::new(),
            relayed_count: 0,
            posted: HashMap::new(),
            current_at: None,
            reveals: BTreeMap::new(),
            published: HashMap::new(),
            supply: None,
            text: None,
            from_chain: false,
            preparing: false,
            pool_records: None,
        }
    }

    /// Whether one of these coins is held by a ballot that stands now, in a poll where the first
    /// ballot of a coin wins: another ballot with it cannot count, so the relay does not pay for
    /// it. Never in a poll that takes a later ballot over an earlier one.
    fn taken(&self, nullifiers: &[[u8; 32]]) -> bool {
        if self.poll.setup.revote {
            return false;
        }
        let mut taken = self.run.tally.taken();
        if let Some(r) = &self.recount {
            taken.extend(r.tally.taken());
        }
        nullifiers.iter().any(|n| taken.contains(n))
    }

    /// Whether a sealed ballot's reveal is on chain, as far as the count has read.
    fn is_open(&self, ballot: &[u8; 32]) -> bool {
        self.run.tally.is_open(ballot)
    }

    /// Whether the poll is in the public list: always for one the operator placed; one taken from
    /// the chain once ballots of at least `min_weight` stand in it.
    fn shown(&self, min_weight: u64) -> bool {
        if !self.from_chain || min_weight == 0 {
            return true;
        }
        let (count, _) = self.run.tally.standings();
        count.totals.iter().sum::<u64>().saturating_add(count.sealed_weight) >= min_weight
    }

    /// The commitment of a sealed ballot the count holds.
    fn commitment_of(&self, ballot: &[u8; 32]) -> Option<[u8; 32]> {
        self.run.tally.commitment_of(ballot).or_else(|| self.recount.as_ref().and_then(|r| r.tally.commitment_of(ballot)))
    }

    /// Whether a note is held by a ballot this relay posted that is not counted yet.
    fn reserved(&self, nullifier: &[u8; 32]) -> bool {
        self.relayed.get(nullifier).is_some_and(|at| at.elapsed() < RELAY_RESERVE)
    }

    /// The carrier that already brought this exact ballot: the one the count saw (posted by
    /// anyone), else the one this relay posted in the last [`RELAY_RESERVE`].
    fn already_posted(&self, id: &[u8; 32]) -> Option<[u8; 32]> {
        self.run
            .counted_ids
            .get(id)
            .copied()
            .or_else(|| self.recount.as_ref().and_then(|r| r.counted_ids.get(id).copied()))
            .or_else(|| self.posted.get(id).filter(|p| p.at.elapsed() < RELAY_RESERVE).map(|p| p.txid))
    }

    /// Whether the shown count is current enough to relay against.
    fn current(&self, tick: Duration) -> bool {
        self.current_at.is_some_and(|at| at.elapsed() < COUNT_FRESH.max(tick * 4))
    }
}

struct App {
    node: Node,
    cfg: ServeConfig,
    polls: RwLock<BTreeMap<String, Listed>>,
    /// Rolls the operator placed in the directory, by id: what a roll poll is checked with.
    rolls: RwLock<HashMap<[u8; 32], Roll>>,
    relay: Option<Mutex<PayingWallet>>,
    tip_daa: std::sync::atomic::AtomicU64,
    verify_gate: Semaphore,
    /// How far the chain has been read for announced polls and rolls.
    announced_to: std::sync::atomic::AtomicU64,
    /// Files taken from the chain and then refused for good (wrong facts, no intent): not taken
    /// again, and not counted against `announced_max`.
    rejected: std::sync::Mutex<std::collections::HashSet<String>>,
    /// Proposal texts seen on chain that no listed poll has claimed yet (bounded).
    texts: std::sync::Mutex<Vec<([u8; 8], Vec<u8>)>>,
    /// One spent set is prepared at a time, off the counting pass.
    spent_gate: Arc<Semaphore>,
    /// What [`warn_file`] said lately.
    said: std::sync::Mutex<HashMap<String, std::time::Instant>>,
    /// The pool of each roll that allows delegation, as last built (the lock also lets one be
    /// built at a time), and what the relay has posted for each such roll.
    roll_pools: Mutex<RollPools>,
    roll_relays: Mutex<HashMap<[u8; 32], RollRelay>>,
    /// The pool facts last offered for each roll (`GET /rolls/:id/snapshot`), and when.
    roll_offers: Mutex<HashMap<[u8; 32], (std::time::Instant, kaspa_shielded_core::vote_roll::PoolFacts)>>,
    /// The snapshot offered to poll makers, whether one is being prepared, and when preparing
    /// one last failed.
    offered: std::sync::RwLock<Option<OfferedSnapshot>>,
    offering: std::sync::atomic::AtomicBool,
    offer_failed: std::sync::Mutex<Option<std::time::Instant>>,
}

/// A roll's pool as last built: its records as served, and the pool itself (what a transfer
/// handed to the relay is tried against).
struct RollPool {
    at: std::time::Instant,
    records: Arc<Vec<u8>>,
    pool: Arc<kaspa_shielded_core::vote_roll::PoolBuilder>,
}
type RollPools = HashMap<[u8; 32], RollPool>;

/// What this relay has posted for a roll: how many transfers (kept across restarts, as for a
/// poll), and the pool notes of the recent ones, each with its transfer and carrier.
#[derive(Default)]
struct RollRelay {
    count: u64,
    recent: HashMap<[u8; 32], RecentTransfer>,
}

#[derive(Clone)]
struct RecentTransfer {
    at: std::time::Instant,
    txid: [u8; 32],
    body: Arc<Vec<u8>>,
}

/// Most unclaimed proposal texts kept.
const MAX_PENDING_TEXTS: usize = 64;

type ApiError = (StatusCode, Json<Value>);

fn api_err(code: StatusCode, msg: impl Into<String>) -> ApiError {
    (code, Json(json!({ "error": msg.into() })))
}

/// A refusal a wallet acts on without reading the sentence: `code` is one of `no_relay` (post
/// the ballot yourself), `not_open`, `already_voted` (a note of the ballot is in ANOTHER counted
/// or relayed ballot), `spent_at_snapshot` and `not_posted` (the relay could not serve the
/// request and sent nothing: hand the same ballot in again later). The same ballot handed in
/// twice is not a refusal: the answer names the carrier that already brought it. A failure
/// without a code may have come after the carrier went out.
fn refusal(status: StatusCode, code: &str, msg: impl Into<String>) -> ApiError {
    (status, Json(json!({ "error": msg.into(), "code": code })))
}

fn poll_json(poll: &Poll) -> Value {
    json!({
        "id": hex(&poll.id()),
        "title": poll.title,
        "choices": poll.choices,
        "text_hash": hex(&poll.text_hash),
        "snapshot_block": hex(&poll.snapshot_block),
        "snapshot_daa": poll.snapshot_daa,
        "snapshot_leaves": poll.snapshot_leaves,
        "snapshot_root": hex(&poll.snapshot_root),
        "snapshot_nullifiers": poll.snapshot_nullifiers,
        "snapshot_spent_hash": hex(&poll.snapshot_spent_hash),
        "open_daa": poll.open_daa,
        "close_daa": poll.close_daa,
        "never_closes": poll.never_closes(),
        "min_weight_sompi": poll.min_weight.to_string(),
        "setup": {
            "revote": poll.setup.revote,
            "hold": match poll.setup.hold {
                kaspa_shielded_core::vote::Hold::None => json!("none"),
                kaspa_shielded_core::vote::Hold::UntilClose => json!("until_close"),
                kaspa_shielded_core::vote::Hold::UntilDaa(d) => json!({ "until_daa": d }),
                kaspa_shielded_core::vote::Hold::WhileUnspent => json!("while_unspent"),
            },
            "any_anchor": poll.setup.any_anchor,
            "sealed_reveal_until": poll.setup.reveal_until,
            "roll": poll.setup.roll.map(|r| hex(&r)),
            "quorum_sompi": (poll.setup.quorum > 0).then(|| poll.setup.quorum.to_string()),
        },
        "poll_hex": hex(&poll.to_bytes()),
    })
}

/// A failure before anything was sent.
fn not_posted(status: StatusCode, msg: impl Into<String>) -> ApiError {
    refusal(status, "not_posted", msg)
}

/// `relay`: this service has a relay wallet. `current`: the count is current ([`Listed::current`]).
fn listed_json(l: &Listed, tip_daa: u64, relay: bool, current: bool, with_ballots: bool) -> Value {
    // Past the end of the reveals a ballot still sealed will never open.
    let (count, standings) = if l.run.closed && l.poll.is_sealed() { l.run.tally.final_standings() } else { l.run.tally.standings() };
    let mut v = poll_json(&l.poll);
    let o = v.as_object_mut().expect("an object");
    o.insert("tip_daa".into(), json!(tip_daa));
    o.insert("ready".into(), json!(l.spent.is_some()));
    o.insert("has_text".into(), json!(l.text.is_some()));
    o.insert("open".into(), json!(l.poll.is_open_at(tip_daa)));
    o.insert("closed".into(), json!(l.run.closed));
    o.insert("final".into(), json!(l.is_final));
    o.insert("recounting".into(), json!(l.recount.is_some()));
    // A wallet waits for a current count before it concludes that a ballot was never mined.
    o.insert("current".into(), json!(current));
    o.insert("counted_to_daa".into(), json!(l.run.counted_to_daa));
    // Sompi totals as strings: a JavaScript number loses precision above 2^53.
    o.insert("totals_sompi".into(), json!(count.totals.iter().map(|t| t.to_string()).collect::<Vec<_>>()));
    o.insert("sealed_sompi".into(), json!(count.sealed_weight.to_string()));
    // Against the poll's own quorum, if it set one (over what is counted now; final once final).
    if let Some(met) = l.poll.setup.quorum_met(count.totals.iter().fold(0u64, |a, t| a.saturating_add(*t))) {
        o.insert("quorum_met".into(), json!(met));
    }
    o.insert("ballots_counted".into(), json!(count.counted));
    o.insert("ballots_sealed".into(), json!(count.sealed));
    o.insert("ballots_rejected".into(), json!(count.out));
    o.insert("unreadable_carriers".into(), json!(l.run.unreadable));
    if let Some(supply) = l.supply {
        o.insert("supply_sompi".into(), json!(supply.to_string()));
    }
    // Ballots this service's node could not judge (anchored at a block it keeps no tree for):
    // another node may count them, so a count that differs says so here.
    let unchecked = l.run.ballots.iter().filter(|b| b.outcome == Offered::Rejected(kaspa_shielded_core::vote::BallotError::AnchorUnchecked)).count();
    o.insert("ballots_unchecked".into(), json!(unchecked));
    o.insert("relay".into(), json!(relay && current && l.spent.is_some() && l.poll.is_open_at(tip_daa)));
    if l.poll.is_sealed() {
        o.insert("reveals_held".into(), json!(l.reveals.len()));
        o.insert("reveals_published".into(), json!(!l.reveals.is_empty() && l.reveals.keys().all(|b| l.is_open(b) || l.published.contains_key(b))));
    }
    if let Some(p) = &l.problem {
        o.insert("problem".into(), json!(p));
    }
    if with_ballots {
        let now: HashMap<[u8; 32], Standing> = standings.into_iter().collect();
        let ballots: Vec<Value> = l
            .run
            .ballots
            .iter()
            .map(|b| {
                let mut v = json!({ "txid": hex(&b.txid), "accepted_daa": b.accepted_daa, "reveal": b.reveal });
                let o = v.as_object_mut().expect("an object");
                match now.get(&b.ballot) {
                    Some(Standing::Counted { choice, weight }) if !b.reveal => {
                        o.insert("counted".into(), json!(true));
                        o.insert("choice".into(), json!(choice));
                        o.insert("weight_sompi".into(), json!(weight.to_string()));
                    }
                    Some(Standing::Sealed { weight }) if !b.reveal => {
                        o.insert("counted".into(), json!(false));
                        o.insert("sealed".into(), json!(true));
                        o.insert("weight_sompi".into(), json!(weight.to_string()));
                    }
                    Some(Standing::Out(e)) if !b.reveal => {
                        o.insert("counted".into(), json!(false));
                        o.insert("reason".into(), json!(e.to_string()));
                    }
                    _ => match b.outcome {
                        Offered::Rejected(e) => {
                            o.insert("counted".into(), json!(false));
                            o.insert("reason".into(), json!(e.to_string()));
                            // Not judged here (this node keeps no tree for its anchor block):
                            // another counter may count it, and that is not a different count.
                            if e == kaspa_shielded_core::vote::BallotError::AnchorUnchecked {
                                o.insert("unchecked".into(), json!(true));
                            }
                        }
                        Offered::Revealed { choice, .. } => {
                            o.insert("opened".into(), json!(1));
                            o.insert("choice".into(), json!(choice));
                        }
                        Offered::Opened { count } => {
                            o.insert("opened".into(), json!(count));
                        }
                        _ => {}
                    },
                }
                v
            })
            .collect();
        o.insert("ballots".into(), json!(ballots));
    }
    v
}

async fn health(State(app): State<Arc<App>>) -> Json<Value> {
    let relay = match &app.relay {
        Some(w) => {
            // Not waited for: the wallet is locked while a ballot is being posted.
            match w.try_lock() {
                Ok(w) => {
                    let (notes, value) = w.free_notes();
                    json!({ "free_notes": notes, "free_sompi": value.to_string() })
                }
                Err(_) => json!({ "posting": true }),
            }
        }
        None => Value::Null,
    };
    Json(json!({ "ok": true, "tip_daa": app.tip_daa.load(std::sync::atomic::Ordering::Relaxed), "polls": app.polls.read().await.len(), "relay": relay }))
}

async fn polls(State(app): State<Arc<App>>) -> Json<Value> {
    let tip = app.tip_daa.load(std::sync::atomic::Ordering::Relaxed);
    let map = app.polls.read().await;
    let min = app.cfg.announced_min_weight;
    Json(json!(map.values().filter(|l| l.shown(min)).map(|l| listed_json(l, tip, app.relay.is_some(), l.current(app.cfg.tick), false)).collect::<Vec<_>>()))
}

async fn poll(State(app): State<Arc<App>>, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let tip = app.tip_daa.load(std::sync::atomic::Ordering::Relaxed);
    let map = app.polls.read().await;
    let l = map.get(&id.to_ascii_lowercase()).ok_or_else(|| api_err(StatusCode::NOT_FOUND, "no such poll"))?;
    Ok(Json(listed_json(l, tip, app.relay.is_some(), l.current(app.cfg.tick), true)))
}

#[derive(Deserialize)]
struct RelayReq {
    ballot_hex: String,
    /// Sealed polls: the ballot's reveal ([`Reveal::to_bytes`] as hex). The relay checks that it
    /// opens the ballot, holds it, and publishes it after the close.
    #[serde(default)]
    reveal_hex: Option<String>,
}

#[derive(Deserialize)]
struct RevealReq {
    reveal_hex: String,
}

/// Hold a reveal for publication after the close (a ballot posted elsewhere). Its format is
/// checked here; whether it opens a ballot is the count's business, and a reveal that opens
/// nothing changes nothing.
async fn escrow_reveal(State(app): State<Arc<App>>, Path(id): Path<String>, Json(req): Json<RevealReq>) -> Result<Json<Value>, ApiError> {
    let id = id.to_ascii_lowercase();
    if app.relay.is_none() {
        return Err(refusal(StatusCode::NOT_FOUND, "no_relay", "this service holds no reveals; publish yours with any wallet"));
    }
    let reveal = unhex(&req.reveal_hex).and_then(|b| Reveal::from_bytes(&b)).ok_or_else(|| api_err(StatusCode::BAD_REQUEST, "reveal_hex is not a reveal"))?;
    let mut map = app.polls.write().await;
    let l = map.get_mut(&id).ok_or_else(|| api_err(StatusCode::NOT_FOUND, "no such poll"))?;
    let Some(until) = l.poll.setup.reveal_until else { return Err(api_err(StatusCode::BAD_REQUEST, "this poll's ballots are open")) };
    if app.tip_daa.load(std::sync::atomic::Ordering::Relaxed) > until {
        return Err(refusal(StatusCode::CONFLICT, "not_open", "the reveals of this poll are over"));
    }
    // Only a reveal that opens a ballot the count holds is kept: anything else would let anyone
    // fill the escrow and make the relay pay to publish junk.
    match l.commitment_of(&reveal.ballot) {
        None => return Err(refusal(StatusCode::CONFLICT, "unknown_ballot", "the count has not seen this ballot yet; hand the reveal in once the ballot is mined")),
        Some(c) if (reveal.choice as usize) < l.poll.choices.len() && c == seal(&l.poll.id(), reveal.choice, &reveal.salt) => {}
        Some(_) => return Err(api_err(StatusCode::BAD_REQUEST, "the reveal does not open this ballot")),
    }
    if l.reveals.len() >= MAX_REVEALS && !l.reveals.contains_key(&reveal.ballot) {
        return Err(refusal(StatusCode::FORBIDDEN, "no_relay", "this escrow holds as many reveals as it will; publish yours with any wallet"));
    }
    l.reveals.insert(reveal.ballot, reveal);
    save_reveals(&app.cfg.polls_dir, &id, &l.reveals);
    Ok(Json(json!({ "held": l.reveals.len() })))
}

/// How many ballots this relay has paid for in a poll, kept across restarts (`<id>.relayed`):
/// the per-poll budget is what bounds the relay wallet's spend, and a restart must not refill it.
fn save_relayed(dir: &std::path::Path, id: &str, count: u64) {
    if let Err(e) = std::fs::write(dir.join(format!("{id}.relayed")), count.to_string()) {
        log::warn!("cannot keep the relay count of poll {id}: {e}");
    }
}

fn load_relayed(dir: &std::path::Path, id: &str) -> u64 {
    std::fs::read_to_string(dir.join(format!("{id}.relayed"))).ok().and_then(|t| t.trim().parse().ok()).unwrap_or(0)
}

fn save_reveals(dir: &std::path::Path, id: &str, reveals: &BTreeMap<[u8; 32], Reveal>) {
    let path = dir.join(format!("{id}.reveals"));
    let tmp = path.with_extension("reveals.tmp");
    let bytes: Vec<u8> = reveals.values().flat_map(|r| r.to_bytes()).collect();
    if let Err(e) = std::fs::write(&tmp, bytes).and_then(|()| std::fs::rename(&tmp, &path)) {
        log::warn!("cannot keep the reveals of poll {id}: {e}");
    }
}

fn load_reveals(dir: &std::path::Path, id: &str) -> BTreeMap<[u8; 32], Reveal> {
    std::fs::read(dir.join(format!("{id}.reveals")))
        .ok()
        .map(|b| b.chunks_exact(Reveal::LEN).filter_map(Reveal::from_bytes).map(|r| (r.ballot, r)).collect())
        .unwrap_or_default()
}

/// The voter rolls this service lists (`<name>.roll` files), each with its windows and where the
/// chain is: a wallet registers while `registering`, and must keep the coins it registered still
/// until `lock_until`.
async fn rolls(State(app): State<Arc<App>>) -> Json<Value> {
    let tip = app.tip_daa.load(std::sync::atomic::Ordering::Relaxed);
    let rolls = app.rolls.read().await;
    Json(json!(
        rolls
            .values()
            .map(|r| json!({
                "id": hex(&r.id()),
                "title": r.title,
                "roll_hex": hex(&r.to_bytes()),
                "snapshot_daa": r.snapshot_daa,
                "register_open": r.register_open,
                "register_close": r.register_close,
                "lock_until": r.lock_until,
                "freeze_daa": r.freeze_daa(),
                "standing": r.standing,
                "delegation": r.delegation,
                "tip_daa": tip,
                "registering": (r.register_open..=r.register_close).contains(&tip),
                "frozen": tip > r.freeze_daa(),
            }))
            .collect::<Vec<_>>()
    ))
}

/// How long a built roll pool is served before it is built again.
const ROLL_POOL_TTL: Duration = Duration::from_secs(60);

/// The pool records of a roll that allows delegation, as of now: what a holder's device needs to
/// delegate (it finds its own pool notes in them with its vote key and witnesses them; the service
/// never learns which). Only once the pool has formed. A device cannot check these against the
/// chain; a transfer built on a wrong pool is anchored at a root no counter knows and is not
/// taken, which costs its sender the carrier's fee and nothing else.
async fn roll_pool(State(app): State<Arc<App>>, Path(id): Path<String>) -> Result<Vec<u8>, ApiError> {
    let roll = delegation_roll(&app, &id).await?;
    Ok(current_roll_pool(&app, &roll).await?.0.to_vec())
}

/// The roll with this id, if it is listed and allows delegation.
async fn delegation_roll(app: &App, id: &str) -> Result<Roll, ApiError> {
    let id = unhex(id).and_then(|b| <[u8; 32]>::try_from(b).ok()).ok_or_else(|| api_err(StatusCode::NOT_FOUND, "no such roll"))?;
    let roll = app.rolls.read().await.get(&id).cloned().ok_or_else(|| api_err(StatusCode::NOT_FOUND, "no such roll"))?;
    if !roll.delegation {
        return Err(api_err(StatusCode::NOT_FOUND, "this roll does not allow delegation"));
    }
    Ok(roll)
}

/// A delegation roll's pool as of now, built at most once per [`ROLL_POOL_TTL`].
async fn current_roll_pool(app: &App, roll: &Roll) -> Result<(Arc<Vec<u8>>, Arc<kaspa_shielded_core::vote_roll::PoolBuilder>), ApiError> {
    let id = roll.id();
    if app.tip_daa.load(std::sync::atomic::Ordering::Relaxed) <= roll.freeze_daa() {
        return Err(api_err(StatusCode::CONFLICT, "the roll's pool has not formed yet"));
    }
    // One build at a time, and one answer for everyone who asked meanwhile.
    let mut pools = app.roll_pools.lock().await;
    if let Some(p) = pools.get(&id)
        && p.at.elapsed() < ROLL_POOL_TTL
    {
        return Ok((p.records.clone(), p.pool.clone()));
    }
    let failed = |e: String| api_err(StatusCode::SERVICE_UNAVAILABLE, format!("the pool cannot be built right now: {e}"));
    let path = app.cfg.polls_dir.join(format!("{}.spent", hex(&id)));
    let spent = cached_spent(path, roll.snapshot_nullifiers, roll.snapshot_spent_hash, app.node.spent_at_roll_snapshot(roll, |_, _| {})).await.map_err(failed)?;
    let run = app.node.build_pool(roll, &spent, None).await.map_err(failed)?;
    if !run.pool.is_frozen() {
        return Err(api_err(StatusCode::CONFLICT, "the roll's pool has not formed yet"));
    }
    let records = Arc::new(records_to_bytes(&run.pool.records_at(u64::MAX)));
    let pool = Arc::new(run.pool);
    pools.insert(id, RollPool { at: std::time::Instant::now(), records: records.clone(), pool: pool.clone() });
    Ok((records, pool))
}

#[derive(Deserialize)]
struct TransferReq {
    transfer_hex: String,
}

/// Post a transfer inside a delegation roll's pool from the relay wallet. A holder's own payment
/// beside the transfer would show whoever knows that holder's coins (a wallet service) which
/// pool notes were theirs, and with that their earlier votes on the roll; posted from here it
/// shows nothing. The transfer is tried against the pool first (proof, signatures, anchor, notes
/// unspent), so the relay pays only for one the pool takes; a roll has the relay budget of a poll.
async fn relay_transfer(State(app): State<Arc<App>>, Path(id): Path<String>, Json(req): Json<TransferReq>) -> Result<Json<Value>, ApiError> {
    use kaspa_shielded_core::vote_roll::{PoolOffered, RollError};
    let no_relay = || refusal(StatusCode::NOT_FOUND, "no_relay", "this service does not post transfers; post yours with any wallet");
    let wallet = app.relay.as_ref().ok_or_else(no_relay)?;
    let roll = delegation_roll(&app, &id).await?;
    let rid = roll.id();
    let body = unhex(&req.transfer_hex).filter(|b| !b.is_empty() && b.len() <= 64 * 1024).ok_or_else(|| api_err(StatusCode::BAD_REQUEST, "transfer_hex is not a transfer"))?;
    let bundle = kaspa_shielded_core::bundle::ShieldedBundle::from_bytes_at(&body, true).map_err(|_| api_err(StatusCode::BAD_REQUEST, "transfer_hex is not a transfer"))?;
    let nullifiers: Vec<[u8; 32]> = bundle.actions.iter().map(|a| a.nullifier).collect();
    let msg = roll.transfer_message(&bundle);
    let (_, pool) = current_roll_pool(&app, &roll).await?;
    let outcome = {
        let _slot = tokio::time::timeout(VERIFY_WAIT, app.verify_gate.acquire())
            .await
            .map_err(|_| not_posted(StatusCode::SERVICE_UNAVAILABLE, "the relay is busy checking other ballots; retry in a moment"))?
            .map_err(|_| not_posted(StatusCode::INTERNAL_SERVER_ERROR, "the verification gate is closed"))?;
        let msg = msg.clone();
        tokio::task::spawn_blocking(move || {
            let mut trial = (*pool).clone();
            trial.offer(&msg, u64::MAX, |_| false)
        })
        .await
        .map_err(|e| not_posted(StatusCode::INTERNAL_SERVER_ERROR, format!("check task failed: {e}")))?
    };
    // One relay at a time: the wallet lock also orders the checks below against each other.
    let mut wallet = wallet.lock().await;
    let rid_hex = hex(&rid);
    {
        let mut relays = app.roll_relays.lock().await;
        let r = relays.entry(rid).or_insert_with(|| RollRelay { count: load_relayed(&app.cfg.polls_dir, &rid_hex), recent: HashMap::new() });
        r.recent.retain(|_, t| t.at.elapsed() < RELAY_RESERVE);
        // The same transfer handed in again: answered with the carrier that already moves its
        // notes. Another transfer of a note this relay posted moments ago (not in the pool it
        // was tried against yet) is refused: the pool takes the first.
        if let Some(t) = nullifiers.iter().find_map(|n| r.recent.get(n)) {
            if *t.body == body {
                return Ok(Json(json!({ "txid": hex(&t.txid), "already_posted": true })));
            }
            return Err(refusal(StatusCode::CONFLICT, "already_moved", "a pool note of this transfer has already moved"));
        }
        match outcome {
            PoolOffered::Transferred => {}
            PoolOffered::Rejected(RollError::AlreadyRegistered) => return Err(refusal(StatusCode::CONFLICT, "already_moved", "a pool note of this transfer has already moved")),
            PoolOffered::Rejected(e) => return Err(api_err(StatusCode::BAD_REQUEST, format!("the pool does not take this transfer: {e}"))),
            PoolOffered::Ignored | PoolOffered::Registered => return Err(api_err(StatusCode::BAD_REQUEST, "transfer_hex is not a transfer of this roll")),
        }
        if r.count >= app.cfg.relay_max_per_poll {
            return Err(refusal(StatusCode::FORBIDDEN, "no_relay", "this relay's budget for the roll is used up; post yours with any wallet"));
        }
        r.count += 1;
    }
    let body = Arc::new(body);
    let posted = async {
        app.node.advance_wallet(&mut wallet).await?;
        app.node.post_one(&mut wallet, &msg).await
    }
    .await;
    let mut relays = app.roll_relays.lock().await;
    let r = relays.entry(rid).or_default();
    match posted {
        Ok(txid) => {
            log::info!("relayed a transfer on roll {} in {}", &rid_hex[..16], hex(&txid));
            let at = std::time::Instant::now();
            r.recent.extend(nullifiers.iter().map(|n| (*n, RecentTransfer { at, txid, body: body.clone() })));
            save_relayed(&app.cfg.polls_dir, &rid_hex, r.count);
            Ok(Json(json!({ "txid": hex(&txid), "already_posted": false })))
        }
        Err(e) => {
            r.count = r.count.saturating_sub(1);
            log::warn!("relay failed for a transfer on roll {}: {e}", &rid_hex[..16]);
            Err(api_err(StatusCode::BAD_GATEWAY, format!("the transfer was not posted: {e}")))
        }
    }
}

/// A roll poll's pool records, for a voter's device to build its witnesses from (it never asks
/// anyone which note is about to vote). Checked by the device: they must lead to the poll's root.
async fn pool_records(State(app): State<Arc<App>>, Path(id): Path<String>) -> Result<Vec<u8>, ApiError> {
    let map = app.polls.read().await;
    let l = map.get(&id.to_ascii_lowercase()).ok_or_else(|| api_err(StatusCode::NOT_FOUND, "no such poll"))?;
    l.pool_records.as_ref().map(|r| r.to_vec()).ok_or_else(|| api_err(StatusCode::NOT_FOUND, "not a roll poll, or its pool is not built yet"))
}

/// A poll's full proposal text (UTF-8), when the operator put it beside the definition and it is
/// the text the poll's hash names.
async fn poll_text(State(app): State<Arc<App>>, Path(id): Path<String>) -> Result<([(axum::http::HeaderName, &'static str); 1], Vec<u8>), ApiError> {
    let map = app.polls.read().await;
    let l = map.get(&id.to_ascii_lowercase()).ok_or_else(|| api_err(StatusCode::NOT_FOUND, "no such poll"))?;
    let text = l.text.as_ref().ok_or_else(|| api_err(StatusCode::NOT_FOUND, "this service holds no text for the poll"))?;
    Ok(([(axum::http::header::CONTENT_TYPE, "text/plain; charset=utf-8")], text.to_vec()))
}

/// The answer for a ballot that is on its way or already on chain.
fn posted_json(txid: &[u8; 32], weight: u64, choice: u8, already: bool) -> Json<Value> {
    Json(json!({ "txid": hex(txid), "weight_sompi": weight.to_string(), "choice": choice, "already_posted": already }))
}

/// Post a finished ballot from the relay wallet. Every check that makes the tally reject a
/// ballot is made first, cheapest first, so the relay only pays for ballots that will count, and
/// a ballot it already posted is answered with that carrier at no cost.
async fn relay_ballot(State(app): State<Arc<App>>, Path(id): Path<String>, Json(req): Json<RelayReq>) -> Result<Json<Value>, ApiError> {
    let id = id.to_ascii_lowercase();
    let body = unhex(&req.ballot_hex).ok_or_else(|| api_err(StatusCode::BAD_REQUEST, "ballot_hex is not hex"))?;
    let bid = ballot_id(&body);

    let (poll, spent, seconding_weight) = {
        let map = app.polls.read().await;
        let l = map.get(&id).ok_or_else(|| api_err(StatusCode::NOT_FOUND, "no such poll"))?;
        // The same ballot again (a wallet whose answer was lost tries again): the carrier that
        // already brought it, whoever posted it. Answered even after the poll has closed, and by
        // a service that relays nothing: a wallet that posted its own ballot and lost the answer
        // learns here whether it is on chain.
        if let Some(txid) = l.already_posted(&bid) {
            // A sealed ballot's choice is never in an answer: the ballot's bytes are public once
            // mined, so anyone could hand them in and read it here.
            let (choice, weight) = match l.posted.get(&bid) {
                Some(p) => (p.choice, p.weight),
                None => parse_ballot(&l.poll, &body).map(|(c, _)| (c.choice, c.weight)).unwrap_or((0, 0)),
            };
            return Ok(posted_json(&txid, weight, choice, true));
        }
        if app.relay.is_none() {
            return Err(refusal(StatusCode::NOT_FOUND, "no_relay", "this service does not relay ballots; post yours with any wallet"));
        }
        let spent = l.spent.clone().ok_or_else(|| not_posted(StatusCode::SERVICE_UNAVAILABLE, "this poll's snapshot is still being prepared; retry later"))?;
        if !l.current(app.cfg.tick) {
            return Err(not_posted(StatusCode::SERVICE_UNAVAILABLE, "the count of this poll is catching up with the chain; retry in a few minutes"));
        }
        // A poll taken from the chain gets the relay once it is seconded. Before that, one
        // announcement fee would buy as many relayed ballots as its author has coins of the
        // relay's minimum weight; the wallets that second a poll post their own ballots.
        // A poll voted from a roll's pool cannot be seconded that way (a private vote is never
        // posted by its voter's wallet), so there the relay takes, until the poll is listed,
        // only ballots of an eighth of the weight that lists it: at most eight of them stand
        // before it is listed.
        let shown = l.shown(app.cfg.announced_min_weight);
        if !shown && l.poll.setup.roll.is_none() {
            return Err(refusal(StatusCode::FORBIDDEN, "no_relay", "this poll is not listed here yet; post your ballot with your own wallet"));
        }
        (l.poll.clone(), spent, if shown { 0 } else { app.cfg.announced_min_weight.div_ceil(SECONDING_BALLOTS) })
    };
    let tip = app.node.tip_daa().await.map_err(|e| not_posted(StatusCode::BAD_GATEWAY, e))?;
    // The carrier must be ACCEPTED inside the window, some blocks from now.
    if !poll.is_open_at(tip) || !poll.is_open_at(tip.saturating_add(SETTLE)) {
        return Err(refusal(StatusCode::CONFLICT, "not_open", "the poll is not open"));
    }

    // Everything that needs no proof first. These read the ballot's public fields only and
    // decide nothing in its favour: only `check_ballot` below can accept it.
    let (unverified, bundle) = parse_ballot(&poll, &body).map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    let reveal = match (poll.is_sealed(), &req.reveal_hex) {
        (true, Some(h)) => {
            let r = unhex(h).and_then(|b| Reveal::from_bytes(&b)).ok_or_else(|| api_err(StatusCode::BAD_REQUEST, "reveal_hex is not a reveal"))?;
            if r.ballot != bid {
                return Err(api_err(StatusCode::BAD_REQUEST, "the reveal is for another ballot"));
            }
            Some(r)
        }
        (true, None) => {
            return Err(refusal(StatusCode::FORBIDDEN, "no_relay", "this relay posts a sealed ballot only with its reveal, which it publishes after the close"));
        }
        (false, Some(_)) => return Err(api_err(StatusCode::BAD_REQUEST, "this poll's ballots are open")),
        (false, None) => None,
    };
    if poll.setup.any_anchor {
        let block = bundle.anchor_block.ok_or_else(|| api_err(StatusCode::BAD_REQUEST, "the ballot names no anchor block"))?;
        match app.node.anchor_root(block).await.map_err(|e| not_posted(StatusCode::BAD_GATEWAY, e))? {
            Some((daa, root)) if root == bundle.anchor && daa >= poll.snapshot_daa => {}
            _ => return Err(api_err(StatusCode::BAD_REQUEST, "the ballot is not anchored at a checkpoint block of this chain after the snapshot")),
        }
    }
    if unverified.weight < app.cfg.relay_min_weight {
        return Err(refusal(
            StatusCode::FORBIDDEN,
            "no_relay",
            format!("this relay posts ballots of at least {} sompi; post yours with any wallet", app.cfg.relay_min_weight),
        ));
    }
    if unverified.weight < seconding_weight {
        return Err(refusal(
            StatusCode::FORBIDDEN,
            "no_relay",
            format!("this poll is not listed here yet; until it is, the relay posts only ballots of at least {seconding_weight} sompi"),
        ));
    }
    if unverified.nullifiers.iter().any(|n| spent.contains(n)) {
        return Err(refusal(StatusCode::CONFLICT, "spent_at_snapshot", "a note of this ballot was already spent at the snapshot"));
    }
    {
        let map = app.polls.read().await;
        let l = map.get(&id).ok_or_else(|| api_err(StatusCode::NOT_FOUND, "no such poll"))?;
        if l.taken(&unverified.nullifiers) || unverified.nullifiers.iter().any(|n| l.reserved(n)) {
            return Err(refusal(StatusCode::CONFLICT, "already_voted", "a note of this ballot has already voted in another ballot"));
        }
    }

    // The proof, with at most VERIFY_SLOTS checks at a time.
    let checked = {
        let _slot = tokio::time::timeout(VERIFY_WAIT, app.verify_gate.acquire())
            .await
            .map_err(|_| not_posted(StatusCode::SERVICE_UNAVAILABLE, "the relay is busy checking other ballots; retry in a moment"))?
            .map_err(|_| not_posted(StatusCode::INTERNAL_SERVER_ERROR, "the verification gate is closed"))?;
        let (poll, body) = (poll.clone(), body.clone());
        tokio::task::spawn_blocking(move || match reveal {
            Some(r) => check_sealed_ballot(&poll, &body, r.choice, &r.salt),
            None => check_ballot(&poll, &body),
        })
            .await
            .map_err(|e| not_posted(StatusCode::INTERNAL_SERVER_ERROR, format!("check task failed: {e}")))?
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?
    };

    // What an answer may say about the choice: nothing, for a sealed ballot (see above).
    let shown_choice = if poll.is_sealed() { SEALED } else { checked.choice };
    // One relay at a time: the wallet lock also orders the checks below against each other.
    let wallet = app.relay.as_ref().ok_or_else(|| refusal(StatusCode::NOT_FOUND, "no_relay", "this service does not relay ballots; post yours with any wallet"))?;
    let mut wallet = wallet.lock().await;
    // A ballot this relay posted longer ago than the reservation and the count has not seen: its
    // carrier is either still waiting in the mempool (answer with it) or was dropped (post again).
    let lapsed = app.polls.read().await.get(&id).and_then(|l| l.posted.get(&bid).filter(|p| p.at.elapsed() >= RELAY_RESERVE).copied());
    if let Some(p) = lapsed {
        let waiting = app.node.ballot_in_mempool(&poll, &body).await.map_err(|e| not_posted(StatusCode::BAD_GATEWAY, e))?;
        if waiting {
            if let Some(l) = app.polls.write().await.get_mut(&id) {
                let now = std::time::Instant::now();
                l.posted.insert(bid, Posted { at: now, ..p });
                for n in &checked.nullifiers {
                    l.relayed.insert(*n, now);
                }
            }
            return Ok(posted_json(&p.txid, p.weight, p.choice, true));
        }
        log::warn!("poll {}: the carrier {} was never mined; posting its ballot again", &id[..16], hex(&p.txid));
    }
    {
        let mut map = app.polls.write().await;
        let l = map.get_mut(&id).ok_or_else(|| api_err(StatusCode::NOT_FOUND, "no such poll"))?;
        // A request for the same ballot that got here first has posted it meanwhile.
        if let Some(txid) = l.already_posted(&bid) {
            return Ok(posted_json(&txid, checked.weight, shown_choice, true));
        }
        l.relayed.retain(|_, at| at.elapsed() < RELAY_RESERVE);
        l.posted.retain(|_, p| p.at.elapsed() < RELAY_RESERVE);
        if l.taken(&checked.nullifiers) || checked.nullifiers.iter().any(|n| l.reserved(n)) {
            return Err(refusal(StatusCode::CONFLICT, "already_voted", "a note of this ballot has already voted in another ballot"));
        }
        if l.relayed_count >= app.cfg.relay_max_per_poll {
            return Err(refusal(StatusCode::FORBIDDEN, "no_relay", "this relay's budget for the poll is used up; post yours with any wallet"));
        }
        // Reserve before posting, so a second request with the same notes is refused meanwhile.
        l.relayed.extend(checked.nullifiers.iter().map(|n| (*n, std::time::Instant::now())));
        l.relayed_count += 1;
    }
    let posted = async {
        app.node.advance_wallet(&mut wallet).await?;
        app.node.post_one(&mut wallet, &BoxMessage::ballot(&poll.id(), body)).await
    }
    .await;
    let mut map = app.polls.write().await;
    match posted {
        Ok(txid) => {
            log::info!("relayed a ballot of {} sompi for poll {} in {}", checked.weight, &id[..16], hex(&txid));
            if let Some(l) = map.get_mut(&id) {
                l.posted.insert(bid, Posted { txid, weight: checked.weight, choice: shown_choice, at: std::time::Instant::now() });
                save_relayed(&app.cfg.polls_dir, &id, l.relayed_count);
                if let Some(r) = reveal {
                    l.reveals.insert(bid, r);
                    save_reveals(&app.cfg.polls_dir, &id, &l.reveals);
                }
            }
            Ok(posted_json(&txid, checked.weight, shown_choice, false))
        }
        Err(e) => {
            // Not posted, or not known to be: a carrier whose submit timed out keeps its fee note
            // held in the wallet (post_one) but the ballot's reservation is released, so the voter
            // can hand it in again (here or elsewhere); a second carrier for it would be rejected
            // whole by the count, never counted twice.
            if let Some(l) = map.get_mut(&id) {
                for n in &checked.nullifiers {
                    l.relayed.remove(n);
                }
                l.relayed_count -= 1;
            }
            log::warn!("relay failed for poll {}: {e}", &id[..16]);
            Err(api_err(StatusCode::BAD_GATEWAY, format!("the ballot was not posted: {e}")))
        }
    }
}

/// Copy the polls and rolls announced on chain into the directory (`chain-<id>.poll`,
/// `chain-<id>.roll`), where [`load_polls`] checks and lists them like any other file. Reads on
/// from where the last pass stopped.
async fn sync_announced(app: &App) {
    let Some(since) = app.cfg.announced_since else { return };
    let tip = app.tip_daa.load(std::sync::atomic::Ordering::Relaxed);
    let from = app.announced_to.load(std::sync::atomic::Ordering::Relaxed).max(since);
    let dir = &app.cfg.polls_dir;
    let taken = || std::fs::read_dir(dir).map(|d| d.flatten().filter(|e| e.file_name().to_string_lossy().starts_with("chain-")).count()).unwrap_or(0);
    let write = |name: String, bytes: Vec<u8>| {
        let path = dir.join(&name);
        if path.exists() {
            return;
        }
        if taken() >= app.cfg.announced_max {
            log::warn!("{name}: not taken from the chain: {} announced definitions are held already (--announced-max)", app.cfg.announced_max);
            return;
        }
        match std::fs::write(&path, hex(&bytes)) {
            Ok(()) => log::info!("{name}: announced on chain, taken into the directory"),
            Err(e) => log::warn!("cannot write {}: {e}", path.display()),
        }
    };
    let (rolls, polls, texts) = match (app.node.announced_rolls_with_fee(from).await, app.node.announced_polls(from).await, app.node.announced_texts(from).await) {
        (Ok(r), Ok(p), Ok(t)) => (r, p, t),
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
            log::warn!("announced polls not read: {e}");
            return;
        }
    };
    let min_fee = app.cfg.announced_min_fee;
    let refused = |name: &str| app.rejected.lock().is_ok_and(|r| r.contains(name));
    for (roll, _, _, fee) in rolls {
        let name = format!("chain-{}.roll", hex(&roll.id()));
        if fee >= min_fee && !refused(&name) {
            write(name, roll.to_bytes());
        }
    }
    for a in polls {
        let name = format!("chain-{}.poll", hex(&a.poll.id()));
        if a.fee >= min_fee && !refused(&name) {
            write(name, a.poll.to_bytes());
        }
    }
    if let Ok(mut pending) = app.texts.lock() {
        for t in texts {
            if !pending.contains(&t) {
                if pending.len() >= MAX_PENDING_TEXTS {
                    pending.remove(0);
                }
                pending.push(t);
            }
        }
    }
    // Read again from a little below the tip next time: a block near it can still change.
    app.announced_to.store(tip.saturating_sub(SETTLE.saturating_mul(2)).max(since), std::sync::atomic::Ordering::Relaxed);
}

/// Give listed polls the proposal texts seen on chain: a text is kept only by the poll whose id
/// it names and whose hash it has, and is then written beside the definitions as `<id>.text`.
async fn attach_texts(app: &App) {
    let pending: Vec<([u8; 8], Vec<u8>)> = match app.texts.lock() {
        Ok(p) if !p.is_empty() => p.clone(),
        _ => return,
    };
    let mut claimed = Vec::new();
    {
        let mut map = app.polls.write().await;
        for l in map.values_mut().filter(|l| l.text.is_none() && l.poll.text_hash != [0; 32]) {
            let id = l.poll.id();
            if let Some((prefix, text)) = pending.iter().find(|(p, t)| *p == id[..8] && kaspa_shielded_core::vote::text_hash(t) == l.poll.text_hash) {
                let path = app.cfg.polls_dir.join(format!("{}.text", hex(&id)));
                if let Err(e) = std::fs::write(&path, text) {
                    log::warn!("cannot keep {}: {e}", path.display());
                }
                log::info!("poll {}: proposal text taken from the chain ({} bytes)", &hex(&id)[..16], text.len());
                l.text = Some(Arc::new(text.clone()));
                claimed.push((*prefix, text.clone()));
            }
        }
    }
    if let Ok(mut p) = app.texts.lock() {
        p.retain(|t| !claimed.contains(t));
    }
}

/// Say why a file in the directory is not listed: once, then again only every ten minutes. The
/// directory is read on every pass, and a file that stays wrong would otherwise fill the log.
fn warn_file(app: &App, path: &std::path::Path, why: String) {
    const AGAIN: Duration = Duration::from_secs(600);
    let key = format!("{}: {why}", path.display());
    let Ok(mut said) = app.said.lock() else { return };
    let now = std::time::Instant::now();
    said.retain(|_, at| now.duration_since(*at) < AGAIN);
    if let std::collections::hash_map::Entry::Vacant(first) = said.entry(key) {
        log::warn!("{}", first.key());
        first.insert(now);
    }
}

/// A file taken from the chain that can never be listed: removed, and not taken again.
fn reject_chain_file(app: &App, path: &std::path::Path) {
    let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else { return };
    if !name.starts_with("chain-") {
        return;
    }
    let _ = std::fs::remove_file(path);
    if let Ok(mut r) = app.rejected.lock() {
        r.insert(name);
    }
}

/// List any new `*.poll` file. A file that does not decode, is for another network or does not
/// match the chain is logged and skipped; so is one this node cannot check, unless the operator
/// lists unchecked polls.
async fn load_polls(app: &App) {
    // Rolls first: a roll poll is checked with its roll.
    if let Ok(dir) = std::fs::read_dir(&app.cfg.polls_dir) {
        for path in dir.flatten().map(|e| e.path()).filter(|p| p.extension().and_then(|e| e.to_str()) == Some("roll")) {
            match std::fs::read_to_string(&path).ok().and_then(|t| unhex(&t)).map(|b| Roll::from_bytes(&b)) {
                Some(Ok(roll)) => {
                    app.rolls.write().await.entry(roll.id()).or_insert(roll);
                }
                _ => warn_file(app, &path, "not a roll definition".into()),
            }
        }
    }
    let Ok(dir) = std::fs::read_dir(&app.cfg.polls_dir) else { return };
    for entry in dir.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("poll") {
            continue;
        }
        let Some(poll) = std::fs::read_to_string(&path).ok().and_then(|t| unhex(&t)).and_then(|b| Poll::from_bytes(&b).ok()) else {
            warn_file(app, &path, "not a poll definition".into());
            reject_chain_file(app, &path);
            continue;
        };
        let id = hex(&poll.id());
        if app.polls.read().await.contains_key(&id) {
            continue;
        }
        let from_chain = path.file_name().is_some_and(|n| n.to_string_lossy().starts_with("chain-"));
        if let Some(days) = app.cfg.require_intent_days {
            // A roll poll's snapshot is its roll's: the roll is the one announced in advance.
            let target = match poll.setup.roll {
                Some(r) => app.rolls.read().await.get(&r).map(|roll| (roll.intent_hash(), roll.snapshot_daa)),
                None => Some((poll.intent_hash(), poll.snapshot_daa)),
            };
            let window = days.saturating_mul(86_400).saturating_mul(app.node.params().bps());
            let announced = match target {
                Some((hash, daa)) => app.node.preannounced(hash, daa, daa.saturating_sub(window)).await,
                None => Ok(None),
            };
            match announced {
                Ok(Some(_)) => {}
                Ok(None) => {
                    warn_file(app, &path, "not listed: no intent announced it before its snapshot (--require-intent-days)".into());
                    reject_chain_file(app, &path);
                    continue;
                }
                Err(e) => {
                    warn_file(app, &path, format!("not listed yet: {e}"));
                    continue;
                }
            }
        }
        if let Some(roll) = poll.setup.roll {
            // Checked when its pool is built (`spent_set`): the pool must have the stated facts.
            if !app.rolls.read().await.contains_key(&roll) {
                warn_file(app, &path, format!("not listed: its roll {} is not in the directory", hex(&roll)));
                continue;
            }
            log::info!("listing roll poll {id}: {}", poll.title);
            let roll_snapshot = app.rolls.read().await.get(&roll).map(|r| r.snapshot_block);
            let text = load_text(&path, &poll);
            let mut listed = Listed::new(poll);
            listed.text = text;
            listed.from_chain = from_chain;
            if let Some(block) = roll_snapshot {
                listed.supply = app.node.supply_at(block).await;
            }
            listed.reveals = load_reveals(&app.cfg.polls_dir, &id);
            listed.relayed_count = load_relayed(&app.cfg.polls_dir, &id);
            app.polls.write().await.insert(id, listed);
            continue;
        }
        match app.node.check_poll(&poll).await {
            Err(e) => {
                warn_file(app, &path, e);
                reject_chain_file(app, &path);
                continue;
            }
            Ok(false) if !app.cfg.list_unchecked => {
                // Retried every pass: a node that is still syncing may be able to check it later.
                warn_file(
                    app,
                    &path,
                    "not listed: this node keeps no tree for the snapshot block, so the poll's root cannot be checked here \
                     (a false root would count forged ballots); check it on an archival node and pass --list-unchecked"
                        .into(),
                );
                continue;
            }
            Ok(false) => log::warn!("{}: listed UNCHECKED: this node no longer keeps the snapshot block's tree", path.display()),
            Ok(true) => {}
        }
        log::info!("listing poll {id}: {}", poll.title);
        let supply = app.node.supply_at(poll.snapshot_block).await;
        let text = load_text(&path, &poll);
        let mut listed = Listed::new(poll);
        listed.supply = supply;
        listed.text = text;
        listed.from_chain = from_chain;
        listed.reveals = load_reveals(&app.cfg.polls_dir, &id);
        listed.relayed_count = load_relayed(&app.cfg.polls_dir, &id);
        app.polls.write().await.insert(id, listed);
    }
}

/// A spent set from its cache file when the file is the set named, else rebuilt and cached.
async fn cached_spent<F>(path: std::path::PathBuf, count: u64, hash: [u8; 32], rebuild: F) -> Result<SpentSet, String>
where
    F: std::future::Future<Output = Result<SpentSet, String>>,
{
    if let Some(s) = std::fs::read(&path).ok().and_then(|b| SpentSet::from_file_bytes_for(&b, count, &hash)) {
        return Ok(s);
    }
    let s = rebuild.await?;
    if let Err(e) = std::fs::write(&path, s.to_file_bytes()) {
        log::warn!("cannot cache {}: {e}", path.display());
    }
    Ok(s)
}

/// The spent set a poll counts against: the chain's at its snapshot, or for a roll poll the pool
/// notes spent by transfers (the pool is built from the chain and must have the poll's facts).
/// Also returns a roll poll's pool records.
async fn spent_set(app: &App, poll: &Poll) -> Result<(SpentSet, Option<Vec<u8>>), String> {
    let Some(roll_id) = poll.setup.roll else {
        // The operator's file for this poll (`create --spent-out`), else one file per snapshot:
        // polls taken at the same snapshot share it, so only the first costs a replay.
        let own = app.cfg.polls_dir.join(format!("{}.spent", hex(&poll.id())));
        if let Some(s) = std::fs::read(&own).ok().and_then(|b| SpentSet::from_file_bytes_for(&b, poll.snapshot_nullifiers, &poll.snapshot_spent_hash)) {
            return Ok((s, None));
        }
        let path = app.cfg.polls_dir.join(format!("snapshot-{}.spent", hex(&poll.snapshot_spent_hash)));
        log::info!("preparing the spent set at the snapshot of poll {}...", hex(&poll.id()));
        let s = cached_spent(path, poll.snapshot_nullifiers, poll.snapshot_spent_hash, app.node.spent_at_snapshot(poll, |at, to| log::info!("  daa {at} of {to}"))).await?;
        return Ok((s, None));
    };
    let roll = app.rolls.read().await.get(&roll_id).cloned().ok_or("the poll's roll is not in the directory")?;
    if !app.node.check_roll(&roll).await? && !app.cfg.list_unchecked {
        return Err("this node keeps no tree for the roll's snapshot block, so the roll cannot be checked here; check it on an archival node and pass --list-unchecked".into());
    }
    let path = app.cfg.polls_dir.join(format!("{}.spent", hex(&roll_id)));
    let roll_spent =
        cached_spent(path, roll.snapshot_nullifiers, roll.snapshot_spent_hash, app.node.spent_at_roll_snapshot(&roll, |at, to| log::info!("  daa {at} of {to}"))).await?;
    let (spent, pool) = app.node.check_roll_poll(poll, &roll, &roll_spent).await?;
    Ok((spent, Some(records_to_bytes(&pool.records_at(poll.snapshot_daa)))))
}

/// Publish the reveals this escrow holds for a sealed poll, once the poll has closed (and the
/// close is past the settle depth), many per carrier. Each reveal is published once; one handed in
/// after an earlier batch, or left over by a failure, goes out on a later pass.
async fn publish_reveals(app: &App, id: &str) {
    let Some(wallet) = app.relay.as_ref() else { return };
    let tip = app.tip_daa.load(std::sync::atomic::Ordering::Relaxed);
    let (poll, reveals) = {
        let map = app.polls.read().await;
        let Some(l) = map.get(id) else { return };
        let Some(until) = l.poll.setup.reveal_until else { return };
        if tip <= l.poll.close_daa.saturating_add(SETTLE) || tip.saturating_add(SETTLE) > until {
            return;
        }
        // Only once the count is current: it says which ballots are open already.
        if !l.current(app.cfg.tick) {
            return;
        }
        let todo: Vec<Reveal> = l
            .reveals
            .values()
            .filter(|r| !l.is_open(&r.ballot) && l.published.get(&r.ballot).is_none_or(|at| at.elapsed() >= RELAY_RESERVE))
            .copied()
            .collect();
        if todo.is_empty() {
            return;
        }
        (l.poll.clone(), todo)
    };
    let mut wallet = wallet.lock().await;
    if let Err(e) = app.node.advance_wallet(&mut wallet).await {
        log::warn!("poll {}: reveals not published yet: {e}", &id[..16]);
        return;
    }
    let mut published = 0;
    for batch in reveals.chunks(Reveal::PER_MESSAGE) {
        match app.node.post_one(&mut wallet, &BoxMessage::reveals(&poll.id(), batch)).await {
            Ok(txid) => {
                published += batch.len();
                log::info!("poll {}: published {} reveal(s) in {}", &id[..16], batch.len(), hex(&txid));
                if let Some(l) = app.polls.write().await.get_mut(id) {
                    let now = std::time::Instant::now();
                    l.published.extend(batch.iter().map(|r| (r.ballot, now)));
                }
            }
            Err(e) => {
                log::warn!("poll {}: publishing reveals failed after {published}: {e}; retried next pass", &id[..16]);
                return;
            }
        }
    }
}

/// Keep the offered snapshot current ([`ServeConfig::offer_snapshots`]): off the pass, behind the
/// same gate as every other spent-set replay, and after a failure not tried again for ten minutes.
fn offer_snapshot(app: &Arc<App>) {
    use std::sync::atomic::Ordering::SeqCst;
    const RETRY: Duration = Duration::from_secs(600);
    let Some(every) = app.cfg.offer_snapshots else { return };
    let tip = app.tip_daa.load(SeqCst);
    let depth = app.cfg.snapshot_depth.unwrap_or_else(|| app.node.params().finality_depth());
    let have = app.offered.read().ok().and_then(|o| o.map(|o| o.daa));
    let Some(newest) = tip.checked_sub(depth).filter(|d| *d > 0) else { return };
    if have.is_some_and(|d| newest < d.saturating_add(every.max(1))) {
        return;
    }
    if app.offer_failed.lock().ok().and_then(|f| *f).is_some_and(|at| at.elapsed() < RETRY) || app.offering.swap(true, SeqCst) {
        return;
    }
    let app = app.clone();
    tokio::spawn(async move {
        let made: Result<Option<OfferedSnapshot>, String> = async {
            // The last checkpoint block at or below `newest`.
            let s = app.node.checkpoint_below(newest.saturating_add(1)).await?;
            if have.is_some_and(|d| s.daa <= d) {
                return Ok(None);
            }
            let _one = app.spent_gate.clone().acquire_owned().await;
            log::info!("preparing the snapshot offered to poll makers (daa {})...", s.daa);
            let spent = app.node.spent_set_at(&s, |at, to| log::info!("  daa {at} of {to}")).await?;
            let hash = spent.hash();
            // Where a poll made at this snapshot will look for its spent set.
            let path = app.cfg.polls_dir.join(format!("snapshot-{}.spent", hex(&hash)));
            if let Err(e) = std::fs::write(&path, spent.to_file_bytes()) {
                log::warn!("cannot cache {}: {e}", path.display());
            }
            Ok(Some(OfferedSnapshot { block: s.block, daa: s.daa, leaves: s.leaves, root: s.root, nullifiers: spent.len() as u64, spent_hash: hash }))
        }
        .await;
        match made {
            Ok(Some(o)) => {
                log::info!("offering the snapshot at daa {} to poll makers", o.daa);
                if let Ok(mut slot) = app.offered.write() {
                    *slot = Some(o);
                }
            }
            Ok(None) => {}
            Err(e) => {
                log::warn!("no snapshot to offer yet: {e}; tried again in ten minutes");
                if let Ok(mut f) = app.offer_failed.lock() {
                    *f = Some(std::time::Instant::now());
                }
            }
        }
        app.offering.store(false, SeqCst);
    });
}

/// `GET /snapshot`: the facts a poll made now would state, and what this service asks of a poll
/// announced on chain before it lists it. The facts are this service's word: a poll made from
/// wrong ones is refused by every counter that checks it, this one included, so a wallet loses
/// the announcement fee at worst.
async fn snapshot(State(app): State<Arc<App>>) -> Result<Json<Value>, ApiError> {
    let o = app.offered.read().ok().and_then(|o| *o).ok_or_else(|| {
        api_err(StatusCode::NOT_FOUND, if app.cfg.offer_snapshots.is_some() { "the snapshot is still being prepared" } else { "this service offers no snapshot to make polls at" })
    })?;
    Ok(Json(json!({
        "block": hex(&o.block),
        "daa": o.daa,
        "leaves": o.leaves,
        "root": hex(&o.root),
        "nullifiers": o.nullifiers,
        "spent_hash": hex(&o.spent_hash),
        "tip_daa": app.tip_daa.load(std::sync::atomic::Ordering::Relaxed),
        "lists_announced": app.cfg.announced_since.is_some(),
        "announced_min_fee_sompi": app.cfg.announced_min_fee.to_string(),
        "announced_min_weight_sompi": app.cfg.announced_min_weight.to_string(),
    })))
}

/// `GET /rolls/:id/snapshot`: the facts a poll voted from this roll's pool would state if made
/// now (the pool at the last chain block past the offered depth), so a wallet can make a private
/// poll without a node. Offered only by a service that offers snapshots. As with `/snapshot`,
/// wrong facts make a poll every checking counter refuses.
async fn roll_snapshot(State(app): State<Arc<App>>, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    if app.cfg.offer_snapshots.is_none() {
        return Err(api_err(StatusCode::NOT_FOUND, "this service offers no snapshot to make polls at"));
    }
    let rid = unhex(&id).and_then(|b| <[u8; 32]>::try_from(b).ok()).ok_or_else(|| api_err(StatusCode::NOT_FOUND, "no such roll"))?;
    let roll = app.rolls.read().await.get(&rid).cloned().ok_or_else(|| api_err(StatusCode::NOT_FOUND, "no such roll"))?;
    let tip = app.tip_daa.load(std::sync::atomic::Ordering::Relaxed);
    let depth = app.cfg.snapshot_depth.unwrap_or_else(|| app.node.params().finality_depth());
    let below = tip.saturating_sub(depth).saturating_add(1);
    if below <= roll.freeze_daa().saturating_add(1) {
        return Err(api_err(StatusCode::CONFLICT, "the roll's pool has not formed deep enough in the chain yet"));
    }
    // One build at a time, and one answer for everyone who asked meanwhile.
    let mut offers = app.roll_offers.lock().await;
    let facts = match offers.get(&rid) {
        Some((at, f)) if at.elapsed() < ROLL_POOL_TTL => f.clone(),
        _ => {
            let failed = |e: String| api_err(StatusCode::SERVICE_UNAVAILABLE, format!("the pool cannot be built right now: {e}"));
            let path = app.cfg.polls_dir.join(format!("{}.spent", hex(&rid)));
            let spent = cached_spent(path, roll.snapshot_nullifiers, roll.snapshot_spent_hash, app.node.spent_at_roll_snapshot(&roll, |_, _| {})).await.map_err(failed)?;
            let (f, _) = app.node.pool_facts_below(&roll, &spent, below).await.map_err(failed)?;
            offers.insert(rid, (std::time::Instant::now(), f.clone()));
            f
        }
    };
    if facts.leaves == 0 {
        return Err(api_err(StatusCode::CONFLICT, "nobody is registered on this roll: there is nothing to vote with"));
    }
    Ok(Json(json!({
        "roll": hex(&rid),
        "block": hex(&facts.block),
        "daa": facts.daa,
        "leaves": facts.leaves,
        "root": hex(&facts.root),
        "nullifiers": facts.spent,
        "spent_hash": hex(&facts.spent_hash),
        "tip_daa": tip,
        "lists_announced": app.cfg.announced_since.is_some(),
        "announced_min_fee_sompi": app.cfg.announced_min_fee.to_string(),
        "announced_min_weight_sompi": app.cfg.announced_min_weight.to_string(),
    })))
}

/// One pass: list new polls, prepare snapshots, count further.
async fn pass(app: &Arc<App>) {
    if let Ok(tip) = app.node.tip_daa().await {
        app.tip_daa.store(tip, std::sync::atomic::Ordering::Relaxed);
    }
    // Keep the relay wallet current between ballots, so /health shows what it can pay for and
    // a relay request has little left to scan. Skipped while a ballot is being posted.
    if let Some(Ok(mut wallet)) = app.relay.as_ref().map(|w| w.try_lock())
        && let Err(e) = app.node.advance_wallet(&mut wallet).await
    {
        log::warn!("relay wallet: {e}");
    }
    offer_snapshot(app);
    sync_announced(app).await;
    load_polls(app).await;
    attach_texts(app).await;
    let ids: Vec<String> = app.polls.read().await.keys().cloned().collect();
    for id in ids {
        // Work on copies, so readers are never held up by a chain walk.
        let Some((poll, spent, mut run, mut recount, was_final)) =
            app.polls.read().await.get(&id).map(|l| (l.poll.clone(), l.spent.clone(), l.run.clone(), l.recount.clone(), l.is_final))
        else {
            continue;
        };
        if was_final {
            continue;
        }
        publish_reveals(app, &id).await;
        let Some(spent) = spent else {
            // Prepared off this pass, one at a time: a snapshot's spent set can take a replay of
            // the chain, and the other polls' counts (and the relay, which needs a current
            // count) must not wait for it.
            let mut map = app.polls.write().await;
            let Some(l) = map.get_mut(&id) else { continue };
            if !l.preparing {
                l.preparing = true;
                let (app, id, poll) = (app.clone(), id.clone(), poll.clone());
                tokio::spawn(async move {
                    let _one = app.spent_gate.clone().acquire_owned().await;
                    let made = spent_set(&app, &poll).await;
                    let mut map = app.polls.write().await;
                    let Some(l) = map.get_mut(&id) else { return };
                    l.preparing = false;
                    match made {
                        Ok((s, records)) => {
                            l.pool_records = records.map(Arc::new);
                            l.spent = Some(Arc::new(s));
                            l.problem = None;
                        }
                        Err(e) => l.problem = Some(e),
                    }
                });
            }
            continue;
        };
        let mut problem = None;
        match recount.take() {
            // A recount runs beside the last good count until it has caught up with it.
            Some(mut fresh) => match app.node.advance_tally(&mut fresh, &spent, SETTLE).await {
                Ok(()) if fresh.closed || fresh.counted_to_daa >= run.counted_to_daa => run = fresh,
                Ok(()) => recount = Some(fresh),
                Err(e) => {
                    log::warn!("poll {}: {e}; the recount starts again", &id[..16]);
                    problem = Some(e);
                    recount = Some(TallyRun::new(poll.clone()));
                }
            },
            None => {
                let before = run.clone();
                if let Err(e) = app.node.advance_tally(&mut run, &spent, SETTLE).await {
                    // Includes a reorganization below the settle depth. The count may be part-way
                    // through a batch, so the shown count goes back to where this pass started and
                    // a recount from the opening starts beside it.
                    log::warn!("poll {}: {e}; counting again from the start", &id[..16]);
                    run = before;
                    problem = Some(e);
                    recount = Some(TallyRun::new(poll.clone()));
                }
            }
        }
        // Final only after one more count from the start once the closing score is deeper than
        // the finality depth: the running count stays SETTLE scores below the sink and stops at
        // the close, so it would not see a reorganization deeper than that after the close.
        let mut is_final = false;
        if run.closed && recount.is_none() && app.node.is_final(&poll).await.unwrap_or(false) {
            let mut fresh = TallyRun::new(poll.clone());
            match app.node.advance_tally(&mut fresh, &spent, 0).await {
                Ok(()) if fresh.closed => {
                    run = fresh;
                    is_final = true;
                }
                Ok(()) => {}
                Err(e) => problem = Some(e),
            }
        }
        let mut map = app.polls.write().await;
        let Some(l) = map.get_mut(&id) else { continue };
        l.run = run;
        l.recount = recount;
        l.is_final = is_final;
        if problem.is_none() && l.recount.is_none() {
            l.current_at = Some(std::time::Instant::now());
        }
        l.problem = problem;
        // Ballots the tally has now seen no longer need the relay's own reservation.
        let Listed { run, relayed, .. } = l;
        relayed.retain(|n, _| !run.tally.has_voted(n));
    }
}

pub async fn serve(node: Node, cfg: ServeConfig) -> Result<(), String> {
    let node = node.with_archive(cfg.polls_dir.join("carriers"))?;
    let relay = match cfg.relay_seed {
        Some(seed) => {
            log::info!("replaying the relay wallet...");
            let w = node.paying_wallet(seed).await?;
            let (notes, value) = w.free_notes();
            log::info!("relay wallet: {notes} matured note(s), {value} sompi; address (raw hex) {}", hex(&w.address()));
            Some(Mutex::new(w))
        }
        None => None,
    };
    let listen = cfg.listen;
    let tick = cfg.tick;
    let app = Arc::new(App {
        node,
        cfg,
        polls: RwLock::new(BTreeMap::new()),
        rolls: RwLock::new(HashMap::new()),
        relay,
        tip_daa: 0.into(),
        verify_gate: Semaphore::new(VERIFY_SLOTS),
        announced_to: 0.into(),
        rejected: Default::default(),
        texts: Default::default(),
        spent_gate: Arc::new(Semaphore::new(1)),
        said: Default::default(),
        roll_pools: Default::default(),
        roll_relays: Default::default(),
        roll_offers: Default::default(),
        offered: Default::default(),
        offering: false.into(),
        offer_failed: Default::default(),
    });
    let background = app.clone();
    tokio::spawn(async move {
        loop {
            pass(&background).await;
            tokio::time::sleep(tick).await;
        }
    });
    let router = Router::new()
        .route("/health", get(health))
        .route("/polls", get(polls))
        .route("/polls/:id", get(poll))
        .route("/polls/:id/ballot", post(relay_ballot))
        .route("/polls/:id/reveal", post(escrow_reveal))
        .route("/polls/:id/pool", get(pool_records))
        .route("/polls/:id/text", get(poll_text))
        .route("/rolls", get(rolls))
        .route("/rolls/:id/pool", get(roll_pool))
        .route("/rolls/:id/transfer", post(relay_transfer))
        .route("/rolls/:id/snapshot", get(roll_snapshot))
        .route("/snapshot", get(snapshot))
        // A four-note ballot is 31 KB of hex; nothing larger is a ballot.
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
        // Public data and a public relay: a wallet page on any origin may use both.
        .layer(
            tower_http::cors::CorsLayer::new()
                .allow_origin(tower_http::cors::Any)
                .allow_methods([axum::http::Method::GET, axum::http::Method::POST])
                .allow_headers([axum::http::header::CONTENT_TYPE]),
        )
        .with_state(app);
    let listener = tokio::net::TcpListener::bind(listen).await.map_err(|e| format!("cannot listen on {listen}: {e}"))?;
    log::info!("zkas-vote serving on {listen}");
    axum::serve(listener, router).await.map_err(|e| format!("server stopped: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listed() -> Listed {
        let poll = Poll {
            network: [0; 32],
            snapshot_block: [9; 32],
            snapshot_daa: 5,
            snapshot_leaves: 10,
            snapshot_root: [0; 32],
            snapshot_nullifiers: 0,
            snapshot_spent_hash: [0; 32],
            open_daa: 6,
            close_daa: 7,
            min_weight: 1,
            text_hash: [0; 32],
            title: "t".into(),
            choices: vec!["a".into(), "b".into()],
            setup: Default::default(),
        };
        Listed::new(poll)
    }

    /// A carrier the relay posted answers for its ballot only while it may still be mined: a
    /// carrier that was dropped must not be the answer for ever. The count's word outlives it.
    #[test]
    fn a_posted_carrier_answers_until_the_reservation_lapses() {
        let now = std::time::Instant::now();
        let long_ago = now.checked_sub(RELAY_RESERVE + Duration::from_secs(1)).expect("the clock is older than the reservation");
        let mut l = listed();
        let (fresh, lapsed, counted) = ([1; 32], [2; 32], [3; 32]);
        l.posted.insert(fresh, Posted { txid: [11; 32], weight: 1, choice: 0, at: now });
        l.posted.insert(lapsed, Posted { txid: [12; 32], weight: 1, choice: 0, at: long_ago });
        l.posted.insert(counted, Posted { txid: [13; 32], weight: 1, choice: 0, at: long_ago });
        // Someone else's carrier brought the third ballot first: the count names that one.
        l.run.counted_ids.insert(counted, [99; 32]);
        assert_eq!(l.already_posted(&fresh), Some([11; 32]));
        assert_eq!(l.already_posted(&lapsed), None);
        assert_eq!(l.already_posted(&counted), Some([99; 32]));

        l.relayed.insert([4; 32], now);
        l.relayed.insert([5; 32], long_ago);
        assert!(l.reserved(&[4; 32]) && !l.reserved(&[5; 32]) && !l.reserved(&[6; 32]));
    }

    /// The relay works only against a count that caught up recently.
    #[test]
    fn the_count_is_current_for_a_while_after_a_clean_pass() {
        let tick = Duration::from_secs(10);
        let mut l = listed();
        assert!(!l.current(tick), "no pass yet");
        l.current_at = Some(std::time::Instant::now());
        assert!(l.current(tick));
        l.current_at = std::time::Instant::now().checked_sub(COUNT_FRESH + Duration::from_secs(1));
        assert!(!l.current(tick));
        assert!(l.current(Duration::from_secs(60)), "a slow tick widens the window to four passes");
    }
}
