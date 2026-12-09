//! The ZKas wallet engine for a web page.
//!
//! The phone and desktop engines are walletd: an HTTP server, gRPC to a node, threads, files.
//! None of that exists in a browser. What does is the wallet itself — `kaspa_shielded_core::
//! walletdb::WalletDb`, the same code those engines run — so this crate is the thin layer a
//! page needs around it:
//!
//! * data in: the published chain files (signed manifest, hash-checked segments) and, past the
//!   newest segment, pages from the chain gateway — both in the segment block encoding;
//! * decoding exactly as walletd does (coinbase commitments derived locally and refused when a
//!   source disagrees; the coinbase seed activation height from the consensus parameters);
//! * a starting point from the signed manifest's segment boundaries (no almanac, no node);
//! * reorg safety: gateway blocks are ingested only once 200 blue score below the sink;
//! * a checkpoint the page keeps in IndexedDB, and the tip frontier for checking against the
//!   node (the phone's rule 3).
//!
//! The viewing key is handed in by the page (derived there from the seed it holds) and never
//! leaves this module.

use kaspa_shielded_core::{
    coinbase::{coinbase_note_commitment_vartime, derive_coinbase_note_desc, CoinbaseNoteDesc},
    tree::FrontierState,
    wallet::CompactActionRecord,
    walletdb::{BlockMeta, Preview, WalletDb},
    ExtractedNoteCommitment,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;
use wasm_bindgen::prelude::*;

const SEGMENT_MAGIC: &[u8; 8] = b"ZKASSEG1";
const PAGE_MAGIC: &[u8; 8] = b"ZKASPG01";
const CHECKPOINT_MAGIC: &[u8; 8] = b"ZKWEBCK1";
const ORCHARD_SCRIPT_LEN: usize = 43;
/// Blocks within this blue score of the sink are never ingested (walletd's SYNC_TIP_MARGIN):
/// the append-only tree must not take a block a routine reorg can remove.
pub const TIP_MARGIN: u64 = 200;
/// The manifest publisher keys (walletd `chain_files::PUBLISHER_KEYS`).
pub const PUBLISHER_KEYS: &[&str] = &["e8603874d997c626e6d29ef4e76da894bbdb001478b7454d1cb548ae3bfc6fc1"];
const MANIFEST_VERSION: u32 = 2;

fn err(e: impl std::fmt::Display) -> JsValue {
    JsValue::from_str(&e.to_string())
}

fn genesis() -> [u8; 32] {
    kaspa_consensus_core::config::params::MAINNET_PARAMS.genesis.hash.as_bytes()
}

fn seed_activation_daa() -> u64 {
    kaspa_consensus_core::config::params::MAINNET_PARAMS.shielded_coinbase_seed_activation.daa_score()
}

// ---------------------------------------------------------------------------------------------
// The segment block encoding (walletd `chain_files::encode_blocks`)
// ---------------------------------------------------------------------------------------------

pub struct Block {
    pub hash: [u8; 32],
    pub blue_score: u64,
    pub daa_score: u64,
    pub timestamp: u64,
    pub coinbase_txid: [u8; 32],
    pub outputs: Vec<(Vec<u8>, u64, Option<[u8; 32]>)>,
    pub actions: Vec<Vec<u8>>,
    pub txids: Vec<[u8; 32]>,
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.at.checked_add(n).filter(|e| *e <= self.b.len()).ok_or("truncated")?;
        let s = &self.b[self.at..end];
        self.at = end;
        Ok(s)
    }
    fn u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn h32(&mut self) -> Result<[u8; 32], String> {
        Ok(self.take(32)?.try_into().unwrap())
    }
}

fn read_block(r: &mut Reader<'_>) -> Result<Block, String> {
    let hash = r.h32()?;
    let blue_score = r.u64()?;
    let daa_score = r.u64()?;
    let timestamp = r.u64()?;
    let coinbase_txid = r.h32()?;
    let n = r.u32()? as usize;
    let mut outputs = Vec::with_capacity(n.min(4096));
    for _ in 0..n {
        let len = r.u16()? as usize;
        let script = r.take(len)?.to_vec();
        let value = r.u64()?;
        let commitment = match r.take(1)?[0] {
            0 => None,
            1 => Some(r.h32()?),
            _ => return Err("bad commitment flag".into()),
        };
        outputs.push((script, value, commitment));
    }
    let n = r.u32()? as usize;
    let mut actions = Vec::with_capacity(n.min(4096));
    for _ in 0..n {
        let len = r.u32()? as usize;
        actions.push(r.take(len)?.to_vec());
    }
    let n = r.u32()? as usize;
    let mut txids = Vec::with_capacity(n.min(4096));
    for _ in 0..n {
        txids.push(r.h32()?);
    }
    Ok(Block { hash, blue_score, daa_score, timestamp, coinbase_txid, outputs, actions, txids })
}

fn gunzip(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    flate2::read::GzDecoder::new(bytes).read_to_end(&mut raw).map_err(|e| format!("gzip: {e}"))?;
    Ok(raw)
}

/// A segment file's blocks, after checking it is for this network and this index.
pub fn parse_segment(bytes: &[u8], index: u64) -> Result<Vec<Block>, String> {
    let raw = gunzip(bytes)?;
    let mut r = Reader { b: &raw, at: 0 };
    if r.take(8)? != SEGMENT_MAGIC {
        return Err("not a segment file".into());
    }
    if r.h32()? != genesis() {
        return Err("segment is for another network".into());
    }
    if r.u64()? != index {
        return Err("segment index does not match the manifest".into());
    }
    let n = r.u32()? as usize;
    (0..n).map(|_| read_block(&mut r)).collect()
}

/// A gateway page: (sink blue score, reorged, blocks).
pub fn parse_page(bytes: &[u8]) -> Result<(u64, bool, Vec<Block>), String> {
    let raw = gunzip(bytes)?;
    let mut r = Reader { b: &raw, at: 0 };
    if r.take(8)? != PAGE_MAGIC {
        return Err("not a page".into());
    }
    if r.h32()? != genesis() {
        return Err("page is for another network".into());
    }
    let sink = r.u64()?;
    let reorged = r.take(1)?[0] != 0;
    let n = r.u32()? as usize;
    let blocks = (0..n).map(|_| read_block(&mut r)).collect::<Result<Vec<_>, _>>()?;
    Ok((sink, reorged, blocks))
}

// ---------------------------------------------------------------------------------------------
// Decoding (walletd `decode_block`)
// ---------------------------------------------------------------------------------------------

type Coinbase = Vec<(CoinbaseNoteDesc, u64, ExtractedNoteCommitment)>;

fn coinbase_note_seed(b: &Block, index: usize) -> Vec<u8> {
    let mut seed = Vec::with_capacity(68);
    if b.daa_score >= seed_activation_daa() {
        seed.extend_from_slice(&b.hash);
    }
    seed.extend_from_slice(&b.coinbase_txid);
    seed.extend_from_slice(&(index as u32).to_le_bytes());
    seed
}

/// The coinbase notes and compact actions of `b`, as walletd decodes them. A commitment the
/// source supplies must equal the one derived here, or the block is refused.
pub fn decode(b: &Block) -> Result<(Coinbase, Vec<Vec<CompactActionRecord>>), String> {
    let mut coinbase = Vec::with_capacity(b.outputs.len());
    for (i, (script, value, supplied)) in b.outputs.iter().enumerate() {
        if script.len() < ORCHARD_SCRIPT_LEN {
            return Err(format!("coinbase output {i} has a {}-byte script", script.len()));
        }
        let mut recipient = [0u8; ORCHARD_SCRIPT_LEN];
        recipient.copy_from_slice(&script[..ORCHARD_SCRIPT_LEN]);
        let desc = derive_coinbase_note_desc(recipient, &coinbase_note_seed(b, i));
        // The supplied commitment is taken as the leaf: deriving every one was 55% of a
        // segment's ingest. The wallet derives and checks the commitment of any output that is
        // ITS OWN before crediting it (`WalletDb::owned_coinbase_checked`); any other leaf
        // credits nothing, and a wrong one changes the tree, which is checked against the
        // node and the signed segment frontiers.
        let cmx = match supplied.as_ref().and_then(|s| Option::<ExtractedNoteCommitment>::from(ExtractedNoteCommitment::from_bytes(s))) {
            Some(c) => c,
            None => coinbase_note_commitment_vartime(&desc, *value).map_err(|_| format!("coinbase output {i} derives no commitment"))?,
        };
        coinbase.push((desc, *value, cmx));
    }
    let mut compact = Vec::with_capacity(b.actions.len());
    for (i, blob) in b.actions.iter().enumerate() {
        if blob.len() % CompactActionRecord::SERIALIZED_LEN != 0 {
            return Err(format!("accepted tx {i} carries a malformed action blob"));
        }
        let recs = blob
            .chunks_exact(CompactActionRecord::SERIALIZED_LEN)
            .map(CompactActionRecord::from_bytes)
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| format!("accepted tx {i}: undecodable action"))?;
        compact.push(recs);
    }
    Ok((coinbase, compact))
}

// ---------------------------------------------------------------------------------------------
// Manifest (walletd `chain_files::Manifest`; the same field order, so the same signing bytes)
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Boundary {
    pub block: String,
    pub daa: u64,
    pub size: u64,
    pub leaf: String,
    pub ommers: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SegmentEntry {
    pub index: u64,
    pub file: String,
    pub sha256: String,
    pub bytes: u64,
    pub blocks: u64,
    pub from: Boundary,
    pub to: Boundary,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Manifest {
    pub zkas_chain_files: u32,
    pub genesis: String,
    pub segment_daa: u64,
    pub segments: Vec<SegmentEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

fn h32_hex(s: &str) -> Result<[u8; 32], String> {
    let v = hex::decode(s).map_err(|_| format!("not hex: {s}"))?;
    v.try_into().map_err(|_| "not 32 bytes".to_string())
}

impl Boundary {
    pub fn frontier(&self) -> Result<FrontierState, String> {
        let ommers = self.ommers.iter().map(|o| h32_hex(o)).collect::<Result<Vec<_>, _>>()?;
        Ok(FrontierState { size: self.size, leaf: (self.size > 0).then(|| h32_hex(&self.leaf)).transpose()?, ommers })
    }
}

impl Manifest {
    pub fn verify(&self) -> Result<(), String> {
        if self.zkas_chain_files != MANIFEST_VERSION {
            return Err(format!("unsupported manifest version {}", self.zkas_chain_files));
        }
        if h32_hex(&self.genesis)? != genesis() {
            return Err("manifest is for another network".into());
        }
        let sig = self.signature.as_deref().ok_or("manifest is not signed")?;
        let sig = secp256k1::schnorr::Signature::from_slice(&hex::decode(sig).map_err(|_| "signature is not hex")?).map_err(|e| e.to_string())?;
        let mut unsigned = self.clone();
        unsigned.signature = None;
        let payload = serde_json::to_vec(&unsigned).map_err(|e| e.to_string())?;
        let d: [u8; 32] = Sha256::digest(&payload).into();
        let msg = secp256k1::Message::from_digest(d);
        let secp = secp256k1::Secp256k1::verification_only();
        for k in PUBLISHER_KEYS {
            if let Ok(pk) = k.parse::<secp256k1::XOnlyPublicKey>() {
                if secp.verify_schnorr(&sig, &msg, &pk).is_ok() {
                    return Ok(());
                }
            }
        }
        Err("manifest signature does not match the publisher key".into())
    }
}

/// A raw Orchard address as the `zkas:` string the app shows.
fn addr_string(raw: &[u8; 43]) -> String {
    String::from(&kaspa_addresses::Address::new(kaspa_addresses::Prefix::Mainnet, kaspa_addresses::Version::ShieldedOrchard, raw))
}

/// Parse and verify a manifest; returns it as JSON (segments sorted by index).
/// The mainnet `zkas:` address a full viewing key receives at — the encoding the signer uses
/// (`address_from_seed`), from the key alone, so a watch-only wallet needs no service for it.
pub fn address_of_fvk_str(fvk_hex: &str) -> Result<String, String> {
    let fvk = parse_fvk(fvk_hex)?;
    let db = WalletDb::from_fvk(&fvk).ok_or("not a valid full viewing key")?;
    let raw = db.my_address_bytes();
    Ok(String::from(&kaspa_addresses::Address::new(kaspa_addresses::Prefix::Mainnet, kaspa_addresses::Version::ShieldedOrchard, &raw)))
}

/// The thread pool for the multi-threaded build: `await initThreadPool(navigator.hardwareConcurrency)`
/// once, before any other call. Absent from the default build.
#[cfg(all(feature = "threads", target_arch = "wasm32"))]
pub use wasm_bindgen_rayon::init_thread_pool;

/// Worker threads the prover can use: 1 in the single-threaded browser build.
#[cfg(all(target_arch = "wasm32", not(feature = "threads")))]
fn threads_available() -> usize {
    1
}

#[cfg(not(all(target_arch = "wasm32", not(feature = "threads"))))]
fn threads_available() -> usize {
    rayon::current_num_threads()
}

/// Build the Halo 2 proving key now (a few seconds, once per page): called when the wallet is
/// idle at the tip, so the first payment does not pay for it. Later calls return at once.
/// Where a gateway page ends, read before it is ingested: `{last, count, reorged}` with `last` the
/// page's final block in the form `Engine::low` uses (null for an empty page). Lets the browser
/// ask for the next page while this one is ingested, instead of leaving the network idle.
/// The index of block `hash_hex` in a gateway page, or -1.
#[wasm_bindgen]
pub fn page_index_of(bytes: &[u8], hash_hex: &str) -> Result<i32, JsValue> {
    let want: [u8; 32] = hex::decode(hash_hex.trim()).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| err("not a 32-byte block hash"))?;
    let (_, _, blocks) = parse_page(bytes).map_err(err)?;
    Ok(blocks.iter().position(|b| b.hash == want).map(|i| i as i32).unwrap_or(-1))
}

#[wasm_bindgen]
pub fn page_cursor(bytes: &[u8]) -> Result<String, JsValue> {
    let (_, reorged, blocks) = parse_page(bytes).map_err(err)?;
    Ok(serde_json::json!({ "last": blocks.last().map(|b| hex::encode(b.hash)), "count": blocks.len(), "reorged": reorged }).to_string())
}

#[wasm_bindgen]
pub fn warm_prover() {
    let _ = kaspa_shielded_core::wallet::build::proving_key();
}

/// A spending key from hex.
fn key_from_hex(sk_hex: &str) -> Result<[u8; 32], String> {
    let sk: [u8; 32] = hex::decode(sk_hex.trim()).ok().and_then(|v| v.try_into().ok()).ok_or("the spending key must be 32 bytes of hex")?;
    WalletDb::from_seed(sk).ok_or("not a valid spending key")?;
    Ok(sk)
}

/// A roll poll and a wallet's pool notes for it: the pool's records replayed with the wallet's
/// vote key for the roll. The records must lead to the poll's pool root.
fn pool_view_with(sk: &[u8; 32], poll_hex: &str, records_hex: &str) -> Result<(kaspa_shielded_core::vote::Poll, WalletDb), String> {
    let bytes = hex::decode(poll_hex.trim()).map_err(|_| "the poll is not hex".to_string())?;
    let poll = kaspa_shielded_core::vote::Poll::from_bytes(&bytes).map_err(|e| e.to_string())?;
    if poll.network != genesis() {
        return Err("this poll belongs to another network".into());
    }
    let roll = poll.setup.roll.ok_or("this poll is voted with coins, not from a roll's pool")?;
    let records = hex::decode(records_hex.trim()).ok().and_then(|b| kaspa_shielded_core::vote_roll::records_from_bytes(&b)).ok_or("the pool records do not parse")?;
    let mut db = WalletDb::from_seed(kaspa_shielded_core::vote_roll::vote_seed(sk, &roll)).ok_or("not a valid vote key")?;
    for r in &records {
        db.ingest_block_compact_with_meta(&[], std::slice::from_ref(r), None);
    }
    if db.size() != poll.snapshot_leaves || db.anchor() != poll.snapshot_root {
        return Err("the pool records do not lead to the poll's pool root".into());
    }
    Ok((poll, db))
}

/// [`Engine::pool_weight`] without a synced wallet: a vote from a roll's pool needs the seed (for
/// the vote key), the poll and the pool's records, and nothing of the wallet's chain state. A
/// wallet that reads the chain through a wallet service builds its private votes with this, on
/// the device, so the service never sees the vote key.
#[wasm_bindgen]
pub fn pool_weight_with_key(sk_hex: &str, poll_hex: &str, records_hex: &str, exclude_json: &str) -> Result<String, String> {
    let sk = key_from_hex(sk_hex)?;
    let (poll, view) = pool_view_with(&sk, poll_hex, records_hex)?;
    let exclude: Vec<u64> = serde_json::from_str(exclude_json).map_err(|e| format!("bad positions: {e}"))?;
    let all_weight: u128 = view.notes().iter().map(|n| n.value() as u128).sum();
    let all_notes = view.notes().iter().filter(|n| n.value() > 0).count();
    let mut notes: Vec<_> = view.notes().iter().filter(|n| n.value() > 0 && !exclude.contains(&n.position)).collect();
    notes.sort_by(|a, b| b.value().cmp(&a.value()).then(a.position.cmp(&b.position)));
    let groups: Vec<serde_json::Value> = notes
        .chunks(kaspa_shielded_core::vote::MAX_BALLOT_NOTES)
        .map(|g| serde_json::json!({ "positions": g.iter().map(|n| n.position).collect::<Vec<_>>(), "weight_sompi": g.iter().map(|n| n.value()).sum::<u64>().to_string() }))
        .collect();
    // Each pool note on its own, for a wallet that votes one note per ballot (a ballot shows its
    // notes together and their sum, which would tie standard-size notes back into one amount).
    // Every pool note is listed, voted or not (`free`): whether the wallet registered standard
    // sizes is read from all of them.
    let mut all: Vec<_> = view.notes().iter().filter(|n| n.value() > 0).collect();
    all.sort_by(|a, b| b.value().cmp(&a.value()).then(a.position.cmp(&b.position)));
    let each: Vec<serde_json::Value> = all
        .iter()
        .map(|n| {
            serde_json::json!({
                "position": n.position,
                "weight_sompi": n.value().to_string(),
                "standard": kaspa_shielded_core::vote_roll::is_standard_size(n.value()),
                "free": !exclude.contains(&n.position),
            })
        })
        .collect();
    Ok(serde_json::json!({ "poll_id": hex::encode(poll.id()), "weight_sompi": all_weight.to_string(), "notes": all_notes, "groups": groups, "each": each }).to_string())
}

/// The pool notes a registration of `value_sompi` (a decimal string) is split into when the
/// wallet hides its amount: standard sizes first, the remainder last
/// (`vote_roll::standard_parts`). JSON array of decimal strings.
#[wasm_bindgen]
pub fn registration_parts(value_sompi: &str, max_notes: usize) -> Result<String, String> {
    let value: u64 = value_sompi.trim().parse().map_err(|_| "not an amount in sompi".to_string())?;
    Ok(serde_json::json!(kaspa_shielded_core::vote_roll::standard_parts(value, max_notes).iter().map(|p| p.to_string()).collect::<Vec<_>>()).to_string())
}

/// A delegation: a transfer of this wallet's pool notes on a roll (up to four, the largest, each
/// to a note of its own size) to another holder's vote address (`to_hex`, 43 bytes: what their wallet shows as its vote address
/// for the roll), built and signed with the vote key on this device. `records_hex` is the roll's
/// pool as of now (the vote service's `/rolls/:id/pool`). `exclude_json` lists pool positions to
/// leave alone: notes a transfer posted moments ago already moves, which the records do not show
/// yet. Returns `{roll_id, weight_sompi, notes, positions, left, transfer_hex}`; `left` counts the
/// pool notes a further delegation would move.
///
/// There is no function here that pays for posting it: a payment of this wallet beside the
/// transfer would show anyone who holds the wallet's viewing key which pool notes were its, and
/// with them its votes on the roll. A vote service's relay posts it.
#[wasm_bindgen]
pub fn pool_transfer_with_key(sk_hex: &str, roll_hex: &str, records_hex: &str, to_hex: &str, exclude_json: &str) -> Result<String, String> {
    use kaspa_shielded_core::vote_roll::{Roll, build_transfer, records_from_bytes, vote_seed};
    let sk = key_from_hex(sk_hex)?;
    let bytes = hex::decode(roll_hex.trim()).map_err(|_| "the roll is not hex".to_string())?;
    let roll = Roll::from_bytes(&bytes).map_err(|e| e.to_string())?;
    if roll.network != genesis() {
        return Err("this roll belongs to another network".into());
    }
    if !roll.delegation {
        return Err("this roll does not allow delegation".into());
    }
    let to: [u8; 43] = hex::decode(to_hex.trim()).ok().and_then(|v| v.try_into().ok()).ok_or("a vote address is 86 hex characters")?;
    let vote = vote_seed(&sk, &roll.id());
    let mut db = WalletDb::from_seed(vote).ok_or("not a valid vote key")?;
    if db.address_bytes_at(0) == to {
        return Err("that is this wallet's own vote address".into());
    }
    let records = hex::decode(records_hex.trim()).ok().and_then(|b| records_from_bytes(&b)).ok_or("the pool records do not parse")?;
    for r in &records {
        db.ingest_block_compact_with_meta(&[], std::slice::from_ref(r), None);
    }
    let exclude: Vec<u64> = serde_json::from_str(exclude_json).map_err(|e| format!("bad positions: {e}"))?;
    let mut notes: Vec<_> = db.notes().iter().filter(|n| n.value() > 0 && !exclude.contains(&n.position)).collect();
    notes.sort_by(|a, b| b.value().cmp(&a.value()).then(a.position.cmp(&b.position)));
    let left = notes.len().saturating_sub(4);
    notes.truncate(4);
    if notes.is_empty() {
        return Err("this wallet has no pool notes on this roll".into());
    }
    let mut inputs = Vec::with_capacity(notes.len());
    for n in &notes {
        inputs.push((n.note, db.witness_path(n.position).ok_or("a pool note has no path")?));
    }
    let total: u64 = notes.iter().map(|n| n.value()).sum();
    // Note for note, each at its own size: standard-size notes stay standard for the delegate,
    // who then votes each on its own like everyone else who holds one.
    let payees: Vec<([u8; 43], u64)> = notes.iter().map(|n| (to, n.value())).collect();
    // An address that is not a valid one fails here: nothing is built for it.
    let bundle = build_transfer(vote, inputs, &roll, &payees).map_err(|e| format!("that is not a vote address, or the transfer could not be built: {e:?}"))?;
    Ok(serde_json::json!({
        "roll_id": hex::encode(roll.id()),
        "weight_sompi": total.to_string(),
        "notes": notes.len(),
        "positions": notes.iter().map(|n| n.position).collect::<Vec<_>>(),
        "left": left,
        "transfer_hex": hex::encode(bundle.to_bytes()),
    })
    .to_string())
}

/// [`Engine::prepare_pool_ballot`] without a synced wallet (see [`pool_weight_with_key`]).
#[wasm_bindgen]
pub fn pool_ballot_with_key(sk_hex: &str, poll_hex: &str, records_hex: &str, choice: u8, positions_json: &str) -> Result<String, String> {
    use kaspa_shielded_core::vote::{Reveal, SEALED, ballot_id, build_ballot_with, derive_salt};
    let sk = key_from_hex(sk_hex)?;
    let (poll, view) = pool_view_with(&sk, poll_hex, records_hex)?;
    let vote = kaspa_shielded_core::vote_roll::vote_seed(&sk, &poll.setup.roll.expect("a pool view is of a roll poll"));
    let positions: Vec<u64> = serde_json::from_str(positions_json).map_err(|e| format!("bad positions: {e}"))?;
    let mut inputs = Vec::with_capacity(positions.len());
    for (i, p) in positions.iter().enumerate() {
        if positions[..i].contains(p) {
            return Err("a pool note is named twice".into());
        }
        let n = view.notes().iter().find(|n| n.position == *p).ok_or("this wallet holds no pool note at one of these positions")?;
        inputs.push((n.note, view.witness_path(n.position).ok_or("a pool note has no path")?));
    }
    let weight: u64 = inputs.iter().map(|(n, _)| n.value().inner()).sum();
    let tag: Vec<u8> = positions.iter().flat_map(|p| p.to_le_bytes()).collect();
    let salt = poll.is_sealed().then(|| derive_salt(&sk, &poll.id(), &tag));
    let body = build_ballot_with(vote, inputs, &poll, choice, salt.as_ref(), None).map_err(|e| e.to_string())?;
    let reveal = salt.map(|salt| hex::encode(Reveal { ballot: ballot_id(&body), choice, salt }.to_bytes()));
    Ok(serde_json::json!({
        "poll_id": hex::encode(poll.id()),
        "choice": choice,
        "sealed": body[0] == SEALED,
        "weight_sompi": weight.to_string(),
        "notes": positions.len(),
        "ballot_hex": hex::encode(body),
        "reveal_hex": reveal,
    })
    .to_string())
}

#[wasm_bindgen]
pub fn address_of_fvk(fvk_hex: &str) -> Result<String, JsValue> {
    address_of_fvk_str(fvk_hex).map_err(err)
}

pub fn verify_manifest_str(json: &str) -> Result<String, String> {
    let mut m: Manifest = serde_json::from_str(json).map_err(|e| e.to_string())?;
    m.verify()?;
    m.segments.sort_by_key(|s| s.index);
    serde_json::to_string(&m).map_err(|e| e.to_string())
}

/// The page's entry point for [`verify_manifest_str`].
#[wasm_bindgen]
pub fn verify_manifest(json: &str) -> Result<String, JsValue> {
    verify_manifest_str(json).map_err(err)
}

/// Parse and verify the details manifest (`details-v1.json`, see
/// `kaspa_shielded_core::details`): version, network and the chain-files publisher's signature,
/// the same rule as the segment manifest. Returns it as JSON.
pub fn verify_details_manifest_str(json: &str) -> Result<String, String> {
    let m: kaspa_shielded_core::details::DetailsManifest = serde_json::from_str(json).map_err(|e| e.to_string())?;
    m.check(&hex::encode(genesis()))?;
    let sig = m.signature.as_deref().ok_or("details manifest is not signed")?;
    let sig = secp256k1::schnorr::Signature::from_slice(&hex::decode(sig).map_err(|_| "signature is not hex")?).map_err(|e| e.to_string())?;
    let mut unsigned = m.clone();
    unsigned.signature = None;
    let payload = serde_json::to_vec(&unsigned).map_err(|e| e.to_string())?;
    let d: [u8; 32] = Sha256::digest(&payload).into();
    let msg = secp256k1::Message::from_digest(d);
    let secp = secp256k1::Secp256k1::verification_only();
    if !PUBLISHER_KEYS.iter().filter_map(|k| k.parse::<secp256k1::XOnlyPublicKey>().ok()).any(|pk| secp.verify_schnorr(&sig, &msg, &pk).is_ok()) {
        return Err("details manifest signature does not match the publisher key".into());
    }
    serde_json::to_string(&m).map_err(|e| e.to_string())
}

/// The page's entry point for [`verify_details_manifest_str`].
#[wasm_bindgen]
pub fn verify_details_manifest(json: &str) -> Result<String, JsValue> {
    verify_details_manifest_str(json).map_err(err)
}

/// Parse and verify the light manifest (`light-v1.json`, see `kaspa_shielded_core::light`):
/// version, network and the chain-files publisher's signature, as for the segment manifest.
/// Returns it as JSON. A light file stands in for a segment only when its entry names that
/// segment's SHA-256 and end blocks (the page checks).
pub fn verify_light_manifest_str(json: &str) -> Result<String, String> {
    let m: kaspa_shielded_core::light::LightManifest = serde_json::from_str(json).map_err(|e| e.to_string())?;
    if m.zkas_light_files != kaspa_shielded_core::light::LIGHT_MANIFEST_VERSION {
        return Err(format!("unsupported light manifest version {}", m.zkas_light_files));
    }
    if h32_hex(&m.genesis)? != genesis() {
        return Err("light manifest is for another network".into());
    }
    let sig = m.signature.as_deref().ok_or("light manifest is not signed")?;
    let sig = secp256k1::schnorr::Signature::from_slice(&hex::decode(sig).map_err(|_| "signature is not hex")?).map_err(|e| e.to_string())?;
    let d: [u8; 32] = Sha256::digest(m.signing_payload()).into();
    let msg = secp256k1::Message::from_digest(d);
    let secp = secp256k1::Secp256k1::verification_only();
    if !PUBLISHER_KEYS.iter().filter_map(|k| k.parse::<secp256k1::XOnlyPublicKey>().ok()).any(|pk| secp.verify_schnorr(&sig, &msg, &pk).is_ok()) {
        return Err("light manifest signature does not match the publisher key".into());
    }
    serde_json::to_string(&m).map_err(|e| e.to_string())
}

/// The page's entry point for [`verify_light_manifest_str`].
#[wasm_bindgen]
pub fn verify_light_manifest(json: &str) -> Result<String, JsValue> {
    verify_light_manifest_str(json).map_err(err)
}

/// A light block as the segment encoding's [`Block`], with what the light file does not carry
/// set to zero (see `kaspa_shielded_core::light::LightAction::padded`).
fn block_of_light(lb: &kaspa_shielded_core::light::LightBlock) -> Block {
    Block {
        hash: lb.hash.unwrap_or([0u8; 32]),
        blue_score: lb.blue_score,
        daa_score: lb.daa_score,
        timestamp: lb.timestamp,
        coinbase_txid: [0u8; 32],
        outputs: lb.outputs.iter().map(|(r, v, c)| (r.to_vec(), *v, *c)).collect(),
        actions: lb.txs.iter().map(|(_, a)| a.iter().flat_map(|x| x.padded().to_bytes()).collect()).collect(),
        txids: lb.txs.iter().map(|(t, _)| *t).collect(),
    }
}

/// Does a downloaded segment match its manifest entry (size and SHA-256)?
#[wasm_bindgen]
pub fn segment_matches(bytes: &[u8], sha256_hex: &str, size: u64) -> bool {
    bytes.len() as u64 == size && hex::encode(Sha256::digest(bytes)) == sha256_hex
}

// ---------------------------------------------------------------------------------------------
// The wallet
// ---------------------------------------------------------------------------------------------

#[wasm_bindgen]
pub struct Engine {
    db: WalletDb,
    /// The last block ingested (the next page starts after it).
    low: [u8; 32],
    scanned: u64,
    birthday: u64,
    /// Hash every leaf even where a segment's signed frontier could be adopted (tests compare
    /// the two paths). Not persisted; off by default.
    hash_every_leaf: bool,
    /// What the blocks inside the tip margin (seen, not ingested) would do to this wallet, and
    /// their nullifiers (so the mempool preview does not count a just-mined bundle twice).
    unsettled: Preview,
    unsettled_nfs: std::collections::HashSet<[u8; 32]>,
    /// What the node's mempool would do to this wallet.
    mempool: Preview,
    /// The matured anchor (see [`Engine::set_anchor`]): leaf count, block, tree root.
    anchor: Option<(u64, [u8; 32], [u8; 32])>,
    /// Coins a vote depends on staying unspent ([`Engine::set_reserved`]): leaf position and the
    /// DAA score through which it is reserved (`u64::MAX`: until released). Not persisted; the
    /// page sets it again when the engine starts.
    reserved: Vec<(u64, u64)>,
    /// What each recently prepared payment pays, by its transaction id: handed to the wallet
    /// when the payment is submitted (`mark_sent`), so its history row names the recipient and
    /// memo once mined. A few at most: a payment the user did not confirm is simply replaced.
    prepared_known: std::collections::VecDeque<([u8; 32], kaspa_shielded_core::walletdb::KnownDetails)>,
    /// A wallet that is BEHIND has no unsettled-margin preview (that is built only when a page
    /// reaches the margin), so a payment mined while it catches up stayed invisible until the
    /// scan got there. This is walletd's lookahead: the newest [`LOOKAHEAD_DAA`] of the chain
    /// ABOVE the cursor, trial-decrypted block by block into pending in/out. Never ingested,
    /// never spendable, not persisted; an entry stops counting once the scan passes its block,
    /// and the look is emptied when a page reaches the margin (the margin preview takes over).
    look: Lookahead,
}

/// One chain block of a behind wallet's look at the tip (walletd `LookaheadEntry`).
#[derive(Clone)]
struct LookEntry {
    hash: [u8; 32],
    blue_score: u64,
    daa_score: u64,
    preview: Preview,
}

#[derive(Default)]
struct Lookahead {
    entries: std::collections::VecDeque<LookEntry>,
    /// The sink blue score the look last saw: entries `TIP_MARGIN` below it are settled.
    sink: u64,
}

/// How far below the tip (DAA) a behind wallet looks for payments it has not reached yet
/// (walletd `LOOKAHEAD_DAA`, ~1 hour).
pub const LOOKAHEAD_DAA: u64 = 3_600;
/// Blocks in one gateway page (its maximum): the look keeps one page more than the window.
const LOOKAHEAD_PAGE: u64 = 1_000;
/// Witness work a scan receipt may cost at export (Sinsemilla appends: leaves to climb times
/// the live witnesses plus the lagging tree; ~0.1 ms each in wasm). A wallet whose coins are
/// further behind than this is moved without a receipt and scans for itself.
pub const RECEIPT_MAX_APPENDS: u64 = 400_000;

/// Blocks decoded and trial-decrypted per batch (walletd's page size).
const INGEST_CHUNK: usize = 1_000;

/// A spend parked this long (DAA) without its nullifier appearing goes back to the wallet
/// (walletd's PENDING_SPEND_EXPIRY_DAA): the send was lost.
pub const PENDING_SPEND_EXPIRY_DAA: u64 = 3_600;

#[derive(Serialize)]
struct Status {
    low: String,
    scanned: u64,
    birthday: u64,
    leaves: u64,
    balance_sompi: String,
    notes: usize,
    history: usize,
    /// walletd's status fields, same meaning: spendable at the matured anchor, the rest of the
    /// balance maturing, 0-conf in/out (unsettled blocks + mempool), change owed by own sends.
    spendable_sompi: String,
    maturing_sompi: String,
    pending_in_sompi: String,
    pending_out_sompi: String,
    pending_change_sompi: String,
    /// A matured anchor is known: a send can be built.
    spend_ready: bool,
}

#[derive(Serialize)]
struct Ingested {
    ingested: usize,
    low: String,
    scanned: u64,
    /// The page stopped at the tip margin: the wallet is as current as it may be.
    at_margin: bool,
    /// The page's sink blue score (pages only).
    sink_blue_score: u64,
}

fn parse_fvk(fvk_hex: &str) -> Result<[u8; 96], String> {
    let v = hex::decode(fvk_hex.trim()).map_err(|_| "fvk is not hex".to_string())?;
    v.try_into().map_err(|_| "fvk must be 96 bytes".to_string())
}

/// The wallet operations with plain `String` errors: what tests and native callers use. The
/// `#[wasm_bindgen]` methods below are the same calls with JavaScript errors.
impl Engine {
    pub fn create(fvk_hex: &str, boundary_json: &str, birthday: u64) -> Result<Engine, String> {
        let fvk = parse_fvk(fvk_hex)?;
        let b: Boundary = serde_json::from_str(boundary_json).map_err(|e| e.to_string())?;
        let fs = b.frontier()?;
        let mut db = WalletDb::from_fvk(&fvk).ok_or("not a valid full viewing key")?;
        db.apply_frontier(&fs).ok_or("the boundary frontier does not build a tree")?;
        Ok(Engine { db, low: h32_hex(&b.block)?, scanned: b.daa, birthday, hash_every_leaf: false, unsettled: Preview::default(), unsettled_nfs: Default::default(), mempool: Preview::default(), anchor: None, prepared_known: Default::default() , reserved: Vec::new(), look: Lookahead::default() })
    }

    pub fn restore_from(fvk_hex: &str, bytes: &[u8]) -> Result<Engine, String> {
        let fvk = parse_fvk(fvk_hex)?;
        let mut r = Reader { b: bytes, at: 0 };
        if r.take(8)? != CHECKPOINT_MAGIC {
            return Err("not a browser wallet checkpoint".into());
        }
        let low = r.h32()?;
        let scanned = r.u64()?;
        let birthday = r.u64()?;
        let len = r.u64()? as usize;
        let body = r.take(len)?;
        let db = WalletDb::from_checkpoint_fvk(&fvk, body).ok_or("checkpoint does not restore for this key")?;
        Ok(Engine { db, low, scanned, birthday, hash_every_leaf: false, unsettled: Preview::default(), unsettled_nfs: Default::default(), mempool: Preview::default(), anchor: None, prepared_known: Default::default() , reserved: Vec::new(), look: Lookahead::default() })
    }

    /// A wallet adopted from a wallet service's scan receipt (`GET /api/wallet/scan-receipt`)
    /// instead of rescanning from its birthday: what moving a "Public service" wallet onto this
    /// device costs - kilobytes, not a scan of everything since the birthday.
    ///
    /// Checked as walletd's import checks it: every note must pay THIS key and root to the
    /// receipt's frontier (`WalletDb::from_scan_receipt_fvk`, nullifiers recomputed here), and
    /// that frontier - size and root - must be the node's own at the block the receipt resumes
    /// from (`node_boundary_json`, the gateway's `/tree?block=`), at the receipt's DAA. So a
    /// service cannot invent a coin; it can only omit one, which a rescan would show.
    pub fn from_receipt(fvk_hex: &str, receipt: &[u8], node_boundary_json: &str, birthday: u64) -> Result<Engine, String> {
        let fvk = parse_fvk(fvk_hex)?;
        let (db, meta) = WalletDb::from_scan_receipt_fvk(&fvk, genesis(), receipt).ok_or("this receipt is malformed, for another chain, or not this wallet's")?;
        let b: Boundary = serde_json::from_str(node_boundary_json).map_err(|e| e.to_string())?;
        if b.daa != meta.scanned_daa {
            return Err(format!("the node's block is at DAA {}, the receipt resumes at {}", b.daa, meta.scanned_daa));
        }
        let fs = b.frontier()?;
        use kaspa_shielded_core::tree::NoteCommitmentTree;
        let node_anchor = kaspa_shielded_core::tree::GlobalTree::from_state(&fs).map_err(|e| format!("{e:?}"))?.anchor().to_bytes();
        if db.size() != fs.size || db.anchor() != node_anchor {
            return Err("this receipt's commitment tree does not match the chain at the block it resumes from".into());
        }
        Ok(Engine { db, low: h32_hex(&b.block)?, scanned: meta.scanned_daa, birthday, hash_every_leaf: false, unsettled: Preview::default(), unsettled_nfs: Default::default(), mempool: Preview::default(), anchor: None, prepared_known: Default::default() , reserved: Vec::new(), look: Lookahead::default() })
    }

    /// See [`Engine::hash_every_leaf`].
    pub fn set_hash_every_leaf(&mut self, on: bool) {
        self.hash_every_leaf = on;
    }

    /// Ingest segment `index` (whose manifest `from` block is `from_block_hex`) from its first
    /// block after this wallet's cursor, so a segment already partly ingested resumes exactly.
    /// Refused unless the cursor IS `from` or a block inside the segment: a segment the wallet
    /// has passed, or one that does not continue it, would otherwise be ingested twice.
    pub fn segment(&mut self, bytes: &[u8], index: u64, from_block_hex: &str, to_boundary_json: &str) -> Result<String, String> {
        let blocks = parse_segment(bytes, index)?;
        let from = h32_hex(from_block_hex)?;
        let to: Boundary = serde_json::from_str(to_boundary_json).map_err(|e| format!("segment end: {e}"))?;
        let to_block = h32_hex(&to.block)?;
        let start = if self.low == from {
            0
        } else {
            match blocks.iter().position(|b| b.hash == self.low) {
                Some(i) => i + 1,
                None => return Err("this segment does not continue the wallet's cursor".into()),
            }
        };
        // A wallet holding no note needs its tree exact only at the end, and the segment's signed
        // `to` frontier IS the tree there: skip hashing (~60% of a scan) and adopt it. The leaves
        // are kept, so a note found inside the segment — or a segment not ingested to its end —
        // rebuilds the tree from them instead.
        let skip = !self.hash_every_leaf && (self.db.slice_roots_len() > 0 || (self.db.notes().is_empty() && self.db.pending_spends().is_empty()));
        self.db.set_borrow_tree(skip);
        let res = self.ingest(&blocks[start..], None);
        self.db.set_borrow_tree(false);
        if !self.db.tree_is_valid() {
            let adopted = self.low == to_block && to.frontier().is_ok_and(|fs| self.db.adopt_tip_frontier(&fs));
            if !adopted && !self.db.rebuild_tree_from_leaves() {
                return Err("the wallet tree could not be rebuilt after a segment".into());
            }
            self.db.compact_if_holding_nothing();
        }
        let n = res?;
        self.roll_base_at(&to, &to_block);
        serde_json::to_string(&Ingested { ingested: n, low: self.low(), scanned: self.scanned, at_margin: false, sink_blue_score: 0 }).map_err(|e| e.to_string())
    }

    /// Ingest a light segment file (`kaspa_shielded_core::light`), or report that this wallet
    /// needs the full segment: when an action in it may be a note to this wallet (the light
    /// filter), carries a nullifier prefix of one of its notes, or a coinbase output pays one of
    /// its addresses, nothing is ingested and the answer is `{"needs_full": true}` — the page then
    /// fetches the full segment from the same mirrors and calls [`Engine::segment`]. So the
    /// light path ingests only segments in which this wallet is neither paid nor spends, and the
    /// mirror learns no more than which segments the wallet downloaded whole.
    pub fn segment_light(&mut self, bytes: &[u8], index: u64, from_block_hex: &str, to_boundary_json: &str) -> Result<String, String> {
        use kaspa_shielded_core::light::LightSegment;
        let seg = LightSegment::parse(bytes, &genesis(), index)?;
        let from = h32_hex(from_block_hex)?;
        let to: Boundary = serde_json::from_str(to_boundary_json).map_err(|e| format!("segment end: {e}"))?;
        let to_block = h32_hex(&to.block)?;
        // A light file names only every KEEP_EVERY-th block: the cursor must be its start or one
        // of those (else the full segment, which names every block, continues it).
        let start = if self.low == from {
            0
        } else {
            match (0..seg.len()).find(|&i| seg.keeps_hash(i) && seg.block(i).and_then(|b| b.hash) == Some(self.low)) {
                Some(i) => i + 1,
                None => return Err("this segment does not continue the wallet's cursor".into()),
            }
        };
        let lbs = (start..seg.len()).map(|i| seg.block(i).ok_or_else(|| format!("light block {i} unreadable"))).collect::<Result<Vec<_>, _>>()?;
        if seg.block(seg.len().saturating_sub(1)).and_then(|b| b.hash) != Some(to_block) {
            return Err("light segment does not end at the segment's last block".into());
        }
        let padded: Vec<CompactActionRecord> = lbs.iter().flat_map(|b| b.padded_records().into_iter().flatten()).collect();
        let own_payout = lbs.iter().any(|b| b.outputs.iter().any(|(r, _, _)| self.db.is_coinbase_recipient(r)));
        if own_payout || !self.db.light_hits(&padded, None).is_empty() {
            return Ok(serde_json::json!({ "needs_full": true }).to_string());
        }
        drop(padded);
        let blocks: Vec<Block> = lbs.iter().map(block_of_light).collect();
        drop(lbs);
        let skip = !self.hash_every_leaf && (self.db.slice_roots_len() > 0 || (self.db.notes().is_empty() && self.db.pending_spends().is_empty()));
        self.db.set_borrow_tree(skip);
        let res = self.ingest_with(&blocks, None, true);
        self.db.set_borrow_tree(false);
        if !self.db.tree_is_valid() {
            let adopted = self.low == to_block && to.frontier().is_ok_and(|fs| self.db.adopt_tip_frontier(&fs));
            if !adopted && !self.db.rebuild_tree_from_leaves() {
                return Err("the wallet tree could not be rebuilt after a segment".into());
            }
            self.db.compact_if_holding_nothing();
        }
        let n = res?;
        self.roll_base_at(&to, &to_block);
        serde_json::to_string(&Ingested { ingested: n, low: self.low(), scanned: self.scanned, at_margin: false, sink_blue_score: 0 }).map_err(|e| e.to_string())
    }

    /// At a signed segment end, with slice roots: drop the leaves behind, keeping the notes'
    /// in-slice siblings (`WalletDb::rebase_freezing_notes`). Refusals leave the wallet as it was.
    fn roll_base_at(&mut self, to: &Boundary, to_block: &[u8; 32]) {
        if self.db.slice_roots_len() == 0 || &self.low != to_block || !self.db.tree_is_valid() {
            return;
        }
        if let Ok(fs) = to.frontier() {
            let _ = self.db.rebase_freezing_notes(&fs);
        }
    }

    /// Skip a published segment with its probe file (`kaspa_shielded_core::light::Probe`): when
    /// nothing in it is for this wallet and every note it holds is witnessed from its slice, adopt
    /// the segment's signed end frontier and answer `{"jumped": true, ...}`; otherwise change
    /// nothing and answer `{"needs_light": true}` (the page reads the light or full segment).
    pub fn probe_segment(&mut self, bytes: &[u8], index: u64, from_block_hex: &str, to_boundary_json: &str) -> Result<String, String> {
        let probe = kaspa_shielded_core::light::Probe::parse(bytes, &genesis(), index)?;
        let from = h32_hex(from_block_hex)?;
        let to: Boundary = serde_json::from_str(to_boundary_json).map_err(|e| format!("segment end: {e}"))?;
        let to_block = h32_hex(&to.block)?;
        if self.low != from || probe.last_hash != to_block || probe.last_daa != to.daa {
            return Ok(serde_json::json!({ "needs_light": true }).to_string());
        }
        if !self.db.probe_is_clean(&probe) {
            return Ok(serde_json::json!({ "needs_light": true }).to_string());
        }
        let fs = to.frontier()?;
        if let Err(why) = self.db.jump_to_frontier(&fs, probe.leaves, probe.last_daa) {
            return Ok(serde_json::json!({ "needs_light": true, "why": why }).to_string());
        }
        self.low = to_block;
        self.scanned = probe.last_daa;
        Ok(serde_json::json!({ "jumped": true, "low": self.low(), "scanned": self.scanned }).to_string())
    }

    /// Take the signed slice roots (`slices-v1.json`), checked against the newest signed segment
    /// frontier `newest_to_json`. Returns how many roots the wallet now uses.
    pub fn slice_roots_from(&mut self, manifest_json: &str, newest_to_json: &str) -> Result<u32, String> {
        use kaspa_shielded_core::slices::{check_roots_against_frontier, node_from_bytes, SlicesManifest, SLICES_MANIFEST_VERSION, SLICE_LEVEL};
        let m: SlicesManifest = serde_json::from_str(manifest_json).map_err(|e| e.to_string())?;
        if m.zkas_slices != SLICES_MANIFEST_VERSION || m.slice_level != SLICE_LEVEL || h32_hex(&m.genesis)? != genesis() {
            return Err("slices manifest for another version, size or network".into());
        }
        let sig = m.signature.as_deref().ok_or("slices manifest is not signed")?;
        let sig = secp256k1::schnorr::Signature::from_slice(&hex::decode(sig).map_err(|_| "signature is not hex")?).map_err(|e| e.to_string())?;
        let d: [u8; 32] = Sha256::digest(m.signing_payload()).into();
        let msg = secp256k1::Message::from_digest(d);
        let secp = secp256k1::Secp256k1::verification_only();
        if !PUBLISHER_KEYS.iter().filter_map(|k| k.parse::<secp256k1::XOnlyPublicKey>().ok()).any(|pk| secp.verify_schnorr(&sig, &msg, &pk).is_ok()) {
            return Err("slices manifest signature does not match the publisher key".into());
        }
        let roots = m.roots().ok_or("a slice root is not hex")?;
        let to: Boundary = serde_json::from_str(newest_to_json).map_err(|e| e.to_string())?;
        let fs = to.frontier()?;
        if (roots.len() as u64) << SLICE_LEVEL > fs.size {
            return Err("slice roots past the newest signed frontier".into());
        }
        let nodes = roots.iter().map(node_from_bytes).collect::<Option<Vec<_>>>().ok_or("a slice root is not a tree node")?;
        match check_roots_against_frontier(&nodes, SLICE_LEVEL, &fs) {
            Ok(n) if n > 0 || roots.is_empty() => {}
            _ => return Err("slice roots disagree with the signed frontier".into()),
        }
        if !self.db.set_slice_roots(roots) {
            return Err("these roots do not extend the ones this wallet holds".into());
        }
        Ok(self.db.slice_roots_len() as u32)
    }

    /// The snapshot block (hex) of a poll or roll definition when this wallet must be handed the
    /// tree state there ([`Engine::remember_anchor`]): its base has passed the snapshot and some of
    /// its notes are witnessed from their slices. `None` otherwise.
    pub fn snapshot_block_needed(&self, def_hex: &str) -> Option<String> {
        if self.db.frozen_count() == 0 {
            return None;
        }
        let (block, leaves) = match self.vote_poll(def_hex) {
            Ok(p) => (p.snapshot_block, p.snapshot_leaves),
            Err(_) => {
                let r = self.vote_roll(def_hex).ok()?;
                (r.snapshot_block, r.snapshot_leaves)
            }
        };
        (leaves < self.db.leaf_span().0).then(|| hex::encode(block))
    }

    /// The tree state at an older anchor (the gateway's `/tree?block=` answer), for witnesses of
    /// notes kept as slices there. A wrong one only fails those witnesses' root checks.
    pub fn remember_anchor_json(&mut self, boundary_json: &str) -> Result<(), String> {
        let b: Boundary = serde_json::from_str(boundary_json).map_err(|e| e.to_string())?;
        self.db.remember_anchor(b.frontier()?);
        Ok(())
    }

    /// Ingest a gateway page fetched with `after=low()`. Stops at the tip margin.
    pub fn page(&mut self, bytes: &[u8]) -> Result<String, String> {
        self.page_until(bytes, None)
    }

    /// [`Engine::page`], ingesting only up to and including the block `stop` when the page holds
    /// it: parallel page streams each end exactly where the next one starts.
    pub fn page_until(&mut self, bytes: &[u8], stop: Option<[u8; 32]>) -> Result<String, String> {
        let (sink, reorged, mut blocks) = parse_page(bytes)?;
        if let Some(stop) = stop {
            if let Some(i) = blocks.iter().position(|b| b.hash == stop) {
                blocks.truncate(i + 1);
            }
        }
        if reorged {
            return Err("reorged: the cursor is no longer on the selected chain".into());
        }
        let limit = sink.saturating_sub(TIP_MARGIN);
        let n = self.ingest(&blocks, Some(limit))?;
        let at_margin = n < blocks.len() || blocks.is_empty();
        // The blocks inside the margin are not ingested (a reorg may still replace them), but
        // what they pay this wallet is shown at once, as walletd shows it: a trial-decrypt that
        // changes nothing. Without it a payment stayed invisible for its first ~200 blocks.
        if at_margin {
            let mut pv = Preview::default();
            let mut nfs = std::collections::HashSet::new();
            for b in &blocks[n..] {
                let (cb, compact) = decode(b).map_err(|e| format!("block {}: {e}", hex::encode(b.hash)))?;
                let cbp: Vec<_> = cb.iter().map(|(d, v, _)| (d.clone(), *v)).collect();
                pv.add(self.db.preview_block_compact(&cbp, &compact));
                nfs.extend(compact.iter().flatten().map(|r| r.nullifier));
            }
            self.unsettled = pv;
            self.unsettled_nfs = nfs;
            // A send whose nullifier never appeared within the expiry was lost: its notes return.
            self.db.reclaim_expired(self.scanned, PENDING_SPEND_EXPIRY_DAA);
            // The margin preview covers these blocks now: the look would count them twice.
            self.look.entries.clear();
        } else {
            // Behind (a whole page ingested, more to come): what the margin and the mempool showed
            // when the wallet was last at the tip is stale, and some of it is ingested now — counted
            // in the balance AND as pending. Both are taken again at the tip (walletd drops its
            // mempool figure the same way); meanwhile the look shows what is arriving.
            self.unsettled = Preview::default();
            self.unsettled_nfs.clear();
            self.mempool = Preview::default();
        }
        serde_json::to_string(&Ingested { ingested: n, low: self.low(), scanned: self.scanned, at_margin, sink_blue_score: sink }).map_err(|e| e.to_string())
    }

    /// What the look adds to pending in/out now: the blocks the scan has not ingested yet.
    fn look_pending(&self) -> Preview {
        let mut p = Preview::default();
        for e in self.look.entries.iter().filter(|e| e.daa_score > self.scanned) {
            p.add(e.preview);
        }
        p
    }

    /// Where the next look resumes: the newest held block that is settled (`TIP_MARGIN` below
    /// the sink last seen), or `None` to place a fresh start (walletd `lookahead_resume`).
    pub fn look_resume(&self) -> Option<String> {
        let settled = self.look.sink.checked_sub(TIP_MARGIN)?;
        self.look.entries.iter().rev().find(|e| e.blue_score <= settled && e.hash != [0u8; 32]).map(|e| hex::encode(e.hash))
    }

    /// Fold in a gateway page the page read with `after=after_hex` for the look (walletd
    /// `lookahead_apply`). When `after` is a block the look holds, what followed it is replaced
    /// by the page; otherwise (a fresh start, or the wallet ingested past it) the page replaces
    /// everything. Blocks already held keep their preview (matched by hash, so a reorged block
    /// is never reused); new ones are trial-decrypted. Nothing is ingested: the tree, the
    /// cursor, the balance and the spendable amount are untouched. Then every block the scan has
    /// ingested, and every block older than the window below `tip_daa`, is dropped.
    pub fn look_page(&mut self, bytes: &[u8], after_hex: &str, tip_daa: u64) -> Result<String, String> {
        let (sink, reorged, blocks) = parse_page(bytes)?;
        if reorged {
            self.look.entries.clear();
            return Ok(serde_json::json!({ "reorged": true, "blocks": 0, "held": 0 }).to_string());
        }
        let after = h32_hex(after_hex)?;
        let mut known: std::collections::HashMap<[u8; 32], Preview> = self.look.entries.iter().map(|e| (e.hash, e.preview)).collect();
        match self.look.entries.iter().position(|e| e.hash == after) {
            Some(i) => self.look.entries.truncate(i + 1),
            None => self.look.entries.clear(),
        }
        if sink > 0 {
            self.look.sink = sink;
        }
        for b in &blocks {
            let preview = match known.remove(&b.hash) {
                Some(p) if b.hash != [0u8; 32] => p,
                // Already ingested: it counts for nothing, and is kept only as a resume point.
                _ if b.daa_score <= self.scanned => Preview::default(),
                _ => {
                    let (cb, compact) = decode(b).map_err(|e| format!("block {}: {e}", hex::encode(b.hash)))?;
                    let cbp: Vec<_> = cb.iter().map(|(d, v, _)| (d.clone(), *v)).collect();
                    self.db.preview_block_compact(&cbp, &compact)
                }
            };
            self.look.entries.push_back(LookEntry { hash: b.hash, blue_score: b.blue_score, daa_score: b.daa_score, preview });
        }
        let floor = self.scanned;
        let oldest = tip_daa.saturating_sub(LOOKAHEAD_DAA + LOOKAHEAD_PAGE);
        // The newest ingested-or-old entry stays as the resume point; the rest below it carries
        // no pending value.
        if let Some(i) = self.look.entries.iter().rposition(|e| e.daa_score <= floor || e.daa_score < oldest) {
            self.look.entries.drain(..i);
            // Kept only to resume from: a block that old is no longer "just arrived".
            if let Some(e) = self.look.entries.front_mut() {
                e.preview = Preview::default();
            }
        }
        // Behind, the mempool figure is stale (walletd d0ed6810): a transaction mined since would
        // be counted by the look and the mempool both. It is taken again at the tip.
        self.mempool = Preview::default();
        let p = self.look_pending();
        Ok(serde_json::json!({
            "reorged": false,
            "blocks": blocks.len(),
            "last": blocks.last().map(|b| hex::encode(b.hash)),
            "full": blocks.len() as u64 >= LOOKAHEAD_PAGE,
            "sink": sink,
            "held": self.look.entries.len(),
            "pending_in_sompi": p.incoming.to_string(),
            "pending_out_sompi": p.outgoing.to_string(),
        })
        .to_string())
    }

    /// Forget the look (the wallet reached the tip, or the page stopped it).
    pub fn look_clear(&mut self) {
        self.look.entries.clear();
    }

    /// This wallet's scan as a portable receipt, in exactly the shape walletd's
    /// `GET /api/wallet/scan-receipt` answers (`WalletDb::to_scan_receipt`): the notes, a live
    /// witness for each and the tree frontier at the cursor, resuming at `scanned()` from block
    /// `low()`. What moving a wallet out of this browser costs instead of a rescan from its
    /// birthday. Nothing secret is in it (no nullifiers, no key).
    ///
    /// The witnesses are climbed to the tip of what was ingested first; that costs one
    /// Sinsemilla append per leaf per live witness, so a wallet further behind than
    /// [`RECEIPT_MAX_APPENDS`] answers an error, as does a coin witnessed only from its slice
    /// (no leaf stream to build a witness from): the target then scans for itself.
    pub fn scan_receipt(&mut self) -> Result<String, String> {
        if self.db.notes().is_empty() && self.db.pending_spends().is_empty() {
            self.db.compact_if_holding_nothing();
        }
        let size = self.db.size();
        let upto = self.db.witnessed_upto().max(self.db.base_size());
        if upto < size {
            let work = (size - upto).saturating_mul(self.db.notes().len() as u64 + 1);
            if work > RECEIPT_MAX_APPENDS {
                return Err(format!("the coins' witnesses are {} leaves behind; too far to climb for a receipt", size - upto));
            }
            self.db.advance_witnesses(size);
        }
        while let Some(p) = self.db.next_note_needing_witness() {
            if !self.db.install_witness(p, size) {
                break;
            }
        }
        let bytes = self.db.to_scan_receipt(genesis(), self.scanned)?;
        Ok(serde_json::json!({
            "receipt": hex::encode(&bytes),
            "bytes": bytes.len(),
            "notes": self.db.notes().len(),
            "scannedDaa": self.scanned,
            "anchorLeaves": size,
            "lowBlock": self.low(),
            "genesis": hex::encode(genesis()),
        })
        .to_string())
    }
}

#[wasm_bindgen]
impl Engine {
    /// A new wallet watching `fvk_hex`, starting at a manifest segment boundary (`from` of the
    /// segment the birthday falls in: its frontier and block). `birthday` is kept for status.
    #[wasm_bindgen(constructor)]
    pub fn new(fvk_hex: &str, boundary_json: &str, birthday: u64) -> Result<Engine, JsValue> {
        Engine::create(fvk_hex, boundary_json, birthday).map_err(err)
    }

    /// A wallet restored from `checkpoint()` bytes.
    pub fn restore(fvk_hex: &str, bytes: &[u8]) -> Result<Engine, JsValue> {
        Engine::restore_from(fvk_hex, bytes).map_err(err)
    }

    /// A wallet adopted from a wallet service's scan receipt (see [`Engine::from_receipt`]).
    pub fn adopt_receipt(fvk_hex: &str, receipt: &[u8], node_boundary_json: &str, birthday: u64) -> Result<Engine, JsValue> {
        Engine::from_receipt(fvk_hex, receipt, node_boundary_json, birthday).map_err(err)
    }

    /// Everything needed to resume: kept by the page (IndexedDB) and given to `restore`.
    pub fn checkpoint(&self) -> Vec<u8> {
        let body = self.db.to_checkpoint();
        let mut out = Vec::with_capacity(body.len() + 64);
        out.extend_from_slice(CHECKPOINT_MAGIC);
        out.extend_from_slice(&self.low);
        out.extend_from_slice(&self.scanned.to_le_bytes());
        out.extend_from_slice(&self.birthday.to_le_bytes());
        out.extend_from_slice(&(body.len() as u64).to_le_bytes());
        out.extend_from_slice(&body);
        out
    }

    pub fn low(&self) -> String {
        hex::encode(self.low)
    }

    pub fn scanned(&self) -> u64 {
        self.scanned
    }

    /// See [`Engine::segment`].
    pub fn ingest_segment(&mut self, bytes: &[u8], index: u64, from_block_hex: &str, to_boundary_json: &str) -> Result<String, JsValue> {
        self.segment(bytes, index, from_block_hex, to_boundary_json).map_err(err)
    }

    /// See [`Engine::page`].
    /// [`Engine::probe_segment`].
    pub fn ingest_probe_segment(&mut self, bytes: &[u8], index: u64, from_block_hex: &str, to_boundary_json: &str) -> Result<String, JsValue> {
        self.probe_segment(bytes, index, from_block_hex, to_boundary_json).map_err(err)
    }

    /// [`Engine::slice_roots_from`].
    pub fn set_slice_roots(&mut self, manifest_json: &str, newest_to_json: &str) -> Result<u32, JsValue> {
        self.slice_roots_from(manifest_json, newest_to_json).map_err(err)
    }

    /// [`Engine::snapshot_block_needed`].
    pub fn snapshot_needs_state(&self, def_hex: &str) -> Option<String> {
        self.snapshot_block_needed(def_hex)
    }

    /// [`Engine::remember_anchor_json`].
    pub fn remember_anchor(&mut self, boundary_json: &str) -> Result<(), JsValue> {
        self.remember_anchor_json(boundary_json).map_err(err)
    }

    /// [`Engine::segment_light`]: a light segment, or `{"needs_full": true}`.
    pub fn ingest_light_segment(&mut self, bytes: &[u8], index: u64, from_block_hex: &str, to_boundary_json: &str) -> Result<String, JsValue> {
        self.segment_light(bytes, index, from_block_hex, to_boundary_json).map_err(err)
    }

    pub fn ingest_page(&mut self, bytes: &[u8]) -> Result<String, JsValue> {
        self.page(bytes).map_err(err)
    }

    /// [`Engine::ingest_page`] up to and including block `stop_hex` (the whole page when absent).
    pub fn ingest_page_until(&mut self, bytes: &[u8], stop_hex: &str) -> Result<String, JsValue> {
        let stop: [u8; 32] = hex::decode(stop_hex.trim()).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| err("stop must be a 32-byte block hash"))?;
        self.page_until(bytes, Some(stop)).map_err(err)
    }

    /// A gateway page read for the look at the tip (see [`Engine::look_page`]).
    pub fn lookahead_page(&mut self, bytes: &[u8], after_hex: &str, tip_daa: u64) -> Result<String, JsValue> {
        self.look_page(bytes, after_hex, tip_daa).map_err(err)
    }

    /// Where the next look resumes (see [`Engine::look_resume`]).
    pub fn lookahead_resume(&self) -> Option<String> {
        self.look_resume()
    }

    pub fn lookahead_clear(&mut self) {
        self.look_clear();
    }

    /// This wallet's scan receipt (see [`Engine::scan_receipt`]), JSON as walletd answers it.
    pub fn export_receipt(&mut self) -> Result<String, JsValue> {
        self.scan_receipt().map_err(err)
    }

    /// This wallet's tree frontier at `low()`, as the gateway's /tree answers it — for the
    /// check against the node. Undefined while the wallet holds no tree of its own.
    pub fn tip_frontier(&self) -> Option<String> {
        let fs = self.db.tip_frontier_state()?;
        serde_json::to_string(&serde_json::json!({
            "block": self.low(),
            "size": fs.size,
            "leaf": fs.leaf.map(hex::encode),
            "ommers": fs.ommers.iter().map(hex::encode).collect::<Vec<_>>(),
        }))
        .ok()
    }

    /// This wallet's history in walletd's `/api/wallet/history` shape, newest first, so the app's
    /// history view reads it unchanged, recipients and per-address breakdown included.
    pub fn history(&self, limit: u32, offset: u32) -> String {
        use kaspa_shielded_core::walletdb::HistoryKind;
        const SOMPI_PER_ZKAS: f64 = 100_000_000.0;
        let all = self.db.history();
        let rows: Vec<serde_json::Value> = all
            .iter()
            .rev()
            .skip(offset as usize)
            .take((limit as usize).clamp(1, 5_000))
            .map(|h| {
                serde_json::json!({
                    "kind": match h.kind { HistoryKind::Coinbase => "coinbase", HistoryKind::Received => "received", HistoryKind::Sent => "sent" },
                    "txid": hex::encode(h.txid),
                    "daaScore": h.daa_score,
                    "timestamp": h.timestamp_ms,
                    "amountSompi": h.amount,
                    "amountSompiExact": h.amount.to_string(),
                    "amountZkas": h.amount as f64 / SOMPI_PER_ZKAS,
                    "amountKind": if h.amount_is_net_outflow { "netOutflow" } else { "paid" },
                    "feeSompi": h.fee,
                    "feeSompiExact": h.fee.to_string(),
                    "feeKnown": h.fee_known,
                    "recipient": h.recipient.map(|r| addr_string(&r)),
                    "memo": (!h.memo.is_empty()).then(|| String::from_utf8_lossy(&h.memo).into_owned()),
                    "vote": kaspa_shielded_core::vote::chunk_label(&h.memo).map(|(k, p)| serde_json::json!({ "kind": k.name(), "poll": hex::encode(p) })),
                    "credits": h.credits.iter().map(|c| serde_json::json!({
                        "recipient": addr_string(&c.recipient),
                        // Which of this wallet's addresses was paid (its index, as walletd's
                        // history says it): null for a sent row's payee.
                        "index": if h.kind == HistoryKind::Sent { None } else { self.db.address_index_of(&c.recipient) },
                        "amountSompi": c.value,
                        "amountSompiExact": c.value.to_string(),
                        "amountZkas": c.value as f64 / SOMPI_PER_ZKAS,
                        "memo": (!c.memo.is_empty()).then(|| String::from_utf8_lossy(&c.memo).into_owned()),
                    })).collect::<Vec<_>>(),
                })
            })
            .collect();
        serde_json::json!({ "recoverableHistory": true, "total": all.len(), "rows": rows }).to_string()
    }

    /// The mempool's shielded bundles (hex payloads, from the gateway's `/mempool`): what they
    /// would do to this wallet once mined. Bundles already counted from the unsettled blocks
    /// are skipped, so a payment crossing from mempool to block is counted once.
    pub fn set_mempool(&mut self, payloads_json: &str) -> Result<(), String> {
        let list: Vec<String> = serde_json::from_str(payloads_json).map_err(|e| e.to_string())?;
        let mut pv = Preview::default();
        for h in list {
            let Ok(bytes) = hex::decode(h.trim()) else { continue };
            let Ok(b) = kaspa_shielded_core::bundle::ShieldedBundle::from_bytes_at(&bytes, true).or_else(|_| kaspa_shielded_core::bundle::ShieldedBundle::from_bytes(&bytes)) else { continue };
            if b.actions.iter().any(|a| self.unsettled_nfs.contains(&a.nullifier)) {
                continue;
            }
            let p = self.db.preview_block(&[], &[&b]);
            pv.add(p);
            // The whole pending transaction is here, memo included: keep what it says to this
            // wallet for the history row written at ingest (the browser never fetches full
            // transactions). Every wallet reads the whole mempool, so this reveals nothing.
            if p.incoming > 0 || p.outgoing > 0 {
                self.db.learn_from_pending_bundle(&b, None);
            }
        }
        self.mempool = pv;
        Ok(())
    }

    /// The matured anchor: the node's tree frontier at a chain block deep enough that a spend
    /// rooted there is final when mined (the gateway's `/tree?below=<tip - margin>`). Notes
    /// below its leaf count are spendable; the rest are maturing. Witnesses are advanced to it
    /// here, a little at a time, so a send is a lookup.
    /// Take `boundary_json` as the matured anchor. Returns why not, if not: "ahead" (beyond what
    /// this wallet has ingested) or "below_base" (below the leaves it holds); the last anchor stays.
    pub fn set_anchor(&mut self, boundary_json: &str) -> Result<Option<String>, String> {
        let b: Boundary = serde_json::from_str(boundary_json).map_err(|e| e.to_string())?;
        let fs = b.frontier()?;
        if fs.size > self.db.size() {
            return Ok(Some("ahead".into()));
        }
        if fs.size < self.db.base_size() {
            return Ok(Some("below_base".into()));
        }
        let gt = kaspa_shielded_core::tree::GlobalTree::from_state(&fs).map_err(|e| format!("{e:?}"))?;
        let root = gt.frontier().root().to_bytes();
        let block = h32_hex(&b.block)?;
        // Taking the anchor no longer advances the coins' witnesses to it. That climb is every
        // leaf since the wallet last ran, three Sinsemilla appends each (~0.3 ms in wasm): 113 s
        // for a wallet back after two days (3 Nov), all of it inside this call, with the worker
        // blocked and the wallet "up to date" but unable to spend. Which coins are spendable
        // does not depend on the witnesses; they now climb in bounded steps
        // (`advance_witnesses_step`), and a payment made before they arrive takes the batch path.
        self.anchor = Some((fs.size, block, root));
        Ok(None)
    }

    /// Build (or extend) the wallet's spend index, the subtree cache, for at most `budget_ms`;
    /// returns true once it covers the anchor. With it a payment's witnesses are O(tree depth)
    /// lookups: without it the first payment after time away rebuilt every coin's witness
    /// over every leaf since (69 s of proving in the browser after two days away, 3 Nov). One
    /// hash per leaf, resumable, so it runs in slices between tip polls and never holds the
    /// worker for long. A wallet with no coins has nothing to index.
    pub fn build_spend_index_step(&mut self, budget_ms: f64) -> bool {
        let Some((size, _, _)) = self.anchor else { return false };
        if self.db.notes().is_empty() || self.db.subtree_cache_failed() {
            return false;
        }
        if self.db.subtree_cache_ready(size) {
            return true;
        }
        let start = kaspa_shielded_core::clock::Instant::now();
        self.db.build_subtree_cache_until(|| start.elapsed().as_secs_f64() * 1000.0 > budget_ms);
        self.db.subtree_cache_ready(size)
    }

    /// Counts only, for the diagnostic log: where the tree, its base and the anchor are, and how
    /// many leaves the oldest coin not yet under the anchor still needs (0: all spendable).
    pub fn anchor_debug(&self) -> String {
        let a = self.anchor.map(|(s, _, _)| s).unwrap_or(0);
        let waiting = self.db.notes().iter().filter(|n| n.position >= a).map(|n| n.position + 1 - a).min().unwrap_or(0);
        serde_json::json!({ "tree": self.db.size(), "base": self.db.base_size(), "anchor": a, "unmatured_needs": waiting, "notes": self.db.notes().len() }).to_string()
    }

    fn spendable(&self) -> u128 {
        match self.anchor {
            Some((s, _, _)) => self.db.notes().iter().filter(|n| n.position < s).map(|n| n.value() as u128).sum(),
            None => 0,
        }
    }

    /// Tell the engine which coins a vote depends on: a ballot in a poll that holds its coins, or
    /// a registration on a voter roll, stops counting when one of its coins is spent.
    /// `reserved_json` = `[{position, until_daa}]` (`until_daa` null: until the page releases it).
    /// Payments, merges and the fees of vote transactions then leave these coins alone;
    /// a payment that cannot be made without them fails with an error that starts with
    /// [`RESERVED_ERROR`], and is made anyway when its options say `spend_reserved`.
    pub fn set_reserved(&mut self, reserved_json: &str) -> Result<(), String> {
        #[derive(Deserialize)]
        struct R {
            position: u64,
            until_daa: Option<u64>,
        }
        let list: Vec<R> = serde_json::from_str(reserved_json).map_err(|e| format!("bad reservations: {e}"))?;
        self.reserved = list.into_iter().map(|r| (r.position, r.until_daa.unwrap_or(u64::MAX))).collect();
        Ok(())
    }

    /// Build and prove a payment of `amount` sompi to `to` (a `zkas:` address) from this
    /// wallet's matured notes, rooted at the matured anchor. `sk_hex` is the wallet's 32-byte
    /// spending key; it is used for this call only. Returns the bundle to submit, the leaf
    /// positions it spends and the fee. Nothing is marked spent until [`Engine::mark_sent`].
    pub fn prepare_send(&mut self, sk_hex: &str, to: &str, amount: u64, memo: &str) -> Result<String, String> {
        let payees = serde_json::json!([{ "to": to, "amount_sompi": amount.to_string(), "memo": memo }]).to_string();
        self.prepare_payment(sk_hex, &payees, "{}")
    }

    /// The general form of [`Engine::prepare_send`]: several payees in one transaction
    /// (`payees_json` = `[{to, amount_sompi, memo}]`), or a consolidation (`opts.consolidate`:
    /// no payees; the wallet's settled coins merged into one, paid to itself), with
    /// `opts.recoverable` (default true) choosing whether the payment can be read back from
    /// the seed (false = the wallet's "private sends"). Returns the same shape as prepare_send,
    /// plus `merged` (coins merged) for a consolidation.
    pub fn prepare_payment(&mut self, sk_hex: &str, payees_json: &str, opts_json: &str) -> Result<String, String> {
        use zkas_wallet_engine::payment::{max_payees_per_tx, max_spends_per_tx, min_relay_fee_for_actions, select_spend_count, single_note_target, spend_order_key, DEFAULT_FEE_SOMPI};
        #[derive(Deserialize)]
        struct PayeeIn {
            to: String,
            amount_sompi: String,
            #[serde(default)]
            memo: String,
        }
        #[derive(Deserialize, Default)]
        struct Opts {
            #[serde(default)]
            consolidate: bool,
            recoverable: Option<bool>,
            /// Spend coins a vote depends on ([`Engine::set_reserved`]) if the payment needs them.
            #[serde(default)]
            spend_reserved: bool,
        }
        let opts: Opts = serde_json::from_str(opts_json).map_err(|e| format!("bad options: {e}"))?;
        let recoverable = opts.recoverable.unwrap_or(true);
        if self.db.poisoned() {
            return Err("this wallet received inconsistent chain data; it is being rebuilt".into());
        }
        let (s, block, root) = self.anchor.ok_or("the wallet is still finding a settled point in the chain to pay from; try again in a moment")?;
        // Finish the spend index first if the background slices have not: what is left costs one
        // hash per leaf, never more than the batch rebuild below would (which would be thrown away
        // after this payment), and every later payment then witnesses in O(depth).
        if !self.db.notes().is_empty() && !self.db.subtree_cache_ready(s) && !self.db.subtree_cache_failed() {
            self.db.build_subtree_cache_until(|| false);
        }
        let sk: [u8; 32] = hex::decode(sk_hex.trim()).ok().and_then(|v| v.try_into().ok()).ok_or("the spending key must be 32 bytes of hex")?;
        let owner = WalletDb::from_seed(sk).ok_or("not a valid spending key")?;
        if owner.my_address_bytes() != self.db.my_address_bytes() {
            return Err("this key does not belong to this wallet".into());
        }
        let parse_addr = |to: &str| -> Result<[u8; 43], String> {
            let addr = kaspa_addresses::Address::try_from(to.trim()).map_err(|e| format!("not a ZKAS address: {e}"))?;
            if addr.version != kaspa_addresses::Version::ShieldedOrchard || addr.prefix != kaspa_addresses::Prefix::Mainnet {
                return Err("not a mainnet ZKAS address".into());
            }
            addr.payload.as_slice().try_into().map_err(|_| "address payload is not 43 bytes".to_string())
        };
        let mut payees: Vec<([u8; 43], u64, [u8; 512])> = Vec::new();
        if !opts.consolidate {
            let list: Vec<PayeeIn> = serde_json::from_str(payees_json).map_err(|e| format!("bad payees: {e}"))?;
            if list.is_empty() {
                return Err("no payee".into());
            }
            if list.len() > max_payees_per_tx() {
                return Err(format!("one payment can pay at most {} addresses", max_payees_per_tx()));
            }
            for p in list {
                let amount: u64 = p.amount_sompi.trim().parse().map_err(|_| "the amount must be a whole number of sompi".to_string())?;
                if amount == 0 {
                    return Err("the amount must be more than zero".into());
                }
                let mb = p.memo.as_bytes();
                if mb.len() > 512 {
                    return Err("the memo is longer than 512 bytes".into());
                }
                let mut memo_b = [0u8; 512];
                memo_b[..mb.len()].copy_from_slice(mb);
                payees.push((parse_addr(&p.to)?, amount, memo_b));
            }
        }
        let paying: u64 = payees.iter().try_fold(0u64, |a, p| a.checked_add(p.1)).ok_or("the amounts overflow")?;
        let all: Vec<_> = self.db.notes().iter().filter(|n| n.position < s).collect();
        // Coins a vote depends on are left alone. A payment that cannot be made without them says
        // so (the page asks the user, then repeats it with `spend_reserved`); it never takes them
        // silently, and never takes them while the free coins can pay.
        let held = all.iter().filter(|n| self.is_reserved(n.position)).count();
        let mut cands: Vec<_> = if opts.spend_reserved || held == 0 { all.clone() } else { all.iter().copied().filter(|n| !self.is_reserved(n.position)).collect() };
        let without_reserved = cands.len() < all.len();
        let fast = threads_available() > 1;
        let (take, fee) = if opts.consolidate {
            // Merge the smallest coins first (they are what makes payments need many spends),
            // as many as one transaction carries — fewer without threads, where every coin adds
            // about a second of proving.
            cands.sort_by_key(|n| n.value());
            let cap = if fast { max_spends_per_tx() } else { 10 };
            let take = cands.len().min(cap);
            if take < 2 {
                if without_reserved && all.len() >= 2 {
                    return Err(format!("{RESERVED_ERROR} the only coins to merge are ones your votes depend on. Merging them would drop those votes."));
                }
                return Err("there is nothing to merge: this wallet has fewer than two settled coins".into());
            }
            let fee = DEFAULT_FEE_SOMPI.max(min_relay_fee_for_actions(take));
            (take, fee)
        } else {
            let target = single_note_target(paying, DEFAULT_FEE_SOMPI);
            cands.sort_by_key(|n| spend_order_key(n.value(), target));
            let values: Vec<u64> = cands.iter().map(|n| n.value()).collect();
            let picked = select_spend_count(&values, paying, DEFAULT_FEE_SOMPI, max_spends_per_tx());
            if without_reserved {
                // Would the coins set aside make this payment possible? Then it is the user's call.
                let free_ok = picked.as_ref().is_ok_and(|(take, fee)| *take > 0 && cands[..*take].iter().map(|n| n.value()).sum::<u64>() >= paying.saturating_add(*fee));
                if !free_ok {
                    let mut every = all.clone();
                    every.sort_by_key(|n| spend_order_key(n.value(), target));
                    let v: Vec<u64> = every.iter().map(|n| n.value()).collect();
                    let with_ok = select_spend_count(&v, paying, DEFAULT_FEE_SOMPI, max_spends_per_tx())
                        .is_ok_and(|(take, fee)| take > 0 && every[..take].iter().map(|n| n.value()).sum::<u64>() >= paying.saturating_add(fee));
                    if with_ok {
                        return Err(format!("{RESERVED_ERROR} this payment needs coins your votes depend on. Spending them would drop those votes."));
                    }
                }
            }
            let (take, fee) = picked.map_err(|e| format!("{e:?}"))?;
            // Several payees: the bundle carries max(spends, payees + change) actions.
            (take, fee.max(min_relay_fee_for_actions(take.max(payees.len() + 1))))
        };
        let have: u64 = cands[..take.min(cands.len())].iter().map(|n| n.value()).sum();
        if opts.consolidate {
            if have <= fee {
                return Err("the coins to merge do not cover the fee".into());
            }
            payees.push((self.db.my_address_bytes(), have - fee, [0u8; 512]));
        } else if take == 0 || have < paying.saturating_add(fee) {
            let spendable: u64 = cands.iter().map(|n| n.value()).sum();
            return Err(format!(
                "not enough settled funds: {} ZKAS ready to spend, {} ZKAS needed (amount plus a {} ZKAS fee). Received coins become spendable about 10 minutes after they are mined.",
                spendable as f64 / 1e8,
                paying.saturating_add(fee) as f64 / 1e8,
                fee as f64 / 1e8
            ));
        }
        let mut inputs = Vec::with_capacity(take);
        let mut positions = Vec::with_capacity(take);
        // Every selected note witnessed in ONE pass over the leaves (walletd's batch builder; each
        // path verified to the matured root or declined), then a per-note replay only for any it
        // declined. Per note first was a full replay from the oldest note for every coin without
        // a live witness — minutes in a browser for a wallet with many old coins.
        let batch = self.db.witness_paths_at(&cands[..take].iter().map(|n| n.position).collect::<Vec<_>>(), s);
        for (i, n) in cands[..take].iter().enumerate() {
            let path = match batch.get(i).cloned().flatten() {
                Some(p) => p,
                None => self.db.witness_path_at(n.position, s).ok_or("a coin to spend has no path in this wallet's tree")?,
            };
            let cmx = ExtractedNoteCommitment::from(n.note.commitment());
            // The node's own root at the anchor: a tree that drifted declines here instead of
            // proving a payment consensus would reject.
            if path.root(cmx).to_bytes() != root {
                return Err("this wallet's tree disagrees with the node at the anchor; it will rebuild".into());
            }
            inputs.push((n.note, path));
            positions.push(n.position);
        }
        let net: [u8; 32] = kaspa_consensus_core::config::params::MAINNET_PARAMS.genesis.hash.as_bytes();
        let ctx = kaspa_shielded_wallet::tx::payment_tx_context();
        // Ready-note ladder: while this payment would leave fewer than 3 settled coins, its change
        // comes back as several coins that each settle on their own, so the next payment does not
        // wait ~10 minutes for this one's change. Free dummy slots always; one extra action only
        // with the threaded prover (single-threaded it would add ~50% to the proof). Never for a
        // consolidation, which exists to merge.
        let (parts, part_min, extra) = if opts.consolidate {
            (1, 0, 0)
        } else {
            let change = have - paying - fee;
            let unit = payees.iter().map(|p| p.1).max().unwrap_or(paying);
            zkas_wallet_engine::payment::change_split(cands.len() - take, change, unit, fee, take, payees.len(), fast)
        };
        let shape = kaspa_shielded_core::wallet::build::SendShape::LEGACY.with_change_split(parts, part_min).with_change_extra_actions(extra);
        let bundle = kaspa_shielded_core::wallet::build::build_wallet_payment_multi_anchored_with(sk, inputs, &payees, fee, &net, &ctx, recoverable, Some(block), shape)
            .map_err(|e| format!("building the payment failed: {e:?}"))?;
        // The transaction id the network will know it by (the gateway wraps the bundle in exactly
        // this shape): lets a browser that lost the submit's answer park its coins under it.
        let txid_hash = kaspa_shielded_wallet::tx::payment_tx(bundle.clone()).id();
        let txid = txid_hash.to_string();
        if !opts.consolidate {
            if let Some(key) = kaspa_shielded_core::bundle::ShieldedBundle::from_bytes(&bundle).ok().and_then(|b| b.actions.first().map(|a| a.nullifier)) {
                use kaspa_shielded_core::walletdb::{Credit, KnownDetails, SentDetails};
                let payees: Vec<Credit> = payees
                    .iter()
                    .map(|(recipient, value, memo)| Credit { recipient: *recipient, value: *value, memo: kaspa_shielded_core::wallet::scan::trim_memo(memo) })
                    .collect();
                let id = txid_hash.as_bytes();
                self.prepared_known.retain(|(t, _)| *t != id);
                self.prepared_known.push_back((id, KnownDetails { key, txid: Some(id), sent: Some(SentDetails { fee, payees }), received: None, learned_daa: self.scanned }));
                while self.prepared_known.len() > 8 {
                    self.prepared_known.pop_front();
                }
            }
        }
        // What leaves the wallet: the payees and the fee (a consolidation pays itself: only the fee).
        let outflow = if opts.consolidate { fee } else { paying + fee };
        Ok(serde_json::json!({ "bundle_hex": hex::encode(bundle), "positions": positions, "fee": fee, "outflow": outflow, "txid": txid, "merged": if opts.consolidate { take } else { 0 } }).to_string())
    }

    /// What this wallet can vote with in the poll `poll_hex` (`kaspa_shielded_core::vote`): the
    /// notes it still holds that were in the tree at the poll's snapshot. A note spent after the
    /// snapshot still counts in the poll, but is no longer in this wallet and is not included.
    /// Returns `{poll_id, weight_sompi, notes, groups: [{positions, weight_sompi}]}`: one group
    /// (up to 4 notes, largest first) per ballot, to pass to [`Engine::prepare_ballot`].
    /// `exclude_json` is a list of positions to leave out of the groups (notes already voted
    /// with): the grouping shifts when the wallet spends a note, so a caller names what it has
    /// used instead of remembering old groups. `weight_sompi` and `notes` cover every note.
    /// `carriers_json` lists the transaction ids (hex) of the payments this wallet made to post
    /// its own ballots in this poll: they spend coins that had voted, so they are not what
    /// `spent_since_snapshot` warns about.
    pub fn vote_weight(&self, poll_hex: &str, exclude_json: &str, carriers_json: &str) -> Result<String, String> {
        let poll = self.vote_poll(poll_hex)?;
        let exclude: Vec<u64> = serde_json::from_str(exclude_json).map_err(|e| format!("bad positions: {e}"))?;
        let carriers: Vec<String> = serde_json::from_str(carriers_json).map_err(|e| format!("bad transaction ids: {e}"))?;
        let carriers: Vec<[u8; 32]> = carriers.iter().map(|t| h32_hex(t)).collect::<Result<_, _>>()?;
        let notes = self.vote_notes(&poll);
        let weight: u128 = notes.iter().map(|n| n.value() as u128).sum();
        let free: Vec<_> = notes.iter().filter(|n| !exclude.contains(&n.position)).collect();
        let groups: Vec<serde_json::Value> = free
            .chunks(kaspa_shielded_core::vote::MAX_BALLOT_NOTES)
            .map(|g| {
                serde_json::json!({
                    "positions": g.iter().map(|n| n.position).collect::<Vec<_>>(),
                    "weight_sompi": g.iter().map(|n| n.value()).sum::<u64>().to_string(),
                })
            })
            .collect();
        // Who can pay for posting without costing a vote (as walletd's `/api/vote/weight`): a
        // settled coin received after the snapshot that no vote depends on, else, in a poll that
        // keeps voted coins, the smallest coin still to vote that covers the fee (the caller keeps
        // it out of the vote and names it to `prepare_carrier`).
        let carrier_fee = zkas_wallet_engine::payment::min_relay_fee_for_actions(kaspa_shielded_core::vote::MAX_CHUNKS + 1);
        let settled = self.anchor.map(|a| a.0).unwrap_or(0);
        let mut payers: Vec<_> = self
            .db
            .notes()
            .iter()
            .filter(|n| n.value() > 0 && n.position >= poll.snapshot_leaves && n.position < settled && !self.is_reserved(n.position))
            .map(|n| (n.position, n.value()))
            .collect();
        payers.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
        payers.truncate(16);
        let fee_coin = free
            .iter()
            .filter(|n| n.value() >= carrier_fee && n.position < settled && !self.is_reserved(n.position))
            .min_by(|a, b| a.value().cmp(&b.value()).then(a.position.cmp(&b.position)))
            .map(|n| serde_json::json!({ "position": n.position, "value_sompi": n.value().to_string() }));
        Ok(serde_json::json!({
            "poll_id": hex::encode(poll.id()),
            "weight_sompi": weight.to_string(),
            "notes": notes.len(),
            "groups": groups,
            "spent_since_snapshot": self.spent_since_snapshot(&poll, &exclude, &carriers),
            "payers": payers.iter().map(|(p, v)| serde_json::json!({ "position": p, "value_sompi": v.to_string() })).collect::<Vec<_>>(),
            "fee_coin": fee_coin,
            "carrier_fee_sompi": carrier_fee.to_string(),
        })
        .to_string())
    }

    /// Build, prove and sign one ballot for `choice` (an index into the poll's choices) with the
    /// notes at `positions_json` (one group from [`Engine::vote_weight`]; positions never change,
    /// so ballots from different groups never share a note). `sk_hex` is used for this call only.
    /// Nothing is spent and nothing is submitted: the result's `ballot_hex` is posted to the
    /// ballot box by a relay, or by this wallet with [`Engine::prepare_carrier`].
    ///
    /// The ballot reveals its weight, its choice and the nullifiers of the notes it votes with,
    /// so a later spend of those notes can be linked to it.
    ///
    /// A sealed poll's ballot does not show its choice; the result then also has `reveal_hex`,
    /// which opens it once published after the close. Its salt comes from the seed
    /// ([`kaspa_shielded_core::vote::derive_salt`]), so the same call makes the same reveal again.
    /// A poll that takes ballots anchored after its snapshot is voted here at the snapshot.
    pub fn prepare_ballot(&mut self, sk_hex: &str, poll_hex: &str, choice: u8, positions_json: &str) -> Result<String, String> {
        use kaspa_shielded_core::vote::{Reveal, SEALED, ballot_id, build_ballot_with, derive_salt};
        let poll = self.vote_poll(poll_hex)?;
        let sk = self.own_key(sk_hex)?;
        let positions: Vec<u64> = serde_json::from_str(positions_json).map_err(|e| format!("bad positions: {e}"))?;
        let notes = self.vote_notes(&poll);
        let mut chosen = Vec::with_capacity(positions.len());
        for (i, p) in positions.iter().enumerate() {
            if positions[..i].contains(p) {
                return Err("a coin is named twice".into());
            }
            chosen.push(notes.iter().find(|n| n.position == *p).ok_or("this wallet holds no coin from the poll's snapshot at one of these positions")?);
        }
        let batch = self.db.witness_paths_at(&positions, poll.snapshot_leaves);
        let mut inputs = Vec::with_capacity(chosen.len());
        for (i, n) in chosen.iter().enumerate() {
            let path = match batch.get(i).cloned().flatten() {
                Some(p) => p,
                None => self.db.witness_path_at(n.position, poll.snapshot_leaves).ok_or("this wallet's tree no longer reaches the poll's snapshot")?,
            };
            inputs.push((n.note, path));
        }
        let weight: u64 = chosen.iter().map(|n| n.value()).sum();
        // The builder refuses a witness that does not lead to the poll's stated root, so a poll
        // with a false snapshot yields no ballot. It also bounds the note count and the weight.
        let tag: Vec<u8> = positions.iter().flat_map(|p| p.to_le_bytes()).collect();
        let salt = poll.is_sealed().then(|| derive_salt(&sk, &poll.id(), &tag));
        let anchor = poll.setup.any_anchor.then_some((poll.snapshot_block, poll.snapshot_root));
        let body = build_ballot_with(sk, inputs, &poll, choice, salt.as_ref(), anchor).map_err(|e| e.to_string())?;
        let reveal = salt.map(|salt| hex::encode(Reveal { ballot: ballot_id(&body), choice, salt }.to_bytes()));
        Ok(serde_json::json!({
            "poll_id": hex::encode(poll.id()),
            "choice": choice,
            "sealed": body[0] == SEALED,
            "weight_sompi": weight.to_string(),
            "notes": chosen.len(),
            "ballot_hex": hex::encode(body),
            "reveal_hex": reveal,
        })
        .to_string())
    }

    /// This wallet's coins at a voter roll's snapshot, in groups of up to four (one registration
    /// each), largest first; `exclude_json` lists positions already registered.
    pub fn roll_weight(&self, roll_hex: &str, exclude_json: &str) -> Result<String, String> {
        let roll = self.vote_roll(roll_hex)?;
        let exclude: Vec<u64> = serde_json::from_str(exclude_json).map_err(|e| format!("bad positions: {e}"))?;
        let notes = self.notes_at(roll.snapshot_leaves);
        let weight: u128 = notes.iter().map(|n| n.value() as u128).sum();
        let free: Vec<_> = notes.iter().filter(|n| !exclude.contains(&n.position)).collect();
        let groups: Vec<serde_json::Value> = free
            .chunks(kaspa_shielded_core::vote_roll::MAX_REGISTRATION_NOTES)
            .map(|g| serde_json::json!({ "positions": g.iter().map(|n| n.position).collect::<Vec<_>>(), "weight_sompi": g.iter().map(|n| n.value()).sum::<u64>().to_string() }))
            .collect();
        Ok(serde_json::json!({
            "roll_id": hex::encode(roll.id()),
            "weight_sompi": weight.to_string(),
            "notes": notes.len(),
            "groups": groups,
            "lock_until": roll.lock_until,
            "register_close": roll.register_close,
        })
        .to_string())
    }

    /// Build a registration on a roll: the coins at `positions_json` (one group from
    /// [`Engine::roll_weight`]) paid whole into the roll's pool, to this wallet's vote key for the
    /// roll, as `notes` pool notes of standard sizes (1 to 4). Nothing is spent; post the result's
    /// `registration_hex` with [`Engine::prepare_registration_carrier`] (or a relay). Until the
    /// roll's lock ends these coins must not move, or the registration is dropped.
    pub fn prepare_registration(&mut self, sk_hex: &str, roll_hex: &str, positions_json: &str, notes: usize) -> Result<String, String> {
        use kaspa_shielded_core::vote_roll::build_registration;
        let roll = self.vote_roll(roll_hex)?;
        let sk = self.own_key(sk_hex)?;
        let positions: Vec<u64> = serde_json::from_str(positions_json).map_err(|e| format!("bad positions: {e}"))?;
        let inputs = self.inputs_at(&positions, roll.snapshot_leaves)?;
        let total: u64 = inputs.iter().map(|(n, _)| n.value().inner()).sum();
        let parts = kaspa_shielded_core::vote_roll::standard_parts(total, notes.clamp(1, 4));
        let bundle = build_registration(sk, inputs, &roll, &parts).map_err(|e| format!("building the registration failed: {e:?}"))?;
        Ok(serde_json::json!({
            "roll_id": hex::encode(roll.id()),
            "weight_sompi": total.to_string(),
            "parts_sompi": parts.iter().map(|p| p.to_string()).collect::<Vec<_>>(),
            "registration_hex": hex::encode(bundle.to_bytes()),
        })
        .to_string())
    }

    /// The payment that posts a registration, paid from one settled coin that is not registered
    /// (`registered_json`: every position this wallet has registered on the roll): paying with a
    /// registered coin would move it and drop its registration.
    pub fn prepare_registration_carrier(&mut self, sk_hex: &str, roll_hex: &str, registration_hex: &str, registered_json: &str) -> Result<String, String> {
        use kaspa_shielded_core::vote_roll::parse_registration;
        let roll = self.vote_roll(roll_hex)?;
        let registered: Vec<u64> = serde_json::from_str(registered_json).map_err(|e| format!("bad positions: {e}"))?;
        let body = hex::decode(registration_hex.trim()).map_err(|_| "the registration is not hex".to_string())?;
        let bundle = parse_registration(&roll, &body).map_err(|e| e.to_string())?;
        let msg = roll.registration_message(&bundle);
        self.carrier(sk_hex, &msg, |n| !registered.contains(&n.position), "posting a registration")
    }

    /// This wallet's pool notes for a poll voted from a roll's pool, in groups of up to four,
    /// leaving out the positions in `exclude_json` (pool notes already voted with). The weight
    /// and count cover every pool note.
    /// `records_hex` is the pool's records (the vote service's `/polls/:id/pool`); they must lead
    /// to the poll's pool root, so a wrong set yields nothing. The pool notes are found with the
    /// vote key derived from the seed, so this needs the spending key.
    pub fn pool_weight(&self, sk_hex: &str, poll_hex: &str, records_hex: &str, exclude_json: &str) -> Result<String, String> {
        self.own_key(sk_hex)?;
        pool_weight_with_key(sk_hex, poll_hex, records_hex, exclude_json)
    }

    /// Build a ballot from pool notes (positions from [`Engine::pool_weight`]), signed with the
    /// vote key. Same result shape as [`Engine::prepare_ballot`]. Post it through a relay: paying
    /// the carrier from this wallet would show one of its coins beside the vote.
    pub fn prepare_pool_ballot(&mut self, sk_hex: &str, poll_hex: &str, records_hex: &str, choice: u8, positions_json: &str) -> Result<String, String> {
        self.own_key(sk_hex)?;
        pool_ballot_with_key(sk_hex, poll_hex, records_hex, choice, positions_json)
    }

    /// The payment that publishes reveals of this wallet's sealed ballots (`reveals_json`: hex of
    /// each), after the poll's close, many per carrier (up to the limit of one message).
    pub fn prepare_reveal_carrier(&mut self, sk_hex: &str, poll_hex: &str, reveals_json: &str) -> Result<String, String> {
        use kaspa_shielded_core::vote::{BoxMessage, Poll, Reveal};
        let bytes = hex::decode(poll_hex.trim()).map_err(|_| "the poll is not hex".to_string())?;
        let poll = Poll::from_bytes(&bytes).map_err(|e| e.to_string())?;
        if poll.network != genesis() || !poll.is_sealed() {
            return Err("not a sealed poll of this network".into());
        }
        let hexes: Vec<String> = serde_json::from_str(reveals_json).map_err(|e| format!("bad reveals: {e}"))?;
        let reveals: Vec<Reveal> = hexes.iter().map(|h| hex::decode(h.trim()).ok().and_then(|b| Reveal::from_bytes(&b)).ok_or("not a reveal")).collect::<Result<_, _>>()?;
        if reveals.is_empty() || reveals.len() > Reveal::PER_MESSAGE {
            return Err(format!("1 to {} reveals per carrier", Reveal::PER_MESSAGE));
        }
        let msg = BoxMessage::reveals(&poll.id(), &reveals);
        self.carrier(sk_hex, &msg, |_| true, "publishing reveals")
    }

    /// The payment that announces a poll on chain (its definition, for any service that lists
    /// announced polls), paying a fee of at least `fee_sompi`: such a service takes only
    /// announcements that paid its price. The poll must be valid and of this network.
    pub fn prepare_announce_carrier(&mut self, sk_hex: &str, poll_hex: &str, fee_sompi: &str) -> Result<String, String> {
        use kaspa_shielded_core::vote::{BoxMessage, Poll};
        let bytes = hex::decode(poll_hex.trim()).map_err(|_| "the poll is not hex".to_string())?;
        let poll = Poll::from_bytes(&bytes).map_err(|e| e.to_string())?;
        if poll.network != genesis() {
            return Err("this poll belongs to another network".into());
        }
        let fee: u64 = fee_sompi.trim().parse().map_err(|_| "the fee is not a number of sompi".to_string())?;
        self.carrier_sparing_votes(sk_hex, &BoxMessage::announce(&poll), &poll, "announcing a poll", fee)
    }

    /// A carrier for something about `poll` that is not a ballot, paid by preference with a coin
    /// received after the poll's snapshot: a coin from the snapshot that pays leaves the wallet,
    /// and this wallet then cannot vote with it in the poll (its maker would lose that weight to
    /// their own announcement). When only snapshot coins can pay, one of them does.
    fn carrier_sparing_votes(&mut self, sk_hex: &str, msg: &kaspa_shielded_core::vote::BoxMessage, poll: &kaspa_shielded_core::vote::Poll, what: &str, fee: u64) -> Result<String, String> {
        let roll = poll.setup.roll.is_some();
        match self.carrier_paying(sk_hex, msg, |n| roll || n.position >= poll.snapshot_leaves, what, fee) {
            Ok(prepared) => Ok(prepared),
            Err(_) => self.carrier_paying(sk_hex, msg, |_| true, what, fee),
        }
    }

    /// The payment that publishes a poll's proposal text (`text_hex`), which must be the text
    /// whose hash the poll carries.
    pub fn prepare_text_carrier(&mut self, sk_hex: &str, poll_hex: &str, text_hex: &str) -> Result<String, String> {
        use kaspa_shielded_core::vote::{BoxMessage, Poll};
        let bytes = hex::decode(poll_hex.trim()).map_err(|_| "the poll is not hex".to_string())?;
        let poll = Poll::from_bytes(&bytes).map_err(|e| e.to_string())?;
        let text = hex::decode(text_hex.trim()).map_err(|_| "the text is not hex".to_string())?;
        let msg = BoxMessage::text(&poll, &text).ok_or("this is not the poll's text (its hash differs), or it is empty or too long")?;
        self.carrier_sparing_votes(sk_hex, &msg, &poll, "publishing a poll's text", 0)
    }

    /// Build the ordinary payment that posts `ballot_hex` to the poll's ballot box, paid from
    /// one settled coin of this wallet (the fee only; the rest returns as change). Returns the
    /// shape of [`Engine::prepare_payment`], to submit and then [`Engine::mark_sent`]. The
    /// ballot is checked first, so the fee is never paid for one that cannot count.
    ///
    /// `voted_json` lists the positions of this wallet's coins that have already voted in this
    /// poll, including the ballot being posted. The fee is paid only with a coin received after
    /// the snapshot or one of those: a snapshot coin that has not voted yet would leave the wallet,
    /// and with it that coin's weight in every later ballot of this poll.
    pub fn prepare_carrier(&mut self, sk_hex: &str, poll_hex: &str, ballot_hex: &str, voted_json: &str) -> Result<String, String> {
        use kaspa_shielded_core::vote::{BoxMessage, Poll, check_ballot};
        let bytes = hex::decode(poll_hex.trim()).map_err(|_| "the poll is not hex".to_string())?;
        let poll = Poll::from_bytes(&bytes).map_err(|e| e.to_string())?;
        if poll.network != genesis() {
            return Err("this poll belongs to another network".into());
        }
        // A list of positions, or `{voted, fee_coin}`: the coin the user's confirmed plan kept out
        // of the vote to pay (from `vote_weight`'s `fee_coin`), which may pay although it has yet
        // to vote.
        let (voted, fee_coin): (Vec<u64>, Option<u64>) = match serde_json::from_str::<serde_json::Value>(voted_json).map_err(|e| format!("bad positions: {e}"))? {
            serde_json::Value::Object(o) => (
                serde_json::from_value(o.get("voted").cloned().unwrap_or_default()).map_err(|e| format!("bad positions: {e}"))?,
                o.get("fee_coin").and_then(|v| v.as_u64()),
            ),
            v => (serde_json::from_value(v).map_err(|e| format!("bad positions: {e}"))?, None),
        };
        let body = hex::decode(ballot_hex.trim()).map_err(|_| "the ballot is not hex".to_string())?;
        // Never pay for a ballot that cannot count (a sealed one is checked against its commitment).
        check_ballot(&poll, &body).map_err(|e| e.to_string())?;
        let msg = BoxMessage::ballot(&poll.id(), body);
        // A coin still to vote must not pay: it would leave, and its weight with it. In a poll that
        // holds its coins a coin that HAS voted must not pay either: spending it takes its ballot
        // out. A roll poll is voted from the pool, so no coin of the wallet carries a vote.
        let roll = poll.setup.roll.is_some();
        let hold = poll.hold_end().is_some();
        self.carrier(
            sk_hex,
            &msg,
            |n| roll || n.position >= poll.snapshot_leaves || (!hold && voted.contains(&n.position)) || (fee_coin == Some(n.position) && !voted.contains(&n.position)),
            "posting a ballot",
        )
    }

    /// Are all of these leaf positions still unspent notes of this wallet (none spent or parked
    /// since)? A payment proven ahead of the user's confirmation is submitted only if so.
    pub fn unspent(&self, positions_json: &str) -> bool {
        let Ok(positions) = serde_json::from_str::<Vec<u64>>(positions_json) else { return false };
        !positions.is_empty() && positions.iter().all(|p| self.db.notes().iter().any(|n| n.position == *p))
    }

    /// The payment `txid` was accepted by the node: park its notes (they leave the balance, and
    /// return on their own if the payment is never mined) and record the change coming back.
    pub fn mark_sent(&mut self, positions_json: &str, txid_hex: &str, outflow: u64) -> Result<(), String> {
        let positions: Vec<u64> = serde_json::from_str(positions_json).map_err(|e| e.to_string())?;
        let txid = h32_hex(txid_hex)?;
        for p in positions {
            self.db.mark_spent(p, txid, self.scanned);
        }
        self.db.note_pending_outflow(txid, outflow);
        // What this payment pays, as prepared: the history row names its recipient and memo.
        if let Some(i) = self.prepared_known.iter().position(|(t, _)| *t == txid) {
            if let Some((_, k)) = self.prepared_known.remove(i) {
                self.db.note_known(kaspa_shielded_core::walletdb::KnownDetails { learned_daa: self.scanned, ..k });
            }
        }
        Ok(())
    }

    /// Known transaction details not yet applied, for the page to keep beside the checkpoint.
    pub fn known_bytes(&self) -> Vec<u8> {
        let k = self.db.known_details();
        if k.is_empty() { Vec::new() } else { kaspa_shielded_core::walletdb::encode_known_details(&k) }
    }

    /// Restore what [`Engine::known_bytes`] returned (after `restore`).
    pub fn load_known(&mut self, bytes: &[u8]) {
        for k in kaspa_shielded_core::walletdb::decode_known_details(bytes) {
            self.db.note_known(k);
        }
        // Mempool entries never mined age out after two days.
        self.db.prune_known(172_800);
    }

    /// History rows still missing what only the full transaction holds (received memos, own
    /// sends' recipient, memo and fee), as `[{"txid", "daa"}]`, oldest first: what the page
    /// should fetch the detail chunks for.
    pub fn details_wanted(&self) -> String {
        let mut rows: Vec<([u8; 32], u64)> = self.db.unrecovered_receipts(0);
        rows.extend(self.db.unrecovered_sends(0));
        rows.sort_by_key(|r| r.1);
        let v: Vec<serde_json::Value> = rows.iter().map(|(t, d)| serde_json::json!({ "txid": hex::encode(t), "daa": d })).collect();
        serde_json::Value::Array(v).to_string()
    }

    /// Complete history rows from one published detail chunk (`det-*.zkd`, already checked by
    /// the page against the signed details manifest: `segment_matches`). Returns how many rows
    /// were filled. A chunk only ADDS details to rows this wallet's own scan found; see
    /// `WalletDb::recover_received_from_bundle`.
    pub fn apply_detail_chunk(&mut self, bytes: &[u8], segment: u64, chunk: u32) -> Result<u32, String> {
        let genesis: [u8; 32] = kaspa_consensus_core::config::params::MAINNET_PARAMS.genesis.hash.as_bytes();
        let txs = kaspa_shielded_core::details::decode_chunk(bytes, &genesis, segment, chunk)?;
        let receipts: std::collections::HashSet<[u8; 32]> = self.db.unrecovered_receipts(0).into_iter().map(|r| r.0).collect();
        let sends: std::collections::HashSet<[u8; 32]> = self.db.unrecovered_sends(0).into_iter().map(|r| r.0).collect();
        let mut filled = 0u32;
        for t in &txs {
            if receipts.contains(&t.txid) {
                self.db.recover_received_from_bundle(&t.txid, &t.bundle());
                filled += 1;
            } else if sends.contains(&t.txid) {
                self.db.recover_sent_from_bundle(&t.txid, &t.bundle());
                filled += 1;
            }
        }
        Ok(filled)
    }

    pub fn status(&self) -> String {
        serde_json::to_string(&Status {
            low: self.low(),
            scanned: self.scanned,
            birthday: self.birthday,
            leaves: self.db.size(),
            balance_sompi: self.db.balance().to_string(),
            notes: self.db.notes().len(),
            history: self.db.history().len(),
            spendable_sompi: self.spendable().to_string(),
            maturing_sompi: self.db.balance().saturating_sub(self.spendable()).to_string(),
            // Plus, for a wallet that is behind, what the newest blocks above its cursor carry
            // (the look; empty whenever the margin preview is live).
            pending_in_sompi: (self.unsettled.incoming + self.mempool.incoming + self.look_pending().incoming).to_string(),
            pending_out_sompi: (self.unsettled.outgoing + self.mempool.outgoing + self.look_pending().outgoing).to_string(),
            pending_change_sompi: self.db.pending_change().to_string(),
            spend_ready: self.anchor.is_some(),
        })
        .unwrap_or_default()
    }
}

/// How the error of a payment that needs reserved coins starts ([`Engine::set_reserved`]).
pub const RESERVED_ERROR: &str = "RESERVED:";

impl Engine {
    /// Whether a vote depends on the coin at `position` staying unspent now.
    fn is_reserved(&self, position: u64) -> bool {
        self.reserved.iter().any(|(p, until)| *p == position && self.scanned <= *until)
    }

    /// Build the payment that publishes `msg` to the ballot box, paid with the smallest settled
    /// coin that covers the fee and that `may_pay` allows.
    fn carrier(&mut self, sk_hex: &str, msg: &kaspa_shielded_core::vote::BoxMessage, may_pay: impl Fn(&kaspa_shielded_core::walletdb::OwnedNote) -> bool, what: &str) -> Result<String, String> {
        self.carrier_paying(sk_hex, msg, may_pay, what, 0)
    }

    /// [`Self::carrier`] paying a fee of at least `fee_at_least` sompi (never less than the relay
    /// minimum).
    fn carrier_paying(
        &mut self,
        sk_hex: &str,
        msg: &kaspa_shielded_core::vote::BoxMessage,
        may_pay: impl Fn(&kaspa_shielded_core::walletdb::OwnedNote) -> bool,
        what: &str,
        fee_at_least: u64,
    ) -> Result<String, String> {
        use zkas_wallet_engine::payment::min_relay_fee_for_actions;
        let sk = self.own_key(sk_hex)?;
        let payees = msg.payees().map_err(|e| e.to_string())?;
        let fee = min_relay_fee_for_actions(payees.len() + 1).max(fee_at_least);
        let (s, block, root) = self.anchor.ok_or("the wallet is still finding a settled point in the chain to pay from; try again in a moment")?;
        let n = self
            .db
            .notes()
            .iter()
            .filter(|n| n.position < s && n.value() >= fee)
            // Never a coin another vote depends on ([`Engine::set_reserved`]).
            .filter(|n| may_pay(n) && !self.is_reserved(n.position))
            .min_by_key(|n| n.value())
            .ok_or_else(|| {
                let any = self.db.notes().iter().any(|n| n.position < s && n.value() >= fee);
                // A coin that may pay exists but arrived after the point this wallet can pay
                // from: said as what it is, not as "your coins have to stay put".
                let settling = self.db.notes().iter().any(|n| n.position >= s && n.value() >= fee && may_pay(n) && !self.is_reserved(n.position));
                if settling {
                    format!(
                        "{what} costs a {} ZKAS fee, and the coin that can pay it arrived a few minutes ago and is still settling; try again in about ten minutes",
                        fee as f64 / 1e8
                    )
                } else if any {
                    format!(
                        "{what} costs a {} ZKAS fee, and the only coins that cover it still have to vote or stay registered; receive a coin to pay from",
                        fee as f64 / 1e8
                    )
                } else {
                    format!("{what} costs a {} ZKAS fee and no settled coin of this wallet covers it", fee as f64 / 1e8)
                }
            })?;
        let position = n.position;
        let path = match self.db.witness_paths_at(&[position], s).into_iter().next().flatten() {
            Some(p) => p,
            None => self.db.witness_path_at(position, s).ok_or("the coin to pay with has no path in this wallet's tree")?,
        };
        if path.root(ExtractedNoteCommitment::from(n.note.commitment())).to_bytes() != root {
            return Err("this wallet's tree disagrees with the node at the anchor; it will rebuild".into());
        }
        let ctx = kaspa_shielded_wallet::tx::payment_tx_context();
        let bundle = kaspa_shielded_core::wallet::build::build_wallet_payment_multi_anchored_with(
            sk,
            vec![(n.note, path)],
            &payees,
            fee,
            &genesis(),
            &ctx,
            false,
            Some(block),
            kaspa_shielded_core::wallet::build::SendShape::LEGACY,
        )
        .map_err(|e| format!("building the carrier failed: {e:?}"))?;
        let txid = kaspa_shielded_wallet::tx::payment_tx(bundle.clone()).id().to_string();
        Ok(serde_json::json!({ "bundle_hex": hex::encode(bundle), "positions": [position], "fee": fee, "outflow": fee, "txid": txid, "merged": 0 }).to_string())
    }

    /// Decode a voter roll and require it to be for this network and synced past.
    fn vote_roll(&self, roll_hex: &str) -> Result<kaspa_shielded_core::vote_roll::Roll, String> {
        let bytes = hex::decode(roll_hex.trim()).map_err(|_| "the roll is not hex".to_string())?;
        let roll = kaspa_shielded_core::vote_roll::Roll::from_bytes(&bytes).map_err(|e| e.to_string())?;
        if roll.network != genesis() {
            return Err("this roll belongs to another network".into());
        }
        if self.db.poisoned() {
            return Err("this wallet received inconsistent chain data; it is being rebuilt".into());
        }
        if self.db.size() < roll.snapshot_leaves {
            return Err("this wallet has not synced past the roll's snapshot yet".into());
        }
        Ok(roll)
    }

    /// This wallet's notes that were in the tree at `leaves`, largest first.
    fn notes_at(&self, leaves: u64) -> Vec<kaspa_shielded_core::walletdb::OwnedNote> {
        let mut notes: Vec<_> = self.db.notes().iter().filter(|n| n.position < leaves && n.value() > 0).cloned().collect();
        notes.sort_by(|a, b| b.value().cmp(&a.value()).then(a.position.cmp(&b.position)));
        notes
    }

    /// The notes at `positions` with their witnesses at tree size `leaves`.
    fn inputs_at(&self, positions: &[u64], leaves: u64) -> Result<Vec<(kaspa_shielded_core::Note, kaspa_shielded_core::MerklePath)>, String> {
        let notes = self.notes_at(leaves);
        let batch = self.db.witness_paths_at(positions, leaves);
        let mut inputs = Vec::with_capacity(positions.len());
        for (i, p) in positions.iter().enumerate() {
            if positions[..i].contains(p) {
                return Err("a coin is named twice".into());
            }
            let n = notes.iter().find(|n| n.position == *p).ok_or("this wallet holds no coin from the snapshot at one of these positions")?;
            let path = match batch.get(i).cloned().flatten() {
                Some(path) => path,
                None => self.db.witness_path_at(n.position, leaves).ok_or("this wallet's tree no longer reaches the snapshot")?,
            };
            inputs.push((n.note, path));
        }
        Ok(inputs)
    }

    /// Decode a poll definition and require it to be for this network.
    fn vote_poll(&self, poll_hex: &str) -> Result<kaspa_shielded_core::vote::Poll, String> {
        let bytes = hex::decode(poll_hex.trim()).map_err(|_| "the poll is not hex".to_string())?;
        let poll = kaspa_shielded_core::vote::Poll::from_bytes(&bytes).map_err(|e| e.to_string())?;
        if poll.network != genesis() {
            return Err("this poll belongs to another network".into());
        }
        if poll.setup.roll.is_some() {
            return Err("this poll is voted from a voter roll's pool: use pool_weight and prepare_pool_ballot".into());
        }
        if self.db.poisoned() {
            return Err("this wallet received inconsistent chain data; it is being rebuilt".into());
        }
        if self.db.size() < poll.snapshot_leaves {
            return Err("this wallet has not synced past the poll's snapshot yet".into());
        }
        Ok(poll)
    }

    /// Whether coins this wallet held at the snapshot may have left it since without voting: a
    /// send after the snapshot, or a payment still waiting to be mined that spends a snapshot
    /// coin. Those coins still count in the poll, but only a replay to the snapshot can vote them,
    /// so the screen says the weight shown may be short. (walletd's `/api/vote/weight` applies the
    /// first half; its wallets post no ballots of their own.)
    ///
    /// The payments that posted this wallet's own ballots (`carriers`) are left out, and so is a
    /// waiting spend of a coin at `voted`: a carrier's fee is only ever paid with a coin that has
    /// voted or came after the snapshot ([`Engine::prepare_carrier`]).
    fn spent_since_snapshot(&self, poll: &kaspa_shielded_core::vote::Poll, voted: &[u64], carriers: &[[u8; 32]]) -> bool {
        use kaspa_shielded_core::walletdb::HistoryKind;
        self.db.history().iter().any(|h| matches!(h.kind, HistoryKind::Sent) && h.daa_score > poll.snapshot_daa && !carriers.contains(&h.txid))
            || self.db.pending_spends().iter().any(|p| p.note.position < poll.snapshot_leaves && !voted.contains(&p.note.position))
    }

    /// This wallet's notes that were in the tree at the poll's snapshot, largest first.
    fn vote_notes(&self, poll: &kaspa_shielded_core::vote::Poll) -> Vec<kaspa_shielded_core::walletdb::OwnedNote> {
        self.notes_at(poll.snapshot_leaves)
    }

    /// Parse a spending key and require it to be this wallet's.
    fn own_key(&self, sk_hex: &str) -> Result<[u8; 32], String> {
        let sk: [u8; 32] = hex::decode(sk_hex.trim()).ok().and_then(|v| v.try_into().ok()).ok_or("the spending key must be 32 bytes of hex")?;
        let owner = WalletDb::from_seed(sk).ok_or("not a valid spending key")?;
        if owner.my_address_bytes() != self.db.my_address_bytes() {
            return Err("this key does not belong to this wallet".into());
        }
        Ok(sk)
    }

    fn ingest(&mut self, blocks: &[Block], blue_limit: Option<u64>) -> Result<usize, String> {
        self.ingest_with(blocks, blue_limit, false)
    }

    /// `light`: the blocks come from a light segment in which [`Engine::segment_light`] found
    /// nothing for this wallet — no action is trial-decrypted (the memo says "no note" for
    /// each), and only the blocks whose hash the file keeps move the cursor.
    fn ingest_with(&mut self, blocks: &[Block], blue_limit: Option<u64>, light: bool) -> Result<usize, String> {
        use rayon::prelude::*;
        let take = blocks.iter().take_while(|b| blue_limit.is_none_or(|l| b.blue_score <= l)).count();
        let mut n = 0;
        // In chunks, as walletd pages: every block of a chunk decoded in parallel (each coinbase
        // commitment is re-derived — the costly part), every action of it trial-decrypted in one
        // parallel batch (`predecrypt_page`), then applied in chain order. Block by block, both
        // ran on one core even in the multi-threaded build. The single-threaded build runs the
        // same code on one core.
        for chunk in blocks[..take].chunks(INGEST_CHUNK) {
            let decoded: Vec<(Coinbase, Vec<Vec<CompactActionRecord>>)> =
                chunk.par_iter().map(|b| decode(b).map_err(|e| format!("block {}: {e}", hex::encode(b.hash)))).collect::<Result<_, _>>()?;
            let all: Vec<CompactActionRecord> = decoded.iter().flat_map(|(_, compact)| compact.iter().flatten().copied()).collect();
            if light {
                self.db.install_predecrypted(&all, Vec::new(), 0);
            } else {
                self.db.predecrypt_page(&all);
            }
            for (b, (coinbase, compact)) in chunk.iter().zip(&decoded) {
                let meta = BlockMeta { coinbase_txid: b.coinbase_txid, txids: b.txids.clone(), timestamp_ms: b.timestamp, daa_score: b.daa_score };
                self.db.ingest_block_compact_precomputed_with_meta(coinbase, compact, Some(&meta));
                if self.db.poisoned() {
                    self.db.end_page();
                    return Err(format!("block {} repeats a nullifier: inconsistent data", hex::encode(b.hash)));
                }
                if b.hash != [0u8; 32] {
                    self.low = b.hash;
                    self.scanned = b.daa_score;
                }
                n += 1;
            }
            self.db.end_page();
        }
        // Holding no note, the wallet needs none of these leaves: drop them (O(1)), so the
        // checkpoint in IndexedDB stays small for a wallet with nothing in it yet.
        self.db.compact_if_holding_nothing();
        Ok(n)
    }
}

#[cfg(test)]
mod send_tests {
    use super::*;
    use kaspa_shielded_core::coinbase::derive_coinbase_note_desc;
    use kaspa_shielded_core::wallet::scan::address_bytes_from_seed;

    fn zkas(raw: &[u8; 43]) -> String {
        String::from(&kaspa_addresses::Address::new(kaspa_addresses::Prefix::Mainnet, kaspa_addresses::Version::ShieldedOrchard, raw))
    }

    /// A wallet funded with coinbase notes, anchored at its tip, builds a payment the consensus
    /// verifier accepts — proof, signatures and the named anchor block — and then parks its
    /// notes with the change owed back.
    #[test]
    fn a_browser_payment_verifies_and_parks_its_notes() {
        let sk = [21u8; 32];
        let mine = address_bytes_from_seed(sk).unwrap();
        let mut db = WalletDb::from_seed(sk).unwrap();
        for b in 0..6u8 {
            let theirs = (derive_coinbase_note_desc(address_bytes_from_seed([b.wrapping_add(90); 32]).unwrap(), &[b, 1, 1]), 7_000_000u64);
            let ours = (derive_coinbase_note_desc(mine, &[b, 2, 2]), 500_000_000u64);
            db.ingest_block(&[theirs, ours], &[]);
        }
        let fvk_hex = hex::encode(db.fvk().to_bytes());
        let mut e = Engine::restore_from(&fvk_hex, &{
            // through the real checkpoint path, as the worker restores it
            let mut out = CHECKPOINT_MAGIC.to_vec();
            out.extend_from_slice(&[0u8; 32]);
            out.extend_from_slice(&1000u64.to_le_bytes());
            out.extend_from_slice(&0u64.to_le_bytes());
            let body = db.to_checkpoint();
            out.extend_from_slice(&(body.len() as u64).to_le_bytes());
            out.extend_from_slice(&body);
            out
        })
        .unwrap();
        let fs = e.db.tip_frontier_state().unwrap();
        let block = [77u8; 32];
        let boundary = Boundary {
            block: hex::encode(block),
            daa: 1000,
            size: fs.size,
            leaf: hex::encode(fs.leaf.unwrap()),
            ommers: fs.ommers.iter().map(hex::encode).collect(),
        };
        e.set_anchor(&serde_json::to_string(&boundary).unwrap()).unwrap();
        let st: serde_json::Value = serde_json::from_str(&e.status()).unwrap();
        assert_eq!(st["spendable_sompi"], "3000000000");
        assert_eq!(st["maturing_sompi"], "0");
        assert_eq!(st["spend_ready"], true);

        let to = zkas(&address_bytes_from_seed([99u8; 32]).unwrap());
        // Refusals first: a key that is not this wallet's, and more than it holds.
        assert!(e.prepare_send(&hex::encode([22u8; 32]), &to, 100_000_000, "").unwrap_err().contains("does not belong"));
        assert!(e.prepare_send(&hex::encode(sk), &to, 40_000_000_000, "").unwrap_err().contains("not enough settled funds"));

        let amount = 700_000_000u64; // two notes needed
        let r: serde_json::Value = serde_json::from_str(&e.prepare_send(&hex::encode(sk), &to, amount, "thanks").unwrap()).unwrap();
        let bytes = hex::decode(r["bundle_hex"].as_str().unwrap()).unwrap();
        let bundle = kaspa_shielded_core::bundle::ShieldedBundle::from_bytes_at(&bytes, true).unwrap();
        assert_eq!(bundle.anchor_block, Some(block), "the spend names its anchor block");
        let net: [u8; 32] = kaspa_consensus_core::config::params::MAINNET_PARAMS.genesis.hash.as_bytes();
        let ctx = kaspa_shielded_wallet::tx::payment_tx_context();
        let sighash = kaspa_shielded_core::verify::sighash(&bundle, &net, &ctx);
        kaspa_shielded_core::verify::verify_bundle(&bundle, &sighash).expect("the consensus verifier accepts the browser's payment");
        let fee = r["fee"].as_u64().unwrap();
        assert_eq!(bundle.value_balance, fee as i64, "the fee is the bundle's public value balance");

        // The txid the engine computes is the one the network gives this transaction.
        let tx = kaspa_shielded_wallet::tx::payment_tx(bytes.clone());
        assert_eq!(r["txid"].as_str().unwrap(), tx.id().to_string());
        let positions = r["positions"].to_string();
        assert_eq!(r["positions"].as_array().unwrap().len(), 2);
        e.mark_sent(&positions, &hex::encode([5u8; 32]), amount + fee).unwrap();
        let st: serde_json::Value = serde_json::from_str(&e.status()).unwrap();
        assert_eq!(st["balance_sompi"], "2000000000", "the two spent notes left the balance");
        assert_eq!(st["pending_change_sompi"], (1_000_000_000 - amount - fee).to_string(), "change owed back");
    }

    /// A funded engine (six settled 5-ZKAS coins) at an anchor, for the payment tests below.
    fn funded(sk: [u8; 32]) -> (Engine, Vec<(kaspa_shielded_core::coinbase::CoinbaseNoteDesc, u64)>) {
        let mine = address_bytes_from_seed(sk).unwrap();
        let mut db = WalletDb::from_seed(sk).unwrap();
        let notes: Vec<_> = (0..6u8).map(|b| (derive_coinbase_note_desc(mine, &[b, 3, 3]), 500_000_000u64)).collect();
        db.ingest_block(&notes, &[]);
        let mut out = CHECKPOINT_MAGIC.to_vec();
        out.extend_from_slice(&[0u8; 32]);
        out.extend_from_slice(&1000u64.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes());
        let body = db.to_checkpoint();
        out.extend_from_slice(&(body.len() as u64).to_le_bytes());
        out.extend_from_slice(&body);
        let mut e = Engine::restore_from(&hex::encode(db.fvk().to_bytes()), &out).unwrap();
        let fs = e.db.tip_frontier_state().unwrap();
        let boundary = Boundary { block: hex::encode([79u8; 32]), daa: 1000, size: fs.size, leaf: hex::encode(fs.leaf.unwrap()), ommers: fs.ommers.iter().map(hex::encode).collect() };
        e.set_anchor(&serde_json::to_string(&boundary).unwrap()).unwrap();
        (e, notes)
    }

    fn verified(r: &serde_json::Value) -> kaspa_shielded_core::bundle::ShieldedBundle {
        let bytes = hex::decode(r["bundle_hex"].as_str().unwrap()).unwrap();
        let bundle = kaspa_shielded_core::bundle::ShieldedBundle::from_bytes_at(&bytes, true).unwrap();
        let net: [u8; 32] = kaspa_consensus_core::config::params::MAINNET_PARAMS.genesis.hash.as_bytes();
        let ctx = kaspa_shielded_wallet::tx::payment_tx_context();
        kaspa_shielded_core::verify::verify_bundle(&bundle, &kaspa_shielded_core::verify::sighash(&bundle, &net, &ctx)).expect("verifies");
        assert_eq!(bundle.value_balance, r["fee"].as_i64().unwrap());
        bundle
    }

    /// "Run in this browser" never fetches full transactions, so before this a received memo
    /// never appeared and a sent payment lost its recipient once mined. Now: the sender's row is
    /// filled from what it prepared (a private send too), the receiver's from the mempool, and a
    /// wallet that saw neither from the published detail chunk.
    #[test]
    fn browser_history_gets_memos_and_recipients_without_a_node() {
        use kaspa_shielded_core::wallet::scan::CompactActionRecord;
        use kaspa_shielded_core::walletdb::BlockMeta;
        let sk = [26u8; 32];
        let (mut payer, notes) = funded(sk);
        let payee_seed = [27u8; 32];
        // Paid at one of Receive's addresses, not the main one: every address of the key is found,
        // and the row names which one was paid.
        let payee_index = 4_000_000_000_123u64;
        let payee_addr = WalletDb::from_seed(payee_seed).unwrap().address_bytes_at_index(payee_index);
        assert_ne!(payee_addr, address_bytes_from_seed(payee_seed).unwrap());
        let receiver = || {
            let mut db = WalletDb::from_seed(payee_seed).unwrap();
            db.ingest_block(&notes, &[]);
            let mut out = CHECKPOINT_MAGIC.to_vec();
            out.extend_from_slice(&[0u8; 32]);
            out.extend_from_slice(&1000u64.to_le_bytes());
            out.extend_from_slice(&0u64.to_le_bytes());
            let body = db.to_checkpoint();
            out.extend_from_slice(&(body.len() as u64).to_le_bytes());
            out.extend_from_slice(&body);
            Engine::restore_from(&hex::encode(db.fvk().to_bytes()), &out).unwrap()
        };
        let (mut live, mut late) = (receiver(), receiver());

        let payees = serde_json::json!([{ "to": zkas(&payee_addr), "amount_sompi": "120000000", "memo": "rent march" }]).to_string();
        let r: serde_json::Value = serde_json::from_str(&payer.prepare_payment(&hex::encode(sk), &payees, r#"{"recoverable":false}"#).unwrap()).unwrap();
        let bundle = verified(&r);
        let txid_hex = r["txid"].as_str().unwrap().to_string();
        let txid: [u8; 32] = hex::decode(&txid_hex).unwrap().try_into().unwrap();
        payer.mark_sent(&r["positions"].to_string(), &txid_hex, r["outflow"].as_u64().unwrap()).unwrap();
        assert!(!payer.known_bytes().is_empty(), "kept until the payment is mined");

        // The receiver that is open while the payment is pending reads it from the mempool.
        live.set_mempool(&serde_json::json!([r["bundle_hex"]]).to_string()).unwrap();

        let compact: Vec<CompactActionRecord> = bundle.actions.iter().map(CompactActionRecord::from_wire).collect();
        let meta = BlockMeta { coinbase_txid: [0xb9; 32], txids: vec![txid], timestamp_ms: 5, daa_score: 1_100 };
        for e in [&mut payer, &mut live, &mut late] {
            e.db.ingest_block_compact_with_meta(&[], std::slice::from_ref(&compact), Some(&meta));
        }
        let row = |e: &Engine| -> serde_json::Value { serde_json::from_str::<serde_json::Value>(&e.history(1, 0)).unwrap()["rows"][0].clone() };

        let sent = row(&payer);
        assert_eq!(sent["kind"], "sent");
        assert_eq!(sent["recipient"], zkas(&payee_addr), "a private send still names whom it paid");
        assert_eq!(sent["memo"], "rent march");
        assert_eq!(sent["amountSompi"], 120_000_000u64);
        assert_eq!(sent["feeKnown"], true);
        assert!(payer.known_bytes().is_empty());

        assert_eq!(row(&live)["memo"], "rent march", "read while pending");
        assert_eq!(row(&live)["credits"][0]["memo"], "rent march");
        assert_eq!(row(&live)["credits"][0]["recipient"], zkas(&payee_addr));
        assert_eq!(row(&live)["credits"][0]["index"], payee_index.to_string(), "which of its addresses was paid");

        // The receiver that was away: the row waits for the detail chunk of its hour.
        assert!(row(&late)["memo"].is_null());
        let wanted: serde_json::Value = serde_json::from_str(&late.details_wanted()).unwrap();
        assert_eq!(wanted[0]["txid"], txid_hex);
        assert_eq!(wanted[0]["daa"], 1_100);
        let genesis: [u8; 32] = kaspa_consensus_core::config::params::MAINNET_PARAMS.genesis.hash.as_bytes();
        let (seg, chunk) = (0u64, kaspa_shielded_core::details::chunk_index(0, 1_100));
        let file = kaspa_shielded_core::details::encode_chunk(&genesis, seg, chunk, &[kaspa_shielded_core::details::DetailTx::from_bundle(txid, 1_100, &bundle)]);
        assert!(late.apply_detail_chunk(&file, seg, chunk + 1).is_err(), "a chunk under the wrong name is refused");
        assert_eq!(late.apply_detail_chunk(&file, seg, chunk).unwrap(), 1);
        assert_eq!(row(&late)["memo"], "rent march");
        assert_eq!(late.details_wanted(), "[]", "nothing left to fetch");

        // Known details survive the page's store.
        let kept = {
            let (mut e, _) = funded([28u8; 32]);
            let r: serde_json::Value =
                serde_json::from_str(&e.prepare_payment(&hex::encode([28u8; 32]), &payees, "{}").unwrap()).unwrap();
            e.mark_sent(&r["positions"].to_string(), r["txid"].as_str().unwrap(), r["outflow"].as_u64().unwrap()).unwrap();
            e.known_bytes()
        };
        let (mut back, _) = funded([28u8; 32]);
        back.load_known(&kept);
        assert_eq!(back.known_bytes(), kept);
    }

    /// Consolidation in the browser: the settled coins merge into one coin of the wallet's own,
    /// only the fee leaves, and the merged amount is owed back as change until it lands.
    #[test]
    fn a_browser_consolidation_merges_into_one_coin() {
        let sk = [24u8; 32];
        let (mut e, notes) = funded(sk);
        let r: serde_json::Value = serde_json::from_str(&e.prepare_payment(&hex::encode(sk), "[]", r#"{"consolidate":true}"#).unwrap()).unwrap();
        let b = verified(&r);
        assert_eq!(r["merged"], 6);
        let fee = r["fee"].as_u64().unwrap();
        assert_eq!(r["outflow"].as_u64().unwrap(), fee, "only the fee leaves");
        let mut seen = WalletDb::from_seed(sk).unwrap();
        seen.ingest_block(&notes, &[]);
        seen.ingest_block(&[], &[&b]);
        let v: Vec<u64> = seen.notes().iter().map(|n| n.value()).collect();
        assert_eq!(v, vec![3_000_000_000 - fee], "one coin, no change split");
        e.mark_sent(&r["positions"].to_string(), &hex::encode([7u8; 32]), fee).unwrap();
        let st: serde_json::Value = serde_json::from_str(&e.status()).unwrap();
        assert_eq!(st["pending_change_sompi"], (3_000_000_000 - fee).to_string());
    }

    /// A wallet service's scan receipt adopted by the browser engine: same balance and coins,
    /// spendable; refused against a different chain frontier, or for another key.
    #[test]
    fn a_service_scan_receipt_is_adopted_and_checked() {
        let sk = [27u8; 32];
        let (mut e, _) = funded(sk);
        // A service writes its receipt with its coins witnessed at the tip; taking the anchor no
        // longer advances them as a side effect, so the fixture does it as the service would.
        let size = e.db.size();
        e.db.advance_witnesses(size);
        let receipt = e.db.to_scan_receipt(genesis(), 1000).expect("witnessed at the anchor");
        let fs = e.db.tip_frontier_state().unwrap();
        let node = Boundary { block: hex::encode([79u8; 32]), daa: 1000, size: fs.size, leaf: hex::encode(fs.leaf.unwrap()), ommers: fs.ommers.iter().map(hex::encode).collect() };
        let fvk = hex::encode(e.db.fvk().to_bytes());
        let mut got = Engine::from_receipt(&fvk, &receipt, &serde_json::to_string(&node).unwrap(), 900).unwrap();
        assert_eq!(got.db.balance(), e.db.balance());
        assert_eq!(got.db.notes().len(), e.db.notes().len());
        assert_eq!(got.low(), hex::encode([79u8; 32]));
        assert_eq!(got.scanned(), 1000);
        // Spendable: the adopted coins prove a payment at the same anchor.
        got.set_anchor(&serde_json::to_string(&node).unwrap()).unwrap();
        let to = zkas(&address_bytes_from_seed([97u8; 32]).unwrap());
        let r: serde_json::Value = serde_json::from_str(&got.prepare_send(&hex::encode(sk), &to, 100_000_000, "").unwrap()).unwrap();
        verified(&r);
        // A frontier that is not the chain's at that block: refused.
        let mut wrong = node.clone();
        wrong.size += 1;
        assert!(Engine::from_receipt(&fvk, &receipt, &serde_json::to_string(&wrong).unwrap(), 900).is_err());
        // The block at another DAA: refused.
        let mut other = node.clone();
        other.daa = 999;
        assert!(Engine::from_receipt(&fvk, &receipt, &serde_json::to_string(&other).unwrap(), 900).is_err());
        // Another key: refused.
        let stranger = hex::encode(WalletDb::from_seed([3u8; 32]).unwrap().fvk().to_bytes());
        assert!(Engine::from_receipt(&stranger, &receipt, &serde_json::to_string(&node).unwrap(), 900).is_err());
    }

    /// A funded browser wallet's own receipt carries its coins, witnessed at the cursor, and is
    /// adopted with the same balance; a coin's witness the wallet never climbed is climbed first.
    #[test]
    fn a_funded_browser_wallet_exports_a_receipt_with_its_coins() {
        let sk = [28u8; 32];
        let (mut e, _) = funded(sk);
        let r: serde_json::Value = serde_json::from_str(&e.scan_receipt().unwrap()).unwrap();
        assert_eq!(r["notes"], 6);
        let bytes = hex::decode(r["receipt"].as_str().unwrap()).unwrap();
        let fs = e.db.tip_frontier_state().unwrap();
        let node = Boundary { block: e.low(), daa: e.scanned(), size: fs.size, leaf: hex::encode(fs.leaf.unwrap()), ommers: fs.ommers.iter().map(hex::encode).collect() };
        let fvk = hex::encode(e.db.fvk().to_bytes());
        let got = Engine::from_receipt(&fvk, &bytes, &serde_json::to_string(&node).unwrap(), 0).unwrap();
        assert_eq!(got.db.balance(), e.db.balance());
        assert_eq!(got.db.notes().len(), 6);
        let (db, _) = WalletDb::from_scan_receipt(sk, genesis(), &bytes).expect("walletd's importer takes it");
        assert_eq!(db.balance(), e.db.balance());
    }

    /// Several payees in one browser payment, and private sends (not readable back from the seed).
    #[test]
    fn a_browser_payment_pays_several_and_can_be_private() {
        let sk = [26u8; 32];
        let (mut e, notes) = funded(sk);
        let (a, b) = (address_bytes_from_seed([91u8; 32]).unwrap(), address_bytes_from_seed([92u8; 32]).unwrap());
        let payees = serde_json::json!([
            { "to": zkas(&a), "amount_sompi": "100000000", "memo": "one" },
            { "to": zkas(&b), "amount_sompi": "250000000" },
        ])
        .to_string();
        let r: serde_json::Value = serde_json::from_str(&e.prepare_payment(&hex::encode(sk), &payees, "{}").unwrap()).unwrap();
        let bundle = verified(&r);
        assert_eq!(r["outflow"].as_u64().unwrap(), 350_000_000 + r["fee"].as_u64().unwrap());
        for (seed, want) in [([91u8; 32], 100_000_000u128), ([92u8; 32], 250_000_000u128)] {
            let mut p = WalletDb::from_seed(seed).unwrap();
            p.ingest_block(&[], &[&bundle]);
            assert_eq!(p.balance(), want);
        }
        // Recoverable (default): a restore from the seed can name the recipients.
        let mut restored = WalletDb::from_seed(sk).unwrap();
        restored.ingest_block(&notes, &[]);
        restored.ingest_block_with_meta(&[], &[&bundle], Some(&kaspa_shielded_core::walletdb::BlockMeta { coinbase_txid: [0xa2; 32], txids: vec![[0xb2; 32]], timestamp_ms: 2_000, daa_score: 20 }));
        assert!(restored.history().iter().any(|h| h.recipient.is_some() && h.credits.len() == 2), "both recipients named");
        // Private: the same payment cannot be read back.
        let r: serde_json::Value = serde_json::from_str(&e.prepare_payment(&hex::encode(sk), &payees, r#"{"recoverable":false}"#).unwrap()).unwrap();
        let bundle = verified(&r);
        let mut restored = WalletDb::from_seed(sk).unwrap();
        restored.ingest_block(&notes, &[]);
        restored.ingest_block_with_meta(&[], &[&bundle], Some(&kaspa_shielded_core::walletdb::BlockMeta { coinbase_txid: [0xa2; 32], txids: vec![[0xb2; 32]], timestamp_ms: 2_000, daa_score: 20 }));
        assert!(!restored.history().is_empty(), "the payment is still in the history");
        assert!(restored.history().iter().all(|h| h.recipient.is_none() && h.credits.is_empty()), "nothing names a recipient");
        // Refusals: no payee, a zero amount, an amount that is not whole sompi.
        assert!(e.prepare_payment(&hex::encode(sk), "[]", "{}").unwrap_err().contains("no payee"));
        let zero = serde_json::json!([{ "to": zkas(&a), "amount_sompi": "0" }]).to_string();
        assert!(e.prepare_payment(&hex::encode(sk), &zero, "{}").unwrap_err().contains("more than zero"));
        let frac = serde_json::json!([{ "to": zkas(&a), "amount_sompi": "1.5" }]).to_string();
        assert!(e.prepare_payment(&hex::encode(sk), &frac, "{}").unwrap_err().contains("whole number"));
    }

    /// Voting in the browser: the wallet's coins at a poll's snapshot become ballots the tally
    /// counts, and a ballot is posted with an ordinary payment the consensus verifier accepts.
    #[test]
    fn a_browser_wallet_votes_and_posts_its_ballot() {
        use kaspa_shielded_core::vote::{BoxMessage, Offered, Poll, Tally, check_ballot};
        let sk = [28u8; 32];
        let (mut e, _) = funded(sk);
        let poll = Poll {
            network: genesis(),
            snapshot_block: [0x51; 32],
            snapshot_daa: 900,
            snapshot_leaves: e.db.size(),
            snapshot_root: e.db.anchor(),
            snapshot_nullifiers: 0,
            snapshot_spent_hash: kaspa_shielded_core::vote::spent_set_hash([]),
            open_daa: 1_000,
            close_daa: 2_000,
            min_weight: 1,
            text_hash: [0; 32],
            title: "browser poll".into(),
            choices: vec!["yes".into(), "no".into()],
            setup: Default::default(),
        };
        let poll_hex = hex::encode(poll.to_bytes());
        let w: serde_json::Value = serde_json::from_str(&e.vote_weight(&poll_hex, "[]", "[]").unwrap()).unwrap();
        assert_eq!((w["weight_sompi"].as_str().unwrap(), w["notes"].as_u64().unwrap(), w["groups"].as_array().unwrap().len()), ("3000000000", 6, 2));
        // A coin already voted with is left out and the rest regrouped; the totals still cover it.
        let used = w["groups"][0]["positions"][1].as_u64().unwrap();
        let rest: serde_json::Value = serde_json::from_str(&e.vote_weight(&poll_hex, &format!("[{used}]"), "[]").unwrap()).unwrap();
        let listed: Vec<u64> = rest["groups"].as_array().unwrap().iter().flat_map(|g| g["positions"].as_array().unwrap().iter().map(|p| p.as_u64().unwrap())).collect();
        assert_eq!((listed.len(), listed.contains(&used), rest["notes"].as_u64().unwrap()), (5, false, 6));

        // Six coins are two ballots: four coins, then two. Both count; together the whole weight.
        let mut tally = Tally::new(poll.clone());
        let mut bodies = Vec::new();
        for (index, (notes, weight)) in [(4u64, 2_000_000_000u64), (2, 1_000_000_000)].into_iter().enumerate() {
            let group = &w["groups"][index];
            assert_eq!(group["weight_sompi"].as_str().unwrap(), weight.to_string());
            let r: serde_json::Value = serde_json::from_str(&e.prepare_ballot(&hex::encode(sk), &poll_hex, 1, &group["positions"].to_string()).unwrap()).unwrap();
            assert_eq!((r["notes"].as_u64().unwrap(), r["weight_sompi"].as_str().unwrap()), (notes, weight.to_string().as_str()));
            let body = hex::decode(r["ballot_hex"].as_str().unwrap()).unwrap();
            assert_eq!(check_ballot(&poll, &body).unwrap().weight, weight);
            assert_eq!(tally.offer(&BoxMessage::ballot(&poll.id(), body.clone()), 1_500, |_| false), Offered::Counted { choice: 1, weight });
            bodies.push(body);
        }
        assert_eq!(tally.totals(), &[0, 3_000_000_000]);
        let first = w["groups"][0]["positions"].to_string();
        assert!(e.prepare_ballot(&hex::encode(sk), &poll_hex, 1, "[]").unwrap_err().contains("1 to 4 notes"));
        assert!(e.prepare_ballot(&hex::encode(sk), &poll_hex, 1, "[0,1,2,3,4]").unwrap_err().contains("1 to 4 notes"));
        assert!(e.prepare_ballot(&hex::encode(sk), &poll_hex, 1, "[0,0]").unwrap_err().contains("named twice"));
        assert!(e.prepare_ballot(&hex::encode(sk), &poll_hex, 1, "[99]").unwrap_err().contains("holds no coin"));
        assert!(e.prepare_ballot(&hex::encode([29u8; 32]), &poll_hex, 1, &first).unwrap_err().contains("does not belong"));
        assert!(e.prepare_ballot(&hex::encode(sk), &poll_hex, 2, &first).unwrap_err().contains("no such choice"));

        // Posting: one coin pays the fee, the carrier is a valid payment and reads back as the ballot.
        // Every coin of this wallet is a snapshot coin, so the fee may only come from coins that
        // have voted: none named, nothing to pay with; the ballot's own coins named, one of them pays.
        assert!(w["spent_since_snapshot"] == false);
        assert!(e.prepare_carrier(&hex::encode(sk), &poll_hex, &hex::encode(&bodies[0]), "[]").unwrap_err().contains("still have to vote"));
        let r: serde_json::Value = serde_json::from_str(&e.prepare_carrier(&hex::encode(sk), &poll_hex, &hex::encode(&bodies[0]), &first).unwrap()).unwrap();
        let carrier = verified(&r);
        assert_eq!(r["outflow"], r["fee"]);
        assert_eq!(r["positions"].as_array().unwrap().len(), 1);
        let payer = r["positions"][0].as_u64().unwrap();
        assert!(w["groups"][0]["positions"].as_array().unwrap().iter().any(|p| p.as_u64() == Some(payer)), "the fee coin is one that voted");
        assert_eq!(BoxMessage::read(&carrier), Some(Ok(BoxMessage::ballot(&poll.id(), bodies[0].clone()))));
        // A ballot that would not count is not paid for.
        let mut flipped = bodies[0].clone();
        flipped[0] = 0;
        assert!(e.prepare_carrier(&hex::encode(sk), &poll_hex, &hex::encode(flipped), &first).unwrap_err().contains("invalid"));

        // A poll of another network, or whose snapshot root is not this chain's, yields nothing.
        let mut other = poll.clone();
        other.network = [9; 32];
        assert!(e.vote_weight(&hex::encode(other.to_bytes()), "[]", "[]").unwrap_err().contains("another network"));
        let mut bogus = poll.clone();
        bogus.snapshot_root = [7; 32];
        assert!(e.prepare_ballot(&hex::encode(sk), &hex::encode(bogus.to_bytes()), 0, &first).unwrap_err().contains("snapshot root"));

        // Once the carrier is sent, a snapshot coin is on its way out. It had voted, so the weight
        // shown is not short on its account; the same spend of a coin that had not voted would be.
        e.mark_sent(&r["positions"].to_string(), &hex::encode([6u8; 32]), r["outflow"].as_u64().unwrap()).unwrap();
        let after: serde_json::Value = serde_json::from_str(&e.vote_weight(&poll_hex, &first, "[]").unwrap()).unwrap();
        assert_eq!((after["spent_since_snapshot"].as_bool(), after["notes"].as_u64()), (Some(false), Some(5)));
        let unvoted: serde_json::Value = serde_json::from_str(&e.vote_weight(&poll_hex, "[]", "[]").unwrap()).unwrap();
        assert_eq!(unvoted["spent_since_snapshot"].as_bool(), Some(true));
        assert!(e.vote_weight(&poll_hex, "[]", "[\"zz\"]").is_err());
    }

    /// Coins a vote depends on (a ballot in a poll that holds its coins, a roll registration) are
    /// left alone by payments, merges and vote fees; a payment that needs them says so and takes
    /// them only when told to.
    /// Announcing a poll and publishing its text are paid, when the wallet has one, with a coin
    /// from after the poll's snapshot, so the maker can still vote every coin the poll counts;
    /// with only snapshot coins, one of them pays. The fee asked for is the fee paid.
    #[test]
    fn announcing_a_poll_spares_the_coins_that_can_vote_in_it() {
        use kaspa_shielded_core::vote::{BoxMessage, Poll};
        let sk = [33u8; 32];
        let (mut e, _) = funded(sk);
        let sk_hex = hex::encode(sk);
        let text = b"the proposal";
        let poll_at = |leaves: u64| Poll {
            network: genesis(),
            snapshot_block: [0x53; 32],
            snapshot_daa: 900,
            snapshot_leaves: leaves,
            snapshot_root: [7; 32],
            snapshot_nullifiers: 0,
            snapshot_spent_hash: kaspa_shielded_core::vote::spent_set_hash([]),
            open_daa: 1_000,
            close_daa: 2_000,
            min_weight: 1,
            text_hash: kaspa_shielded_core::vote::text_hash(text),
            title: "made here".into(),
            choices: vec!["yes".into(), "no".into()],
            setup: Default::default(),
        };
        // Six equal coins at positions 0 to 5. A snapshot after the first four: a later coin pays.
        let poll = poll_at(4);
        let poll_hex = hex::encode(poll.to_bytes());
        let r: serde_json::Value = serde_json::from_str(&e.prepare_announce_carrier(&sk_hex, &poll_hex, "100000000").unwrap()).unwrap();
        assert!(r["positions"][0].as_u64().unwrap() >= 4, "{}", r["positions"]);
        assert_eq!(r["fee"].as_u64(), Some(100_000_000));
        let bundle = verified(&r);
        assert_eq!(bundle.value_balance, 100_000_000);
        assert_eq!(BoxMessage::read(&bundle).unwrap().unwrap(), BoxMessage::announce(&poll));
        // The text is the poll's or nothing is built; it is paid the same way, at the minimum fee.
        assert!(e.prepare_text_carrier(&sk_hex, &poll_hex, &hex::encode(b"another text")).is_err());
        let t: serde_json::Value = serde_json::from_str(&e.prepare_text_carrier(&sk_hex, &poll_hex, &hex::encode(text)).unwrap()).unwrap();
        assert!(t["positions"][0].as_u64().unwrap() >= 4);
        assert_eq!(BoxMessage::read(&verified(&t)).unwrap().unwrap(), BoxMessage::text(&poll, text).unwrap());
        // Every coin is from the snapshot: one of them pays rather than nothing being announced.
        let all = poll_at(e.db.size());
        let r: serde_json::Value = serde_json::from_str(&e.prepare_announce_carrier(&sk_hex, &hex::encode(all.to_bytes()), "0").unwrap()).unwrap();
        assert!(r["positions"][0].as_u64().unwrap() < e.db.size());
        // Another network's poll is not announced from here.
        let foreign = Poll { network: [9; 32], ..poll_at(4) };
        assert!(e.prepare_announce_carrier(&sk_hex, &hex::encode(foreign.to_bytes()), "0").is_err());
    }

    /// A delegation built with the vote key from the roll's pool records is a transfer the pool
    /// takes: the delegate's vote key then holds the weight and the delegator's no longer does.
    #[test]
    fn a_delegation_built_on_the_device_moves_the_pool_notes_to_the_delegate() {
        use kaspa_shielded_core::vote_roll::{PoolBuilder, PoolOffered, Roll, build_registration, records_to_bytes, vote_seed};
        let sk = [31u8; 32];
        let (e, _) = funded(sk);
        let roll = Roll {
            network: genesis(),
            snapshot_block: [0x52; 32],
            snapshot_daa: 900,
            snapshot_leaves: e.db.size(),
            snapshot_root: e.db.anchor(),
            snapshot_nullifiers: 0,
            snapshot_spent_hash: kaspa_shielded_core::vote::spent_set_hash([]),
            register_open: 901,
            register_close: 950,
            lock_until: 900,
            standing: false,
            delegation: true,
            title: "delegates".into(),
        };
        roll.validate().unwrap();
        let roll_hex = hex::encode(roll.to_bytes());
        let n = e.db.notes()[0].clone();
        let reg = build_registration(sk, vec![(n.note, e.db.witness_path(n.position).unwrap())], &roll, &[300_000_000, 200_000_000]).unwrap();
        let mut pool = PoolBuilder::new(roll.clone());
        assert_eq!(pool.offer(&roll.registration_message(&reg), 910, |_| false), PoolOffered::Registered);
        pool.freeze();
        let records_hex = hex::encode(records_to_bytes(&pool.records_at(u64::MAX)));
        let sk_hex = hex::encode(sk);
        let delegate_seed = vote_seed(&[77u8; 32], &roll.id());
        let to = hex::encode(address_bytes_from_seed(delegate_seed).unwrap());

        // Refused: this wallet's own vote address, something that is no address, a roll without
        // delegation, and a wallet with nothing in the pool.
        let own = hex::encode(address_bytes_from_seed(vote_seed(&sk, &roll.id())).unwrap());
        assert!(pool_transfer_with_key(&sk_hex, &roll_hex, &records_hex, &own, "[]").is_err());
        assert!(pool_transfer_with_key(&sk_hex, &roll_hex, &records_hex, "abcd", "[]").is_err());
        let fixed = Roll { delegation: false, ..roll.clone() };
        assert!(pool_transfer_with_key(&sk_hex, &hex::encode(fixed.to_bytes()), &records_hex, &to, "[]").is_err());
        assert!(pool_transfer_with_key(&hex::encode([32u8; 32]), &roll_hex, &records_hex, &to, "[]").is_err());

        let built: serde_json::Value = serde_json::from_str(&pool_transfer_with_key(&sk_hex, &roll_hex, &records_hex, &to, "[]").unwrap()).unwrap();
        // Notes a transfer posted a moment ago already moves are left alone.
        let positions: Vec<u64> = built["positions"].as_array().unwrap().iter().map(|p| p.as_u64().unwrap()).collect();
        assert_eq!(positions.len(), 2);
        let rest: serde_json::Value =
            serde_json::from_str(&pool_transfer_with_key(&sk_hex, &roll_hex, &records_hex, &to, &serde_json::json!([positions[0]]).to_string()).unwrap()).unwrap();
        assert_eq!((rest["notes"].as_u64(), rest["positions"][0].as_u64()), (Some(1), Some(positions[1])));
        assert!(pool_transfer_with_key(&sk_hex, &roll_hex, &records_hex, &to, &serde_json::json!(positions).to_string()).is_err());
        assert_eq!((built["weight_sompi"].as_str(), built["notes"].as_u64(), built["left"].as_u64()), (Some("500000000"), Some(2), Some(0)));
        assert_eq!(built["roll_id"], hex::encode(roll.id()));
        let transfer_hex = built["transfer_hex"].as_str().unwrap();
        let transfer = kaspa_shielded_core::bundle::ShieldedBundle::from_bytes_at(&hex::decode(transfer_hex).unwrap(), true).unwrap();
        assert_eq!(pool.offer(&roll.transfer_message(&transfer), 960, |_| false), PoolOffered::Transferred);
        let holds = |seed: [u8; 32]| {
            let mut db = WalletDb::from_seed(seed).unwrap();
            for r in &pool.records_at(u64::MAX) {
                db.ingest_block_compact_with_meta(&[], std::slice::from_ref(r), None);
            }
            let mut values: Vec<u64> = db.notes().iter().map(|n| n.value()).filter(|v| *v > 0).collect();
            values.sort_unstable();
            values
        };
        assert_eq!((holds(delegate_seed), holds(vote_seed(&sk, &roll.id()))), (vec![200_000_000, 300_000_000], vec![]), "note for note, sizes kept");
        // Nothing left to delegate once it has moved.
        let after = hex::encode(records_to_bytes(&pool.records_at(u64::MAX)));
        assert!(pool_transfer_with_key(&sk_hex, &roll_hex, &after, &to, "[]").is_err());
    }

    #[test]
    fn reserved_coins_are_not_spent_unless_the_user_says_so() {
        use kaspa_shielded_core::vote::{Hold, Poll, Setup};
        let sk = [31u8; 32];
        let (mut e, _) = funded(sk);
        let to = zkas(&address_bytes_from_seed([97u8; 32]).unwrap());
        let pay = |e: &mut Engine, amount: u64, opts: &str| -> Result<Vec<u64>, String> {
            let payees = serde_json::json!([{ "to": to, "amount_sompi": amount.to_string() }]).to_string();
            let r: serde_json::Value = serde_json::from_str(&e.prepare_payment(&hex::encode(sk), &payees, opts)?).unwrap();
            Ok(r["positions"].as_array().unwrap().iter().map(|p| p.as_u64().unwrap()).collect())
        };
        // Four of the six 5-ZKAS coins are reserved: positions 0 to 3, two of them only to DAA 900
        // (the engine is at 1,000, so those two are free again).
        e.set_reserved(r#"[{"position":0,"until_daa":null},{"position":1,"until_daa":5000},{"position":2,"until_daa":900},{"position":3,"until_daa":900}]"#).unwrap();
        assert!(e.is_reserved(0) && e.is_reserved(1) && !e.is_reserved(2) && !e.is_reserved(4));
        // 12 ZKAS: three coins, none of them reserved.
        let used = pay(&mut e, 1_200_000_000, "{}").unwrap();
        assert!(used.iter().all(|p| *p >= 2), "paid from free coins: {used:?}");
        // 22 ZKAS needs more than the four free coins hold: refused with the marker, nothing built.
        let err = pay(&mut e, 2_200_000_000, "{}").unwrap_err();
        assert!(err.starts_with(RESERVED_ERROR), "{err}");
        // The user says spend them: it goes through and takes a reserved coin.
        let used = pay(&mut e, 2_200_000_000, r#"{"spend_reserved":true}"#).unwrap();
        assert!(used.iter().any(|p| *p < 2));
        // More than the whole wallet holds is the ordinary error, not the reserved one.
        let err = pay(&mut e, 9_900_000_000, "{}").unwrap_err();
        assert!(!err.starts_with(RESERVED_ERROR) && err.contains("not enough"), "{err}");
        // A merge leaves reserved coins out.
        let r: serde_json::Value = serde_json::from_str(&e.prepare_payment(&hex::encode(sk), "[]", r#"{"consolidate":true}"#).unwrap()).unwrap();
        assert_eq!(r["merged"], 4);
        assert!(r["positions"].as_array().unwrap().iter().all(|p| p.as_u64().unwrap() >= 2));
        e.set_reserved(r#"[{"position":0,"until_daa":null},{"position":1,"until_daa":null},{"position":2,"until_daa":null},{"position":3,"until_daa":null},{"position":4,"until_daa":null}]"#).unwrap();
        let err = e.prepare_payment(&hex::encode(sk), "[]", r#"{"consolidate":true}"#).unwrap_err();
        assert!(err.starts_with(RESERVED_ERROR), "{err}");
        assert!(e.set_reserved("nonsense").is_err());

        // A poll that holds its coins: the fee of a self-posted ballot never comes from a coin that
        // voted (spending it would take the ballot out), nor from a coin another vote depends on.
        e.set_reserved("[]").unwrap();
        let poll = Poll {
            network: genesis(),
            snapshot_block: [0x51; 32],
            snapshot_daa: 900,
            snapshot_leaves: e.db.size(),
            snapshot_root: e.db.anchor(),
            snapshot_nullifiers: 0,
            snapshot_spent_hash: kaspa_shielded_core::vote::spent_set_hash([]),
            open_daa: 950,
            close_daa: 2_000,
            min_weight: 1,
            text_hash: [0; 32],
            title: "hold".into(),
            choices: vec!["yes".into(), "no".into()],
            setup: Setup { hold: Hold::UntilClose, ..Setup::default() },
        };
        let poll_hex = hex::encode(poll.to_bytes());
        let b: serde_json::Value = serde_json::from_str(&e.prepare_ballot(&hex::encode(sk), &poll_hex, 0, "[0,1]").unwrap()).unwrap();
        let ballot = b["ballot_hex"].as_str().unwrap();
        // Every coin of this wallet is a snapshot coin: in a hold poll none may pay, voted or not.
        let err = e.prepare_carrier(&hex::encode(sk), &poll_hex, ballot, "[0,1]").unwrap_err();
        assert!(err.contains("receive a coin to pay from"), "{err}");
        // The weight says so before anything is proven: no coin received after the snapshot can
        // pay, and it names the smallest coin still to vote as the one to keep out of the vote.
        let w: serde_json::Value = serde_json::from_str(&e.vote_weight(&poll_hex, "[0,1]", "[]").unwrap()).unwrap();
        assert_eq!(w["payers"].as_array().unwrap().len(), 0);
        let fee_coin = w["fee_coin"]["position"].as_u64().expect("a coin to keep out and pay with");
        assert!(![0u64, 1].contains(&fee_coin));
        assert!(w["carrier_fee_sompi"].as_str().unwrap().parse::<u64>().unwrap() > 0);
        // Named as the fee coin, that coin pays; the coins that voted still never do.
        let named = serde_json::json!({ "voted": [0, 1], "fee_coin": fee_coin }).to_string();
        let r: serde_json::Value = serde_json::from_str(&e.prepare_carrier(&hex::encode(sk), &poll_hex, ballot, &named).unwrap()).unwrap();
        assert_eq!(r["positions"][0].as_u64(), Some(fee_coin));
        let voted_named = serde_json::json!({ "voted": [0, 1], "fee_coin": 0 }).to_string();
        assert!(e.prepare_carrier(&hex::encode(sk), &poll_hex, ballot, &voted_named).is_err());
        // The same ballot in a poll without a hold may be paid by a coin that voted.
        let mut free = poll.clone();
        free.setup = Setup::default();
        let free_hex = hex::encode(free.to_bytes());
        let b: serde_json::Value = serde_json::from_str(&e.prepare_ballot(&hex::encode(sk), &free_hex, 0, "[0,1]").unwrap()).unwrap();
        let r: serde_json::Value = serde_json::from_str(&e.prepare_carrier(&hex::encode(sk), &free_hex, b["ballot_hex"].as_str().unwrap(), "[0,1]").unwrap()).unwrap();
        assert!([0u64, 1].contains(&r["positions"][0].as_u64().unwrap()));
        // Unless another vote depends on those coins.
        e.set_reserved(r#"[{"position":0,"until_daa":null},{"position":1,"until_daa":null}]"#).unwrap();
        assert!(e.prepare_carrier(&hex::encode(sk), &free_hex, b["ballot_hex"].as_str().unwrap(), "[0,1]").is_err());
    }

    /// One big coin paying a small amount: the change comes back as separate coins (each
    /// settles on its own, so the next payment does not wait for all of it), in a bundle the
    /// consensus verifier accepts, with the same fee.
    #[test]
    fn a_wallet_with_one_coin_gets_its_change_back_as_several() {
        let sk = [23u8; 32];
        let mine = address_bytes_from_seed(sk).unwrap();
        let mut db = WalletDb::from_seed(sk).unwrap();
        db.ingest_block(&[(derive_coinbase_note_desc(mine, &[7, 7, 7]), 5_000_000_000u64)], &[]);
        let fvk_hex = hex::encode(db.fvk().to_bytes());
        let mut out = CHECKPOINT_MAGIC.to_vec();
        out.extend_from_slice(&[0u8; 32]);
        out.extend_from_slice(&1000u64.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes());
        let body = db.to_checkpoint();
        out.extend_from_slice(&(body.len() as u64).to_le_bytes());
        out.extend_from_slice(&body);
        let mut e = Engine::restore_from(&fvk_hex, &out).unwrap();
        let fs = e.db.tip_frontier_state().unwrap();
        let boundary = Boundary { block: hex::encode([78u8; 32]), daa: 1000, size: fs.size, leaf: hex::encode(fs.leaf.unwrap()), ommers: fs.ommers.iter().map(hex::encode).collect() };
        e.set_anchor(&serde_json::to_string(&boundary).unwrap()).unwrap();
        let to = zkas(&address_bytes_from_seed([98u8; 32]).unwrap());
        let amount = 100_000_000u64;
        let r: serde_json::Value = serde_json::from_str(&e.prepare_send(&hex::encode(sk), &to, amount, "").unwrap()).unwrap();
        let bytes = hex::decode(r["bundle_hex"].as_str().unwrap()).unwrap();
        let bundle = kaspa_shielded_core::bundle::ShieldedBundle::from_bytes_at(&bytes, true).unwrap();
        let net: [u8; 32] = kaspa_consensus_core::config::params::MAINNET_PARAMS.genesis.hash.as_bytes();
        let ctx = kaspa_shielded_wallet::tx::payment_tx_context();
        kaspa_shielded_core::verify::verify_bundle(&bundle, &kaspa_shielded_core::verify::sighash(&bundle, &net, &ctx)).expect("verifies");
        let fee = r["fee"].as_u64().unwrap();
        assert_eq!(fee, zkas_wallet_engine::payment::DEFAULT_FEE_SOMPI, "the split does not raise the fee");
        let mut seen = WalletDb::from_seed(sk).unwrap();
        seen.ingest_block(&[(derive_coinbase_note_desc(mine, &[7, 7, 7]), 5_000_000_000u64)], &[]);
        seen.ingest_block(&[], &[&bundle]);
        let change: Vec<u64> = seen.notes().iter().map(|n| n.value()).collect();
        assert_eq!(change.iter().sum::<u64>(), 5_000_000_000 - amount - fee);
        // 1 spend + 1 payee pads to 2 actions with no free slot: the one extra action (allowed
        // with threads, as in this native test) gives exactly two change coins.
        assert!(threads_available() > 1);
        assert_eq!(change.len(), 2, "two change coins");
        assert_eq!(bundle.actions.len(), 3);
        e.mark_sent(&r["positions"].to_string(), &hex::encode([6u8; 32]), amount + fee).unwrap();
        let st: serde_json::Value = serde_json::from_str(&e.status()).unwrap();
        assert_eq!(st["pending_change_sompi"], (5_000_000_000 - amount - fee).to_string(), "change owed back is the total");
    }
}

#[cfg(test)]
mod wasm_prover_fixture {
    //! The wasm prover checked by the consensus verifier, without funds:
    //!   ZKAS_SEND_FIXTURE=dir cargo test ... wasm_prover_fixture::write   (funded wallet + anchor)
    //!   node: wasm Engine.restore + set_anchor + prepare_send -> dir/bundle.hex
    //!   ZKAS_SEND_FIXTURE=dir cargo test ... wasm_prover_fixture::verify  (verify_bundle)
    use super::*;
    use kaspa_shielded_core::coinbase::derive_coinbase_note_desc;
    use kaspa_shielded_core::wallet::scan::address_bytes_from_seed;

    #[test]
    fn write() {
        let Ok(dir) = std::env::var("ZKAS_SEND_FIXTURE") else { return };
        let sk = [31u8; 32];
        let mine = address_bytes_from_seed(sk).unwrap();
        let mut db = WalletDb::from_seed(sk).unwrap();
        for b in 0..4u8 {
            db.ingest_block(&[(derive_coinbase_note_desc(mine, &[b, 3, 3]), 500_000_000)], &[]);
        }
        let e = Engine { db, low: [1; 32], scanned: 1000, birthday: 0, hash_every_leaf: false, unsettled: Preview::default(), unsettled_nfs: Default::default(), mempool: Preview::default(), anchor: None, prepared_known: Default::default() , reserved: Vec::new(), look: Lookahead::default() };
        let fs = e.db.tip_frontier_state().unwrap();
        let boundary = Boundary { block: hex::encode([78u8; 32]), daa: 1000, size: fs.size, leaf: hex::encode(fs.leaf.unwrap()), ommers: fs.ommers.iter().map(hex::encode).collect() };
        std::fs::write(format!("{dir}/checkpoint.bin"), e.checkpoint()).unwrap();
        std::fs::write(format!("{dir}/fvk.hex"), hex::encode(e.db.fvk().to_bytes())).unwrap();
        std::fs::write(format!("{dir}/anchor.json"), serde_json::to_string(&boundary).unwrap()).unwrap();
        std::fs::write(format!("{dir}/sk.hex"), hex::encode(sk)).unwrap();
        let to = String::from(&kaspa_addresses::Address::new(kaspa_addresses::Prefix::Mainnet, kaspa_addresses::Version::ShieldedOrchard, &address_bytes_from_seed([98u8; 32]).unwrap()));
        std::fs::write(format!("{dir}/to.txt"), to).unwrap();
    }

    #[test]
    fn verify() {
        let Ok(dir) = std::env::var("ZKAS_SEND_FIXTURE") else { return };
        let Ok(h) = std::fs::read_to_string(format!("{dir}/bundle.hex")) else { return };
        let bundle = kaspa_shielded_core::bundle::ShieldedBundle::from_bytes_at(&hex::decode(h.trim()).unwrap(), true).unwrap();
        assert_eq!(bundle.anchor_block, Some([78u8; 32]));
        let net: [u8; 32] = kaspa_consensus_core::config::params::MAINNET_PARAMS.genesis.hash.as_bytes();
        let sighash = kaspa_shielded_core::verify::sighash(&bundle, &net, &kaspa_shielded_wallet::tx::payment_tx_context());
        kaspa_shielded_core::verify::verify_bundle(&bundle, &sighash).expect("the WASM-built payment verifies");
        std::fs::write(format!("{dir}/VERIFIED"), "ok").unwrap();
    }
}

#[cfg(test)]
mod light_tests {
    use super::*;
    use kaspa_shielded_core::light::{encode, LightAction, LightBlock, KEEP_EVERY};
    use kaspa_shielded_core::wallet::scan::address_bytes_from_seed;

    /// 150 chain blocks, one coinbase output each to `pay(i)`, with the commitment `decode`
    /// would derive from the full block.
    fn chain(pay: impl Fn(usize) -> [u8; 43]) -> Vec<Block> {
        (0..150usize)
            .map(|i| {
                let mut hash = [0u8; 32];
                hash[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
                hash[31] = 0x77;
                let mut b = Block {
                    hash,
                    blue_score: 5_000 + i as u64,
                    daa_score: 10_000 + 2 * i as u64,
                    timestamp: 1_700_000_000_000 + 1000 * i as u64,
                    coinbase_txid: [i as u8; 32],
                    outputs: Vec::new(),
                    actions: Vec::new(),
                    txids: Vec::new(),
                };
                let r = pay(i);
                let desc = derive_coinbase_note_desc(r, &coinbase_note_seed(&b, 0));
                let cmx = coinbase_note_commitment_vartime(&desc, 1_000 + i as u64).unwrap().to_bytes();
                b.outputs.push((r.to_vec(), 1_000 + i as u64, Some(cmx)));
                b
            })
            .collect()
    }

    fn light_file(blocks: &[Block]) -> Vec<u8> {
        let lbs: Vec<LightBlock> = blocks
            .iter()
            .map(|b| LightBlock {
                hash: Some(b.hash),
                blue_score: b.blue_score,
                daa_score: b.daa_score,
                timestamp: b.timestamp,
                outputs: b.outputs.iter().map(|(s, v, c)| (s[..43].try_into().unwrap(), *v, *c)).collect(),
                txs: b.txids.iter().zip(&b.actions).map(|(t, a)| (*t, a.chunks(148).map(|r| LightAction::of(&CompactActionRecord::from_bytes(r).unwrap())).collect())).collect(),
            })
            .collect();
        encode(&genesis(), 9, KEEP_EVERY, &lbs).unwrap()
    }

    fn engine(sk: [u8; 32], from: [u8; 32]) -> Engine {
        let db = WalletDb::from_seed(sk).unwrap();
        let b = Boundary { block: hex::encode(from), daa: 1, size: 0, leaf: hex::encode([0u8; 32]), ommers: vec![] };
        Engine::create(&hex::encode(db.fvk().to_bytes()), &serde_json::to_string(&b).unwrap(), 1).unwrap()
    }

    #[test]
    fn a_light_segment_is_ingested_when_nothing_in_it_concerns_the_wallet() {
        let me = [3u8; 32];
        let stranger = address_bytes_from_seed([4u8; 32]).unwrap();
        let from = [0xaa; 32];
        let blocks = chain(|_| stranger);
        let last = blocks.last().unwrap();
        let to = Boundary { block: hex::encode(last.hash), daa: last.daa_score, size: 150, leaf: hex::encode([0u8; 32]), ommers: vec![] };
        // The full path, hashing every leaf, for the reference tree.
        let mut full = engine(me, from);
        full.set_hash_every_leaf(true);
        full.ingest(&blocks, None).unwrap();
        let mut light = engine(me, from);
        light.set_hash_every_leaf(true);
        let r: serde_json::Value = serde_json::from_str(&light.segment_light(&light_file(&blocks), 9, &hex::encode(from), &serde_json::to_string(&to).unwrap()).unwrap()).unwrap();
        assert!(r.get("needs_full").is_none(), "{r}");
        assert_eq!(r["ingested"], 150);
        assert_eq!(light.low(), hex::encode(last.hash), "the cursor is the segment's last block");
        assert_eq!(light.scanned(), last.daa_score);
        assert_eq!(light.tip_frontier(), full.tip_frontier(), "the same tree as from the full blocks");
        assert_eq!(light.db.size(), 150);
    }

    /// A wallet whose coins are kept as slices skips a segment that holds nothing for it by its
    /// probe file, ends on the same tree as a wallet reading every block, and still witnesses its
    /// coins identically.
    #[test]
    fn a_probe_skips_a_segment_that_holds_nothing_for_the_wallet() {
        use kaspa_shielded_core::light::encode_probe;
        use kaspa_shielded_core::slices::subtree_root;
        let me = [3u8; 32];
        let mine = address_bytes_from_seed(me).unwrap();
        let stranger = address_bytes_from_seed([4u8; 32]).unwrap();
        let from = [0xaa; 32];
        let blocks = chain(|i| if i == 5 || i == 20 { mine } else { stranger });
        let mut full = engine(me, from);
        full.set_hash_every_leaf(true);
        full.ingest(&blocks, None).unwrap();
        let roots: Vec<[u8; 32]> = (0..18u64)
            .map(|k| {
                let leaves: Vec<_> = (k * 8..k * 8 + 8).map(|i| kaspa_shielded_core::slices::node_from_bytes(&full.db.leaf_at(i).unwrap()).unwrap()).collect();
                subtree_root(&leaves, 3).unwrap().to_bytes()
            })
            .collect();
        // The light wallet reads blocks 0..64, rolls its base to 64 keeping its two coins as slices.
        let mut e = engine(me, from);
        e.db.set_slice_level_for_tests(3);
        assert!(e.db.set_slice_roots(roots.clone()));
        e.ingest(&blocks[..64], None).unwrap();
        let mut at64 = engine(me, from);
        at64.set_hash_every_leaf(true);
        at64.ingest(&blocks[..64], None).unwrap();
        let fs64 = at64.db.tip_frontier_state().unwrap();
        assert_eq!(e.db.rebase_freezing_notes(&fs64), Ok(2));
        // The probe of blocks 64..144 (to a slice boundary: the published roots end at 144).
        let lbs: Vec<LightBlock> = blocks[64..144]
            .iter()
            .map(|b| LightBlock {
                hash: Some(b.hash),
                blue_score: b.blue_score,
                daa_score: b.daa_score,
                timestamp: b.timestamp,
                outputs: b.outputs.iter().map(|(sc, v, c)| (sc[..43].try_into().unwrap(), *v, *c)).collect(),
                txs: Vec::new(),
            })
            .collect();
        let probe = encode_probe(&genesis(), 9, &lbs).unwrap();
        let mut at144 = engine(me, from);
        at144.set_hash_every_leaf(true);
        at144.ingest(&blocks[..144], None).unwrap();
        let fs = at144.db.tip_frontier_state().unwrap();
        let last = &blocks[143];
        let to = Boundary { block: hex::encode(last.hash), daa: last.daa_score, size: fs.size, leaf: hex::encode(fs.leaf.unwrap()), ommers: fs.ommers.iter().map(hex::encode).collect() };
        let r: serde_json::Value = serde_json::from_str(&e.probe_segment(&probe, 9, &hex::encode(blocks[63].hash), &serde_json::to_string(&to).unwrap()).unwrap()).unwrap();
        assert_eq!(r["jumped"], true, "{r}");
        assert_eq!(e.low(), hex::encode(last.hash));
        assert_eq!(e.db.tip_frontier_state(), Some(fs));
        // The rest read normally; the same tree and the same witnesses as the full wallet.
        e.ingest(&blocks[144..], None).unwrap();
        assert_eq!(e.tip_frontier(), full.tip_frontier());
        for p in [5u64, 20] {
            assert_eq!(e.db.witness_path_at(p, 150).map(|w| w.auth_path().to_vec()), full.db.witness_path_at(p, 150).map(|w| w.auth_path().to_vec()));
        }
        // A probe naming a payout to this wallet is not skipped.
        let mut paid = lbs.clone();
        paid[3].outputs[0].0 = mine;
        let probe = encode_probe(&genesis(), 9, &paid).unwrap();
        let mut f = engine(me, from);
        f.db.set_slice_level_for_tests(3);
        assert!(f.db.set_slice_roots(roots));
        f.ingest(&blocks[..64], None).unwrap();
        assert_eq!(f.db.rebase_freezing_notes(&fs64), Ok(2));
        let r: serde_json::Value = serde_json::from_str(&f.probe_segment(&probe, 9, &hex::encode(blocks[63].hash), &serde_json::to_string(&to).unwrap()).unwrap()).unwrap();
        assert_eq!(r["needs_light"], true);
        assert_eq!(f.low(), hex::encode(blocks[63].hash));
    }

    #[test]
    fn a_light_segment_paying_the_wallet_asks_for_the_full_segment() {
        let me = [3u8; 32];
        let mine = address_bytes_from_seed(me).unwrap();
        let stranger = address_bytes_from_seed([4u8; 32]).unwrap();
        let from = [0xaa; 32];
        let blocks = chain(|i| if i == 120 { mine } else { stranger });
        let last = blocks.last().unwrap();
        let to = Boundary { block: hex::encode(last.hash), daa: last.daa_score, size: 150, leaf: hex::encode([0u8; 32]), ommers: vec![] };
        let mut e = engine(me, from);
        let r: serde_json::Value = serde_json::from_str(&e.segment_light(&light_file(&blocks), 9, &hex::encode(from), &serde_json::to_string(&to).unwrap()).unwrap()).unwrap();
        assert_eq!(r["needs_full"], true);
        assert_eq!(e.low(), hex::encode(from), "nothing ingested");
        assert_eq!(e.db.size(), 0);
        // The full segment then finds the coin.
        e.ingest(&blocks, None).unwrap();
        assert_eq!(e.db.notes().len(), 1);
    }
}

#[cfg(test)]
mod look_tests {
    //! The behind wallet's look at the tip, and the scan receipt it can now export.
    use super::*;
    use kaspa_shielded_core::wallet::scan::address_bytes_from_seed;
    use std::io::Write;

    fn h(n: u64) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[..8].copy_from_slice(&n.to_le_bytes());
        b[31] = 0xAB;
        b
    }

    /// A chain block at `daa` (blue score = daa), one coinbase output of `value` to `to`.
    fn block(daa: u64, to: [u8; 43], value: u64) -> Vec<u8> {
        let mut o = Vec::new();
        o.extend_from_slice(&h(daa));
        o.extend_from_slice(&daa.to_le_bytes());
        o.extend_from_slice(&daa.to_le_bytes());
        o.extend_from_slice(&(1_700_000_000_000u64 + daa).to_le_bytes());
        o.extend_from_slice(&h(daa ^ 0xFFFF));
        o.extend_from_slice(&1u32.to_le_bytes());
        o.extend_from_slice(&43u16.to_le_bytes());
        o.extend_from_slice(&to);
        o.extend_from_slice(&value.to_le_bytes());
        o.push(0);
        o.extend_from_slice(&0u32.to_le_bytes());
        o.extend_from_slice(&0u32.to_le_bytes());
        o
    }

    fn page(sink: u64, reorged: bool, blocks: &[Vec<u8>]) -> Vec<u8> {
        let mut raw = PAGE_MAGIC.to_vec();
        raw.extend_from_slice(&genesis());
        raw.extend_from_slice(&sink.to_le_bytes());
        raw.push(reorged as u8);
        raw.extend_from_slice(&(blocks.len() as u32).to_le_bytes());
        for b in blocks {
            raw.extend_from_slice(b);
        }
        let mut z = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        z.write_all(&raw).unwrap();
        z.finish().unwrap()
    }

    fn other(n: u8) -> [u8; 43] {
        address_bytes_from_seed([n; 32]).unwrap()
    }

    /// An engine whose cursor is at DAA `scanned`, holding nothing.
    fn behind(sk: [u8; 32], scanned: u64) -> Engine {
        let db = WalletDb::from_seed(sk).unwrap();
        Engine { db, low: h(scanned), scanned, birthday: 0, hash_every_leaf: false, unsettled: Preview::default(), unsettled_nfs: Default::default(), mempool: Preview::default(), anchor: None, prepared_known: Default::default(), reserved: Vec::new(), look: Lookahead::default() }
    }

    fn st(e: &Engine) -> serde_json::Value {
        serde_json::from_str(&e.status()).unwrap()
    }

    /// A payment mined above a behind wallet's cursor shows as pending in at once; the balance,
    /// spendable and maturing are untouched; it stops counting once the scan passes its block.
    #[test]
    fn a_behind_wallet_sees_a_payment_above_its_cursor_as_pending_only() {
        let sk = [61u8; 32];
        let mine = address_bytes_from_seed(sk).unwrap();
        let mut e = behind(sk, 1_000);
        let blocks: Vec<_> = (5_000..5_010u64).map(|d| block(d, if d == 5_004 { mine } else { other(9) }, 250_000_000)).collect();
        let r: serde_json::Value = serde_json::from_str(&e.look_page(&page(5_300, false, &blocks), &hex::encode(h(4_999)), 5_300).unwrap()).unwrap();
        assert_eq!(r["blocks"], 10);
        assert_eq!(r["pending_in_sompi"], "250000000");
        let s = st(&e);
        assert_eq!(s["pending_in_sompi"], "250000000");
        assert_eq!(s["balance_sompi"], "0");
        assert_eq!(s["spendable_sompi"], "0");
        assert_eq!(s["maturing_sompi"], "0");
        // The scan reaches the block: counted by the balance from now on, never twice.
        e.scanned = 5_004;
        assert_eq!(st(&e)["pending_in_sompi"], "0");
    }

    /// The next look resumes from the newest settled block, keeps the previews it holds (a block
    /// read again is never counted twice), and a page that does not continue the look replaces it.
    #[test]
    fn the_look_resumes_from_its_newest_settled_block_without_counting_twice() {
        let sk = [62u8; 32];
        let mine = address_bytes_from_seed(sk).unwrap();
        let mut e = behind(sk, 1_000);
        assert_eq!(e.look_resume(), None, "nothing held: a fresh start");
        let first: Vec<_> = (5_000..5_300u64).map(|d| block(d, if d == 5_010 { mine } else { other(9) }, 100)).collect();
        e.look_page(&page(5_300, false, &first), &hex::encode(h(4_999)), 5_300).unwrap();
        // Settled = at least TIP_MARGIN below the sink: block 5,100.
        assert_eq!(e.look_resume(), Some(hex::encode(h(5_100))));
        // The same blocks again after it, plus newer ones: still one payment.
        let again: Vec<_> = (5_101..5_400u64).map(|d| block(d, if d == 5_350 { mine } else { other(9) }, 100)).collect();
        e.look_page(&page(5_400, false, &again), &hex::encode(h(5_100)), 5_400).unwrap();
        assert_eq!(st(&e)["pending_in_sompi"], "200", "5,010 kept, 5,350 added");
        // A page after a block the look does not hold replaces everything.
        let fresh: Vec<_> = (5_390..5_400u64).map(|d| block(d, other(9), 100)).collect();
        e.look_page(&page(5_400, false, &fresh), &hex::encode(h(77)), 5_400).unwrap();
        assert_eq!(st(&e)["pending_in_sompi"], "0");
        // Blocks below the window are dropped.
        let late: Vec<_> = (5_000..5_010u64).map(|d| block(d, mine, 100)).collect();
        e.look_page(&page(20_000, false, &late), &hex::encode(h(4_999)), 20_000).unwrap();
        assert!(e.look.entries.len() <= 1, "older than the window: nothing counts");
        assert_eq!(st(&e)["pending_in_sompi"], "0");
    }

    /// A reorged page empties the look; a page that reaches the margin does too (the margin
    /// preview covers those blocks), and a page that does not drops the stale margin and mempool.
    #[test]
    fn the_look_is_emptied_by_a_reorg_and_at_the_margin() {
        let sk = [63u8; 32];
        let mine = address_bytes_from_seed(sk).unwrap();
        let mut e = behind(sk, 1_000);
        let blocks: Vec<_> = (5_000..5_010u64).map(|d| block(d, mine, 100)).collect();
        e.look_page(&page(5_300, false, &blocks), &hex::encode(h(4_999)), 5_300).unwrap();
        assert_eq!(st(&e)["pending_in_sompi"], "1000");
        let r: serde_json::Value = serde_json::from_str(&e.look_page(&page(5_300, true, &[]), &hex::encode(h(5_009)), 5_300).unwrap()).unwrap();
        assert_eq!(r["reorged"], true);
        assert_eq!(st(&e)["pending_in_sompi"], "0");

        // A stale margin/mempool figure from the last time at the tip is dropped by a catch-up page.
        e.look_page(&page(5_300, false, &blocks), &hex::encode(h(4_999)), 5_300).unwrap();
        e.mempool = Preview { incoming: 7, outgoing: 0 };
        e.unsettled = Preview { incoming: 5, outgoing: 0 };
        let catchup: Vec<_> = (1_001..1_011u64).map(|d| block(d, other(9), 100)).collect();
        e.low = h(1_000);
        let r: serde_json::Value = serde_json::from_str(&e.page(&page(9_000, false, &catchup)).unwrap()).unwrap();
        assert_eq!(r["at_margin"], false);
        assert_eq!(st(&e)["pending_in_sompi"], "1000", "the look only: margin and mempool dropped");
        // Reaching the margin: the look goes, the margin preview counts the payment once.
        let tip: Vec<_> = (1_011..1_020u64).map(|d| block(d, if d == 1_015 { mine } else { other(9) }, 100)).collect();
        let r: serde_json::Value = serde_json::from_str(&e.page(&page(1_100, false, &tip)).unwrap()).unwrap();
        assert_eq!(r["at_margin"], true);
        assert_eq!(e.look.entries.len(), 0);
        assert_eq!(st(&e)["pending_in_sompi"], "100");
    }

    /// An empty wallet's receipt is walletd's format: walletd's importer (`from_scan_receipt_fvk`)
    /// and this engine's (`from_receipt`) both take it, resuming at the cursor with the same tree.
    #[test]
    fn an_empty_browser_wallet_exports_a_receipt_both_importers_take() {
        let sk = [64u8; 32];
        let mut e = behind(sk, 1_000);
        let blocks: Vec<_> = (1_001..1_301u64).map(|d| block(d, other(9), 100)).collect();
        e.page(&page(9_000, false, &blocks)).unwrap();
        assert_eq!(e.scanned(), 1_300);
        let r: serde_json::Value = serde_json::from_str(&e.scan_receipt().unwrap()).unwrap();
        assert_eq!(r["scannedDaa"], 1_300);
        assert_eq!(r["lowBlock"], hex::encode(h(1_300)));
        assert_eq!(r["anchorLeaves"], 300);
        let bytes = hex::decode(r["receipt"].as_str().unwrap()).unwrap();
        assert_eq!(r["bytes"], bytes.len());
        let fvk = e.db.fvk().to_bytes();
        let (db, meta) = WalletDb::from_scan_receipt_fvk(&fvk, genesis(), &bytes).expect("walletd's importer takes it");
        assert_eq!(meta.scanned_daa, 1_300);
        assert_eq!(db.size(), 300);
        assert_eq!(db.anchor(), e.db.anchor());
        let node = e.tip_frontier().unwrap();
        let mut nb: serde_json::Value = serde_json::from_str(&node).unwrap();
        nb["daa"] = 1_300.into();
        let got = Engine::from_receipt(&hex::encode(fvk), &bytes, &nb.to_string(), 0).expect("the browser importer takes it");
        assert_eq!(got.scanned(), 1_300);
        assert_eq!(got.low(), hex::encode(h(1_300)));
    }
}
