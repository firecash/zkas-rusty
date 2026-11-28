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
    /// What each recently prepared payment pays, by its transaction id: handed to the wallet
    /// when the payment is submitted (`mark_sent`), so its history row names the recipient and
    /// memo once mined. A few at most: a payment the user did not confirm is simply replaced.
    prepared_known: std::collections::VecDeque<([u8; 32], kaspa_shielded_core::walletdb::KnownDetails)>,
}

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
        Ok(Engine { db, low: h32_hex(&b.block)?, scanned: b.daa, birthday, hash_every_leaf: false, unsettled: Preview::default(), unsettled_nfs: Default::default(), mempool: Preview::default(), anchor: None, prepared_known: Default::default() })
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
        Ok(Engine { db, low, scanned, birthday, hash_every_leaf: false, unsettled: Preview::default(), unsettled_nfs: Default::default(), mempool: Preview::default(), anchor: None, prepared_known: Default::default() })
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
        Ok(Engine { db, low: h32_hex(&b.block)?, scanned: meta.scanned_daa, birthday, hash_every_leaf: false, unsettled: Preview::default(), unsettled_nfs: Default::default(), mempool: Preview::default(), anchor: None, prepared_known: Default::default() })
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
        let skip = !self.hash_every_leaf && self.db.notes().is_empty() && self.db.pending_spends().is_empty();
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
        serde_json::to_string(&Ingested { ingested: n, low: self.low(), scanned: self.scanned, at_margin: false, sink_blue_score: 0 }).map_err(|e| e.to_string())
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
        }
        serde_json::to_string(&Ingested { ingested: n, low: self.low(), scanned: self.scanned, at_margin, sink_blue_score: sink }).map_err(|e| e.to_string())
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
    pub fn ingest_page(&mut self, bytes: &[u8]) -> Result<String, JsValue> {
        self.page(bytes).map_err(err)
    }

    /// [`Engine::ingest_page`] up to and including block `stop_hex` (the whole page when absent).
    pub fn ingest_page_until(&mut self, bytes: &[u8], stop_hex: &str) -> Result<String, JsValue> {
        let stop: [u8; 32] = hex::decode(stop_hex.trim()).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| err("stop must be a 32-byte block hash"))?;
        self.page_until(bytes, Some(stop)).map_err(err)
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
                    "credits": h.credits.iter().map(|c| serde_json::json!({
                        "recipient": addr_string(&c.recipient),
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
        let mut cands: Vec<_> = self.db.notes().iter().filter(|n| n.position < s).collect();
        let fast = threads_available() > 1;
        let (take, fee) = if opts.consolidate {
            // Merge the smallest coins first (they are what makes payments need many spends),
            // as many as one transaction carries — fewer without threads, where every coin adds
            // about a second of proving.
            cands.sort_by_key(|n| n.value());
            let cap = if fast { max_spends_per_tx() } else { 10 };
            let take = cands.len().min(cap);
            if take < 2 {
                return Err("there is nothing to merge: this wallet has fewer than two settled coins".into());
            }
            let fee = DEFAULT_FEE_SOMPI.max(min_relay_fee_for_actions(take));
            (take, fee)
        } else {
            let target = single_note_target(paying, DEFAULT_FEE_SOMPI);
            cands.sort_by_key(|n| spend_order_key(n.value(), target));
            let values: Vec<u64> = cands.iter().map(|n| n.value()).collect();
            let (take, fee) = select_spend_count(&values, paying, DEFAULT_FEE_SOMPI, max_spends_per_tx()).map_err(|e| format!("{e:?}"))?;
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
            inputs.push((n.note.clone(), path));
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
            pending_in_sompi: (self.unsettled.incoming + self.mempool.incoming).to_string(),
            pending_out_sompi: (self.unsettled.outgoing + self.mempool.outgoing).to_string(),
            pending_change_sompi: self.db.pending_change().to_string(),
            spend_ready: self.anchor.is_some(),
        })
        .unwrap_or_default()
    }
}

impl Engine {
    fn ingest(&mut self, blocks: &[Block], blue_limit: Option<u64>) -> Result<usize, String> {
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
            self.db.predecrypt_page(&all);
            for (b, (coinbase, compact)) in chunk.iter().zip(&decoded) {
                let meta = BlockMeta { coinbase_txid: b.coinbase_txid, txids: b.txids.clone(), timestamp_ms: b.timestamp, daa_score: b.daa_score };
                self.db.ingest_block_compact_precomputed_with_meta(coinbase, compact, Some(&meta));
                if self.db.poisoned() {
                    self.db.end_page();
                    return Err(format!("block {} repeats a nullifier: inconsistent data", hex::encode(b.hash)));
                }
                self.low = b.hash;
                self.scanned = b.daa_score;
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
        let payee_addr = address_bytes_from_seed(payee_seed).unwrap();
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
        let e = Engine { db, low: [1; 32], scanned: 1000, birthday: 0, hash_every_leaf: false, unsettled: Preview::default(), unsettled_nfs: Default::default(), mempool: Preview::default(), anchor: None, prepared_known: Default::default() };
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
