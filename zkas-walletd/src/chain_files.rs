//! Chain files: the shielded chain published as immutable 12-hour segments.
//!
//! Every wallet used to pull the same public chain from a node, page by page. Measured on the
//! public node (2026-10-31): a page costs the node 0.25-0.46 ms per block to assemble, the node
//! saturates at ~5,000 blocks/s however many pages are in flight (4 cores), and every phone
//! shares that one ceiling. Through the network a page also pays ~2 round trips, and the
//! linked-cursor paging can overlap only one page ahead.
//!
//! These files move that work off the node. One exporter, beside a node that validated its
//! shielded history itself (the archival node), writes each 12-hour DAA window once as an
//! immutable segment; nginx and any CDN serve the same bytes to everyone. A wallet reads a
//! segment in one request and the sync loop is fed from it exactly as it is fed from the node:
//! [`ChainFiles::page`] answers the same `(cursor, limit)` question `GetShieldedBlocks` does,
//! so reorg handling, the settlement margin, previews and checkpoints are all unchanged. The
//! node still serves everything newer than the newest segment.
//!
//! **Integrity.** A segment carries the tree frontier at its start and end block, both read
//! from the node with the frontier locator. The exporter publishes a segment only after
//! re-ingesting it with the wallet's own leaf rules (a leaves-only `WalletDb`) from the start
//! frontier and reproducing the end frontier exactly. The manifest lists every file's SHA-256,
//! and a wallet discards any file whose bytes differ — a mirror or CDN cannot alter, drop or
//! reorder anything. In this first form the wallet still builds its own tree from the leaves,
//! so its checkpoints and spends are verified against the node exactly as before.
//!
//! **Light files.** Beside each segment the exporter publishes its light form
//! (`kaspa_shielded_core::light`, listed in the signed `light-v1.json`): every commitment and
//! ephemeral key, nullifiers cut to 8 bytes, ciphertexts to 12, one block hash per 100 blocks;
//! ~40% of the segment. An engine on a device reads those ([`ChainFiles::set_light`]); a window
//! of 100 blocks that may pay or spend one of its wallets is read again from the node, whole.
//!
//! Everything here is optional: a missing manifest, a bad file, a cursor no segment covers or
//! a Tor-routed engine (the file fetch must not bypass the proxy) all fall back to the node.

use kaspa_rpc_core::{GetShieldedBlocksResponse, RpcHash, RpcShieldedChainBlock, RpcShieldedCoinbaseOutput};
use kaspa_shielded_core::light;
use kaspa_shielded_core::wallet::CompactActionRecord;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Segments read in full because a light window concerned a wallet, after which an engine stops
/// reading light files for the session (see `ChainFiles::upgrade_full`).
pub const LIGHT_OFF_AFTER_UPGRADES: u64 = 4;
/// Width of a segment in DAA units: 12 hours at 1 block per second.
pub const SEGMENT_DAA: u64 = 43_200;
const _: () = assert!(SEGMENT_DAA == kaspa_shielded_core::details::SEGMENT_DAA, "detail chunks are cut by the segment width");
/// A segment ends at least this far below the tip when it is exported (2 hours), far past any
/// reorg on this chain.
pub const EXPORT_TIP_MARGIN_DAA: u64 = 7_200;
/// Segments read ahead of a page's end.
const READ_AHEAD_SEGMENTS: usize = 2;
/// Decoded segments held at once, shared by every wallet in the process. Two wallets catching
/// up at different heights each need their current and next segment, so this must be at least
/// 2 x READ_AHEAD_SEGMENTS or they evict each other's and re-download on every page.
const LOADED_SEGMENTS: usize = 4;
/// The same cap when every source is a local directory (the hosted daemon next to its own copy):
/// effectively all of them. Decoded, the whole history is ~2.2 GB (199 segments, 3 Nov), and at
/// 4 the hosted daemon's catch-up lanes and rescans, reading at different heights, evicted each
/// other's segments all day: 22,718 loads in 12 hours, ~66 min spent re-reading and re-decoding
/// the same files, one segment loaded 397 times. Idle segments still leave after SEGMENT_IDLE.
const LOCAL_LOADED_SEGMENTS: usize = 1024;
/// How long the files rest after a page that changed a wallet could not be confirmed with the
/// node (see `ChainFiles::pause`).
pub const UNCONFIRMED_PAUSE: std::time::Duration = std::time::Duration::from_secs(120);
/// How long a disagreement keeps the files off (see `ChainFiles::disable`). It used to be the
/// rest of the process: an on-device engine lives as long as the app, so ONE failed check
/// (a node timeout during the verdict, a node page that was reorged) made every later restore
/// in that session read the whole chain from the node — measured on the phone config, a
/// genesis restore runs at 1.8 %/min from the node against 10-14 %/min from the files (the
/// "3 % vs 30 % in a minute" report). Long enough for the wallet that hit it to rebuild past
/// the disputed span from the node; any page the files serve afterwards is held to rules 2 and
/// 3 again, so a source that really is bad is caught again, not trusted.
pub const DISABLE_FOR: std::time::Duration = std::time::Duration::from_secs(30 * 60);
/// A segment no page has read for this long is dropped.
// 10 minutes, not 2: the cap (LOADED_SEGMENTS) already bounds memory, and a phone's engine
// paused in the background for a few minutes came back to find the segment its wallet was in
// dropped and downloaded it again (9 MB, 13.6 s, logged 1 Nov).
const SEGMENT_IDLE: std::time::Duration = std::time::Duration::from_secs(600);
/// SEGMENT_IDLE when every source is a local directory. With the cap lifted (see
/// LOCAL_LOADED_SEGMENTS) the 10-minute drop was the only thing still evicting on the hosted
/// daemon: wallets returning to old heights reloaded segments 3-6 times (257 loads in 2.5 h).
/// Memory there is plentiful; a segment nobody has read for 3 hours still leaves.
const LOCAL_SEGMENT_IDLE: std::time::Duration = std::time::Duration::from_secs(3 * 3600);
/// How long a fetched manifest is trusted before it is fetched again.
const MANIFEST_TTL: std::time::Duration = std::time::Duration::from_secs(600);
/// After every mirror failed, how long before they are asked again. Without it each page
/// re-asked: 72 manifest requests and 144 warnings in 90 s against a refused mirror.
const MANIFEST_RETRY: std::time::Duration = std::time::Duration::from_secs(60);
const MAGIC: &[u8; 8] = b"ZKASSEG1";
/// Largest manifest accepted from a mirror (0.5 MB for 199 segments on 3 Nov; ~2.6 KB a segment).
const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
/// 2 since the signed manifest. The segment files did not change; the number did so that the
/// 1.0.52-rc20 client — whose shared-cursor cache re-downloaded segments in a loop when two
/// wallets synced at different heights — refuses the published manifest and reads from the
/// node instead, which is correct, only slower. Version-1 manifests are upgraded on export.
const MANIFEST_VERSION: u32 = 2;
/// The published manifest's file name. Not `manifest.json`: rc20 refetches a manifest it
/// refuses on EVERY page (it has no back-off), so the old name is retired to a tiny 404 rather
/// than left serving a 200 KB file rc20 would download and reject in a loop.
pub const MANIFEST_FILE: &str = "manifest-v2.json";

/// A tree frontier at a chain block: where a segment starts or ends.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Boundary {
    pub block: String,
    pub daa: u64,
    pub size: u64,
    pub leaf: String,
    pub ommers: Vec<String>,
}

impl Boundary {
    pub fn hash(&self) -> Option<RpcHash> {
        self.block.parse().ok()
    }

    pub fn frontier_state(&self) -> Option<kaspa_shielded_core::tree::FrontierState> {
        let leaf: RpcHash = self.leaf.parse().ok()?;
        let ommers = self.ommers.iter().map(|o| o.parse::<RpcHash>().ok().map(|h| h.as_bytes())).collect::<Option<Vec<_>>>()?;
        Some(kaspa_shielded_core::tree::FrontierState { size: self.size, leaf: (self.size > 0).then(|| leaf.as_bytes()), ommers })
    }

    fn from_tree_state(ts: &kaspa_rpc_core::GetShieldedTreeStateResponse) -> Self {
        Self {
            block: ts.block_hash.to_string(),
            daa: ts.daa_score,
            size: ts.size,
            leaf: ts.leaf.to_string(),
            ommers: ts.ommers.iter().map(|o| o.to_string()).collect(),
        }
    }

    /// A boundary at `block` (DAA `daa`) with frontier `fs`.
    pub fn from_frontier(block: &RpcHash, daa: u64, fs: &kaspa_shielded_core::tree::FrontierState) -> Self {
        Self {
            block: block.to_string(),
            daa,
            size: fs.size,
            // An empty tree names the zero hash, as the node's own tree state does.
            leaf: RpcHash::from_bytes(fs.leaf.unwrap_or([0u8; 32])).to_string(),
            ommers: fs.ommers.iter().map(|o| RpcHash::from_bytes(*o).to_string()).collect(),
        }
    }

    /// Whether a node's tree state names the same frontier as this signed boundary.
    pub fn same_rpc(&self, ts: &kaspa_rpc_core::GetShieldedTreeStateResponse) -> bool {
        self.frontier_state().is_some_and(|mine| Self::from_tree_state(ts).same_frontier(&mine))
    }

    fn same_frontier(&self, fs: &kaspa_shielded_core::tree::FrontierState) -> bool {
        self.frontier_state().is_some_and(|mine| mine.size == fs.size && mine.leaf == fs.leaf && mine.ommers == fs.ommers)
    }
}

/// One published segment, as listed in the manifest.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SegmentEntry {
    /// Segment `index` covers the selected chain strictly after `from` up to and including `to`;
    /// `from` is the block the frontier locator places below DAA `index * SEGMENT_DAA`.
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
    /// BIP-340 Schnorr signature (hex) by the publisher over SHA-256 of `signing_payload()`:
    /// this manifest with `signature` left out, as compact JSON. Inside the file rather than
    /// beside it, so a mirror can never pair a new list with an old signature mid-update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// The publisher keys (BIP-340 x-only, hex) a manifest fetched over HTTP must be signed by.
/// The segment files are pinned by the manifest's SHA-256s, so this one signature is what
/// stops a mirror, a CDN or anything on the path from substituting the whole set. Rules 2 and
/// 3 (the node cross-checks) still apply on top: a signed file that disagrees with the node is
/// dropped like any other.
pub const PUBLISHER_KEYS: &[&str] = &["e8603874d997c626e6d29ef4e76da894bbdb001478b7454d1cb548ae3bfc6fc1"];

impl Manifest {
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut m = self.clone();
        m.signature = None;
        serde_json::to_vec(&m).expect("a manifest always serialises")
    }

    fn digest(&self) -> secp256k1::Message {
        let d: [u8; 32] = Sha256::digest(self.signing_payload()).into();
        secp256k1::Message::from_digest(d)
    }

    pub fn sign(&mut self, key: &secp256k1::Keypair) {
        self.signature = None;
        let sig = secp256k1::SECP256K1.sign_schnorr(&self.digest(), key);
        self.signature = Some(hex::encode(sig.as_ref()));
    }

    pub fn verify_signature(&self, keys: &[&str]) -> Result<(), String> {
        let sig = self.signature.as_deref().ok_or("manifest is not signed")?;
        let sig = hex::decode(sig).map_err(|_| "manifest signature is not hex".to_string())?;
        let sig = secp256k1::schnorr::Signature::from_slice(&sig).map_err(|e| format!("manifest signature: {e}"))?;
        let msg = self.digest();
        for k in keys {
            let Ok(pk) = k.parse::<secp256k1::XOnlyPublicKey>() else { continue };
            if secp256k1::SECP256K1.verify_schnorr(&sig, &msg, &pk).is_ok() {
                return Ok(());
            }
        }
        Err("manifest signature does not match the publisher key".into())
    }

    fn check(&self, genesis: &RpcHash) -> Result<(), String> {
        if self.zkas_chain_files != MANIFEST_VERSION {
            return Err(format!("unsupported manifest version {}", self.zkas_chain_files));
        }
        if self.genesis.parse::<RpcHash>().ok().as_ref() != Some(genesis) {
            return Err("manifest is for another network".into());
        }
        if self.segment_daa != SEGMENT_DAA {
            return Err(format!("segment width {} != {SEGMENT_DAA}", self.segment_daa));
        }
        Ok(())
    }
}

/// Where ZKas publishes its chain files: Cloudflare R2 (a CDN, so a third party that sees the
/// downloading device's IP — the app says so) and zkas.info itself. Every segment comes from R2,
/// zkas.info only when R2 fails; the manifest must carry the ZKas publisher
/// signature whichever serves it, so neither can substitute files. The node is the last fallback.
/// Probes read ahead of the one a wallet is filtering ([`ChainFiles::warm_probes`]).
pub const PROBE_READ_AHEAD: usize = 3;

pub const PUBLIC_CHAIN_FILES: &str = "https://pub-ae5ed92258b2437e985b69ab9947ef60.r2.dev,https://zkas.info/shielded-chain";

/// The chain files an engine talking to `node` should use: the public ones when `node` is one
/// of ZKas's public nodes — the same operator already sees that engine's page requests, so no
/// new party learns anything — and none otherwise. A user's own node is never paired with a
/// server the user did not choose. Callers must also leave them off when the engine is routed
/// through Tor (the file fetch does not use that proxy).
pub fn default_for_node(node: &str) -> Option<String> {
    let node = node.trim().to_ascii_lowercase();
    let host = match node.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or("").to_string(),
        None => node.rsplit_once(':').map(|(h, _)| h.to_string()).unwrap_or(node.clone()),
    };
    let public = host == "zkas.info" || host.ends_with(".zkas.info") || ["185.147.157.125", "160.187.211.153"].contains(&host.as_str());
    public.then(|| PUBLIC_CHAIN_FILES.to_string())
}

// ---------------------------------------------------------------------------------------------
// Segment file format: gzip( MAGIC | genesis 32 | index u64 | block count u32 | blocks ).
// Each block: hash 32 | blue u64 | daa u64 | timestamp u64 | coinbase txid 32 |
//   outputs u32 { script len u16 | script | value u64 | has commitment u8 | [commitment 32] } |
//   actions u32 { len u32 | bytes } | txids u32 { 32 }.
// The coinbase commitment is kept (the node's own binary RPC encoding drops it).
// ---------------------------------------------------------------------------------------------

fn put_u16(w: &mut Vec<u8>, v: u16) {
    w.extend_from_slice(&v.to_le_bytes());
}
fn put_u32(w: &mut Vec<u8>, v: u32) {
    w.extend_from_slice(&v.to_le_bytes());
}
fn put_u64(w: &mut Vec<u8>, v: u64) {
    w.extend_from_slice(&v.to_le_bytes());
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.at.checked_add(n).filter(|e| *e <= self.b.len()).ok_or("truncated segment")?;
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
    fn hash(&mut self) -> Result<RpcHash, String> {
        Ok(RpcHash::from_bytes(self.take(32)?.try_into().unwrap()))
    }
}

pub fn encode_segment(genesis: &RpcHash, index: u64, blocks: &[RpcShieldedChainBlock]) -> Vec<u8> {
    let mut w = Vec::with_capacity(blocks.len() * 512);
    w.extend_from_slice(MAGIC);
    w.extend_from_slice(&genesis.as_bytes());
    put_u64(&mut w, index);
    put_u32(&mut w, blocks.len() as u32);
    encode_blocks(&mut w, blocks);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(6));
    gz.write_all(&w).expect("writing to a Vec cannot fail");
    gz.finish().expect("writing to a Vec cannot fail")
}

/// SHA-256 over the canonical encoding of `blocks`: equal exactly when every field of every
/// block is equal, commitments included. How a page read from files is compared with the node.
pub fn blocks_digest(blocks: &[RpcShieldedChainBlock]) -> [u8; 32] {
    let mut w = Vec::with_capacity(blocks.len() * 512);
    encode_blocks(&mut w, blocks);
    Sha256::digest(&w).into()
}

fn encode_blocks(w: &mut Vec<u8>, blocks: &[RpcShieldedChainBlock]) {
    for b in blocks {
        w.extend_from_slice(&b.hash.as_bytes());
        put_u64(w, b.blue_score);
        put_u64(w, b.daa_score);
        put_u64(w, b.timestamp);
        w.extend_from_slice(&b.coinbase_txid.as_bytes());
        put_u32(w, b.coinbase_outputs.len() as u32);
        for o in &b.coinbase_outputs {
            put_u16(w, o.script_public_key.len() as u16);
            w.extend_from_slice(&o.script_public_key);
            put_u64(w, o.value);
            match o.commitment {
                Some(c) => {
                    w.push(1);
                    w.extend_from_slice(&c);
                }
                None => w.push(0),
            }
        }
        put_u32(w, b.accepted_actions.len() as u32);
        for a in &b.accepted_actions {
            put_u32(w, a.len() as u32);
            w.extend_from_slice(a);
        }
        put_u32(w, b.accepted_txids.len() as u32);
        for t in &b.accepted_txids {
            w.extend_from_slice(&t.as_bytes());
        }
    }
}

/// Decompress a segment file and check its header: for `genesis`, segment `index`. Returns the
/// block-record bytes and the block count.
fn segment_body(file: &[u8], genesis: &RpcHash, index: u64) -> Result<(Vec<u8>, usize), String> {
    let mut raw = Vec::new();
    flate2::read::GzDecoder::new(file).read_to_end(&mut raw).map_err(|e| format!("gzip: {e}"))?;
    let mut r = Reader { b: &raw, at: 0 };
    if r.take(8)? != MAGIC {
        return Err("not a segment file".into());
    }
    if &r.hash()? != genesis {
        return Err("segment is for another network".into());
    }
    if r.u64()? != index {
        return Err("segment index does not match the manifest".into());
    }
    let n = r.u32()? as usize;
    let at = r.at;
    raw.drain(..at);
    Ok((raw, n))
}

fn read_block(r: &mut Reader<'_>) -> Result<RpcShieldedChainBlock, String> {
    let hash = r.hash()?;
    let blue_score = r.u64()?;
    let daa_score = r.u64()?;
    let timestamp = r.u64()?;
    let coinbase_txid = r.hash()?;
    let outputs = r.u32()? as usize;
    let mut coinbase_outputs = Vec::with_capacity(outputs.min(4096));
    for _ in 0..outputs {
        let len = r.u16()? as usize;
        let script_public_key = r.take(len)?.to_vec();
        let value = r.u64()?;
        let commitment = match r.take(1)?[0] {
            0 => None,
            1 => Some(<[u8; 32]>::try_from(r.take(32)?).unwrap()),
            _ => return Err("bad commitment flag".into()),
        };
        coinbase_outputs.push(RpcShieldedCoinbaseOutput { script_public_key, value, commitment });
    }
    let actions = r.u32()? as usize;
    let mut accepted_actions = Vec::with_capacity(actions.min(4096));
    for _ in 0..actions {
        let len = r.u32()? as usize;
        accepted_actions.push(r.take(len)?.to_vec());
    }
    let txids = r.u32()? as usize;
    let mut accepted_txids = Vec::with_capacity(txids.min(4096));
    for _ in 0..txids {
        accepted_txids.push(r.hash()?);
    }
    Ok(RpcShieldedChainBlock { hash, blue_score, daa_score, coinbase_txid, coinbase_outputs, accepted_actions, accepted_txids, timestamp })
}

/// Index a segment body without building its blocks: `(hash, daa, byte offset)` per block.
/// Validates every record's framing, so a page later decoded from it cannot run off the end.
fn index_body(body: &[u8], n: usize) -> Result<Vec<(RpcHash, u64, usize)>, String> {
    let mut r = Reader { b: body, at: 0 };
    let mut out = Vec::with_capacity(n.min(1 << 20));
    for _ in 0..n {
        let at = r.at;
        let hash = r.hash()?;
        let _blue = r.u64()?;
        let daa = r.u64()?;
        r.take(8 + 32)?;
        for _ in 0..r.u32()? {
            let len = r.u16()? as usize;
            r.take(len + 8)?;
            if r.take(1)?[0] == 1 {
                r.take(32)?;
            }
        }
        for _ in 0..r.u32()? {
            let len = r.u32()? as usize;
            r.take(len)?;
        }
        let txids = r.u32()? as usize;
        r.take(txids * 32)?;
        out.push((hash, daa, at));
    }
    if r.at != body.len() {
        return Err("trailing bytes in segment".into());
    }
    Ok(out)
}

/// Decode a whole segment file (exporter checks and tests; the wallet decodes lazily).
const PAGE_MAGIC: &[u8; 8] = b"ZKASPG01";

/// One `GetShieldedBlocks` answer in the segment block encoding, for the browser gateway:
/// gzip( PAGE_MAGIC | genesis 32 | sink_blue_score u64 | reorged u8 | count u32 | blocks ).
/// A browser cannot speak gRPC, so the gateway serves the node's pages over HTTPS in the same
/// encoding as the published segments — one decoder for both.
pub fn encode_page(genesis: &RpcHash, page: &GetShieldedBlocksResponse) -> Vec<u8> {
    let mut w = Vec::with_capacity(page.blocks.len() * 512 + 64);
    w.extend_from_slice(PAGE_MAGIC);
    w.extend_from_slice(&genesis.as_bytes());
    put_u64(&mut w, page.sink_blue_score);
    w.push(page.reorged as u8);
    put_u32(&mut w, page.blocks.len() as u32);
    encode_blocks(&mut w, &page.blocks);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(6));
    gz.write_all(&w).expect("writing to a Vec cannot fail");
    gz.finish().expect("writing to a Vec cannot fail")
}

/// The inverse of [`encode_page`]; refuses another network's page.
pub fn decode_page(bytes: &[u8], genesis: &RpcHash) -> Result<GetShieldedBlocksResponse, String> {
    let mut raw = Vec::new();
    flate2::read::GzDecoder::new(bytes).read_to_end(&mut raw).map_err(|e| format!("gzip: {e}"))?;
    let mut r = Reader { b: &raw, at: 0 };
    if r.take(8)? != PAGE_MAGIC {
        return Err("not a page".into());
    }
    if &r.hash()? != genesis {
        return Err("page is for another network".into());
    }
    let sink_blue_score = r.u64()?;
    let reorged = r.take(1)?[0] != 0;
    let n = r.u32()? as usize;
    let mut blocks = Vec::with_capacity(n.min(100_000));
    for _ in 0..n {
        blocks.push(read_block(&mut r)?);
    }
    Ok(GetShieldedBlocksResponse { blocks, reorged, sink_blue_score })
}

pub fn decode_segment(file: &[u8], genesis: &RpcHash, index: u64) -> Result<Vec<RpcShieldedChainBlock>, String> {
    let (body, n) = segment_body(file, genesis, index)?;
    index_body(&body, n)?;
    let mut r = Reader { b: &body, at: 0 };
    (0..n).map(|_| read_block(&mut r)).collect()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// The light form of a chain block (see `kaspa_shielded_core::light`). A coinbase script shorter
/// than 43 bytes is refused, as `decode_block` refuses it; a longer one keeps its first 43 bytes,
/// which is all consensus reads.
pub fn light_block(b: &RpcShieldedChainBlock) -> Result<light::LightBlock, String> {
    let mut outputs = Vec::with_capacity(b.coinbase_outputs.len());
    for (i, o) in b.coinbase_outputs.iter().enumerate() {
        let r: [u8; light::RECIPIENT_LEN] = o
            .script_public_key
            .get(..light::RECIPIENT_LEN)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| format!("block {}: coinbase output {i} has a {}-byte script", b.hash, o.script_public_key.len()))?;
        outputs.push((r, o.value, o.commitment));
    }
    let mut txs = Vec::with_capacity(b.accepted_actions.len());
    for (i, blob) in b.accepted_actions.iter().enumerate() {
        if blob.len() % CompactActionRecord::SERIALIZED_LEN != 0 {
            return Err(format!("block {}: accepted tx {i} carries a malformed action blob", b.hash));
        }
        let actions = blob
            .chunks_exact(CompactActionRecord::SERIALIZED_LEN)
            .map(|c| CompactActionRecord::from_bytes(c).map(|r| light::LightAction::of(&r)))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| format!("block {}: accepted tx {i} undecodable", b.hash))?;
        txs.push((b.accepted_txids.get(i).map(|t| t.as_bytes()).unwrap_or([0u8; 32]), actions));
    }
    Ok(light::LightBlock {
        hash: Some(b.hash.as_bytes()),
        blue_score: b.blue_score,
        daa_score: b.daa_score,
        timestamp: b.timestamp,
        outputs,
        txs,
    })
}

/// A light block as the node would page it, with what the light file does not carry set to zero:
/// the hash of a block whose hash is not kept, the coinbase txid, the dropped nullifier and
/// ciphertext bytes (`LightAction::padded`). Only ever ingested where no wallet can be paid or
/// spent ([`ChainFiles::page_ext`], `sync_chunk`).
pub fn rpc_block_of_light(lb: &light::LightBlock) -> RpcShieldedChainBlock {
    RpcShieldedChainBlock {
        hash: RpcHash::from_bytes(lb.hash.unwrap_or([0u8; 32])),
        blue_score: lb.blue_score,
        daa_score: lb.daa_score,
        timestamp: lb.timestamp,
        coinbase_txid: RpcHash::from_bytes([0u8; 32]),
        coinbase_outputs: lb
            .outputs
            .iter()
            .map(|(r, v, c)| RpcShieldedCoinbaseOutput { script_public_key: r.to_vec(), value: *v, commitment: *c })
            .collect(),
        accepted_actions: lb.txs.iter().map(|(_, a)| a.iter().flat_map(|x| x.padded().to_bytes()).collect()).collect(),
        accepted_txids: lb.txs.iter().map(|(t, _)| RpcHash::from_bytes(*t)).collect(),
    }
}

/// `light_block(b).digest()`, or `None` for a block the light form refuses.
pub fn light_digest(b: &RpcShieldedChainBlock) -> Option<[u8; 32]> {
    light_block(b).ok().map(|l| l.digest())
}

fn schnorr_digest(payload: &[u8]) -> secp256k1::Message {
    let d: [u8; 32] = Sha256::digest(payload).into();
    secp256k1::Message::from_digest(d)
}

fn verify_payload(payload: &[u8], sig: Option<&str>, keys: &[&str]) -> Result<(), String> {
    let sig = sig.ok_or("manifest is not signed")?;
    let sig = hex::decode(sig).map_err(|_| "manifest signature is not hex".to_string())?;
    let sig = secp256k1::schnorr::Signature::from_slice(&sig).map_err(|e| format!("manifest signature: {e}"))?;
    let msg = schnorr_digest(payload);
    for k in keys {
        let Ok(pk) = k.parse::<secp256k1::XOnlyPublicKey>() else { continue };
        if secp256k1::SECP256K1.verify_schnorr(&sig, &msg, &pk).is_ok() {
            return Ok(());
        }
    }
    Err("manifest signature does not match the publisher key".into())
}

/// A light manifest a client may use: this network, this version, and — fetched over HTTP —
/// signed by the publisher.
pub fn verify_light_manifest(m: &light::LightManifest, genesis: &RpcHash, signed: bool) -> Result<(), String> {
    if m.zkas_light_files != light::LIGHT_MANIFEST_VERSION {
        return Err(format!("unsupported light manifest version {}", m.zkas_light_files));
    }
    if m.genesis.parse::<RpcHash>().ok().as_ref() != Some(genesis) {
        return Err("light manifest is for another network".into());
    }
    if signed {
        verify_payload(&m.signing_payload(), m.signature.as_deref(), &publisher_keys())?;
    }
    Ok(())
}

/// The light entry that may stand in for `entry`: cut from exactly that segment file.
fn light_entry_for<'m>(m: &'m light::LightManifest, entry: &SegmentEntry) -> Option<&'m light::LightEntry> {
    m.entry(entry.index).filter(|l| {
        l.segment_sha256 == entry.sha256 && l.blocks == entry.blocks && l.to_block == entry.to.block && l.from_block == entry.from.block
    })
}

/// The leaves one published segment appends, in order, by the leaf rules every wallet runs.
fn segment_leaves(from: &Boundary, blocks: &[RpcShieldedChainBlock]) -> Result<Vec<[u8; 32]>, String> {
    let fs = from.frontier_state().ok_or("bad start frontier")?;
    let mut db = kaspa_shielded_core::walletdb::WalletDb::from_frontier([0x5a; 32], &fs).ok_or("start frontier does not build a tree")?;
    db.set_leaves_only(true);
    db.set_borrow_tree(true);
    for b in blocks {
        let d = crate::decode_block(b)?;
        db.ingest_block_compact_precomputed_with_meta(&d.coinbase, &d.compact, None);
        if db.poisoned() {
            return Err(format!("block {} repeats a nullifier", b.hash));
        }
    }
    db.end_page();
    (fs.size..db.size()).map(|p| db.leaf_at(p).ok_or_else(|| format!("leaf {p} missing"))).collect()
}

/// Check signed slice roots against a signed segment frontier: every ommer of `to` at or above
/// the slice level must be the fold of the roots it covers, and the roots must cover every
/// complete slice below `to` they claim. A single frontier binds every root below it.
pub fn verify_slice_roots(roots: &[[u8; 32]], to: &Boundary) -> Result<(), String> {
    use kaspa_shielded_core::slices::{check_roots_against_frontier, node_from_bytes, SLICE_LEVEL};
    if roots.is_empty() {
        return Ok(());
    }
    let fs = to.frontier_state().ok_or("bad frontier")?;
    if (roots.len() as u64) << SLICE_LEVEL > fs.size {
        return Err("slice roots past the newest signed frontier".into());
    }
    let nodes = roots.iter().map(node_from_bytes).collect::<Option<Vec<_>>>().ok_or("a slice root is not a tree node")?;
    match check_roots_against_frontier(&nodes, SLICE_LEVEL, &fs) {
        Ok(0) => Err("no ommer of the newest frontier is covered by the slice roots".into()),
        Ok(_) => Ok(()),
        Err(l) => Err(format!("slice roots disagree with the signed frontier at level {l}")),
    }
}

/// Publish `slices-v1.json`: the root of every complete slice of `2^SLICE_LEVEL` leaves, cut from
/// the published segments (no node), checked against the newest segment's signed frontier, and
/// signed with `key`. Incremental: only slices past those already listed are computed.
pub fn export_slices(out_dir: &std::path::Path, manifest: &Manifest, genesis: &RpcHash, key: Option<&secp256k1::Keypair>) -> Result<usize, String> {
    use kaspa_shielded_core::slices::{node_from_bytes, subtree_root, SlicesManifest, SLICES_MANIFEST_FILE, SLICES_MANIFEST_VERSION, SLICE_LEVEL};
    let path = out_dir.join(SLICES_MANIFEST_FILE);
    let mut sm = match std::fs::read(&path) {
        Ok(b) => serde_json::from_slice::<SlicesManifest>(&b).map_err(|e| format!("existing slices manifest: {e}"))?,
        Err(_) => SlicesManifest { zkas_slices: SLICES_MANIFEST_VERSION, genesis: genesis.to_string(), slice_level: SLICE_LEVEL, roots: Vec::new(), signature: None },
    };
    if sm.slice_level != SLICE_LEVEL || sm.genesis.parse::<RpcHash>().ok().as_ref() != Some(genesis) {
        return Err("existing slices manifest is for another network or slice size".into());
    }
    let mut roots = sm.roots().ok_or("existing slices manifest has a bad root")?;
    let before = roots.len();
    let per = 1u64 << SLICE_LEVEL;
    let mut segs: Vec<&SegmentEntry> = manifest.segments.iter().collect();
    segs.sort_by_key(|s| s.index);
    let mut buf = Vec::with_capacity(per as usize);
    let mut next = roots.len() as u64 * per;
    let mut prev_to: Option<u64> = None;
    let first = next;
    for s in segs.iter().filter(|s| s.to.size > first) {
        if let Some(p) = prev_to
            && p != s.from.size
        {
            return Err(format!("segment {} does not continue the previous one", s.index));
        }
        if prev_to.is_none() && s.from.size > next {
            return Err(format!("no published segment holds leaf {next}"));
        }
        prev_to = Some(s.to.size);
        let file = std::fs::read(out_dir.join(&s.file)).map_err(|e| format!("segment {}: {e}", s.index))?;
        if file.len() as u64 != s.bytes || sha256_hex(&file) != s.sha256 {
            return Err(format!("segment {}: the file does not match the manifest", s.index));
        }
        let leaves = segment_leaves(&s.from, &decode_segment(&file, genesis, s.index)?)?;
        if leaves.len() as u64 != s.to.size - s.from.size {
            return Err(format!("segment {}: {} leaves, the manifest says {}", s.index, leaves.len(), s.to.size - s.from.size));
        }
        for (i, leaf) in leaves.iter().enumerate() {
            if s.from.size + (i as u64) < next {
                continue;
            }
            buf.push(node_from_bytes(leaf).ok_or("a leaf is not a tree node")?);
            if buf.len() as u64 == per {
                roots.push(subtree_root(&buf, SLICE_LEVEL).ok_or("slice root")?.to_bytes());
                buf.clear();
                next += per;
            }
        }
    }
    if roots.len() == before {
        return Ok(0);
    }
    let newest = segs.last().ok_or("no segments")?;
    verify_slice_roots(&roots, &newest.to).map_err(|e| format!("not published: {e}"))?;
    sm.roots = roots.iter().map(hex::encode).collect();
    sm.signature = None;
    sm.signature = key.map(|k| hex::encode(secp256k1::SECP256K1.sign_schnorr(&schnorr_digest(&sm.signing_payload()), k).as_ref()));
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(&sm).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &path).map_err(|e| e.to_string())?;
    log::info!("slices: {} complete slice root(s) published ({} new)", roots.len(), roots.len() - before);
    Ok(roots.len() - before)
}

/// [`export_slices`] and [`export_light`] for the segments `out_dir` already holds, signed with
/// `ZKAS_CHAIN_FILES_KEY` when set. No node.
pub fn export_offline(out_dir: &std::path::Path) -> Result<(), String> {
    let genesis = RpcHash::from_bytes(kaspa_consensus_core::config::params::MAINNET_PARAMS.genesis.hash.as_bytes());
    let manifest: Manifest =
        serde_json::from_slice(&std::fs::read(out_dir.join(MANIFEST_FILE)).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    manifest.check(&genesis)?;
    let key = publisher_key_from_env()?;
    let t0 = std::time::Instant::now();
    let n = export_slices(out_dir, &manifest, &genesis, key.as_ref())?;
    log::info!("slices: {n} new in {:.0} s", t0.elapsed().as_secs_f64());
    let t0 = std::time::Instant::now();
    let n = export_light(out_dir, &manifest, &genesis, key.as_ref())?;
    log::info!("light files: {n} new in {:.0} s", t0.elapsed().as_secs_f64());
    Ok(())
}

/// Cut the probe file of one published segment and check it reads back: leaf count equal to the
/// segment's signed frontiers, last block the segment's end.
pub fn probe_file_of(genesis: &RpcHash, index: u64, blocks: &[RpcShieldedChainBlock], to: &Boundary) -> Result<Vec<u8>, String> {
    let lbs = blocks.iter().map(light_block).collect::<Result<Vec<_>, _>>()?;
    let bytes = light::encode_probe(&genesis.as_bytes(), index, &lbs)?;
    let p = light::Probe::parse(&bytes, &genesis.as_bytes(), index)?;
    if p.blocks != blocks.len() as u64 || RpcHash::from_bytes(p.last_hash).to_string() != to.block || p.last_daa != to.daa {
        return Err("probe does not end at the segment's end".into());
    }
    Ok(bytes)
}

/// Cut the light file of one published segment and check it reads back as the segment's blocks.
pub fn light_file_of(genesis: &RpcHash, index: u64, blocks: &[RpcShieldedChainBlock]) -> Result<Vec<u8>, String> {
    let lbs = blocks.iter().map(light_block).collect::<Result<Vec<_>, _>>()?;
    let bytes = light::encode(&genesis.as_bytes(), index, light::KEEP_EVERY, &lbs)?;
    let back = light::LightSegment::parse(&bytes, &genesis.as_bytes(), index)?;
    if back.len() != lbs.len() {
        return Err("light file reads back with another block count".into());
    }
    for (i, l) in lbs.iter().enumerate() {
        let got = back.block(i).ok_or_else(|| format!("light block {i} does not read back"))?;
        if got.digest() != l.digest() || (back.keeps_hash(i) && got.hash != l.hash) {
            return Err(format!("light block {i} reads back differently"));
        }
    }
    Ok(bytes)
}

/// Publish the light file of every segment in `manifest` that has none yet (or whose segment
/// changed), signing `light-v1.json` with `key`. Needs no node: each is cut from the published,
/// verified segment file. Returns how many were written.
pub fn export_light(out_dir: &std::path::Path, manifest: &Manifest, genesis: &RpcHash, key: Option<&secp256k1::Keypair>) -> Result<usize, String> {
    let path = out_dir.join(light::LIGHT_MANIFEST_FILE);
    let mut lm = match std::fs::read(&path) {
        Ok(b) => serde_json::from_slice::<light::LightManifest>(&b).map_err(|e| format!("existing light manifest: {e}"))?,
        Err(_) => light::LightManifest { zkas_light_files: light::LIGHT_MANIFEST_VERSION, genesis: genesis.to_string(), segments: Vec::new(), signature: None },
    };
    verify_light_manifest(&lm, genesis, false)?;
    let write = |lm: &mut light::LightManifest| -> Result<(), String> {
        lm.segments.sort_by_key(|e| e.index);
        lm.signature = key.map(|k| hex::encode(secp256k1::SECP256K1.sign_schnorr(&schnorr_digest(&lm.signing_payload()), k).as_ref()));
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(lm).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &path).map_err(|e| e.to_string())
    };
    // Re-sign a manifest another key (or none) signed, as `export` does for the segment manifest.
    if let Some(k) = key {
        let pk = k.x_only_public_key().0.to_string();
        if verify_payload(&lm.signing_payload(), lm.signature.as_deref(), &[pk.as_str()]).is_err() && !lm.segments.is_empty() {
            write(&mut lm)?;
        }
    }
    let mut written = 0usize;
    for s in &manifest.segments {
        if light_entry_for(&lm, s).is_some_and(|e| e.probe_file.is_some()) {
            continue;
        }
        let t0 = std::time::Instant::now();
        let file = std::fs::read(out_dir.join(&s.file)).map_err(|e| format!("segment {}: {e}", s.index))?;
        if file.len() as u64 != s.bytes || sha256_hex(&file) != s.sha256 {
            return Err(format!("segment {}: the file does not match the manifest", s.index));
        }
        let blocks = decode_segment(&file, genesis, s.index)?;
        let bytes = light_file_of(genesis, s.index, &blocks).map_err(|e| format!("segment {}: {e}", s.index))?;
        let probe = probe_file_of(genesis, s.index, &blocks, &s.to).map_err(|e| format!("segment {}: {e}", s.index))?;
        let probe_sha = sha256_hex(&probe);
        let probe_name = format!("prb-{:06}-{}.zkp", s.index, &probe_sha[..16]);
        let ptmp = out_dir.join(format!("{probe_name}.tmp"));
        std::fs::write(&ptmp, &probe).map_err(|e| e.to_string())?;
        std::fs::rename(&ptmp, out_dir.join(&probe_name)).map_err(|e| e.to_string())?;
        let sha = sha256_hex(&bytes);
        let name = format!("lgt-{:06}-{}.zkl", s.index, &sha[..16]);
        let tmp = out_dir.join(format!("{name}.tmp"));
        std::fs::write(&tmp, &bytes).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, out_dir.join(&name)).map_err(|e| e.to_string())?;
        lm.segments.retain(|e| e.index != s.index);
        lm.segments.push(light::LightEntry {
            index: s.index,
            file: name,
            sha256: sha,
            bytes: bytes.len() as u64,
            blocks: s.blocks,
            keep_every: light::KEEP_EVERY,
            segment_sha256: s.sha256.clone(),
            from_block: s.from.block.clone(),
            to_block: s.to.block.clone(),
            probe_file: Some(probe_name),
            probe_sha256: Some(probe_sha),
            probe_bytes: Some(probe.len() as u64),
        });
        log::info!(
            "light files: segment {} written: {} KB ({:.0}%), probe {} KB ({:.0}%), of {} KB, {:.1} s",
            s.index,
            bytes.len() / 1024,
            100.0 * bytes.len() as f64 / s.bytes.max(1) as f64,
            probe.len() / 1024,
            100.0 * probe.len() as f64 / s.bytes.max(1) as f64,
            s.bytes / 1024,
            t0.elapsed().as_secs_f64()
        );
        written += 1;
        // A manifest every few files: a long backfill that stops loses little.
        if written % 16 == 0 {
            write(&mut lm)?;
        }
    }
    if written > 0 {
        write(&mut lm)?;
    }
    Ok(written)
}

/// Re-ingest `blocks` with the wallet's own leaf rules (a leaves-only `WalletDb` started at
/// `from`) and require the resulting tree to be exactly `to`. This is what makes a segment
/// publishable: its content reproduces the node's own frontiers under the code every wallet runs.
pub fn verify_segment(from: &Boundary, to: &Boundary, blocks: &[RpcShieldedChainBlock]) -> Result<(), String> {
    let end = blocks.last().map(|b| b.hash.to_string()).unwrap_or_else(|| from.block.clone());
    if end != to.block {
        return Err(format!("segment ends at {end}, not at {}", to.block));
    }
    let got = end_frontier(from, blocks)?;
    if !to.same_frontier(&got) {
        return Err(format!("re-ingested tree has {} leaves, the node's frontier at the end has {}", got.size, to.size));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Exporter
// ---------------------------------------------------------------------------------------------

/// Read the publisher's secret key (64 hex chars) from the file `ZKAS_CHAIN_FILES_KEY` names.
pub fn publisher_key_from_env() -> Result<Option<secp256k1::Keypair>, String> {
    let Ok(path) = std::env::var("ZKAS_CHAIN_FILES_KEY") else { return Ok(None) };
    let hexkey = std::fs::read_to_string(&path).map_err(|e| format!("publisher key {path}: {e}"))?;
    let raw = hex::decode(hexkey.trim()).map_err(|_| format!("publisher key {path} is not hex"))?;
    secp256k1::Keypair::from_seckey_slice(secp256k1::SECP256K1, &raw).map(Some).map_err(|e| format!("publisher key {path}: {e}"))
}

fn write_manifest(path: &std::path::Path, manifest: &mut Manifest, key: Option<&secp256k1::Keypair>) -> Result<(), String> {
    match key {
        Some(k) => manifest.sign(k),
        None => manifest.signature = None,
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
}

/// Write every complete segment not yet in `out_dir`, at most `max_new` of them, updating the
/// signed manifest after each. Any node with the complete shielded HISTORY will do — an
/// ordinary pruned node included; an archival node is not needed:
///
/// 1. newest first, while the node can place frontiers (an archival node: everywhere; a pruned
///    one: its recent window), each segment verified against the node's own two frontiers;
/// 2. below that, replayed upward from genesis (or from the end of the highest segment already
///    published below the gap), each end frontier COMPUTED by the leaf rules every wallet runs.
///    Where the replay meets a published segment, or reaches blocks the node can place, the
///    computed frontier must equal the recorded one; a frontier commits to every leaf before
///    it, so one match verifies the whole replay below it.
pub async fn export(node: &str, out_dir: &std::path::Path, max_new: usize) -> Result<usize, String> {
    use kaspa_rpc_core::api::rpc::RpcApi;
    let client = kaspa_grpc_client::GrpcClient::connect_with_args(
        kaspa_rpc_core::notify::mode::NotificationMode::Direct,
        format!("grpc://{node}"),
        None,
        true,
        None,
        false,
        Some(500_000),
        Default::default(),
    )
    .await
    .map_err(|e| format!("connect {node}: {e}"))?;
    let genesis = RpcHash::from_bytes(kaspa_consensus_core::config::params::MAINNET_PARAMS.genesis.hash.as_bytes());
    let tip = client.get_block_dag_info().await.map_err(|e| e.to_string())?.virtual_daa_score;
    std::fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let manifest_path = out_dir.join(MANIFEST_FILE);
    // First run after the rename: carry the version-1 list over instead of re-exporting it.
    let existing = std::fs::read(&manifest_path).or_else(|_| std::fs::read(out_dir.join("manifest.json")));
    let mut manifest = match existing {
        Ok(b) => serde_json::from_slice::<Manifest>(&b).map_err(|e| format!("existing manifest: {e}"))?,
        Err(_) => Manifest { zkas_chain_files: MANIFEST_VERSION, genesis: genesis.to_string(), segment_daa: SEGMENT_DAA, segments: Vec::new(), signature: None },
    };
    if manifest.zkas_chain_files == 1 {
        manifest.zkas_chain_files = MANIFEST_VERSION;
        manifest.signature = None; // re-signed just below
        log::info!("chain files: manifest upgraded to version {MANIFEST_VERSION}");
    }
    manifest.check(&genesis)?;
    let key = publisher_key_from_env()?;
    // A manifest written before signing existed, or by another key: re-sign it now rather than
    // wait for the next new segment, or every HTTP client keeps refusing it.
    if let Some(k) = key.as_ref() {
        let pk = k.x_only_public_key().0.to_string();
        if manifest.verify_signature(&[pk.as_str()]).is_err() {
            write_manifest(&manifest_path, &mut manifest, Some(k))?;
            log::info!("chain files: manifest (re)signed by {pk}");
        }
    }
    let have: HashSet<u64> = manifest.segments.iter().map(|s| s.index).collect();
    let place = |daa: u64| {
        let c = client.clone();
        async move {
            let req = kaspa_rpc_core::GetShieldedTreeStateRequest { block_hash: None, below_daa_score: Some(daa) };
            let ts = c.get_shielded_tree_state_call(None, req).await.map_err(|e| format!("place {daa}: {e}"))?;
            if ts.daa_score >= daa {
                return Err(format!("node has no frontier locator (placed {daa} at {})", ts.daa_score));
            }
            Ok::<_, String>(Boundary::from_tree_state(&ts))
        }
    };
    // Segment k ends at the block placed below (k + 1) * SEGMENT_DAA, which must clear the margin.
    let last = (tip.saturating_sub(EXPORT_TIP_MARGIN_DAA) / SEGMENT_DAA).saturating_sub(1);
    let mut written = 0usize;
    let mut k = last;
    while k >= 1 && written < max_new {
        if !have.contains(&k) {
            let t0 = std::time::Instant::now();
            // A pruned node places frontiers only in its recent window: below it, phase 2.
            let (from, to) = match (place(k * SEGMENT_DAA).await, place((k + 1) * SEGMENT_DAA).await) {
                (Ok(f), Ok(t)) => (f, t),
                (Err(e), _) | (_, Err(e)) => {
                    log::info!("chain files: the node cannot place segment {k} ({e}); older segments are replayed from genesis");
                    break;
                }
            };
            let to_hash = to.hash().ok_or("bad end hash")?;
            let mut cursor = from.hash().ok_or("bad start hash")?;
            let mut blocks: Vec<RpcShieldedChainBlock> = Vec::new();
            'pages: loop {
                let page = client.get_shielded_blocks(cursor, 2000).await.map_err(|e| format!("segment {k}: {e}"))?;
                if page.reorged {
                    return Err(format!("segment {k}: the node reports a reorg below the cursor"));
                }
                if page.blocks.is_empty() {
                    return Err(format!("segment {k}: reached the tip before the end block"));
                }
                for b in page.blocks {
                    if b.daa_score > to.daa {
                        return Err(format!("segment {k}: passed daa {} without meeting the end block", to.daa));
                    }
                    cursor = b.hash;
                    let end = b.hash == to_hash;
                    blocks.push(b);
                    if end {
                        break 'pages;
                    }
                }
            }
            verify_segment(&from, &to, &blocks).map_err(|e| format!("segment {k} failed verification: {e}"))?;
            publish_segment(out_dir, &genesis, k, &blocks, from, to, &mut manifest, &manifest_path, key.as_ref(), "verified against the node", t0)?;
            written += 1;
        }
        k -= 1;
    }

    // Phase 2: replay upward below what the node could place.
    let genesis_boundary = Boundary {
        block: genesis.to_string(),
        daa: kaspa_consensus_core::config::params::MAINNET_PARAMS.genesis.daa_score,
        size: 0,
        leaf: RpcHash::from_bytes([0; 32]).to_string(),
        ommers: Vec::new(),
    };
    let mut k = 0u64;
    let mut from = genesis_boundary;
    while let Some(s) = manifest.segments.iter().find(|s| s.index == k) {
        from = s.to.clone();
        k += 1;
    }
    while k <= last && written < max_new && !manifest.segments.iter().any(|s| s.index == k) {
        let t0 = std::time::Instant::now();
        // Where the replay meets a published segment it must end exactly at that segment's
        // start; otherwise at the last chain block below (k + 1) * SEGMENT_DAA.
        let junction = manifest.segments.iter().find(|s| s.index == k + 1).map(|s| s.from.clone());
        let limit = (k + 1) * SEGMENT_DAA;
        let mut cursor = from.hash().ok_or("bad start hash")?;
        let mut blocks: Vec<RpcShieldedChainBlock> = Vec::new();
        'replay: loop {
            let page = client.get_shielded_blocks(cursor, 2000).await.map_err(|e| format!("replay segment {k}: {e}"))?;
            if page.reorged {
                return Err(format!("replay segment {k}: the node reports a reorg below the cursor"));
            }
            if page.blocks.is_empty() {
                return Err(format!("replay segment {k}: reached the tip before the end of the segment"));
            }
            for b in page.blocks {
                match &junction {
                    Some(j) => {
                        if b.daa_score > j.daa {
                            return Err(format!("replay segment {k}: passed daa {} without meeting the next segment's start", j.daa));
                        }
                        cursor = b.hash;
                        let end = b.hash.to_string() == j.block;
                        blocks.push(b);
                        if end {
                            break 'replay;
                        }
                    }
                    None => {
                        if b.daa_score >= limit {
                            break 'replay;
                        }
                        cursor = b.hash;
                        blocks.push(b);
                    }
                }
            }
        }
        let last_block = blocks.last().ok_or_else(|| format!("replay segment {k} has no blocks"))?;
        let got = end_frontier(&from, &blocks).map_err(|e| format!("replay segment {k}: {e}"))?;
        let to = Boundary {
            block: last_block.hash.to_string(),
            daa: last_block.daa_score,
            size: got.size,
            leaf: got.leaf.map(|l| RpcHash::from_bytes(l).to_string()).unwrap_or_else(|| RpcHash::from_bytes([0; 32]).to_string()),
            ommers: got.ommers.iter().map(|o| RpcHash::from_bytes(*o).to_string()).collect(),
        };
        let how = if let Some(j) = &junction {
            if !j.same_frontier(&got) {
                return Err(format!(
                    "replay segment {k}: the computed tree ({} leaves) differs from the published start of segment {} ({} leaves); nothing written",
                    got.size,
                    k + 1,
                    j.size
                ));
            }
            "replayed; matches the next published segment"
        } else {
            match place(limit).await {
                Ok(n) if n.block == to.block && !n.same_frontier(&got) => {
                    return Err(format!("replay segment {k}: the computed tree ({} leaves) differs from the node's ({} leaves)", got.size, n.size));
                }
                Ok(n) if n.block == to.block => "replayed; matches the node's frontier",
                _ => "replayed from genesis",
            }
        };
        let next_from = to.clone();
        publish_segment(out_dir, &genesis, k, &blocks, from, to, &mut manifest, &manifest_path, key.as_ref(), how, t0)?;
        from = next_from;
        written += 1;
        k += 1;
    }
    // The full transactions of every published segment, for memos and own-send details after
    // the nodes have pruned the bodies (see `chain_details`). Best effort: a node that no longer
    // holds a segment's bodies leaves that segment's details unpublished, and the segments
    // themselves are unaffected.
    match crate::chain_details::export_details(&client, out_dir, &manifest, &genesis, key.as_ref(), max_new).await {
        Ok(0) => {}
        Ok(n) => log::info!("chain details: {n} segment(s) published"),
        Err(e) => log::warn!("chain details: {e}"),
    }
    // The finished hours of the segment still being filled, so a memo is readable within the
    // hour rather than with its segment, up to ~14 hours later.
    if let Err(e) = crate::chain_details::export_tail_details(&client, out_dir, &manifest, &genesis, key.as_ref(), tip).await {
        log::warn!("chain details: {e}");
    }
    // The roots of every complete slice (needs no node). Best effort.
    match export_slices(out_dir, &manifest, &genesis, key.as_ref()) {
        Ok(0) => {}
        Ok(n) => log::info!("slices: {n} new root(s) published"),
        Err(e) => log::warn!("slices: {e}"),
    }
    // The light form of every segment (needs no node). Best effort, like the details.
    match export_light(out_dir, &manifest, &genesis, key.as_ref()) {
        Ok(0) => {}
        Ok(n) => log::info!("light files: {n} segment(s) published"),
        Err(e) => log::warn!("light files: {e}"),
    }
    Ok(written)
}

/// The frontier `blocks` leave behind on top of `from`, by the leaf rules every wallet runs.
pub fn end_frontier(from: &Boundary, blocks: &[RpcShieldedChainBlock]) -> Result<kaspa_shielded_core::tree::FrontierState, String> {
    let fs = from.frontier_state().ok_or("bad start frontier")?;
    let mut db = kaspa_shielded_core::walletdb::WalletDb::from_frontier([0x5a; 32], &fs).ok_or("start frontier does not build a tree")?;
    db.set_leaves_only(true);
    for b in blocks {
        let d = crate::decode_block(b)?;
        db.ingest_block_compact_precomputed_with_meta(&d.coinbase, &d.compact, None);
        if db.poisoned() {
            return Err(format!("block {} repeats a nullifier", b.hash));
        }
    }
    db.end_page();
    db.tip_frontier_state().ok_or_else(|| "no tree after the segment".to_string())
}

#[allow(clippy::too_many_arguments)]
fn publish_segment(
    out_dir: &std::path::Path,
    genesis: &RpcHash,
    k: u64,
    blocks: &[RpcShieldedChainBlock],
    from: Boundary,
    to: Boundary,
    manifest: &mut Manifest,
    manifest_path: &std::path::Path,
    key: Option<&secp256k1::Keypair>,
    how: &str,
    t0: std::time::Instant,
) -> Result<(), String> {
    let bytes = encode_segment(genesis, k, blocks);
    let sha = sha256_hex(&bytes);
    let file = format!("seg-{k:06}-{}.zks", &sha[..16]);
    let tmp = out_dir.join(format!("{file}.tmp"));
    std::fs::write(&tmp, &bytes).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, out_dir.join(&file)).map_err(|e| e.to_string())?;
    log::info!(
        "chain files: segment {k} written: {} blocks, {} leaves, {} KB, {how}, {:.1} s",
        blocks.len(),
        to.size - from.size,
        bytes.len() / 1024,
        t0.elapsed().as_secs_f64()
    );
    manifest.segments.push(SegmentEntry { index: k, file, sha256: sha, bytes: bytes.len() as u64, blocks: blocks.len() as u64, from, to });
    manifest.segments.sort_by_key(|s| s.index);
    write_manifest(manifest_path, manifest, key)
}

// ---------------------------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------------------------

/// A loaded segment, kept as its raw block records (~10 MB for 12 hours) plus an offset per
/// block; a page decodes only its own blocks. Holding the decoded blocks instead cost ~100 MB
/// per segment (measured: 30 days behind on the phone configuration peaked at 1.27 GB).
struct Loaded {
    index: u64,
    from: RpcHash,
    to: RpcHash,
    from_daa: u64,
    to_daa: u64,
    /// The light form, when that is what was loaded (`body` and `offsets` are then empty and
    /// `pos` holds only the kept hashes).
    light: Option<light::LightSegment>,
    /// The signed tree frontier after `to` (see [`ChainFiles::frontier_at`]).
    to_frontier: Option<kaspa_shielded_core::tree::FrontierState>,
    body: Vec<u8>,
    /// Byte offset of each block in `body`, in chain order.
    offsets: Vec<usize>,
    /// Block hash -> its position in `offsets`.
    pos: HashMap<RpcHash, usize>,
    /// Milliseconds since `ChainFiles::epoch` a page last read from this segment.
    used_ms: AtomicU64,
}

impl Loaded {
    fn len(&self) -> usize {
        match &self.light {
            Some(l) => l.len(),
            None => self.offsets.len(),
        }
    }
    fn block(&self, i: usize) -> Option<RpcShieldedChainBlock> {
        if let Some(l) = &self.light {
            return l.block(i).map(|b| rpc_block_of_light(&b));
        }
        let mut r = Reader { b: &self.body, at: *self.offsets.get(i)? };
        read_block(&mut r).ok()
    }
}

fn is_http(base: &str) -> bool {
    base.starts_with("http://") || base.starts_with("https://")
}

/// The body of a successful response, at most `max` bytes (see [`ChainFiles::get_from`]).
async fn read_capped(mut r: reqwest::Response, name: &str, max: u64) -> Result<Vec<u8>, String> {
    if !r.status().is_success() {
        return Err(format!("HTTP {}", r.status()));
    }
    if r.content_length().is_some_and(|n| n > max) {
        return Err(format!("{name} is larger than {max} bytes"));
    }
    let mut out = Vec::new();
    while let Some(chunk) = r.chunk().await.map_err(|e| e.to_string())? {
        if out.len() as u64 + chunk.len() as u64 > max {
            return Err(format!("{name} is larger than {max} bytes"));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// The wallet side: answers page requests from published segments where it can.
pub struct ChainFiles {
    /// Mirrors, each an `https://…` URL or a local directory. Segment `k` is fetched from
    /// the first mirror listed (the CDN) and from the others only if that fails or serves the wrong bytes.
    bases: Vec<String>,
    http: Option<reqwest::Client>,
    genesis: RpcHash,
    manifest: tokio::sync::Mutex<Option<(std::time::Instant, Arc<Manifest>)>>,
    /// When every mirror last failed to serve a usable manifest (see `MANIFEST_RETRY`).
    manifest_failed: Mutex<Option<std::time::Instant>>,
    /// Until when `page` answers nothing (see `pause`).
    paused_until: Mutex<Option<std::time::Instant>>,
    loaded: Mutex<VecDeque<Arc<Loaded>>>,
    loading: Mutex<HashSet<u64>>,
    /// The node's sink blue score as last seen, for the settlement margin a page carries.
    sink: AtomicU64,
    /// Base for `Loaded::used_ms`.
    epoch: std::time::Instant,
    /// Set the first time a file page disagrees with the node: from then on this process
    /// reads everything from the node, so a poisoned source cannot be re-adopted by the
    /// rebuild it triggers.
    disabled: Mutex<Option<std::time::Instant>>,
    /// Decoded segments held at once when any base is remote (see `LOADED_SEGMENTS`): a phone
    /// keeps the default; a daemon sizes it to its memory (`with_remote_cap`).
    remote_cap: usize,
    /// Where downloaded segments are kept on disk, so a segment the RAM cache let go is read
    /// back from here instead of the CDN (see `with_cache_dir`). Local bases never need it.
    cache_dir: Option<std::path::PathBuf>,
    pub pages_served: AtomicU64,
    pub segments_loaded: AtomicU64,
    /// Bytes of segment files fetched this process, and how often each segment was fetched:
    /// a segment fetched more than twice means the cache is fighting itself, which costs a
    /// phone its data plan and is the first thing a log should say.
    pub bytes_downloaded: AtomicU64,
    fetches: Mutex<HashMap<u64, u32>>,
    /// The signed details manifest (see [`crate::chain_details`]), cached like `manifest`.
    details: tokio::sync::Mutex<Option<(std::time::Instant, Arc<crate::chain_details::DetailsManifest>)>>,
    details_failed: Mutex<Option<std::time::Instant>>,
    /// The last few detail chunks read, by `(segment, chunk)`: a wallet completing several
    /// rows of one hour reads that hour once.
    detail_chunks: Mutex<VecDeque<HeldChunk>>,
    /// Read the light form of a segment where one is published ([`Self::set_light`]).
    light: std::sync::atomic::AtomicBool,
    /// The signed light manifest, cached like `manifest`.
    light_manifest: tokio::sync::Mutex<Option<(std::time::Instant, Arc<light::LightManifest>)>>,
    light_failed: Mutex<Option<std::time::Instant>>,
    /// Pages served from light files.
    pub light_pages: AtomicU64,
    /// The signed slice roots (`slices-v1.json`), checked against the newest signed frontier.
    slice_roots: tokio::sync::Mutex<Option<(std::time::Instant, Arc<Vec<[u8; 32]>>)>>,
    /// The last probes read, by segment index.
    probes: Mutex<VecDeque<(u64, Arc<light::Probe>)>>,
    /// Probe downloads in flight (read-ahead and the wallet's own), by segment index.
    probe_inflight: Mutex<std::collections::HashSet<u64>>,
    pub probes_jumped: AtomicU64,
    /// Its wallet decides each segment start by a probe ([`Self::set_probe_mode`]).
    probe_mode: std::sync::atomic::AtomicBool,
    /// The usable tail pieces ([`usable_tail`]), cached like `manifest` for `TAIL_MANIFEST_TTL`.
    tail: tokio::sync::Mutex<Option<(std::time::Instant, Arc<Vec<TailPiece>>)>>,
    /// When every mirror last failed to serve a usable tail manifest, and how long that holds
    /// (`tail_retry_after`: longer when every mirror said it has none).
    tail_failed: Mutex<Option<(std::time::Instant, std::time::Duration)>>,
    /// Decoded tail pieces, held apart from `loaded` so they never evict a segment.
    tail_loaded: Mutex<VecDeque<Arc<Loaded>>>,
    /// Pieces being loaded, by `(segment, piece)`.
    tail_loading: Mutex<HashSet<(u64, u32)>>,
    pub tail_pieces_loaded: AtomicU64,
    /// Pages served from tail pieces (also counted in `pages_served`).
    pub tail_pages: AtomicU64,
    /// A device engine ([`Self::set_private`]): what concerns its wallet is never asked of the
    /// node by window or span; the signed files answer it (see [`Self::full_window`]).
    private_reads: std::sync::atomic::AtomicBool,
    /// One light-to-full upgrade at a time (several wallets may hit the same segment).
    upgrade_lock: tokio::sync::Mutex<()>,
    /// Light segments or pieces replaced by their full form because a window concerned a wallet.
    pub full_upgrades: AtomicU64,
    /// Where the signed manifests fetched over HTTP are kept between runs ([`Self::set_meta_dir`]).
    meta_dir: Mutex<Option<std::path::PathBuf>>,
    /// The validators of each manifest held, by file name: a refetch asks "changed since?" and an
    /// unchanged file costs one round trip instead of its bytes (712 KB for the segment list).
    validators: Mutex<HashMap<String, Validators>>,
    /// The node's tip DAA as last seen ([`Self::note_tip_daa`]); 0 = not known yet.
    tip_daa: AtomicU64,
    /// The newest segment index the held slice roots were checked against (`u64::MAX`: none).
    slices_newest: AtomicU64,
    /// The tail manifest as last fetched (the usable tail is cut from it against the segment list).
    tail_raw: Mutex<Option<Arc<TailManifest>>>,
    /// Manifest bytes downloaded this process, and refetches the mirror answered "not modified".
    pub manifest_bytes: AtomicU64,
    pub manifests_not_modified: AtomicU64,
}

/// What a manifest fetch remembers to ask "changed since?" next time, and when it last asked.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Validators {
    /// The mirror the held copy came from: its validators mean nothing to another mirror.
    base: String,
    etag: Option<String>,
    last_modified: Option<String>,
    /// Unix seconds of the last fetch or "not modified" answer.
    fetched_unix: u64,
}

/// One conditional manifest fetch from one mirror.
enum Got {
    Body(Vec<u8>, Validators),
    NotModified,
}

/// How a manifest refresh across the mirrors ended.
enum Refresh<T> {
    /// A usable copy (new, or the same file under new validators).
    Fresh(T),
    /// The mirror said the held copy is still current.
    Same,
    Failed(Vec<String>),
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Whether a segment newer than segment `newest` can be published yet, at node tip `tip_daa`
/// (0 = unknown). Segment `k` covers the DAA grid `[k * SEGMENT_DAA, (k + 1) * SEGMENT_DAA)`
/// and is exported once the chain has passed its end, so segment `newest + 1` cannot exist while
/// the tip is below `(newest + 2) * SEGMENT_DAA`. Until then the held list is complete and
/// refetching it (712 KB, ~12 s on a 60 KB/s phone link) can only return the same list: a
/// daytime reopen never needs it. Unknown tip: the list may be behind, so it is refreshed.
pub fn newer_segment_possible(newest: Option<u64>, tip_daa: u64) -> bool {
    match newest {
        None => true,
        Some(k) => tip_daa == 0 || tip_daa >= k.saturating_add(2).saturating_mul(SEGMENT_DAA),
    }
}

/// Whether a wallet whose pages end at `daa` could be served anything by the tail pieces, at
/// node tip `tip_daa` (0 = unknown). Pieces end `TAIL_MARGIN_DAA` below the tip at the latest,
/// so within `TAIL_PIECE_DAA + TAIL_MARGIN_DAA` of the tip they could serve at most part of one
/// piece: not worth the 60 KB tail manifest every two minutes that an engine at the tip paid.
pub fn tail_could_serve(daa: u64, tip_daa: u64) -> bool {
    tip_daa == 0 || tip_daa.saturating_sub(daa) >= TAIL_PIECE_DAA + TAIL_MARGIN_DAA
}

#[cfg(test)]
static TEST_PUBLISHER_KEYS: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());

/// The keys a manifest fetched over HTTP must be signed by: [`PUBLISHER_KEYS`] (tests add their own).
fn publisher_keys() -> Vec<&'static str> {
    #[allow(unused_mut)]
    let mut keys: Vec<&'static str> = PUBLISHER_KEYS.to_vec();
    #[cfg(test)]
    keys.extend(TEST_PUBLISHER_KEYS.lock().unwrap().iter().copied());
    keys
}

/// One detail chunk held in memory, by its file's SHA-256 (a tail chunk and the chunk that
/// replaces it when its segment is published share `(segment, chunk)`), and its transactions.
type HeldChunk = (String, Arc<Vec<crate::chain_details::DetailTx>>);

/// What [`ChainFiles::detail_tx`] found for one transaction.
pub enum DetailLookup {
    /// The transaction's actions and value balance, rebuilt as a bundle for recovery only.
    Found(Box<kaspa_shielded_core::bundle::ShieldedBundle>),
    /// No published details cover this DAA score (yet): not this source's to answer.
    NotCovered,
    /// Covered, but the chunk could not be read or did not hold the transaction. Try later.
    Failed,
}

/// Detail chunks held in memory at once (about 1-11 MB each).
const DETAIL_CHUNKS_HELD: usize = 3;

/// What `/api/status` reports about the chain files.
#[derive(serde::Serialize, Clone, Debug)]
pub struct Stats {
    pub source: String,
    pub disabled: bool,
    pub pages_served: u64,
    pub segments_loaded: u64,
    pub downloaded_mb: f64,
    /// Segments fetched more than once this process.
    pub refetched_segments: u64,
    /// Tail pieces loaded and pages they served (see `TAIL_PIECE_DAA`).
    pub tail_pieces_loaded: u64,
    pub tail_pages: u64,
    /// Manifest KB downloaded this process, and manifest refetches answered "not modified".
    pub manifest_kb: u64,
    pub manifests_not_modified: u64,
}

impl ChainFiles {
    /// Every source is a local directory: files written on this machine by the exporter from the
    /// same node, under the same signing key. Rule 2 (re-fetching a page that changed a wallet from
    /// the node) protects against a mirror serving altered data; here there is no other party to
    /// protect against, and it cost ~150 ms per changed page, one after another (82 for one 13-note
    /// wallet's rescan). Rule 3, the tree check against the node, still applies.
    pub fn all_local(&self) -> bool {
        !self.bases.is_empty() && self.bases.iter().all(|b| !is_http(b))
    }

    /// `bases` is one or more comma-separated mirrors: `https://…` URLs or local directories
    /// holding `manifest-v2.json` (`MANIFEST_FILE`) and the files.
    pub fn new(bases: &str, genesis: RpcHash) -> Arc<Self> {
        Self::with_remote_cap(bases, genesis, LOADED_SEGMENTS)
    }

    /// `new`, holding up to `remote_cap` decoded segments when the files come over HTTP. Four
    /// (the default, a phone's) is 2 x READ_AHEAD: enough for one engine. A daemon's shared
    /// chain tree reads ahead too, and every wallet catching up at its own height needs its
    /// current and next segment; at four they evicted each other's and re-downloaded the same
    /// 12 MB files on every page (measured 6 Nov: three wallets and the tree, 21 re-fetches of
    /// segments 0-1 in two minutes, ~1 GB pulled from the CDN).
    pub fn with_remote_cap(bases: &str, genesis: RpcHash, remote_cap: usize) -> Arc<Self> {
        Self::with_cache_dir(bases, genesis, remote_cap, None)
    }

    /// `with_remote_cap`, keeping every segment downloaded from an HTTP base in `cache_dir`
    /// (verified against the manifest on every read, as a mirror would be). A daemon whose
    /// wallets restore at different heights reads a segment long after the RAM cache let it
    /// go: three wallets ~150 segments apart pulled 2.8 GB from the CDN for a 1.9 GB chain
    /// (measured 6 Nov). With the cache each segment is downloaded once.
    pub fn with_cache_dir(bases: &str, genesis: RpcHash, remote_cap: usize, cache_dir: Option<&str>) -> Arc<Self> {
        let bases: Vec<String> =
            bases.split(',').map(|b| b.trim().trim_end_matches('/').to_string()).filter(|b| !b.is_empty()).collect();
        let http = bases
            .iter()
            .any(|b| is_http(b))
            .then(|| reqwest::Client::builder().timeout(std::time::Duration::from_secs(120)).build().ok())
            .flatten();
        Arc::new(Self {
            bases,
            http,
            genesis,
            manifest: tokio::sync::Mutex::new(None),
            manifest_failed: Mutex::new(None),
            paused_until: Mutex::new(None),
            loaded: Mutex::new(VecDeque::new()),
            loading: Mutex::new(HashSet::new()),
            sink: AtomicU64::new(0),
            epoch: std::time::Instant::now(),
            disabled: Mutex::new(None),
            remote_cap: remote_cap.max(LOADED_SEGMENTS),
            cache_dir: cache_dir.map(std::path::PathBuf::from),
            pages_served: AtomicU64::new(0),
            segments_loaded: AtomicU64::new(0),
            bytes_downloaded: AtomicU64::new(0),
            fetches: Mutex::new(HashMap::new()),
            details: tokio::sync::Mutex::new(None),
            details_failed: Mutex::new(None),
            detail_chunks: Mutex::new(VecDeque::new()),
            light: std::sync::atomic::AtomicBool::new(false),
            light_manifest: tokio::sync::Mutex::new(None),
            light_failed: Mutex::new(None),
            light_pages: AtomicU64::new(0),
            slice_roots: tokio::sync::Mutex::new(None),
            probes: Mutex::new(VecDeque::new()),
            probe_inflight: Mutex::new(std::collections::HashSet::new()),
            probes_jumped: AtomicU64::new(0),
            probe_mode: std::sync::atomic::AtomicBool::new(false),
            tail: tokio::sync::Mutex::new(None),
            tail_failed: Mutex::new(None),
            tail_loaded: Mutex::new(VecDeque::new()),
            tail_loading: Mutex::new(HashSet::new()),
            tail_pieces_loaded: AtomicU64::new(0),
            tail_pages: AtomicU64::new(0),
            private_reads: std::sync::atomic::AtomicBool::new(false),
            upgrade_lock: tokio::sync::Mutex::new(()),
            full_upgrades: AtomicU64::new(0),
            meta_dir: Mutex::new(None),
            validators: Mutex::new(HashMap::new()),
            tip_daa: AtomicU64::new(0),
            slices_newest: AtomicU64::new(u64::MAX),
            tail_raw: Mutex::new(None),
            manifest_bytes: AtomicU64::new(0),
            manifests_not_modified: AtomicU64::new(0),
        })
    }

    /// Keep the signed manifests fetched over HTTP in `dir` (the segment list, the light and slice
    /// manifests). A restarted engine starts from them instead of downloading ~920 KB before its
    /// first page, and asks the mirror only "changed since?" when it does ask. Each is verified
    /// again when read back, exactly as when it was downloaded.
    pub fn set_meta_dir(&self, dir: Option<&str>) {
        *self.meta_dir.lock().unwrap() = dir.map(std::path::PathBuf::from);
    }

    /// The node's tip as seen by the engine. With it the engine knows when its segment list cannot
    /// have grown (see [`newer_segment_possible`]) and when the tail cannot help (see [`tail_could_serve`]).
    pub fn note_tip_daa(&self, daa: u64) {
        self.tip_daa.fetch_max(daa, Ordering::Relaxed);
    }

    fn tip(&self) -> u64 {
        self.tip_daa.load(Ordering::Relaxed)
    }

    /// The copy of manifest `name` kept on disk and its validators, if there is one.
    fn meta_load(&self, name: &str) -> Option<(Vec<u8>, Validators)> {
        let dir = self.meta_dir.lock().unwrap().clone()?;
        let v: Validators = serde_json::from_slice(&std::fs::read(dir.join(format!("{name}.meta"))).ok()?).ok()?;
        let bytes = std::fs::read(dir.join(name)).ok()?;
        Some((bytes, v))
    }

    /// Keep manifest `name` on disk (body first, then its validators; each written whole and renamed
    /// into place). A failure only costs a download on the next start.
    fn meta_store(&self, name: &str, bytes: Option<&[u8]>, v: &Validators) {
        let Some(dir) = self.meta_dir.lock().unwrap().clone() else { return };
        let put = |file: String, b: &[u8]| -> std::io::Result<()> {
            let tmp = dir.join(format!("{file}.{}.tmp", std::process::id()));
            std::fs::write(&tmp, b)?;
            std::fs::rename(&tmp, dir.join(&file))
        };
        let r = std::fs::create_dir_all(&dir)
            .and_then(|()| match bytes {
                Some(b) => put(name.to_string(), b),
                None => Ok(()),
            })
            .and_then(|()| put(format!("{name}.meta"), &serde_json::to_vec(v).unwrap_or_default()));
        if let Err(e) = r {
            log::debug!("chain files: could not keep the manifest {manifest} on disk ({e})", manifest = name);
        }
    }

    /// Manifest `name` from the disk copy, verified by `parse` as if `base` (the mirror it came
    /// from) had just served it, with how long ago it was last confirmed. Its validators are
    /// taken up so the next refresh is conditional.
    fn disk_manifest<T>(&self, name: &str, parse: impl Fn(&str, &[u8]) -> Result<T, String>) -> Option<(T, std::time::Instant)> {
        let (bytes, v) = self.meta_load(name)?;
        if !self.bases.iter().any(|b| *b == v.base) {
            return None;
        }
        match parse(&v.base, &bytes) {
            Ok(t) => {
                let age = std::time::Duration::from_secs(unix_now().saturating_sub(v.fetched_unix));
                let at = std::time::Instant::now().checked_sub(age).unwrap_or_else(|| std::time::Instant::now().checked_sub(MANIFEST_TTL * 2).unwrap_or(self.epoch));
                self.validators.lock().unwrap().insert(name.to_string(), v);
                Some((t, at))
            }
            Err(e) => {
                log::warn!("chain files: the kept copy of the manifest {manifest} is not used ({e})", manifest = name);
                None
            }
        }
    }

    /// One conditional GET of manifest `name` from `base`: "not modified" when the mirror says the
    /// copy held from that same mirror is current.
    async fn get_cond(&self, base: &str, name: &str, max: u64) -> Result<Got, String> {
        if !is_http(base) {
            let b = self.get_from(base, name, max).await?;
            return Ok(Got::Body(b, Validators { base: base.to_string(), fetched_unix: unix_now(), ..Default::default() }));
        }
        let prev = self.validators.lock().unwrap().get(name).filter(|v| v.base == base).cloned();
        let c = self.http.as_ref().ok_or("no HTTP client")?;
        let mut req = c.get(format!("{base}/{name}"));
        if let Some(v) = &prev {
            if let Some(e) = &v.etag {
                req = req.header(reqwest::header::IF_NONE_MATCH, e.as_str());
            }
            if let Some(lm) = &v.last_modified {
                req = req.header(reqwest::header::IF_MODIFIED_SINCE, lm.as_str());
            }
        }
        let r = req.send().await.map_err(|e| e.to_string())?;
        if r.status() == reqwest::StatusCode::NOT_MODIFIED && prev.is_some() {
            return Ok(Got::NotModified);
        }
        let header = |h: reqwest::header::HeaderName| r.headers().get(h).and_then(|v| v.to_str().ok()).map(str::to_string);
        let v = Validators {
            base: base.to_string(),
            etag: header(reqwest::header::ETAG),
            last_modified: header(reqwest::header::LAST_MODIFIED),
            fetched_unix: unix_now(),
        };
        let b = read_capped(r, name, max).await?;
        Ok(Got::Body(b, v))
    }

    /// Refresh manifest `name` from the mirrors in order: the first usable copy (`parse` checks it
    /// as from that mirror) or the first "not modified" for the copy held. A new copy fetched over
    /// HTTP is kept on disk.
    async fn refresh_manifest<T>(&self, name: &str, max: u64, parse: impl Fn(&str, &[u8]) -> Result<T, String>) -> Refresh<T> {
        let mut why = Vec::new();
        for base in &self.bases {
            match self.get_cond(base, name, max).await {
                Ok(Got::NotModified) => {
                    self.manifests_not_modified.fetch_add(1, Ordering::Relaxed);
                    let v = {
                        let mut vs = self.validators.lock().unwrap();
                        let v = vs.get_mut(name);
                        v.map(|v| {
                            v.fetched_unix = unix_now();
                            v.clone()
                        })
                    };
                    if let Some(v) = v {
                        self.meta_store(name, None, &v);
                    }
                    return Refresh::Same;
                }
                Ok(Got::Body(bytes, v)) => match parse(base, &bytes) {
                    Ok(t) => {
                        if is_http(base) {
                            self.manifest_bytes.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                            self.meta_store(name, Some(&bytes), &v);
                            self.validators.lock().unwrap().insert(name.to_string(), v);
                        }
                        return Refresh::Fresh(t);
                    }
                    Err(e) => why.push(e),
                },
                Err(e) => why.push(e),
            }
        }
        Refresh::Failed(why)
    }

    /// The segment list `bytes` as served by `base`: well formed, for this network and, over HTTP,
    /// signed by the publisher.
    fn parse_manifest(&self, base: &str, bytes: &[u8]) -> Result<Manifest, String> {
        let man = serde_json::from_slice::<Manifest>(bytes).map_err(|e| e.to_string())?;
        man.check(&self.genesis)?;
        if is_http(base) {
            man.verify_signature(&publisher_keys())?;
        }
        Ok(man)
    }

    fn parse_light_manifest(&self, base: &str, bytes: &[u8]) -> Result<light::LightManifest, String> {
        let man = serde_json::from_slice::<light::LightManifest>(bytes).map_err(|e| e.to_string())?;
        verify_light_manifest(&man, &self.genesis, is_http(base))?;
        Ok(man)
    }

    /// The details manifest, from the first mirror that serves a usable one (signed, when it
    /// came over HTTP). `None` while no mirror publishes details: they are optional.
    async fn details_manifest(&self) -> Option<Arc<crate::chain_details::DetailsManifest>> {
        let mut m = self.details.lock().await;
        if let Some((at, man)) = m.as_ref()
            && at.elapsed() < MANIFEST_TTL
        {
            return Some(man.clone());
        }
        if self.details_failed.lock().unwrap().is_some_and(|at| at.elapsed() < MANIFEST_RETRY) {
            return m.as_ref().map(|(_, man)| man.clone());
        }
        for base in &self.bases {
            let got = async {
                let b = self.get_from(base, crate::chain_details::DETAILS_MANIFEST_FILE, crate::chain_details::MAX_DETAILS_MANIFEST_BYTES).await?;
                let man = serde_json::from_slice::<crate::chain_details::DetailsManifest>(&b).map_err(|e| e.to_string())?;
                crate::chain_details::verify_details(&man, &self.genesis, is_http(base))?;
                Ok::<_, String>(man)
            }
            .await;
            match got {
                Ok(man) => {
                    let man = Arc::new(man);
                    *m = Some((std::time::Instant::now(), man.clone()));
                    *self.details_failed.lock().unwrap() = None;
                    return Some(man);
                }
                Err(e) => log::debug!("chain details: manifest from {base} not used ({e})"),
            }
        }
        *self.details_failed.lock().unwrap() = Some(std::time::Instant::now());
        m.as_ref().map(|(_, man)| man.clone())
    }

    /// The newest SIGNED segment end strictly below DAA `daa`, as a wallet start: the manifest's
    /// `to` boundary carries the block, its DAA score and the tree frontier right after it, which
    /// the exporter reproduced from the segment's own leaves and the node confirmed, all under the
    /// publisher's signature (required for an HTTP source). Fetches the manifest when none is held.
    ///
    /// This is the frontier almanac's job done with data that never goes stale: the almanac is
    /// compiled in (the rc32 one ends at DAA 8,207,999, 30 Oct), so a birthday the node cannot
    /// place (older than its ~10.8-day frontier window) but newer than the almanac's last entry
    /// started at 30 Oct and scanned weeks of chain it did not need. The manifest gains a signed
    /// boundary every 12 hours, so the start is at most one segment below the birthday.
    pub async fn signed_start_below(&self, daa: u64) -> Option<Boundary> {
        if self.is_disabled() {
            return None;
        }
        let m = self.manifest().await?;
        m.segments.iter().filter(|s| s.to.daa < daa).max_by_key(|s| s.to.daa).map(|s| s.to.clone())
    }

    /// Read light files where they are published (an engine on a device: phone, desktop). Off by
    /// default: a daemon serving many wallets reads the full segments, whose pages every wallet
    /// shares, rather than each of them re-reading its own windows from the node.
    pub fn set_light(&self, on: bool) {
        self.light.store(on, Ordering::Relaxed);
    }

    pub fn light_enabled(&self) -> bool {
        self.light.load(Ordering::Relaxed)
    }

    /// The light manifest, from the first mirror serving a usable one (signed, over HTTP).
    /// Kept on disk and refreshed like the segment list ([`Self::manifest`]): one light file per
    /// published segment, so it cannot have grown either while no newer segment can exist.
    async fn light_manifest(&self) -> Option<Arc<light::LightManifest>> {
        let mut m = self.light_manifest.lock().await;
        if m.is_none()
            && let Some((man, at)) = self.disk_manifest(light::LIGHT_MANIFEST_FILE, |b, bytes| self.parse_light_manifest(b, bytes))
        {
            *m = Some((at, Arc::new(man)));
        }
        if let Some((at, man)) = m.as_ref()
            && (at.elapsed() < MANIFEST_TTL || !newer_segment_possible(man.segments.iter().map(|s| s.index).max(), self.tip()))
        {
            return Some(man.clone());
        }
        if self.light_failed.lock().unwrap().is_some_and(|at| at.elapsed() < MANIFEST_RETRY) {
            return m.as_ref().map(|(_, man)| man.clone());
        }
        match self.refresh_manifest(light::LIGHT_MANIFEST_FILE, light::MAX_LIGHT_MANIFEST_BYTES, |b, bytes| self.parse_light_manifest(b, bytes)).await {
            Refresh::Fresh(man) => {
                let man = Arc::new(man);
                *m = Some((std::time::Instant::now(), man.clone()));
                *self.light_failed.lock().unwrap() = None;
                return Some(man);
            }
            Refresh::Same if m.is_some() => {
                let (at, man) = m.as_mut().unwrap();
                *at = std::time::Instant::now();
                *self.light_failed.lock().unwrap() = None;
                return Some(man.clone());
            }
            Refresh::Same => {}
            Refresh::Failed(why) => {
                for e in why {
                    log::debug!("light files: manifest not used ({e})");
                }
            }
        }
        *self.light_failed.lock().unwrap() = Some(std::time::Instant::now());
        m.as_ref().map(|(_, man)| man.clone())
    }

    /// The roots of every complete slice, from the first mirror serving a manifest that is signed
    /// (over HTTP), for this network, and agrees with the newest signed segment frontier.
    /// `None` while none is published or the light files are off.
    pub async fn slice_roots(&self) -> Option<Arc<Vec<[u8; 32]>>> {
        use kaspa_shielded_core::slices::{SlicesManifest, MAX_SLICES_MANIFEST_BYTES, SLICES_MANIFEST_FILE, SLICES_MANIFEST_VERSION, SLICE_LEVEL};
        if !self.light_enabled() || self.is_disabled() {
            return None;
        }
        let mut held = self.slice_roots.lock().await;
        // The segment list first (held, or from disk, and refreshed only when it can have grown):
        // the roots are checked against its newest frontier, and are kept while that is unchanged.
        let man = self.manifest().await?;
        let newest_seg = man.segments.iter().max_by_key(|s| s.index)?;
        let newest = newest_seg.to.clone();
        let parse = |base: &str, b: &[u8]| {
            let m = serde_json::from_slice::<SlicesManifest>(b).map_err(|e| e.to_string())?;
            if m.zkas_slices != SLICES_MANIFEST_VERSION || m.slice_level != SLICE_LEVEL || m.genesis.parse::<RpcHash>().ok() != Some(self.genesis) {
                return Err("slices manifest for another version, size or network".to_string());
            }
            if is_http(base) {
                verify_payload(&m.signing_payload(), m.signature.as_deref(), &publisher_keys())?;
            }
            let roots = m.roots().ok_or("bad root")?;
            verify_slice_roots(&roots, &newest)?;
            Ok::<_, String>(roots)
        };
        let same_list = self.slices_newest.load(Ordering::Relaxed) == newest_seg.index;
        if held.is_none()
            && let Some((r, at)) = self.disk_manifest(SLICES_MANIFEST_FILE, &parse)
        {
            *held = Some((at, Arc::new(r)));
            self.slices_newest.store(newest_seg.index, Ordering::Relaxed);
        } else if !same_list && held.is_some() {
            // Checked against an older segment list: ask again (conditionally).
            if let Some((at, _)) = held.as_mut() {
                *at = std::time::Instant::now().checked_sub(MANIFEST_TTL).unwrap_or(*at);
            }
        }
        let same_list = self.slices_newest.load(Ordering::Relaxed) == newest_seg.index;
        if let Some((at, r)) = held.as_ref()
            && same_list
            && (at.elapsed() < MANIFEST_TTL || !newer_segment_possible(Some(newest_seg.index), self.tip()))
        {
            return Some(r.clone());
        }
        match self.refresh_manifest(SLICES_MANIFEST_FILE, MAX_SLICES_MANIFEST_BYTES, &parse).await {
            Refresh::Fresh(r) => {
                let r = Arc::new(r);
                *held = Some((std::time::Instant::now(), r.clone()));
                self.slices_newest.store(newest_seg.index, Ordering::Relaxed);
                return Some(r);
            }
            // Not modified: the held roots, re-checked against the newest frontier (the list may
            // have grown while the slices file did not).
            Refresh::Same => {
                if let Some((at, r)) = held.as_mut()
                    && verify_slice_roots(r.as_slice(), &newest).is_ok()
                {
                    *at = std::time::Instant::now();
                    self.slices_newest.store(newest_seg.index, Ordering::Relaxed);
                    return Some(r.clone());
                }
            }
            Refresh::Failed(why) => {
                for e in why {
                    log::debug!("slices: manifest not used ({e})");
                }
            }
        }
        held.as_ref().map(|(_, r)| r.clone())
    }

    /// The probe of the published segment that starts right after block `low`, with the segment's
    /// entry: what a wallet whose notes are all slice notes reads to skip the segment whole.
    pub async fn probe_after(&self, low: &RpcHash) -> Option<(SegmentEntry, Arc<light::Probe>)> {
        if !self.light_enabled() || self.is_disabled() || self.is_paused() {
            return None;
        }
        let man = self.manifest().await?;
        let entry = man.segments.iter().find(|s| s.from.hash().as_ref() == Some(low))?.clone();
        let p = self.load_probe(&entry).await?;
        Some((entry, p))
    }

    /// Read ahead the probes of the `k` published segments after segment `after`, concurrently,
    /// into the probe cache: a wallet skipping segment after segment by their probes otherwise
    /// waits for each probe's download with its cores idle, then filters with the network idle.
    /// Fire-and-forget; a probe the wallet never uses costs its download (~1 MB) and nothing else.
    pub fn warm_probes(self: &Arc<Self>, after: u64, k: usize) {
        if !self.light_enabled() || self.is_disabled() || self.is_paused() {
            return;
        }
        let me = self.clone();
        tokio::spawn(async move {
            let Some(man) = me.manifest().await else { return };
            let mut next: Vec<SegmentEntry> = man.segments.iter().filter(|s| s.index > after).cloned().collect();
            next.sort_by_key(|s| s.index);
            next.truncate(k);
            let mut set = tokio::task::JoinSet::new();
            for e in next {
                let m = me.clone();
                set.spawn(async move {
                    let _ = m.load_probe(&e).await;
                });
            }
            while set.join_next().await.is_some() {}
        });
    }

    /// One segment's probe: the cache, else the disk cache or the mirrors (checked against the
    /// light manifest and the segment entry), parsed and cached. A download already in flight
    /// for the same segment (read-ahead) is waited for rather than repeated.
    async fn load_probe(&self, entry: &SegmentEntry) -> Option<Arc<light::Probe>> {
        loop {
            if let Some(p) = self.probes.lock().unwrap().iter().find(|(i, _)| *i == entry.index).map(|(_, p)| p.clone()) {
                return Some(p);
            }
            if self.probe_inflight.lock().unwrap().insert(entry.index) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let got = self.load_probe_uncached(entry).await;
        self.probe_inflight.lock().unwrap().remove(&entry.index);
        got
    }

    async fn load_probe_uncached(&self, entry: &SegmentEntry) -> Option<Arc<light::Probe>> {
        let entry = entry.clone();
        let lm = self.light_manifest().await?;
        let le = light_entry_for(&lm, &entry)?.clone();
        let (file, sha, bytes) = (le.probe_file?, le.probe_sha256?, le.probe_bytes?);
        let ok = |b: &[u8]| b.len() as u64 == bytes && sha256_hex(b) == sha;
        let mut got = None;
        if let Some(dir) = self.cache_dir.as_ref()
            && let Ok(b) = tokio::fs::read(dir.join(&file)).await
            && ok(&b)
        {
            got = Some(b);
        }
        if got.is_none() {
            for base in &self.bases {
                if let Ok(b) = self.get_from(base, &file, bytes.min(light::MAX_LIGHT_BYTES)).await {
                    if is_http(base) {
                        self.bytes_downloaded.fetch_add(b.len() as u64, Ordering::Relaxed);
                    }
                    if ok(&b) {
                        got = Some(b);
                        break;
                    }
                }
            }
        }
        let b = got?;
        let genesis = self.genesis.as_bytes();
        let index = entry.index;
        let p = tokio::task::spawn_blocking(move || light::Probe::parse(&b, &genesis, index)).await.ok()?.ok()?;
        if p.blocks != entry.blocks || RpcHash::from_bytes(p.last_hash).to_string() != entry.to.block || p.last_daa != entry.to.daa || entry.from.size + p.leaves != entry.to.size {
            log::warn!("light files: probe {} does not match its segment; not used", entry.index);
            return None;
        }
        let p = Arc::new(p);
        let mut held = self.probes.lock().unwrap();
        held.push_back((entry.index, p.clone()));
        // The one in use, the read-ahead (PROBE_READ_AHEAD), and one spare.
        while held.len() > PROBE_READ_AHEAD + 2 {
            held.pop_front();
        }
        Some(p)
    }

    /// In probe mode, where a node page should end so the cursor lands exactly on a published
    /// segment end: the length up to and including the first block (not the page's last) that
    /// ends a signed segment. `None` when nothing needs cutting or probes are not in use.
    pub async fn segment_end_cut(&self, blocks: &[kaspa_rpc_core::RpcShieldedChainBlock]) -> Option<usize> {
        if blocks.len() < 2 || !self.probe_mode.load(Ordering::Relaxed) || !self.light_enabled() || self.is_disabled() {
            return None;
        }
        let man = self.manifest().await?;
        let (lo, hi) = (blocks.first()?.daa_score, blocks.last()?.daa_score);
        let ends: std::collections::HashSet<RpcHash> =
            man.segments.iter().filter(|s| s.to.daa >= lo && s.to.daa < hi).filter_map(|s| s.to.hash()).collect();
        if ends.is_empty() {
            return None;
        }
        let i = blocks[..blocks.len() - 1].iter().position(|b| ends.contains(&b.hash))?;
        Some(i + 1)
    }

    /// A device engine whose wallet skips clean segments by their probes: read-ahead then loads
    /// only the segment a page is inside, never one that starts where the page ended (the probe
    /// decides that one, and loading it downloaded light files the probe then skipped).
    pub fn set_probe_mode(&self, on: bool) {
        self.probe_mode.store(on, Ordering::Relaxed);
    }

    /// One light file's bytes, matching its manifest entry: disk cache, then the mirrors in order.
    async fn fetch_light(&self, entry: &light::LightEntry) -> Result<Vec<u8>, String> {
        let ok = |b: &[u8]| b.len() as u64 == entry.bytes && sha256_hex(b) == entry.sha256;
        if let Some(dir) = self.cache_dir.as_ref()
            && let Ok(b) = tokio::fs::read(dir.join(&entry.file)).await
        {
            if ok(&b) {
                return Ok(b);
            }
            let _ = tokio::fs::remove_file(dir.join(&entry.file)).await;
        }
        let mut last = String::from("no mirrors configured");
        for base in &self.bases {
            match self.get_from(base, &entry.file, entry.bytes.min(light::MAX_LIGHT_BYTES)).await {
                Ok(b) if ok(&b) => {
                    if is_http(base) {
                        self.bytes_downloaded.fetch_add(b.len() as u64, Ordering::Relaxed);
                        *self.fetches.lock().unwrap().entry(entry.index).or_insert(0) += 1;
                    }
                    return Ok(b);
                }
                Ok(b) => {
                    self.bytes_downloaded.fetch_add(b.len() as u64, Ordering::Relaxed);
                    last = format!("{base} served a light file that does not match the manifest");
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Whether published details cover transactions accepted at DAA `daa`.
    pub async fn details_cover(&self, daa: u64) -> bool {
        self.details_manifest().await.is_some_and(|m| m.covers(daa))
    }

    /// The full actions of transaction `txid`, accepted at DAA `daa`, from the published details.
    /// Downloads the one-hour chunk holding it (pinned by the signed manifest); the mirror learns
    /// only that hour.
    pub async fn detail_tx(&self, txid: &[u8; 32], daa: u64) -> DetailLookup {
        let Some(man) = self.details_manifest().await else { return DetailLookup::NotCovered };
        let Some(entry) = man.chunk_for(daa).cloned() else { return DetailLookup::NotCovered };
        // A chunk of a segment not yet published (`export_tail_details`) is looked in, but what it
        // lacks is "not yet", never "failed": the caller may give up on a row only once its
        // segment is published.
        let published = man.covers(daa);
        let miss = if published { DetailLookup::Failed } else { DetailLookup::NotCovered };
        let key = entry.sha256.clone();
        let cached = self.detail_chunks.lock().unwrap().iter().find(|(k, _)| *k == key).map(|(_, v)| v.clone());
        let txs = match cached {
            Some(t) => t,
            None => {
                let Some(file) = entry.file.as_deref() else { return miss };
                let bytes = match self.fetch_detail_chunk(&entry, file).await {
                    Ok(b) => b,
                    Err(e) => {
                        // Which chunk a wallet reads says when it transacted: no chunk id, no URL.
                        log::warn!("chain details: a details chunk was not read");
                        let _ = e;
                        return miss;
                    }
                };
                match crate::chain_details::decode_chunk(&bytes, &self.genesis.as_bytes(), entry.segment, entry.chunk) {
                    Ok(t) => {
                        let t = Arc::new(t);
                        let mut held = self.detail_chunks.lock().unwrap();
                        held.push_back((key, t.clone()));
                        while held.len() > DETAIL_CHUNKS_HELD {
                            held.pop_front();
                        }
                        t
                    }
                    Err(e) => {
                        log::warn!("chain details: a details chunk is unreadable");
                        let _ = e;
                        return miss;
                    }
                }
            }
        };
        match txs.iter().find(|t| &t.txid == txid && t.daa == daa) {
            Some(t) => DetailLookup::Found(Box::new(t.bundle())),
            None => miss,
        }
    }

    /// One detail chunk's bytes, matching the manifest's size and SHA-256: from the disk cache
    /// when it holds them, else from the mirrors in order.
    async fn fetch_detail_chunk(&self, entry: &crate::chain_details::ChunkEntry, file: &str) -> Result<Vec<u8>, String> {
        let ok = |b: &[u8]| b.len() as u64 == entry.bytes && sha256_hex(b) == entry.sha256;
        if let Some(dir) = self.cache_dir.as_ref()
            && let Ok(b) = tokio::fs::read(dir.join(file)).await
        {
            if ok(&b) {
                return Ok(b);
            }
            let _ = tokio::fs::remove_file(dir.join(file)).await;
        }
        let mut last = String::from("no mirrors configured");
        for base in &self.bases {
            match self.get_from(base, file, entry.bytes.min(crate::chain_details::MAX_CHUNK_BYTES)).await {
                Ok(b) if ok(&b) => {
                    if is_http(base) {
                        self.bytes_downloaded.fetch_add(b.len() as u64, Ordering::Relaxed);
                        if let Some(dir) = self.cache_dir.as_ref() {
                            let tmp = dir.join(format!("{file}.{}.tmp", std::process::id()));
                            if tokio::fs::create_dir_all(dir).await.is_ok() && tokio::fs::write(&tmp, &b).await.is_ok() {
                                let _ = tokio::fs::rename(&tmp, dir.join(file)).await;
                            }
                        }
                    }
                    return Ok(b);
                }
                Ok(_) => last = format!("{base} served a chunk that does not match the manifest"),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// At most `max` bytes: a mirror is never trusted with the size of what it sends. The whole
    /// body was read before anything was checked, so a broken or hostile mirror (a user can enter
    /// their own) could stream until a phone ran out of memory; the manifest is even parsed before
    /// its signature is checked. A body that passes `max` is cut off and refused.
    async fn get_from(&self, base: &str, name: &str, max: u64) -> Result<Vec<u8>, String> {
        if is_http(base) {
            let c = self.http.as_ref().ok_or("no HTTP client")?;
            let r = c.get(format!("{base}/{name}")).send().await.map_err(|e| e.to_string())?;
            read_capped(r, name, max).await
        } else {
            tokio::fs::read(format!("{base}/{name}")).await.map_err(|e| e.to_string())
        }
    }

    /// The manifest one mirror serves, if it is well formed, for this network and — when it
    /// came over HTTP — signed by the publisher.
    /// The segment list: held in memory, else the copy kept on disk, refreshed (conditionally)
    /// only when it is older than `MANIFEST_TTL` AND a newer segment can exist at the node's tip
    /// ([`newer_segment_possible`]). Published segments never change, so a list that cannot have
    /// grown is as good as a new one.
    async fn manifest(&self) -> Option<Arc<Manifest>> {
        let mut m = self.manifest.lock().await;
        if m.is_none()
            && let Some((man, at)) = self.disk_manifest(MANIFEST_FILE, |b, bytes| self.parse_manifest(b, bytes))
        {
            log::info!(
                "chain files: segment list from the copy kept on disk ({} segments, confirmed {} min ago)",
                man.segments.len(),
                at.elapsed().as_secs() / 60
            );
            *m = Some((at, Arc::new(man)));
        }
        if let Some((at, man)) = m.as_ref() {
            if at.elapsed() < MANIFEST_TTL || !newer_segment_possible(man.segments.iter().map(|s| s.index).max(), self.tip()) {
                return Some(man.clone());
            }
        }
        if self.manifest_failed.lock().unwrap().is_some_and(|at| at.elapsed() < MANIFEST_RETRY) {
            return m.as_ref().map(|(_, man)| man.clone());
        }
        let _why = match self.refresh_manifest(MANIFEST_FILE, MAX_MANIFEST_BYTES, |b, bytes| self.parse_manifest(b, bytes)).await {
            Refresh::Fresh(man) => {
                let man = Arc::new(man);
                *m = Some((std::time::Instant::now(), man.clone()));
                *self.manifest_failed.lock().unwrap() = None;
                return Some(man);
            }
            Refresh::Same => {
                if let Some((at, man)) = m.as_mut() {
                    *at = std::time::Instant::now();
                    *self.manifest_failed.lock().unwrap() = None;
                    return Some(man.clone());
                }
                vec!["not modified, but no copy held".to_string()]
            }
            Refresh::Failed(why) => {
                for e in &why {
                    log::warn!("chain files: manifest not used ({e})");
                }
                why
            }
        };
        *self.manifest_failed.lock().unwrap() = Some(std::time::Instant::now());
        if m.is_none() {
            log::warn!("chain files: no mirror served a usable manifest; reading from the node (asking again in {} s)", MANIFEST_RETRY.as_secs());
        }
        // Keep a stale one if there is one: published segments never change.
        m.as_ref().map(|(_, man)| man.clone())
    }

    /// One segment's bytes, matching the manifest's size and SHA-256, from the first mirror that
    /// serves them, in the configured order: the CDN first, the others only when it fails.
    /// (Rotating the start by segment index sent half of every download to zkas.info.)
    async fn fetch_segment(&self, entry: &SegmentEntry) -> Result<Vec<u8>, String> {
        if let Some(cached) = self.read_cached(entry).await {
            return Ok(cached);
        }
        let mut last = String::from("no mirrors configured");
        for base in &self.bases {
            match self.get_from(base, &entry.file, entry.bytes).await {
                Ok(bytes) if bytes.len() as u64 == entry.bytes && sha256_hex(&bytes) == entry.sha256 => {
                    if is_http(base) {
                        // Counted here, where the bytes really crossed the network: a load served
                        // from the disk cache is not a download, and must not be warned about as
                        // one (the "fetched N times" warning is about the CDN).
                        let total = self.bytes_downloaded.fetch_add(bytes.len() as u64, Ordering::Relaxed) + bytes.len() as u64;
                        let times = {
                            let mut f = self.fetches.lock().unwrap();
                            let n = f.entry(entry.index).or_insert(0);
                            *n += 1;
                            *n
                        };
                        if times > 2 {
                            log::warn!(
                                "chain files: segment {} downloaded {times} times this session ({} MB in total) — the segment cache is evicting what a wallet still reads and the disk cache did not hold it",
                                entry.index,
                                total / 1_048_576
                            );
                        }
                        self.write_cached(entry, &bytes).await;
                    }
                    return Ok(bytes);
                }
                Ok(bytes) => {
                    self.bytes_downloaded.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                    log::warn!("chain files: {base} served segment {} that does not match the manifest; trying another mirror", entry.index);
                    last = "file does not match the manifest".into();
                }
                Err(e) => {
                    log::warn!("chain files: segment {} from {base} failed ({e}); trying another mirror", entry.index);
                    last = e;
                }
            }
        }
        Err(last)
    }

    /// The segment from the disk cache, if it is there and matches the manifest; a stale or
    /// corrupt file is removed.
    async fn read_cached(&self, entry: &SegmentEntry) -> Option<Vec<u8>> {
        let path = self.cache_dir.as_ref()?.join(&entry.file);
        let bytes = tokio::fs::read(&path).await.ok()?;
        if bytes.len() as u64 == entry.bytes && sha256_hex(&bytes) == entry.sha256 {
            return Some(bytes);
        }
        log::warn!("chain files: cached segment {} does not match the manifest; removed", entry.index);
        let _ = tokio::fs::remove_file(&path).await;
        None
    }

    /// Keep a downloaded segment on disk (written whole, then renamed into place). A failure
    /// only costs a later download.
    async fn write_cached(&self, entry: &SegmentEntry, bytes: &[u8]) {
        let Some(dir) = self.cache_dir.as_ref() else { return };
        let path = dir.join(&entry.file);
        let tmp = dir.join(format!("{}.{}.tmp", entry.file, std::process::id()));
        let written = async {
            tokio::fs::create_dir_all(dir).await?;
            tokio::fs::write(&tmp, bytes).await?;
            tokio::fs::rename(&tmp, &path).await
        }
        .await;
        if let Err(e) = written {
            let _ = tokio::fs::remove_file(&tmp).await;
            log::debug!("chain files: could not cache segment {} ({e})", entry.index);
        }
    }

    pub fn note_sink(&self, sink_blue: u64) {
        self.sink.fetch_max(sink_blue, Ordering::Relaxed);
    }

    /// The page `GetShieldedBlocks(low, limit)` would return, from loaded segments, when they
    /// cover it. Runs on into the next loaded segment so pages stay full across a boundary.
    /// Stop using files for `DISABLE_FOR` (a page disagreed with the node).
    pub fn disable(&self, why: &str) {
        {
            let mut d = self.disabled.lock().unwrap();
            if !d.is_some_and(|at| at.elapsed() < DISABLE_FOR) {
                log::error!("chain files DISABLED: {why}; every page comes from the node for the next {} min", DISABLE_FOR.as_secs() / 60);
            }
            *d = Some(std::time::Instant::now());
        }
        self.loaded.lock().unwrap().clear();
        self.tail_loaded.lock().unwrap().clear();
    }

    pub fn is_disabled(&self) -> bool {
        let mut d = self.disabled.lock().unwrap();
        match *d {
            Some(at) if at.elapsed() < DISABLE_FOR => true,
            Some(_) => {
                *d = None;
                log::info!("chain files: back on after {} min off; pages are checked against the node as always", DISABLE_FOR.as_secs() / 60);
                false
            }
            None => false,
        }
    }

    /// Serve nothing for `d`: the node could not confirm a file page just now (a network
    /// blip, not a bad file), so the reloaded wallet reads from the node for a while rather
    /// than immediately needing the same confirmation again.
    pub fn pause(&self, d: std::time::Duration) {
        *self.paused_until.lock().unwrap() = Some(std::time::Instant::now() + d);
        log::info!("chain files: paused for {} s; the node serves pages meanwhile", d.as_secs());
    }

    fn is_paused(&self) -> bool {
        self.paused_until.lock().unwrap().is_some_and(|t| std::time::Instant::now() < t)
    }

    pub fn page(&self, low: RpcHash, limit: u64) -> Option<GetShieldedBlocksResponse> {
        self.page_ext(low, limit).map(|p| p.0)
    }

    /// [`Self::page`], and whether the page came from a light file. A light page ends at a block
    /// whose hash the file keeps (every `KEEP_EVERY`-th and the segment's last), so the cursor
    /// after it is a real block; its other blocks carry the zero hash, and its records only what
    /// a light file holds (`rpc_block_of_light`). `None` when fewer than `limit` blocks reach a
    /// kept hash: the node serves that page.
    pub fn page_ext(&self, low: RpcHash, limit: u64) -> Option<(GetShieldedBlocksResponse, bool)> {
        if self.is_disabled() || self.is_paused() {
            return None;
        }
        let sink = self.sink.load(Ordering::Relaxed);
        if sink == 0 {
            return None;
        }
        let loaded = self.loaded.lock().unwrap();
        let tail = self.tail_loaded.lock().unwrap();
        let find = |h: &RpcHash| -> Option<(Arc<Loaded>, usize)> {
            for s in loaded.iter().chain(tail.iter()) {
                if &s.from == h {
                    return Some((s.clone(), 0));
                }
                if let Some(&i) = s.pos.get(h) {
                    return Some((s.clone(), i + 1));
                }
            }
            None
        };
        let (mut seg, mut at) = find(&low)?;
        let now_ms = self.now_ms();
        seg.used_ms.store(now_ms, Ordering::Relaxed);
        let mut blocks = Vec::with_capacity(limit.min(4096) as usize);
        // Index (in `blocks`) of the last block whose hash a light segment keeps.
        let mut last_kept: Option<usize> = None;
        while (blocks.len() as u64) < limit {
            if at < seg.len() {
                if seg.light.as_ref().is_some_and(|l| l.keeps_hash(at)) {
                    last_kept = Some(blocks.len());
                }
                blocks.push(seg.block(at)?);
                at += 1;
                continue;
            }
            // A page ends at its segment's end. A wallet that skips hashing adopts the segment's
            // signed frontier only when its cursor is EXACTLY the segment's last block; pages
            // running across the boundary almost never left it there, so nothing was adopted or
            // compacted during the whole catch-up and every leaf stayed in RAM (11-16 M leaves,
            // ~1 GB, measured on a genesis restore). One extra page per ~20 k-block segment.
            if !blocks.is_empty() {
                break;
            }
            // The next segment, else the tail piece that starts at this one's end.
            match loaded.iter().find(|s| s.index == seg.index + 1 && s.from == seg.to).or_else(|| tail.iter().find(|s| s.from == seg.to)) {
                Some(next) => {
                    seg = next.clone();
                    seg.used_ms.store(now_ms, Ordering::Relaxed);
                    at = 0;
                }
                None => break,
            }
        }
        let light = seg.light.is_some();
        if light {
            blocks.truncate(last_kept.map_or(0, |k| k + 1));
        }
        if blocks.is_empty() {
            return None;
        }
        self.pages_served.fetch_add(1, Ordering::Relaxed);
        if tail.iter().any(|t| Arc::ptr_eq(t, &seg)) {
            self.tail_pages.fetch_add(1, Ordering::Relaxed);
        }
        if light {
            self.light_pages.fetch_add(1, Ordering::Relaxed);
        }
        Some((GetShieldedBlocksResponse { blocks, reorged: false, sink_blue_score: sink }, light))
    }

    /// A cursor inside a light segment at a block whose hash the file does not keep (a wallet
    /// that stopped there reading the node): how many blocks the node should page so the page ends
    /// at the next kept hash, after which the light file serves again. `low_daa` is the cursor's
    /// DAA score (unique on the selected chain); the node's page confirms the junction, because a
    /// light page is only served from a kept hash it actually ended at.
    pub fn align_limit(&self, low: &RpcHash, low_daa: u64) -> Option<u64> {
        if self.is_disabled() || self.is_paused() {
            return None;
        }
        let loaded = self.loaded.lock().unwrap();
        let tail = self.tail_loaded.lock().unwrap();
        if loaded.iter().chain(tail.iter()).any(|s| &s.from == low || s.pos.contains_key(low)) {
            return None;
        }
        let s = loaded.iter().chain(tail.iter()).find(|s| s.light.is_some() && s.from_daa < low_daa && low_daa < s.to_daa)?;
        let l = s.light.as_ref()?;
        let i = l.index_of_daa(low_daa)?;
        let next = (i + 1..l.len()).find(|&k| l.keeps_hash(k))?;
        Some((next - i) as u64)
    }

    /// Will the next page after `low` come from the files? True when a loaded segment holds
    /// blocks after `low`: `low` is its start, or a block inside it other than its last (at the
    /// last block, only if the next segment is loaded too). A wallet holding no note uses this
    /// to skip hashing its tree until it reaches the segment's end (see [`Self::frontier_at`]).
    pub fn covers(&self, low: &RpcHash) -> bool {
        if self.is_disabled() || self.is_paused() || self.sink.load(Ordering::Relaxed) == 0 {
            return false;
        }
        let loaded = self.loaded.lock().unwrap();
        let tail = self.tail_loaded.lock().unwrap();
        loaded.iter().chain(tail.iter()).any(|s| &s.from == low || (&s.to != low && s.pos.contains_key(low)))
    }

    /// The tree frontier right after block `block`, when `block` ends a loaded segment: the
    /// manifest's signed `to` frontier, which the exporter reproduced from the segment's own
    /// leaves and the node confirmed. `WalletDb::adopt_tip_frontier` accepts it only at exactly
    /// the wallet's leaf count, so a wallet that skipped hashing a segment it holds no note in
    /// becomes exact again at its end.
    pub fn frontier_at(&self, block: &RpcHash) -> Option<kaspa_shielded_core::tree::FrontierState> {
        if self.is_disabled() {
            return None;
        }
        let loaded = self.loaded.lock().unwrap();
        if let Some(f) = loaded.iter().find(|s| &s.to == block).and_then(|s| s.to_frontier.clone()) {
            return Some(f);
        }
        drop(loaded);
        self.tail_loaded.lock().unwrap().iter().find(|s| &s.to == block).and_then(|s| s.to_frontier.clone())
    }

    /// The newest signed segment end at or below DAA `daa`, as `(block, boundary)`: from the
    /// manifest, every entry of which is under the publisher's signature, whether or not the
    /// segment is loaded. The arbiter when a wallet's tree and the node disagree.
    pub async fn signed_boundary_at_or_below(&self, daa: u64) -> Option<(RpcHash, Boundary)> {
        let m = self.manifest.lock().await.as_ref().map(|(_, m)| m.clone())?;
        let seg = m.segments.iter().filter(|s| s.to.daa <= daa).max_by_key(|s| s.to.daa)?;
        Some((seg.to.hash()?, seg.to.clone()))
    }

    /// Decoded segments held right now and their bytes (file bodies plus the per-block index).
    pub fn loaded_bytes(&self) -> (usize, usize) {
        let loaded = self.loaded.lock().unwrap();
        let tail = self.tail_loaded.lock().unwrap();
        let bytes = loaded
            .iter()
            .chain(tail.iter())
            .map(|l| l.body.capacity() + l.offsets.capacity() * 8 + l.pos.capacity() * 48 + l.light.as_ref().map_or(0, |s| s.heap_bytes()))
            .sum();
        (loaded.len() + tail.len(), bytes)
    }

    pub fn stats(&self) -> Stats {
        Stats {
            source: self.bases.join(","),
            disabled: self.is_disabled(),
            pages_served: self.pages_served.load(Ordering::Relaxed),
            segments_loaded: self.segments_loaded.load(Ordering::Relaxed),
            downloaded_mb: (self.bytes_downloaded.load(Ordering::Relaxed) as f64 / 1_048_576.0 * 10.0).round() / 10.0,
            refetched_segments: self.fetches.lock().unwrap().values().filter(|&&n| n > 1).count() as u64,
            tail_pieces_loaded: self.tail_pieces_loaded.load(Ordering::Relaxed),
            tail_pages: self.tail_pages.load(Ordering::Relaxed),
            manifest_kb: self.manifest_bytes.load(Ordering::Relaxed) / 1024,
            manifests_not_modified: self.manifests_not_modified.load(Ordering::Relaxed),
        }
    }

    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    /// Make sure the segments from the one covering `daa` onward are loading, in the background.
    ///
    /// `daa` is where THIS page ended. Several wallets read at once, each at its own height, so
    /// nothing here may assume one cursor for the process: an earlier version kept the highest
    /// `daa` seen and dropped every segment below it, so a wallet near the tip made a new
    /// 30-day-old wallet's segment be discarded the moment it finished downloading — on a phone,
    /// the same 10 MB file fetched 32 times in five minutes. Eviction is by last use instead.
    pub fn prefetch_from(self: &Arc<Self>, daa: u64) {
        if self.is_disabled() {
            return;
        }
        {
            let now = self.now_ms();
            let idle = if self.all_local() { LOCAL_SEGMENT_IDLE } else { SEGMENT_IDLE }.as_millis() as u64;
            self.loaded.lock().unwrap().retain(|s| now.saturating_sub(s.used_ms.load(Ordering::Relaxed)) < idle);
            self.tail_loaded.lock().unwrap().retain(|s| now.saturating_sub(s.used_ms.load(Ordering::Relaxed)) < idle);
        }
        let me = self.clone();
        tokio::spawn(async move {
            let Some(man) = me.manifest().await else { return };
            // The tail first: it is what a wallet near the newest segment end reads next, and
            // its pieces are small. A wallet deep in history asks for none (see prefetch_tail).
            me.prefetch_tail(daa).await;
            let mut wanted = segments_within_reach(&man.segments, daa);
            if me.probe_mode.load(Ordering::Relaxed) {
                wanted.retain(|s| s.from.daa < daa);
            }
            // (the bound above also caps how many downloads run at once)
            for entry in wanted {
                let skip = {
                    let loaded = me.loaded.lock().unwrap();
                    let mut loading = me.loading.lock().unwrap();
                    loaded.iter().any(|s| s.index == entry.index) || !loading.insert(entry.index)
                };
                if skip {
                    continue;
                }
                let me2 = me.clone();
                tokio::spawn(async move {
                    let t0 = std::time::Instant::now();
                    let r = me2.load(&entry).await;
                    me2.loading.lock().unwrap().remove(&entry.index);
                    // It names the form actually loaded (a light file is about half the segment in bytes),
                    // and the session line counts every way the files served a wallet: pages read from
                    // them and whole segments a probe skipped. Pages alone read "0 pages served" on a
                    // phone whose restore had just skipped 260 segments by their probes (7 Dec).
                    let held = me2.loaded.lock().unwrap().iter().find(|s| s.index == entry.index).map(|s| s.light.is_some());
                    match r {
                        Ok(n) => log::info!(
                            "chain files: segment {} ready ({}): {n} blocks, {} ms (this session: {} MB downloaded, {} pages read from files, {} segments skipped by probes)",
                            entry.index,
                            match held {
                                Some(true) => "light file",
                                Some(false) => "full segment",
                                None => "already let go",
                            },
                            t0.elapsed().as_millis(),
                            me2.bytes_downloaded.load(Ordering::Relaxed) / 1_048_576,
                            me2.pages_served.load(Ordering::Relaxed),
                            me2.probes_jumped.load(Ordering::Relaxed)
                        ),
                        Err(e) => log::warn!("chain files: segment {} not used ({e}); the node serves that range", entry.index),
                    }
                });
            }
        });
    }

    async fn load(&self, entry: &SegmentEntry) -> Result<usize, String> {
        if self.light_enabled() {
            match self.load_light(entry).await {
                Ok(Some(n)) => return Ok(n),
                Ok(None) => {}
                Err(e) => log::warn!("light files: segment {} not used ({e}); reading the full segment", entry.index),
            }
        }
        self.load_full(entry).await
    }

    /// Load the full form of `entry` (replacing a light form held for it).
    async fn load_full(&self, entry: &SegmentEntry) -> Result<usize, String> {
        let bytes = self.fetch_segment(entry).await?;
        let genesis = self.genesis;
        let index = entry.index;
        let (body, idx) = tokio::task::spawn_blocking(move || {
            let (body, n) = segment_body(&bytes, &genesis, index)?;
            let idx = index_body(&body, n)?;
            Ok::<_, String>((body, idx))
        })
        .await
        .map_err(|e| e.to_string())??;
        if idx.len() as u64 != entry.blocks || idx.last().map(|b| b.0.to_string()).as_deref() != Some(entry.to.block.as_str()) {
            return Err("segment content does not match the manifest".into());
        }
        let pos = idx.iter().enumerate().map(|(i, b)| (b.0, i)).collect();
        let offsets = idx.iter().map(|b| b.2).collect();
        let n = idx.len();
        let seg = Arc::new(Loaded {
            index,
            from: entry.from.hash().ok_or("bad start hash")?,
            to: entry.to.hash().ok_or("bad end hash")?,
            from_daa: entry.from.daa,
            to_daa: entry.to.daa,
            light: None,
            to_frontier: entry.to.frontier_state(),
            body,
            offsets,
            pos,
            used_ms: AtomicU64::new(self.now_ms()),
        });
        let mut loaded = self.loaded.lock().unwrap();
        loaded.retain(|s| s.index != index);
        insert_bounded(&mut loaded, seg, if self.all_local() { LOCAL_LOADED_SEGMENTS } else { self.remote_cap });
        self.segments_loaded.fetch_add(1, Ordering::Relaxed);
        Ok(n)
    }
}

impl ChainFiles {
    /// Load the light form of `entry` when the light manifest lists one cut from exactly that
    /// segment. `Ok(None)`: none published; the caller loads the full segment.
    async fn load_light(&self, entry: &SegmentEntry) -> Result<Option<usize>, String> {
        let Some(lm) = self.light_manifest().await else { return Ok(None) };
        let Some(le) = light_entry_for(&lm, entry).cloned() else { return Ok(None) };
        let bytes = self.fetch_light(&le).await?;
        let genesis = self.genesis.as_bytes();
        let index = entry.index;
        let seg = tokio::task::spawn_blocking(move || light::LightSegment::parse(&bytes, &genesis, index)).await.map_err(|e| e.to_string())??;
        if seg.len() as u64 != entry.blocks {
            return Err("light file content does not match the manifest".into());
        }
        let last = seg.block(seg.len().saturating_sub(1)).and_then(|b| b.hash).map(RpcHash::from_bytes);
        if last.map(|h| h.to_string()).as_deref() != Some(entry.to.block.as_str()) {
            return Err("light file does not end at the segment's last block".into());
        }
        let pos = (0..seg.len()).filter(|&i| seg.keeps_hash(i)).filter_map(|i| Some((RpcHash::from_bytes(seg.block(i)?.hash?), i))).collect();
        let n = seg.len();
        let loaded = Arc::new(Loaded {
            index,
            from: entry.from.hash().ok_or("bad start hash")?,
            to: entry.to.hash().ok_or("bad end hash")?,
            from_daa: entry.from.daa,
            to_daa: entry.to.daa,
            light: Some(seg),
            to_frontier: entry.to.frontier_state(),
            body: Vec::new(),
            offsets: Vec::new(),
            pos,
            used_ms: AtomicU64::new(self.now_ms()),
        });
        let mut held = self.loaded.lock().unwrap();
        if held.iter().any(|s| s.index == index && s.light.is_none()) {
            // Upgraded to the full form meanwhile (`upgrade_full`): keep that.
            return Ok(Some(n));
        }
        held.retain(|s| s.index != index);
        insert_bounded(&mut held, loaded, if self.all_local() { LOCAL_LOADED_SEGMENTS } else { self.remote_cap });
        self.segments_loaded.fetch_add(1, Ordering::Relaxed);
        Ok(Some(n))
    }
}

impl ChainFiles {
    /// A device engine (one wallet, a phone's or a desktop's, over HTTP): every block that may
    /// concern its wallet is read from the signed files, never asked of the node by window or
    /// span (see [`Self::full_window`]). Asking the node for exactly the ~100-block windows that
    /// hold this wallet's payments told the node operator which transactions were the wallet's.
    pub fn set_private(&self, on: bool) {
        self.private_reads.store(on, Ordering::Relaxed);
    }

    pub fn is_private(&self) -> bool {
        self.private_reads.load(Ordering::Relaxed)
    }

    /// The held LIGHT segment or piece with blocks after `low` (its start, or a kept hash other
    /// than its last): `(is_tail, index, from, to)`.
    fn light_holder(&self, low: &RpcHash) -> Option<(bool, u64, RpcHash, RpcHash)> {
        let after = |s: &Loaded| &s.from == low || (&s.to != low && s.pos.contains_key(low));
        if let Some(s) = self.loaded.lock().unwrap().iter().find(|s| s.light.is_some() && after(s)) {
            return Some((false, s.index, s.from, s.to));
        }
        self.tail_loaded.lock().unwrap().iter().find(|s| s.light.is_some() && after(s)).map(|s| (true, s.index, s.from, s.to))
    }

    /// Replace the light form holding `low` by the full segment or piece, from the mirrors (the
    /// disk cache first for a segment). Nothing to do when the form held there is already full.
    pub async fn upgrade_full(&self, low: &RpcHash) -> Result<(), String> {
        let _one = self.upgrade_lock.lock().await;
        let Some((tail, index, from, to)) = self.light_holder(low) else { return Ok(()) };
        if tail {
            let chain = self.tail_chain().await.ok_or("no tail manifest")?;
            let p = chain
                .iter()
                .find(|p| p.from.hash() == Some(from) && p.to.hash() == Some(to))
                .cloned()
                .ok_or("the tail piece is no longer listed")?;
            self.load_piece_as(&p, true).await?;
        } else {
            let man = self.manifest().await.ok_or("no manifest")?;
            let e = man.segments.iter().find(|s| s.index == index).cloned().ok_or("the segment is no longer listed")?;
            self.load_full(&e).await?;
        }
        let n = self.full_upgrades.fetch_add(1, Ordering::Relaxed) + 1;
        log::info!(
            "chain files: a {} that may concern a wallet read in full from the files ({n} this session, {} MB downloaded in all)",
            if tail { "tail piece" } else { "segment" },
            self.bytes_downloaded.load(Ordering::Relaxed) / 1_048_576
        );
        // A wallet paid or spending in segment after segment downloads each one twice (light, then
        // full): from the `LIGHT_OFF_AFTER_UPGRADES`-th on, segments are loaded in full straight away.
        if !tail && n >= LIGHT_OFF_AFTER_UPGRADES && self.light_enabled() {
            self.set_light(false);
            log::info!("chain files: {n} segments concerned this engine's wallet; the next ones are read in full directly (no light file first)");
        }
        Ok(())
    }

    /// The `len` blocks after `low`, whole, from the signed files: the light segment or piece
    /// holding `low` is replaced by its full form first (as the browser engine downloads the
    /// whole segment on any hit). This is what a light page's windows that may concern a wallet
    /// are resolved from on a device engine, so the node learns nothing wallet-specific.
    pub async fn full_window(&self, low: &RpcHash, len: usize) -> Result<Vec<RpcShieldedChainBlock>, String> {
        if self.is_disabled() {
            return Err("chain files are off".into());
        }
        self.upgrade_full(low).await?;
        self.full_blocks_after(low, len).ok_or_else(|| "the full segment does not hold this window".to_string())
    }

    fn full_blocks_after(&self, low: &RpcHash, len: usize) -> Option<Vec<RpcShieldedChainBlock>> {
        let loaded = self.loaded.lock().unwrap();
        let tail = self.tail_loaded.lock().unwrap();
        let (seg, at) = loaded.iter().chain(tail.iter()).filter(|s| s.light.is_none()).find_map(|s| {
            let at = if &s.from == low { 0 } else { s.pos.get(low)? + 1 };
            (at < s.len()).then(|| (s.clone(), at))
        })?;
        if at + len > seg.len() {
            return None;
        }
        seg.used_ms.store(self.now_ms(), Ordering::Relaxed);
        (at..at + len).map(|i| seg.block(i)).collect()
    }

    /// For the lookahead: hold every listed tail piece that ends above DAA `from_daa` in its
    /// FULL form (its records are previewed as they are), and say where they run:
    /// `(first piece start, last piece end, last piece end DAA)`. A page read from the first
    /// start then runs through them from the files alone. `None` without a usable tail there.
    pub async fn tail_full_from(&self, from_daa: u64) -> Option<(RpcHash, RpcHash, u64)> {
        if self.is_disabled() || self.is_paused() {
            return None;
        }
        let chain = self.tail_chain().await?;
        let wanted: Vec<TailPiece> = chain.iter().filter(|p| p.to.daa > from_daa).cloned().collect();
        let (first, last) = (wanted.first()?, wanted.last()?);
        // A window above the tail (it ends at least ten minutes below the tip) and none below its
        // start: the first piece must begin at or below the window, or the files do not cover it.
        if first.from.daa > from_daa {
            return None;
        }
        for p in &wanted {
            let (f, t) = (p.from.hash()?, p.to.hash()?);
            let full_held = self.tail_loaded.lock().unwrap().iter().any(|s| s.from == f && s.to == t && s.light.is_none());
            if !full_held {
                if let Err(e) = self.load_piece_as(p, true).await {
                    log::debug!("chain tail: piece {}/{} for the lookahead not used ({e})", p.segment, p.piece);
                    return None;
                }
            }
        }
        Some((first.from.hash()?, last.to.hash()?, last.to.daa))
    }

    /// The newest listed tail piece end, `(block, DAA)`.
    pub async fn tail_end(&self) -> Option<(RpcHash, u64)> {
        if self.is_disabled() {
            return None;
        }
        let chain = self.tail_chain().await?;
        let last = chain.last()?;
        Some((last.to.hash()?, last.to.daa))
    }
}

// ---------------------------------------------------------------------------------------------
// The tail: the chain the segments do not cover yet, in 15-minute pieces
// ---------------------------------------------------------------------------------------------
//
// A segment is published two hours after its 12-hour window ends, so the newest ~2-14 hours of
// chain were read from the node, page by page: ~60 KB/s on a phone link against ~4 MB/s from
// the CDN (measured 7 Dec). The tail exporter (`chain_export tail`, every 15 minutes) publishes
// that range as pieces of `TAIL_PIECE_DAA`, each exactly like a segment: the full block file,
// its light form, and the tree frontier at both ends placed by the node's frontier locator; a
// piece is written only after re-ingesting it from its start frontier reproduces its end
// frontier. `tail-v1.json` lists the pieces with their SHA-256s under the publisher signature.
//
// A client uses only the pieces that chain, frontier for frontier, from the newest SIGNED
// segment end of `manifest-v2.json`, and every page they serve is held to rules 2 and 3 like a
// segment page. Pieces are immutable (named by hash) and small (~100-250 KB), so a wallet a few
// hours behind downloads only those few hours. Nothing here is required: no tail manifest, a
// bad piece or a chain that does not connect all leave those pages to the node, as before.

/// Width of one tail piece in DAA units: 15 minutes at 1 block per second.
pub const TAIL_PIECE_DAA: u64 = 900;
const _: () = assert!(SEGMENT_DAA % TAIL_PIECE_DAA == 0, "pieces tile a segment");
/// A piece ends at least this far below the tip when it is exported: ten minutes, as the tail
/// detail chunks (`chain_details::export_tail_details`), past any reorg seen on this chain. A
/// deeper reorg is caught by rules 2 and 3 like a bad file and costs `DISABLE_FOR`, not a note.
pub const TAIL_MARGIN_DAA: u64 = 600;
pub const TAIL_MANIFEST_FILE: &str = "tail-v1.json";
const TAIL_MANIFEST_VERSION: u32 = 1;
/// How long a fetched tail manifest is used before it is fetched again (it changes every 15 min).
const TAIL_MANIFEST_TTL: std::time::Duration = std::time::Duration::from_secs(120);
/// How long "no mirror publishes a tail" (every mirror answered 404) is believed before asking
/// again. A phone asked both mirrors every ~65 s while no tail publisher was deployed: two HTTPS
/// round trips a minute on a slow link, for nothing. A tail that appears is used at most this late.
const TAIL_ABSENT_RETRY: std::time::Duration = std::time::Duration::from_secs(600);

/// How long a failed tail-manifest fetch holds: [`TAIL_ABSENT_RETRY`] when every mirror said the
/// file does not exist (HTTP 404), [`MANIFEST_RETRY`] for anything else (a timeout, a bad file).
fn tail_retry_after(errors: &[String]) -> std::time::Duration {
    if !errors.is_empty() && errors.iter().all(|e| e.starts_with("HTTP 404")) { TAIL_ABSENT_RETRY } else { MANIFEST_RETRY }
}
const MAX_TAIL_MANIFEST_BYTES: u64 = 2 * 1024 * 1024;
/// Largest piece file accepted (a 15-minute piece is ~100-300 KB).
const MAX_TAIL_PIECE_BYTES: u64 = 32 * 1024 * 1024;
/// Pieces the exporter keeps listed: four segments' worth, should the segment export stall.
const MAX_TAIL_PIECES: usize = 4 * (SEGMENT_DAA / TAIL_PIECE_DAA) as usize;
/// Pieces read ahead of a page's end (two hours).
const TAIL_READ_AHEAD: usize = 8;
/// Pieces held decoded at once (beside the segments, which they never evict): the whole tail.
const TAIL_HELD: usize = MAX_TAIL_PIECES;
/// How long a tail file no manifest lists any more stays on the exporter's disk, for clients
/// still holding the manifest that named it.
const TAIL_FILE_KEEP: std::time::Duration = std::time::Duration::from_secs(6 * 3600);

/// One published tail piece: the chain strictly after `from` up to and including `to`, where
/// `to` is the block the frontier locator places below the piece's grid end
/// (`segment * SEGMENT_DAA + (piece + 1) * TAIL_PIECE_DAA`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailPiece {
    pub segment: u64,
    pub piece: u32,
    /// The piece in the segment block encoding (header index = `segment`).
    pub file: String,
    pub sha256: String,
    pub bytes: u64,
    pub blocks: u64,
    /// Its light form (`kaspa_shielded_core::light`, header index = `segment`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub light_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub light_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub light_bytes: Option<u64>,
    pub from: Boundary,
    pub to: Boundary,
}

impl TailPiece {
    /// The DAA grid point this piece's end was placed below.
    pub fn grid_end(&self) -> u64 {
        self.segment * SEGMENT_DAA + (self.piece as u64 + 1) * TAIL_PIECE_DAA
    }
}

/// `tail-v1.json`, signed by the chain-files publisher like `manifest-v2.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TailManifest {
    pub zkas_chain_tail: u32,
    pub genesis: String,
    pub piece_daa: u64,
    pub pieces: Vec<TailPiece>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

impl TailManifest {
    pub fn new(genesis: &RpcHash) -> Self {
        Self { zkas_chain_tail: TAIL_MANIFEST_VERSION, genesis: genesis.to_string(), piece_daa: TAIL_PIECE_DAA, pieces: Vec::new(), signature: None }
    }

    /// What the publisher signs: this manifest without `signature`, as compact JSON.
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut m = self.clone();
        m.signature = None;
        serde_json::to_vec(&m).expect("a manifest serializes")
    }

    pub fn sign(&mut self, key: &secp256k1::Keypair) {
        self.signature = None;
        self.signature = Some(hex::encode(secp256k1::SECP256K1.sign_schnorr(&schnorr_digest(&self.signing_payload()), key).as_ref()));
    }

    /// Version, network and piece width; and, when `signed` (fetched over HTTP), the publisher
    /// signature by one of `keys`.
    pub fn check(&self, genesis: &RpcHash, signed: bool, keys: &[&str]) -> Result<(), String> {
        if self.zkas_chain_tail != TAIL_MANIFEST_VERSION {
            return Err(format!("unsupported tail manifest version {}", self.zkas_chain_tail));
        }
        if self.genesis.parse::<RpcHash>().ok().as_ref() != Some(genesis) {
            return Err("tail manifest is for another network".into());
        }
        if self.piece_daa != TAIL_PIECE_DAA {
            return Err(format!("tail piece width {} != {TAIL_PIECE_DAA}", self.piece_daa));
        }
        if signed {
            verify_payload(&self.signing_payload(), self.signature.as_deref(), keys)?;
        }
        Ok(())
    }
}

/// Two boundaries name the same block at the same DAA score with the same tree frontier.
fn same_boundary(a: &Boundary, b: &Boundary) -> bool {
    a.block == b.block && a.daa == b.daa && b.frontier_state().is_some_and(|f| a.same_frontier(&f))
}

/// The pieces of `tail` a client may use with the signed segment list `segments`: those after
/// the newest published segment that chain from its signed end, each starting exactly (block,
/// DAA and tree frontier) where the one before ends, in order. Stops at the first piece that
/// does not continue; empty when none starts at the newest segment end.
pub fn usable_tail(segments: &Manifest, tail: &TailManifest) -> Vec<TailPiece> {
    let Some(newest) = segments.segments.iter().max_by_key(|s| s.index) else { return Vec::new() };
    let mut pieces: Vec<&TailPiece> = tail.pieces.iter().filter(|p| p.segment > newest.index).collect();
    pieces.sort_by_key(|p| (p.segment, p.piece));
    let mut at = newest.to.clone();
    let mut out = Vec::new();
    for p in pieces {
        let sane = p.blocks > 0
            && p.to.daa > p.from.daa
            && p.to.size >= p.from.size
            && p.to.daa < p.grid_end()
            && p.grid_end() <= (p.segment + 1) * SEGMENT_DAA
            && p.bytes <= MAX_TAIL_PIECE_BYTES;
        if !sane || !same_boundary(&p.from, &at) || out.len() >= MAX_TAIL_PIECES {
            break;
        }
        at = p.to.clone();
        out.push(p.clone());
    }
    out
}

fn write_tail_manifest(path: &std::path::Path, m: &mut TailManifest, key: Option<&secp256k1::Keypair>) -> Result<(), String> {
    m.pieces.sort_by_key(|p| (p.segment, p.piece));
    match key {
        Some(k) => m.sign(k),
        None => m.signature = None,
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(m).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
}

fn write_atomic(dir: &std::path::Path, name: &str, bytes: &[u8]) -> Result<(), String> {
    let tmp = dir.join(format!("{name}.tmp"));
    std::fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, dir.join(name)).map_err(|e| e.to_string())
}

/// Publish the tail: every complete 15-minute piece after the newest segment in
/// `<out_dir>/manifest-v2.json` that ends `TAIL_MARGIN_DAA` below the tip, signed with
/// `ZKAS_CHAIN_FILES_KEY` when set. Reads the segment manifest, never writes it. Pieces already
/// listed are kept while the node still places their ends at the same blocks (a reorg drops the
/// piece and everything after it, which are then exported again); pieces of segments since
/// published are dropped. Returns how many pieces were written.
pub async fn export_tail(node: &str, out_dir: &std::path::Path) -> Result<usize, String> {
    use kaspa_rpc_core::api::rpc::RpcApi;
    let t0 = std::time::Instant::now();
    let client = kaspa_grpc_client::GrpcClient::connect_with_args(
        kaspa_rpc_core::notify::mode::NotificationMode::Direct,
        format!("grpc://{node}"),
        None,
        true,
        None,
        false,
        Some(500_000),
        Default::default(),
    )
    .await
    .map_err(|e| format!("connect {node}: {e}"))?;
    let genesis = RpcHash::from_bytes(kaspa_consensus_core::config::params::MAINNET_PARAMS.genesis.hash.as_bytes());
    let tip = client.get_block_dag_info().await.map_err(|e| e.to_string())?.virtual_daa_score;
    let manifest: Manifest = serde_json::from_slice(&std::fs::read(out_dir.join(MANIFEST_FILE)).map_err(|e| format!("{MANIFEST_FILE}: {e}"))?)
        .map_err(|e| format!("{MANIFEST_FILE}: {e}"))?;
    manifest.check(&genesis)?;
    let newest = manifest.segments.iter().max_by_key(|s| s.index).ok_or("no published segment to continue from")?.clone();
    let key = publisher_key_from_env()?;
    let path = out_dir.join(TAIL_MANIFEST_FILE);
    let mut tm = match std::fs::read(&path) {
        Ok(b) => serde_json::from_slice::<TailManifest>(&b).map_err(|e| format!("existing tail manifest: {e}"))?,
        Err(_) => TailManifest::new(&genesis),
    };
    tm.check(&genesis, false, &[])?;
    let place = |daa: u64| {
        let c = client.clone();
        async move {
            let req = kaspa_rpc_core::GetShieldedTreeStateRequest { block_hash: None, below_daa_score: Some(daa) };
            let ts = c.get_shielded_tree_state_call(None, req).await.map_err(|e| format!("place {daa}: {e}"))?;
            if ts.daa_score >= daa {
                return Err(format!("node has no frontier locator (placed {daa} at {})", ts.daa_score));
            }
            Ok::<_, String>(Boundary::from_tree_state(&ts))
        }
    };
    // Keep what still chains from the newest segment end, and still stands on the node: a piece
    // within two hours of the tip is re-placed (older ones are past any reorg, as segments are).
    let before = tm.pieces.len();
    let mut kept = usable_tail(&manifest, &tm);
    let mut dropped_reorg = 0usize;
    if let Some(i) = {
        let mut bad = None;
        for (i, p) in kept.iter().enumerate() {
            if p.to.daa + EXPORT_TIP_MARGIN_DAA < tip {
                continue;
            }
            let now = place(p.grid_end()).await?;
            if !same_boundary(&p.to, &now) {
                bad = Some(i);
                break;
            }
        }
        bad
    } {
        dropped_reorg = kept.len() - i;
        log::warn!("chain tail: the node no longer places piece {}/{} where it was published; it and {} after it are exported again", kept[i].segment, kept[i].piece, dropped_reorg - 1);
        kept.truncate(i);
    }
    tm.pieces = kept;
    let (mut from, mut grid_end) = match tm.pieces.last() {
        Some(p) => (p.to.clone(), p.grid_end() + TAIL_PIECE_DAA),
        None => (newest.to.clone(), (newest.index + 1) * SEGMENT_DAA + TAIL_PIECE_DAA),
    };
    let mut written = 0usize;
    while grid_end + TAIL_MARGIN_DAA <= tip && tm.pieces.len() < MAX_TAIL_PIECES {
        let segment = (grid_end - 1) / SEGMENT_DAA;
        let piece = (((grid_end - 1) % SEGMENT_DAA) / TAIL_PIECE_DAA) as u32;
        let to = place(grid_end).await?;
        let to_hash = to.hash().ok_or("bad end hash")?;
        if to.block == from.block {
            // No chain block in these 15 minutes: nothing to publish; the next piece starts here.
            grid_end += TAIL_PIECE_DAA;
            continue;
        }
        let mut cursor = from.hash().ok_or("bad start hash")?;
        let mut blocks: Vec<RpcShieldedChainBlock> = Vec::new();
        'pages: loop {
            let page = client.get_shielded_blocks(cursor, 2000).await.map_err(|e| format!("piece {segment}/{piece}: {e}"))?;
            if page.reorged {
                return Err(format!("piece {segment}/{piece}: the node reports a reorg below the cursor"));
            }
            if page.blocks.is_empty() {
                return Err(format!("piece {segment}/{piece}: reached the tip before the end block"));
            }
            for b in page.blocks {
                if b.daa_score > to.daa {
                    return Err(format!("piece {segment}/{piece}: passed daa {} without meeting the end block", to.daa));
                }
                cursor = b.hash;
                let end = b.hash == to_hash;
                blocks.push(b);
                if end {
                    break 'pages;
                }
            }
        }
        verify_segment(&from, &to, &blocks).map_err(|e| format!("piece {segment}/{piece} failed verification: {e}"))?;
        let bytes = encode_segment(&genesis, segment, &blocks);
        let sha = sha256_hex(&bytes);
        let file = format!("tail-{segment:06}-{piece:02}-{}.zks", &sha[..16]);
        write_atomic(out_dir, &file, &bytes)?;
        let light = light_file_of(&genesis, segment, &blocks).map_err(|e| format!("piece {segment}/{piece}: {e}"))?;
        let lsha = sha256_hex(&light);
        let lfile = format!("tlg-{segment:06}-{piece:02}-{}.zkl", &lsha[..16]);
        write_atomic(out_dir, &lfile, &light)?;
        tm.pieces.push(TailPiece {
            segment,
            piece,
            file,
            sha256: sha,
            bytes: bytes.len() as u64,
            blocks: blocks.len() as u64,
            light_file: Some(lfile),
            light_sha256: Some(lsha),
            light_bytes: Some(light.len() as u64),
            from: from.clone(),
            to: to.clone(),
        });
        written += 1;
        from = to;
        grid_end += TAIL_PIECE_DAA;
        // A manifest every few pieces: a long first run that stops loses little.
        if written % 16 == 0 {
            write_tail_manifest(&path, &mut tm, key.as_ref())?;
        }
    }
    if written > 0 || tm.pieces.len() != before || dropped_reorg > 0 || tm.signature.is_none() == key.is_some() {
        write_tail_manifest(&path, &mut tm, key.as_ref())?;
    }
    // Files no manifest lists any more leave after TAIL_FILE_KEEP.
    let listed: HashSet<String> = tm.pieces.iter().flat_map(|p| [Some(p.file.clone()), p.light_file.clone()]).flatten().collect();
    let mut removed = 0usize;
    if let Ok(rd) = std::fs::read_dir(out_dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if !(name.starts_with("tail-") || name.starts_with("tlg-")) || listed.contains(&name) {
                continue;
            }
            let old = e.metadata().and_then(|m| m.modified()).ok().and_then(|m| m.elapsed().ok()).is_some_and(|age| age > TAIL_FILE_KEEP);
            if old && std::fs::remove_file(e.path()).is_ok() {
                removed += 1;
            }
        }
    }
    let (bytes, lbytes): (u64, u64) = tm.pieces.iter().fold((0, 0), |(a, b), p| (a + p.bytes, b + p.light_bytes.unwrap_or(0)));
    log::info!(
        "chain tail: {written} piece(s) written, {} listed after segment {} (DAA {} to {}, {} KB full, {} KB light), {removed} old file(s) removed, {:.1} s",
        tm.pieces.len(),
        newest.index,
        tm.pieces.first().map_or(newest.to.daa, |p| p.from.daa),
        tm.pieces.last().map_or(newest.to.daa, |p| p.to.daa),
        bytes / 1024,
        lbytes / 1024,
        t0.elapsed().as_secs_f64()
    );
    Ok(written)
}

impl ChainFiles {
    /// The usable tail ([`usable_tail`]) against the current signed segment list, cached for
    /// `TAIL_MANIFEST_TTL`. `None` while no mirror publishes a tail.
    async fn tail_chain(&self) -> Option<Arc<Vec<TailPiece>>> {
        if self.is_disabled() {
            return None;
        }
        let mut held = self.tail.lock().await;
        if let Some((at, c)) = held.as_ref()
            && at.elapsed() < TAIL_MANIFEST_TTL
        {
            return Some(c.clone());
        }
        if self.tail_failed.lock().unwrap().is_some_and(|(at, wait)| at.elapsed() < wait) {
            return held.as_ref().map(|(_, c)| c.clone());
        }
        let man = self.manifest().await?;
        // Conditional: the tail manifest changes every 15 minutes and was asked for every two.
        let parse = |base: &str, b: &[u8]| {
            let m = serde_json::from_slice::<TailManifest>(b).map_err(|e| e.to_string())?;
            m.check(&self.genesis, is_http(base), &publisher_keys())?;
            Ok::<_, String>(m)
        };
        let got = match self.refresh_manifest(TAIL_MANIFEST_FILE, MAX_TAIL_MANIFEST_BYTES, parse).await {
            Refresh::Fresh(tm) => {
                let tm = Arc::new(tm);
                *self.tail_raw.lock().unwrap() = Some(tm.clone());
                Ok(tm)
            }
            Refresh::Same => self.tail_raw.lock().unwrap().clone().ok_or_else(|| vec!["not modified, but no copy held".to_string()]),
            Refresh::Failed(why) => Err(why),
        };
        let mut errors = Vec::new();
        match got {
            Err(why) => {
                for e in why {
                    log::debug!("chain tail: manifest not used ({e})");
                    errors.push(e);
                }
            }
            Ok(tm) => {
                {
                    let chain = usable_tail(&man, &tm);
                    let newest = man.segments.iter().map(|s| s.index).max().unwrap_or(0);
                    if chain.is_empty() && tm.pieces.iter().any(|p| p.segment > newest + 1) {
                        // The tail moved on past a segment published after our copy of the segment
                        // list was fetched: fetch that list again on its next use.
                        if let Some((at, _)) = self.manifest.lock().await.as_mut() {
                            *at = std::time::Instant::now().checked_sub(MANIFEST_TTL).unwrap_or(*at);
                        }
                        log::debug!("chain tail: the tail continues a segment this engine has not seen listed yet; the segment list is fetched again");
                    }
                    let chain = Arc::new(chain);
                    *held = Some((std::time::Instant::now(), chain.clone()));
                    *self.tail_failed.lock().unwrap() = None;
                    return Some(chain);
                }
            }
        }
        let wait = tail_retry_after(&errors);
        if wait > MANIFEST_RETRY && held.is_none() {
            log::debug!("chain tail: not published on any mirror; asking again in {} min", wait.as_secs() / 60);
        }
        *self.tail_failed.lock().unwrap() = Some((std::time::Instant::now(), wait));
        held.as_ref().map(|(_, c)| c.clone())
    }

    /// One tail file's bytes, matching `sha256` and `bytes`, from the mirrors in order. Never
    /// kept on disk: pieces are superseded by their segment within ~14 hours.
    async fn fetch_tail_file(&self, name: &str, sha256: &str, bytes: u64) -> Result<Vec<u8>, String> {
        let mut last = String::from("no mirrors configured");
        for base in &self.bases {
            match self.get_from(base, name, bytes.min(MAX_TAIL_PIECE_BYTES)).await {
                Ok(b) => {
                    if is_http(base) {
                        self.bytes_downloaded.fetch_add(b.len() as u64, Ordering::Relaxed);
                    }
                    if b.len() as u64 == bytes && sha256_hex(&b) == sha256 {
                        return Ok(b);
                    }
                    last = format!("{base} served a tail piece that does not match the tail manifest");
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Load one piece: its light form on an engine reading light files (when published), else
    /// the full file; each checked against the manifest like a segment (count, last block).
    async fn load_piece(&self, p: &TailPiece) -> Result<usize, String> {
        self.load_piece_as(p, false).await
    }

    /// [`Self::load_piece`]; `full` loads the full file even on an engine reading light files.
    async fn load_piece_as(&self, p: &TailPiece, full: bool) -> Result<usize, String> {
        let genesis = self.genesis;
        let segment = p.segment;
        let from = p.from.hash().ok_or("bad start hash")?;
        let to = p.to.hash().ok_or("bad end hash")?;
        let mut seg: Option<Loaded> = None;
        if self.light_enabled()
            && !full
            && let (Some(name), Some(sha), Some(n)) = (p.light_file.as_deref(), p.light_sha256.as_deref(), p.light_bytes)
        {
            let got = async {
                let bytes = self.fetch_tail_file(name, sha, n).await?;
                let g = genesis.as_bytes();
                let l = tokio::task::spawn_blocking(move || light::LightSegment::parse(&bytes, &g, segment)).await.map_err(|e| e.to_string())??;
                let last = l.block(l.len().saturating_sub(1)).and_then(|b| b.hash).map(RpcHash::from_bytes);
                if l.len() as u64 != p.blocks || last != Some(to) {
                    return Err("light piece does not match the tail manifest".to_string());
                }
                Ok::<_, String>(l)
            }
            .await;
            match got {
                Ok(l) => {
                    let pos = (0..l.len()).filter(|&i| l.keeps_hash(i)).filter_map(|i| Some((RpcHash::from_bytes(l.block(i)?.hash?), i))).collect();
                    seg = Some(Loaded {
                        index: segment,
                        from,
                        to,
                        from_daa: p.from.daa,
                        to_daa: p.to.daa,
                        light: Some(l),
                        to_frontier: p.to.frontier_state(),
                        body: Vec::new(),
                        offsets: Vec::new(),
                        pos,
                        used_ms: AtomicU64::new(self.now_ms()),
                    });
                }
                Err(e) => log::warn!("chain tail: light piece {}/{} not used ({e}); reading the full piece", p.segment, p.piece),
            }
        }
        let seg = match seg {
            Some(s) => s,
            None => {
                let bytes = self.fetch_tail_file(&p.file, &p.sha256, p.bytes).await?;
                let (body, idx) = tokio::task::spawn_blocking(move || {
                    let (body, n) = segment_body(&bytes, &genesis, segment)?;
                    let idx = index_body(&body, n)?;
                    Ok::<_, String>((body, idx))
                })
                .await
                .map_err(|e| e.to_string())??;
                if idx.len() as u64 != p.blocks || idx.last().map(|b| b.0) != Some(to) {
                    return Err("tail piece content does not match the tail manifest".into());
                }
                Loaded {
                    index: segment,
                    from,
                    to,
                    from_daa: p.from.daa,
                    to_daa: p.to.daa,
                    light: None,
                    to_frontier: p.to.frontier_state(),
                    pos: idx.iter().enumerate().map(|(i, b)| (b.0, i)).collect(),
                    offsets: idx.iter().map(|b| b.2).collect(),
                    body,
                    used_ms: AtomicU64::new(self.now_ms()),
                }
            }
        };
        let n = seg.len();
        let seg = Arc::new(seg);
        let mut held = self.tail_loaded.lock().unwrap();
        if seg.light.is_some() && held.iter().any(|s| s.from == seg.from && s.to == seg.to && s.light.is_none()) {
            // Upgraded to the full form meanwhile (`upgrade_full`): keep that.
            return Ok(n);
        }
        held.retain(|s| !(s.from == seg.from && s.to == seg.to));
        held.push_back(seg.clone());
        while held.len() > TAIL_HELD {
            let Some(lru) =
                held.iter().enumerate().filter(|(_, s)| !Arc::ptr_eq(s, &seg)).min_by_key(|(_, s)| s.used_ms.load(Ordering::Relaxed)).map(|(i, _)| i)
            else {
                break;
            };
            held.remove(lru);
        }
        self.tail_pieces_loaded.fetch_add(1, Ordering::Relaxed);
        Ok(n)
    }

    /// Load, in the background, the tail pieces a page ending at DAA `daa` will read next: those
    /// ending above it and starting within the segment read-ahead reach, at most
    /// `TAIL_READ_AHEAD`. A wallet deep in history fetches no tail; one at the tip neither (the
    /// tail ends ten minutes below it).
    async fn prefetch_tail(self: &Arc<Self>, daa: u64) {
        // At the tip no piece can serve this wallet more than part of one; the tail manifest it
        // asked for every two minutes was most of an idle engine's traffic.
        if !tail_could_serve(daa, self.tip()) {
            return;
        }
        let Some(chain) = self.tail_chain().await else { return };
        let reach = daa.saturating_add(READ_AHEAD_SEGMENTS as u64 * SEGMENT_DAA);
        let wanted: Vec<TailPiece> = chain.iter().filter(|p| p.to.daa > daa && p.from.daa <= reach).take(TAIL_READ_AHEAD).cloned().collect();
        for p in wanted {
            let (Some(from), Some(to)) = (p.from.hash(), p.to.hash()) else { continue };
            let skip = {
                let held = self.tail_loaded.lock().unwrap();
                let mut loading = self.tail_loading.lock().unwrap();
                held.iter().any(|s| s.from == from && s.to == to) || !loading.insert((p.segment, p.piece))
            };
            if skip {
                continue;
            }
            let me = self.clone();
            tokio::spawn(async move {
                let t0 = std::time::Instant::now();
                let r = me.load_piece(&p).await;
                me.tail_loading.lock().unwrap().remove(&(p.segment, p.piece));
                match r {
                    Ok(n) => log::debug!("chain tail: piece {}/{} ready: {n} blocks, {} ms", p.segment, p.piece, t0.elapsed().as_millis()),
                    Err(e) => log::warn!("chain tail: piece {}/{} not used ({e}); the node serves that range", p.segment, p.piece),
                }
            });
        }
    }
}

/// The segments worth reading ahead for a page that ended at `daa`: the one covering it and
/// the next, and only if they START within `READ_AHEAD_SEGMENTS` segment widths of `daa`. A
/// wallet far below the oldest published segment must not download it: nothing reads it for
/// hours, the idle rule drops it after two minutes and the next page fetched it again — a
/// phone 60 days behind spent ~18 MB every two minutes that way (1.0.52-rc21).
fn segments_within_reach(segments: &[SegmentEntry], daa: u64) -> Vec<SegmentEntry> {
    let reach = daa.saturating_add(READ_AHEAD_SEGMENTS as u64 * SEGMENT_DAA);
    segments.iter().filter(|s| s.to.daa > daa && s.from.daa <= reach).take(READ_AHEAD_SEGMENTS).cloned().collect()
}

/// Add `seg`, then drop least-recently-read segments (never `seg` itself) down to `cap`. A
/// segment a wallet has moved past stops being read and goes first; the ones wallets are
/// reading are touched on every page and stay.
fn insert_bounded(loaded: &mut VecDeque<Arc<Loaded>>, seg: Arc<Loaded>, cap: usize) {
    let index = seg.index;
    loaded.push_back(seg);
    while loaded.len() > cap {
        let Some(lru) = loaded
            .iter()
            .enumerate()
            .filter(|(_, s)| s.index != index)
            .min_by_key(|(_, s)| s.used_ms.load(Ordering::Relaxed))
            .map(|(i, _)| i)
        else {
            break;
        };
        loaded.remove(lru);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// R4: a tail no mirror publishes (every mirror answered 404) is asked for again after ten
    /// minutes, not every minute; any other failure keeps the one-minute retry.
    #[test]
    fn an_unpublished_tail_is_asked_for_every_ten_minutes() {
        let e = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(tail_retry_after(&e(&["HTTP 404 Not Found", "HTTP 404 Not Found"])), TAIL_ABSENT_RETRY);
        assert_eq!(TAIL_ABSENT_RETRY, std::time::Duration::from_secs(600));
        assert_eq!(tail_retry_after(&e(&["HTTP 404 Not Found", "operation timed out"])), MANIFEST_RETRY, "one mirror unreachable: it may have one");
        assert_eq!(tail_retry_after(&e(&["HTTP 503 Service Unavailable"])), MANIFEST_RETRY);
        assert_eq!(tail_retry_after(&[]), MANIFEST_RETRY);
    }

    #[tokio::test]
    async fn a_cached_segment_is_served_from_disk_and_a_stale_one_is_dropped() {
        let dir = std::env::temp_dir().join(format!("chainfiles-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cf = ChainFiles::with_cache_dir("https://example.invalid", RpcHash::from_bytes([9; 32]), 8, Some(&dir.display().to_string()));
        let body = b"segment bytes".to_vec();
        let entry = SegmentEntry {
            index: 3,
            file: "seg-3.bin".into(),
            sha256: sha256_hex(&body),
            bytes: body.len() as u64,
            blocks: 1,
            from: Boundary { block: String::new(), daa: 0, size: 0, leaf: String::new(), ommers: vec![] },
            to: Boundary { block: String::new(), daa: 1, size: 0, leaf: String::new(), ommers: vec![] },
        };
        assert!(cf.read_cached(&entry).await.is_none(), "nothing cached yet");
        cf.write_cached(&entry, &body).await;
        assert_eq!(cf.read_cached(&entry).await.as_deref(), Some(body.as_slice()));
        // The mirror would then not be asked at all: the fetch returns the cached bytes.
        assert_eq!(cf.fetch_segment(&entry).await.as_deref(), Ok(body.as_slice()));
        // A file that no longer matches the manifest is dropped, not served.
        std::fs::write(dir.join("seg-3.bin"), b"tampered").unwrap();
        assert!(cf.read_cached(&entry).await.is_none());
        assert!(!dir.join("seg-3.bin").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_daemon_holds_more_remote_segments_than_a_phone() {
        let g = RpcHash::from_bytes([9; 32]);
        assert_eq!(ChainFiles::new("https://example.invalid", g).remote_cap, LOADED_SEGMENTS);
        assert_eq!(ChainFiles::with_remote_cap("https://example.invalid", g, 24).remote_cap, 24);
        assert_eq!(ChainFiles::with_remote_cap("https://example.invalid", g, 1).remote_cap, LOADED_SEGMENTS, "never below a phone's");
    }

    #[test]
    fn a_boundary_built_from_a_frontier_reads_back_as_that_frontier() {
        let fs = kaspa_shielded_core::tree::FrontierState { size: 5, leaf: Some([9u8; 32]), ommers: vec![[1u8; 32], [2u8; 32]] };
        let block = RpcHash::from_bytes([4u8; 32]);
        let b = Boundary::from_frontier(&block, 77, &fs);
        assert_eq!(b.block, block.to_string());
        assert_eq!(b.daa, 77);
        assert_eq!(b.frontier_state(), Some(fs));
        let empty = Boundary::from_frontier(&block, 0, &kaspa_shielded_core::tree::FrontierState { size: 0, leaf: None, ommers: vec![] });
        assert_eq!(empty.frontier_state().map(|f| f.size), Some(0));
    }

    /// A mirror sending more than asked for is cut off, whether it announces the size or not.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_oversized_download_is_refused() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { return };
                tokio::spawn(async move {
                    let mut req = [0u8; 1024];
                    let n = sock.read(&mut req).await.unwrap_or(0);
                    let path = String::from_utf8_lossy(&req[..n]).split_whitespace().nth(1).unwrap_or("").to_string();
                    let body = vec![b'x'; 3 * 1024 * 1024];
                    let head = if path.ends_with("/sized") {
                        format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len())
                    } else {
                        "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n".to_string()
                    };
                    let _ = sock.write_all(head.as_bytes()).await;
                    if path.ends_with("/sized") {
                        let _ = sock.write_all(&body).await;
                    } else {
                        for c in body.chunks(64 * 1024) {
                            if sock.write_all(format!("{:x}\r\n", c.len()).as_bytes()).await.is_err() { return; }
                            if sock.write_all(c).await.is_err() { return; }
                            if sock.write_all(b"\r\n").await.is_err() { return; }
                        }
                        let _ = sock.write_all(b"0\r\n\r\n").await;
                    }
                });
            }
        });
        let files = ChainFiles::new(&format!("http://127.0.0.1:{port}"), RpcHash::from_bytes([1u8; 32]));
        let base = format!("http://127.0.0.1:{port}");
        for name in ["sized", "unsized"] {
            let got = files.get_from(&base, name, 1024 * 1024).await;
            assert!(got.as_ref().is_err_and(|e| e.contains("larger than")), "{name}: {:?}", got.map(|b| b.len()));
            let whole = files.get_from(&base, name, 4 * 1024 * 1024).await;
            assert_eq!(whole.map(|b| b.len()).ok(), Some(3 * 1024 * 1024), "{name} within the cap is read whole");
        }
    }

    fn block(i: u8, cb: usize, acts: usize) -> RpcShieldedChainBlock {
        RpcShieldedChainBlock {
            hash: RpcHash::from_bytes([i; 32]),
            blue_score: 1000 + i as u64,
            daa_score: 2000 + i as u64,
            coinbase_txid: RpcHash::from_bytes([i.wrapping_add(1); 32]),
            coinbase_outputs: (0..cb)
                .map(|j| RpcShieldedCoinbaseOutput {
                    script_public_key: vec![j as u8; 43],
                    value: 7 + j as u64,
                    commitment: (j % 2 == 0).then_some([j as u8; 32]),
                })
                .collect(),
            accepted_actions: (0..acts).map(|j| vec![j as u8; 148 * (j + 1)]).collect(),
            accepted_txids: (0..acts).map(|j| RpcHash::from_bytes([j as u8; 32])).collect(),
            timestamp: 1_700_000_000_000 + i as u64,
        }
    }

    #[test]
    fn public_files_only_for_public_nodes() {
        for n in ["seed.zkas.info:16110", "SEED.ZKAS.INFO:16110", "185.147.157.125:16110", "160.187.211.153:16110", "zkas.info"] {
            assert_eq!(default_for_node(n).as_deref(), Some(PUBLIC_CHAIN_FILES), "{n}");
        }
        for n in ["127.0.0.1:16810", "192.168.1.5:16110", "evilzkas.info:16110", "zkas.info.evil.com:16110", "[::1]:16110", "my-node:16110", ""] {
            assert_eq!(default_for_node(n), None, "{n}");
        }
    }

    #[test]
    fn a_segment_round_trips_exactly() {
        let g = RpcHash::from_bytes([9; 32]);
        let blocks: Vec<_> = (0..20u8).map(|i| block(i, (i % 3) as usize, (i % 4) as usize)).collect();
        let file = encode_segment(&g, 42, &blocks);
        let back = decode_segment(&file, &g, 42).unwrap();
        assert_eq!(back.len(), blocks.len());
        for (a, b) in blocks.iter().zip(&back) {
            assert_eq!(a.hash, b.hash);
            assert_eq!((a.blue_score, a.daa_score, a.timestamp), (b.blue_score, b.daa_score, b.timestamp));
            assert_eq!(a.coinbase_txid, b.coinbase_txid);
            assert_eq!(a.accepted_actions, b.accepted_actions);
            assert_eq!(a.accepted_txids, b.accepted_txids);
            assert_eq!(a.coinbase_outputs.len(), b.coinbase_outputs.len());
            for (x, y) in a.coinbase_outputs.iter().zip(&b.coinbase_outputs) {
                assert_eq!((&x.script_public_key, x.value, x.commitment), (&y.script_public_key, y.value, y.commitment));
            }
        }
    }

    #[test]
    fn a_segment_for_another_network_or_index_or_corrupted_is_refused() {
        let g = RpcHash::from_bytes([9; 32]);
        let file = encode_segment(&g, 42, &[block(1, 2, 2)]);
        assert!(decode_segment(&file, &RpcHash::from_bytes([8; 32]), 42).is_err());
        assert!(decode_segment(&file, &g, 41).is_err());
        let mut cut = file.clone();
        cut.truncate(cut.len() / 2);
        assert!(decode_segment(&cut, &g, 42).is_err());
        assert!(decode_segment(b"not a segment", &g, 42).is_err());
    }

    #[test]
    fn pages_follow_get_shielded_blocks_semantics_across_segments() {
        let g = RpcHash::from_bytes([9; 32]);
        let cf = ChainFiles::new("/nonexistent", g);
        let mk = |index: u64, from: u8, range: std::ops::Range<u8>| {
            let blocks: Vec<_> = range.map(|i| block(i, 1, 1)).collect();
            let to = blocks.last().unwrap().hash;
            let (body, n) = segment_body(&encode_segment(&g, index, &blocks), &g, index).unwrap();
            let idx = index_body(&body, n).unwrap();
            let pos = idx.iter().enumerate().map(|(i, b)| (b.0, i)).collect();
            let offsets = idx.iter().map(|b| b.2).collect();
            Arc::new(Loaded { index, from: RpcHash::from_bytes([from; 32]), to, from_daa: 0, to_daa: u64::MAX, light: None, to_frontier: None, body, offsets, pos, used_ms: AtomicU64::new(0) })
        };
        cf.loaded.lock().unwrap().push_back(mk(1, 0, 1..11)); // blocks 1..=10, after block 0
        cf.loaded.lock().unwrap().push_back(mk(2, 10, 11..21)); // blocks 11..=20, after block 10
        assert!(cf.page(RpcHash::from_bytes([0; 32]), 5).is_none(), "no sink known yet: the node serves it");
        cf.note_sink(5_000);
        let p = cf.page(RpcHash::from_bytes([0; 32]), 5).unwrap();
        assert_eq!(p.blocks.iter().map(|b| b.hash.as_bytes()[0]).collect::<Vec<_>>(), vec![1, 2, 3, 4, 5], "from a segment start");
        let p = cf.page(RpcHash::from_bytes([4; 32]), 3).unwrap();
        assert_eq!(p.blocks.iter().map(|b| b.hash.as_bytes()[0]).collect::<Vec<_>>(), vec![5, 6, 7], "exclusive cursor inside a segment");
        // A page ends at its segment's last block (a cursor exactly there is where a wallet that
        // skipped hashing adopts the signed frontier), and the next page continues from the
        // following segment's first block: nothing skipped, nothing repeated.
        let p = cf.page(RpcHash::from_bytes([8; 32]), 6).unwrap();
        assert_eq!(p.blocks.iter().map(|b| b.hash.as_bytes()[0]).collect::<Vec<_>>(), vec![9, 10], "stops at the segment's end");
        let p = cf.page(RpcHash::from_bytes([10; 32]), 6).unwrap();
        assert_eq!(p.blocks.iter().map(|b| b.hash.as_bytes()[0]).collect::<Vec<_>>(), vec![11, 12, 13, 14, 15, 16], "continues in the next segment");
        assert_eq!(p.sink_blue_score, 5_000);
        assert!(!p.reorged);
        assert!(cf.page(RpcHash::from_bytes([20; 32]), 5).is_none(), "the last block of the last segment: the node serves what follows");
        assert!(cf.page(RpcHash::from_bytes([99; 32]), 5).is_none(), "an unknown cursor");
        // A pause (the node could not confirm a page) serves nothing until it ends; it is
        // not a disable, so pages come back afterwards.
        cf.pause(std::time::Duration::from_secs(3600));
        assert!(cf.page(RpcHash::from_bytes([0; 32]), 5).is_none(), "paused");
        assert!(!cf.is_disabled());
        *cf.paused_until.lock().unwrap() = Some(std::time::Instant::now() - std::time::Duration::from_secs(1));
        assert!(cf.page(RpcHash::from_bytes([0; 32]), 5).is_some(), "the pause ended");
        // A disable lasts DISABLE_FOR, not the life of the process (the app's engine lives as
        // long as the app: one failed check made every later restore read from the node).
        cf.disable("test");
        assert!(cf.is_disabled());
        assert!(cf.page(RpcHash::from_bytes([0; 32]), 5).is_none(), "disabled");
        *cf.disabled.lock().unwrap() = Some(std::time::Instant::now() - DISABLE_FOR - std::time::Duration::from_secs(1));
        assert!(!cf.is_disabled(), "back on after DISABLE_FOR");
        assert!(cf.disabled.lock().unwrap().is_none());
    }

    /// A light segment serves pages that end at a kept hash, carries every commitment and
    /// ephemeral key exactly, and lets a cursor stranded between kept hashes realign on the node.
    #[test]
    fn a_light_segment_pages_only_between_kept_hashes() {
        let g = RpcHash::from_bytes([9; 32]);
        let cf = ChainFiles::new("/nonexistent", g);
        // 250 blocks with hashes 1..=250 (wrapping in a u8 is avoided: the hash is the index).
        let blocks: Vec<RpcShieldedChainBlock> = (0..250u32)
            .map(|i| {
                let mut b = block((i % 7) as u8, (i % 3) as usize, (i % 4) as usize);
                let mut h = [0u8; 32];
                h[..4].copy_from_slice(&(i + 1).to_le_bytes());
                h[31] = 0xee;
                b.hash = RpcHash::from_bytes(h);
                b.blue_score = 10_000 + 2 * i as u64;
                b.daa_score = 20_000 + 3 * i as u64;
                b
            })
            .collect();
        let file = light_file_of(&g, 4, &blocks).unwrap();
        let seg = light::LightSegment::parse(&file, &g.as_bytes(), 4).unwrap();
        let pos = (0..seg.len()).filter(|&i| seg.keeps_hash(i)).map(|i| (blocks[i].hash, i)).collect();
        let from = RpcHash::from_bytes([0xab; 32]);
        cf.loaded.lock().unwrap().push_back(Arc::new(Loaded {
            index: 4,
            from,
            to: blocks[249].hash,
            from_daa: 19_999,
            to_daa: blocks[249].daa_score,
            light: Some(seg),
            to_frontier: None,
            body: Vec::new(),
            offsets: Vec::new(),
            pos,
            used_ms: AtomicU64::new(0),
        }));
        cf.note_sink(1 << 40);
        // From the segment start, a 150-block request stops at the kept block 99.
        let (p, light) = cf.page_ext(from, 150).unwrap();
        assert!(light);
        assert_eq!(p.blocks.len(), 100);
        assert_eq!(p.blocks[99].hash, blocks[99].hash, "ends at a kept hash");
        assert!(p.blocks[..99].iter().all(|b| b.hash.as_bytes() == [0u8; 32]), "interior blocks carry no hash");
        for (a, b) in p.blocks.iter().zip(&blocks) {
            assert_eq!(light_digest(a), light_digest(b), "the light form of the node's block");
            assert_eq!(a.accepted_actions.len(), b.accepted_actions.len());
            for (x, y) in a.accepted_actions.iter().zip(&b.accepted_actions) {
                for (rx, ry) in x.chunks(148).zip(y.chunks(148)) {
                    assert_eq!(&rx[32..96], &ry[32..96], "commitment and ephemeral key exact");
                    assert!(light::is_padded_nullifier(rx[..32].try_into().unwrap()));
                }
            }
        }
        // Fewer blocks than reach a kept hash: the node serves it.
        assert!(cf.page_ext(from, 50).is_none());
        // From kept block 199 to the end: the segment's last block, kept.
        let (p, _) = cf.page_ext(blocks[199].hash, 1000).unwrap();
        assert_eq!(p.blocks.len(), 50);
        assert_eq!(p.blocks[49].hash, blocks[249].hash);
        // A cursor at block 130 (not kept): the node pages 69 blocks, to kept block 199.
        assert_eq!(cf.align_limit(&blocks[130].hash, blocks[130].daa_score), Some(69));
        assert_eq!(cf.align_limit(&blocks[99].hash, blocks[99].daa_score), None, "a kept cursor needs no alignment");
        assert_eq!(cf.align_limit(&RpcHash::from_bytes([1; 32]), 1), None, "outside every segment");
        // A light block read back is the node's block in everything a light file carries.
        let lb = light_block(&blocks[7]).unwrap();
        assert_eq!(light_digest(&rpc_block_of_light(&lb)), light_digest(&blocks[7]));
    }

    /// The light manifest verifies only under the publisher's key and this network.
    #[test]
    fn a_light_manifest_must_be_signed_for_this_network() {
        let g = RpcHash::from_bytes([9; 32]);
        let mut m = light::LightManifest { zkas_light_files: light::LIGHT_MANIFEST_VERSION, genesis: g.to_string(), segments: Vec::new(), signature: None };
        assert!(verify_light_manifest(&m, &g, false).is_ok());
        assert!(verify_light_manifest(&m, &g, true).is_err(), "unsigned over HTTP");
        let kp = secp256k1::Keypair::from_seckey_slice(secp256k1::SECP256K1, &[7u8; 32]).unwrap();
        m.signature = Some(hex::encode(secp256k1::SECP256K1.sign_schnorr(&schnorr_digest(&m.signing_payload()), &kp).as_ref()));
        assert!(verify_light_manifest(&m, &g, true).is_err(), "signed, but not by the publisher");
        assert!(verify_light_manifest(&m, &RpcHash::from_bytes([8; 32]), false).is_err(), "another network");
    }

    /// Two wallets catching up at different heights share the decoded segments. Each must keep
    /// the segment it is reading while the other loads its own: the shared-cursor version threw
    /// away a lower wallet's segment as soon as it downloaded, and the phone re-fetched it forever.
    #[test]
    fn two_wallets_at_different_heights_do_not_evict_each_other() {
        let g = RpcHash::from_bytes([9; 32]);
        let mk = |index: u64, used: u64| {
            let blocks = vec![block(index as u8, 1, 1)];
            let to = blocks[0].hash;
            let (body, n) = segment_body(&encode_segment(&g, index, &blocks), &g, index).unwrap();
            let idx = index_body(&body, n).unwrap();
            Arc::new(Loaded {
                index,
                from: RpcHash::from_bytes([index as u8; 32]),
                to,
                from_daa: 0,
                to_daa: index * 100,
                light: None,
                to_frontier: None,
                pos: idx.iter().enumerate().map(|(i, b)| (b.0, i)).collect(),
                offsets: idx.iter().map(|b| b.2).collect(),
                body,
                used_ms: AtomicU64::new(used),
            })
        };
        let held = |l: &VecDeque<Arc<Loaded>>| {
            let mut v: Vec<u64> = l.iter().map(|s| s.index).collect();
            v.sort();
            v
        };
        let mut l = VecDeque::new();
        // The tip-side wallet reads segments 50 and 51; the new 30-day wallet then loads 10 and
        // 11, BELOW it. All four are kept.
        insert_bounded(&mut l, mk(50, 1), LOADED_SEGMENTS);
        insert_bounded(&mut l, mk(51, 2), LOADED_SEGMENTS);
        insert_bounded(&mut l, mk(10, 3), LOADED_SEGMENTS);
        insert_bounded(&mut l, mk(11, 4), LOADED_SEGMENTS);
        assert_eq!(held(&l), vec![10, 11, 50, 51]);
        // Both keep reading their current segment (10 and 51); 50 and 11 are not read again.
        for s in l.iter() {
            match s.index {
                10 => s.used_ms.store(10, Ordering::Relaxed),
                51 => s.used_ms.store(11, Ordering::Relaxed),
                _ => {}
            }
        }
        // The low wallet's read-ahead loads 12: the least recently read (50, which the tip-side
        // wallet moved past) goes — not either wallet's current segment.
        insert_bounded(&mut l, mk(12, 12), LOADED_SEGMENTS);
        assert_eq!(held(&l), vec![10, 11, 12, 51]);
        // A segment that was just inserted is never the one evicted, even if older ones were
        // read more recently.
        let mut l2 = VecDeque::new();
        for i in 0..LOADED_SEGMENTS as u64 {
            insert_bounded(&mut l2, mk(i, 100), LOADED_SEGMENTS);
        }
        insert_bounded(&mut l2, mk(99, 0), LOADED_SEGMENTS);
        assert!(held(&l2).contains(&99));
        assert_eq!(l2.len(), LOADED_SEGMENTS);
    }

    /// A boundary with a real (parseable) frontier, for the tail tests.
    fn tail_bnd(x: u8, daa: u64, size: u64) -> Boundary {
        Boundary::from_frontier(&RpcHash::from_bytes([x; 32]), daa, &kaspa_shielded_core::tree::FrontierState { size, leaf: Some([x; 32]), ommers: vec![[x ^ 0x55; 32]] })
    }

    fn tail_piece(segment: u64, piece: u32, from: &Boundary, to: &Boundary) -> TailPiece {
        TailPiece {
            segment,
            piece,
            file: format!("tail-{segment}-{piece}.zks"),
            sha256: "ab".repeat(32),
            bytes: 10,
            blocks: 3,
            light_file: None,
            light_sha256: None,
            light_bytes: None,
            from: from.clone(),
            to: to.clone(),
        }
    }

    /// Only pieces that chain, frontier for frontier, from the newest signed segment end are used,
    /// in order; a piece of a published segment, a gap, a changed frontier or a piece outside its
    /// grid ends the usable tail.
    #[test]
    fn the_tail_is_used_only_where_it_chains_from_the_newest_segment_end() {
        let s8 = 8 * SEGMENT_DAA;
        let end7 = tail_bnd(1, s8 - 5, 100);
        let mut m = manifest_for_test();
        m.segments[0].to = end7.clone();
        let (b2, b3, b4) = (tail_bnd(2, s8 + 800, 110), tail_bnd(3, s8 + 1700, 120), tail_bnd(4, s8 + 2600, 125));
        let mut tm = TailManifest::new(&RpcHash::from_bytes([9; 32]));
        // Listed out of order, with a piece of the published segment 7 the client must skip.
        tm.pieces = vec![tail_piece(8, 1, &b2, &b3), tail_piece(7, 47, &tail_bnd(9, s8 - 900, 90), &end7), tail_piece(8, 0, &end7, &b2), tail_piece(8, 2, &b3, &b4)];
        let got = usable_tail(&m, &tm);
        assert_eq!(got.iter().map(|p| (p.segment, p.piece)).collect::<Vec<_>>(), vec![(8, 0), (8, 1), (8, 2)]);
        // The same block with another frontier does not continue the chain.
        let mut forged = b3.clone();
        forged.size += 1;
        tm.pieces[3] = tail_piece(8, 2, &forged, &b4);
        assert_eq!(usable_tail(&m, &tm).len(), 2, "a piece whose start frontier differs ends the tail");
        // A gap (piece 1 missing) leaves only piece 0.
        tm.pieces.retain(|p| p.piece != 1);
        assert_eq!(usable_tail(&m, &tm).len(), 1);
        // A piece whose end lies past its own grid point is refused.
        let mut tm2 = TailManifest::new(&RpcHash::from_bytes([9; 32]));
        tm2.pieces = vec![tail_piece(8, 0, &end7, &tail_bnd(2, s8 + 901, 110))];
        assert!(usable_tail(&m, &tm2).is_empty());
        // Nothing starts at the newest segment end: nothing is used.
        let mut tm3 = TailManifest::new(&RpcHash::from_bytes([9; 32]));
        tm3.pieces = vec![tail_piece(8, 1, &b2, &b3)];
        assert!(usable_tail(&m, &tm3).is_empty());
    }

    /// The tail manifest is signed like the segment manifest: over HTTP only the publisher key
    /// verifies it, and the signature binds every piece.
    #[test]
    fn the_tail_manifest_signature_binds_its_pieces() {
        let g = RpcHash::from_bytes([9; 32]);
        let kp = secp256k1::Keypair::new(secp256k1::SECP256K1, &mut secp256k1::rand::thread_rng());
        let pk = kp.x_only_public_key().0.to_string();
        let mut tm = TailManifest::new(&g);
        tm.pieces = vec![tail_piece(8, 0, &tail_bnd(1, 10, 1), &tail_bnd(2, 20, 2))];
        assert!(tm.check(&g, true, &[pk.as_str()]).is_err(), "unsigned is refused over HTTP");
        assert!(tm.check(&g, false, &[]).is_ok(), "a local directory needs no signature");
        tm.sign(&kp);
        let back: TailManifest = serde_json::from_slice(&serde_json::to_vec_pretty(&tm).unwrap()).unwrap();
        back.check(&g, true, &[pk.as_str()]).expect("signed by the publisher");
        assert!(back.check(&g, true, PUBLISHER_KEYS).is_err(), "a test key is not the publisher's");
        let mut t = back.clone();
        t.pieces[0].sha256 = "cd".repeat(32);
        assert!(t.check(&g, true, &[pk.as_str()]).is_err(), "a swapped file hash");
        let mut t = back.clone();
        t.pieces[0].to.size += 1;
        assert!(t.check(&g, true, &[pk.as_str()]).is_err(), "a changed frontier");
        assert!(back.check(&RpcHash::from_bytes([8; 32]), false, &[]).is_err(), "another network");
        let mut t = back;
        t.piece_daa = 600;
        assert!(t.check(&g, false, &[]).is_err(), "another piece width");
    }

    /// End to end from a mirror directory: the tail manifest is read against the segment list,
    /// pieces are fetched and checked, and pages run from the newest segment end through the
    /// pieces exactly as `GetShieldedBlocks` would, adopting each piece's signed frontier at its
    /// end; a light engine reads the light pieces. A piece whose bytes differ is not used.
    #[tokio::test(flavor = "multi_thread")]
    async fn pages_run_from_the_newest_segment_through_the_tail_pieces() {
        let g = RpcHash::from_bytes([9; 32]);
        let dir = std::env::temp_dir().join(format!("cf-tail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let s8 = 8 * SEGMENT_DAA;
        // Blocks with distinct hashes 1..=600 (the hash is the index), DAA s8 + i.
        let blocks: Vec<RpcShieldedChainBlock> = (0..600u32)
            .map(|i| {
                let mut b = block((i % 7) as u8, (i % 3) as usize, (i % 4) as usize);
                let mut h = [0u8; 32];
                h[..4].copy_from_slice(&(i + 1).to_le_bytes());
                h[31] = 0xcd;
                b.hash = RpcHash::from_bytes(h);
                b.blue_score = 10_000 + i as u64;
                b.daa_score = s8 + i as u64;
                b
            })
            .collect();
        let end7 = tail_bnd(0xab, s8 - 1, 100);
        let mut m = manifest_for_test();
        m.segments[0].to = end7.clone();
        std::fs::write(dir.join(MANIFEST_FILE), serde_json::to_vec(&m).unwrap()).unwrap();
        let bnd_at = |i: usize, size: u64| Boundary::from_frontier(&blocks[i].hash, blocks[i].daa_score, &kaspa_shielded_core::tree::FrontierState { size, leaf: Some([i as u8; 32]), ommers: vec![] });
        let mut tm = TailManifest::new(&g);
        let mut from = end7.clone();
        for (piece, range) in [(0u32, 0..250usize), (1, 250..600)] {
            let part = &blocks[range.clone()];
            let to = bnd_at(range.end - 1, 100 + range.end as u64);
            let bytes = encode_segment(&g, 8, part);
            let light = light_file_of(&g, 8, part).unwrap();
            let (file, lfile) = (format!("tail-8-{piece}.zks"), format!("tlg-8-{piece}.zkl"));
            std::fs::write(dir.join(&file), &bytes).unwrap();
            std::fs::write(dir.join(&lfile), &light).unwrap();
            tm.pieces.push(TailPiece {
                segment: 8,
                piece,
                file,
                sha256: sha256_hex(&bytes),
                bytes: bytes.len() as u64,
                blocks: part.len() as u64,
                light_file: Some(lfile),
                light_sha256: Some(sha256_hex(&light)),
                light_bytes: Some(light.len() as u64),
                from: from.clone(),
                to: to.clone(),
            });
            from = to;
        }
        std::fs::write(dir.join(TAIL_MANIFEST_FILE), serde_json::to_vec(&tm).unwrap()).unwrap();

        // A daemon (full pieces).
        let cf = ChainFiles::new(&dir.display().to_string(), g);
        cf.note_sink(1 << 40);
        let chain = cf.tail_chain().await.expect("a tail");
        assert_eq!(chain.len(), 2);
        let low = end7.hash().unwrap();
        assert!(cf.page(low, 100).is_none(), "nothing loaded yet: the node serves it");
        cf.prefetch_tail(end7.daa).await;
        for _ in 0..200 {
            if cf.tail_loaded.lock().unwrap().len() == 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(cf.tail_loaded.lock().unwrap().len(), 2, "both pieces read ahead");
        assert!(cf.covers(&low));
        let p = cf.page(low, 1000).unwrap();
        assert_eq!(p.blocks.len(), 250, "the first piece, ending at its end");
        assert!(p.blocks.iter().zip(&blocks).all(|(a, b)| blocks_digest(std::slice::from_ref(a)) == blocks_digest(std::slice::from_ref(b))), "exactly the node's blocks");
        assert_eq!(cf.frontier_at(&blocks[249].hash).map(|f| f.size), Some(350), "the signed frontier at the piece's end");
        let p = cf.page(blocks[249].hash, 1000).unwrap();
        assert_eq!(p.blocks.first().map(|b| b.hash), Some(blocks[250].hash), "the next piece continues after it");
        assert_eq!(p.blocks.len(), 350);
        let p = cf.page(blocks[399].hash, 10).unwrap();
        assert_eq!(p.blocks.iter().map(|b| b.hash).collect::<Vec<_>>(), blocks[400..410].iter().map(|b| b.hash).collect::<Vec<_>>(), "a cursor inside a piece");
        assert!(cf.page(blocks[599].hash, 10).is_none(), "past the tail: the node");
        assert_eq!(cf.stats().tail_pages, 3);
        assert_eq!(cf.stats().tail_pieces_loaded, 2);
        cf.disable("test");
        assert!(cf.tail_loaded.lock().unwrap().is_empty(), "a disable drops the pieces too");

        // A device engine reads the light pieces: pages end at kept hashes, the last block kept.
        let cf = ChainFiles::new(&dir.display().to_string(), g);
        cf.set_light(true);
        cf.note_sink(1 << 40);
        let chain = cf.tail_chain().await.unwrap();
        cf.load_piece(&chain[0]).await.unwrap();
        let (p, light) = cf.page_ext(low, 1000).unwrap();
        assert!(light);
        assert_eq!(p.blocks.len(), 250);
        assert_eq!(p.blocks[249].hash, blocks[249].hash);
        assert_eq!(cf.align_limit(&blocks[130].hash, blocks[130].daa_score), Some(69), "a stranded cursor realigns on the node");

        // A piece whose bytes differ from the manifest is refused.
        std::fs::write(dir.join("tail-8-1.zks"), b"poisoned").unwrap();
        std::fs::write(dir.join("tlg-8-1.zkl"), b"poisoned").unwrap();
        let cf = ChainFiles::new(&dir.display().to_string(), g);
        let chain = cf.tail_chain().await.unwrap();
        assert!(cf.load_piece(&chain[1]).await.is_err());
        assert!(cf.load_piece(&chain[0]).await.is_ok());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A mirror directory with segment 7's end and two tail pieces (blocks 0..250, 250..600) in
    /// full and light form: `(dir, genesis, blocks, segment 7's end)`.
    fn tail_fixture(tag: &str) -> (std::path::PathBuf, RpcHash, Vec<RpcShieldedChainBlock>, Boundary) {
        let g = RpcHash::from_bytes([9; 32]);
        let dir = std::env::temp_dir().join(format!("cf-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let s8 = 8 * SEGMENT_DAA;
        let blocks: Vec<RpcShieldedChainBlock> = (0..600u32)
            .map(|i| {
                let mut b = block((i % 7) as u8, (i % 3) as usize, (i % 4) as usize);
                let mut h = [0u8; 32];
                h[..4].copy_from_slice(&(i + 1).to_le_bytes());
                h[31] = 0xcd;
                b.hash = RpcHash::from_bytes(h);
                b.blue_score = 10_000 + i as u64;
                b.daa_score = s8 + i as u64;
                b
            })
            .collect();
        let end7 = tail_bnd(0xab, s8 - 1, 100);
        let mut m = manifest_for_test();
        m.segments[0].to = end7.clone();
        std::fs::write(dir.join(MANIFEST_FILE), serde_json::to_vec(&m).unwrap()).unwrap();
        let bnd_at = |i: usize, size: u64| Boundary::from_frontier(&blocks[i].hash, blocks[i].daa_score, &kaspa_shielded_core::tree::FrontierState { size, leaf: Some([i as u8; 32]), ommers: vec![] });
        let mut tm = TailManifest::new(&g);
        let mut from = end7.clone();
        for (piece, range) in [(0u32, 0..250usize), (1, 250..600)] {
            let part = &blocks[range.clone()];
            let to = bnd_at(range.end - 1, 100 + range.end as u64);
            let bytes = encode_segment(&g, 8, part);
            let light = light_file_of(&g, 8, part).unwrap();
            let (file, lfile) = (format!("tail-8-{piece}.zks"), format!("tlg-8-{piece}.zkl"));
            std::fs::write(dir.join(&file), &bytes).unwrap();
            std::fs::write(dir.join(&lfile), &light).unwrap();
            tm.pieces.push(TailPiece {
                segment: 8,
                piece,
                file,
                sha256: sha256_hex(&bytes),
                bytes: bytes.len() as u64,
                blocks: part.len() as u64,
                light_file: Some(lfile),
                light_sha256: Some(sha256_hex(&light)),
                light_bytes: Some(light.len() as u64),
                from: from.clone(),
                to: to.clone(),
            });
            from = to;
        }
        std::fs::write(dir.join(TAIL_MANIFEST_FILE), serde_json::to_vec(&tm).unwrap()).unwrap();
        (dir, g, blocks, end7)
    }

    /// rc34 audit P0: a device engine resolves a light window that may concern its wallet from
    /// the full piece on the mirror, never from the node. The window comes back exactly as the
    /// node would page it, the light piece is replaced by its full form (later pages are full),
    /// and a light load racing it never puts the light form back.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_light_window_is_read_whole_from_the_full_file_not_the_node() {
        let (dir, g, blocks, end7) = tail_fixture("p0");
        let cf = ChainFiles::new(&dir.display().to_string(), g);
        cf.set_light(true);
        cf.set_private(true);
        assert!(cf.is_private());
        cf.note_sink(1 << 40);
        let chain = cf.tail_chain().await.unwrap();
        cf.load_piece(&chain[0]).await.unwrap();
        cf.load_piece(&chain[1]).await.unwrap();
        let low = end7.hash().unwrap();
        let (_, light) = cf.page_ext(low, 1000).unwrap();
        assert!(light, "the light piece serves first");
        // A window after a kept hash inside the first piece (blocks 100..200).
        let got = cf.full_window(&blocks[99].hash, 100).await.expect("from the full piece");
        assert_eq!(got.len(), 100);
        assert!(got.iter().zip(&blocks[100..200]).all(|(a, b)| blocks_digest(std::slice::from_ref(a)) == blocks_digest(std::slice::from_ref(b))), "exactly the node's blocks");
        assert_eq!(cf.full_upgrades.load(Ordering::Relaxed), 1);
        let (p, light) = cf.page_ext(low, 1000).unwrap();
        assert!(!light, "the piece is held in full from now on");
        assert_eq!(p.blocks.len(), 250);
        // The second piece is still light; its window from its start upgrades it too.
        let got = cf.full_window(&blocks[249].hash, 100).await.unwrap();
        assert_eq!(got[0].hash, blocks[250].hash);
        assert_eq!(cf.full_upgrades.load(Ordering::Relaxed), 2);
        // A window asked again costs nothing more.
        cf.full_window(&blocks[99].hash, 100).await.unwrap();
        assert_eq!(cf.full_upgrades.load(Ordering::Relaxed), 2);
        // A light load arriving late keeps the full form.
        cf.load_piece(&chain[0]).await.unwrap();
        assert!(!cf.page_ext(low, 1000).unwrap().1, "never downgraded");
        // A window the files do not hold is an error (the caller retries, then rests the files).
        assert!(cf.full_window(&RpcHash::from_bytes([0x77; 32]), 10).await.is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The lookahead's tail: every piece ending above the window is held in FULL (its records are
    /// previewed as they are), and pages run through them from the first piece's start.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_lookahead_holds_the_tail_in_full() {
        let (dir, g, blocks, end7) = tail_fixture("look");
        let cf = ChainFiles::new(&dir.display().to_string(), g);
        cf.set_light(true);
        cf.note_sink(1 << 40);
        let (start, end, end_daa) = cf.tail_full_from(blocks[300].daa_score).await.expect("the tail covers it");
        assert_eq!(start, blocks[249].hash, "the piece holding the window starts after the first");
        assert_eq!(end, blocks[599].hash);
        assert_eq!(end_daa, blocks[599].daa_score);
        let (p, light) = cf.page_ext(start, 1000).unwrap();
        assert!(!light);
        assert_eq!(p.blocks.len(), 350);
        assert_eq!(cf.tail_end().await, Some((blocks[599].hash, blocks[599].daa_score)));
        assert!(cf.tail_full_from(end7.daa - 1).await.is_none(), "a window below the tail's start is not covered");
        std::fs::remove_dir_all(&dir).ok();
    }

    pub(crate) fn manifest_for_test() -> Manifest {
        let b = Boundary { block: RpcHash::from_bytes([1; 32]).to_string(), daa: 10, size: 3, leaf: RpcHash::from_bytes([2; 32]).to_string(), ommers: vec![] };
        Manifest {
            zkas_chain_files: MANIFEST_VERSION,
            genesis: RpcHash::from_bytes([9; 32]).to_string(),
            segment_daa: SEGMENT_DAA,
            segments: vec![SegmentEntry { index: 7, file: "seg-7.zks".into(), sha256: "ab".repeat(32), bytes: 5, blocks: 1, from: b.clone(), to: b }],
            signature: None,
        }
    }

    /// The hourly export does not rewrite a manifest that has nothing new: the light manifest (and,
    /// by the same rule, the segment list and the slice roots) keeps its bytes, signature and mtime,
    /// so a mirror's validators stay put and an engine revalidating it gets "not modified". (A fresh
    /// Schnorr signature differs every time it is made, so a rewrite would change the bytes even
    /// with nothing new.)
    #[test]
    fn an_export_with_nothing_new_leaves_the_light_manifest_untouched() {
        let kp = secp256k1::Keypair::from_seckey_slice(secp256k1::SECP256K1, &[0x3c; 32]).unwrap();
        let m = manifest_for_test();
        let g: RpcHash = m.genesis.parse().unwrap();
        let s = &m.segments[0];
        let mut lm = light::LightManifest {
            zkas_light_files: light::LIGHT_MANIFEST_VERSION,
            genesis: g.to_string(),
            segments: vec![light::LightEntry {
                index: s.index,
                file: "lgt-7.zkl".into(),
                sha256: "cd".repeat(32),
                bytes: 1,
                blocks: s.blocks,
                keep_every: light::KEEP_EVERY,
                segment_sha256: s.sha256.clone(),
                from_block: s.from.block.clone(),
                to_block: s.to.block.clone(),
                probe_file: Some("prb-7.zkp".into()),
                probe_sha256: Some("ef".repeat(32)),
                probe_bytes: Some(1),
            }],
            signature: None,
        };
        lm.signature = Some(hex::encode(secp256k1::SECP256K1.sign_schnorr(&schnorr_digest(&lm.signing_payload()), &kp).as_ref()));
        let dir = std::env::temp_dir().join(format!("cf-norewrite-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(light::LIGHT_MANIFEST_FILE);
        let bytes = serde_json::to_vec_pretty(&lm).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert_eq!(export_light(&dir, &m, &g, Some(&kp)), Ok(0));
        assert_eq!(std::fs::read(&path).unwrap(), bytes, "same bytes, same signature");
        assert_eq!(std::fs::metadata(&path).unwrap().modified().unwrap(), mtime, "not rewritten");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The signature covers every field a client acts on, survives the JSON round trip the
    /// file goes through, and only the publisher's key verifies it.
    #[test]
    fn manifest_signature_binds_the_segment_list() {
        let kp = secp256k1::Keypair::new(secp256k1::SECP256K1, &mut secp256k1::rand::thread_rng());
        let pk = kp.x_only_public_key().0.to_string();
        let mut m = manifest_for_test();
        assert!(m.verify_signature(&[pk.as_str()]).is_err(), "unsigned is refused");
        m.sign(&kp);
        let back: Manifest = serde_json::from_slice(&serde_json::to_vec_pretty(&m).unwrap()).unwrap();
        back.verify_signature(&[pk.as_str()]).expect("signed by the publisher");
        let other = secp256k1::Keypair::new(secp256k1::SECP256K1, &mut secp256k1::rand::thread_rng());
        assert!(back.verify_signature(&[other.x_only_public_key().0.to_string().as_str()]).is_err(), "another key");
        let mut t = back.clone();
        t.segments[0].sha256 = "cd".repeat(32);
        assert!(t.verify_signature(&[pk.as_str()]).is_err(), "a swapped file hash");
        let mut t = back.clone();
        t.segments.push(t.segments[0].clone());
        assert!(t.verify_signature(&[pk.as_str()]).is_err(), "an added segment");
        let mut t = back;
        t.signature = Some("00".repeat(64));
        assert!(t.verify_signature(&[pk.as_str()]).is_err(), "a junk signature");
    }

    #[test]
    fn the_built_in_publisher_key_parses() {
        for k in PUBLISHER_KEYS {
            k.parse::<secp256k1::XOnlyPublicKey>().expect("PUBLISHER_KEYS entries are x-only keys");
        }
    }

    /// A mirror that serves a wrong file is skipped and the next mirror's copy is used; a
    /// segment no mirror serves correctly is refused.
    #[tokio::test]
    async fn a_bad_mirror_falls_back_to_a_good_one() {
        let g = RpcHash::from_bytes([9; 32]);
        let good = encode_segment(&g, 7, &[block(1, 1, 1)]);
        let dir = std::env::temp_dir().join(format!("cf-mirrors-{}", std::process::id()));
        let (a, b) = (dir.join("a"), dir.join("b"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(a.join("seg-7.zks"), b"poisoned").unwrap();
        std::fs::write(b.join("seg-7.zks"), &good).unwrap();
        let mut entry = manifest_for_test().segments.remove(0);
        entry.bytes = good.len() as u64;
        entry.sha256 = sha256_hex(&good);
        // Segment 7 of two mirrors starts at mirror 7 % 2 = 1, the second listed: the bad one.
        let cf = ChainFiles::new(&format!("{},{}", b.display(), a.display()), g);
        assert_eq!(cf.fetch_segment(&entry).await.unwrap(), good, "bad mirror a first, good b after");
        std::fs::write(b.join("seg-7.zks"), b"poisoned too").unwrap();
        assert!(cf.fetch_segment(&entry).await.is_err(), "no mirror has the right bytes");
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(cf.stats().source, format!("{},{}", b.display(), a.display()));
    }

    /// A wallet completing a history row reads exactly its transaction from the published
    /// details: found by txid and DAA within the hour's chunk, refused when the chunk does not
    /// match the manifest, and "not covered" outside the published segments.
    #[tokio::test]
    async fn a_transaction_is_read_from_the_published_details() {
        use crate::chain_details::{ChunkEntry, DETAILS_MANIFEST_FILE, DetailTx, DetailsManifest, chunk_index, chunk_range, encode_chunk};
        use kaspa_shielded_core::bundle::{ActionWire, sizes};
        let g = RpcHash::from_bytes([9; 32]);
        let dir = std::env::temp_dir().join(format!("cf-details-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let seg = 3u64;
        let daa = seg * SEGMENT_DAA + 2 * crate::chain_details::CHUNK_DAA + 17;
        let c = chunk_index(seg, daa);
        let act = |s: u8| ActionWire {
            nullifier: [s; 32],
            rk: [s; 32],
            cmx: [s; 32],
            cv_net: [s; 32],
            ephemeral_key: [s; 32],
            enc_ciphertext: [s; sizes::ENC_CIPHERTEXT],
            out_ciphertext: [s; sizes::OUT_CIPHERTEXT],
            spend_auth_sig: [0; sizes::SIG],
        };
        let txs = vec![
            DetailTx { txid: [0xaa; 32], daa, value_balance: 1_000, actions: vec![act(1), act(2)] },
            DetailTx { txid: [0xbb; 32], daa: daa + 5, value_balance: 0, actions: vec![act(3)] },
        ];
        let bytes = encode_chunk(&g.as_bytes(), seg, c, &txs);
        let name = "det-test.zkd".to_string();
        std::fs::write(dir.join(&name), &bytes).unwrap();
        let mut m = DetailsManifest::new(&g.to_string());
        m.segments = vec![seg];
        m.chunks = (0..12u32)
            .map(|k| {
                let (from_daa, to_daa) = chunk_range(seg, k);
                if k == c {
                    ChunkEntry { segment: seg, chunk: k, from_daa, to_daa, file: Some(name.clone()), sha256: sha256_hex(&bytes), bytes: bytes.len() as u64, txs: 2 }
                } else {
                    ChunkEntry { segment: seg, chunk: k, from_daa, to_daa, file: None, sha256: String::new(), bytes: 0, txs: 0 }
                }
            })
            .collect();
        std::fs::write(dir.join(DETAILS_MANIFEST_FILE), serde_json::to_vec(&m).unwrap()).unwrap();

        let cf = ChainFiles::new(&dir.display().to_string(), g);
        assert!(cf.details_cover(daa).await);
        match cf.detail_tx(&[0xaa; 32], daa).await {
            DetailLookup::Found(b) => {
                assert_eq!((b.actions.len(), b.value_balance), (2, 1_000));
                assert_eq!(b.actions[1].nullifier, [2; 32]);
            }
            _ => panic!("the transaction is in its chunk"),
        }
        assert!(matches!(cf.detail_tx(&[0xcc; 32], daa).await, DetailLookup::Failed), "covered, but no such transaction");
        assert!(matches!(cf.detail_tx(&[0xaa; 32], daa + 1).await, DetailLookup::Failed), "the DAA must match too");
        assert!(matches!(cf.detail_tx(&[0xaa; 32], (seg + 1) * SEGMENT_DAA + 10).await, DetailLookup::NotCovered), "segment not published");

        // A finished hour of the segment still being filled (a tail chunk): read like any other,
        // but a transaction it lacks is "not yet" (the segment, once published, may hold it).
        let tail = seg + 1;
        let tdaa = tail * SEGMENT_DAA + 30;
        let tc = chunk_index(tail, tdaa);
        let ttxs = vec![DetailTx { txid: [0xdd; 32], daa: tdaa, value_balance: 7, actions: vec![act(4)] }];
        let tbytes = encode_chunk(&g.as_bytes(), tail, tc, &ttxs);
        std::fs::write(dir.join("det-tail.zkd"), &tbytes).unwrap();
        let (tf, tt) = chunk_range(tail, tc);
        let mut m2 = m.clone();
        m2.chunks.push(ChunkEntry { segment: tail, chunk: tc, from_daa: tf, to_daa: tt, file: Some("det-tail.zkd".into()), sha256: sha256_hex(&tbytes), bytes: tbytes.len() as u64, txs: 1 });
        std::fs::write(dir.join(DETAILS_MANIFEST_FILE), serde_json::to_vec(&m2).unwrap()).unwrap();
        let cf3 = ChainFiles::new(&dir.display().to_string(), g);
        assert!(!cf3.details_cover(tdaa).await, "a tail chunk never counts as covered");
        assert!(matches!(cf3.detail_tx(&[0xdd; 32], tdaa).await, DetailLookup::Found(_)), "read from the tail chunk");
        assert!(matches!(cf3.detail_tx(&[0xee; 32], tdaa).await, DetailLookup::NotCovered), "absent from a tail chunk: not yet, not failed");
        std::fs::write(dir.join(DETAILS_MANIFEST_FILE), serde_json::to_vec(&m).unwrap()).unwrap();

        // A chunk that does not match the manifest is refused (fresh client: nothing cached).
        std::fs::write(dir.join(&name), b"tampered").unwrap();
        let cf2 = ChainFiles::new(&dir.display().to_string(), g);
        assert!(matches!(cf2.detail_tx(&[0xaa; 32], daa).await, DetailLookup::Failed));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A wallet start from the signed manifest is the newest segment end STRICTLY below the
    /// birthday (the birthday block itself is scanned), none below the first segment's end, and
    /// none once the files are disabled.
    #[tokio::test]
    async fn a_birthday_starts_at_the_newest_signed_segment_end_below_it() {
        let dir = std::env::temp_dir().join(format!("cf-start-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bnd = |daa: u64, x: u8| Boundary { block: RpcHash::from_bytes([x; 32]).to_string(), daa, size: daa * 2, leaf: RpcHash::from_bytes([x; 32]).to_string(), ommers: vec![] };
        let mut m = manifest_for_test();
        let e = m.segments.remove(0);
        for (i, (f, t)) in [(0u64, 100u64), (100, 200), (200, 300)].into_iter().enumerate() {
            m.segments.push(SegmentEntry { index: i as u64, from: bnd(f, i as u8 + 1), to: bnd(t, i as u8 + 2), ..e.clone() });
        }
        std::fs::write(dir.join(MANIFEST_FILE), serde_json::to_vec(&m).unwrap()).unwrap();
        let cf = ChainFiles::new(&dir.display().to_string(), RpcHash::from_bytes([9; 32]));
        assert_eq!(cf.signed_start_below(250).await.map(|b| b.daa), Some(200));
        assert_eq!(cf.signed_start_below(200).await.map(|b| b.daa), Some(100), "a boundary AT the birthday would skip its block");
        assert_eq!(cf.signed_start_below(10_000).await.map(|b| b.daa), Some(300));
        assert!(cf.signed_start_below(100).await.is_none(), "nothing below the first segment end");
        cf.disable("test");
        assert!(cf.signed_start_below(250).await.is_none(), "disabled files place nothing");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A refused manifest is not re-requested on every page: one attempt, then quiet until
    /// `MANIFEST_RETRY` has passed.
    #[tokio::test]
    async fn a_refused_manifest_is_not_refetched_on_every_page() {
        let dir = std::env::temp_dir().join(format!("cf-nomanifest-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(MANIFEST_FILE), b"not json").unwrap();
        let cf = ChainFiles::new(&dir.display().to_string(), RpcHash::from_bytes([9; 32]));
        assert!(cf.manifest().await.is_none());
        let first = *cf.manifest_failed.lock().unwrap();
        assert!(first.is_some());
        // Now a good manifest appears; inside the back-off window it is not even looked at.
        let mut m = manifest_for_test();
        m.segments.clear();
        std::fs::write(dir.join(MANIFEST_FILE), serde_json::to_vec(&m).unwrap()).unwrap();
        assert!(cf.manifest().await.is_none(), "still backing off");
        assert_eq!(*cf.manifest_failed.lock().unwrap(), first, "no new attempt was made");
        // Once the window has passed it is fetched and used.
        *cf.manifest_failed.lock().unwrap() = Some(std::time::Instant::now() - MANIFEST_RETRY - std::time::Duration::from_secs(1));
        assert!(cf.manifest().await.is_some());
        assert!(cf.manifest_failed.lock().unwrap().is_none());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Version 1 is what the looping 1.0.52-rc20 cache reads; the published manifest must not be
    /// one, and a client of this version must not accept one either.
    #[test]
    fn version_one_manifests_are_not_used() {
        let g = RpcHash::from_bytes([9; 32]);
        let mut m = manifest_for_test();
        assert!(m.check(&g).is_ok());
        m.zkas_chain_files = 1;
        assert!(m.check(&g).is_err());
        assert_eq!(MANIFEST_VERSION, 2);
    }

    /// A wallet far below the published range reads nothing ahead; one inside it, or about to
    /// enter it, reads the covering segment and the next.
    #[test]
    fn read_ahead_only_within_reach() {
        let seg = |index: u64| {
            let mut e = manifest_for_test().segments.remove(0);
            e.index = index;
            e.from.daa = index * SEGMENT_DAA - 100;
            e.to.daa = (index + 1) * SEGMENT_DAA - 100;
            e
        };
        let published: Vec<_> = (90..95).map(seg).collect();
        let idx = |v: Vec<SegmentEntry>| v.iter().map(|s| s.index).collect::<Vec<_>>();
        assert!(segments_within_reach(&published, 72 * SEGMENT_DAA).is_empty(), "18 segments below: nothing");
        assert_eq!(idx(segments_within_reach(&published, 89 * SEGMENT_DAA)), vec![90, 91], "one segment below: ready when it arrives");
        assert_eq!(idx(segments_within_reach(&published, 91 * SEGMENT_DAA)), vec![91, 92], "inside: covering + next");
        assert!(segments_within_reach(&published, 96 * SEGMENT_DAA).is_empty(), "past the newest: the node");
    }

    #[test]
    fn a_gateway_page_round_trips_and_names_its_network() {
        let g = RpcHash::from_bytes([9; 32]);
        let page = GetShieldedBlocksResponse { blocks: (0..7u8).map(|i| block(i, (i % 3) as usize, (i % 2) as usize)).collect(), reorged: true, sink_blue_score: 777 };
        let bytes = encode_page(&g, &page);
        let back = decode_page(&bytes, &g).unwrap();
        assert_eq!(back.sink_blue_score, 777);
        assert!(back.reorged);
        assert_eq!(blocks_digest(&back.blocks), blocks_digest(&page.blocks));
        assert!(decode_page(&bytes, &RpcHash::from_bytes([8; 32])).is_err());
        assert!(decode_page(b"junk", &g).is_err());
    }
}

#[cfg(test)]
mod all_local_tests {
    use super::*;

    #[test]
    fn only_local_directories_count_as_local() {
        let g = RpcHash::from_bytes([0u8; 32]);
        assert!(ChainFiles::new("/root/zkas/chainfiles", g).all_local());
        assert!(!ChainFiles::new("https://pub-ae5ed92258b2437e985b69ab9947ef60.r2.dev", g).all_local());
        assert!(!ChainFiles::new("/root/zkas/chainfiles,https://zkas.info/shielded-chain", g).all_local());
        assert!(!ChainFiles::new(PUBLIC_CHAIN_FILES, g).all_local());
    }

    /// A segment newer than the newest held can only exist once the tip has passed its grid end.
    #[test]
    fn a_held_segment_list_is_complete_until_the_tip_passes_the_next_grid_end() {
        let s = SEGMENT_DAA;
        // Segment 269 ends at 270 * s - 1; segment 270 can be exported once the tip passes 271 * s.
        assert!(!newer_segment_possible(Some(269), 270 * s));
        assert!(!newer_segment_possible(Some(269), 271 * s - 1));
        assert!(newer_segment_possible(Some(269), 271 * s));
        assert!(newer_segment_possible(Some(269), 0), "tip unknown: the list may be behind");
        assert!(newer_segment_possible(None, 270 * s), "nothing held");
        // At the tip the tail cannot serve; an hour behind it can.
        assert!(!tail_could_serve(1_000_000, 1_000_000 + 60));
        assert!(!tail_could_serve(1_000_000, 1_000_000 + TAIL_PIECE_DAA + TAIL_MARGIN_DAA - 1));
        assert!(tail_could_serve(1_000_000, 1_000_000 + 3600));
        assert!(tail_could_serve(1_000_000, 0));
    }

    /// The reopen path (E1): the signed segment list is kept on disk, a restarted engine starts
    /// from it without a download, a list that cannot have grown is not asked for at all, and a
    /// list that may have grown is asked for conditionally (304: no body). A kept copy that does not
    /// verify is not used.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_segment_list_is_kept_on_disk_and_revalidated_not_refetched() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let kp = secp256k1::Keypair::from_seckey_slice(secp256k1::SECP256K1, &[0x5a; 32]).unwrap();
        let pk: &'static str = Box::leak(kp.x_only_public_key().0.to_string().into_boxed_str());
        TEST_PUBLISHER_KEYS.lock().unwrap().push(pk);
        let mut m = super::tests::manifest_for_test();
        m.sign(&kp);
        let body = Arc::new(serde_json::to_vec(&m).unwrap());
        let (gets, bodies) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        {
            let (gets, bodies, body) = (gets.clone(), bodies.clone(), body.clone());
            tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else { return };
                    let (gets, bodies, body) = (gets.clone(), bodies.clone(), body.clone());
                    tokio::spawn(async move {
                        let mut req = Vec::new();
                        let mut buf = [0u8; 4096];
                        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                            let n = sock.read(&mut buf).await.unwrap_or(0);
                            if n == 0 {
                                return;
                            }
                            req.extend_from_slice(&buf[..n]);
                        }
                        let req = String::from_utf8_lossy(&req).to_lowercase();
                        if !req.starts_with("get /manifest-v2.json") {
                            let _ = sock.write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await;
                            return;
                        }
                        gets.fetch_add(1, Ordering::SeqCst);
                        if req.contains("if-none-match: \"v1\"") {
                            let _ = sock.write_all(b"HTTP/1.1 304 Not Modified\r\netag: \"v1\"\r\nconnection: close\r\n\r\n").await;
                            return;
                        }
                        bodies.fetch_add(1, Ordering::SeqCst);
                        let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\netag: \"v1\"\r\nlast-modified: Tue, 08 Dec 2026 16:03:35 GMT\r\nconnection: close\r\n\r\n", body.len());
                        let _ = sock.write_all(head.as_bytes()).await;
                        let _ = sock.write_all(&body).await;
                    });
                }
            });
        }
        let g = RpcHash::from_bytes([9; 32]);
        let base = format!("http://127.0.0.1:{port}");
        let dir = std::env::temp_dir().join(format!("cf-meta-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let d = dir.to_string_lossy().into_owned();
        let quiet_tip = 8 * SEGMENT_DAA + 100; // segment 7 held: segment 8 cannot exist yet
        let s = SEGMENT_DAA;

        // First run: one download, kept on disk.
        let a = ChainFiles::new(&base, g);
        a.set_meta_dir(Some(&d));
        a.note_tip_daa(quiet_tip);
        assert_eq!(a.manifest().await.map(|m| m.segments.len()), Some(1));
        assert_eq!((gets.load(Ordering::SeqCst), bodies.load(Ordering::SeqCst)), (1, 1));
        assert!(dir.join(MANIFEST_FILE).exists() && dir.join(format!("{MANIFEST_FILE}.meta")).exists());

        // Past the TTL but no newer segment possible: not asked for at all.
        if let Some((at, _)) = a.manifest.lock().await.as_mut() {
            *at = std::time::Instant::now().checked_sub(MANIFEST_TTL * 2).unwrap();
        }
        assert!(a.manifest().await.is_some());
        assert_eq!(gets.load(Ordering::SeqCst), 1, "a list that cannot have grown is not refetched");

        // The tip passes the next grid end: asked "changed since?", answered 304, no body.
        a.note_tip_daa(9 * s);
        assert!(a.manifest().await.is_some());
        assert_eq!((gets.load(Ordering::SeqCst), bodies.load(Ordering::SeqCst)), (2, 1), "revalidated, not downloaded");
        assert_eq!(a.manifests_not_modified.load(Ordering::SeqCst), 1);
        // ...and confirmed: fresh again for the TTL.
        assert!(a.manifest().await.is_some());
        assert_eq!(gets.load(Ordering::SeqCst), 2);

        // A restarted engine (killed app): the kept copy, no request at all, even with the tip unknown
        // (it was confirmed moments ago).
        let b = ChainFiles::new(&base, g);
        b.set_meta_dir(Some(&d));
        assert_eq!(b.manifest().await.map(|m| m.segments.len()), Some(1));
        assert_eq!(gets.load(Ordering::SeqCst), 2, "the restart reads the kept copy");
        // Its validators came with it: a refresh is conditional.
        if let Some((at, _)) = b.manifest.lock().await.as_mut() {
            *at = std::time::Instant::now().checked_sub(MANIFEST_TTL * 2).unwrap();
        }
        b.note_tip_daa(9 * s);
        assert!(b.manifest().await.is_some());
        assert_eq!((gets.load(Ordering::SeqCst), bodies.load(Ordering::SeqCst)), (3, 1));

        // A kept copy that does not verify (altered on disk) is not used: downloaded again.
        let mut bad = m.clone();
        bad.segments[0].bytes += 1;
        std::fs::write(dir.join(MANIFEST_FILE), serde_json::to_vec(&bad).unwrap()).unwrap();
        let c = ChainFiles::new(&base, g);
        c.set_meta_dir(Some(&d));
        c.note_tip_daa(quiet_tip);
        assert_eq!(c.manifest().await.map(|m| m.segments[0].bytes), Some(5));
        assert_eq!((gets.load(Ordering::SeqCst), bodies.load(Ordering::SeqCst)), (4, 2), "refused copy, unconditional download");
        // A copy from a mirror no longer configured is not used either.
        let other = ChainFiles::new("http://127.0.0.1:1", g);
        other.set_meta_dir(Some(&d));
        assert!(other.disk_manifest(MANIFEST_FILE, |b, x| other.parse_manifest(b, x)).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
