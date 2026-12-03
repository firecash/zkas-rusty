//! Light segment files: the chain files a wallet on a phone, a desktop or in a browser reads.
//!
//! A published segment (`seg-*.zks`) carries every action as a 148-byte compact record and
//! every chain block's hash and coinbase transaction id. A wallet that holds its own tree needs
//! every commitment (its leaves) and every ephemeral key (trial decryption), but of the rest it
//! needs very little:
//!
//! - **nullifier, 8 of 32 bytes.** Its only use for an action that is not the wallet's own is
//!   the applied-nullifier consistency check (see [`is_padded_nullifier`]); its own spends are
//!   recognised by the prefix of its own notes' nullifiers, which nobody can aim at (a nullifier
//!   is unknowable before it is published), and the whole record is then read from the node.
//! - **ciphertext, 12 of 52 bytes.** Decrypted, the first 12 bytes are the note version and the
//!   diversifier. A note to this wallet has version 2 and a diversifier whose index under the
//!   wallet's diversifier key is one it issued: below 2^64 for every address this software hands
//!   out. That test ([`light_filter`]) passes a foreign action with probability 2^-8 * 2^-24.
//! - **block hashes, one in [`KEEP_EVERY`].** A cursor is a block hash, so pages start and end
//!   only at blocks whose hash is kept; the others are read as one window.
//!
//! What the filter selects (and any window holding a payout to one of the wallet's coinbase
//! addresses) is read again from the node, whole: its compact records and block hashes, exactly
//! as a wallet without chain files reads them. So a light file only decides what the wallet
//! need not look at twice; everything that pays or spends the wallet comes from the node.
//!
//! File: `gzip( MAGIC | genesis 32 | segment u64 | block count u32 | keep_every u16 |
//! addresses u32 { 43 } | blocks )`, each block `[hash 32 when kept] | blue varint (delta) |
//! daa varint (delta) | timestamp zigzag varint (delta) | outputs varint { address varint |
//! value varint | has commitment u8 | [commitment 32] } | txs varint { txid 32 | actions varint |
//! actions { nullifier 8 | cmx 32 | epk 32 | ciphertext 12 } }`. The first block's deltas are
//! from zero. Block `i` keeps its hash when `(i + 1) % keep_every == 0` or it is the last.

use std::io::{Read, Write};

use crate::wallet::CompactActionRecord;

pub const LIGHT_MAGIC: &[u8; 8] = b"ZKASLT01";
pub const LIGHT_MANIFEST_FILE: &str = "light-v1.json";
pub const LIGHT_MANIFEST_VERSION: u32 = 1;
/// Blocks per window: a block hash is kept every this many blocks. A hit re-reads one window
/// from the node (~100 blocks, ~20 KB); the kept hashes cost 32 bytes per window.
pub const KEEP_EVERY: u16 = 100;
/// Bytes of the nullifier and of the compact ciphertext a light record keeps.
pub const NF_BYTES: usize = 8;
pub const ENC_BYTES: usize = 12;
pub const LIGHT_ACTION_LEN: usize = NF_BYTES + 32 + 32 + ENC_BYTES;
/// Length of the recipient part of a coinbase script (consensus reads the first 43 bytes).
pub const RECIPIENT_LEN: usize = 43;
pub const MAX_LIGHT_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_LIGHT_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;

/// One action as a light file carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LightAction {
    pub nf: [u8; NF_BYTES],
    pub cmx: [u8; 32],
    pub epk: [u8; 32],
    pub enc: [u8; ENC_BYTES],
}

impl LightAction {
    pub fn of(r: &CompactActionRecord) -> Self {
        let mut nf = [0u8; NF_BYTES];
        nf.copy_from_slice(&r.nullifier[..NF_BYTES]);
        let mut enc = [0u8; ENC_BYTES];
        enc.copy_from_slice(&r.enc_ciphertext[..ENC_BYTES]);
        Self { nf, cmx: r.cmx, epk: r.ephemeral_key, enc }
    }

    /// The compact record with what the light file does not carry set to zero (see
    /// [`is_padded_nullifier`]). Its commitment and ephemeral key are exact; it never decrypts
    /// to a note, because a note's commitment is checked against plaintext it does not hold.
    pub fn padded(&self) -> CompactActionRecord {
        let mut nullifier = [0u8; 32];
        nullifier[..NF_BYTES].copy_from_slice(&self.nf);
        let mut enc_ciphertext = [0u8; 52];
        enc_ciphertext[..ENC_BYTES].copy_from_slice(&self.enc);
        CompactActionRecord { nullifier, cmx: self.cmx, ephemeral_key: self.epk, enc_ciphertext }
    }
}

/// Whether `nf` is a light record's nullifier: its last 24 bytes are zero. A real nullifier is a
/// uniformly distributed field element, which ends in 24 zero bytes with probability 2^-192, so
/// this decides exactly. Ingest neither checks nor records such a nullifier in the applied set
/// (the consistency check that a stream never repeats one): it is not the whole nullifier, and
/// the files it came from were reproduced against the node's tree before they were published.
pub fn is_padded_nullifier(nf: &[u8; 32]) -> bool {
    nf[NF_BYTES..].iter().all(|&b| b == 0)
}

/// One chain block as a light file carries it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LightBlock {
    /// Kept for one block in [`KEEP_EVERY`] and the segment's last; `None` otherwise.
    pub hash: Option<[u8; 32]>,
    pub blue_score: u64,
    pub daa_score: u64,
    pub timestamp: u64,
    /// Coinbase outputs: recipient (the script's first 43 bytes), value, commitment.
    pub outputs: Vec<([u8; RECIPIENT_LEN], u64, Option<[u8; 32]>)>,
    /// Accepted transactions: txid and actions.
    pub txs: Vec<([u8; 32], Vec<LightAction>)>,
}

impl LightBlock {
    /// The block's actions as padded compact records, one list per transaction.
    pub fn padded_records(&self) -> Vec<Vec<CompactActionRecord>> {
        self.txs.iter().map(|(_, a)| a.iter().map(LightAction::padded).collect()).collect()
    }

    /// The light encoding of this block without its hash: equal for two blocks exactly when
    /// everything a light file carries of them is equal. How a window read from the node is
    /// checked against the file it replaces.
    pub fn digest(&self) -> [u8; 32] {
        use sha2::Digest;
        let mut w = Vec::with_capacity(64 + self.txs.len() * 200);
        put_varint(&mut w, self.blue_score);
        put_varint(&mut w, self.daa_score);
        put_varint(&mut w, self.timestamp);
        put_varint(&mut w, self.outputs.len() as u64);
        for (r, v, c) in &self.outputs {
            w.extend_from_slice(r);
            put_varint(&mut w, *v);
            match c {
                Some(c) => {
                    w.push(1);
                    w.extend_from_slice(c);
                }
                None => w.push(0),
            }
        }
        put_tx_list(&mut w, &self.txs);
        sha2::Sha256::digest(&w).into()
    }
}

fn put_tx_list(w: &mut Vec<u8>, txs: &[([u8; 32], Vec<LightAction>)]) {
    put_varint(w, txs.len() as u64);
    for (txid, actions) in txs {
        w.extend_from_slice(txid);
        put_varint(w, actions.len() as u64);
        for a in actions {
            w.extend_from_slice(&a.nf);
            w.extend_from_slice(&a.cmx);
            w.extend_from_slice(&a.epk);
            w.extend_from_slice(&a.enc);
        }
    }
}

pub fn put_varint(w: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        w.push((v as u8) | 0x80);
        v >>= 7;
    }
    w.push(v as u8);
}

fn zigzag(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

fn unzigzag(v: u64) -> i64 {
    ((v >> 1) as i64) ^ -((v & 1) as i64)
}

/// Whether block `i` of `n` keeps its hash.
pub fn keeps_hash(i: usize, n: usize, keep_every: u16) -> bool {
    i + 1 == n || (keep_every > 0 && (i + 1) % keep_every as usize == 0)
}

/// Encode a segment's blocks as a light file. `blocks[i].hash` must be set for every block (the
/// encoder drops the ones it does not keep). Blue and DAA scores must strictly increase, as on
/// the selected chain.
pub fn encode(genesis: &[u8; 32], segment: u64, keep_every: u16, blocks: &[LightBlock]) -> Result<Vec<u8>, String> {
    let mut w = Vec::with_capacity(blocks.len() * 128);
    w.extend_from_slice(LIGHT_MAGIC);
    w.extend_from_slice(genesis);
    w.extend_from_slice(&segment.to_le_bytes());
    w.extend_from_slice(&(blocks.len() as u32).to_le_bytes());
    w.extend_from_slice(&keep_every.to_le_bytes());
    let mut table: Vec<[u8; RECIPIENT_LEN]> = Vec::new();
    let mut index: std::collections::HashMap<[u8; RECIPIENT_LEN], u64> = std::collections::HashMap::new();
    for b in blocks {
        for (r, _, _) in &b.outputs {
            if !index.contains_key(r) {
                index.insert(*r, table.len() as u64);
                table.push(*r);
            }
        }
    }
    w.extend_from_slice(&(table.len() as u32).to_le_bytes());
    for r in &table {
        w.extend_from_slice(r);
    }
    let (mut blue, mut daa, mut ts) = (0u64, 0u64, 0u64);
    for (i, b) in blocks.iter().enumerate() {
        if keeps_hash(i, blocks.len(), keep_every) {
            w.extend_from_slice(&b.hash.ok_or_else(|| format!("block {i} has no hash to keep"))?);
        }
        if i > 0 && (b.blue_score <= blue || b.daa_score <= daa) {
            return Err(format!("block {i}: blue/DAA score does not increase"));
        }
        put_varint(&mut w, b.blue_score - blue);
        put_varint(&mut w, b.daa_score - daa);
        put_varint(&mut w, zigzag(b.timestamp.wrapping_sub(ts) as i64));
        (blue, daa, ts) = (b.blue_score, b.daa_score, b.timestamp);
        put_varint(&mut w, b.outputs.len() as u64);
        for (r, v, c) in &b.outputs {
            put_varint(&mut w, index[r]);
            put_varint(&mut w, *v);
            match c {
                Some(c) => {
                    w.push(1);
                    w.extend_from_slice(c);
                }
                None => w.push(0),
            }
        }
        put_tx_list(&mut w, &b.txs);
    }
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(9));
    gz.write_all(&w).map_err(|e| e.to_string())?;
    gz.finish().map_err(|e| e.to_string())
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.at.checked_add(n).filter(|e| *e <= self.b.len()).ok_or("truncated light file")?;
        let s = &self.b[self.at..end];
        self.at = end;
        Ok(s)
    }
    fn arr<const N: usize>(&mut self) -> Result<[u8; N], String> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    fn varint(&mut self) -> Result<u64, String> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let b = self.take(1)?[0];
            v |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err("varint too long".into())
    }
    fn count(&mut self, cap: usize) -> Result<usize, String> {
        let n = self.varint()?;
        // Every counted item takes at least one byte: a count past what is left is a lie.
        if n as usize > (self.b.len() - self.at).max(cap) {
            return Err("count runs past the end of the light file".into());
        }
        Ok(n as usize)
    }
}

/// A decoded light file: its address table and the byte offset of every block, so a page reads
/// only its own blocks (a segment decoded whole is ~50 MB of records).
pub struct LightSegment {
    pub segment: u64,
    pub keep_every: u16,
    pub table: Vec<[u8; RECIPIENT_LEN]>,
    body: Vec<u8>,
    /// Per block: byte offset, and the blue/DAA/timestamp the deltas before it sum to.
    offsets: Vec<(usize, u64, u64, u64)>,
}

impl LightSegment {
    /// Parse and check a light file (network, segment, framing of every block).
    pub fn parse(file: &[u8], genesis: &[u8; 32], segment: u64) -> Result<Self, String> {
        let mut raw = Vec::new();
        flate2::read::GzDecoder::new(file).take(256 * 1024 * 1024).read_to_end(&mut raw).map_err(|e| format!("gzip: {e}"))?;
        let mut r = Reader { b: &raw, at: 0 };
        if r.take(8)? != LIGHT_MAGIC {
            return Err("not a light segment file".into());
        }
        if &r.arr::<32>()? != genesis {
            return Err("light segment is for another network".into());
        }
        if u64::from_le_bytes(r.arr()?) != segment {
            return Err("light segment index does not match the manifest".into());
        }
        let n = u32::from_le_bytes(r.arr()?) as usize;
        let keep_every = u16::from_le_bytes(r.arr()?);
        let nt = u32::from_le_bytes(r.arr()?) as usize;
        if nt * RECIPIENT_LEN > raw.len() {
            return Err("light segment address table runs past the end".into());
        }
        let table = (0..nt).map(|_| r.arr::<RECIPIENT_LEN>()).collect::<Result<Vec<_>, _>>()?;
        let mut offsets = Vec::with_capacity(n.min(1 << 20));
        let (mut blue, mut daa, mut ts) = (0u64, 0u64, 0u64);
        for i in 0..n {
            offsets.push((r.at, blue, daa, ts));
            if keeps_hash(i, n, keep_every) {
                r.take(32)?;
            }
            blue = blue.checked_add(r.varint()?).ok_or("blue score overflows")?;
            daa = daa.checked_add(r.varint()?).ok_or("DAA score overflows")?;
            ts = ts.wrapping_add(unzigzag(r.varint()?) as u64);
            for _ in 0..r.count(0)? {
                if r.varint()? as usize >= table.len() {
                    return Err("coinbase output names no address".into());
                }
                r.varint()?;
                match r.take(1)?[0] {
                    0 => {}
                    1 => {
                        r.take(32)?;
                    }
                    _ => return Err("bad commitment flag".into()),
                }
            }
            for _ in 0..r.count(0)? {
                r.take(32)?;
                let a = r.count(0)?;
                r.take(a.checked_mul(LIGHT_ACTION_LEN).ok_or("action count overflows")?)?;
            }
        }
        if r.at != raw.len() {
            return Err("trailing bytes in light segment".into());
        }
        Ok(Self { segment, keep_every, table, body: raw, offsets })
    }

    pub fn len(&self) -> usize {
        self.offsets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.offsets.is_empty()
    }

    pub fn keeps_hash(&self, i: usize) -> bool {
        keeps_hash(i, self.len(), self.keep_every)
    }

    /// DAA score of block `i` (read without decoding the block).
    pub fn daa(&self, i: usize) -> Option<u64> {
        self.block(i).map(|b| b.daa_score)
    }

    pub fn block(&self, i: usize) -> Option<LightBlock> {
        let &(at, blue0, daa0, ts0) = self.offsets.get(i)?;
        let mut r = Reader { b: &self.body, at };
        let hash = if self.keeps_hash(i) { Some(r.arr::<32>().ok()?) } else { None };
        let blue_score = blue0 + r.varint().ok()?;
        let daa_score = daa0 + r.varint().ok()?;
        let timestamp = ts0.wrapping_add(unzigzag(r.varint().ok()?) as u64);
        let no = r.count(0).ok()?;
        let mut outputs = Vec::with_capacity(no);
        for _ in 0..no {
            let addr = *self.table.get(r.varint().ok()? as usize)?;
            let value = r.varint().ok()?;
            let c = match r.take(1).ok()?[0] {
                1 => Some(r.arr::<32>().ok()?),
                _ => None,
            };
            outputs.push((addr, value, c));
        }
        let nt = r.count(0).ok()?;
        let mut txs = Vec::with_capacity(nt);
        for _ in 0..nt {
            let txid = r.arr::<32>().ok()?;
            let na = r.count(0).ok()?;
            let mut actions = Vec::with_capacity(na);
            for _ in 0..na {
                actions.push(LightAction { nf: r.arr().ok()?, cmx: r.arr().ok()?, epk: r.arr().ok()?, enc: r.arr().ok()? });
            }
            txs.push((txid, actions));
        }
        Some(LightBlock { hash, blue_score, daa_score, timestamp, outputs, txs })
    }

    /// Every block, decoded (tests and the exporter's check).
    pub fn blocks(&self) -> Result<Vec<LightBlock>, String> {
        (0..self.len()).map(|i| self.block(i).ok_or_else(|| format!("light block {i} unreadable"))).collect()
    }

    /// Index of the block with DAA score `daa`, if this segment holds one (DAA scores strictly
    /// increase along the selected chain, so it is unique).
    pub fn index_of_daa(&self, daa: u64) -> Option<usize> {
        let i = self.offsets.partition_point(|&(_, _, d0, _)| d0 < daa);
        // `offsets[i].2` is the DAA score BEFORE block i; block i - 1 has DAA `offsets[i].2`.
        (i.saturating_sub(1)..(i + 1).min(self.len())).find(|&k| self.daa(k) == Some(daa))
    }

    /// Bytes held (decompressed body and index).
    pub fn heap_bytes(&self) -> usize {
        self.body.capacity() + self.offsets.capacity() * 32 + self.table.capacity() * RECIPIENT_LEN
    }
}

/// Probe files: what a wallet whose coins are all witnessed from their slices needs to decide
/// that a segment holds nothing for it — every action's nullifier prefix, ephemeral key and 12
/// ciphertext bytes, every coinbase recipient, and the leaf count — without the commitments (a
/// third of a light file). A segment it finds clean is skipped whole: the wallet adopts the
/// segment's signed end frontier ([`crate::walletdb::WalletDb::jump_to_frontier`]).
///
/// File: `gzip( PROBE_MAGIC | genesis 32 | segment u64 | blocks u32 | leaves u64 |
/// last hash 32 | last blue u64 | last daa u64 | recipients u32 { 43 } | actions u32 {
/// nullifier 8 | epk 32 | ciphertext 12 } )`.
pub const PROBE_MAGIC: &[u8; 8] = b"ZKASPB01";
pub const PROBE_ACTION_LEN: usize = NF_BYTES + 32 + ENC_BYTES;

/// A decoded probe file.
pub struct Probe {
    pub segment: u64,
    pub blocks: u64,
    /// Leaves the segment appends (coinbase outputs that commit, plus actions).
    pub leaves: u64,
    pub last_hash: [u8; 32],
    pub last_blue: u64,
    pub last_daa: u64,
    /// Every distinct coinbase recipient in the segment.
    pub recipients: Vec<[u8; RECIPIENT_LEN]>,
    /// Every action, padded as [`LightAction::padded`] with a zero commitment.
    pub actions: Vec<CompactActionRecord>,
}

/// Cut a probe file from a segment's light blocks (every block's hash set).
pub fn encode_probe(genesis: &[u8; 32], segment: u64, blocks: &[LightBlock]) -> Result<Vec<u8>, String> {
    let last = blocks.last().ok_or("an empty segment")?;
    let mut recipients: Vec<[u8; RECIPIENT_LEN]> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut leaves = 0u64;
    let mut actions = 0u32;
    for b in blocks {
        for (r, _, c) in &b.outputs {
            if seen.insert(*r) {
                recipients.push(*r);
            }
            leaves += c.is_some() as u64;
        }
        for (_, a) in &b.txs {
            leaves += a.len() as u64;
            actions += a.len() as u32;
        }
    }
    let mut w = Vec::with_capacity(64 + actions as usize * PROBE_ACTION_LEN);
    w.extend_from_slice(PROBE_MAGIC);
    w.extend_from_slice(genesis);
    w.extend_from_slice(&segment.to_le_bytes());
    w.extend_from_slice(&(blocks.len() as u32).to_le_bytes());
    w.extend_from_slice(&leaves.to_le_bytes());
    w.extend_from_slice(&last.hash.ok_or("the last block has no hash")?);
    w.extend_from_slice(&last.blue_score.to_le_bytes());
    w.extend_from_slice(&last.daa_score.to_le_bytes());
    w.extend_from_slice(&(recipients.len() as u32).to_le_bytes());
    for r in &recipients {
        w.extend_from_slice(r);
    }
    w.extend_from_slice(&actions.to_le_bytes());
    for b in blocks {
        for (_, a) in &b.txs {
            for x in a {
                w.extend_from_slice(&x.nf);
                w.extend_from_slice(&x.epk);
                w.extend_from_slice(&x.enc);
            }
        }
    }
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(9));
    gz.write_all(&w).map_err(|e| e.to_string())?;
    gz.finish().map_err(|e| e.to_string())
}

impl Probe {
    pub fn parse(file: &[u8], genesis: &[u8; 32], segment: u64) -> Result<Self, String> {
        let mut raw = Vec::new();
        flate2::read::GzDecoder::new(file).take(256 * 1024 * 1024).read_to_end(&mut raw).map_err(|e| format!("gzip: {e}"))?;
        let mut r = Reader { b: &raw, at: 0 };
        if r.take(8)? != PROBE_MAGIC {
            return Err("not a probe file".into());
        }
        if &r.arr::<32>()? != genesis {
            return Err("probe file is for another network".into());
        }
        if u64::from_le_bytes(r.arr()?) != segment {
            return Err("probe file index does not match the manifest".into());
        }
        let blocks = u32::from_le_bytes(r.arr()?) as u64;
        let leaves = u64::from_le_bytes(r.arr()?);
        let last_hash = r.arr::<32>()?;
        let last_blue = u64::from_le_bytes(r.arr()?);
        let last_daa = u64::from_le_bytes(r.arr()?);
        let nr = u32::from_le_bytes(r.arr()?) as usize;
        if nr * RECIPIENT_LEN > raw.len() {
            return Err("probe recipients run past the end".into());
        }
        let recipients = (0..nr).map(|_| r.arr::<RECIPIENT_LEN>()).collect::<Result<Vec<_>, _>>()?;
        let na = u32::from_le_bytes(r.arr()?) as usize;
        if na.checked_mul(PROBE_ACTION_LEN).is_none_or(|n| n != raw.len() - r.at) {
            return Err("probe actions do not fill the file".into());
        }
        let mut actions = Vec::with_capacity(na);
        for _ in 0..na {
            let nf: [u8; NF_BYTES] = r.arr()?;
            let epk: [u8; 32] = r.arr()?;
            let enc: [u8; ENC_BYTES] = r.arr()?;
            actions.push(LightAction { nf, cmx: [0u8; 32], epk, enc }.padded());
        }
        Ok(Self { segment, blocks, leaves, last_hash, last_blue, last_daa, recipients, actions })
    }
}

/// One light file, as the light manifest lists it.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct LightEntry {
    pub index: u64,
    pub file: String,
    pub sha256: String,
    pub bytes: u64,
    pub blocks: u64,
    pub keep_every: u16,
    /// The published segment file this one was cut from (its SHA-256 in `manifest-v2.json`),
    /// and that segment's first and last block: a client pairs the two manifests by these.
    pub segment_sha256: String,
    pub from_block: String,
    pub to_block: String,
    /// The segment's probe file (no commitments), when published.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_bytes: Option<u64>,
}

/// `light-v1.json`, signed by the chain-files publisher like `manifest-v2.json`.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct LightManifest {
    pub zkas_light_files: u32,
    pub genesis: String,
    pub segments: Vec<LightEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

impl LightManifest {
    /// What the publisher signs: this manifest without `signature`, as compact JSON.
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut m = self.clone();
        m.signature = None;
        serde_json::to_vec(&m).expect("a manifest serializes")
    }

    pub fn entry(&self, index: u64) -> Option<&LightEntry> {
        self.segments.iter().find(|e| e.index == index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(seed: u8) -> CompactActionRecord {
        CompactActionRecord { nullifier: [seed; 32], cmx: [seed.wrapping_add(1); 32], ephemeral_key: [seed.wrapping_add(2); 32], enc_ciphertext: [seed.wrapping_add(3); 52] }
    }

    fn blocks(n: usize) -> Vec<LightBlock> {
        (0..n)
            .map(|i| LightBlock {
                hash: Some([i as u8; 32]),
                blue_score: 1000 + 2 * i as u64,
                daa_score: 5000 + 3 * i as u64,
                // Not monotonic: chain timestamps may go back.
                timestamp: 1_700_000_000_000 + if i % 2 == 0 { 1000 * i as u64 } else { 10 },
                outputs: (0..(i % 3)).map(|k| ([k as u8; 43], 10 + k as u64, (k % 2 == 0).then_some([7u8; 32]))).collect(),
                txs: (0..(i % 4)).map(|t| ([t as u8 + 1; 32], (0..t + 1).map(|a| LightAction::of(&rec((i + a) as u8))).collect())).collect(),
            })
            .collect()
    }

    #[test]
    fn a_light_file_round_trips_and_keeps_one_hash_per_window() {
        let g = [9u8; 32];
        let src = blocks(250);
        let file = encode(&g, 7, 100, &src).unwrap();
        let seg = LightSegment::parse(&file, &g, 7).unwrap();
        assert_eq!(seg.len(), 250);
        let got = seg.blocks().unwrap();
        for (i, (a, b)) in src.iter().zip(&got).enumerate() {
            let kept = i == 99 || i == 199 || i == 249;
            assert_eq!(b.hash.is_some(), kept, "block {i}");
            if kept {
                assert_eq!(a.hash, b.hash);
            }
            assert_eq!(a.digest(), b.digest(), "block {i}");
            assert_eq!(seg.index_of_daa(a.daa_score), Some(i));
        }
        assert_eq!(seg.index_of_daa(5001), None);
        assert!(LightSegment::parse(&file, &[0u8; 32], 7).is_err(), "another network");
        assert!(LightSegment::parse(&file, &g, 8).is_err(), "another segment");
    }

    #[test]
    fn a_probe_file_carries_recipients_leaf_count_and_detection_bytes() {
        let g = [9u8; 32];
        let src = blocks(250);
        let p = Probe::parse(&encode_probe(&g, 7, &src).unwrap(), &g, 7).unwrap();
        let leaves: u64 = src.iter().map(|b| b.outputs.iter().filter(|o| o.2.is_some()).count() as u64 + b.txs.iter().map(|t| t.1.len() as u64).sum::<u64>()).sum();
        assert_eq!(p.leaves, leaves);
        assert_eq!(p.blocks, 250);
        assert_eq!(p.last_hash, src[249].hash.unwrap());
        assert_eq!(p.last_daa, src[249].daa_score);
        let acts: Vec<CompactActionRecord> = src.iter().flat_map(|b| b.txs.iter().flat_map(|t| t.1.iter().map(|a| a.padded()))).collect();
        assert_eq!(p.actions.len(), acts.len());
        for (a, b) in p.actions.iter().zip(&acts) {
            assert_eq!((a.nullifier, a.ephemeral_key, a.enc_ciphertext), (b.nullifier, b.ephemeral_key, b.enc_ciphertext));
        }
        assert_eq!(p.recipients.len(), 2);
        assert!(Probe::parse(&encode_probe(&g, 7, &src).unwrap(), &g, 8).is_err());
    }

    #[test]
    fn padded_records_keep_commitments_and_are_recognised() {
        let r = rec(5);
        let p = LightAction::of(&r).padded();
        assert_eq!(p.cmx, r.cmx);
        assert_eq!(p.ephemeral_key, r.ephemeral_key);
        assert_eq!(&p.nullifier[..8], &r.nullifier[..8]);
        assert_eq!(&p.enc_ciphertext[..12], &r.enc_ciphertext[..12]);
        assert!(is_padded_nullifier(&p.nullifier));
        assert!(!is_padded_nullifier(&r.nullifier));
    }

    #[test]
    fn a_corrupt_light_file_is_refused() {
        let g = [9u8; 32];
        let file = encode(&g, 1, 100, &blocks(30)).unwrap();
        let mut raw = Vec::new();
        flate2::read::GzDecoder::new(&file[..]).read_to_end(&mut raw).unwrap();
        raw.truncate(raw.len() - 5);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(1));
        gz.write_all(&raw).unwrap();
        assert!(LightSegment::parse(&gz.finish().unwrap(), &g, 1).is_err());
    }
}
