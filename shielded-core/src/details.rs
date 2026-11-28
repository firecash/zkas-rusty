//! Detail files: the full action data of every accepted shielded transaction, published beside
//! the chain's segment files. This module is the format only, shared by the daemon (exporter
//! and client, `zkas_walletd::chain_details`) and the browser engine; manifest signatures are
//! checked by each of them with the chain-files publisher key.
//!
//! Segments carry compact records: enough to find a wallet's notes and their values, not their
//! memos, nor the recipient and fee of the wallet's own sends. Those come from the full
//! transaction, which a pruned node keeps about 30 hours. Detail files keep them for good, cut
//! into one-hour chunks, so a wallet downloads only the hours that hold one of its payments.
//!
//! Chunk file: `MAGIC | genesis 32 | segment u64 | chunk u32 | tx count u32 | txs`, each tx
//! `txid 32 | chain daa u64 | value_balance i64 | action count u16 | actions`, each action
//! `nullifier | rk | cmx | cv_net | epk` (32 each) `| enc_ciphertext 580 | out_ciphertext 80`.
//! Not compressed: the content is ciphertext.

use serde::{Deserialize, Serialize};

use crate::bundle::{ActionWire, ShieldedBundle, sizes};

/// Width of one segment in DAA score; must equal the chain files' `SEGMENT_DAA`.
pub const SEGMENT_DAA: u64 = 43_200;
/// Width of one chunk in DAA score: one hour at 1 block per second, 12 chunks per segment.
pub const CHUNK_DAA: u64 = 3_600;
pub const CHUNKS_PER_SEGMENT: u64 = SEGMENT_DAA / CHUNK_DAA;
pub const DETAILS_MANIFEST_FILE: &str = "details-v1.json";
pub const DETAILS_MANIFEST_VERSION: u32 = 1;
/// Largest chunk a client accepts. An hour of the busiest day measured (155 k actions per
/// 12 hours) is about 11 MB.
pub const MAX_CHUNK_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_DETAILS_MANIFEST_BYTES: u64 = 32 * 1024 * 1024;
const DETAIL_MAGIC: &[u8; 8] = b"ZKASDT01";
pub const ACTION_LEN: usize = 32 * 5 + sizes::ENC_CIPHERTEXT + sizes::OUT_CIPHERTEXT;

/// One published chunk: the accepted transactions whose accepting chain block has a DAA score
/// in `[from_daa, to_daa)`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChunkEntry {
    pub segment: u64,
    pub chunk: u32,
    pub from_daa: u64,
    pub to_daa: u64,
    /// `None` for an hour without shielded transactions (nothing to download).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub bytes: u64,
    pub txs: u64,
}

/// The details manifest (`details-v1.json`). Separate from the segment manifest, which is
/// signed over its exact contents: adding entries there would break every older client.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DetailsManifest {
    pub zkas_chain_details: u32,
    /// Genesis hash, lowercase hex.
    pub genesis: String,
    pub chunk_daa: u64,
    /// Segments whose chunks are all published, ascending.
    pub segments: Vec<u64>,
    pub chunks: Vec<ChunkEntry>,
    /// BIP-340 signature by the chain-files publisher over SHA-256 of this manifest serialised
    /// as compact JSON with `signature` left out (the same rule as the segment manifest).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

impl DetailsManifest {
    pub fn new(genesis_hex: &str) -> Self {
        Self {
            zkas_chain_details: DETAILS_MANIFEST_VERSION,
            genesis: genesis_hex.to_ascii_lowercase(),
            chunk_daa: CHUNK_DAA,
            segments: Vec::new(),
            chunks: Vec::new(),
            signature: None,
        }
    }

    /// Version, network and chunk width, as every reader must check.
    pub fn check(&self, genesis_hex: &str) -> Result<(), String> {
        if self.zkas_chain_details != DETAILS_MANIFEST_VERSION {
            return Err(format!("unsupported details manifest version {}", self.zkas_chain_details));
        }
        if !self.genesis.eq_ignore_ascii_case(genesis_hex) {
            return Err("details manifest is for another network".into());
        }
        if self.chunk_daa != CHUNK_DAA {
            return Err(format!("chunk width {} != {CHUNK_DAA}", self.chunk_daa));
        }
        Ok(())
    }

    /// The chunk holding transactions accepted at DAA `daa`, if listed.
    pub fn chunk_for(&self, daa: u64) -> Option<&ChunkEntry> {
        self.chunks.iter().find(|c| c.from_daa <= daa && daa < c.to_daa)
    }

    /// Whether the transactions accepted at DAA `daa` are published (their segment is complete).
    pub fn covers(&self, daa: u64) -> bool {
        self.chunk_for(daa).is_some_and(|c| self.segments.binary_search(&c.segment).is_ok())
    }
}

/// One transaction of a chunk, with everything a wallet's recovery reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetailTx {
    pub txid: [u8; 32],
    /// DAA score of the chain block that accepted it (what history rows are dated by).
    pub daa: u64,
    pub value_balance: i64,
    /// The bundle's actions with their spend-authorisation signatures zeroed: recovery never
    /// reads them, and they are a tenth of the bytes.
    pub actions: Vec<ActionWire>,
}

impl DetailTx {
    pub fn from_bundle(txid: [u8; 32], daa: u64, b: &ShieldedBundle) -> Self {
        let actions = b.actions.iter().map(|a| ActionWire { spend_auth_sig: [0; sizes::SIG], ..a.clone() }).collect();
        Self { txid, daa, value_balance: b.value_balance, actions }
    }

    /// A bundle holding only what decryption and outgoing-key recovery read: actions and value
    /// balance. Never valid for consensus (no proof, no signatures); never submitted.
    pub fn bundle(&self) -> ShieldedBundle {
        ShieldedBundle {
            actions: self.actions.clone(),
            flags: 0,
            value_balance: self.value_balance,
            anchor: [0; 32],
            proof: Vec::new(),
            binding_sig: [0; sizes::SIG],
            burn: None,
            anchor_block: None,
        }
    }
}

/// Which chunk of `segment` a chain block at `daa` falls in (blocks just outside the nominal
/// hours, at a segment's ragged edges, go to the first or last chunk).
pub fn chunk_index(segment: u64, daa: u64) -> u32 {
    let start = segment * SEGMENT_DAA;
    (daa.saturating_sub(start) / CHUNK_DAA).min(CHUNKS_PER_SEGMENT - 1) as u32
}

/// The nominal DAA range `[from, to)` of a chunk.
pub fn chunk_range(segment: u64, chunk: u32) -> (u64, u64) {
    let from = segment * SEGMENT_DAA + chunk as u64 * CHUNK_DAA;
    (from, from + CHUNK_DAA)
}

pub fn encode_chunk(genesis: &[u8; 32], segment: u64, chunk: u32, txs: &[DetailTx]) -> Vec<u8> {
    let n_actions: usize = txs.iter().map(|t| t.actions.len()).sum();
    let mut w = Vec::with_capacity(64 + txs.len() * 50 + n_actions * ACTION_LEN);
    w.extend_from_slice(DETAIL_MAGIC);
    w.extend_from_slice(genesis);
    w.extend_from_slice(&segment.to_le_bytes());
    w.extend_from_slice(&chunk.to_le_bytes());
    w.extend_from_slice(&(txs.len() as u32).to_le_bytes());
    for t in txs {
        w.extend_from_slice(&t.txid);
        w.extend_from_slice(&t.daa.to_le_bytes());
        w.extend_from_slice(&t.value_balance.to_le_bytes());
        w.extend_from_slice(&(t.actions.len() as u16).to_le_bytes());
        for a in &t.actions {
            w.extend_from_slice(&a.nullifier);
            w.extend_from_slice(&a.rk);
            w.extend_from_slice(&a.cmx);
            w.extend_from_slice(&a.cv_net);
            w.extend_from_slice(&a.ephemeral_key);
            w.extend_from_slice(&a.enc_ciphertext);
            w.extend_from_slice(&a.out_ciphertext);
        }
    }
    w
}

pub fn decode_chunk(b: &[u8], genesis: &[u8; 32], segment: u64, chunk: u32) -> Result<Vec<DetailTx>, String> {
    let mut at = 0usize;
    let mut take = |n: usize| -> Result<&[u8], String> {
        let end = at.checked_add(n).filter(|e| *e <= b.len()).ok_or("truncated detail chunk")?;
        let s = &b[at..end];
        at = end;
        Ok(s)
    };
    if take(8)? != DETAIL_MAGIC {
        return Err("not a detail chunk".into());
    }
    if take(32)? != genesis {
        return Err("detail chunk is for another network".into());
    }
    if u64::from_le_bytes(take(8)?.try_into().unwrap()) != segment || u32::from_le_bytes(take(4)?.try_into().unwrap()) != chunk {
        return Err("detail chunk does not match its manifest entry".into());
    }
    let n = u32::from_le_bytes(take(4)?.try_into().unwrap()) as usize;
    let mut out = Vec::with_capacity(n.min(100_000));
    for _ in 0..n {
        let txid: [u8; 32] = take(32)?.try_into().unwrap();
        let daa = u64::from_le_bytes(take(8)?.try_into().unwrap());
        let value_balance = i64::from_le_bytes(take(8)?.try_into().unwrap());
        let k = u16::from_le_bytes(take(2)?.try_into().unwrap()) as usize;
        let mut actions = Vec::with_capacity(k);
        for _ in 0..k {
            let h = |s: &[u8]| -> [u8; 32] { s.try_into().unwrap() };
            let nullifier = h(take(32)?);
            let rk = h(take(32)?);
            let cmx = h(take(32)?);
            let cv_net = h(take(32)?);
            let ephemeral_key = h(take(32)?);
            let enc_ciphertext: [u8; sizes::ENC_CIPHERTEXT] = take(sizes::ENC_CIPHERTEXT)?.try_into().unwrap();
            let out_ciphertext: [u8; sizes::OUT_CIPHERTEXT] = take(sizes::OUT_CIPHERTEXT)?.try_into().unwrap();
            actions.push(ActionWire { nullifier, rk, cmx, cv_net, ephemeral_key, enc_ciphertext, out_ciphertext, spend_auth_sig: [0; sizes::SIG] });
        }
        out.push(DetailTx { txid, daa, value_balance, actions });
    }
    if at != b.len() {
        return Err("trailing bytes in detail chunk".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn action(seed: u8) -> ActionWire {
        ActionWire {
            nullifier: [seed; 32],
            rk: [seed.wrapping_add(1); 32],
            cmx: [seed.wrapping_add(2); 32],
            cv_net: [seed.wrapping_add(3); 32],
            ephemeral_key: [seed.wrapping_add(4); 32],
            enc_ciphertext: [seed.wrapping_add(5); sizes::ENC_CIPHERTEXT],
            out_ciphertext: [seed.wrapping_add(6); sizes::OUT_CIPHERTEXT],
            spend_auth_sig: [0; sizes::SIG],
        }
    }

    #[test]
    fn a_chunk_round_trips_and_refuses_what_is_not_it() {
        let g = [7u8; 32];
        let txs = vec![
            DetailTx { txid: [1; 32], daa: 43_210, value_balance: 1_000, actions: vec![action(10), action(20)] },
            DetailTx { txid: [2; 32], daa: 43_999, value_balance: -5, actions: vec![action(30)] },
        ];
        let b = encode_chunk(&g, 1, 0, &txs);
        assert_eq!(b.len(), 8 + 32 + 8 + 4 + 4 + 2 * (32 + 8 + 8 + 2) + 3 * ACTION_LEN);
        assert_eq!(decode_chunk(&b, &g, 1, 0).unwrap(), txs);
        assert!(decode_chunk(&b, &[8; 32], 1, 0).is_err(), "another network");
        assert!(decode_chunk(&b, &g, 1, 1).is_err(), "another chunk");
        assert!(decode_chunk(&b[..b.len() - 1], &g, 1, 0).is_err(), "truncated");
        let mut long = b.clone();
        long.push(0);
        assert!(decode_chunk(&long, &g, 1, 0).is_err(), "trailing bytes");
        let bundle = txs[0].bundle();
        assert_eq!((bundle.actions.len(), bundle.value_balance), (2, 1_000));
    }

    #[test]
    fn chunks_cover_a_segment() {
        assert_eq!(CHUNKS_PER_SEGMENT, 12);
        assert_eq!(chunk_index(2, 2 * SEGMENT_DAA), 0);
        assert_eq!(chunk_index(2, 2 * SEGMENT_DAA + CHUNK_DAA), 1);
        assert_eq!(chunk_index(2, 2 * SEGMENT_DAA - 3), 0, "a block just before the nominal start goes to the first chunk");
        assert_eq!(chunk_index(2, 3 * SEGMENT_DAA + 5), 11, "a block past the nominal end stays in the last chunk");
        assert_eq!(chunk_range(2, 3), (2 * SEGMENT_DAA + 3 * CHUNK_DAA, 2 * SEGMENT_DAA + 4 * CHUNK_DAA));
        let mut m = DetailsManifest::new("AB");
        assert!(m.check("ab").is_ok() && m.check("cd").is_err());
        m.segments = vec![2];
        m.chunks = (0..12)
            .map(|c| {
                let (from_daa, to_daa) = chunk_range(2, c);
                ChunkEntry { segment: 2, chunk: c, from_daa, to_daa, file: None, sha256: String::new(), bytes: 0, txs: 0 }
            })
            .collect();
        assert!(m.covers(2 * SEGMENT_DAA + 100));
        assert!(!m.covers(3 * SEGMENT_DAA + 100), "segment 3 is not published");
        m.segments.clear();
        assert!(!m.covers(2 * SEGMENT_DAA + 100), "listed but not complete");
    }
}
