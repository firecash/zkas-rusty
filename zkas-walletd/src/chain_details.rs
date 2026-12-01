//! Detail files: the full action data of every accepted shielded transaction, published beside
//! the segment files (see [`crate::chain_files`]).
//!
//! Segments carry compact records: enough to find a wallet's notes and their values, not their
//! memos, nor the recipient and fee of the wallet's own sends. Those come from the full
//! transaction, which a wallet used to fetch per payment from its node. A pruned node keeps
//! block bodies about 30 hours (measured on both public nodes, 26 Nov), so a phone or desktop
//! that was offline longer, a restore and a new device never got them; and every fetch told the
//! node which block held one of this wallet's payments.
//!
//! The exporter, beside an archival node, writes each segment's transactions in full, cut into
//! one-hour chunks. A wallet downloads only the chunks of hours that hold one of its payments
//! still missing details: the mirror learns "this address has a payment in hour H", shared with
//! every wallet paid in that hour, instead of the node learning the exact block.
//!
//! **Integrity.** The details manifest is signed by the chain-files publisher, and it pins every
//! chunk's SHA-256. On top of that a wallet only ever ADDS details to rows its own compact scan
//! found: a received note's memo decrypts only under the note's own authenticated encryption and
//! must reproduce the commitment and value the row holds; a sent row is filled only from what
//! the wallet's own outgoing key decrypts. A substituted chunk cannot change an amount or invent
//! a payment.
//!
//! Chunk file: `MAGIC | genesis 32 | segment u64 | chunk u32 | tx count u32 | txs`, each tx
//! `txid 32 | chain daa u64 | value_balance i64 | action count u16 | actions`, each action
//! `nullifier | rk | cmx | cv_net | epk` (32 each) `| enc_ciphertext 580 | out_ciphertext 80`.
//! Not compressed: the content is ciphertext.

use kaspa_rpc_core::RpcHash;
use kaspa_shielded_core::bundle::ShieldedBundle;
use sha2::{Digest, Sha256};

pub use kaspa_shielded_core::details::*;

use crate::chain_files::{PUBLISHER_KEYS, sha256_hex};

fn details_digest(m: &DetailsManifest) -> secp256k1::Message {
    let mut unsigned = m.clone();
    unsigned.signature = None;
    let payload = serde_json::to_vec(&unsigned).expect("a manifest always serialises");
    let d: [u8; 32] = Sha256::digest(payload).into();
    secp256k1::Message::from_digest(d)
}

/// Sign the details manifest with the chain-files publisher key (as the segment manifest).
pub fn sign_details(m: &mut DetailsManifest, key: &secp256k1::Keypair) {
    m.signature = None;
    let sig = secp256k1::SECP256K1.sign_schnorr(&details_digest(m), key);
    m.signature = Some(hex::encode(sig.as_ref()));
}

pub fn verify_details_signature(m: &DetailsManifest, keys: &[&str]) -> Result<(), String> {
    let sig = m.signature.as_deref().ok_or("details manifest is not signed")?;
    let sig = hex::decode(sig).map_err(|_| "details manifest signature is not hex".to_string())?;
    let sig = secp256k1::schnorr::Signature::from_slice(&sig).map_err(|e| format!("details manifest signature: {e}"))?;
    let msg = details_digest(m);
    for k in keys {
        let Ok(pk) = k.parse::<secp256k1::XOnlyPublicKey>() else { continue };
        if secp256k1::SECP256K1.verify_schnorr(&sig, &msg, &pk).is_ok() {
            return Ok(());
        }
    }
    Err("details manifest signature does not match the publisher key".into())
}

/// Verify as a client must: version, network and, for a remote copy, the publisher's signature.
pub fn verify_details(m: &DetailsManifest, genesis: &RpcHash, remote: bool) -> Result<(), String> {
    m.check(&genesis.to_string())?;
    if remote {
        verify_details_signature(m, PUBLISHER_KEYS)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Exporter
// ---------------------------------------------------------------------------------------------

fn write_details_manifest(path: &std::path::Path, m: &mut DetailsManifest, key: Option<&secp256k1::Keypair>) -> Result<(), String> {
    match key {
        Some(k) => sign_details(m, k),
        None => m.signature = None,
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(&m).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
}

/// Every shielded bundle the chain block `chain` accepted, by recomputed transaction id: the
/// chain block's own transactions and its mergeset's. A transaction id the node labels is
/// recomputed from the transaction, so a node cannot pass another transaction off as this one.
async fn accepted_bundles(
    client: &kaspa_grpc_client::GrpcClient,
    chain: RpcHash,
    wanted: &[RpcHash],
) -> Result<std::collections::HashMap<[u8; 32], ShieldedBundle>, String> {
    use kaspa_consensus_core::tx::Transaction;
    use kaspa_rpc_core::api::rpc::RpcApi;
    let mut found = std::collections::HashMap::new();
    let want: std::collections::HashSet<[u8; 32]> = wanted.iter().map(|t| t.as_bytes()).collect();
    let first = client.get_block(chain, true).await.map_err(|e| format!("block {chain}: {e}"))?;
    let mut queue = vec![first.clone()];
    let mut more: Vec<RpcHash> = Vec::new();
    if let Some(v) = &first.verbose_data {
        more.extend(v.merge_set_blues_hashes.iter().copied());
        more.extend(v.merge_set_reds_hashes.iter().copied());
    }
    let mut i = 0usize;
    loop {
        for blk in queue.drain(..) {
            for t in &blk.transactions {
                if t.version != crate::TX_VERSION_SHIELDED {
                    continue;
                }
                let Ok(tx) = Transaction::try_from(t.clone()) else { continue };
                let id = tx.id().as_bytes();
                if want.contains(&id)
                    && !found.contains_key(&id)
                    && let Ok(b) = ShieldedBundle::from_bytes(&t.payload)
                {
                    found.insert(id, b);
                }
            }
        }
        if found.len() == want.len() || i >= more.len() {
            break;
        }
        let h = more[i];
        i += 1;
        if h == chain {
            continue;
        }
        let blk = client.get_block(h, true).await.map_err(|e| format!("mergeset block {h}: {e}"))?;
        queue.push(blk);
    }
    Ok(found)
}

/// How far below the tip an hour of the segment still being filled must end before its details
/// are published (`export_tail_details`): ten minutes, past any reorg seen on this chain. Less
/// than the segments' own two hours because nothing here can be wrong in a way that matters: a
/// memo decrypts only from the note it was sealed to, and a chunk that missed a transaction is
/// replaced by the full segment's chunks once that segment is published.
pub const TAIL_MARGIN_DAA: u64 = 600;

/// Publish the detail chunks of the hours already finished in the segment still being filled:
/// without them a memo that arrived while a wallet was closed waited for its whole 12-hour
/// segment (up to ~14 hours) before any browser or phone could show it. Each finished hour
/// ending at least [`TAIL_MARGIN_DAA`] below `tip` is walked from the last published segment's
/// end block, every transaction checked against its compact records, and listed in the signed
/// manifest under its (unpublished) segment. `covers` still answers only for published segments,
/// so a wallet service never gives up on a row because of a tail chunk; publishing the segment
/// replaces these entries. Returns the number of chunks written.
pub async fn export_tail_details(
    client: &kaspa_grpc_client::GrpcClient,
    out_dir: &std::path::Path,
    segments: &crate::chain_files::Manifest,
    genesis: &RpcHash,
    key: Option<&secp256k1::Keypair>,
    tip: u64,
) -> Result<usize, String> {
    use kaspa_rpc_core::api::rpc::RpcApi;
    let Some(last) = segments.segments.iter().max_by_key(|s| s.index) else { return Ok(0) };
    let k = last.index + 1;
    let path = out_dir.join(DETAILS_MANIFEST_FILE);
    let mut man = match std::fs::read(&path) {
        Ok(b) => serde_json::from_slice::<DetailsManifest>(&b).map_err(|e| format!("existing details manifest: {e}"))?,
        Err(_) => DetailsManifest::new(&genesis.to_string()),
    };
    man.check(&genesis.to_string())?;
    if man.segments.binary_search(&k).is_ok() {
        return Ok(0);
    }
    let limit = tip.saturating_sub(TAIL_MARGIN_DAA);
    // The hours of segment k that are over, not yet listed. The last hour ends with the segment
    // itself (unknown until it is cut), so it waits for the segment.
    let range = |c: u32| {
        let (from, to) = chunk_range(k, c);
        (if c == 0 { last.to.daa.saturating_add(1) } else { from }, to)
    };
    let todo: Vec<u32> = (0..(CHUNKS_PER_SEGMENT as u32 - 1))
        .filter(|&c| range(c).1 <= limit && !man.chunks.iter().any(|e| e.segment == k && e.chunk == c))
        .collect();
    let Some(&end_chunk) = todo.last() else { return Ok(0) };
    let end_daa = range(end_chunk).1;
    let t0 = std::time::Instant::now();
    let mut per_chunk: std::collections::BTreeMap<u32, Vec<DetailTx>> = todo.iter().map(|&c| (c, Vec::new())).collect();
    let mut failed: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    let mut cursor = last.to.hash().ok_or("the last segment has no end hash")?;
    'pages: loop {
        let page = client.get_shielded_blocks(cursor, 2000).await.map_err(|e| format!("tail of segment {k}: {e}"))?;
        if page.reorged {
            return Err(format!("tail of segment {k}: the node reports a reorg below the cursor"));
        }
        if page.blocks.is_empty() {
            break;
        }
        for b in &page.blocks {
            if b.daa_score >= end_daa {
                break 'pages;
            }
            cursor = b.hash;
            let c = chunk_index(k, b.daa_score);
            if b.accepted_txids.is_empty() || !per_chunk.contains_key(&c) || failed.contains(&c) {
                continue;
            }
            let bundles = match accepted_bundles(client, b.hash, &b.accepted_txids).await {
                Ok(m) => m,
                Err(e) => {
                    log::warn!("chain details: tail of segment {k}, hour {c}: {e}");
                    failed.insert(c);
                    continue;
                }
            };
            for (i, txid) in b.accepted_txids.iter().enumerate() {
                let Some(bundle) = bundles.get(&txid.as_bytes()) else {
                    failed.insert(c);
                    break;
                };
                let compact = b.accepted_actions.get(i).map(Vec::as_slice).unwrap_or(&[]);
                let records: Vec<u8> = bundle
                    .actions
                    .iter()
                    .flat_map(|a| kaspa_shielded_core::wallet::scan::CompactActionRecord::from_wire(a).to_bytes())
                    .collect();
                if records != compact {
                    return Err(format!("tail of segment {k}: transaction {txid} does not match its compact records"));
                }
                per_chunk.get_mut(&c).expect("listed").push(DetailTx::from_bundle(txid.as_bytes(), b.daa_score, bundle));
            }
        }
    }
    let mut written = 0usize;
    for (c, txs) in per_chunk {
        if failed.contains(&c) {
            continue;
        }
        let (from_daa, to_daa) = range(c);
        if txs.is_empty() {
            man.chunks.push(ChunkEntry { segment: k, chunk: c, from_daa, to_daa, file: None, sha256: String::new(), bytes: 0, txs: 0 });
            continue;
        }
        let bytes = encode_chunk(&genesis.as_bytes(), k, c, &txs);
        let sha = sha256_hex(&bytes);
        let name = format!("det-{k:06}-{c:02}-{}.zkd", &sha[..16]);
        let tmp = out_dir.join(format!("{name}.tmp"));
        std::fs::write(&tmp, &bytes).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, out_dir.join(&name)).map_err(|e| e.to_string())?;
        man.chunks.push(ChunkEntry { segment: k, chunk: c, from_daa, to_daa, file: Some(name), sha256: sha, bytes: bytes.len() as u64, txs: txs.len() as u64 });
        written += 1;
    }
    man.chunks.sort_by_key(|c| (c.segment, c.chunk));
    write_details_manifest(&path, &mut man, key)?;
    log::info!("chain details: tail of segment {k}: {written} hour(s) with transactions published, {:.1} s", t0.elapsed().as_secs_f64());
    Ok(written)
}

/// Write the detail chunks of every published segment that has none yet, at most `max_new`
/// segments per run, newest first. Needs a node that still holds the block bodies of those
/// segments: an archival node for history, any node for its last ~30 hours. A segment whose
/// transactions the node cannot all produce is left unpublished, never published partly.
pub async fn export_details(
    client: &kaspa_grpc_client::GrpcClient,
    out_dir: &std::path::Path,
    segments: &crate::chain_files::Manifest,
    genesis: &RpcHash,
    key: Option<&secp256k1::Keypair>,
    max_new: usize,
) -> Result<usize, String> {
    let path = out_dir.join(DETAILS_MANIFEST_FILE);
    let mut man = match std::fs::read(&path) {
        Ok(b) => serde_json::from_slice::<DetailsManifest>(&b).map_err(|e| format!("existing details manifest: {e}"))?,
        Err(_) => DetailsManifest::new(&genesis.to_string()),
    };
    man.check(&genesis.to_string())?;
    if let Some(k) = key {
        let pk = k.x_only_public_key().0.to_string();
        if verify_details_signature(&man, &[pk.as_str()]).is_err() {
            write_details_manifest(&path, &mut man, Some(k))?;
        }
    }
    let mut todo: Vec<&crate::chain_files::SegmentEntry> = segments.segments.iter().filter(|s| man.segments.binary_search(&s.index).is_err()).collect();
    todo.sort_by_key(|s| std::cmp::Reverse(s.index));
    let mut written = 0usize;
    for seg in todo.into_iter().take(max_new) {
        let t0 = std::time::Instant::now();
        let file = std::fs::read(out_dir.join(&seg.file)).map_err(|e| format!("segment {}: {e}", seg.index))?;
        if sha256_hex(&file) != seg.sha256 {
            return Err(format!("segment {} on disk does not match its manifest", seg.index));
        }
        let blocks = crate::chain_files::decode_segment(&file, genesis, seg.index)?;
        let mut per_chunk: Vec<Vec<DetailTx>> = vec![Vec::new(); CHUNKS_PER_SEGMENT as usize];
        let mut missing = 0usize;
        for b in &blocks {
            if b.accepted_txids.is_empty() {
                continue;
            }
            let bundles = match accepted_bundles(client, b.hash, &b.accepted_txids).await {
                Ok(m) => m,
                Err(e) => {
                    log::warn!("chain details: segment {}: {e}", seg.index);
                    missing += b.accepted_txids.len();
                    continue;
                }
            };
            for (i, txid) in b.accepted_txids.iter().enumerate() {
                let Some(bundle) = bundles.get(&txid.as_bytes()) else {
                    missing += 1;
                    continue;
                };
                // The published compact records of this transaction must be exactly this
                // bundle's actions, or the node handed over something else.
                let compact = b.accepted_actions.get(i).map(Vec::as_slice).unwrap_or(&[]);
                let records: Vec<u8> = bundle
                    .actions
                    .iter()
                    .flat_map(|a| kaspa_shielded_core::wallet::scan::CompactActionRecord::from_wire(a).to_bytes())
                    .collect();
                if records != compact {
                    return Err(format!("segment {}: transaction {txid} does not match its compact records", seg.index));
                }
                per_chunk[chunk_index(seg.index, b.daa_score) as usize].push(DetailTx::from_bundle(txid.as_bytes(), b.daa_score, bundle));
            }
        }
        if missing > 0 {
            log::warn!("chain details: segment {} not published: the node could not produce {missing} transaction(s) (pruned bodies?)", seg.index);
            continue;
        }
        let mut entries = Vec::with_capacity(per_chunk.len());
        let mut bytes_total = 0usize;
        for (c, txs) in per_chunk.iter().enumerate() {
            let c = c as u32;
            let (from_daa, to_daa) = chunk_range(seg.index, c);
            // The first and last chunk end exactly where the segment does: a segment holds the
            // chain blocks strictly after its `from` block up to its `to` block, and those sit
            // below each multiple of SEGMENT_DAA, not on it. Neighbouring segments' chunks then
            // never overlap.
            let from_daa = if c == 0 { seg.from.daa.saturating_add(1) } else { from_daa };
            let to_daa = if c as u64 == CHUNKS_PER_SEGMENT - 1 { seg.to.daa.saturating_add(1) } else { to_daa };
            if txs.is_empty() {
                entries.push(ChunkEntry { segment: seg.index, chunk: c, from_daa, to_daa, file: None, sha256: String::new(), bytes: 0, txs: 0 });
                continue;
            }
            let bytes = encode_chunk(&genesis.as_bytes(), seg.index, c, txs);
            let sha = sha256_hex(&bytes);
            let name = format!("det-{:06}-{c:02}-{}.zkd", seg.index, &sha[..16]);
            let tmp = out_dir.join(format!("{name}.tmp"));
            std::fs::write(&tmp, &bytes).map_err(|e| e.to_string())?;
            std::fs::rename(&tmp, out_dir.join(&name)).map_err(|e| e.to_string())?;
            bytes_total += bytes.len();
            entries.push(ChunkEntry { segment: seg.index, chunk: c, from_daa, to_daa, file: Some(name), sha256: sha, bytes: bytes.len() as u64, txs: txs.len() as u64 });
        }
        man.chunks.retain(|c| c.segment != seg.index);
        man.chunks.extend(entries);
        man.chunks.sort_by_key(|c| (c.segment, c.chunk));
        man.segments.push(seg.index);
        man.segments.sort_unstable();
        man.segments.dedup();
        write_details_manifest(&path, &mut man, key)?;
        written += 1;
        log::info!(
            "chain details: segment {} written: {} transactions, {} KB, {:.1} s",
            seg.index,
            per_chunk.iter().map(Vec::len).sum::<usize>(),
            bytes_total / 1024,
            t0.elapsed().as_secs_f64()
        );
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kaspa_shielded_core::bundle::sizes;

    #[test]
    fn the_details_manifest_is_signed_like_the_segment_manifest() {
        let g = RpcHash::from_bytes([7; 32]);
        let mut m = DetailsManifest::new(&g.to_string());
        m.segments = vec![2];
        m.chunks = (0..12)
            .map(|c| {
                let (from_daa, to_daa) = chunk_range(2, c);
                ChunkEntry { segment: 2, chunk: c, from_daa, to_daa, file: None, sha256: String::new(), bytes: 0, txs: 0 }
            })
            .collect();
        let kp = secp256k1::Keypair::new(secp256k1::SECP256K1, &mut secp256k1::rand::thread_rng());
        sign_details(&mut m, &kp);
        let pk = kp.x_only_public_key().0.to_string();
        assert!(verify_details_signature(&m, &[pk.as_str()]).is_ok());
        let mut tampered = m.clone();
        tampered.chunks[0].txs = 9;
        assert!(verify_details_signature(&tampered, &[pk.as_str()]).is_err());
        assert!(verify_details(&m, &g, false).is_ok());
        assert!(verify_details(&m, &RpcHash::from_bytes([9; 32]), false).is_err());
        assert!(verify_details(&m, &g, true).is_err(), "remote copies need the real publisher key");
    }

    /// What the detail files carry is enough for both recoveries: a real payment with a memo,
    /// stored as a `DetailTx` (signatures zeroed) and rebuilt, gives the recipient's compact
    /// row its memo and the sender's compact row its recipient, memo and fee.
    #[test]
    fn a_detail_tx_recovers_memo_and_sent_details() {
        use kaspa_shielded_core::coinbase::derive_coinbase_note_desc;
        use kaspa_shielded_core::wallet::scan::CompactActionRecord;
        use kaspa_shielded_core::walletdb::{BlockMeta, HistoryKind, WalletDb};
        let (payer, payee) = ([71u8; 32], [72u8; 32]);
        let mut a = WalletDb::from_seed(payer).unwrap();
        let mut b = WalletDb::from_seed(payee).unwrap();
        let mint = (derive_coinbase_note_desc(a.my_address_bytes(), b"details||0"), 9_000u64);
        let meta1 = BlockMeta { coinbase_txid: [0xa1; 32], txids: vec![], timestamp_ms: 1, daa_score: 10 };
        a.ingest_block_with_meta(std::slice::from_ref(&mint), &[], Some(&meta1));
        b.ingest_block_with_meta(&[mint], &[], Some(&meta1));
        let mut memo = [0u8; 512];
        memo[..9].copy_from_slice(b"order 777");
        let inputs = vec![(a.notes()[0].note, a.witness_path(a.notes()[0].position).unwrap())];
        let payload = kaspa_shielded_core::wallet::build::build_wallet_payment(
            payer,
            inputs,
            b.my_address_bytes(),
            6_000,
            1_000,
            &[0x5a; 32],
            b"zkas-details-test",
            true,
            memo,
        )
        .expect("payment builds");
        let full = ShieldedBundle::from_bytes(&payload).unwrap();
        let txid = [0xe1; 32];
        let compact: Vec<CompactActionRecord> = full.actions.iter().map(CompactActionRecord::from_wire).collect();
        let meta2 = BlockMeta { coinbase_txid: [0xb2; 32], txids: vec![txid], timestamp_ms: 2, daa_score: 20 };
        a.mark_spent(a.notes()[0].position, txid, 15);
        a.ingest_block_compact_with_meta(&[], std::slice::from_ref(&compact), Some(&meta2));
        b.ingest_block_compact_with_meta(&[], &[compact], Some(&meta2));

        let g = RpcHash::from_bytes([7; 32]);
        let stored = decode_chunk(&encode_chunk(&g.as_bytes(), 0, 0, &[DetailTx::from_bundle(txid, 20, &full)]), &g.as_bytes(), 0, 0).unwrap();
        let rebuilt = stored[0].bundle();
        assert!(rebuilt.actions.iter().all(|x| x.spend_auth_sig == [0; sizes::SIG]), "signatures are not published");

        assert!(b.recover_received_from_bundle(&txid, &rebuilt));
        assert_eq!(b.history().last().unwrap().memo, b"order 777".to_vec());
        assert!(a.recover_sent_from_bundle(&txid, &rebuilt));
        let sent = a.history().last().unwrap();
        assert_eq!(sent.kind, HistoryKind::Sent);
        assert_eq!((sent.amount, sent.fee, sent.recipient, sent.memo.as_slice()), (6_000, 1_000, Some(b.my_address_bytes()), &b"order 777"[..]));
    }

}
