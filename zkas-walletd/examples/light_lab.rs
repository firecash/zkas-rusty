//! Light files on real segments (read-only): cut each segment's light file exactly as the
//! exporter does, read it back, and report sizes and what a device would re-read from the node.
//! Usage: light_lab <chainfiles dir> <segment index>...
use kaspa_rpc_core::RpcHash;
use zkas_walletd::chain_files::{decode_segment, light_digest, light_file_of};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let dir = std::path::PathBuf::from(&a[1]);
    let genesis = RpcHash::from_bytes(kaspa_consensus_core::config::params::MAINNET_PARAMS.genesis.hash.as_bytes());
    let (mut full, mut lite, mut blocks, mut actions, mut windows_with_tx) = (0usize, 0usize, 0usize, 0usize, 0usize);
    let mut windows = 0usize;
    for idx in &a[2..] {
        let i: u64 = idx.parse().unwrap();
        let name = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .find(|n| n.starts_with(&format!("seg-{i:06}-")) && n.ends_with(".zks"))
            .expect("segment file");
        let file = std::fs::read(dir.join(&name)).unwrap();
        let bs = decode_segment(&file, &genesis, i).unwrap();
        let t0 = std::time::Instant::now();
        let light = light_file_of(&genesis, i, &bs).expect("light file");
        let ms = t0.elapsed().as_millis();
        // Every block's light digest must be computable from the full block (the node's side of
        // the window check).
        assert!(bs.iter().all(|b| light_digest(b).is_some()));
        let n_act: usize = bs.iter().map(|b| b.accepted_actions.iter().map(|t| t.len() / 148).sum::<usize>()).sum();
        let w = bs.len().div_ceil(100);
        let wt = bs.chunks(100).filter(|c| c.iter().any(|b| !b.accepted_actions.is_empty())).count();
        println!(
            "seg {i}: {} blocks, {n_act} actions, full {:.2} MB, light {:.2} MB ({:.0}%), cut+check {ms} ms; windows {w}, with a tx {wt}",
            bs.len(),
            file.len() as f64 / 1e6,
            light.len() as f64 / 1e6,
            100.0 * light.len() as f64 / file.len() as f64
        );
        full += file.len();
        lite += light.len();
        blocks += bs.len();
        actions += n_act;
        windows += w;
        windows_with_tx += wt;
    }
    let n = (a.len() - 2) as f64;
    println!(
        "\n{} segments: {blocks} blocks, {actions} actions; per segment full {:.2} MB, light {:.2} MB = {:.1}% ; windows with a transaction {:.0}%",
        a.len() - 2,
        full as f64 / 1e6 / n,
        lite as f64 / 1e6 / n,
        100.0 * lite as f64 / full as f64,
        100.0 * windows_with_tx as f64 / windows.max(1) as f64
    );
}
