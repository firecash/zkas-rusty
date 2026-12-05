//! Probe filter microbench (phone sync investigation, not for release).
//! Usage: probe_bench <chainfiles dir> <first seg> <last seg> <threads>
//! Loads the probe files, then times the light filter the device runs per segment, split into
//! its parts, on a pool of <threads> threads. Hit lists are printed so variants can be compared.
use kaspa_shielded_core::light::Probe;
use kaspa_shielded_core::wallet::{cpu_agree_points, decompress_epk, ivk_agreement_scalar, ivk_from_seed, light_filter};
use rayon::prelude::*;
use std::time::Instant;

fn cpu() -> f64 {
    let mut r: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut r) };
    r.ru_utime.tv_sec as f64 + r.ru_utime.tv_usec as f64 * 1e-6 + r.ru_stime.tv_sec as f64 + r.ru_stime.tv_usec as f64 * 1e-6
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let dir = std::path::PathBuf::from(&a[1]);
    let (lo, hi): (u64, u64) = (a[2].parse().unwrap(), a[3].parse().unwrap());
    let threads: usize = a[4].parse().unwrap();
    let genesis: [u8; 32] = kaspa_consensus_core::config::params::MAINNET_PARAMS.genesis.hash.as_bytes();
    let names: Vec<String> = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    let mut probes = Vec::new();
    for i in lo..=hi {
        let Some(n) = names.iter().find(|n| n.starts_with(&format!("prb-{i:06}-")) && n.ends_with(".zkp")) else { continue };
        let b = std::fs::read(dir.join(n)).unwrap();
        probes.push(Probe::parse(&b, &genesis, i).unwrap());
    }
    let acts: usize = probes.iter().map(|p| p.actions.len()).sum();
    let blocks: u64 = probes.iter().map(|p| p.blocks).sum();
    let ivk = ivk_from_seed([7u8; 32]).unwrap();
    let sc = ivk_agreement_scalar(&ivk).unwrap();
    let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build().unwrap();
    pool.install(|| {
        // 1. whole filter, as the device calls it (epks None)
        let t = Instant::now();
        let c0 = cpu();
        let mut hits = 0usize;
        for p in &probes {
            hits += light_filter(&ivk, Some(&sc), &p.actions, None).len();
        }
        let whole = t.elapsed().as_secs_f64();
        let whole_cpu = cpu() - c0;
        let c0 = cpu();
        // 2. parts: decompress, agreement
        let t = Instant::now();
        let epks: Vec<Vec<_>> = probes.iter().map(|p| p.actions.par_iter().map(|r| decompress_epk(&r.ephemeral_key)).collect()).collect();
        let dec = t.elapsed().as_secs_f64();
        let dec_cpu = cpu() - c0;
        let c0 = cpu();
        let t = Instant::now();
        let mut n = 0usize;
        for e in &epks {
            n += e.par_chunks(256).map(|c| cpu_agree_points(&sc, c).len()).sum::<usize>();
        }
        let agr = t.elapsed().as_secs_f64();
        let agr_cpu = cpu() - c0;
        let t = Instant::now();
        for (p, e) in probes.iter().zip(&epks) {
            light_filter(&ivk, Some(&sc), &p.actions, Some(e));
        }
        let with_epk = t.elapsed().as_secs_f64();
        println!("CPU us/action: whole {:.1} | decompress {:.1} | agree {:.1} | rest {:.1}", whole_cpu * 1e6 / acts as f64, dec_cpu * 1e6 / acts as f64, agr_cpu * 1e6 / acts as f64, (whole_cpu - dec_cpu - agr_cpu) * 1e6 / acts as f64);
        let us = |s: f64| s * 1e6 / acts as f64;
        println!(
            "segs {} blocks {blocks} actions {acts} threads {threads} | whole {:.2} s = {:.1} us/action ({:.0} blocks/s) | decompress {:.1} us | agree {:.1} us | filter-with-epks {:.1} us (rest {:.1} us) | hits {hits} n {n}",
            probes.len(), whole, us(whole), blocks as f64 / whole, us(dec), us(agr), us(with_epk), us(with_epk - agr)
        );
    });
}
