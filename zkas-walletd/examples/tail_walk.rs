//! Operator probe: walk GetShieldedBlocks pages from a block to the tip and print each page's
//! size and timing (what a wallet reading the unpublished tail pulls). No key material.
//!   tail_walk <grpc://host:port> <low_hash> [limit]
use kaspa_grpc_client::GrpcClient;
use kaspa_rpc_core::api::rpc::RpcApi;
use kaspa_rpc_core::RpcHash;
use std::str::FromStr;

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let client = GrpcClient::connect(a[0].clone()).await.expect("connect");
    let mut low = RpcHash::from_str(&a[1]).expect("hash");
    let limit: u64 = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(1000);
    loop {
        let t = std::time::Instant::now();
        let p = client.get_shielded_blocks(low, limit).await.expect("page");
        let ms = t.elapsed().as_millis();
        let acts: usize = p.blocks.iter().map(|b| b.accepted_actions.iter().map(|x| x.len()).sum::<usize>()).sum();
        let cb: usize = p.blocks.iter().map(|b| b.coinbase_outputs.iter().map(|o| o.script_public_key.len() + 48).sum::<usize>()).sum();
        let big = p.blocks.iter().map(|b| b.accepted_actions.iter().map(|x| x.len()).sum::<usize>()).max().unwrap_or(0);
        let ncb: usize = p.blocks.iter().map(|b| b.coinbase_outputs.len()).sum();
        let bytes = acts + cb + p.blocks.len() * 120;
        println!(
            "daa {}..{} blocks {} actions {} cb_outputs {} ~{} KB biggest block {} KB {} ms sink_blue {}",
            p.blocks.first().map_or(0, |b| b.daa_score),
            p.blocks.last().map_or(0, |b| b.daa_score),
            p.blocks.len(),
            acts / 148,
            ncb,
            bytes / 1024,
            big / 1024,
            ms,
            p.sink_blue_score
        );
        if (p.blocks.len() as u64) < limit {
            break;
        }
        low = p.blocks.last().unwrap().hash;
    }
}
