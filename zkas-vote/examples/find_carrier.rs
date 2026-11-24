//! Diagnostic: where the chain accepted given transactions, and what ballot-box message each carries.
//!
//!   cargo run --release -p zkas-vote --example find_carrier -- 127.0.0.1:16810 FROM_DAA TXID [TXID...]
//!
//! Walks the selected chain from the last block below FROM_DAA and prints, for each transaction id
//! found among the accepted transactions, the accepting block's DAA score and its place in the block.
use kaspa_grpc_client::GrpcClient;
use kaspa_rpc_core::{GetShieldedTreeStateRequest, api::rpc::RpcApi, notify::mode::NotificationMode};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        return Err("usage: find_carrier HOST:PORT FROM_DAA TXID [TXID...]".into());
    }
    let from: u64 = args[2].parse()?;
    let wanted: Vec<String> = args[3..].iter().map(|s| s.to_lowercase()).collect();
    let client =
        GrpcClient::connect_with_args(NotificationMode::Direct, format!("grpc://{}", args[1]), None, true, None, false, Some(500_000), Default::default())
            .await?;
    let req = GetShieldedTreeStateRequest { block_hash: None, below_daa_score: Some(from) };
    let mut low = client.get_shielded_tree_state_call(None, req).await?.block_hash;
    let mut found = 0;
    loop {
        let page = client.get_shielded_blocks(low, 1000).await?;
        let Some(last) = page.blocks.last() else { break };
        low = last.hash;
        for b in &page.blocks {
            for (i, t) in b.accepted_txids.iter().enumerate() {
                let id = t.to_string();
                if wanted.contains(&id) {
                    println!("{id} accepted by chain block daa {} blue {} (transaction {} of {})", b.daa_score, b.blue_score, i + 1, b.accepted_txids.len());
                    found += 1;
                }
            }
        }
        if found == wanted.len() {
            break;
        }
    }
    if found < wanted.len() {
        println!("{} of {} not found on the selected chain from daa {from}", wanted.len() - found, wanted.len());
    }
    Ok(())
}
