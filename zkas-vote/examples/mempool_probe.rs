//! Diagnostic: print what waits in a node's mempool, once or every few seconds.
//!
//!   cargo run --release -p zkas-vote --example mempool_probe -- 127.0.0.1:16810 [interval_secs]
//!
//! Per entry: transaction id, whether the node holds it as an orphan, its fee, payload size, and
//! for a shielded transaction its action count and whether it addresses the ballot box.
use kaspa_consensus_core::tx::{TX_VERSION_SHIELDED, Transaction};
use kaspa_grpc_client::GrpcClient;
use kaspa_rpc_core::{api::rpc::RpcApi, notify::mode::NotificationMode};
use kaspa_shielded_core::bundle::ShieldedBundle;
use kaspa_shielded_core::vote::BoxMessage;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let address = args.get(1).cloned().unwrap_or_else(|| "127.0.0.1:16810".into());
    let interval: Option<u64> = args.get(2).and_then(|s| s.parse().ok());
    let client =
        GrpcClient::connect_with_args(NotificationMode::Direct, format!("grpc://{address}"), None, true, None, false, Some(500_000), Default::default())
            .await?;
    loop {
        let dag = client.get_block_dag_info().await?;
        let entries = client.get_mempool_entries(true, false).await?;
        println!("daa {} mempool {}", dag.virtual_daa_score, entries.len());
        for e in &entries {
            let id = Transaction::try_from(e.transaction.clone()).map(|t| t.id().to_string()).unwrap_or_else(|_| "?".into());
            let mut what = String::new();
            if e.transaction.version == TX_VERSION_SHIELDED
                && let Ok(b) = ShieldedBundle::from_bytes(&e.transaction.payload)
            {
                let kind = match BoxMessage::read(&b) {
                    Some(Ok(m)) => format!("box {:?}", m.kind),
                    Some(Err(_)) => "box unreadable".into(),
                    None => "payment".into(),
                };
                what = format!(" actions {} {kind}", b.actions.len());
            }
            println!("  {id} orphan {} fee {} bytes {}{what}", e.is_orphan, e.fee, e.transaction.payload.len());
        }
        match interval {
            Some(s) => tokio::time::sleep(std::time::Duration::from_secs(s.max(1))).await,
            None => return Ok(()),
        }
    }
}
