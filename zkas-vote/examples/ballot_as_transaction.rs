//! Check on a live network that a ballot can never be mined as a payment:
//!   ballot_as_transaction <host:port> <ballot-file>
//! Wraps the ballot's bundle in the canonical shielded transaction and submits it. The node must
//! refuse it (the bundle is signed for a poll's domain, not the chain's). Exits 0 when refused.
use kaspa_grpc_client::GrpcClient;
use kaspa_rpc_core::{RpcTransaction, api::rpc::RpcApi, notify::mode::NotificationMode};
use kaspa_shielded_wallet::payment_tx;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [server, file] = args.as_slice() else {
        eprintln!("usage: ballot_as_transaction <host:port> <ballot-file>");
        std::process::exit(2);
    };
    let body = zkas_vote::unhex(&std::fs::read_to_string(file).expect("read the ballot file")).expect("the ballot file is hex");
    // A ballot body is the choice byte, then the bundle.
    let tx = payment_tx(body[1..].to_vec());
    let client = GrpcClient::connect_with_args(NotificationMode::Direct, format!("grpc://{server}"), None, true, None, false, Some(500_000), Default::default())
        .await
        .expect("connect");
    match client.submit_transaction(RpcTransaction::from(&tx), false).await {
        Ok(id) => {
            println!("ACCEPTED as transaction {id}: a ballot must never be a valid payment");
            std::process::exit(1);
        }
        Err(e) => println!("refused, as it must be: {e}"),
    }
}
