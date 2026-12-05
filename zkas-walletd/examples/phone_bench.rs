// Runs the wallet engine with EXACTLY the configuration walletd-mobile `start` uses
// (zkas-signer walletd-mobile/src/lib.rs @3475559d, the rc32 phone engine). Bench only.
//   phone_bench <node host:port> <listen port> <wallet dir>
// Env: CHAIN_FILES unset = the phone default (default_for_node(node)); "" = off (Fast sync off);
//      anything else = that URL/dir. MEM_BUDGET_MB = the Android memory class (0 = unknown).
use std::net::SocketAddr;
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (node, port, dir) = (a[1].clone(), a[2].parse::<u16>().unwrap(), a[3].clone());
    kaspa_core::log::try_init_logger(&std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into()));
    let cores = std::thread::available_parallelism().map(|c| c.get()).unwrap_or(2);
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(cores.max(2)).enable_all().build().unwrap();
    let mut r = zkas_walletd::ResourceLimits::default();
    r.page_decode_threads = cores.max(1);
    r.sync_wallets = 1;
    r.load_wallets = 1;
    let budget: u32 = std::env::var("MEM_BUDGET_MB").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
    r.max_resident_wallets = if budget > 0 { ((budget / 2) / 192).max(1) as usize } else { 2 };
    r.warm_wallets = 1;
    r.prefetch_depth = 8;
    r.page_cache_ttl_secs = 60;
    r.page_cache_entries = r.prefetch_depth + 2;
    r.max_full_scan_blocks = Some(1_500_000);
    r.chain_files = match std::env::var("CHAIN_FILES") {
        Err(_) => zkas_walletd::chain_files::default_for_node(&node),
        Ok(v) if v.is_empty() => None,
        Ok(v) => Some(v),
    };
    let listen: SocketAddr = ([127, 0, 0, 1], port).into();
    eprintln!("phone_bench: cores={cores} node={node} chain_files={:?}", r.chain_files);
    let cfg = zkas_walletd::Config {
        rpc_server: node,
        listen,
        wallet_dir: dir,
        network: "mainnet".to_string(),
        allow_origin: vec!["http://localhost".into(), "https://localhost".into(), "capacitor://localhost".into()],
        allow_default_token: false,
        enable_multiparty: false,
        wallet_secret: None,
        tls: None,
        require_bearer: None,
        allow_custodial: true,
        max_concurrent_proves: 1,
        build_shared_tree: false,
        auto_consolidate: None,
        resources: r,
        idle_timeout: None,
        node_socks_proxy: None,
    };
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    rt.block_on(async move {
        let mut serve = tokio::spawn(zkas_walletd::serve(cfg, rx));
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
        tokio::select! {
            _ = &mut serve => return,
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
        let _ = tx.send(());
        let _ = tokio::time::timeout(std::time::Duration::from_secs(60), serve).await;
        eprintln!("phone_bench: stopped");
    });
}
