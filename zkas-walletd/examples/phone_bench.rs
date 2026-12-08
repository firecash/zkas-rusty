// Runs the wallet engine with EXACTLY the configuration walletd-mobile `start` uses (ResourceLimits::device_engine)
// (zkas-signer walletd-mobile/src/lib.rs: rc32 @3475559d, plus device_cpus/set_scan_threads from integ). Bench only.
//   phone_bench <node host:port> <listen port> <wallet dir>
// Env: NETWORK (default mainnet). CHAIN_FILES unset = the phone default (default_for_node(node)); "" = off (Fast sync off);
//      anything else = that URL/dir. MEM_BUDGET_MB = the Android memory class (0 = unknown).
use std::net::SocketAddr;
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (node, port, dir) = (a[1].clone(), a[2].parse::<u16>().unwrap(), a[3].clone());
    kaspa_core::log::try_init_logger(&std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into()));
    // As walletd-mobile start() (zkas-signer integ): every core the device has, and the scan pool
    // sized to it. PHONE_CORES pins it for a bench run under taskset (device_cpus() would count
    // the whole box).
    let cores = std::env::var("PHONE_CORES").ok().and_then(|v| v.parse::<usize>().ok()).unwrap_or_else(zkas_walletd::device_cpus);
    zkas_walletd::set_scan_threads(cores);
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(cores.max(2)).enable_all().build().unwrap();
    let budget: u32 = std::env::var("MEM_BUDGET_MB").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
    let mut r = zkas_walletd::ResourceLimits::device_engine(cores, budget);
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
        // NETWORK=devnet for a private devnet run (the phone itself is mainnet only).
        network: std::env::var("NETWORK").unwrap_or_else(|_| "mainnet".to_string()),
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
        // The app's calls, for a bench run: SIGUSR1 = resumed() (onResume), SIGUSR2 = release_memory()
        // (onTrimMemory).
        tokio::spawn(async {
            let mut usr1 = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined1()).unwrap();
            let mut usr2 = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined2()).unwrap();
            loop {
                tokio::select! {
                    _ = usr1.recv() => zkas_walletd::resumed(),
                    _ = usr2.recv() => { let _ = zkas_walletd::release_memory(); }
                }
            }
        });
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
