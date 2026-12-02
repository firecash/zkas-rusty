//! Test helper: does each prepared bundle root to the node tree at the block it names?
//!   bundle_anchor <gateway url> <prepare response json>...
fn main() {
    let a: Vec<String> = std::env::args().collect();
    for p in &a[2..] {
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
        let b = hex::decode(v["bundle_hex"].as_str().unwrap()).unwrap();
        let bundle = kaspa_shielded_core::bundle::ShieldedBundle::from_bytes_at(&b, true).expect("bundle");
        let block = hex::encode(bundle.anchor_block.expect("anchor block"));
        let out = std::process::Command::new("curl").args(["-s", "-m", "30", &format!("{}/tree?block={block}", a[1])]).output().unwrap();
        let t: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let h = |s: &str| -> [u8; 32] { hex::decode(s).unwrap().try_into().unwrap() };
        let fs = kaspa_shielded_core::tree::FrontierState {
            size: t["size"].as_u64().unwrap(),
            leaf: Some(h(t["leaf"].as_str().unwrap())),
            ommers: t["ommers"].as_array().unwrap().iter().map(|o| h(o.as_str().unwrap())).collect(),
        };
        let root = kaspa_shielded_core::slices::anchor_root(&fs).unwrap().to_bytes();
        println!("{p}: anchor block {block} ({} leaves): bundle anchor {} node root {} -> {}", fs.size, hex::encode(bundle.anchor), hex::encode(root), if root == bundle.anchor { "MATCH" } else { "DIFFERENT" });
    }
}
