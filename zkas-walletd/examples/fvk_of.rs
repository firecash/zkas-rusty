// fvk_of <seed hex>: the 96-byte full viewing key hex the app registers for that seed (bench only).
fn main() {
    let s = std::env::args().nth(1).expect("seed hex");
    let b: Vec<u8> = (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect();
    let seed: [u8; 32] = b.try_into().expect("32 bytes");
    let f = kaspa_shielded_core::wallet::fvk_bytes_from_seed(seed).expect("valid seed");
    println!("{}", f.iter().map(|x| format!("{x:02x}")).collect::<String>());
}
