use std::io::Read;

use zkas_sdk::SoftwareSigner;

/// Print the full viewing key (hex) of the seed read from standard input: what a wallet service
/// is given to watch a wallet and to prove its payments and ballots. It grants viewing, not spending.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut seed_hex = String::new();
    std::io::stdin().read_to_string(&mut seed_hex)?;
    let seed: [u8; 32] = hex::decode(seed_hex.trim())?.try_into().map_err(|_| "seed must be exactly 32 bytes")?;
    println!("{}", hex::encode(SoftwareSigner::new(seed)?.full_viewing_key()));
    Ok(())
}
