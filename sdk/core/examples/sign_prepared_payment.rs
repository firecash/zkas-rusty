use std::{env, fs, str::FromStr};

use zkas_sdk::{NetworkConfig, PaymentIntent, PreparedPaymentEnvelope, ShieldedAddress, SoftwareSigner};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();
    if args.len() != 6 && args.len() != 7 {
        return Err("usage: sign_prepared_payment <prepared.json> <seed-hex> <recipient> <amount-sompi> <max-fee-sompi> [network-genesis-hex]".into());
    }
    let wire: PreparedPaymentEnvelope = serde_json::from_slice(&fs::read(&args[1])?)?;
    let prepared = wire.to_typed()?;
    // The envelope carries the prover's CLAIMED intent for display; what gets
    // signed is bounded by what the user states here: recipient, exact amount,
    // and a fee ceiling. The signer reads the real fee from the bundle and
    // refuses anything above the ceiling.
    let seed: [u8; 32] = hex::decode(&args[2])?.try_into().map_err(|_| "seed must be exactly 32 bytes")?;
    let recipient = ShieldedAddress::from_str(&args[3])?;
    let intent = PaymentIntent { recipient: recipient.raw(), amount: args[4].parse()?, max_fee: args[5].parse()? };
    // Trusted configuration, never taken from the envelope: mainnet unless stated (a test network).
    let network: [u8; 32] = match args.get(6) {
        Some(g) => hex::decode(g.trim())?.try_into().map_err(|_| "the genesis must be exactly 32 bytes")?,
        None => NetworkConfig::mainnet().genesis,
    };
    let signatures = SoftwareSigner::new(seed)?.verify_and_sign(&network, &intent, &prepared)?;
    for signature in signatures {
        println!("{}:{}", signature.action_index, hex::encode(signature.signature));
    }
    Ok(())
}
