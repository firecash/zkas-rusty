use std::{env, fs, io::Read};

use kaspa_shielded_core::vote::Poll;
use zkas_sdk::{BallotIntent, NetworkConfig, PreparedBallotEnvelope, SoftwareSigner};

/// Sign a prepared ballot (the `prepared_ballot` object of walletd's `/api/vote/prepare`) on the
/// machine that holds the seed. The seed is read from standard input.
///
/// The poll and the choice named on the command line are what the user approved: the signer
/// refuses an envelope for any other poll or choice, and signs only under that poll's own
/// domain, which no chain accepts as a payment.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();
    if !(4..=6).contains(&args.len()) {
        return Err("usage: sign_prepared_ballot <prepared_ballot.json> <poll-hex> <choice-index> [network-genesis-hex] [salt-hex] < seed-hex".into());
    }
    let wire: PreparedBallotEnvelope = serde_json::from_slice(&fs::read(&args[1])?)?;
    let prepared = wire.to_typed()?;
    let poll = Poll::from_bytes(&hex::decode(args[2].trim())?)?;
    // A sealed poll: the salt that seals the choice, as the device made it for `/api/vote/prepare`.
    let salt: Option<[u8; 32]> = match args.get(5) {
        Some(s) => Some(hex::decode(s.trim())?.try_into().map_err(|_| "the salt must be exactly 32 bytes")?),
        None => None,
    };
    let intent = BallotIntent { poll_id: poll.id(), choice: args[3].parse()?, salt };
    // Trusted configuration, never taken from the envelope: mainnet unless stated.
    let network: [u8; 32] = match args.get(4) {
        Some(g) => hex::decode(g.trim())?.try_into().map_err(|_| "the genesis must be exactly 32 bytes")?,
        None => NetworkConfig::mainnet().genesis,
    };
    let mut seed_hex = String::new();
    std::io::stdin().read_to_string(&mut seed_hex)?;
    let seed: [u8; 32] = hex::decode(seed_hex.trim())?.try_into().map_err(|_| "seed must be exactly 32 bytes")?;
    let authorization = SoftwareSigner::new(seed)?.sign_ballot(&network, &intent, &prepared)?;
    eprintln!("signed a ballot of {} sompi for {:?}", authorization.weight, poll.choices[intent.choice as usize]);
    for signature in authorization.signatures {
        println!("{}:{}", signature.action_index, hex::encode(signature.signature));
    }
    Ok(())
}
