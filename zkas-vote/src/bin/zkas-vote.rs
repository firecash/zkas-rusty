//! `zkas-vote`: coin-holder voting from the command line, against any node.
//!
//!   zkas-vote snapshot --below-daa N           facts of the last chain block below N
//!   zkas-vote intent ... --target-daa N        announce a poll before its snapshot exists
//!   zkas-vote create ...                       define a poll (any setup), print it as hex
//!   zkas-vote show --poll HEX                  decode a poll and check it against the node
//!   zkas-vote announce --poll HEX              publish the definition on chain
//!   zkas-vote polls --since-daa N              polls announced on chain
//!   zkas-vote weight --poll HEX                what this wallet may vote with
//!   zkas-vote cast --poll HEX --choice yes     build ballots and post them
//!   zkas-vote post --ballot FILE               post a ballot someone else built
//!   zkas-vote reveal --poll HEX --reveal FILE  open sealed ballots after the close
//!   zkas-vote tally --poll HEX                 count
//!
//!   zkas-vote roll-create ...                  define a voter roll (snapshot, registration, lock)
//!   zkas-vote roll-intent ... --target-daa N   announce a roll before its snapshot exists
//!   zkas-vote roll-show --roll HEX             decode a roll and check it
//!   zkas-vote roll-announce --roll HEX         publish the roll on chain
//!   zkas-vote register --roll HEX              register this wallet's coins on the roll
//!   zkas-vote pool --roll HEX                  the roll's pool: registrations, facts, records
//!   zkas-vote vote-address --roll HEX          this wallet's vote address on the roll
//!   zkas-vote delegate --roll HEX --to ADDR    pay pool notes to another holder's vote address
//!
//!   zkas-vote serve --polls-dir DIR            running tally over HTTP, optional ballot relay
//!
//! A wallet seed is read from standard input (`--seed-stdin`), never from the command line.

use std::io::Read;

use clap::{Args, Parser, Subcommand};
use kaspa_shielded_core::vote::{BoxMessage, Hold, Intent, NEVER, Offered, Poll, Reveal, Setup, Standing, ballot_id};
use kaspa_shielded_core::vote_roll::{Roll, build_registration, build_transfer, is_standard_size, records_to_bytes, vote_seed};
use zkas_vote::{Node, Snapshot, SpentSet, hex, pool_view, unhex};

#[derive(Parser, Debug)]
#[command(name = "zkas-vote", about = "ZKas coin-holder voting: polls, rolls, ballots and the tally, against any node")]
struct Cli {
    /// Node gRPC endpoint (host:port).
    #[arg(short = 's', long, default_value = "127.0.0.1:16810", global = true)]
    rpc_server: String,
    /// Keep replayed wallet states in this directory and start later commands from them (without
    /// it every command replays its wallet from the start of the chain). The files hold the
    /// wallet's notes, no key: keep the directory private.
    #[arg(long, global = true)]
    wallet_cache: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

/// What a poll asks and how it runs: everything but its snapshot facts.
#[derive(Args, Debug, Clone)]
struct PollSpec {
    #[arg(long)]
    title: String,
    /// One per option, in order (2 to 32).
    #[arg(long = "choice", required = true)]
    choices: Vec<String>,
    /// First DAA score at which a posted ballot counts.
    #[arg(long)]
    open_daa: u64,
    /// Last DAA score at which a posted ballot counts. Leave out with --never.
    #[arg(long)]
    close_daa: Option<u64>,
    /// The poll never closes: it is counted for as long as anyone counts it.
    #[arg(long)]
    never: bool,
    /// How long voted coins must stay unspent for their ballot to count: `none` (default),
    /// `close` (until the close), `daa:N` (until DAA score N), `unspent` (for as long as the poll
    /// runs: the count is always the weight of coins still unspent).
    #[arg(long, default_value = "none")]
    hold: String,
    /// A later ballot of the same coins replaces the earlier one (otherwise the first wins).
    #[arg(long)]
    revote: bool,
    /// Ballots may be anchored at any checkpoint block after the snapshot, so coins received
    /// after it vote too. Needs --hold unspent.
    #[arg(long)]
    any_anchor: bool,
    /// Sealed ballots: choices stay hidden until reveals, which count up to this DAA score
    /// (after the close).
    #[arg(long)]
    sealed_reveal_until: Option<u64>,
    /// Smallest ballot weight counted, in sompi.
    #[arg(long, default_value_t = 1)]
    min_weight: u64,
    /// The result stands only if at least this much weight is counted over all choices, in sompi.
    #[arg(long, default_value_t = 0)]
    quorum_sompi: u64,
    /// File holding the full proposal text; its hash goes into the poll.
    #[arg(long)]
    text: Option<String>,
}

/// What a roll asks: everything but its snapshot facts.
#[derive(Args, Debug, Clone)]
struct RollSpec {
    #[arg(long)]
    title: String,
    /// First DAA score at which a registration counts.
    #[arg(long)]
    register_open: u64,
    /// Last DAA score at which a registration counts.
    #[arg(long)]
    register_close: u64,
    /// Registered coins must stay unspent through this DAA score. Leave out for a roll without a
    /// lock before its pool forms.
    #[arg(long)]
    lock_until: Option<u64>,
    /// Fix the pool when it forms. By default a roll is standing: each poll's pool holds only the
    /// registrations whose coins are still unspent at the poll's pool block, so weight cannot be
    /// sold and still voted.
    #[arg(long)]
    fixed_pool: bool,
    /// Let pool notes be passed on after the pool forms (delegation). Implies --fixed-pool: a
    /// note passed on cannot be dropped with the registration it came from. A pool note that can
    /// be passed on can also be sold: votes become a market.
    #[arg(long)]
    allow_delegation: bool,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Print the facts of the last selected-chain block strictly below a DAA score.
    Snapshot {
        #[arg(long)]
        below_daa: u64,
    },
    /// Announce a poll before its snapshot exists. The snapshot will be the first checkpoint
    /// chain block at or after `--target-daa`; `create --snapshot-at-or-after` with the same
    /// arguments then gives the poll this intent names. Posted with the wallet on stdin, or
    /// printed only (`--print`).
    Intent {
        #[command(flatten)]
        spec: PollSpec,
        #[arg(long)]
        target_daa: u64,
        #[arg(long)]
        seed_stdin: bool,
        #[arg(long)]
        print: bool,
    },
    /// Define a poll. Its snapshot is, by default, the last checkpoint chain block (a DAA score
    /// that is a multiple of 1,000) strictly below `--snapshot-below-daa`: every node that ran
    /// through it keeps its tree, so pruned nodes can check the poll too. With a roll (`--roll`),
    /// the poll is voted from the roll's pool, as it stands at the last chain block below
    /// `--pool-below-daa`. Prints the definition as hex (the form every other command takes).
    Create {
        #[command(flatten)]
        spec: PollSpec,
        #[arg(long)]
        snapshot_below_daa: Option<u64>,
        /// The first checkpoint chain block at or after this score (what an intent names).
        #[arg(long)]
        snapshot_at_or_after: Option<u64>,
        /// Take the last chain block below `--snapshot-below-daa` even if it is not a checkpoint.
        #[arg(long)]
        any_block: bool,
        /// A roll (hex, or `@file`): the poll is voted from its pool.
        #[arg(long)]
        roll: Option<String>,
        #[arg(long)]
        pool_below_daa: Option<u64>,
        /// The roll's spent set file (`roll-create --spent-out`), to build its pool without a
        /// replay from genesis.
        #[arg(long)]
        roll_spent_file: Option<String>,
        /// Also write the snapshot's spent set here (32 bytes per nullifier).
        #[arg(long)]
        spent_out: Option<String>,
    },
    /// Decode a poll and check its snapshot against the node.
    Show {
        /// Poll definition as hex, or `@file` holding the hex.
        #[arg(long)]
        poll: String,
        /// Look for the poll's intent from this DAA score on.
        #[arg(long)]
        intent_since_daa: Option<u64>,
    },
    /// Publish a poll definition on chain so wallets can find it. Paid by the wallet on stdin.
    Announce {
        #[arg(long)]
        poll: String,
        #[arg(long)]
        seed_stdin: bool,
        /// Pay at least this fee, in sompi, on the announcement (never less than the relay
        /// minimum). Services that list polls announced on chain take only announcements that
        /// paid their price (`serve --announced-min-fee`); the fee goes to miners.
        #[arg(long, default_value_t = 0)]
        fee_sompi: u64,
        /// Also publish the poll's full proposal text (the file whose hash the poll carries, at
        /// most about 18 KB), so that readers who found the poll on chain can read it.
        #[arg(long)]
        text: Option<String>,
    },
    /// List the polls announced on chain since a DAA score.
    Polls {
        #[arg(long)]
        since_daa: u64,
    },
    /// Show what the wallet on stdin held at the poll's snapshot.
    Weight {
        #[arg(long)]
        poll: String,
        #[arg(long)]
        seed_stdin: bool,
    },
    /// Vote: build ballots from the wallet's notes (or, for a roll poll, its pool notes) and post
    /// them. For a sealed poll each ballot's reveal is written to `<reveals>.<n>.reveal`.
    Cast {
        #[arg(long)]
        poll: String,
        /// The option to vote for: its label or its number (from 0).
        #[arg(long)]
        choice: String,
        #[arg(long)]
        seed_stdin: bool,
        /// Most ballots to build. One ballot votes with up to 4 notes, largest first, and costs
        /// one carrier fee. In a poll voted from a roll's pool each note votes in a ballot of its
        /// own, so there this counts four notes (four ballots) each.
        #[arg(long, default_value_t = 1)]
        ballots: usize,
        /// Leave out notes below this value (sompi).
        #[arg(long, default_value_t = 0)]
        min_note: u64,
        /// Do not post; write each ballot as hex to `<PREFIX>.<n>.ballot` for someone else to post.
        #[arg(long)]
        out: Option<String>,
        /// Sealed polls: where the reveals go (`<REVEALS>.<n>.reveal`). Default: the poll id.
        #[arg(long)]
        reveals: Option<String>,
        /// Roll polls: the roll (hex or `@file`).
        #[arg(long)]
        roll: Option<String>,
        #[arg(long)]
        roll_spent_file: Option<String>,
        /// Vote the smallest notes first (default: the largest).
        #[arg(long)]
        smallest_first: bool,
        /// Let the carrier's fee be paid with a coin the vote depends on. For tests of the hold
        /// rule only: in a poll that holds its coins this takes the ballot out.
        #[arg(long, hide = true)]
        fee_from_voted: bool,
        /// A poll voted from a roll's pool: also vote pool notes of odd sizes (the remainder of a
        /// registration split into standard sizes). Its size can point at this wallet.
        #[arg(long)]
        with_remainder: bool,
    },
    /// Post ballots built elsewhere (files written by `cast --out`). Paid by the wallet on stdin.
    Post {
        #[arg(long)]
        poll: String,
        #[arg(long = "ballot", required = true)]
        ballots: Vec<String>,
        #[arg(long)]
        seed_stdin: bool,
    },
    /// Open sealed ballots: publish their reveals (files written by `cast`), many per carrier.
    Reveal {
        #[arg(long)]
        poll: String,
        #[arg(long = "reveal", required = true)]
        reveals: Vec<String>,
        #[arg(long)]
        seed_stdin: bool,
    },
    /// Serve the running tally of every poll listed in a directory, and optionally relay ballots.
    Serve {
        #[arg(long, default_value = "127.0.0.1:8610")]
        listen: std::net::SocketAddr,
        /// Directory of `<name>.poll` files (poll definitions as hex) and `<name>.roll` files.
        /// Spent-set caches are kept here too.
        #[arg(long)]
        polls_dir: String,
        /// Seconds between passes over the chain.
        #[arg(long, default_value_t = 15)]
        tick_secs: u64,
        /// Relay ballots, paying from the wallet whose 64-hex-character seed is in this file.
        #[arg(long)]
        relay_seed_file: Option<String>,
        /// Smallest ballot weight the relay pays for, in sompi.
        #[arg(long, default_value_t = 100_000_000)]
        relay_min_weight: u64,
        /// Most ballots the relay pays for per poll.
        #[arg(long, default_value_t = 10_000)]
        relay_max_per_poll: u64,
        /// List polls whose snapshot this node cannot check (it no longer keeps that block's
        /// tree). Only after checking them on an archival node (`zkas-vote show`): a poll with a
        /// false snapshot root would count forged ballots.
        #[arg(long)]
        list_unchecked: bool,
        /// List only polls announced before their snapshot: an intent for the definition, the
        /// earliest one, accepted in the N days of blocks before the snapshot (`intent`). A poll
        /// without one could have had its snapshot picked after the fact.
        #[arg(long)]
        require_intent_days: Option<u64>,
        /// Also list the polls and rolls announced on chain (`announce`, `roll-announce`) at or
        /// after this DAA score, so that nobody has to ask the operator to list a poll. Each is
        /// checked like a file in the directory. Use with `--require-intent-days` and
        /// `--announced-min-weight` to keep made-up polls out of the list.
        #[arg(long)]
        list_announced_since_daa: Option<u64>,
        /// A poll taken from the chain is shown in the list once ballots of at least this weight,
        /// in sompi, stand in it: holders second it by voting, which a wallet can do with the
        /// poll's id.
        #[arg(long, default_value_t = 0)]
        announced_min_weight: u64,
        /// Most polls and rolls taken from the chain.
        #[arg(long, default_value_t = 200)]
        announced_max: usize,
        /// Take an announcement only if its carrier paid a fee of at least this, in sompi
        /// (default 1 ZKAS). Each poll taken costs this service a count, and for a new snapshot a
        /// replay of the spent set: the price is what keeps made-up polls from using that up.
        #[arg(long, default_value_t = 100_000_000)]
        announced_min_fee: u64,
        /// Offer a snapshot to make polls at (`GET /snapshot`), taken anew once the chain is this
        /// many DAA further. Needs a node that serves history from genesis. Wallets make polls
        /// from it; with --list-announced-since-daa this service then lists them.
        #[arg(long)]
        offer_snapshots_every_daa: Option<u64>,
        /// How deep the offered snapshot block is (default: the finality depth).
        #[arg(long)]
        snapshot_depth: Option<u64>,
    },
    /// Count the poll. Needs the block bodies of the poll's window, and the snapshot's spent
    /// set: from `--spent-file`, else rebuilt from a node that serves history from genesis.
    Tally {
        #[arg(long)]
        poll: String,
        /// The snapshot's spent set (32 bytes per nullifier), from `create --spent-out` or from
        /// anyone: it is used only if it is exactly the set the poll names. Written here after a
        /// rebuild. For a roll poll, the roll's.
        #[arg(long)]
        spent_file: Option<String>,
        /// Roll polls: the roll (hex or `@file`).
        #[arg(long)]
        roll: Option<String>,
        /// Keep the carrier bodies read here, and read them from here first.
        #[arg(long)]
        archive: Option<String>,
        /// List every ballot.
        #[arg(long)]
        verbose: bool,
    },
    /// Define a voter roll: a snapshot (as for a poll), a registration window and a lock.
    RollCreate {
        #[command(flatten)]
        spec: RollSpec,
        #[arg(long)]
        snapshot_below_daa: Option<u64>,
        #[arg(long)]
        snapshot_at_or_after: Option<u64>,
        #[arg(long)]
        spent_out: Option<String>,
    },
    /// Announce a roll before its snapshot exists (see `intent`).
    RollIntent {
        #[command(flatten)]
        spec: RollSpec,
        #[arg(long)]
        target_daa: u64,
        #[arg(long)]
        seed_stdin: bool,
        #[arg(long)]
        print: bool,
    },
    /// Decode a roll and check it against the node.
    RollShow {
        #[arg(long)]
        roll: String,
        #[arg(long)]
        intent_since_daa: Option<u64>,
    },
    /// Publish a roll on chain. Paid by the wallet on stdin.
    RollAnnounce {
        #[arg(long)]
        roll: String,
        #[arg(long)]
        seed_stdin: bool,
        /// As for `announce`.
        #[arg(long, default_value_t = 0)]
        fee_sompi: u64,
    },
    /// Register the coins the wallet on stdin held at the roll's snapshot: up to 4 coins per
    /// registration, each paid whole into the pool to the wallet's vote key for this roll.
    Register {
        #[arg(long)]
        roll: String,
        #[arg(long)]
        seed_stdin: bool,
        /// Most registrations to post.
        #[arg(long, default_value_t = 1)]
        registrations: usize,
        /// Leave out coins below this value (sompi).
        #[arg(long, default_value_t = 0)]
        min_note: u64,
        /// Split each registration into up to this many pool notes (1 to 4): standard sizes (1, 2
        /// or 5 times a power of ten), the remainder last. More
        /// notes hide a holding better from someone who knows its total; each votes separately.
        #[arg(long, default_value_t = 1)]
        notes: usize,
        /// Register the smallest coins first (default: the largest).
        #[arg(long)]
        smallest_first: bool,
        /// Let the carrier's fee be paid with a registered coin. For tests of the lock only: it
        /// drops the registration.
        #[arg(long, hide = true)]
        fee_from_registered: bool,
    },
    /// The roll's pool, built from the chain: registrations counted, dropped and refused, and the
    /// facts at the last chain block below `--below-daa` (or the tip).
    Pool {
        #[arg(long)]
        roll: String,
        #[arg(long)]
        spent_file: Option<String>,
        #[arg(long)]
        below_daa: Option<u64>,
        /// Write the pool's records here: what a voter replays to build its witnesses.
        #[arg(long)]
        records_out: Option<String>,
    },
    /// Print the wallet's vote address on a roll (raw hex): what another holder pays a
    /// delegation to.
    VoteAddress {
        #[arg(long)]
        roll: String,
        #[arg(long)]
        seed_stdin: bool,
    },
    /// Delegate: pay this wallet's pool notes on a roll to another holder's vote address. The
    /// delegate votes with them in polls taken after the transfer is accepted.
    Delegate {
        #[arg(long)]
        roll: String,
        /// The delegate's vote address (raw hex, from `vote-address`).
        #[arg(long)]
        to: String,
        #[arg(long)]
        seed_stdin: bool,
        #[arg(long)]
        spent_file: Option<String>,
        /// Write the transfer (hex) to this file instead of posting it, to hand to a vote
        /// service's relay: nothing of this wallet then appears beside it on chain.
        #[arg(long)]
        out: Option<String>,
    },
}

fn fatal(msg: impl AsRef<str>) -> ! {
    eprintln!("error: {}", msg.as_ref());
    std::process::exit(1);
}

fn ok<T>(r: Result<T, String>) -> T {
    r.unwrap_or_else(|e| fatal(e))
}

fn read_hex_arg(arg: &str, what: &str) -> Vec<u8> {
    let text = match arg.strip_prefix('@') {
        Some(path) => std::fs::read_to_string(path).unwrap_or_else(|e| fatal(format!("cannot read {path}: {e}"))),
        None => arg.to_string(),
    };
    unhex(&text).unwrap_or_else(|| fatal(format!("{what} is not hex")))
}

fn read_poll(arg: &str) -> Poll {
    Poll::from_bytes(&read_hex_arg(arg, "--poll")).unwrap_or_else(|e| fatal(format!("--poll: {e}")))
}

fn read_roll(arg: &str) -> Roll {
    Roll::from_bytes(&read_hex_arg(arg, "--roll")).unwrap_or_else(|e| fatal(format!("--roll: {e}")))
}

fn read_seed(seed_stdin: bool) -> [u8; 32] {
    if !seed_stdin {
        fatal("this command needs the wallet seed: pass --seed-stdin and write the 64 hex characters to standard input");
    }
    let mut s = String::new();
    std::io::stdin().read_to_string(&mut s).unwrap_or_else(|e| fatal(format!("cannot read the seed: {e}")));
    unhex(&s).and_then(|v| <[u8; 32]>::try_from(v).ok()).unwrap_or_else(|| fatal("the seed must be 64 hex characters"))
}

fn zkas(sompi: u64) -> String {
    format!("{}.{:08}", sompi / 100_000_000, sompi % 100_000_000)
}

fn hold_text(h: Hold) -> String {
    match h {
        Hold::None => "none: coins are free once the snapshot is taken".into(),
        Hold::UntilClose => "until the close: a ballot whose coins move before it stops counting".into(),
        Hold::UntilDaa(d) => format!("until daa {d}: a ballot whose coins move before it stops counting"),
        Hold::WhileUnspent => "while unspent: the count is always the weight of coins still unspent".into(),
    }
}

fn print_poll(poll: &Poll) {
    println!("poll id:        {}", hex(&poll.id()));
    println!("title:          {}", poll.title);
    for (i, c) in poll.choices.iter().enumerate() {
        println!("choice {i}:       {c}");
    }
    match poll.setup.roll {
        Some(r) => {
            println!("voted from:     the pool of roll {}", hex(&r));
            println!("pool block:     {} (daa {})", hex(&poll.snapshot_block), poll.snapshot_daa);
            println!("pool:           {} leaves, root {}", poll.snapshot_leaves, hex(&poll.snapshot_root));
            println!("pool spent:     {}, set hash {}", poll.snapshot_nullifiers, hex(&poll.snapshot_spent_hash));
        }
        None => {
            println!("snapshot block: {}", hex(&poll.snapshot_block));
            println!("snapshot daa:   {}", poll.snapshot_daa);
            println!("snapshot tree:  {} leaves, root {}", poll.snapshot_leaves, hex(&poll.snapshot_root));
            println!("spent notes:    {}, set hash {}", poll.snapshot_nullifiers, hex(&poll.snapshot_spent_hash));
        }
    }
    if poll.never_closes() {
        println!("window:         from daa {}, never closes", poll.open_daa);
    } else {
        println!("window:         daa {} to {}", poll.open_daa, poll.close_daa);
    }
    println!("hold:           {}", hold_text(poll.setup.hold));
    println!("voting again:   {}", if poll.setup.revote { "the latest ballot of a coin counts" } else { "the first ballot of a coin counts" });
    if poll.setup.any_anchor {
        println!("anchors:        any checkpoint block from the snapshot on (coins received later vote too)");
    }
    match poll.setup.reveal_until {
        Some(r) => println!("ballots:        SEALED until revealed; reveals count up to daa {r}"),
        None => println!("ballots:        open"),
    }
    println!("min weight:     {} ZKAS", zkas(poll.min_weight));
    if poll.setup.quorum > 0 {
        println!("quorum:         the result stands only if {} ZKAS are counted", zkas(poll.setup.quorum));
    }
    println!("text hash:      {}", hex(&poll.text_hash));
}

fn print_roll(roll: &Roll) {
    println!("roll id:        {}", hex(&roll.id()));
    println!("title:          {}", roll.title);
    println!("snapshot block: {}", hex(&roll.snapshot_block));
    println!("snapshot daa:   {}", roll.snapshot_daa);
    println!("snapshot tree:  {} leaves, root {}", roll.snapshot_leaves, hex(&roll.snapshot_root));
    println!("spent notes:    {}, set hash {}", roll.snapshot_nullifiers, hex(&roll.snapshot_spent_hash));
    println!("registration:   daa {} to {}", roll.register_open, roll.register_close);
    if roll.has_lock() {
        println!("lock:           registered coins must stay unspent through daa {}", roll.lock_until);
    } else {
        println!("lock:           none before the pool forms");
    }
    println!("pool forms at:  daa {}", roll.freeze_daa());
    if roll.standing {
        println!("pool:           standing: each poll counts only registrations whose coins are still unspent at its pool block");
    } else {
        println!("pool:           fixed when it forms{}", if roll.delegation { "; pool notes may be passed on (delegation)" } else { "" });
    }
}

/// Refuse to pay for a ballot the poll's window would not count.
async fn require_open(node: &Node, poll: &Poll) {
    let tip = ok(node.tip_daa().await);
    if !poll.is_open_at(tip) {
        fatal(format!("the poll is not open: the chain is at daa {tip}, ballots count from {} to {}", poll.open_daa, poll.close_daa));
    }
}

fn check_line(checked: Result<bool, String>) -> String {
    match checked {
        Ok(true) => "the snapshot matches this node's chain".into(),
        Ok(false) => "NOT CHECKED: this node no longer keeps the snapshot block's tree; check it on an archival node".into(),
        Err(e) => format!("FAILED: {e}"),
    }
}

fn choice_index(poll: &Poll, choice: &str) -> u8 {
    if let Some(i) = poll.choices.iter().position(|c| c == choice) {
        return i as u8;
    }
    match choice.parse::<usize>() {
        Ok(i) if i < poll.choices.len() => i as u8,
        _ => fatal(format!("the poll has no choice {choice:?}; it offers {:?}", poll.choices)),
    }
}

fn text_hash(path: &Option<String>) -> [u8; 32] {
    let Some(path) = path else { return [0u8; 32] };
    let text = std::fs::read(path).unwrap_or_else(|e| fatal(format!("cannot read {path}: {e}")));
    kaspa_shielded_core::vote::text_hash(&text)
}

/// A poll from its spec with blank snapshot facts (what an intent hashes), checked for setup
/// rules that do not depend on the facts.
fn poll_from_spec(spec: &PollSpec, network: [u8; 32]) -> Poll {
    let hold = match spec.hold.as_str() {
        "none" => Hold::None,
        "close" => Hold::UntilClose,
        "unspent" => Hold::WhileUnspent,
        h => match h.strip_prefix("daa:").and_then(|d| d.parse().ok()) {
            Some(d) => Hold::UntilDaa(d),
            None => fatal("--hold is none, close, unspent or daa:N"),
        },
    };
    let close_daa = match (spec.never, spec.close_daa) {
        (true, None) => NEVER,
        (false, Some(c)) => c,
        _ => fatal("give exactly one of --close-daa and --never"),
    };
    Poll {
        network,
        snapshot_block: [0; 32],
        snapshot_daa: 0,
        snapshot_leaves: 0,
        snapshot_root: [0; 32],
        snapshot_nullifiers: 0,
        snapshot_spent_hash: [0; 32],
        open_daa: spec.open_daa,
        close_daa,
        min_weight: spec.min_weight,
        text_hash: text_hash(&spec.text),
        title: spec.title.clone(),
        choices: spec.choices.clone(),
        setup: Setup { revote: spec.revote, hold, any_anchor: spec.any_anchor, reveal_until: spec.sealed_reveal_until, roll: None, quorum: spec.quorum_sompi },
    }
}

fn roll_from_spec(spec: &RollSpec, network: [u8; 32], snapshot_daa: u64) -> Roll {
    Roll {
        network,
        snapshot_block: [0; 32],
        snapshot_daa,
        snapshot_leaves: 0,
        snapshot_root: [0; 32],
        snapshot_nullifiers: 0,
        snapshot_spent_hash: [0; 32],
        register_open: spec.register_open,
        register_close: spec.register_close,
        lock_until: spec.lock_until.unwrap_or(snapshot_daa),
        standing: !spec.fixed_pool && !spec.allow_delegation,
        delegation: spec.allow_delegation,
        title: spec.title.clone(),
    }
}

/// The snapshot a `create` asks for: below a score (the last checkpoint, or any block), or the
/// first checkpoint at or after one.
async fn pick_snapshot(node: &Node, below: Option<u64>, at_or_after: Option<u64>, any_block: bool) -> Snapshot {
    match (below, at_or_after) {
        (Some(b), None) => ok(if any_block { node.snapshot_below(b).await } else { node.checkpoint_below(b).await }),
        (None, Some(a)) => ok(node.checkpoint_at_or_after(a).await),
        _ => fatal("give exactly one of --snapshot-below-daa and --snapshot-at-or-after"),
    }
}

/// A roll's spent set: from a file when it is the set the roll names, else rebuilt (archival).
async fn roll_spent(node: &Node, roll: &Roll, file: &Option<String>) -> SpentSet {
    if let Some(s) = file.as_ref().and_then(|p| std::fs::read(p).ok()).and_then(|b| SpentSet::from_file_bytes_for(&b, roll.snapshot_nullifiers, &roll.snapshot_spent_hash)) {
        return s;
    }
    eprintln!("replaying the chain to the roll's snapshot to rebuild its spent set...");
    let s = ok(node.spent_at_roll_snapshot(roll, |at, to| eprintln!("  daa {at} of {to}")).await);
    if let Some(p) = file {
        std::fs::write(p, s.to_file_bytes()).unwrap_or_else(|e| fatal(format!("cannot write {p}: {e}")));
    }
    s
}

fn warn_depth(node: &Node, tip: u64, daa: u64) {
    if tip.saturating_sub(daa) < node.params().finality_depth() {
        eprintln!(
            "warning: the snapshot block is {} blocks deep, less than the finality depth of {}; a reorganization could remove it and void the definition",
            tip.saturating_sub(daa),
            node.params().finality_depth()
        );
    }
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    kaspa_core::log::try_init_logger(if matches!(cli.cmd, Cmd::Serve { .. }) { "info" } else { "warn" });
    let node = ok(Node::connect(&cli.rpc_server).await);
    let node = match cli.wallet_cache {
        Some(dir) => ok(node.with_wallet_cache(dir.into())),
        None => node,
    };
    match cli.cmd {
        Cmd::Snapshot { below_daa } => {
            let s = ok(node.snapshot_below(below_daa).await);
            println!("block:       {}", hex(&s.block));
            println!("daa:         {}", s.daa);
            println!("leaves:      {}", s.leaves);
            println!("root:        {}", hex(&s.root));
            match s.nullifiers {
                Some(n) => println!("spent notes: {n}"),
                None => println!("spent notes: unknown to this node for that block"),
            }
        }
        Cmd::Intent { spec, target_daa, seed_stdin, print } => {
            let blank = poll_from_spec(&spec, node.network_domain());
            let intent = Intent { hash: blank.intent_hash(), target_daa };
            println!("intent hash:    {}", hex(&intent.hash));
            println!("snapshot:       the first checkpoint chain block at or after daa {target_daa}");
            if print {
                return;
            }
            let tip = ok(node.tip_daa().await);
            if tip >= target_daa {
                fatal(format!("the chain is already at daa {tip}: an intent must be accepted before its target"));
            }
            let seed = read_seed(seed_stdin);
            let txids = ok(node.post(seed, &[intent.message()]).await);
            println!("announced in transaction {}", hex(&txids[0]));
        }
        Cmd::Create { spec, snapshot_below_daa, snapshot_at_or_after, any_block, roll, pool_below_daa, roll_spent_file, spent_out } => {
            let mut poll = poll_from_spec(&spec, node.network_domain());
            let tip = ok(node.tip_daa().await);
            match roll {
                Some(roll) => {
                    let roll = read_roll(&roll);
                    let below = pool_below_daa.unwrap_or_else(|| fatal("a roll poll needs --pool-below-daa: the pool is taken at the last chain block below it"));
                    ok(node.check_roll(&roll).await.map(|_| ()));
                    let spent = roll_spent(&node, &roll, &roll_spent_file).await;
                    let (facts, _) = ok(node.pool_facts_below(&roll, &spent, below).await);
                    facts.apply_to(roll.id(), &mut poll);
                    warn_depth(&node, tip, poll.snapshot_daa);
                }
                None => {
                    let s = pick_snapshot(&node, snapshot_below_daa, snapshot_at_or_after, any_block).await;
                    if !kaspa_shielded_core::vote::is_checkpoint_snapshot(s.daa) {
                        eprintln!("warning: the snapshot is not a checkpoint block; only archival nodes will be able to check this poll");
                    }
                    eprintln!("replaying the chain to the snapshot to fix its spent set...");
                    let spent = ok(node.spent_set_at(&s, |at, to| eprintln!("  daa {at} of {to}")).await);
                    if let Some(path) = &spent_out {
                        std::fs::write(path, spent.to_file_bytes()).unwrap_or_else(|e| fatal(format!("cannot write {path}: {e}")));
                    }
                    poll.snapshot_block = s.block;
                    poll.snapshot_daa = s.daa;
                    poll.snapshot_leaves = s.leaves;
                    poll.snapshot_root = s.root;
                    poll.snapshot_nullifiers = spent.len() as u64;
                    poll.snapshot_spent_hash = spent.hash();
                    warn_depth(&node, tip, s.daa);
                }
            }
            poll.validate().unwrap_or_else(|e| fatal(e.to_string()));
            if poll.never_closes() && poll.setup.hold != Hold::WhileUnspent {
                eprintln!(
                    "warning: this poll never closes but does not hold coins while unspent: a coin that votes keeps its vote after it is sold, and its new owner cannot vote; consider --hold unspent --any-anchor"
                );
            }
            print_poll(&poll);
            println!("intent hash:    {}", hex(&poll.intent_hash()));
            println!("poll:           {}", hex(&poll.to_bytes()));
        }
        Cmd::Show { poll, intent_since_daa } => {
            let poll = read_poll(&poll);
            print_poll(&poll);
            let checked = node.check_poll(&poll).await;
            let failed = checked.is_err();
            if poll.setup.roll.is_some() {
                println!("check:          a roll poll is checked with its roll: run `tally --roll`");
            } else {
                println!("check:          {}", check_line(checked));
            }
            if let Some(since) = intent_since_daa {
                match ok(node.preannounced(poll.intent_hash(), poll.snapshot_daa, since).await) {
                    Some(r) => println!("intent:         announced at daa {} in {} (target {})", r.accepted_daa, hex(&r.txid), r.intent.target_daa),
                    None => println!("intent:         NONE: this poll was not announced before its snapshot"),
                }
            }
            if failed {
                std::process::exit(1);
            }
        }
        Cmd::Announce { poll, seed_stdin, fee_sompi, text } => {
            let poll = read_poll(&poll);
            if poll.setup.roll.is_none() && !ok(node.check_poll(&poll).await) {
                fatal("this node no longer keeps the snapshot block's tree, so the poll cannot be checked here; announce from an archival node");
            }
            // Checked before anything is paid for.
            let text = text.map(|path| {
                let bytes = std::fs::read(&path).unwrap_or_else(|e| fatal(format!("cannot read {path}: {e}")));
                BoxMessage::text(&poll, &bytes).unwrap_or_else(|| {
                    fatal(format!("{path} is not this poll's text (its hash differs), is empty, or is longer than {} bytes", kaspa_shielded_core::vote::MAX_TEXT_LEN))
                })
            });
            let seed = read_seed(seed_stdin);
            let txids = ok(node.post_paying(seed, &[BoxMessage::announce(&poll)], fee_sompi).await);
            println!("announced in transaction {}", hex(&txids[0]));
            if let Some(text) = text {
                let txids = ok(node.post(seed, &[text]).await);
                println!("text published in transaction {}", hex(&txids[0]));
            }
        }
        Cmd::Polls { since_daa } => {
            for a in ok(node.announced_polls(since_daa).await) {
                println!("--- announced at daa {} in {}", a.accepted_daa, hex(&a.txid));
                print_poll(&a.poll);
                if a.poll.setup.roll.is_none() {
                    println!("check:          {}", check_line(node.check_poll(&a.poll).await));
                }
                println!("poll:           {}", hex(&a.poll.to_bytes()));
            }
        }
        Cmd::Weight { poll, seed_stdin } => {
            let poll = read_poll(&poll);
            let seed = read_seed(seed_stdin);
            let (view, partial) = ok(node.snapshot_view(seed, &poll).await);
            println!("weight at the snapshot: {} ZKAS in {} note(s)", zkas(view.weight()), view.db.notes().len());
            if partial {
                println!("partial: this node does not serve history from genesis, so older notes are missing");
            }
        }
        Cmd::Cast { poll, choice, seed_stdin, ballots, min_note, out, reveals, roll, roll_spent_file, smallest_first, fee_from_voted, with_remainder } => {
            let poll = read_poll(&poll);
            let choice = choice_index(&poll, &choice);
            let seed = read_seed(seed_stdin);
            // Whose notes vote, and at which tree.
            // Notes the carrier must not pay with: ones a vote depends on staying unspent.
            let mut keep: std::collections::HashSet<[u8; 32]> = Default::default();
            let (signer, view, anchor) = match poll.setup.roll {
                Some(rid) => {
                    let roll = read_roll(&roll.unwrap_or_else(|| fatal("a roll poll needs --roll")));
                    if roll.id() != rid {
                        fatal("--roll is not this poll's roll");
                    }
                    // Registered coins of a roll that still depends on them (a standing roll always
                    // does; a fixed one until its pool forms).
                    if roll.standing || ok(node.tip_daa().await) <= roll.freeze_daa() {
                        keep.extend(ok(node.registered_nullifiers(&roll).await));
                    }
                    let spent = roll_spent(&node, &roll, &roll_spent_file).await;
                    let (_, pool) = ok(node.check_roll_poll(&poll, &roll, &spent).await);
                    let vs = vote_seed(&seed, &rid);
                    (vs, ok(pool_view(vs, &pool.records_at(poll.snapshot_daa), &poll)), None)
                }
                None if poll.setup.any_anchor => {
                    // Anchor at a recent checkpoint, so coins received since the snapshot vote too.
                    let tip = ok(node.tip_daa().await);
                    let at = ok(node.checkpoint_below(tip.saturating_sub(1_000).max(poll.snapshot_daa + 1)).await);
                    if at.daa < poll.snapshot_daa {
                        fatal("no checkpoint block since the snapshot yet");
                    }
                    let (view, partial) = ok(node.view_at(seed, &at).await);
                    if partial {
                        eprintln!("warning: this node does not serve history from genesis; older notes are not voted");
                    }
                    (seed, view, Some((at.block, at.root)))
                }
                None => {
                    let (view, partial) = ok(node.snapshot_view(seed, &poll).await);
                    if partial {
                        eprintln!("warning: this node does not serve history from genesis; notes received before its pruning point are not voted");
                    }
                    (seed, view, None)
                }
            };
            // Leave out notes already in a posted ballot, unless a later ballot replaces an
            // earlier one in this poll.
            let voted = if poll.setup.revote { Default::default() } else { ok(node.posted_nullifiers(&poll).await) };
            let already = view.db.notes().iter().filter(|n| voted.contains(&n.nullifier())).count();
            let mut groups = ok(view.ballot_groups_ordered(min_note, &voted, smallest_first));
            if poll.setup.roll.is_some() {
                // From a roll's pool: one note per ballot (a ballot shows its notes together and
                // their sum, which would tie a wallet's standard-size notes back into its amount).
                // A wallet that registered standard sizes leaves the odd-sized remainder out: its
                // size can point at the wallet, and its choice with it.
                let notes: Vec<_> = groups.into_iter().flatten().collect();
                let hides = view.db.notes().iter().any(|n| is_standard_size(n.value()));
                let left_out: u64 = notes.iter().filter(|(n, _)| hides && !with_remainder && !is_standard_size(n.value().inner())).map(|(n, _)| n.value().inner()).sum();
                if left_out > 0 {
                    println!("{} ZKAS in odd-sized pool notes is left out (its size could point at this wallet); --with-remainder votes it too", zkas(left_out));
                }
                groups = notes.into_iter().filter(|(n, _)| !hides || with_remainder || is_standard_size(n.value().inner())).map(|n| vec![n]).collect();
            }
            let (all_notes, all_weight) = (view.db.notes().len(), view.weight());
            // One note per ballot in a roll poll: the limit keeps meaning "this many times four notes".
            groups.truncate(if poll.setup.roll.is_some() { ballots.saturating_mul(kaspa_shielded_core::vote::MAX_BALLOT_NOTES) } else { ballots });
            if poll.hold_end().is_some() {
                // In a poll that holds its coins a carrier paid with a voted coin takes that
                // ballot out: neither this cast's coins nor ones in ballots already posted pay.
                keep.extend(view.group_nullifiers(min_note, &voted, smallest_first, groups.len()));
                keep.extend(ok(node.posted_nullifiers(&poll).await));
            }
            if groups.is_empty() {
                fatal(if already > 0 { "every note this wallet can vote with has already voted" } else { "this wallet has nothing to vote with in this poll" });
            }
            if already > 0 {
                println!("{already} of this wallet's notes are already in posted ballots and are left out");
            }
            let weight: u64 = groups.iter().flatten().map(|(n, _)| n.value().inner()).sum();
            let notes: usize = groups.iter().map(|g| g.len()).sum();
            println!(
                "voting {:?} with {} ZKAS in {notes} note(s), {} ballot(s); the wallet can vote {} ZKAS in {all_notes} note(s)",
                poll.choices[choice as usize],
                zkas(weight),
                groups.len(),
                zkas(all_weight)
            );
            if poll.setup.hold != Hold::None {
                println!("hold: {}", hold_text(poll.setup.hold));
            }
            let built = ok(Node::build_ballots(signer, &poll, choice, groups, anchor));
            let id = poll.id();
            if poll.is_sealed() {
                let prefix = reveals.unwrap_or_else(|| hex(&id));
                for (i, (body, salt)) in built.iter().enumerate() {
                    let r = Reveal { ballot: ballot_id(body), choice, salt: salt.expect("a sealed poll's ballot has a salt") };
                    let path = format!("{prefix}.{i}.reveal");
                    std::fs::write(&path, hex(&r.to_bytes())).unwrap_or_else(|e| fatal(format!("cannot write {path}: {e}")));
                    println!("wrote {path}: KEEP IT. The ballot counts only once this is published (`reveal`) by daa {}", poll.setup.reveal_until.unwrap_or(0));
                }
            }
            match out {
                Some(prefix) => {
                    for (i, (body, _)) in built.iter().enumerate() {
                        let path = format!("{prefix}.{i}.ballot");
                        std::fs::write(&path, hex(body)).unwrap_or_else(|e| fatal(format!("cannot write {path}: {e}")));
                        println!("wrote {path}");
                    }
                }
                None => {
                    require_open(&node, &poll).await;
                    if poll.setup.roll.is_some() {
                        // The carrier spends one of this wallet's coins, and whoever knows the
                        // wallet's coins (a wallet service, a viewing key) sees that coin beside
                        // the vote. A relay, or a wallet that holds nothing else of yours, keeps
                        // the vote unlinked.
                        eprintln!("warning: posting from this wallet links the vote to it for anyone who knows its coins; use --out and a relay to keep it unlinked");
                    }
                    let messages: Vec<BoxMessage> = built.into_iter().map(|(b, _)| BoxMessage::ballot(&id, b)).collect();
                    if fee_from_voted && keep.is_empty() {
                        // A poll without a hold on a roll without a lock keeps nothing by itself:
                        // the test then pays with one of this cast's own coins.
                        keep.extend(view.group_nullifiers(min_note, &voted, smallest_first, messages.len()));
                    }
                    for txid in ok(node.post_with(seed, &messages, &keep, fee_from_voted).await) {
                        println!("posted in transaction {}", hex(&txid));
                    }
                }
            }
        }
        Cmd::Post { poll, ballots, seed_stdin } => {
            let poll = read_poll(&poll);
            let id = poll.id();
            let mut messages = Vec::new();
            for path in &ballots {
                let text = std::fs::read_to_string(path).unwrap_or_else(|e| fatal(format!("cannot read {path}: {e}")));
                let body = unhex(&text).unwrap_or_else(|| fatal(format!("{path} is not hex")));
                // Refuse to pay for a ballot that will not count.
                if let Err(e) = kaspa_shielded_core::vote::check_ballot(&poll, &body) {
                    fatal(format!("{path}: {e}"));
                }
                messages.push(BoxMessage::ballot(&id, body));
            }
            require_open(&node, &poll).await;
            let seed = read_seed(seed_stdin);
            for txid in ok(node.post(seed, &messages).await) {
                println!("posted in transaction {}", hex(&txid));
            }
        }
        Cmd::Reveal { poll, reveals, seed_stdin } => {
            let poll = read_poll(&poll);
            let Some(until) = poll.setup.reveal_until else { fatal("this poll's ballots are open; there is nothing to reveal") };
            let mut all = Vec::new();
            for path in &reveals {
                let text = std::fs::read_to_string(path).unwrap_or_else(|e| fatal(format!("cannot read {path}: {e}")));
                all.push(unhex(&text).and_then(|b| Reveal::from_bytes(&b)).unwrap_or_else(|| fatal(format!("{path} is not a reveal"))));
            }
            let tip = ok(node.tip_daa().await);
            if tip > until {
                fatal(format!("the reveals of this poll ended at daa {until}; the chain is at {tip}"));
            }
            if tip <= poll.close_daa {
                eprintln!("warning: the poll is still open (closes at daa {}); revealing now shows your choice while others vote", poll.close_daa);
            }
            let seed = read_seed(seed_stdin);
            let messages: Vec<BoxMessage> = all.chunks(Reveal::PER_MESSAGE).map(|c| BoxMessage::reveals(&poll.id(), c)).collect();
            // A poll that still holds its coins: the reveal's fee is not paid with a voted coin.
            let keep = if poll.hold_end().is_some_and(|end| tip <= end) { ok(node.posted_nullifiers(&poll).await) } else { Default::default() };
            for txid in ok(node.post_keeping(seed, &messages, &keep).await) {
                println!("revealed in transaction {}", hex(&txid));
            }
        }
        Cmd::Serve {
            listen,
            polls_dir,
            tick_secs,
            relay_seed_file,
            relay_min_weight,
            relay_max_per_poll,
            list_unchecked,
            require_intent_days,
            list_announced_since_daa,
            announced_min_weight,
            announced_max,
            announced_min_fee,
            offer_snapshots_every_daa,
            snapshot_depth,
        } => {
            let relay_seed = relay_seed_file.map(|path| {
                let text = std::fs::read_to_string(&path).unwrap_or_else(|e| fatal(format!("cannot read {path}: {e}")));
                unhex(&text).and_then(|v| <[u8; 32]>::try_from(v).ok()).unwrap_or_else(|| fatal(format!("{path} must hold 64 hex characters")))
            });
            let cfg = zkas_vote::serve::ServeConfig {
                listen,
                polls_dir: polls_dir.into(),
                tick: std::time::Duration::from_secs(tick_secs.max(1)),
                relay_seed,
                relay_min_weight,
                relay_max_per_poll,
                list_unchecked,
                require_intent_days,
                announced_since: list_announced_since_daa,
                announced_min_weight,
                announced_max,
                announced_min_fee,
                offer_snapshots: offer_snapshots_every_daa,
                snapshot_depth,
            };
            ok(zkas_vote::serve::serve(node, cfg).await);
        }
        Cmd::Tally { poll, spent_file, roll, archive, verbose } => {
            let node = match archive {
                Some(dir) => ok(node.with_archive(dir.into())),
                None => node,
            };
            let poll = read_poll(&poll);
            let mut supply = node.supply_at(poll.snapshot_block).await;
            let spent = match poll.setup.roll {
                Some(rid) => {
                    let roll = read_roll(&roll.unwrap_or_else(|| fatal("a roll poll needs --roll")));
                    if roll.id() != rid {
                        fatal("--roll is not this poll's roll");
                    }
                    supply = node.supply_at(roll.snapshot_block).await;
                    if !ok(node.check_roll(&roll).await) {
                        eprintln!("note: this node no longer keeps the roll's snapshot tree, so the roll's stated snapshot was not checked here");
                    }
                    let rs = roll_spent(&node, &roll, &spent_file).await;
                    let (spent, pool) = ok(node.check_roll_poll(&poll, &roll, &rs).await);
                    let (counted, dropped, refused) = pool.counts();
                    println!("pool checked: {counted} registration(s), {dropped} dropped by the lock, {refused} refused; {} pool notes spent by transfers", spent.len());
                    spent
                }
                None => {
                    let from_file = spent_file.as_ref().and_then(|p| std::fs::read(p).ok()).and_then(|b| SpentSet::from_file_bytes(&b, &poll));
                    match from_file {
                        Some(s) => s,
                        None => {
                            eprintln!("replaying the chain to the snapshot to rebuild its spent set...");
                            let s = ok(node.spent_at_snapshot(&poll, |at, to| eprintln!("  daa {at} of {to}")).await);
                            if let Some(p) = &spent_file {
                                std::fs::write(p, s.to_file_bytes()).unwrap_or_else(|e| fatal(format!("cannot write {p}: {e}")));
                            }
                            s
                        }
                    }
                }
            };
            let report = ok(node.tally(&poll, &spent).await);
            println!("poll {}: {}", hex(&poll.id()), poll.title);
            if !report.facts_checked && poll.setup.roll.is_none() {
                println!("note: this node no longer keeps the snapshot block's tree, so the poll's stated snapshot was not checked here");
            }
            let total: u64 = report.totals.iter().sum();
            for (c, w) in poll.choices.iter().zip(&report.totals) {
                let pct = if total == 0 { 0.0 } else { *w as f64 * 100.0 / total as f64 };
                println!("  {c}: {} ZKAS ({pct:.2}%)", zkas(*w));
            }
            if poll.is_sealed() {
                println!("  sealed, not revealed: {} ZKAS in {} ballot(s)", zkas(report.count.sealed_weight), report.count.sealed);
            }
            if let Some(met) = poll.setup.quorum_met(total) {
                println!("  quorum: {} of the {} ZKAS it needs counted: {}", zkas(total), zkas(poll.setup.quorum), if met { "MET" } else { "NOT MET" });
            }
            // Turnout against everything that existed at the snapshot (for a roll poll: at the
            // roll's snapshot, since the pool hides how much was registered).
            if let Some(supply) = supply.filter(|s| *s > 0) {
                let voted = total.saturating_add(report.count.sealed_weight);
                println!("  turnout: {:.4}% of the {} ZKAS that existed at the snapshot", voted as f64 * 100.0 / supply as f64, zkas(supply));
            }
            println!("ballots counted: {}; not counted: {}; unreadable carriers: {}", report.count.counted, report.count.out, report.unreadable);
            let unchecked = report.ballots.iter().filter(|b| b.outcome == Offered::Rejected(kaspa_shielded_core::vote::BallotError::AnchorUnchecked)).count();
            if unchecked > 0 {
                println!("NOT CHECKED HERE: {unchecked} ballot(s) anchored at blocks this node keeps no tree for; a node that ran through them may count them");
            }
            let window = if poll.never_closes() { format!("from {}, never closes", poll.open_daa) } else { format!("{} to {}", poll.open_daa, poll.close_daa) };
            println!(
                "counted to daa {} (window {window}): {}",
                report.counted_to_daa,
                if report.is_final {
                    "FINAL".to_string()
                } else if report.closed {
                    "settled, not yet final".to_string()
                } else if poll.settles_at().is_none() {
                    "running (this poll never settles)".to_string()
                } else if report.counted_to_daa > poll.close_daa {
                    match (poll.setup.reveal_until, poll.hold_end()) {
                        (Some(r), _) if report.counted_to_daa <= r => format!("closed; reveals count until daa {r}"),
                        (_, Some(h)) if report.counted_to_daa <= h => format!("closed; coins are held until daa {h}"),
                        _ => "closed".to_string(),
                    }
                } else {
                    "still open".to_string()
                }
            );
            if verbose {
                let now: std::collections::HashMap<[u8; 32], Standing> = report.standings.iter().copied().collect();
                for b in &report.ballots {
                    let line = match (b.reveal, now.get(&b.ballot), b.outcome) {
                        (true, _, Offered::Revealed { choice, weight }) => format!("reveal opened {} ZKAS for {:?}", zkas(weight), poll.choices[choice as usize]),
                        (true, _, Offered::Opened { count }) => format!("reveals opened {count} ballot(s)"),
                        (true, _, Offered::Rejected(e)) => format!("reveal not used: {e}"),
                        (true, _, _) => "reveal".into(),
                        (false, Some(Standing::Counted { choice, weight }), _) => format!("counted: {} ZKAS for {:?}", zkas(*weight), poll.choices[*choice as usize]),
                        (false, Some(Standing::Sealed { weight }), _) => format!("sealed: {} ZKAS, not revealed yet", zkas(*weight)),
                        (false, Some(Standing::Out(e)), _) => format!("not counted: {e}"),
                        (false, None, Offered::Rejected(e)) => format!("rejected: {e}"),
                        (false, None, _) => "seen".into(),
                    };
                    println!("  {} daa {} {line}", hex(&b.txid), b.accepted_daa);
                }
            }
        }
        Cmd::RollCreate { spec, snapshot_below_daa, snapshot_at_or_after, spent_out } => {
            let s = pick_snapshot(&node, snapshot_below_daa, snapshot_at_or_after, false).await;
            eprintln!("replaying the chain to the snapshot to fix its spent set...");
            let spent = ok(node.spent_set_at(&s, |at, to| eprintln!("  daa {at} of {to}")).await);
            if let Some(path) = &spent_out {
                std::fs::write(path, spent.to_file_bytes()).unwrap_or_else(|e| fatal(format!("cannot write {path}: {e}")));
            }
            let mut roll = roll_from_spec(&spec, node.network_domain(), s.daa);
            roll.snapshot_block = s.block;
            roll.snapshot_leaves = s.leaves;
            roll.snapshot_root = s.root;
            roll.snapshot_nullifiers = spent.len() as u64;
            roll.snapshot_spent_hash = spent.hash();
            roll.validate().unwrap_or_else(|e| fatal(e.to_string()));
            warn_depth(&node, ok(node.tip_daa().await), s.daa);
            print_roll(&roll);
            println!("intent hash:    {}", hex(&roll.intent_hash()));
            println!("roll:           {}", hex(&roll.to_bytes()));
        }
        Cmd::RollIntent { spec, target_daa, seed_stdin, print } => {
            // Without --lock-until the roll has no lock; with it, give a score after the target.
            let blank = roll_from_spec(&spec, node.network_domain(), 0);
            let intent = Intent { hash: blank.intent_hash(), target_daa };
            println!("intent hash:    {}", hex(&intent.hash));
            println!("snapshot:       the first checkpoint chain block at or after daa {target_daa}");
            if print {
                return;
            }
            let tip = ok(node.tip_daa().await);
            if tip >= target_daa {
                fatal(format!("the chain is already at daa {tip}: an intent must be accepted before its target"));
            }
            let seed = read_seed(seed_stdin);
            let txids = ok(node.post(seed, &[intent.message()]).await);
            println!("announced in transaction {}", hex(&txids[0]));
        }
        Cmd::RollShow { roll, intent_since_daa } => {
            let roll = read_roll(&roll);
            print_roll(&roll);
            let checked = node.check_roll(&roll).await;
            let failed = checked.is_err();
            println!("check:          {}", check_line(checked));
            if let Some(since) = intent_since_daa {
                match ok(node.preannounced(roll.intent_hash(), roll.snapshot_daa, since).await) {
                    Some(r) => println!("intent:         announced at daa {} in {} (target {})", r.accepted_daa, hex(&r.txid), r.intent.target_daa),
                    None => println!("intent:         NONE: this roll was not announced before its snapshot"),
                }
            }
            if failed {
                std::process::exit(1);
            }
        }
        Cmd::RollAnnounce { roll, seed_stdin, fee_sompi } => {
            let roll = read_roll(&roll);
            if !ok(node.check_roll(&roll).await) {
                fatal("this node no longer keeps the roll's snapshot tree, so the roll cannot be checked here; announce from an archival node");
            }
            let seed = read_seed(seed_stdin);
            let txids = ok(node.post_paying(seed, &[roll.announce()], fee_sompi).await);
            println!("announced in transaction {}", hex(&txids[0]));
        }
        Cmd::Register { roll, seed_stdin, registrations, min_note, notes, smallest_first, fee_from_registered } => {
            let roll = read_roll(&roll);
            if !(1..=4).contains(&notes) {
                fatal("--notes is 1 to 4");
            }
            let tip = ok(node.tip_daa().await);
            if !(roll.register_open..=roll.register_close).contains(&tip) {
                fatal(format!("registration runs from daa {} to {}; the chain is at {tip}", roll.register_open, roll.register_close));
            }
            ok(node.check_roll(&roll).await.map(|_| ()));
            let seed = read_seed(seed_stdin);
            let at = Snapshot { block: roll.snapshot_block, daa: roll.snapshot_daa, leaves: roll.snapshot_leaves, root: roll.snapshot_root, nullifiers: None };
            let (view, partial) = ok(node.view_at(seed, &at).await);
            if partial {
                eprintln!("warning: this node does not serve history from genesis; older coins are not registered");
            }
            // Coins already in a posted registration would void the new one: leave them out. The
            // view holds coins unspent at the snapshot; one spent since would be dropped anyway.
            let registered = ok(node.registered_nullifiers(&roll).await);
            let already = view.db.notes().iter().filter(|n| registered.contains(&n.nullifier())).count();
            let mut groups = ok(view.ballot_groups_ordered(min_note, &registered, smallest_first));
            groups.truncate(registrations);
            if groups.is_empty() {
                fatal(if already > 0 { "every coin this wallet held at the roll's snapshot is already registered" } else { "this wallet held nothing at the roll's snapshot" });
            }
            if already > 0 {
                println!("{already} of this wallet's coins are already registered and are left out");
            }
            // The carriers are never paid with a registered coin, old or new: spending one inside
            // the lock (or at any time, on a standing roll) drops its registration.
            let mut keep = registered.clone();
            keep.extend(view.group_nullifiers(min_note, &registered, smallest_first, groups.len()));
            let mut messages = Vec::new();
            for g in groups {
                let total: u64 = g.iter().map(|(n, _)| n.value().inner()).sum();
                let parts = kaspa_shielded_core::vote_roll::standard_parts(total, notes);
                println!("registering {} ZKAS from {} coin(s) as pool notes of {:?} sompi", zkas(total), g.len(), parts);
                let bundle = build_registration(seed, g, &roll, &parts).unwrap_or_else(|e| fatal(format!("building the registration failed: {e:?}")));
                messages.push(roll.registration_message(&bundle));
            }
            if roll.standing {
                println!("standing roll: keep these coins unspent; a registration whose coins move stops voting in later polls");
            } else if roll.has_lock() {
                println!("lock: keep these coins unspent through daa {}, or the registration is dropped", roll.lock_until);
            }
            // Replaying the wallet and proving took minutes: check the window again before paying.
            // A carrier mined after the close is refused by every count, and its fee is gone.
            let tip = ok(node.tip_daa().await);
            let margin = node.params().bps() * 120;
            if tip.saturating_add(margin) > roll.register_close {
                fatal(format!(
                    "registration closes at daa {} and the chain is at {tip}: too close to post safely (a carrier mined after the close does not count). Nothing was posted.",
                    roll.register_close
                ));
            }
            for txid in ok(node.post_with(seed, &messages, &keep, fee_from_registered).await) {
                println!("posted in transaction {}", hex(&txid));
            }
        }
        Cmd::Pool { roll, spent_file, below_daa, records_out } => {
            let roll = read_roll(&roll);
            let spent = roll_spent(&node, &roll, &spent_file).await;
            let (pool, at) = match below_daa {
                Some(d) => {
                    let (facts, pool) = ok(node.pool_facts_below(&roll, &spent, d).await);
                    (pool, Some((facts.block, facts.daa)))
                }
                None => {
                    let run = ok(node.build_pool(&roll, &spent, None).await);
                    (run.pool, run.last)
                }
            };
            let (counted, dropped, refused) = pool.counts();
            print_roll(&roll);
            if !pool.is_frozen() {
                println!("registrations so far: {counted} (the pool forms at daa {}); refused: {refused}", roll.freeze_daa());
                return;
            }
            println!("registrations: {counted} counted, {dropped} dropped by the lock, {refused} refused");
            if let Some((block, daa)) = at
                && let Some(f) = pool.facts(block, daa)
            {
                if roll.standing {
                    let (stand, gone) = pool.standing_at(daa);
                    println!("standing at daa {daa}: {stand} registration(s); {gone} dropped since the pool formed (their coins moved)");
                }
                println!("pool at block {} (daa {daa}): {} leaves, root {}, {} spent by transfers", hex(&block), f.leaves, hex(&f.root), f.spent);
            }
            if let Some(path) = records_out {
                let daa = at.map(|(_, d)| d).unwrap_or(u64::MAX);
                std::fs::write(&path, records_to_bytes(&pool.records_at(daa))).unwrap_or_else(|e| fatal(format!("cannot write {path}: {e}")));
                println!("wrote {path}");
            }
        }
        Cmd::VoteAddress { roll, seed_stdin } => {
            let roll = read_roll(&roll);
            let seed = read_seed(seed_stdin);
            let keys = kaspa_shielded_core::wallet::build::ShieldedKeys::from_seed(vote_seed(&seed, &roll.id())).expect("a vote seed is a valid key");
            println!("{}", hex(&keys.address().to_raw_address_bytes()));
        }
        Cmd::Delegate { roll, to, seed_stdin, spent_file, out } => {
            let roll = read_roll(&roll);
            let to: [u8; 43] = unhex(&to).and_then(|v| v.try_into().ok()).unwrap_or_else(|| fatal("--to is a raw address: 86 hex characters"));
            let seed = read_seed(seed_stdin);
            if !roll.delegation {
                fatal("this roll does not allow delegation (a standing roll never does)");
            }
            let spent = roll_spent(&node, &roll, &spent_file).await;
            let run = ok(node.build_pool(&roll, &spent, None).await);
            if !run.pool.is_frozen() {
                fatal(format!("the pool forms at daa {}; delegate after that", roll.freeze_daa()));
            }
            let vs = vote_seed(&seed, &roll.id());
            let mut db = kaspa_shielded_core::walletdb::WalletDb::from_seed(vs).expect("a vote seed is a valid key");
            for r in &run.pool.records_at(u64::MAX) {
                db.ingest_block_compact_with_meta(&[], std::slice::from_ref(r), None);
            }
            let notes: Vec<_> = db.notes().iter().filter(|n| n.value() > 0).take(4).map(|n| (n.note, db.witness_path(n.position).expect("a witness"))).collect();
            if notes.is_empty() {
                fatal("this wallet has no pool notes on this roll");
            }
            let total: u64 = notes.iter().map(|(n, _)| n.value().inner()).sum();
            // Note for note, each at its own size: standard sizes stay standard for the delegate.
            let payees: Vec<([u8; 43], u64)> = notes.iter().map(|(n, _)| (to, n.value().inner())).collect();
            let bundle = build_transfer(vs, notes, &roll, &payees).unwrap_or_else(|e| fatal(format!("building the transfer failed: {e:?}")));
            println!("delegating {} ZKAS of pool notes", zkas(total));
            if let Some(path) = out {
                // For a relay (`POST /rolls/<id>/transfer`): a payment of this wallet beside the
                // transfer would show whoever knows the wallet's coins which pool notes were its.
                std::fs::write(&path, hex(&bundle.to_bytes())).unwrap_or_else(|e| fatal(format!("cannot write {path}: {e}")));
                println!("wrote {path}; hand it to a relay");
                return;
            }
            for txid in ok(node.post(seed, &[roll.transfer_message(&bundle)]).await) {
                println!("posted in transaction {}", hex(&txid));
            }
        }
    }
}
