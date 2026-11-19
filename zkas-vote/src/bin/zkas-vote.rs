//! `zkas-vote`: coin-holder voting from the command line, against any node.
//!
//!   zkas-vote snapshot --below-daa N           facts of the last chain block below N
//!   zkas-vote create ...                       define a poll at that block, print it as hex
//!   zkas-vote show --poll HEX                  decode a poll and check it against the node
//!   zkas-vote announce --poll HEX              publish the definition on chain
//!   zkas-vote polls --since-daa N              polls announced on chain
//!   zkas-vote weight --poll HEX                what this wallet may vote with
//!   zkas-vote cast --poll HEX --choice yes     build ballots and post them
//!   zkas-vote post --ballot FILE               post a ballot someone else built
//!   zkas-vote tally --poll HEX                 count
//!
//!   zkas-vote serve --polls-dir DIR            running tally over HTTP, optional ballot relay
//!
//! A wallet seed is read from standard input (`--seed-stdin`), never from the command line.

use std::io::Read;

use clap::{Parser, Subcommand};
use kaspa_shielded_core::vote::{BoxMessage, Offered, Poll};
use zkas_vote::{Node, SpentSet, hex, unhex};

#[derive(Parser, Debug)]
#[command(name = "zkas-vote", about = "ZKas coin-holder voting: polls, ballots and the tally, against any node")]
struct Cli {
    /// Node gRPC endpoint (host:port).
    #[arg(short = 's', long, default_value = "127.0.0.1:16810", global = true)]
    rpc_server: String,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Print the facts of the last selected-chain block strictly below a DAA score.
    Snapshot {
        #[arg(long)]
        below_daa: u64,
    },
    /// Define a poll whose snapshot is the last checkpoint chain block (a DAA score that is a
    /// multiple of 1,000) strictly below `--snapshot-below-daa`: every node that ran through that
    /// block keeps its tree, so pruned nodes can check the poll too. Prints the definition as hex
    /// (the form every other command takes) and its id.
    Create {
        #[arg(long)]
        title: String,
        /// One per option, in order (2 to 32).
        #[arg(long = "choice", required = true)]
        choices: Vec<String>,
        #[arg(long)]
        snapshot_below_daa: u64,
        /// Take the last chain block below `--snapshot-below-daa` even if it is not a checkpoint.
        /// Only archival nodes can then check the poll.
        #[arg(long)]
        any_block: bool,
        /// First DAA score at which a posted ballot counts.
        #[arg(long)]
        open_daa: u64,
        /// Last DAA score at which a posted ballot counts.
        #[arg(long)]
        close_daa: u64,
        /// Smallest ballot weight counted, in sompi.
        #[arg(long, default_value_t = 1)]
        min_weight: u64,
        /// File holding the full proposal text; its hash goes into the poll.
        #[arg(long)]
        text: Option<String>,
        /// Also write the snapshot's spent set here (32 bytes per nullifier), for `tally
        /// --spent-file` on machines whose node no longer serves the chain from genesis.
        #[arg(long)]
        spent_out: Option<String>,
    },
    /// Decode a poll and check its snapshot against the node.
    Show {
        /// Poll definition as hex, or `@file` holding the hex.
        #[arg(long)]
        poll: String,
    },
    /// Publish a poll definition on chain so wallets can find it. Paid by the wallet on stdin.
    Announce {
        #[arg(long)]
        poll: String,
        #[arg(long)]
        seed_stdin: bool,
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
    /// Vote: build ballots from the wallet's notes at the snapshot and post them.
    Cast {
        #[arg(long)]
        poll: String,
        /// The option to vote for: its label or its number (from 0).
        #[arg(long)]
        choice: String,
        #[arg(long)]
        seed_stdin: bool,
        /// Most ballots to build. One ballot votes with up to 4 notes, largest first, and costs
        /// one carrier fee.
        #[arg(long, default_value_t = 1)]
        ballots: usize,
        /// Leave out notes below this value (sompi).
        #[arg(long, default_value_t = 0)]
        min_note: u64,
        /// Do not post; write each ballot as hex to `<PREFIX>.<n>.ballot` for someone else to post.
        #[arg(long)]
        out: Option<String>,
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
    /// Serve the running tally of every poll listed in a directory, and optionally relay ballots.
    Serve {
        #[arg(long, default_value = "127.0.0.1:8610")]
        listen: std::net::SocketAddr,
        /// Directory of `<name>.poll` files (poll definitions as hex). Spent-set caches are kept
        /// here too.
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
    },
    /// Count the poll. Needs the block bodies of the poll's window, and the snapshot's spent
    /// set: from `--spent-file`, else rebuilt from a node that serves history from genesis.
    Tally {
        #[arg(long)]
        poll: String,
        /// The snapshot's spent set (32 bytes per nullifier), from `create --spent-out` or from
        /// anyone: it is used only if it is exactly the set the poll names. Written here after a
        /// rebuild.
        #[arg(long)]
        spent_file: Option<String>,
        /// Keep the carrier bodies read here, and read them from here first (a body is used only
        /// if it matches the chain's records). Lets a count run on a node that has pruned the
        /// bodies, from an archive this or another tally kept.
        #[arg(long)]
        archive: Option<String>,
        /// List every ballot.
        #[arg(long)]
        verbose: bool,
    },
}

fn fatal(msg: impl AsRef<str>) -> ! {
    eprintln!("error: {}", msg.as_ref());
    std::process::exit(1);
}

fn ok<T>(r: Result<T, String>) -> T {
    r.unwrap_or_else(|e| fatal(e))
}

fn read_poll(arg: &str) -> Poll {
    let text = match arg.strip_prefix('@') {
        Some(path) => std::fs::read_to_string(path).unwrap_or_else(|e| fatal(format!("cannot read {path}: {e}"))),
        None => arg.to_string(),
    };
    let bytes = unhex(&text).unwrap_or_else(|| fatal("--poll is not hex"));
    Poll::from_bytes(&bytes).unwrap_or_else(|e| fatal(format!("--poll: {e}")))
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

fn print_poll(poll: &Poll) {
    println!("poll id:        {}", hex(&poll.id()));
    println!("title:          {}", poll.title);
    for (i, c) in poll.choices.iter().enumerate() {
        println!("choice {i}:       {c}");
    }
    println!("snapshot block: {}", hex(&poll.snapshot_block));
    println!("snapshot daa:   {}", poll.snapshot_daa);
    println!("snapshot tree:  {} leaves, root {}", poll.snapshot_leaves, hex(&poll.snapshot_root));
    println!("spent notes:    {}, set hash {}", poll.snapshot_nullifiers, hex(&poll.snapshot_spent_hash));
    println!("window:         daa {} to {}", poll.open_daa, poll.close_daa);
    println!("min weight:     {} ZKAS", zkas(poll.min_weight));
    println!("text hash:      {}", hex(&poll.text_hash));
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
        Ok(false) => "NOT CHECKED: this node no longer keeps the snapshot block's tree; check the poll on an archival node".into(),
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

fn text_hash(path: Option<String>) -> [u8; 32] {
    let Some(path) = path else { return [0u8; 32] };
    let text = std::fs::read(&path).unwrap_or_else(|e| fatal(format!("cannot read {path}: {e}")));
    kaspa_shielded_core::vote::text_hash(&text)
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    kaspa_core::log::try_init_logger(if matches!(cli.cmd, Cmd::Serve { .. }) { "info" } else { "warn" });
    let node = ok(Node::connect(&cli.rpc_server).await);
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
        Cmd::Create { title, choices, snapshot_below_daa, any_block, open_daa, close_daa, min_weight, text, spent_out } => {
            let s = ok(if any_block { node.snapshot_below(snapshot_below_daa).await } else { node.checkpoint_below(snapshot_below_daa).await });
            if !kaspa_shielded_core::vote::is_checkpoint_snapshot(s.daa) {
                eprintln!("warning: the snapshot is not a checkpoint block; only archival nodes will be able to check this poll");
            }
            eprintln!("replaying the chain to the snapshot to fix its spent set...");
            let spent = ok(node.spent_set_at(&s, |at, to| eprintln!("  daa {at} of {to}")).await);
            if let Some(path) = &spent_out {
                std::fs::write(path, spent.to_file_bytes()).unwrap_or_else(|e| fatal(format!("cannot write {path}: {e}")));
            }
            let poll = Poll {
                network: node.network_domain(),
                snapshot_block: s.block,
                snapshot_daa: s.daa,
                snapshot_leaves: s.leaves,
                snapshot_root: s.root,
                snapshot_nullifiers: spent.len() as u64,
                snapshot_spent_hash: spent.hash(),
                open_daa,
                close_daa,
                min_weight,
                text_hash: text_hash(text),
                title,
                choices,
            };
            poll.validate().unwrap_or_else(|e| fatal(e.to_string()));
            let tip = ok(node.tip_daa().await);
            if tip.saturating_sub(poll.snapshot_daa) < node.params().finality_depth() {
                eprintln!(
                    "warning: the snapshot block is {} blocks deep, less than the finality depth of {}; a reorganization could remove it and void the poll",
                    tip.saturating_sub(poll.snapshot_daa),
                    node.params().finality_depth()
                );
            }
            print_poll(&poll);
            println!("poll:           {}", hex(&poll.to_bytes()));
        }
        Cmd::Show { poll } => {
            let poll = read_poll(&poll);
            print_poll(&poll);
            let checked = node.check_poll(&poll).await;
            let failed = checked.is_err();
            println!("check:          {}", check_line(checked));
            if failed {
                std::process::exit(1);
            }
        }
        Cmd::Announce { poll, seed_stdin } => {
            let poll = read_poll(&poll);
            if !ok(node.check_poll(&poll).await) {
                fatal("this node no longer keeps the snapshot block's tree, so the poll cannot be checked here; announce from an archival node");
            }
            let seed = read_seed(seed_stdin);
            let txids = ok(node.post(seed, &[BoxMessage::announce(&poll)]).await);
            println!("announced in transaction {}", hex(&txids[0]));
        }
        Cmd::Polls { since_daa } => {
            for a in ok(node.announced_polls(since_daa).await) {
                println!("--- announced at daa {} in {}", a.accepted_daa, hex(&a.txid));
                print_poll(&a.poll);
                println!("check:          {}", check_line(node.check_poll(&a.poll).await));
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
        Cmd::Cast { poll, choice, seed_stdin, ballots, min_note, out } => {
            let poll = read_poll(&poll);
            let choice = choice_index(&poll, &choice);
            let seed = read_seed(seed_stdin);
            let (view, partial) = ok(node.snapshot_view(seed, &poll).await);
            if partial {
                eprintln!("warning: this node does not serve history from genesis; notes received before its pruning point are not voted");
            }
            // Leave out notes already in a posted ballot: repeating one would void the new ballot.
            let voted = ok(node.posted_nullifiers(&poll).await);
            let already = view.db.notes().iter().filter(|n| voted.contains(&n.nullifier())).count();
            let mut groups = ok(view.ballot_groups(min_note, &voted));
            let (all_notes, all_weight) = (view.db.notes().len(), view.weight());
            groups.truncate(ballots);
            if groups.is_empty() {
                fatal(if already > 0 { "every note this wallet held at the snapshot has already voted" } else { "this wallet held nothing at the snapshot" });
            }
            if already > 0 {
                println!("{already} of this wallet's notes are already in posted ballots and are left out");
            }
            let weight: u64 = groups.iter().flatten().map(|(n, _)| n.value().inner()).sum();
            let notes: usize = groups.iter().map(|g| g.len()).sum();
            println!(
                "voting {:?} with {} ZKAS in {notes} note(s), {} ballot(s); the wallet held {} ZKAS in {all_notes} note(s) at the snapshot",
                poll.choices[choice as usize],
                zkas(weight),
                groups.len(),
                zkas(all_weight)
            );
            let bodies = ok(Node::build_ballots(seed, &poll, choice, groups));
            let id = poll.id();
            match out {
                Some(prefix) => {
                    for (i, body) in bodies.iter().enumerate() {
                        let path = format!("{prefix}.{i}.ballot");
                        std::fs::write(&path, hex(body)).unwrap_or_else(|e| fatal(format!("cannot write {path}: {e}")));
                        println!("wrote {path}");
                    }
                }
                None => {
                    require_open(&node, &poll).await;
                    let messages: Vec<BoxMessage> = bodies.into_iter().map(|b| BoxMessage::ballot(&id, b)).collect();
                    for txid in ok(node.post(seed, &messages).await) {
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
        Cmd::Serve { listen, polls_dir, tick_secs, relay_seed_file, relay_min_weight, relay_max_per_poll, list_unchecked } => {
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
            };
            ok(zkas_vote::serve::serve(node, cfg).await);
        }
        Cmd::Tally { poll, spent_file, archive, verbose } => {
            let node = match archive {
                Some(dir) => ok(node.with_archive(dir.into())),
                None => node,
            };
            let poll = read_poll(&poll);
            let from_file = spent_file.as_ref().and_then(|p| std::fs::read(p).ok()).and_then(|b| SpentSet::from_file_bytes(&b, &poll));
            let spent = match from_file {
                Some(s) => s,
                None => {
                    eprintln!("replaying the chain to the snapshot to rebuild its spent set...");
                    let s = ok(node.spent_at_snapshot(&poll, |at, to| eprintln!("  daa {at} of {to}")).await);
                    if let Some(p) = &spent_file {
                        std::fs::write(p, s.to_file_bytes()).unwrap_or_else(|e| fatal(format!("cannot write {p}: {e}")));
                    }
                    s
                }
            };
            let report = ok(node.tally(&poll, &spent).await);
            println!("poll {}: {}", hex(&poll.id()), poll.title);
            if !report.facts_checked {
                println!("note: this node no longer keeps the snapshot block's tree, so the poll's stated snapshot was not checked here");
            }
            let total: u64 = report.totals.iter().sum();
            for (c, w) in poll.choices.iter().zip(&report.totals) {
                let pct = if total == 0 { 0.0 } else { *w as f64 * 100.0 / total as f64 };
                println!("  {c}: {} ZKAS ({pct:.2}%)", zkas(*w));
            }
            let counted = report.ballots.iter().filter(|b| matches!(b.outcome, Offered::Counted { .. })).count();
            println!("ballots counted: {counted}; rejected: {}; unreadable carriers: {}", report.ballots.len() - counted, report.unreadable);
            println!(
                "counted to daa {} (window {} to {}): {}",
                report.counted_to_daa,
                poll.open_daa,
                poll.close_daa,
                if report.is_final {
                    "FINAL"
                } else if report.closed {
                    "closed, not yet final"
                } else {
                    "still open"
                }
            );
            if verbose {
                for b in &report.ballots {
                    match b.outcome {
                        Offered::Counted { choice, weight } => {
                            println!("  {} daa {} counted: {} ZKAS for {:?}", hex(&b.txid), b.accepted_daa, zkas(weight), poll.choices[choice as usize])
                        }
                        Offered::Rejected(e) => println!("  {} daa {} rejected: {e}", hex(&b.txid), b.accepted_daa),
                        Offered::Ignored => {}
                    }
                }
            }
        }
    }
}
