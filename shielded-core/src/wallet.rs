//! Wallet-side shielded transaction construction — the prover, the inverse of
//! [`crate::verify`] (PLAN §2.10 / §3 wallet).
//!
//! This is what *produces* a shielded transaction: it derives keys, builds an
//! Orchard bundle, creates the Halo 2 proof, and signs the binding + spend-auth
//! signatures over the ZKas sighash — emitting a [`ShieldedBundle`] in our
//! canonical wire format, ready to carry in a transaction payload and be
//! accepted by the consensus verifier.
//!
//! The whole module requires the `circuit` feature (proving needs the proving
//! key). Proving is the heavy operation; PLAN §2.10 anticipates GPU-assisted and
//! delegated proving for light wallets — by Orchard's key separation, a delegated
//! prover never gains spend authority. This module is the local-proving core.

/// Wallet scanning — the receive side (§2.10). Trial-decrypts a bundle's outputs
/// with an incoming viewing key to recover notes sent to the holder. Pure
/// decryption; no proving circuit required, so this is available without the
/// `circuit` feature. (Under mandatory privacy, everyone always scans — this is
/// the hot path a light-wallet indexer accelerates.)
pub mod scan {
    use crate::bundle::{ActionWire, ShieldedBundle};
    use group::GroupEncoding;
    use orchard::{
        Action,
        keys::{Diversifier, FullViewingKey, IncomingViewingKey, PreparedIncomingViewingKey, Scope, SpendingKey},
        note::{ExtractedNoteCommitment, Note, Nullifier, RandomSeed, Rho, TransmittedNoteCiphertext},
        note_encryption::{CompactAction, OrchardDomain},
        primitives::redpallas::{Signature, SpendAuth, VerificationKey},
        value::{NoteValue, ValueCommitment},
    };
    use pasta_curves::pallas;
    use zcash_note_encryption::{EphemeralKeyBytes, batch};

    /// A note recovered from a bundle: which action carried it (its position
    /// offset within the block's outputs, needed to build a witness later) and
    /// the recovered [`Note`], which the wallet can subsequently spend.
    #[derive(Clone)]
    pub struct ReceivedNote {
        /// Index of the action within the bundle that carried this output.
        pub action_index: usize,
        /// The recovered note (spendable via `wallet::build_spend_bundle`).
        pub note: Note,
        /// The output's memo, trimmed ([`trim_memo`]); empty = no memo.
        pub memo: Vec<u8>,
    }

    impl ReceivedNote {
        /// The note's value in the base unit.
        pub fn value(&self) -> u64 {
            self.note.value().inner()
        }
    }

    /// Derive an external incoming viewing key from a wallet seed.
    pub fn ivk_from_seed(seed: [u8; 32]) -> Option<IncomingViewingKey> {
        let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes(seed))?;
        Some(FullViewingKey::from(&sk).to_ivk(Scope::External))
    }

    /// Derive the raw 43-byte external Orchard address for a wallet seed — the
    /// bytes a miner puts in a shielded-coinbase reward's `script_public_key` so
    /// consensus pays the block reward to this wallet as a coinbase note (§2.7).
    pub fn address_bytes_from_seed(seed: [u8; 32]) -> Option<[u8; 43]> {
        let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes(seed))?;
        Some(FullViewingKey::from(&sk).address_at(0u32, Scope::External).to_raw_address_bytes())
    }

    /// The 96-byte full viewing key of a wallet seed, without building a wallet.
    pub fn fvk_bytes_from_seed(seed: [u8; 32]) -> Option<[u8; 96]> {
        let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes(seed))?;
        Some(FullViewingKey::from(&sk).to_bytes())
    }

    /// `fvk` in its canonical encoding, or None when it is not a valid full viewing key.
    pub fn canonical_fvk_bytes(fvk: &[u8; 96]) -> Option<[u8; 96]> {
        FullViewingKey::from_bytes(fvk).map(|k| k.to_bytes())
    }

    /// Strip a memo to its meaningful bytes: trailing zeros go (our builders
    /// zero-fill), and the Zcash "no memo" marker (a lone leading `0xF6`) reads
    /// as empty too.
    pub fn trim_memo(memo: &[u8]) -> Vec<u8> {
        let end = memo.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
        let trimmed = &memo[..end];
        if trimmed == [0xf6] { Vec::new() } else { trimmed.to_vec() }
    }

    /// Reconstruct an Orchard action from its wire form (auth = its spend-auth
    /// signature). Returns `None` if any field is malformed (such an action can
    /// carry no note for us). This mirrors the verifier's reconstruction and thus
    /// enforces the identity `rk`/`epk` rules via `Action::from_parts`. Crate-public:
    /// `walletdb`'s history recorder reuses it for OVK output recovery.
    pub(crate) fn reconstruct_action(a: &ActionWire) -> Option<Action<Signature<SpendAuth>>> {
        let nf: Nullifier = Option::from(Nullifier::from_bytes(&a.nullifier))?;
        let rk = VerificationKey::<SpendAuth>::try_from(a.rk).ok()?;
        let cmx: ExtractedNoteCommitment = Option::from(ExtractedNoteCommitment::from_bytes(&a.cmx))?;
        let cv: ValueCommitment = Option::from(ValueCommitment::from_bytes(&a.cv_net))?;
        let ct = TransmittedNoteCiphertext {
            epk_bytes: a.ephemeral_key,
            enc_ciphertext: a.enc_ciphertext,
            out_ciphertext: a.out_ciphertext,
        };
        let sig = Signature::<SpendAuth>::from(a.spend_auth_sig);
        Action::from_parts(nf, rk, cmx, ct, cv, sig).ok()
    }

    /// Scan a bundle with an incoming viewing key, returning every note addressed
    /// to the key's holder (trial decryption, §2.10). Convenience wrapper that
    /// prepares the ivk on each call; callers scanning many bundles (the wallet
    /// sync loop) should prepare once and use [`scan_bundle_prepared`].
    pub fn scan_bundle(ivk: &IncomingViewingKey, bundle: &ShieldedBundle) -> Vec<ReceivedNote> {
        scan_bundle_prepared(&ivk.prepare(), bundle)
    }

    /// Trial-decrypt a bundle with an **already-prepared** ivk, batching the
    /// per-action `epk^ivk` Diffie–Hellman across all of the bundle's actions.
    ///
    /// Two wins over the naive per-action loop:
    /// - The ivk precomputation ([`IncomingViewingKey::prepare`]) is done **once**
    ///   by the caller and reused for every bundle in a scan, instead of per bundle.
    /// - [`zcash_note_encryption::batch::try_note_decryption`] shares one batched
    ///   ephemeral-key preparation (`batch_epk`) across every action, so the field
    ///   inversion that dominates each trial decryption is amortized (Montgomery's
    ///   trick) instead of paid per action. This is the same primitive Zcash's
    ///   light-client batch scanner uses.
    ///
    /// Recovery semantics are byte-for-byte identical to the per-action path: the
    /// batch returns one result per output, in input order, so each recovered note
    /// is mapped back to the exact action index it came from.
    pub fn scan_bundle_prepared(prepared: &PreparedIncomingViewingKey, bundle: &ShieldedBundle) -> Vec<ReceivedNote> {
        // Reconstruct the valid actions, remembering each one's original index (a
        // malformed action carries no note for us and is simply skipped, exactly as
        // in the per-action path).
        let mut idx_map: Vec<usize> = Vec::with_capacity(bundle.actions.len());
        let mut outputs: Vec<(OrchardDomain, Action<Signature<SpendAuth>>)> = Vec::with_capacity(bundle.actions.len());
        for (i, a) in bundle.actions.iter().enumerate() {
            let Some(action) = reconstruct_action(a) else { continue };
            let domain = OrchardDomain::for_action(&action);
            idx_map.push(i);
            outputs.push((domain, action));
        }
        if outputs.is_empty() {
            return Vec::new();
        }
        // One ivk, many outputs: the returned Vec has the same length and order as
        // `outputs`, each entry `Some(((note, _addr, _memo), ivk_index))` on a hit.
        let results = batch::try_note_decryption(std::slice::from_ref(prepared), &outputs);
        let mut received = Vec::new();
        for (pos, r) in results.into_iter().enumerate() {
            if let Some(((note, _addr, memo), _ivk_index)) = r {
                received.push(ReceivedNote { action_index: idx_map[pos], note, memo: trim_memo(&memo) });
            }
        }
        received
    }

    // ---- Compact scan records (ZKas compact block; ZIP-307 / lightwalletd style) ----

    /// One shielded action in **compact** form — the 148 bytes a receiver needs to
    /// trial-decrypt and, on a hit, reconstruct a *spendable* note: the nullifier
    /// (which is also the output note's `rho`), the note commitment (its tree leaf),
    /// the ephemeral key, and the 52-byte compact note-ciphertext prefix. It carries
    /// no proof, spend-auth signature, or value commitment — none of which a receiver
    /// needs — so it is ~4.7% of a full action (148 B vs ~3,156 B). This is the unit
    /// of the node's pruning-survivable shielded scan archive, mirroring a Zcash
    /// light-client `CompactOutput`. What is NOT recoverable from it is the memo
    /// (that lives in the full 580-byte ciphertext); value and spendability are.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct CompactActionRecord {
        pub nullifier: [u8; 32],
        pub cmx: [u8; 32],
        pub ephemeral_key: [u8; 32],
        pub enc_ciphertext: [u8; 52],
    }

    impl CompactActionRecord {
        /// Serialized size: nullifier + cmx + epk + compact ciphertext = 148 bytes.
        pub const SERIALIZED_LEN: usize = 32 + 32 + 32 + 52;

        /// Distill a full action wire down to its compact record — what the node
        /// keeps in the scan archive once the full block body (proof, sigs) can be
        /// pruned. Reads only fields a receiver uses, so it can never drift from the
        /// bundle it came from.
        pub fn from_wire(a: &ActionWire) -> Self {
            let mut enc_ciphertext = [0u8; 52];
            enc_ciphertext.copy_from_slice(&a.enc_ciphertext[..52]);
            Self { nullifier: a.nullifier, cmx: a.cmx, ephemeral_key: a.ephemeral_key, enc_ciphertext }
        }

        /// Fixed-layout encoding for the consensus scan-archive store.
        pub fn to_bytes(&self) -> [u8; Self::SERIALIZED_LEN] {
            let mut out = [0u8; Self::SERIALIZED_LEN];
            out[0..32].copy_from_slice(&self.nullifier);
            out[32..64].copy_from_slice(&self.cmx);
            out[64..96].copy_from_slice(&self.ephemeral_key);
            out[96..148].copy_from_slice(&self.enc_ciphertext);
            out
        }

        /// Decode a 148-byte record; `None` on a wrong-length slice.
        pub fn from_bytes(b: &[u8]) -> Option<Self> {
            if b.len() != Self::SERIALIZED_LEN {
                return None;
            }
            let mut nullifier = [0u8; 32];
            let mut cmx = [0u8; 32];
            let mut ephemeral_key = [0u8; 32];
            let mut enc_ciphertext = [0u8; 52];
            nullifier.copy_from_slice(&b[0..32]);
            cmx.copy_from_slice(&b[32..64]);
            ephemeral_key.copy_from_slice(&b[64..96]);
            enc_ciphertext.copy_from_slice(&b[96..148]);
            Some(Self { nullifier, cmx, ephemeral_key, enc_ciphertext })
        }

        /// Reconstruct the orchard [`CompactAction`] for trial decryption. `None`
        /// if the nullifier or commitment is not a canonical encoding.
        fn to_compact_action(&self) -> Option<CompactAction> {
            let nf = Option::from(Nullifier::from_bytes(&self.nullifier))?;
            let cmx = Option::from(ExtractedNoteCommitment::from_bytes(&self.cmx))?;
            Some(CompactAction::from_parts(nf, cmx, EphemeralKeyBytes(self.ephemeral_key), self.enc_ciphertext))
        }
    }

    /// Trial-decrypt a sequence of compact action records with an already-prepared
    /// ivk, recovering exactly the receiver's notes — identical to
    /// [`scan_bundle_prepared`] but from 148-byte records carrying no proof or
    /// signatures. Memos are not carried in compact form, so [`ReceivedNote::memo`]
    /// is empty here; value and spendability are fully recovered. This is the scan
    /// path over the node's compact shielded archive.
    /// The process-wide GPU backend, installed once by the daemon at startup.
    ///
    /// A hook rather than a parameter so that every existing ingest path picks the
    /// device up without threading a handle through code that has no business knowing
    /// about GPUs. Unset (the default, and every non-GPU host) means the CPU path, and
    /// the results are identical either way.
    type AgreeFn = dyn Fn(&pallas::Scalar, &[Option<pallas::Point>]) -> Option<Vec<Option<pallas::Affine>>> + Send + Sync;
    static GPU_AGREE: std::sync::OnceLock<Box<AgreeFn>> = std::sync::OnceLock::new();

    /// Below this the device is not worth asking. See the table and the two live
    /// regressions in [`scan_compact_auto_cached`] before touching it; every time this
    /// number moved on the strength of a microbenchmark the daemon got slower.
    const GPU_MIN_BATCH: usize = 256;

    /// Install the device backend. Idempotent; the first call wins.
    pub fn install_gpu_agree(f: Box<AgreeFn>) {
        let _ = GPU_AGREE.set(f);
    }

    /// Whether a device backend is installed.
    pub fn gpu_enabled() -> bool {
        GPU_AGREE.get().is_some()
    }

    /// Trial-decrypt compact records, on the device when one is installed.
    ///
    /// The GPU path is a filter whose verdicts still come from orchard (see
    /// [`scan_compact_gpu`]); if it declines for any reason the CPU path runs and the
    /// caller cannot tell the difference except in speed.
    pub fn scan_compact_prepared(prepared: &PreparedIncomingViewingKey, actions: &[CompactActionRecord]) -> Vec<ReceivedNote> {
        scan_compact_cpu(prepared, actions)
    }

    /// Trial-decrypt on the device when one is installed, else on the CPU.
    ///
    /// Takes the agreement scalar explicitly rather than digging it out of a
    /// `PreparedIncomingViewingKey` (which does not expose it) or stashing it in a
    /// thread-local. The caller already holds the viewing key, so it can derive the
    /// scalar once — see [`ivk_agreement_scalar`] — and the dependency stays visible in
    /// the signature instead of hiding in ambient state.
    pub fn scan_compact_auto(
        prepared: &PreparedIncomingViewingKey,
        agree_scalar: Option<&pallas::Scalar>,
        actions: &[CompactActionRecord],
    ) -> Vec<ReceivedNote> {
        scan_compact_auto_cached(prepared, agree_scalar, actions, None)
    }

    /// As [`scan_compact_auto`], with ephemeral keys the caller already decompressed
    /// once for the whole cohort — see [`scan_compact_gpu_cached`].
    pub fn scan_compact_auto_cached(
        prepared: &PreparedIncomingViewingKey,
        agree_scalar: Option<&pallas::Scalar>,
        actions: &[CompactActionRecord],
        epks: Option<&[Option<pallas::Point>]>,
    ) -> Vec<ReceivedNote> {
        // Below this, the device is not worth asking — measured against the code that
        // would otherwise run, which is the correction that matters here.
        //
        // The old threshold (256) came from comparing the GPU with `cpu_batch_agree`, a
        // naive single-threaded `p * ivk` at ~192 us/pt. The daemon would never run that:
        // orchard uses a PREPARED-Wnaf multiply (74.98 us/pt) and the path below spreads
        // it over every core. So the honest baseline is ~15-17 us/pt, and the device has
        // to clear a bar an order of magnitude higher than the one it was calibrated on.
        //
        // Re-measured on an RTX 2080 Ti against parallel prepared-Wnaf on 12 threads:
        //
        //     batch      500    1000    2000    4000    8000   16000   32000
        //     GPU      32.05   13.68    7.06    3.93    2.52    2.95    2.87  us/pt
        //     CPU-par  16.06   15.70   15.41   18.01   16.79   15.19   17.13  us/pt
        //     GPU wins    NO   1.15x   2.18x   4.58x   6.65x   5.14x   5.96x
        //
        // The shape is not a fixed launch overhead, which is what I first assumed. It is
        // the LATENCY OF ONE LADDER: ~12 ms, flat from n=2 all the way to n=1000, and
        // only growing once n passes the device's core count, in waves. A quarter-full
        // device costs the same wall-clock as a full one.
        //
        // Hence 256 — restored to the value that actually measured fastest end to end.
        //
        // I raised this to 2048, then 32768, chasing a per-batch table that said bigger
        // batches suit the device. Both made the live daemon SLOWER, and a user watching
        // a scan reported the estimate climbing. The table was measured with ONE caller;
        // the daemon runs 8 wallets against a device held by a single global mutex
        // (`g_lock` in pallas.cu), so per-call efficiency and end-to-end throughput are
        // different questions and only the second one matters.
        //
        // End-to-end, cold wallet from birthday 0, only this and the page size changing:
        //
        //     256  + page 1000    2,219 blocks/s   <- fastest, restored
        //     2048 + page 2000      892 blocks/s
        //
        // The lesson is not about a number. Every time this constant moved on the
        // strength of a microbenchmark it got worse, and every regression was visible in
        // the live counters within minutes. Change it only against a cold-scan blocks/s
        // measurement, and only with no unrelated test wallets syncing.
        if actions.len() >= GPU_MIN_BATCH {
            if let (Some(f), Some(sc)) = (GPU_AGREE.get(), agree_scalar) {
                if let Some(found) = scan_compact_gpu_cached(prepared, actions, epks, |e| f(sc, e)) {
                    return found;
                }
            }
        }

        // No device (or too small a batch): spread the batch across cores. Trial
        // decryption is per-action independent — one key agreement, one KDF, one
        // ChaCha20 — so it parallelises cleanly, and it is now ~99% of a scan's cost.
        //
        // Only worth the split when there is enough to divide: below this the rayon
        // fork/join costs more than the work, which is the same mistake the GPU guard
        // above exists to prevent. `action_index` is restored to be page-relative so
        // callers cannot tell the batch was split.
        const PAR_MIN_BATCH: usize = 512;

        // The cohort already decompressed every ephemeral key once (the page decode
        // does it for all wallets riding the page), but orchard's batch API takes key
        // BYTES and decompresses again, per wallet: the square root alone is ~5.5 us of
        // the ~41 us a foreign action costs one viewing key (spec 10 B4, spec 11 §2).
        // With the cohort's points in hand, do the key agreement here on those points
        // (the same batched GLV ladder orchard uses) and let `scan_compact_gpu_inner`
        // run its KDF + ChaCha20 + lead-byte FILTER, handing the ~1/256 survivors to
        // orchard's own decryption, which decides. Superset argument as for the device
        // path: the filter's condition is implied by orchard's, so nothing orchard
        // would find can be dropped. `ZKAS_WALLETD_CPU_EPK_REUSE=0` restores the old
        // path without a rebuild.
        if let (Some(sc), Some(e)) = (agree_scalar, epks) {
            if e.len() == actions.len() && cpu_epk_reuse_enabled() {
                if actions.len() >= PAR_MIN_BATCH {
                    use rayon::prelude::*;
                    let chunk = (actions.len() / rayon::current_num_threads().max(1)).max(128);
                    let parts: Option<Vec<Vec<ReceivedNote>>> = actions
                        .par_chunks(chunk)
                        .zip(e.par_chunks(chunk))
                        .enumerate()
                        .map(|(ci, (part, epart))| {
                            let base = ci * chunk;
                            scan_compact_gpu_inner(prepared, part, Some(epart), |p| Some(cpu_agree_points(sc, p))).map(|v| {
                                v.into_iter()
                                    .map(|mut n| {
                                        n.action_index += base;
                                        n
                                    })
                                    .collect()
                            })
                        })
                        .collect();
                    if let Some(parts) = parts {
                        return parts.into_iter().flatten().collect();
                    }
                } else if let Some(found) = scan_compact_gpu_inner(prepared, actions, Some(e), |p| Some(cpu_agree_points(sc, p))) {
                    return found;
                }
            }
        }

        if actions.len() >= PAR_MIN_BATCH {
            use rayon::prelude::*;
            let chunk = (actions.len() / rayon::current_num_threads().max(1)).max(128);
            return actions
                .par_chunks(chunk)
                .enumerate()
                .flat_map_iter(|(ci, part)| {
                    let base = ci * chunk;
                    scan_compact_cpu(prepared, part).into_iter().map(move |mut n| {
                        n.action_index += base;
                        n
                    })
                })
                .collect();
        }
        scan_compact_cpu(prepared, actions)
    }

    /// Whether the CPU path may reuse the cohort's decompressed ephemeral keys (see
    /// [`scan_compact_auto_cached`]). On unless `ZKAS_WALLETD_CPU_EPK_REUSE=0`; read once.
    pub fn cpu_epk_reuse_enabled() -> bool {
        static V: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *V.get_or_init(|| std::env::var("ZKAS_WALLETD_CPU_EPK_REUSE").as_deref() != Ok("0"))
    }

    /// `ivk * P` for every already-decompressed ephemeral key, in affine form, on the
    /// CPU — the "device" for [`scan_compact_gpu_inner`] when there is no device.
    ///
    /// This is exactly orchard's batched agreement (`PreparedEphemeralPublicKey::
    /// batch_tabled` + `batch_agree` + `SharedSecret::batch_to_affine`): one GLV window
    /// per point with one shared normalisation, one decomposition of the scalar, one
    /// synchronised ladder over the batch, one batch normalisation of the products.
    /// The identity is mapped to `None`, as orchard refuses it as an ephemeral key
    /// (`NonIdentityPallasPoint`), so it can never yield a note there either.
    pub fn cpu_agree_points(scalar: &pallas::Scalar, epks: &[Option<pallas::Point>]) -> Vec<Option<pallas::Affine>> {
        use group::{Curve, Group};
        use pasta_curves::glv::{Decomposed, Table};
        let live: Vec<usize> = epks
            .iter()
            .enumerate()
            .filter_map(|(i, e)| match e {
                Some(p) if !bool::from(p.is_identity()) => Some(i),
                _ => None,
            })
            .collect();
        let mut out: Vec<Option<pallas::Affine>> = vec![None; epks.len()];
        if live.is_empty() {
            return out;
        }
        let points: Vec<pallas::Point> = live.iter().map(|&i| epks[i].expect("live")).collect();
        let tables = Table::<pallas::Point>::batch(&points);
        let refs: Vec<&Table<pallas::Point>> = tables.iter().collect();
        let decomposed = Decomposed::<pallas::Point>::new(scalar);
        let products = Table::mul_decomposed_batch(&refs, &decomposed);
        let mut affine = vec![pallas::Affine::default(); products.len()];
        pallas::Point::batch_normalize(&products, &mut affine);
        for (k, &i) in live.iter().enumerate() {
            out[i] = Some(affine[k]);
        }
        out
    }

    /// The light-file filter (see [`crate::light`]): the indices of `actions` that may be notes
    /// to `ivk`, judged from the first 12 bytes of each ciphertext, which is all a light record
    /// carries. Decrypted, those bytes are the note version and the diversifier `d`; a note to
    /// this key has version 2 and `d = FF1-AES256_dk(j)` for an index `j` the wallet issued, so an
    /// action survives only if `FF1⁻¹(d) < 2^64`. Every address this software derives has an
    /// index far below that (`address_at` takes a u32/u64; coinbase uses 0..256). A foreign action
    /// survives with probability 2^-8 * 2^-24.
    ///
    /// Same front half as [`scan_compact_gpu_inner`] (agreement, KDF, ChaCha20 from byte 64),
    /// over the cohort's decompressed keys when the caller has them. What survives is NOT decided
    /// here: the caller reads those actions whole and orchard decides.
    pub fn light_filter(
        ivk: &IncomingViewingKey,
        agree_scalar: Option<&pallas::Scalar>,
        actions: &[CompactActionRecord],
        epks: Option<&[Option<pallas::Point>]>,
    ) -> Vec<usize> {
        use aes::Aes256;
        use blake2b_simd::Params;
        use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
        use fpe::ff1::{BinaryNumeralString, FF1};
        use rayon::prelude::*;

        if actions.is_empty() {
            return Vec::new();
        }
        let ivk_bytes = ivk.to_bytes();
        let mut dk = [0u8; 32];
        dk.copy_from_slice(&ivk_bytes[..32]);
        // Without the scalar nothing can be ruled out: every action is a candidate (never a
        // miss; the caller then reads everything whole).
        let Some(sc) = agree_scalar.copied().or_else(|| ivk_agreement_scalar(ivk)) else {
            return (0..actions.len()).collect();
        };
        let owned: Vec<Option<pallas::Point>>;
        let epks: &[Option<pallas::Point>] = match epks {
            Some(e) if e.len() == actions.len() => e,
            _ => {
                owned = actions.par_iter().map(|r| decompress_epk(&r.ephemeral_key)).collect();
                &owned
            }
        };
        const CHUNK: usize = 256;
        actions
            .par_chunks(CHUNK)
            .zip(epks.par_chunks(CHUNK))
            .enumerate()
            .flat_map_iter(|(ci, (part, ep))| {
                let secrets = cpu_agree_points(&sc, ep);
                let ff = FF1::<Aes256>::new(&dk, 2).expect("radix 2 is valid");
                let hits: Vec<usize> = part
                    .iter()
                    .zip(secrets)
                    .enumerate()
                    .filter_map(|(i, (rec, secret))| {
                        let secret = secret?;
                        let key = Params::new()
                            .hash_length(32)
                            .personal(b"Zcash_OrchardKDF")
                            .to_state()
                            .update(&secret.to_bytes())
                            .update(&rec.ephemeral_key)
                            .finalize();
                        let mut pt = [0u8; 12];
                        pt.copy_from_slice(&rec.enc_ciphertext[..12]);
                        let mut cipher = chacha20::ChaCha20::new(key.as_bytes().into(), &[0u8; 12].into());
                        cipher.seek(64u32);
                        cipher.apply_keystream(&mut pt);
                        if pt[0] != 0x02 {
                            return None;
                        }
                        let j = ff.decrypt(&[], &BinaryNumeralString::from_bytes_le(&pt[1..12])).ok()?.to_bytes_le();
                        (j.len() == 11 && j[8..].iter().all(|&b| b == 0)).then_some(ci * CHUNK + i)
                    })
                    .collect();
                hits
            })
            .collect()
    }

    /// Recognises a key's addresses from the address alone, at any diversifier index below
    /// 2^64 (every index this software issues; Receive's random ones are below 2^63).
    ///
    /// A coinbase names its recipient in the clear, so it is matched by address, not by trial
    /// decryption. A list of derived addresses covers only that list (indices 0..256 were) and
    /// misses a payout to any other address of the wallet. Here the diversifier decrypts to its
    /// index under the key's `dk` (FF1-AES256, as in [`light_filter`]); an index below 2^64 is
    /// confirmed by deriving the address again. A stranger's address passes the index test with
    /// probability 2^-24 and then fails the comparison. Measured on mainnet (9 Dec): ~11 us per
    /// address checked, ~146 us to confirm one of ours; 10.7 M coinbase outputs over 700
    /// distinct recipients, so callers decide each recipient once.
    pub struct AddressRecogniser {
        ff: fpe::ff1::FF1<aes::Aes256>,
        ivk: IncomingViewingKey,
    }

    impl AddressRecogniser {
        pub fn new(ivk: &IncomingViewingKey) -> Self {
            let mut dk = [0u8; 32];
            dk.copy_from_slice(&ivk.to_bytes()[..32]);
            Self { ff: fpe::ff1::FF1::<aes::Aes256>::new(&dk, 2).expect("radix 2 is valid"), ivk: ivk.clone() }
        }

        /// The index at which this key derives `address`, or `None`: not this key's, or an index
        /// of 2^64 or more, which this software never issues.
        pub fn index_of(&self, address: &[u8; 43]) -> Option<u64> {
            let j = self.ff.decrypt(&[], &fpe::ff1::BinaryNumeralString::from_bytes_le(&address[..11])).ok()?.to_bytes_le();
            if j.len() != 11 || j[8..].iter().any(|&b| b != 0) {
                return None;
            }
            let index = u64::from_le_bytes(j[..8].try_into().ok()?);
            (self.ivk.address_at(index).to_raw_address_bytes() == *address).then_some(index)
        }
    }

    /// The CPU path: orchard's batch API, unchanged. Also what the GPU filter uses to
    /// confirm its candidates, which is why it is separate — calling the public entry
    /// point there would recurse.
    pub fn scan_compact_cpu(prepared: &PreparedIncomingViewingKey, actions: &[CompactActionRecord]) -> Vec<ReceivedNote> {
        let mut idx_map: Vec<usize> = Vec::with_capacity(actions.len());
        let mut outputs: Vec<(OrchardDomain, CompactAction)> = Vec::with_capacity(actions.len());
        for (i, rec) in actions.iter().enumerate() {
            let Some(ca) = rec.to_compact_action() else { continue };
            let domain = OrchardDomain::for_compact_action(&ca);
            idx_map.push(i);
            outputs.push((domain, ca));
        }
        if outputs.is_empty() {
            return Vec::new();
        }
        let results = batch::try_compact_note_decryption(std::slice::from_ref(prepared), &outputs);
        let mut received = Vec::new();
        for (pos, r) in results.into_iter().enumerate() {
            if let Some(((note, _addr), _ivk_index)) = r {
                received.push(ReceivedNote { action_index: idx_map[pos], note, memo: Vec::new() });
            }
        }
        received
    }

    /// The raw key-agreement scalar behind an incoming viewing key, so the Pallas
    /// multiplication can be handed to a device.
    ///
    /// `IncomingViewingKey::to_bytes()` is public and its second 32 bytes are exactly
    /// that scalar, canonical little-endian. Orchard stores it as a base-field element
    /// and uses it as a group scalar; that reinterpretation is exact here because
    /// Pallas's base modulus is SMALLER than its scalar modulus, so every base-field
    /// element is already a valid scalar with the same integer value. (If that were
    /// ever false the value would silently wrap and no note would ever be found — which
    /// is precisely what `gpu_scan_path_finds_exactly_what_orchard_finds` would catch,
    /// since it recovers a real note end to end.)
    ///
    /// This exposes nothing new: any caller holding the viewing key already holds this.
    pub fn ivk_agreement_scalar(ivk: &IncomingViewingKey) -> Option<pallas::Scalar> {
        use group::ff::PrimeField;
        let b = ivk.to_bytes();
        let mut s = [0u8; 32];
        s.copy_from_slice(&b[32..64]);
        Option::from(pallas::Scalar::from_repr(s))
    }

    /// GPU-assisted trial decryption: identical results to
    /// [`scan_compact_prepared`], with the Pallas key agreement done on a device.
    ///
    /// # How, and why it is safe
    ///
    /// This is a FILTER, not a reimplementation of note decryption. For every action it
    /// does the cheap half — key agreement (on the GPU), the Orchard KDF, and the
    /// ChaCha20 keystream — and then looks at ONE byte: the note-plaintext version.
    /// Orchard writes `0x02` there for every note it produces, so any action that is
    /// genuinely ours must show `0x02`. Everything that survives is handed to orchard's
    /// own `try_compact_note_decryption`, which decides.
    ///
    /// The correctness argument is therefore short: the filter's condition is implied
    /// by orchard's, so the set it passes through is a SUPERSET of orchard's. It cannot
    /// miss a note — the only failure that matters, since a missed note is a user's
    /// coins appearing to vanish. False positives cost nothing: orchard discards them,
    /// and at one byte of discrimination only ~1 action in 256 survives by chance.
    ///
    /// That ratio is also where the speed comes from. The expensive part of orchard's
    /// path is the key agreement, and this skips it for ~255 of every 256 actions —
    /// which is why the gain is not bounded by the share the key agreement takes.
    ///
    /// Deliberately reconstructs NO note and derives NO address: those need orchard
    /// internals, and needing none of them is what keeps this a filter rather than a
    /// second implementation of consensus-adjacent cryptography.
    ///
    /// Returns `None` if the device could not answer, and the caller uses the CPU path.
    /// Decompress one action's ephemeral key: recover y from x by modular square root.
    ///
    /// Exposed so a caller that sees a page before its wallets do can pay this once for
    /// the whole cohort — it depends only on the action's bytes, not on any viewing key.
    /// `None` for a non-canonical encoding, which can never yield a note.
    pub fn decompress_epk(bytes: &[u8; 32]) -> Option<pallas::Point> {
        Option::<pallas::Affine>::from(pallas::Affine::from_bytes(bytes)).map(pallas::Point::from)
    }

    /// As [`scan_compact_gpu`], but reusing ephemeral keys somebody already decompressed.
    ///
    /// Decompression is a modular square root over bytes that are the same for every
    /// wallet, so W wallets scanning one page were paying for the identical curve work W
    /// times. Measured live: ~9 wallets ride each fetched page (page-cache counters
    /// 5,595 hit / 1,404 rode-a-peer / 1,024 fetched), against 5-8 us/action to
    /// decompress — so this was ~8x of pure duplicated work on the hot path, and it is
    /// larger than the GPU agreement step that follows it.
    ///
    /// The caller owns the cache because the natural place for it is the decoded page,
    /// which the whole cohort already shares. Passing `None` decompresses here exactly
    /// as before, so nothing depends on the cache existing.
    pub fn scan_compact_gpu_cached(
        prepared: &PreparedIncomingViewingKey,
        actions: &[CompactActionRecord],
        epks: Option<&[Option<pallas::Point>]>,
        agree: impl FnOnce(&[Option<pallas::Point>]) -> Option<Vec<Option<pallas::Affine>>>,
    ) -> Option<Vec<ReceivedNote>> {
        scan_compact_gpu_inner(prepared, actions, epks, agree)
    }

    pub fn scan_compact_gpu(
        prepared: &PreparedIncomingViewingKey,
        actions: &[CompactActionRecord],
        agree: impl FnOnce(&[Option<pallas::Point>]) -> Option<Vec<Option<pallas::Affine>>>,
    ) -> Option<Vec<ReceivedNote>> {
        scan_compact_gpu_inner(prepared, actions, None, agree)
    }

    fn scan_compact_gpu_inner(
        prepared: &PreparedIncomingViewingKey,
        actions: &[CompactActionRecord],
        cached_epks: Option<&[Option<pallas::Point>]>,
        agree: impl FnOnce(&[Option<pallas::Point>]) -> Option<Vec<Option<pallas::Affine>>>,
    ) -> Option<Vec<ReceivedNote>> {
        use blake2b_simd::Params;
        use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};

        if actions.is_empty() {
            return Some(Vec::new());
        }
        // An ephemeral key that is not a valid encoding can never yield a note; it is
        // carried as `None` so positions stay aligned with `actions`.
        // Decompressing an ephemeral key is CURVE ARITHMETIC, not parsing.
        //
        // `from_bytes` recovers y from x, which needs a modular square root — an
        // exponentiation costing 6.79 us/action measured, versus 0.15 for the KDF and
        // 0.12 for ChaCha20. It was running serially on one core here, immediately
        // before handing the batch to a device, which is the same mistake as the serial
        // filter below it: offload one half of the curve work and leave the other half
        // single-threaded.
        //
        // I had reported the non-agreement cost as a ~26.7 us/action "floor" for the
        // hash and cipher. That figure was a residual (105.6 - 78.87), never a
        // measurement, and measuring it directly showed the hash and cipher are 1% of
        // it. Decompression is the part that was real.
        let decompress = |r: &CompactActionRecord| {
            Option::<pallas::Affine>::from(pallas::Affine::from_bytes(&r.ephemeral_key)).map(pallas::Point::from)
        };
        const DECOMPRESS_PAR_MIN: usize = 512;
        // A cache of the wrong length is a cache for some other page; ignore it rather
        // than index into it. Falling back costs time and can never cost a note.
        let owned_epks: Option<Vec<Option<pallas::Point>>> = match cached_epks {
            Some(e) if e.len() == actions.len() => None,
            _ if actions.len() >= DECOMPRESS_PAR_MIN => {
                use rayon::prelude::*;
                Some(actions.par_iter().map(decompress).collect())
            }
            _ => Some(actions.iter().map(decompress).collect()),
        };
        let epks: &[Option<pallas::Point>] = match (&owned_epks, cached_epks) {
            (Some(v), _) => v,
            (None, Some(e)) => e,
            (None, None) => unreachable!("owned_epks is Some whenever the cache is unusable"),
        };

        let secrets = agree(epks)?;
        if secrets.len() != actions.len() {
            return None;
        }

        // The filter below is per-action independent, so it runs across cores.
        //
        // This mattered more than the device did. Handing the key agreement to the GPU
        // made that part nearly free (74.98 -> ~3.1 us/action) but left the KDF and
        // ChaCha20 — the other 25% — running SERIALLY on one core, and this function
        // returns before it can ever reach the rayon path below. So the whole GPU win
        // was capped by the one piece still single-threaded: 3.1 + 26.7 = 29.8 us/action
        // predicted, against 31.4 measured live. The device was waiting on a for-loop.
        let filter = |i: usize, rec: &CompactActionRecord, secret: &Option<pallas::Affine>| -> Option<usize> {
            let secret = secret.as_ref()?;
            // The Orchard KDF, exactly as the spec defines it (§5.4.5.6): BLAKE2b-256
            // personalised "Zcash_OrchardKDF" over the affine shared secret then the
            // ephemeral key bytes.
            let key = Params::new()
                .hash_length(32)
                .personal(b"Zcash_OrchardKDF")
                .to_state()
                .update(&secret.to_bytes())
                .update(&rec.ephemeral_key)
                .finalize();
            // ChaCha20, zero nonce, SEEKED TO BYTE 64 — block 0 is the Poly1305 keying
            // output and is skipped. Spelled out because getting it wrong decrypts to
            // noise and then silently finds nothing at all.
            let mut pt = rec.enc_ciphertext;
            let mut cipher = chacha20::ChaCha20::new(key.as_bytes().into(), &[0u8; 12].into());
            cipher.seek(64u32);
            cipher.apply_keystream(&mut pt);
            (pt[0] == 0x02).then_some(i)
        };

        // Same threshold reasoning as the CPU path: below this the fork/join costs more
        // than the work. `collect` on an indexed parallel iterator preserves order, so
        // `candidates` stays ascending either way — which the index remap below needs.
        const FILTER_PAR_MIN: usize = 512;
        let candidates: Vec<usize> = if actions.len() >= FILTER_PAR_MIN {
            use rayon::prelude::*;
            actions
                .par_iter()
                .zip(secrets.par_iter())
                .enumerate()
                .filter_map(|(i, (rec, secret))| filter(i, rec, secret))
                .collect()
        } else {
            actions
                .iter()
                .zip(secrets.iter())
                .enumerate()
                .filter_map(|(i, (rec, secret))| filter(i, rec, secret))
                .collect()
        };

        if candidates.is_empty() {
            return Some(Vec::new());
        }
        // Orchard decides. Whatever this function returns is its verdict, not ours.
        let subset: Vec<CompactActionRecord> = candidates.iter().map(|&i| actions[i]).collect();
        Some(
            scan_compact_cpu(prepared, &subset)
                .into_iter()
                .map(|mut n| {
                    n.action_index = candidates[n.action_index];
                    n
                })
                .collect(),
        )
    }

    // ======================= THE DEVICE FILTER ==============================
    //
    // `scan_compact_gpu_inner` above sends the key agreement to a device and does
    // everything else here: Jacobian to affine, the Orchard KDF, ChaCha20, and the
    // lead-byte test. Measured, that leftover host half was ~1.3 us of the 2.87 us/pt
    // the GPU path cost, against a 0.324 us kernel — 45% of the path was marshalling
    // around the part that had been moved. The comment above says "the device was
    // waiting on a for-loop"; this is the same observation one level up, and the loop
    // is now on the device.
    //
    // What crosses the bus afterwards is one byte per action. Not a point, not a
    // secret: a verdict.
    //
    // THE RULE, UNCHANGED. The device is a filter and orchard is the judge. Everything
    // below preserves a SUPERSET of orchard's answer, because a superset is merely slow
    // and a subset is a note the user never sees. The device having any kind of bad day
    // yields `None`, which means "scan on the CPU" — never an empty candidate list.

    /// A page's ephemeral keys in the form a device takes them: affine coordinates as
    /// canonical little-endian limbs, packed ONCE for the whole cohort.
    ///
    /// This is the other half of the page cache. Decompressing the keys was already
    /// shared between wallets; turning them into limbs was not. `batch_normalize` plus
    /// two `to_repr` per key is ~5 field multiplications and an N-sized allocation, and
    /// it was being redone inside every wallet's scan — W times per page, immediately
    /// before the device call. Same duplicated-work shape as the square roots, so it is
    /// paid in the same place.
    ///
    /// `slot[i]` says what the device can be asked about action `i`:
    ///
    /// * `>= 0` — the row it occupies in `xy`.
    /// * [`PreparedEpks::ABSENT`] — the ephemeral key is not a valid encoding. Orchard
    ///   cannot decrypt such an action either (it parses the same bytes with the same
    ///   function), so excluding it is a restriction of orchard's behaviour, not of
    ///   ours, and the superset property holds.
    /// * [`PreparedEpks::FORCE`] — the ephemeral key is the identity, which has no
    ///   affine coordinates to send. Such an action goes to orchard UNCONDITIONALLY.
    ///   Dropping it would be a subset; failing the whole page over it would let any
    ///   action anyone writes push every wallet onto the CPU path, so it is neither.
    pub struct PreparedEpks {
        xy: Vec<u32>,
        slot: Vec<i32>,
        rows: usize,
    }

    impl PreparedEpks {
        /// Not a valid encoding — orchard finds nothing here either.
        pub const ABSENT: i32 = -1;
        /// No affine coordinates to send; goes to orchard regardless.
        pub const FORCE: i32 = -2;

        /// Rows actually sent to the device.
        pub fn rows(&self) -> usize {
            self.rows
        }
        /// Actions covered — must equal the caller's action count or the cache is for
        /// some other page.
        pub fn len(&self) -> usize {
            self.slot.len()
        }
        pub fn is_empty(&self) -> bool {
            self.slot.is_empty()
        }
        /// The packed limbs, 16 u32 per row: x then y, canonical little-endian.
        pub fn xy(&self) -> &[u32] {
            &self.xy
        }

        /// What the device was told about action `i`: a row index, or [`Self::ABSENT`]
        /// / [`Self::FORCE`]. Exposed so a differential test can assert the mapping
        /// rather than reconstruct it and then have to check its own reconstruction.
        pub fn slot(&self, action: usize) -> i32 {
            self.slot.get(action).copied().unwrap_or(Self::ABSENT)
        }
    }

    /// Pack a cohort's decompressed ephemeral keys for the device. Cheap enough to do
    /// per page and far too expensive to do per wallet per page.
    pub fn prepare_epks(epks: &[Option<pallas::Point>]) -> PreparedEpks {
        use group::Curve;
        use group::ff::PrimeField;
        use pasta_curves::arithmetic::CurveAffine;

        let idx: Vec<usize> = epks.iter().enumerate().filter(|(_, e)| e.is_some()).map(|(i, _)| i).collect();
        let proj: Vec<pallas::Point> = idx.iter().map(|&i| epks[i].unwrap()).collect();
        // ONE inversion for the page, not one per key: `to_affine()` inverts every time
        // it is called, which is what made this step worth sharing in the first place.
        let mut affine = vec![pallas::Affine::default(); proj.len()];
        pallas::Point::batch_normalize(&proj, &mut affine);

        let mut slot = vec![PreparedEpks::ABSENT; epks.len()];
        let mut xy: Vec<u32> = Vec::with_capacity(idx.len() * 16);
        let mut rows = 0usize;
        for (k, &i) in idx.iter().enumerate() {
            let c = match Option::<pasta_curves::arithmetic::Coordinates<pallas::Affine>>::from(affine[k].coordinates()) {
                Some(c) => c,
                // The identity. Cannot be expressed as (x, y), so it is not sent — and
                // it is not dropped either.
                None => {
                    slot[i] = PreparedEpks::FORCE;
                    continue;
                }
            };
            let xb = <pallas::Base as PrimeField>::to_repr(c.x());
            let yb = <pallas::Base as PrimeField>::to_repr(c.y());
            for l in 0..8 {
                xy.push(u32::from_le_bytes([xb[l * 4], xb[l * 4 + 1], xb[l * 4 + 2], xb[l * 4 + 3]]));
            }
            for l in 0..8 {
                xy.push(u32::from_le_bytes([yb[l * 4], yb[l * 4 + 1], yb[l * 4 + 2], yb[l * 4 + 3]]));
            }
            slot[i] = rows as i32;
            rows += 1;
        }
        PreparedEpks { xy, slot, rows }
    }

    /// The device filter the daemon installs: agreement scalar, the cohort's packed
    /// limbs, the row count, and one ciphertext byte per row. Out: one verdict byte per
    /// row, or `None` meaning "I could not do this" — which is the only thing a device
    /// is ever allowed to say besides a complete answer.
    type FilterFn = dyn Fn(&pallas::Scalar, &[u32], usize, &[u8]) -> Option<Vec<u8>> + Send + Sync;
    static GPU_FILTER: std::sync::OnceLock<Box<FilterFn>> = std::sync::OnceLock::new();

    /// Install the device filter. Idempotent; the first call wins.
    pub fn install_gpu_filter(f: Box<FilterFn>) {
        let _ = GPU_FILTER.set(f);
    }

    /// Whether a device filter is installed.
    pub fn gpu_filter_enabled() -> bool {
        GPU_FILTER.get().is_some()
    }

    /// Trial decryption with the WHOLE per-action filter on the device.
    ///
    /// The host does three things: gather one ciphertext byte per row, ask, and hand
    /// what comes back to orchard. There is no curve arithmetic, no hash, no cipher and
    /// no per-point allocation left on this path.
    ///
    /// # Why the returned byte can be trusted with a user's coins
    ///
    /// It cannot, and it is not. The byte decides only whether orchard is asked. A `1`
    /// the device invented costs one wasted `try_compact_note_decryption`. A `0` it
    /// invented would cost a note — so every way the device can fail returns `None` for
    /// the WHOLE batch and the caller scans on the CPU. There is deliberately no path
    /// that reports a partial mask.
    ///
    /// Returns `None` if the device declined, and the caller must use the CPU.
    pub fn scan_compact_gpu_filter(
        prepared: &PreparedIncomingViewingKey,
        actions: &[CompactActionRecord],
        prep: &PreparedEpks,
        filter: impl FnOnce(&[u32], usize, &[u8]) -> Option<Vec<u8>>,
    ) -> Option<Vec<ReceivedNote>> {
        if actions.is_empty() {
            return Some(Vec::new());
        }
        // A cache of the wrong length is a cache for some other page. Refusing costs
        // time and can never cost a note.
        if prep.slot.len() != actions.len() || prep.xy.len() != prep.rows * 16 {
            return None;
        }

        // One ciphertext byte per row: the filter reads exactly one plaintext byte, so
        // one ciphertext byte is all it can use.
        let mut ct0 = vec![0u8; prep.rows];
        for (i, rec) in actions.iter().enumerate() {
            let s = prep.slot[i];
            if s >= 0 {
                ct0[s as usize] = rec.enc_ciphertext[0];
            }
        }

        let mask = if prep.rows == 0 { Vec::new() } else { filter(&prep.xy, prep.rows, &ct0)? };
        if mask.len() != prep.rows {
            return None;
        }

        let mut candidates: Vec<usize> = Vec::new();
        for i in 0..actions.len() {
            let s = prep.slot[i];
            let keep = if s >= 0 { mask[s as usize] != 0 } else { s == PreparedEpks::FORCE };
            if keep {
                candidates.push(i);
            }
        }
        if candidates.is_empty() {
            return Some(Vec::new());
        }
        // Orchard decides. Whatever this function returns is its verdict, not ours.
        let subset: Vec<CompactActionRecord> = candidates.iter().map(|&i| actions[i]).collect();
        Some(
            scan_compact_cpu(prepared, &subset)
                .into_iter()
                .map(|mut n| {
                    n.action_index = candidates[n.action_index];
                    n
                })
                .collect(),
        )
    }

    /// As [`scan_compact_auto_cached`], preferring the on-device filter when the caller
    /// has the cohort's packed ephemeral keys and a device is installed.
    ///
    /// Falls through to exactly the old behaviour otherwise — including when the device
    /// declines mid-call — so this is a speed path and never a semantic one.
    pub fn scan_compact_auto_prepared(
        prepared: &PreparedIncomingViewingKey,
        agree_scalar: Option<&pallas::Scalar>,
        actions: &[CompactActionRecord],
        prep: Option<&PreparedEpks>,
        epks: Option<&[Option<pallas::Point>]>,
    ) -> Vec<ReceivedNote> {
        if actions.len() >= GPU_MIN_BATCH {
            if let (Some(f), Some(sc), Some(p)) = (GPU_FILTER.get(), agree_scalar, prep) {
                if p.len() == actions.len() {
                    if let Some(found) = scan_compact_gpu_filter(prepared, actions, p, |xy, rows, ct0| f(sc, xy, rows, ct0))
                    {
                        return found;
                    }
                }
            }
        }
        scan_compact_auto_cached(prepared, agree_scalar, actions, epks)
    }

    /// Convenience wrapper that prepares the ivk once (see [`scan_compact_prepared`]).
    pub fn scan_compact(ivk: &IncomingViewingKey, actions: &[CompactActionRecord]) -> Vec<ReceivedNote> {
        scan_compact_prepared(&ivk.prepare(), actions)
    }
}

pub use scan::{
    CompactActionRecord, ReceivedNote, address_bytes_from_seed, canonical_fvk_bytes, fvk_bytes_from_seed, gpu_enabled, install_gpu_agree, ivk_agreement_scalar, ivk_from_seed,
    decompress_epk, scan_bundle, scan_bundle_prepared, scan_compact, scan_compact_auto, scan_compact_auto_cached, scan_compact_cpu, scan_compact_gpu, scan_compact_gpu_cached,
    scan_compact_prepared, trim_memo,
    PreparedEpks, gpu_filter_enabled, install_gpu_filter, prepare_epks, scan_compact_auto_prepared, scan_compact_gpu_filter,
    cpu_agree_points, cpu_epk_reuse_enabled, light_filter,
};

#[cfg(feature = "circuit-core")]
pub mod build {
    use crate::bundle::{ActionWire, ShieldedBundle};
    use crate::verify::sighash;
    use orchard::{
        Action, Address, Anchor, Bundle,
        builder::{Builder, BundleType},
        bundle::{Authorization, Authorized},
        circuit::ProvingKey,
        keys::{FullViewingKey, Scope, SpendAuthorizingKey, SpendingKey},
        note::{ExtractedNoteCommitment, Note},
        primitives::redpallas::{Signature, SpendAuth},
        tree::MerklePath,
        value::NoteValue,
    };
    use pasta_curves::pallas;
    use rand_core::{CryptoRng, RngCore};
    use std::sync::OnceLock;

    pub use crate::payment_check::{ActionDisclosure, PaymentCheckError, check_prepared_payment};

    /// The process-wide Orchard [`ProvingKey`], built once and reused.
    ///
    /// `ProvingKey::build(crate::verify::CIRCUIT_VERSION)` is a multi-minute Halo 2 keygen; rebuilding it per
    /// payment (as the wallet builders originally did) dominated every send —
    /// live pool payouts measured ~5 minutes each, almost all of it keygen.
    /// The key is deterministic and read-only, so one shared instance serves
    /// every proof for the life of the process. Callers that want to hide the
    /// one-time cost can invoke this at startup from a background thread.
    pub fn proving_key() -> &'static ProvingKey {
        static PROVING_KEY: OnceLock<ProvingKey> = OnceLock::new();
        PROVING_KEY.get_or_init(|| ProvingKey::build(crate::verify::CIRCUIT_VERSION))
    }

    /// A wallet's Orchard keys, derived from a 32-byte seed.
    pub struct ShieldedKeys {
        sk: SpendingKey,
        fvk: FullViewingKey,
    }

    impl ShieldedKeys {
        /// Derive keys from a seed. Returns `None` if the seed is not a valid
        /// Orchard spending key (negligibly rare).
        pub fn from_seed(seed: [u8; 32]) -> Option<Self> {
            let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes(seed))?;
            let fvk = FullViewingKey::from(&sk);
            Some(Self { sk, fvk })
        }

        /// The wallet's default external receiving address.
        pub fn address(&self) -> Address {
            self.fvk.address_at(0u32, Scope::External)
        }
    }

    /// Errors building a shielded bundle.
    #[derive(Debug)]
    pub enum BuildError {
        /// The Orchard bundle builder failed (e.g. unsatisfiable bundle type).
        Builder(String),
        /// Proof creation failed.
        Proof(String),
        /// The builder produced no bundle (nothing to spend or output).
        Empty,
    }

    /// Actions in every Stage W uniform transaction (spec 02 U0). Mirrored by
    /// `zkas_wallet_engine::uniform::UNIFORM_ACTIONS`, which asserts the two agree.
    pub const UNIFORM_ACTIONS: usize = 4;

    /// Orchard bundle type of a uniform transaction: padded with Orchard's native dummies (random
    /// zero-value spends, outputs to random addresses with no OVK) to exactly
    /// [`UNIFORM_ACTIONS`] actions (spec 02 W2/W3). Never pad with notes to our own addresses:
    /// that reveals the real input/output count to every holder of the wallet's viewing key.
    pub const UNIFORM_BUNDLE_TYPE: BundleType = BundleType::Transactional { bundle_required: false, pad_to_minimum: Some(UNIFORM_ACTIONS as u8) };

    /// The public shape a payment builder produces.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct SendShape {
        /// Stage W: at most 4 spends and 3 payees, padded to exactly 4 actions, change output
        /// always present (possibly zero), and the action count asserted before proving.
        pub uniform: bool,
        /// Send change to the wallet's INTERNAL address 0 instead of external address 0 (spec
        /// 10-CORE B1, 02 W6). Requires every client that can hold this seed to run the spec 11
        /// R4 internal-IVK trigger scan, or the change is invisible to it.
        pub internal_change: bool,
        /// Split the change across up to this many notes (0 and 1 = one note), but ONLY into
        /// output slots the bundle pads with dummies anyway: the action count, the proof work,
        /// the size and so the fee are exactly those of a single-change transaction, and a
        /// real output is indistinguishable from a dummy on chain. Each change note matures on
        /// its own, so the next payment does not wait for the whole change to (the
        /// "ready-note ladder" refilled by ordinary sends). Never use for consolidation.
        pub change_parts: u8,
        /// No change part below this value (sompi): small change stays one note.
        pub change_part_min: u64,
        /// Actions a change split may ADD beyond the padded count (never in the uniform shape,
        /// which is always 4). The caller sets it only after checking its fee still clears the
        /// relay minimum for the larger bundle; it costs one action's proving time each.
        pub change_extra_actions: u8,
    }

    impl SendShape {
        /// Today's shape: `BundleType::DEFAULT` (pad to 2), external change.
        pub const LEGACY: SendShape = SendShape { uniform: false, internal_change: false, change_parts: 1, change_part_min: 0, change_extra_actions: 0 };
        /// Stage W with external change (the opt-in default of `uniform_v1`).
        pub const UNIFORM: SendShape = SendShape { uniform: true, internal_change: false, change_parts: 1, change_part_min: 0, change_extra_actions: 0 };
        /// Stage W with internal change.
        pub const UNIFORM_INTERNAL: SendShape = SendShape { uniform: true, internal_change: true, change_parts: 1, change_part_min: 0, change_extra_actions: 0 };

        /// This shape with its change split as described on [`SendShape::change_parts`].
        pub const fn with_change_split(self, parts: u8, part_min: u64) -> SendShape {
            SendShape { change_parts: parts, change_part_min: part_min, ..self }
        }

        /// Let the change split add up to `n` actions (ignored by the uniform shape).
        pub const fn with_change_extra_actions(self, n: u8) -> SendShape {
            SendShape { change_extra_actions: n, ..self }
        }

        fn extra_actions(&self) -> usize {
            if self.uniform { 0 } else { self.change_extra_actions as usize }
        }

        /// The action count of the bundle this shape builds for these spends, payees and change
        /// parts: what the caller's fee must cover.
        pub fn actions_for(&self, spends: usize, payees: usize, change_parts: usize) -> usize {
            self.padded_actions(spends, payees + change_parts.max(1))
        }

        /// Actions the bundle has for `spends` spends and `outputs` outputs: uniform is always
        /// 4; `BundleType::DEFAULT` pads to max(spends, outputs, 2).
        fn padded_actions(&self, spends: usize, outputs: usize) -> usize {
            if self.uniform { UNIFORM_ACTIONS } else { spends.max(outputs).max(2) }
        }

        /// The change values: one note, or up to `change_parts` near-equal notes that fit in
        /// dummy slots (plus `change_extra_actions`) and are each at least `change_part_min`.
        /// Sums to `change` exactly.
        pub fn change_values(&self, change: u64, spends: usize, payees: usize) -> Vec<u64> {
            let spare = self.padded_actions(spends, payees + 1).saturating_sub(payees + 1) + self.extra_actions();
            let mut parts = (self.change_parts.max(1) as usize).min(1 + spare) as u64;
            while parts > 1 && change / parts < self.change_part_min.max(1) {
                parts -= 1;
            }
            let base = change / parts;
            (0..parts).map(|i| if i == 0 { base + change % parts } else { base }).collect()
        }

        fn bundle_type(&self) -> BundleType {
            if self.uniform { UNIFORM_BUNDLE_TYPE } else { BundleType::DEFAULT }
        }

        fn change_address(&self, fvk: &FullViewingKey) -> Address {
            fvk.address_at(0u32, if self.internal_change { Scope::Internal } else { Scope::External })
        }

        /// Refuse a request that cannot be a uniform transaction before any proving work.
        fn check_request(&self, spends: usize, payees: usize) -> Result<(), BuildError> {
            if self.uniform && (spends > UNIFORM_ACTIONS || payees + 1 > UNIFORM_ACTIONS) {
                return Err(BuildError::Builder(format!(
                    "a uniform transaction carries at most {UNIFORM_ACTIONS} spends and {} payees; got {spends} spends, {payees} payees",
                    UNIFORM_ACTIONS - 1
                )));
            }
            Ok(())
        }

        /// The builder output MUST have exactly 4 actions before it is proved (W2).
        fn check_built(&self, actions: usize) -> Result<(), BuildError> {
            if self.uniform && actions != UNIFORM_ACTIONS {
                return Err(BuildError::Builder(format!("uniform bundle built with {actions} actions, not {UNIFORM_ACTIONS}")));
            }
            Ok(())
        }
    }

    /// Serialize an authorized/proven Orchard bundle into our wire format, using
    /// `spend_auth_sig` to extract each action's signature (zeroed before signing)
    /// and the given bundle-level `proof` / `binding_sig`.
    pub fn to_wire<T: Authorization>(
        bundle: &Bundle<T, i64>,
        spend_auth_sig: impl Fn(&Action<T::SpendAuth>) -> [u8; 64],
        proof: Vec<u8>,
        binding_sig: [u8; 64],
    ) -> ShieldedBundle {
        let actions = bundle
            .actions()
            .iter()
            .map(|a| {
                let ct = a.encrypted_note();
                ActionWire {
                    nullifier: a.nullifier().to_bytes(),
                    rk: <[u8; 32]>::from(a.rk()),
                    cmx: a.cmx().to_bytes(),
                    cv_net: a.cv_net().to_bytes(),
                    ephemeral_key: ct.epk_bytes,
                    enc_ciphertext: ct.enc_ciphertext,
                    out_ciphertext: ct.out_ciphertext,
                    spend_auth_sig: spend_auth_sig(a),
                }
            })
            .collect();
        ShieldedBundle {
            actions,
            flags: bundle.flags().to_byte(crate::verify::BUNDLE_VERSION).expect("orchard v2 flags are always encodable"),
            value_balance: *bundle.value_balance(),
            anchor: bundle.anchor().to_bytes(),
            proof,
            binding_sig,
            burn: None,
            anchor_block: None,
        }
    }

    /// Build an **output-only** shielded bundle that mints `value` to
    /// `recipient` (spends disabled — the coinbase / value-entry case, §2.7), with
    /// a real proof and signatures over the sighash derived from `tx_context`.
    ///
    /// Output-only bundles have a negative `value_balance` (value enters the
    /// pool); they balance under the binding signature exactly as any bundle.
    pub fn build_output_only_bundle(
        pk: &ProvingKey,
        recipient: Address,
        value: u64,
        network_domain: &[u8; 32],
        tx_context: &[u8],
        mut rng: impl RngCore + CryptoRng,
    ) -> Result<ShieldedBundle, BuildError> {
        let mut builder = Builder::new(BundleType::DEFAULT, crate::verify::BUNDLE_VERSION, orchard::bundle::Flags::ENABLED, Anchor::empty_tree()).expect("orchard v2 ENABLED flags are always representable");
        builder
            .add_output(None, recipient, NoteValue::from_raw(value), [0u8; 512])
            .map_err(|e| BuildError::Builder(format!("{e:?}")))?;

        let (unauth, _meta) =
            builder.build::<i64>(&mut rng).map_err(|e| BuildError::Builder(format!("{e:?}")))?.ok_or(BuildError::Empty)?;
        let proven = unauth.create_proof(pk, &mut rng).map_err(|e| BuildError::Proof(format!("{e:?}")))?;

        // Compute the sighash over the effects (proof/sigs excluded), then sign.
        let effects = to_wire(&proven, |_| [0u8; 64], Vec::new(), [0u8; 64]);
        let msg = sighash(&effects, network_domain, tx_context);
        let authorized: Bundle<Authorized, i64> =
            proven.apply_signatures(&mut rng, msg, &[]).map_err(|e| BuildError::Proof(format!("{e:?}")))?;

        Ok(to_wire(
            &authorized,
            |a| <[u8; 64]>::from(a.authorization()),
            authorized.authorization().proof().as_ref().to_vec(),
            <[u8; 64]>::from(authorized.authorization().binding_signature()),
        ))
    }

    /// Build a **spending** shielded transaction: spend `note` (with its
    /// `merkle_path` proving membership at the anchor it roots to) and send
    /// `output_value` to `recipient`. The remainder, `note.value −
    /// output_value`, becomes the public fee (`value_balance`), collected by the
    /// miner. Proven and signed (with the real spend authority) over the sighash.
    ///
    /// The wallet is responsible for tracking each note's `merkle_path` witness as
    /// the global tree finalizes (PLAN §2.5/§2.10); here it is supplied.
    pub fn build_spend_bundle(
        pk: &ProvingKey,
        keys: &ShieldedKeys,
        note: Note,
        merkle_path: MerklePath,
        recipient: Address,
        output_value: u64,
        network_domain: &[u8; 32],
        tx_context: &[u8],
        mut rng: impl RngCore + CryptoRng,
    ) -> Result<ShieldedBundle, BuildError> {
        // The anchor is the root the supplied path proves the note into.
        let anchor = merkle_path.root(ExtractedNoteCommitment::from(note.commitment()));
        let mut builder = Builder::new(BundleType::DEFAULT, crate::verify::BUNDLE_VERSION, orchard::bundle::Flags::ENABLED, anchor).expect("orchard v2 ENABLED flags are always representable");
        builder.add_spend(keys.fvk.clone(), note, merkle_path).map_err(|e| BuildError::Builder(format!("{e:?}")))?;
        builder
            .add_output(None, recipient, NoteValue::from_raw(output_value), [0u8; 512])
            .map_err(|e| BuildError::Builder(format!("{e:?}")))?;

        let (unauth, _meta) =
            builder.build::<i64>(&mut rng).map_err(|e| BuildError::Builder(format!("{e:?}")))?.ok_or(BuildError::Empty)?;
        let proven = unauth.create_proof(pk, &mut rng).map_err(|e| BuildError::Proof(format!("{e:?}")))?;

        let effects = to_wire(&proven, |_| [0u8; 64], Vec::new(), [0u8; 64]);
        let msg = sighash(&effects, network_domain, tx_context);
        // The real spend is authorized with the spend authorizing key.
        let ask = SpendAuthorizingKey::from(&keys.sk);
        let authorized: Bundle<Authorized, i64> =
            proven.apply_signatures(&mut rng, msg, &[ask]).map_err(|e| BuildError::Proof(format!("{e:?}")))?;

        Ok(to_wire(
            &authorized,
            |a| <[u8; 64]>::from(a.authorization()),
            authorized.authorization().proof().as_ref().to_vec(),
            <[u8; 64]>::from(authorized.authorization().binding_signature()),
        ))
    }

    /// Build a **payment** shielded transaction with change: spend `note`, pay
    /// `amount` to `recipient`, return the remainder minus `fee` to `change_addr`
    /// (the sender's own address), and leave `fee` as the public `value_balance`
    /// collected by the miner. This is the real wallet spend shape — unlike
    /// [`build_spend_bundle`], the sender keeps the change instead of burning it
    /// into an oversized fee.
    ///
    /// Requires `note.value == amount + change + fee`; the caller (the wallet
    /// facade) sizes `change` from the selected note. Proven and signed with the
    /// sender's spend authority over the sighash.
    #[allow(clippy::too_many_arguments)]
    pub fn build_payment_bundle(
        pk: &ProvingKey,
        keys: &ShieldedKeys,
        note: Note,
        merkle_path: MerklePath,
        recipient: Address,
        amount: u64,
        change_addr: Address,
        fee: u64,
        network_domain: &[u8; 32],
        tx_context: &[u8],
        mut rng: impl RngCore + CryptoRng,
    ) -> Result<ShieldedBundle, BuildError> {
        let change = note.value().inner().checked_sub(amount).and_then(|v| v.checked_sub(fee)).ok_or(BuildError::Empty)?;

        let anchor = merkle_path.root(ExtractedNoteCommitment::from(note.commitment()));
        let mut builder = Builder::new(BundleType::DEFAULT, crate::verify::BUNDLE_VERSION, orchard::bundle::Flags::ENABLED, anchor).expect("orchard v2 ENABLED flags are always representable");
        builder.add_spend(keys.fvk.clone(), note, merkle_path).map_err(|e| BuildError::Builder(format!("{e:?}")))?;
        builder
            .add_output(None, recipient, NoteValue::from_raw(amount), [0u8; 512])
            .map_err(|e| BuildError::Builder(format!("{e:?}")))?;
        // The change output back to the sender keeps the remainder shielded. Even a
        // zero-value change output is a real note, preserving a uniform 2-output
        // shape (better for privacy than a variable output count).
        builder
            .add_output(None, change_addr, NoteValue::from_raw(change), [0u8; 512])
            .map_err(|e| BuildError::Builder(format!("{e:?}")))?;

        let (unauth, _meta) =
            builder.build::<i64>(&mut rng).map_err(|e| BuildError::Builder(format!("{e:?}")))?.ok_or(BuildError::Empty)?;
        let proven = unauth.create_proof(pk, &mut rng).map_err(|e| BuildError::Proof(format!("{e:?}")))?;

        let effects = to_wire(&proven, |_| [0u8; 64], Vec::new(), [0u8; 64]);
        let msg = sighash(&effects, network_domain, tx_context);
        let ask = SpendAuthorizingKey::from(&keys.sk);
        let authorized: Bundle<Authorized, i64> =
            proven.apply_signatures(&mut rng, msg, &[ask]).map_err(|e| BuildError::Proof(format!("{e:?}")))?;

        Ok(to_wire(
            &authorized,
            |a| <[u8; 64]>::from(a.authorization()),
            authorized.authorization().proof().as_ref().to_vec(),
            <[u8; 64]>::from(authorized.authorization().binding_signature()),
        ))
    }

    /// End-to-end wallet helper: build a real, proven spend of a coinbase note
    /// that is the SINGLE leaf (position 0) of the finalized global tree, and
    /// return the shielded-bundle wire bytes ready to drop into a version-2
    /// transaction's `payload`.
    ///
    /// The note is reconstructed from its public coinbase description exactly as
    /// consensus recomputes it (`derive_coinbase_note_desc` over
    /// `coinbase_txid || out_index`), so the wallet and consensus agree on the
    /// commitment. The witness is the single-leaf authentication path, so the
    /// bundle's anchor equals the minting block's (finalized) anchor. Builds its
    /// own `ProvingKey`; this is a heavy call (real Halo 2 proof).
    #[allow(clippy::too_many_arguments)]
    pub fn build_singleleaf_coinbase_spend(
        owner_seed: [u8; 32],
        coinbase_txid: [u8; 32],
        out_index: u32,
        note_value: u64,
        recipient_addr: [u8; 43],
        output_value: u64,
        network_domain: &[u8; 32],
        tx_context: &[u8],
    ) -> Result<Vec<u8>, BuildError> {
        use crate::coinbase::derive_coinbase_note_desc;
        use incrementalmerkletree::{Hashable, Level};
        use orchard::note::{RandomSeed, Rho};
        use orchard::tree::MerkleHashOrchard;

        let keys = ShieldedKeys::from_seed(owner_seed).ok_or(BuildError::Empty)?;

        // Reconstruct the coinbase note deterministically (same derivation consensus uses).
        let mut seed = Vec::with_capacity(36);
        seed.extend_from_slice(&coinbase_txid);
        seed.extend_from_slice(&out_index.to_le_bytes());
        let desc = derive_coinbase_note_desc(keys.address().to_raw_address_bytes(), &seed);
        let rho = Option::<Rho>::from(Rho::from_bytes(&desc.rho)).ok_or(BuildError::Empty)?;
        let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(desc.rseed, &rho)).ok_or(BuildError::Empty)?;
        let note = Option::<Note>::from(Note::from_parts(keys.address(), NoteValue::from_raw(note_value), rho, rseed, orchard::note::NoteVersion::V2))
            .ok_or(BuildError::Empty)?;

        // Single-leaf witness: position 0, siblings are the empty-subtree roots.
        let auth_path: [MerkleHashOrchard; 32] =
            core::array::from_fn(|i| <MerkleHashOrchard as Hashable>::empty_root(Level::from(i as u8)));
        let merkle_path = MerklePath::from_parts(0, auth_path);

        let recipient = Option::<Address>::from(Address::from_raw_address_bytes(&recipient_addr)).ok_or(BuildError::Empty)?;
        let pk = proving_key();
        let wire =
            build_spend_bundle(pk, &keys, note, merkle_path, recipient, output_value, network_domain, tx_context, rand::rng())?;
        Ok(wire.to_bytes())
    }

    /// [`build_singleleaf_coinbase_spend`] that names `anchor_block` (security fork). Same note and
    /// single-leaf witness, built through [`build_wallet_payment_multi_anchored`] so the name is
    /// set before the sighash. The fee is `note_value - output_value`; no change is left over.
    #[allow(clippy::too_many_arguments)]
    pub fn build_singleleaf_coinbase_spend_anchored(
        owner_seed: [u8; 32],
        coinbase_txid: [u8; 32],
        out_index: u32,
        note_value: u64,
        recipient_addr: [u8; 43],
        output_value: u64,
        network_domain: &[u8; 32],
        tx_context: &[u8],
        anchor_block: Option<[u8; 32]>,
    ) -> Result<Vec<u8>, BuildError> {
        use crate::coinbase::derive_coinbase_note_desc;
        use incrementalmerkletree::{Hashable, Level};
        use orchard::note::{RandomSeed, Rho};
        use orchard::tree::MerkleHashOrchard;

        let keys = ShieldedKeys::from_seed(owner_seed).ok_or(BuildError::Empty)?;
        let mut seed = Vec::with_capacity(36);
        seed.extend_from_slice(&coinbase_txid);
        seed.extend_from_slice(&out_index.to_le_bytes());
        let desc = derive_coinbase_note_desc(keys.address().to_raw_address_bytes(), &seed);
        let rho = Option::<Rho>::from(Rho::from_bytes(&desc.rho)).ok_or(BuildError::Empty)?;
        let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(desc.rseed, &rho)).ok_or(BuildError::Empty)?;
        let note = Option::<Note>::from(Note::from_parts(keys.address(), NoteValue::from_raw(note_value), rho, rseed, orchard::note::NoteVersion::V2))
            .ok_or(BuildError::Empty)?;
        let auth_path: [MerkleHashOrchard; 32] =
            core::array::from_fn(|i| <MerkleHashOrchard as Hashable>::empty_root(Level::from(i as u8)));
        let merkle_path = MerklePath::from_parts(0, auth_path);
        let fee = note_value.checked_sub(output_value).ok_or(BuildError::Empty)?;
        build_wallet_payment_multi_anchored(
            owner_seed,
            vec![(note, merkle_path)],
            &[(recipient_addr, output_value, [0u8; 512])],
            fee,
            network_domain,
            tx_context,
            false,
            anchor_block,
        )
    }

    /// End-to-end wallet payment spending one or more **arbitrary** owned notes
    /// (PLAN §2.10): spend every `(note, merkle_path)` in `inputs`, pay `amount` to
    /// `recipient_addr`, return the remainder minus `fee` as change to the sender,
    /// and leave `fee` as the public value balance. Returns the shielded-bundle wire
    /// bytes ready to drop into a version-2 transaction `payload`.
    ///
    /// All inputs must root to the **same finalized anchor** — the caller (a
    /// [`crate::walletdb::WalletDb`]) supplies live witnesses taken at one tree
    /// state, so this holds. Every spend is authorized by the sender's single spend
    /// authority. Builds its own `ProvingKey`; heavy (a real Halo 2 proof whose cost
    /// grows with the number of inputs).
    /// `recoverable` encrypts each output's details to the sender's own OVK
    /// (Zcash-standard), so any holder of this wallet's full viewing key — the wallet
    /// after a seed restore, a view-only copy on another device — can recover the
    /// recipient/amount/memo of this send. Off = nobody can, not even the sender. This
    /// stays the USER'S choice: a hosted daemon holds the view key of every phone wallet
    /// it serves, so forcing it on would hand the operator every destination. `memo`
    /// rides in the recipient's encrypted note (zeros = no memo).
    #[allow(clippy::too_many_arguments)]
    pub fn build_wallet_payment(
        owner_seed: [u8; 32],
        inputs: Vec<(Note, MerklePath)>,
        recipient_addr: [u8; 43],
        amount: u64,
        fee: u64,
        network_domain: &[u8; 32],
        tx_context: &[u8],
        recoverable: bool,
        memo: [u8; 512],
    ) -> Result<Vec<u8>, BuildError> {
        build_wallet_payment_multi(owner_seed, inputs, &[(recipient_addr, amount, memo)], fee, network_domain, tx_context, recoverable)
    }

    /// As [`build_wallet_payment`], but paying **several recipients from one
    /// transaction**.
    ///
    /// A payout run — a mining pool crediting its miners — otherwise costs one bundle
    /// per payee: one Halo 2 proof, one witness set and one relay fee each, serially.
    /// Batched, the whole run costs one. An Orchard bundle carries
    /// `max(spends, outputs)` actions, so `k` payees means `k + 1` outputs (the payees
    /// plus change) and therefore at least `k + 1` actions — the caller plans against
    /// the same standard-mass ceiling it already uses for spends.
    ///
    /// Each payee's note is encrypted to that payee alone, so recipients learn nothing
    /// about each other's amounts; `recoverable` governs only the *sender's* later
    /// ability to recover the batch through its own OVK. Fails if `payees` is empty, if
    /// any address is malformed, or if the inputs do not cover `sum(amounts) + fee`.
    #[allow(clippy::too_many_arguments)]
    pub fn build_wallet_payment_multi(
        owner_seed: [u8; 32],
        inputs: Vec<(Note, MerklePath)>,
        payees: &[([u8; 43], u64, [u8; 512])],
        fee: u64,
        network_domain: &[u8; 32],
        tx_context: &[u8],
        recoverable: bool,
    ) -> Result<Vec<u8>, BuildError> {
        build_wallet_payment_multi_anchored(owner_seed, inputs, payees, fee, network_domain, tx_context, recoverable, None)
    }

    /// [`build_wallet_payment_multi`] that also names the block whose tree root the witnesses were
    /// taken at (`anchor_block`). Mandatory from the security fork (see
    /// `kaspa_shielded_core::bundle::BUNDLE_FLAG_ANCHOR_BLOCK`), refused before it, so callers pass
    /// `Some` exactly when the network is past the activation score. It is set before the sighash
    /// is computed, so the signatures cover it.
    #[allow(clippy::too_many_arguments)]
    pub fn build_wallet_payment_multi_anchored(
        owner_seed: [u8; 32],
        inputs: Vec<(Note, MerklePath)>,
        payees: &[([u8; 43], u64, [u8; 512])],
        fee: u64,
        network_domain: &[u8; 32],
        tx_context: &[u8],
        recoverable: bool,
        anchor_block: Option<[u8; 32]>,
    ) -> Result<Vec<u8>, BuildError> {
        build_wallet_payment_multi_anchored_with(owner_seed, inputs, payees, fee, network_domain, tx_context, recoverable, anchor_block, SendShape::LEGACY)
    }

    /// [`build_wallet_payment_multi_anchored`] with an explicit [`SendShape`] (e.g. a change
    /// split) and the OS RNG.
    #[allow(clippy::too_many_arguments)]
    pub fn build_wallet_payment_multi_anchored_with(
        owner_seed: [u8; 32],
        inputs: Vec<(Note, MerklePath)>,
        payees: &[([u8; 43], u64, [u8; 512])],
        fee: u64,
        network_domain: &[u8; 32],
        tx_context: &[u8],
        recoverable: bool,
        anchor_block: Option<[u8; 32]>,
        shape: SendShape,
    ) -> Result<Vec<u8>, BuildError> {
        build_wallet_payment_multi_shaped(owner_seed, inputs, payees, fee, network_domain, tx_context, recoverable, anchor_block, shape, &mut rand::rng())
    }

    /// [`build_wallet_payment_multi_anchored`] with an explicit [`SendShape`] and RNG. The RNG
    /// drives every random choice (dummy keys, shuffles, note randomness, proof blinding,
    /// signatures), so a seeded RNG gives byte-identical output: the conformance vectors of
    /// spec 02 §7.1 T1 are built through here. Production callers pass an OS-seeded RNG.
    #[allow(clippy::too_many_arguments)]
    pub fn build_wallet_payment_multi_shaped<R: RngCore + CryptoRng>(
        owner_seed: [u8; 32],
        inputs: Vec<(Note, MerklePath)>,
        payees: &[([u8; 43], u64, [u8; 512])],
        fee: u64,
        network_domain: &[u8; 32],
        tx_context: &[u8],
        recoverable: bool,
        anchor_block: Option<[u8; 32]>,
        shape: SendShape,
        rng: &mut R,
    ) -> Result<Vec<u8>, BuildError> {
        let (first_note, first_path) = inputs.first().ok_or(BuildError::Empty)?;
        if payees.is_empty() {
            return Err(BuildError::Empty);
        }
        shape.check_request(inputs.len(), payees.len())?;
        let keys = ShieldedKeys::from_seed(owner_seed).ok_or(BuildError::Empty)?;
        let change_addr = shape.change_address(&keys.fvk);
        let ovk = recoverable.then(|| keys.fvk.to_ovk(Scope::External));

        // Resolve every payee before touching the builder, so a malformed address
        // fails the whole batch rather than emitting a partial one.
        let mut paid: u64 = 0;
        let mut recipients = Vec::with_capacity(payees.len());
        for (addr, amount, memo) in payees {
            let r = Option::<Address>::from(Address::from_raw_address_bytes(addr)).ok_or(BuildError::Empty)?;
            paid = paid.checked_add(*amount).ok_or(BuildError::Empty)?;
            recipients.push((r, *amount, *memo));
        }

        let total_in: u64 = inputs.iter().map(|(n, _)| n.value().inner()).sum();
        let change = total_in.checked_sub(paid).and_then(|v| v.checked_sub(fee)).ok_or(BuildError::Empty)?;

        // The shared anchor: all supplied witnesses were taken at one tree state.
        let anchor = first_path.root(ExtractedNoteCommitment::from(first_note.commitment()));
        let mut builder = Builder::new(shape.bundle_type(), crate::verify::BUNDLE_VERSION, orchard::bundle::Flags::ENABLED, anchor).expect("orchard v2 ENABLED flags are always representable");
        let (n_spends, n_payees) = (inputs.len(), recipients.len());
        for (note, merkle_path) in inputs {
            builder.add_spend(keys.fvk.clone(), note, merkle_path).map_err(|e| BuildError::Builder(format!("{e:?}")))?;
        }
        for (recipient, amount, memo) in recipients {
            builder
                .add_output(ovk.clone(), recipient, NoteValue::from_raw(amount), memo)
                .map_err(|e| BuildError::Builder(format!("{e:?}")))?;
        }
        // No change, no change note (outside the uniform shape, which always carries one): an
        // exact payment or a consolidation used to leave a 0-value coin in the wallet that later
        // payments then had to carry as a spend.
        if change > 0 || shape.uniform {
            for part in shape.change_values(change, n_spends, n_payees) {
                builder
                    .add_output(ovk.clone(), change_addr, NoteValue::from_raw(part), [0u8; 512])
                    .map_err(|e| BuildError::Builder(format!("{e:?}")))?;
            }
        }

        let pk = proving_key();
        let (unauth, _meta) =
            builder.build::<i64>(&mut *rng).map_err(|e| BuildError::Builder(format!("{e:?}")))?.ok_or(BuildError::Empty)?;
        shape.check_built(unauth.actions().len())?;
        let base_actions = shape.padded_actions(n_spends, n_payees + 1);
        if unauth.actions().len() > base_actions + shape.extra_actions() {
            return Err(BuildError::Builder(format!("a change split added more than {} action(s)", shape.extra_actions())));
        }
        let proven = unauth.create_proof(pk, &mut *rng).map_err(|e| BuildError::Proof(format!("{e:?}")))?;

        let mut effects = to_wire(&proven, |_| [0u8; 64], Vec::new(), [0u8; 64]);
        if let Some(block) = anchor_block {
            effects.set_anchor_block(block);
        }
        let msg = sighash(&effects, network_domain, tx_context);
        let ask = SpendAuthorizingKey::from(&keys.sk);
        let authorized: Bundle<Authorized, i64> =
            proven.apply_signatures(&mut *rng, msg, &[ask]).map_err(|e| BuildError::Proof(format!("{e:?}")))?;

        let mut wire = to_wire(
            &authorized,
            |a| <[u8; 64]>::from(a.authorization()),
            authorized.authorization().proof().as_ref().to_vec(),
            <[u8; 64]>::from(authorized.authorization().binding_signature()),
        );
        if let Some(block) = anchor_block {
            wire.set_anchor_block(block);
        }
        Ok(wire.to_bytes())
    }

    /// [`build_wallet_payment`] with an optional named anchor block; see
    /// [`build_wallet_payment_multi_anchored`].
    #[allow(clippy::too_many_arguments)]
    pub fn build_wallet_payment_anchored(
        owner_seed: [u8; 32],
        inputs: Vec<(Note, MerklePath)>,
        recipient_addr: [u8; 43],
        amount: u64,
        fee: u64,
        network_domain: &[u8; 32],
        tx_context: &[u8],
        recoverable: bool,
        memo: [u8; 512],
        anchor_block: Option<[u8; 32]>,
    ) -> Result<Vec<u8>, BuildError> {
        build_wallet_payment_multi_anchored(
            owner_seed,
            inputs,
            &[(recipient_addr, amount, memo)],
            fee,
            network_domain,
            tx_context,
            recoverable,
            anchor_block,
        )
    }

    // ============================================================================
    // Non-custodial payment: the Orchard prove/sign split as a reusable API.
    //
    // `prepare_payment` runs on a SERVER that holds only the full viewing key — it
    // builds the bundle, creates the Halo 2 proof, and signs any throwaway padding
    // dummies, but it CANNOT authorize the real spends. It hands the device a sighash
    // plus one randomizer per real spend. The device runs `sign_spend_auth` with the
    // spend key (which never leaves it) and returns signatures. `finalize_payment`
    // applies them and emits the wire bundle. The server never sees the spend key.
    // Proven end-to-end by `non_custodial_payment_api_roundtrip`.
    // ============================================================================

    /// A payment prepared by the server, awaiting on-device spend-auth signatures.
    pub struct PreparedPayment {
        pczt: orchard::pczt::Bundle,
        /// The 32-byte sighash the device signs.
        pub sighash: [u8; 32],
        /// The unsigned bundle (proof + effects, no spend-auth signatures) the device
        /// must verify and recompute the sighash from — never trust a supplied hash.
        pub effects: ShieldedBundle,
        /// Per-action plaintext so the device can check what it is authorizing
        /// ([`check_prepared_payment`]).
        pub disclosure: Vec<ActionDisclosure>,
        /// Public fee / value balance of the payment.
        pub value_balance: i64,
        /// One `(action_index, alpha)` per real spend the device must authorize.
        pub spend_auth_requests: Vec<(usize, [u8; 32])>,
    }

    /// SERVER role (viewing key + proving key only): build + prove a payment and sign
    /// its padding dummies. Returns the sighash and the per-spend randomizers the
    /// device must sign. Never sees the spend authority.
    /// `recoverable`/`memo`: see [`build_wallet_payment`].
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_payment(
        fvk: &FullViewingKey,
        inputs: Vec<(Note, MerklePath)>,
        recipient_addr: [u8; 43],
        amount: u64,
        fee: u64,
        network_domain: &[u8; 32],
        tx_context: &[u8],
        recoverable: bool,
        memo: [u8; 512],
    ) -> Result<PreparedPayment, BuildError> {
        prepare_payment_anchored(fvk, inputs, recipient_addr, amount, fee, network_domain, tx_context, recoverable, memo, None)
    }

    /// [`prepare_payment`] that names the anchor block (security fork). The block is set on the
    /// effects BEFORE the sighash, travels in [`PreparedPayment::effects`], and is re-applied by
    /// [`finalize_payment`], so the device, the server and consensus all hash the same bytes.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_payment_anchored(
        fvk: &FullViewingKey,
        inputs: Vec<(Note, MerklePath)>,
        recipient_addr: [u8; 43],
        amount: u64,
        fee: u64,
        network_domain: &[u8; 32],
        tx_context: &[u8],
        recoverable: bool,
        memo: [u8; 512],
        anchor_block: Option<[u8; 32]>,
    ) -> Result<PreparedPayment, BuildError> {
        prepare_payment_shaped(
            fvk,
            inputs,
            recipient_addr,
            amount,
            fee,
            network_domain,
            tx_context,
            recoverable,
            memo,
            anchor_block,
            SendShape::LEGACY,
            &mut rand::rng(),
        )
    }

    /// [`prepare_payment_anchored`] with an explicit [`SendShape`] and RNG (see
    /// [`build_wallet_payment_multi_shaped`]). In the uniform shape the change output is always
    /// present, even at zero value, so a 1-note payment and a 4-note payment look alike.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_payment_shaped<R: RngCore + CryptoRng>(
        fvk: &FullViewingKey,
        inputs: Vec<(Note, MerklePath)>,
        recipient_addr: [u8; 43],
        amount: u64,
        fee: u64,
        network_domain: &[u8; 32],
        tx_context: &[u8],
        recoverable: bool,
        memo: [u8; 512],
        anchor_block: Option<[u8; 32]>,
        shape: SendShape,
        rng: &mut R,
    ) -> Result<PreparedPayment, BuildError> {
        use group::ff::PrimeField;
        let ovk = recoverable.then(|| fvk.to_ovk(Scope::External));

        let (first_note, first_path) = inputs.first().ok_or(BuildError::Empty)?;
        shape.check_request(inputs.len(), 1)?;
        let recipient = Option::<Address>::from(Address::from_raw_address_bytes(&recipient_addr)).ok_or(BuildError::Empty)?;
        let change_addr = shape.change_address(fvk);
        let total_in: u64 = inputs.iter().map(|(n, _)| n.value().inner()).sum();
        let change = total_in.checked_sub(amount).and_then(|v| v.checked_sub(fee)).ok_or(BuildError::Empty)?;
        let anchor = first_path.root(ExtractedNoteCommitment::from(first_note.commitment()));

        let mut builder = Builder::new(shape.bundle_type(), crate::verify::BUNDLE_VERSION, orchard::bundle::Flags::ENABLED, anchor).expect("orchard v2 ENABLED flags are always representable");
        let n_spends = inputs.len();
        for (note, merkle_path) in inputs {
            builder.add_spend(fvk.clone(), note, merkle_path).map_err(|e| BuildError::Builder(format!("{e:?}")))?;
        }
        builder
            .add_output(ovk.clone(), recipient, NoteValue::from_raw(amount), memo)
            .map_err(|e| BuildError::Builder(format!("{e:?}")))?;
        if change > 0 || shape.uniform {
            // Every part goes to this wallet's own change address: the device's payment check
            // accepts any number of own outputs (each must decrypt to its disclosed value), and
            // each part exceeds `amount`, so none can pass for a second payment.
            for part in shape.change_values(change, n_spends, 1) {
                builder
                    .add_output(ovk.clone(), change_addr, NoteValue::from_raw(part), [0u8; 512])
                    .map_err(|e| BuildError::Builder(format!("{e:?}")))?;
            }
        }

        let pk = proving_key();
        let (mut pczt, _meta) = builder.build_for_pczt(&mut *rng).map_err(|e| BuildError::Builder(format!("{e:?}")))?;
        shape.check_built(pczt.actions().len())?;
        if pczt.actions().len() > shape.padded_actions(n_spends, 2) + shape.extra_actions() {
            return Err(BuildError::Builder(format!("a change split added more than {} action(s)", shape.extra_actions())));
        }
        pczt.create_proof(pk, &mut *rng).map_err(|e| BuildError::Proof(format!("{e:?}")))?;

        let effects = pczt.extract_effects::<i64>().map_err(|e| BuildError::Proof(format!("{e:?}")))?.ok_or(BuildError::Empty)?;
        let value_balance = *effects.value_balance();
        let mut effects_wire = to_wire(&effects, |_| [0u8; 64], Vec::new(), [0u8; 64]);
        if let Some(block) = anchor_block {
            effects_wire.set_anchor_block(block);
        }
        let sighash = crate::verify::sighash(&effects_wire, network_domain, tx_context);

        // Classify each action: throwaway dummy (server signs) vs real spend (device signs).
        let mut dummies: Vec<(usize, SpendingKey)> = Vec::new();
        let mut spend_auth_requests: Vec<(usize, [u8; 32])> = Vec::new();
        for (i, action) in pczt.actions().iter().enumerate() {
            let spend = action.spend();
            if let Some(sk) = spend.dummy_sk() {
                dummies.push((i, sk.clone()));
            } else if let Some(alpha) = spend.alpha() {
                spend_auth_requests.push((i, alpha.to_repr()));
            }
        }
        for (i, sk) in dummies {
            let ask = SpendAuthorizingKey::from(&sk);
            pczt.actions_mut()[i].sign(sighash, &ask, &mut *rng).map_err(|e| BuildError::Proof(format!("{e:?}")))?;
        }

        // Disclose each action's plaintext so the device can verify the payment instead
        // of blind-signing a hash it cannot interpret.
        let mut disclosure = Vec::with_capacity(pczt.actions().len());
        for action in pczt.actions().iter() {
            let out = action.output();
            let spend = action.spend();
            disclosure.push(ActionDisclosure {
                spend_value: spend.value().map(|v| v.inner()).unwrap_or(0),
                out_value: out.value().ok_or(BuildError::Empty)?.inner(),
                out_recipient: out.recipient().ok_or(BuildError::Empty)?.to_raw_address_bytes(),
                out_rseed: *out.rseed().ok_or(BuildError::Empty)?.as_bytes(),
                rcv: action.rcv().clone().ok_or(BuildError::Empty)?.to_bytes(),
            });
        }

        Ok(PreparedPayment { pczt, sighash, effects: effects_wire, value_balance, spend_auth_requests, disclosure })
    }

    /// [`prepare_payment_shaped`] for several payees, in the ordinary shape: the watch-only
    /// counterpart of [`build_wallet_payment_multi_anchored`]. A wallet service prepares a
    /// ballot-box carrier with it (`vote::BoxMessage::payees`: zero-value notes whose memos carry
    /// the message) for the device to check and sign like any payment: the device's check passes
    /// outputs that return to the wallet or are worth nothing, and bounds the fee.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_payment_multi<R: RngCore + CryptoRng>(
        fvk: &FullViewingKey,
        inputs: Vec<(Note, MerklePath)>,
        payees: &[([u8; 43], u64, [u8; 512])],
        fee: u64,
        network_domain: &[u8; 32],
        tx_context: &[u8],
        recoverable: bool,
        anchor_block: Option<[u8; 32]>,
        rng: &mut R,
    ) -> Result<PreparedPayment, BuildError> {
        use group::ff::PrimeField;
        let ovk = recoverable.then(|| fvk.to_ovk(Scope::External));

        let shape = SendShape::LEGACY;
        let (first_note, first_path) = inputs.first().ok_or(BuildError::Empty)?;
        if payees.is_empty() {
            return Err(BuildError::Empty);
        }
        let mut paid: u64 = 0;
        let mut recipients = Vec::with_capacity(payees.len());
        for (addr, amount, memo) in payees {
            let r = Option::<Address>::from(Address::from_raw_address_bytes(addr)).ok_or(BuildError::Empty)?;
            paid = paid.checked_add(*amount).ok_or(BuildError::Empty)?;
            recipients.push((r, *amount, *memo));
        }
        let n_payees = recipients.len();
        let change_addr = shape.change_address(fvk);
        let total_in: u64 = inputs.iter().map(|(n, _)| n.value().inner()).sum();
        let change = total_in.checked_sub(paid).and_then(|v| v.checked_sub(fee)).ok_or(BuildError::Empty)?;
        let anchor = first_path.root(ExtractedNoteCommitment::from(first_note.commitment()));

        let mut builder = Builder::new(shape.bundle_type(), crate::verify::BUNDLE_VERSION, orchard::bundle::Flags::ENABLED, anchor).expect("orchard v2 ENABLED flags are always representable");
        let n_spends = inputs.len();
        for (note, merkle_path) in inputs {
            builder.add_spend(fvk.clone(), note, merkle_path).map_err(|e| BuildError::Builder(format!("{e:?}")))?;
        }
        for (recipient, amount, memo) in recipients {
            builder
                .add_output(ovk.clone(), recipient, NoteValue::from_raw(amount), memo)
                .map_err(|e| BuildError::Builder(format!("{e:?}")))?;
        }
        if change > 0 {
            builder
                .add_output(ovk.clone(), change_addr, NoteValue::from_raw(change), [0u8; 512])
                .map_err(|e| BuildError::Builder(format!("{e:?}")))?;
        }

        let pk = proving_key();
        let (mut pczt, _meta) = builder.build_for_pczt(&mut *rng).map_err(|e| BuildError::Builder(format!("{e:?}")))?;
        if pczt.actions().len() > shape.padded_actions(n_spends, n_payees + 1) {
            return Err(BuildError::Builder("the bundle has more actions than its spends and outputs need".into()));
        }
        pczt.create_proof(pk, &mut *rng).map_err(|e| BuildError::Proof(format!("{e:?}")))?;

        let effects = pczt.extract_effects::<i64>().map_err(|e| BuildError::Proof(format!("{e:?}")))?.ok_or(BuildError::Empty)?;
        let value_balance = *effects.value_balance();
        let mut effects_wire = to_wire(&effects, |_| [0u8; 64], Vec::new(), [0u8; 64]);
        if let Some(block) = anchor_block {
            effects_wire.set_anchor_block(block);
        }
        let sighash = crate::verify::sighash(&effects_wire, network_domain, tx_context);

        // Classify each action: throwaway dummy (server signs) vs real spend (device signs).
        let mut dummies: Vec<(usize, SpendingKey)> = Vec::new();
        let mut spend_auth_requests: Vec<(usize, [u8; 32])> = Vec::new();
        for (i, action) in pczt.actions().iter().enumerate() {
            let spend = action.spend();
            if let Some(sk) = spend.dummy_sk() {
                dummies.push((i, sk.clone()));
            } else if let Some(alpha) = spend.alpha() {
                spend_auth_requests.push((i, alpha.to_repr()));
            }
        }
        for (i, sk) in dummies {
            let ask = SpendAuthorizingKey::from(&sk);
            pczt.actions_mut()[i].sign(sighash, &ask, &mut *rng).map_err(|e| BuildError::Proof(format!("{e:?}")))?;
        }

        // Disclose each action's plaintext so the device can verify the payment instead
        // of blind-signing a hash it cannot interpret.
        let mut disclosure = Vec::with_capacity(pczt.actions().len());
        for action in pczt.actions().iter() {
            let out = action.output();
            let spend = action.spend();
            disclosure.push(ActionDisclosure {
                spend_value: spend.value().map(|v| v.inner()).unwrap_or(0),
                out_value: out.value().ok_or(BuildError::Empty)?.inner(),
                out_recipient: out.recipient().ok_or(BuildError::Empty)?.to_raw_address_bytes(),
                out_rseed: *out.rseed().ok_or(BuildError::Empty)?.as_bytes(),
                rcv: action.rcv().clone().ok_or(BuildError::Empty)?.to_bytes(),
            });
        }

        Ok(PreparedPayment { pczt, sighash, effects: effects_wire, value_balance, spend_auth_requests, disclosure })
    }

    /// DEVICE role (spend key only): produce the RedPallas spend-auth signature for one
    /// real spend, from its `alpha` randomizer and the payment sighash.
    pub fn sign_spend_auth(ask: &SpendAuthorizingKey, alpha: [u8; 32], sighash: [u8; 32]) -> Option<[u8; 64]> {
        sign_spend_auth_with_rng(ask, alpha, sighash, &mut rand::rng())
    }

    /// [`sign_spend_auth`] with an explicit RNG (deterministic conformance vectors).
    pub fn sign_spend_auth_with_rng<R: RngCore + CryptoRng>(
        ask: &SpendAuthorizingKey,
        alpha: [u8; 32],
        sighash: [u8; 32],
        rng: &mut R,
    ) -> Option<[u8; 64]> {
        use group::ff::PrimeField;
        let alpha = Option::<pallas::Scalar>::from(pallas::Scalar::from_repr(alpha))?;
        let sig = ask.randomize(&alpha).sign(&mut *rng, &sighash);
        Some(<[u8; 64]>::from(&sig))
    }

    /// SERVER role: apply the device's spend-auth signatures, finalize IO, and emit the
    /// verifiable wire bundle. Still never touches the spend key.
    pub fn finalize_payment(prepared: PreparedPayment, device_sigs: Vec<(usize, [u8; 64])>) -> Result<ShieldedBundle, BuildError> {
        finalize_payment_with_rng(prepared, device_sigs, &mut rand::rng())
    }

    /// [`finalize_payment`] with an explicit RNG (deterministic conformance vectors).
    pub fn finalize_payment_with_rng<R: RngCore + CryptoRng>(
        mut prepared: PreparedPayment,
        device_sigs: Vec<(usize, [u8; 64])>,
        rng: &mut R,
    ) -> Result<ShieldedBundle, BuildError> {
        let sighash = prepared.sighash;
        for (i, sig) in device_sigs {
            let sig = Signature::<SpendAuth>::from(sig);
            // Return an error rather than indexing. One caller is a daemon endpoint whose index
            // arrives off the wire, and a panic there becomes `process::exit(1)` via the daemon's
            // panic hook. That caller bounds-checks too; this makes it impossible for a future
            // caller to reintroduce the hole.
            let action = prepared
                .pczt
                .actions_mut()
                .get_mut(i)
                .ok_or_else(|| BuildError::Proof(format!("signature for action {i}, which this bundle does not have")))?;
            action.apply_signature(sighash, sig).map_err(|e| BuildError::Proof(format!("{e:?}")))?;
        }
        prepared.pczt.finalize_io(sighash, &mut *rng).map_err(|e| BuildError::Proof(format!("{e:?}")))?;
        let unbound = prepared.pczt.extract::<i64>().map_err(|e| BuildError::Proof(format!("{e:?}")))?.ok_or(BuildError::Empty)?;
        let authorized = unbound.apply_binding_signature(sighash, &mut *rng).ok_or_else(|| BuildError::Proof("binding".into()))?;
        let mut wire = to_wire(
            &authorized,
            |a| <[u8; 64]>::from(a.authorization()),
            authorized.authorization().proof().as_ref().to_vec(),
            <[u8; 64]>::from(authorized.authorization().binding_signature()),
        );
        // Carry the named anchor block the sighash was computed over (see `prepare_payment_anchored`).
        if let Some(block) = prepared.effects.anchor_block {
            wire.set_anchor_block(block);
        }
        Ok(wire)
    }


    /// One party's contribution to a **shared** bundle: a note it owns, that note's
    /// path, and the VIEWING key the prover needs to build the circuit witness. The
    /// spend authorizing key is never part of this — the owner keeps it and signs
    /// afterwards, exactly as in the single-party [`prepare_payment`] split.
    #[derive(Clone)]
    pub struct MultiSpend {
        pub fvk: FullViewingKey,
        pub note: Note,
        pub path: MerklePath,
    }

    /// One output of a shared bundle. Every output is stated explicitly, including
    /// change: on a two-party bundle "change" belongs to a specific party, so it
    /// cannot be inferred the way [`prepare_payment`] infers a single sender's.
    #[derive(Clone)]
    pub struct MultiOutput {
        /// Supplied only by a party that wants its own send recoverable later.
        pub ovk: Option<orchard::keys::OutgoingViewingKey>,
        pub recipient: [u8; 43],
        pub value: u64,
        pub memo: [u8; 512],
    }

    /// A proved, unsigned bundle whose spends belong to **different owners**.
    pub struct PreparedMultiparty {
        /// The bundle itself. Sign with [`sign_spend_auth`] and complete with
        /// [`finalize_payment`], which applies `(action_index, signature)` pairs
        /// without caring which key produced each one.
        pub payment: PreparedPayment,
        /// `(action_index, spend_index)` for every real spend: which entry of the
        /// `spends` argument each action authorizes. A party uses this to find its
        /// own actions and check their value *before* signing, instead of trial-
        /// signing everything and trusting whatever succeeded.
        pub spend_owners: Vec<(usize, usize)>,
    }

    /// COORDINATOR role. Build and prove ONE bundle whose spends belong to different
    /// owners — the construction behind an atomic sale, swap or escrow, where both
    /// sides move or neither does.
    ///
    /// Atomicity is a property of the bundle, not of a protocol on top of it: one
    /// sighash covers every action (including each output's `enc_ciphertext`, so a
    /// memo recording the trade is signed by everyone), one proof covers every spend,
    /// and the binding signature only verifies if the whole bundle's net value equals
    /// its declared `value_balance`. No party can be made to move value unless the
    /// entire bundle confirms.
    ///
    /// **What the caller must still check.** The fee is taken as given and only checked
    /// for conservation; the node's byte-proportional minimum relay fee and the ~38-action
    /// standardness budget are enforced above this layer, as they are for
    /// [`prepare_payment`].
    ///
    /// **What the coordinator learns.** Proving requires each spender's *viewing* key,
    /// so whoever calls this sees both sides' notes. It never needs a spend key and so
    /// can never move the funds, but this is real disclosure: parties should contribute
    /// from a key scoped to the trade rather than from their main wallet.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_multiparty(
        spends: Vec<MultiSpend>,
        outputs: Vec<MultiOutput>,
        fee: u64,
        network_domain: &[u8; 32],
        tx_context: &[u8],
    ) -> Result<PreparedMultiparty, BuildError> {
        use group::ff::PrimeField;

        if spends.is_empty() || outputs.is_empty() {
            return Err(BuildError::Empty);
        }

        // The hard wire cap is enforced here, before any work is done. The tighter
        // STANDARDNESS budget — a standard transaction must fit 124,744 bytes, so
        // roughly 38 actions — is deliberately left to the caller: it is a consensus
        // and mempool constant rather than a circuit one, and `prepare_payment` treats
        // it the same way. It matters more on a shared bundle than on a single-party
        // payment, because no individual party can see the combined total, so whoever
        // coordinates must check it or the bundle dies at relay with every party
        // believing their own contribution was fine.
        let actions = spends.len().max(outputs.len());
        if actions > crate::bundle::MAX_ACTIONS_PER_BUNDLE {
            return Err(BuildError::Builder(format!(
                "{actions} actions exceeds the {} this wire format can carry",
                crate::bundle::MAX_ACTIONS_PER_BUNDLE
            )));
        }

        // Every spend must witness to ONE anchor. Orchard's builder carries a single
        // anchor for the bundle, so a path rooting anywhere else yields a proof that
        // cannot verify. Checking it here turns a late, opaque proof failure into an
        // early error that names the offending party.
        let anchor_of = |s: &MultiSpend| s.path.root(ExtractedNoteCommitment::from(s.note.commitment()));
        let anchor = anchor_of(&spends[0]);
        for (i, s) in spends.iter().enumerate().skip(1) {
            if anchor_of(s) != anchor {
                return Err(BuildError::Builder(format!(
                    "spend {i} witnesses to a different anchor; every party must witness at the same one"
                )));
            }
        }

        // Value is conserved by the binding signature at verification time regardless.
        // Checking it up front means a caller that mis-sums is told which side is short,
        // instead of being handed a bundle that silently fails to verify later.
        //
        // Checked sums, not `.sum()`: every value here is a counterparty's claim (a spend offer's
        // note value, a requested output), and with `overflow-checks` on, an overflowing `u64` sum
        // PANICS -- which the daemon embedding this (`kaspad --wallet-api`) turns into
        // `process::exit(1)`.
        let total_in = spends
            .iter()
            .try_fold(0u64, |acc, s| acc.checked_add(s.note.value().inner()))
            .ok_or_else(|| BuildError::Builder("spend values overflow u64".into()))?;
        let total_out = outputs
            .iter()
            .try_fold(0u64, |acc, o| acc.checked_add(o.value))
            .ok_or_else(|| BuildError::Builder("output values overflow u64".into()))?;
        let owed = total_out.checked_add(fee).ok_or_else(|| BuildError::Builder("outputs + fee overflow".into()))?;
        if total_in != owed {
            return Err(BuildError::Builder(format!(
                "value not conserved: spends total {total_in}, outputs {total_out} + fee {fee} = {owed}"
            )));
        }

        let mut builder = Builder::new(BundleType::DEFAULT, crate::verify::BUNDLE_VERSION, orchard::bundle::Flags::ENABLED, anchor)
            .expect("orchard v2 ENABLED flags are always representable");
        for s in &spends {
            builder
                .add_spend(s.fvk.clone(), s.note, s.path.clone())
                .map_err(|e| BuildError::Builder(format!("{e:?}")))?;
        }
        for o in &outputs {
            let recipient = Option::<Address>::from(Address::from_raw_address_bytes(&o.recipient))
                .ok_or_else(|| BuildError::Builder("output recipient is not a valid Orchard address".into()))?;
            builder
                .add_output(o.ovk.clone(), recipient, NoteValue::from_raw(o.value), o.memo)
                .map_err(|e| BuildError::Builder(format!("{e:?}")))?;
        }

        let pk = proving_key();
        let mut rng = rand::rng();
        let (mut pczt, meta) = builder.build_for_pczt(&mut rng).map_err(|e| BuildError::Builder(format!("{e:?}")))?;
        pczt.create_proof(pk, &mut rng).map_err(|e| BuildError::Proof(format!("{e:?}")))?;

        let effects = pczt.extract_effects::<i64>().map_err(|e| BuildError::Proof(format!("{e:?}")))?.ok_or(BuildError::Empty)?;
        let value_balance = *effects.value_balance();
        let effects_wire = to_wire(&effects, |_| [0u8; 64], Vec::new(), [0u8; 64]);
        let sighash = crate::verify::sighash(&effects_wire, network_domain, tx_context);

        // Which action carries which party's spend. The builder shuffles inputs into
        // actions and pads with dummies, so the mapping has to come from the builder
        // rather than from input order.
        let mut spend_owners: Vec<(usize, usize)> = Vec::with_capacity(spends.len());
        for i in 0..spends.len() {
            let action = meta
                .spend_action_index(i)
                .ok_or_else(|| BuildError::Builder(format!("builder lost spend {i}")))?;
            spend_owners.push((action, i));
        }
        spend_owners.sort_unstable();

        // Padding dummies carry no owner, so the coordinator signs them here; real
        // spends are left for their owners.
        let mut dummies: Vec<(usize, SpendingKey)> = Vec::new();
        let mut spend_auth_requests: Vec<(usize, [u8; 32])> = Vec::new();
        for (i, action) in pczt.actions().iter().enumerate() {
            let spend = action.spend();
            if let Some(sk) = spend.dummy_sk() {
                dummies.push((i, sk.clone()));
            } else if let Some(alpha) = spend.alpha() {
                spend_auth_requests.push((i, alpha.to_repr()));
            }
        }
        for (i, sk) in dummies {
            let ask = SpendAuthorizingKey::from(&sk);
            pczt.actions_mut()[i].sign(sighash, &ask, &mut rng).map_err(|e| BuildError::Proof(format!("{e:?}")))?;
        }

        let mut disclosure = Vec::with_capacity(pczt.actions().len());
        for action in pczt.actions().iter() {
            let out = action.output();
            let spend = action.spend();
            disclosure.push(ActionDisclosure {
                spend_value: spend.value().map(|v| v.inner()).unwrap_or(0),
                out_value: out.value().ok_or(BuildError::Empty)?.inner(),
                out_recipient: out.recipient().ok_or(BuildError::Empty)?.to_raw_address_bytes(),
                out_rseed: *out.rseed().ok_or(BuildError::Empty)?.as_bytes(),
                rcv: action.rcv().clone().ok_or(BuildError::Empty)?.to_bytes(),
            });
        }

        Ok(PreparedMultiparty {
            payment: PreparedPayment { pczt, sighash, effects: effects_wire, value_balance, spend_auth_requests, disclosure },
            spend_owners,
        })
    }


    /// Decode a 96-byte full viewing key. Exposed so a caller assembling a shared
    /// bundle (walletd, an SDK) can turn a party's `fvk_hex` into a key without
    /// taking a direct dependency on the Orchard crate.
    pub fn fvk_from_bytes(b: &[u8; 96]) -> Option<FullViewingKey> {
        FullViewingKey::from_bytes(b)
    }

    /// Wire size of one spend contribution: recipient 43 + value 8 + rho 32 +
    /// rseed 32 + position 4 + 32 auth-path nodes of 32 bytes.
    pub const SPEND_OFFER_LEN: usize = 43 + 8 + 32 + 32 + 4 + 32 * 32;

    /// Serialize one party's contribution to a shared bundle — the note it is
    /// putting in and that note's path — so it can be handed to whoever is
    /// coordinating [`prepare_multiparty`].
    ///
    /// Field order matches the wallet checkpoint's note encoding, so the two stay
    /// readable against each other. This carries **no** key material: a contribution
    /// is useless without the viewing key sent alongside it, and neither can spend.
    pub fn spend_offer_to_bytes(note: &Note, path: &MerklePath) -> Vec<u8> {
        let mut out = Vec::with_capacity(SPEND_OFFER_LEN);
        out.extend_from_slice(&note.recipient().to_raw_address_bytes());
        out.extend_from_slice(&note.value().inner().to_le_bytes());
        out.extend_from_slice(&note.rho().to_bytes());
        out.extend_from_slice(note.rseed().as_bytes());
        out.extend_from_slice(&path.position().to_le_bytes());
        for node in path.auth_path() {
            out.extend_from_slice(&node.to_bytes());
        }
        debug_assert_eq!(out.len(), SPEND_OFFER_LEN);
        out
    }

    /// Inverse of [`spend_offer_to_bytes`]. Returns `None` on any malformed field
    /// rather than panicking, because this parses input from a counterparty.
    pub fn spend_offer_from_bytes(b: &[u8]) -> Option<(Note, MerklePath)> {
        use orchard::note::{RandomSeed, Rho};
        use orchard::tree::MerkleHashOrchard;
        if b.len() != SPEND_OFFER_LEN {
            return None;
        }
        let addr = Option::<Address>::from(Address::from_raw_address_bytes(&b[0..43].try_into().ok()?))?;
        let value = u64::from_le_bytes(b[43..51].try_into().ok()?);
        let rho = Option::<Rho>::from(Rho::from_bytes(&b[51..83].try_into().ok()?))?;
        let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(b[83..115].try_into().ok()?, &rho))?;
        let note = Option::<Note>::from(Note::from_parts(
            addr,
            NoteValue::from_raw(value),
            rho,
            rseed,
            orchard::note::NoteVersion::V2,
        ))?;
        let position = u32::from_le_bytes(b[115..119].try_into().ok()?);
        let mut auth: Vec<MerkleHashOrchard> = Vec::with_capacity(32);
        for i in 0..32 {
            let at = 119 + i * 32;
            auth.push(Option::<MerkleHashOrchard>::from(MerkleHashOrchard::from_bytes(
                &b[at..at + 32].try_into().ok()?,
            ))?);
        }
        let auth: [MerkleHashOrchard; 32] = auth.try_into().ok()?;
        Some((note, MerklePath::from_parts(position, auth)))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use incrementalmerkletree::{Hashable, Level};
        use orchard::{
            note::{RandomSeed, Rho},
            tree::MerkleHashOrchard,
        };

        fn canon(seed: u8) -> [u8; 32] {
            let mut b = [0u8; 32];
            b[0] = seed;
            b
        }

        /// The transfer loop: the wallet spends a note it owns and the consensus
        /// verifier accepts the resulting bundle. The note sits alone at position
        /// 0 of the tree, so its authentication path is the empty-subtree roots.
        #[test]
        fn wallet_spend_bundle_verifies() {
            let pk = ProvingKey::build(crate::verify::CIRCUIT_VERSION);
            let keys = ShieldedKeys::from_seed([5u8; 32]).expect("valid seed");
            let ctx = b"zkas-spend";

            // A note worth 10_000 owned by the wallet.
            let rho = Option::<Rho>::from(Rho::from_bytes(&canon(1))).unwrap();
            let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(canon(2), &rho)).unwrap();
            let note = Option::<Note>::from(Note::from_parts(keys.address(), NoteValue::from_raw(10_000), rho, rseed, orchard::note::NoteVersion::V2)).unwrap();

            // Single-leaf tree at position 0: siblings are the empty-subtree roots.
            let auth_path: [MerkleHashOrchard; 32] =
                core::array::from_fn(|i| <MerkleHashOrchard as Hashable>::empty_root(Level::from(i as u8)));
            let merkle_path = MerklePath::from_parts(0, auth_path);

            let recipient = ShieldedKeys::from_seed([6u8; 32]).unwrap().address();
            let net = [0x11u8; 32];
            let wire =
                build_spend_bundle(&pk, &keys, note, merkle_path, recipient, 8_000, &net, ctx, rand::rng()).expect("build");

            let msg = sighash(&wire, &net, ctx);
            crate::verify::verify_bundle(&wire, &msg).expect("wallet spend bundle must verify");
            // Fee = 10_000 spent − 8_000 output = 2_000 (positive value balance).
            assert_eq!(wire.value_balance, 2_000);
        }

        /// NON-CUSTODIAL SPEND: the Orchard prove/sign split, end to end.
        ///
        /// The **prover** (a server) has only the full viewing key + proving key and
        /// builds the Halo 2 proof — it never sees the spend authority. The **signer**
        /// (the device) has only `ask` and applies the RedPallas spend-auth signatures
        /// over the sighash — it never proves. A server can therefore prepare a spend
        /// it cannot authorize, and a device authorizes it without proving. The
        /// resulting bundle verifies identically to a locally-built one.
        #[test]
        fn non_custodial_split_spend_verifies() {
            use orchard::builder::{Builder, BundleType};
            use orchard::keys::SpendAuthorizingKey;
            use orchard::value::NoteValue;

            let pk = ProvingKey::build(crate::verify::CIRCUIT_VERSION);
            let keys = ShieldedKeys::from_seed([5u8; 32]).expect("valid seed");
            let ctx = b"zkas-noncustodial";
            let net = [0x44u8; 32];

            // A note worth 10_000 owned by the wallet, alone at tree position 0.
            let rho = Option::<Rho>::from(Rho::from_bytes(&canon(1))).unwrap();
            let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(canon(2), &rho)).unwrap();
            let note = Option::<Note>::from(Note::from_parts(keys.address(), NoteValue::from_raw(10_000), rho, rseed, orchard::note::NoteVersion::V2)).unwrap();
            let auth_path: [MerkleHashOrchard; 32] =
                core::array::from_fn(|i| <MerkleHashOrchard as Hashable>::empty_root(Level::from(i as u8)));
            let merkle_path = MerklePath::from_parts(0, auth_path);
            let anchor = merkle_path.root(ExtractedNoteCommitment::from(note.commitment()));
            let recipient = ShieldedKeys::from_seed([6u8; 32]).unwrap().address();

            // Spend 10_000, send 8_000 to the recipient, no change → fee = 2_000.
            let mut builder = Builder::new(BundleType::DEFAULT, crate::verify::BUNDLE_VERSION, orchard::bundle::Flags::ENABLED, anchor).expect("orchard v2 ENABLED flags are always representable");
            builder.add_spend(keys.fvk.clone(), note, merkle_path).expect("add_spend");
            builder.add_output(None, recipient, NoteValue::from_raw(8_000), [0u8; 512]).expect("out");

            let mut rng = rand::rng();

            // === SERVER (viewing key + proving key; NO spend authority) ===
            let (mut pczt, _meta) = builder.build_for_pczt(&mut rng).expect("build_for_pczt");
            pczt.create_proof(&pk, &mut rng).expect("prove");

            // Sighash over the effects (proof/sigs excluded) — the message the device signs.
            let effects = pczt.extract_effects::<i64>().expect("effects").expect("some effects");
            let effects_wire = to_wire(&effects, |_| [0u8; 64], Vec::new(), [0u8; 64]);
            let msg = sighash(&effects_wire, &net, ctx);

            // === DEVICE (ONLY `ask`; never proves) ===
            let ask = SpendAuthorizingKey::from(&keys.sk);
            let mut signed = 0;
            for action in pczt.actions_mut() {
                if action.sign(msg, &ask, &mut rng).is_ok() {
                    signed += 1;
                }
            }
            assert_eq!(signed, 1, "exactly the one real spend action is signed on-device");

            // === SERVER (finalize + extract; still no spend authority) ===
            pczt.finalize_io(msg, &mut rng).expect("finalize_io");
            let unbound = pczt.extract::<i64>().expect("extract").expect("some unbound");
            let authorized = unbound.apply_binding_signature(msg, &mut rng).expect("bind");

            let wire = to_wire(
                &authorized,
                |a| <[u8; 64]>::from(a.authorization()),
                authorized.authorization().proof().as_ref().to_vec(),
                <[u8; 64]>::from(authorized.authorization().binding_signature()),
            );

            // The split-built bundle verifies exactly like a locally-built one.
            let m2 = sighash(&wire, &net, ctx);
            crate::verify::verify_bundle(&wire, &m2).expect("non-custodial split spend must verify");
            assert_eq!(wire.value_balance, 2_000);
        }

        /// THE ANTI-BLIND-SIGNING GUARD. A device must never sign a hash it cannot
        /// interpret: a malicious prover would simply hand back the sighash of a payment
        /// to *itself*. Here the prover is hostile — it prepares a payment to an attacker
        /// while claiming the user's recipient — and the device catches it with nothing
        /// but its own viewing key and the prover's disclosure.
        #[test]
        fn device_refuses_a_payment_it_did_not_ask_for() {
            let keys = ShieldedKeys::from_seed([12u8; 32]).unwrap();
            let net = [0x66u8; 32];
            let ctx = b"zkas-blind-sign";

            let rho = Option::<Rho>::from(Rho::from_bytes(&canon(5))).unwrap();
            let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(canon(6), &rho)).unwrap();
            let note = Option::<Note>::from(Note::from_parts(keys.address(), NoteValue::from_raw(10_000), rho, rseed, orchard::note::NoteVersion::V2)).unwrap();
            let auth_path: [MerkleHashOrchard; 32] =
                core::array::from_fn(|i| <MerkleHashOrchard as Hashable>::empty_root(Level::from(i as u8)));
            let merkle_path = MerklePath::from_parts(0, auth_path);

            let intended = ShieldedKeys::from_seed([13u8; 32]).unwrap().address().to_raw_address_bytes();
            let attacker = ShieldedKeys::from_seed([66u8; 32]).unwrap().address().to_raw_address_bytes();

            // The HOSTILE prover: the user asked to pay `intended` 6_000, but it builds a
            // bundle paying `attacker` instead. (Everything else is honest, so only the
            // device's checks stand between the user and the theft.)
            let evil = prepare_payment(
                &keys.fvk,
                vec![(note.clone(), merkle_path.clone())],
                attacker,
                6_000,
                1_000,
                &net,
                ctx,
                true,
                [0u8; 512],
            )
            .unwrap();

            // The device checks the bundle against what the USER asked for, and refuses.
            // (Which action index carries the theft depends on the builder's shuffle.)
            let verdict = check_prepared_payment(&evil.effects, &evil.disclosure, &keys.fvk, &intended, 6_000, 1_000);
            assert!(
                matches!(verdict, Err(PaymentCheckError::UnexpectedRecipient(_))),
                "device must refuse to pay the attacker, got {verdict:?}"
            );

            // And the honest payment it DID ask for passes.
            let good =
                prepare_payment(&keys.fvk, vec![(note, merkle_path)], intended, 6_000, 1_000, &net, ctx, true, [0u8; 512]).unwrap();
            check_prepared_payment(&good.effects, &good.disclosure, &keys.fvk, &intended, 6_000, 1_000)
                .expect("the payment the user asked for must verify");

            // A prover that lies in its disclosure to make a bad bundle look good is caught
            // by the commitments, which are in the bundle and bind the real note.
            for i in 0..good.disclosure.len() {
                let mut lying = good.disclosure.clone();
                lying[i].out_value = lying[i].out_value.wrapping_add(1); // "it's smaller than it looks"
                assert!(
                    matches!(
                        check_prepared_payment(&good.effects, &lying, &keys.fvk, &intended, 6_000, 1_000),
                        Err(PaymentCheckError::CommitmentMismatch(_)) | Err(PaymentCheckError::Malformed(_))
                    ),
                    "a lie about an amount must break the note commitment (action {i})"
                );

                let mut lying = good.disclosure.clone();
                lying[i].out_recipient = attacker; // "it went to them, but call it the recipient"
                assert!(
                    matches!(
                        check_prepared_payment(&good.effects, &lying, &keys.fvk, &intended, 6_000, 1_000),
                        Err(PaymentCheckError::CommitmentMismatch(_))
                    ),
                    "a lie about a recipient must break the note commitment (action {i})"
                );
            }

            // A prover that inflates the fee (skimming the difference) is caught too.
            assert!(matches!(
                check_prepared_payment(&good.effects, &good.disclosure, &keys.fvk, &intended, 6_000, 999),
                Err(PaymentCheckError::FeeMismatch { .. })
            ));

            // As is one that quietly drops the payment the user wanted to make.
            let other = ShieldedKeys::from_seed([77u8; 32]).unwrap().address().to_raw_address_bytes();
            assert!(matches!(
                check_prepared_payment(&good.effects, &good.disclosure, &keys.fvk, &other, 6_000, 1_000),
                Err(PaymentCheckError::UnexpectedRecipient(_))
            ));
        }

        /// What walletd's builder writes is what the device rebuilds. The payment-check unit tests
        /// seal their notes with the same code the check uses, so only a real bundle shows the two
        /// agree: a payment with a memo passes the memo check (with or without the sender's own
        /// copy) and fails with any other memo, and a payment to the wallet itself (a consolidation
        /// to address 0, a move to one of its receive addresses) passes the self-payment check.
        #[test]
        fn the_builders_payments_pass_the_device_checks_with_a_memo_and_to_the_wallet_itself() {
            use crate::payment_check::check_prepared_payment_with_memo;
            let keys = ShieldedKeys::from_seed([14u8; 32]).unwrap();
            let net = [0x66u8; 32];
            let ctx = b"zkas-memo-check";
            let rho = Option::<Rho>::from(Rho::from_bytes(&canon(9))).unwrap();
            let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(canon(10), &rho)).unwrap();
            let note = Option::<Note>::from(Note::from_parts(keys.address(), NoteValue::from_raw(10_000), rho, rseed, orchard::note::NoteVersion::V2)).unwrap();
            let auth_path: [MerkleHashOrchard; 32] =
                core::array::from_fn(|i| <MerkleHashOrchard as Hashable>::empty_root(Level::from(i as u8)));
            let path = MerklePath::from_parts(0, auth_path);
            let mut memo = [0u8; 512];
            memo[..9].copy_from_slice(b"invoice 7");

            let other = ShieldedKeys::from_seed([15u8; 32]).unwrap().address().to_raw_address_bytes();
            for recoverable in [true, false] {
                let paid = prepare_payment(&keys.fvk, vec![(note.clone(), path.clone())], other, 6_000, 1_000, &net, ctx, recoverable, memo).unwrap();
                check_prepared_payment_with_memo(&paid.effects, &paid.disclosure, &keys.fvk, &other, 6_000, 1_000, &memo)
                    .expect("the builder's payment carries the memo the device rebuilds");
                assert!(matches!(
                    check_prepared_payment_with_memo(&paid.effects, &paid.disclosure, &keys.fvk, &other, 6_000, 1_000, &[0u8; 512]),
                    Err(PaymentCheckError::RecipientNoteMismatch(_))
                ));
            }

            let mine = keys.address().to_raw_address_bytes();
            let merged = prepare_payment(&keys.fvk, vec![(note.clone(), path.clone())], mine, 9_000, 1_000, &net, ctx, true, [0u8; 512]).unwrap();
            check_prepared_payment(&merged.effects, &merged.disclosure, &keys.fvk, &mine, 9_000, 1_000)
                .expect("a consolidation decrypts for the wallet");
            check_prepared_payment_with_memo(&merged.effects, &merged.disclosure, &keys.fvk, &mine, 9_000, 1_000, &[0u8; 512])
                .expect("a consolidation carries no memo");

            let far = keys.fvk.address_at(6_501_211_423_170_836_209u64, orchard::keys::Scope::External).to_raw_address_bytes();
            let moved = prepare_payment(&keys.fvk, vec![(note, path)], far, 6_000, 1_000, &net, ctx, true, memo).unwrap();
            check_prepared_payment_with_memo(&moved.effects, &moved.disclosure, &keys.fvk, &far, 6_000, 1_000, &memo)
                .expect("a move to one of the wallet's receive addresses decrypts for it, with its memo");
        }

        /// A ballot-box carrier prepared by a wallet service for a device to sign: several
        /// zero-value notes whose memos carry a message, change back to the wallet. The device's
        /// ordinary payment check passes it as "0 to the first chunk's address" with the fee it
        /// bounds, and refuses the same shape once any chunk carries value or the change goes
        /// elsewhere. The finished bundle verifies and the message reads back from its outputs.
        #[test]
        fn a_carrier_prepared_for_a_device_passes_the_payment_check_and_carries_its_message() {
            use crate::vote::{BoxKind, BoxMessage};
            let keys = ShieldedKeys::from_seed([21u8; 32]).unwrap();
            let net = [0x77u8; 32];
            let ctx = b"zkas-carrier";
            let rho = Option::<Rho>::from(Rho::from_bytes(&canon(7))).unwrap();
            let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(canon(8), &rho)).unwrap();
            let note = Option::<Note>::from(Note::from_parts(keys.address(), NoteValue::from_raw(50_000), rho, rseed, orchard::note::NoteVersion::V2)).unwrap();
            let auth_path: [MerkleHashOrchard; 32] = core::array::from_fn(|i| <MerkleHashOrchard as Hashable>::empty_root(Level::from(i as u8)));
            let merkle_path = MerklePath::from_parts(0, auth_path);

            // Three chunks' worth of message.
            let msg = BoxMessage { kind: BoxKind::Ballot, poll_prefix: [9; 8], body: (0..1_200u32).map(|i| (i % 251) as u8).collect() };
            let payees = msg.payees().unwrap();
            assert_eq!(payees.len(), 3);
            let fee = 4_000;
            let prepared = prepare_payment_multi(&keys.fvk, vec![(note.clone(), merkle_path.clone())], &payees, fee, &net, ctx, true, None, &mut rand::rng()).unwrap();
            assert_eq!(prepared.value_balance, fee as i64);
            let to = payees[0].0;
            check_prepared_payment(&prepared.effects, &prepared.disclosure, &keys.fvk, &to, 0, fee).expect("a carrier is a payment of nothing plus a fee");
            // A larger fee than the one checked for is refused.
            assert!(matches!(check_prepared_payment(&prepared.effects, &prepared.disclosure, &keys.fvk, &to, 0, fee - 1), Err(PaymentCheckError::FeeMismatch { .. })));

            // A hostile service that puts value on a chunk (to an address it can spend from) is refused.
            let attacker = ShieldedKeys::from_seed([66u8; 32]).unwrap().address().to_raw_address_bytes();
            let mut evil_payees = payees.clone();
            evil_payees[1] = (attacker, 40_000, evil_payees[1].2);
            let evil = prepare_payment_multi(&keys.fvk, vec![(note, merkle_path)], &evil_payees, fee, &net, ctx, true, None, &mut rand::rng()).unwrap();
            assert!(matches!(check_prepared_payment(&evil.effects, &evil.disclosure, &keys.fvk, &to, 0, fee), Err(PaymentCheckError::UnexpectedRecipient(_))));

            // Device signs; the bundle verifies; the message reads back from what the box received.
            let ask = SpendAuthorizingKey::from(&keys.sk);
            let sigs: Vec<(usize, [u8; 64])> = prepared.spend_auth_requests.iter().map(|(i, alpha)| (*i, sign_spend_auth(&ask, *alpha, prepared.sighash).unwrap())).collect();
            let disclosure = prepared.disclosure.clone();
            let wire = finalize_payment(prepared, sigs).unwrap();
            crate::verify::verify_bundle(&wire, &sighash(&wire, &net, ctx)).expect("the signed carrier verifies");
            assert_eq!(disclosure.iter().filter(|d| payees.iter().any(|p| p.0 == d.out_recipient) && d.out_value == 0).count(), 3);
            assert_eq!(BoxMessage::read(&wire).expect("addressed to the box").expect("readable"), msg);
        }

        /// The reusable non-custodial API end to end, WITH change (so the bundle carries
        /// a padding dummy the server signs and a real spend the device signs).
        #[test]
        fn non_custodial_payment_api_roundtrip() {
            let keys = ShieldedKeys::from_seed([7u8; 32]).unwrap();
            let net = [0x55u8; 32];
            let ctx = b"zkas-nc-api";

            let rho = Option::<Rho>::from(Rho::from_bytes(&canon(3))).unwrap();
            let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(canon(4), &rho)).unwrap();
            let note = Option::<Note>::from(Note::from_parts(keys.address(), NoteValue::from_raw(10_000), rho, rseed, orchard::note::NoteVersion::V2)).unwrap();
            let auth_path: [MerkleHashOrchard; 32] =
                core::array::from_fn(|i| <MerkleHashOrchard as Hashable>::empty_root(Level::from(i as u8)));
            let merkle_path = MerklePath::from_parts(0, auth_path);
            let recipient = ShieldedKeys::from_seed([8u8; 32]).unwrap().address();

            // SERVER (viewing key only): pay 6_000, fee 1_000 → change 3_000.
            let prepared = prepare_payment(
                &keys.fvk,
                vec![(note, merkle_path)],
                recipient.to_raw_address_bytes(),
                6_000,
                1_000,
                &net,
                ctx,
                true,
                [0u8; 512],
            )
            .expect("prepare");
            assert_eq!(prepared.value_balance, 1_000);
            assert_eq!(prepared.spend_auth_requests.len(), 1, "exactly one real spend to authorize");
            let sh = prepared.sighash;

            // DEVICE (spend key only): sign each requested spend.
            let ask = SpendAuthorizingKey::from(&keys.sk);
            let device_sigs: Vec<(usize, [u8; 64])> = prepared
                .spend_auth_requests
                .iter()
                .map(|(i, alpha)| (*i, sign_spend_auth(&ask, *alpha, sh).expect("device sign")))
                .collect();

            // SERVER: finalize + verify.
            let wire = finalize_payment(prepared, device_sigs).expect("finalize");
            let msg = crate::verify::sighash(&wire, &net, ctx);
            crate::verify::verify_bundle(&wire, &msg).expect("non-custodial payment must verify");
            assert_eq!(wire.value_balance, 1_000);
        }

        /// The full loop: the wallet builds a real shielded bundle, and the
        /// consensus verifier accepts it under the same sighash.
        #[test]
        fn wallet_built_bundle_verifies() {
            let pk = ProvingKey::build(crate::verify::CIRCUIT_VERSION);
            let keys = ShieldedKeys::from_seed([3u8; 32]).expect("valid seed");
            let ctx = b"zkas-wallet-roundtrip";
            let net = [0x22u8; 32];

            let wire = build_output_only_bundle(&pk, keys.address(), 1_000, &net, ctx, rand::rng()).expect("build");

            let msg = sighash(&wire, &net, ctx);
            crate::verify::verify_bundle(&wire, &msg).expect("wallet-built bundle must verify");

            // A different tx context must not verify under the wallet's sighash.
            let other = sighash(&wire, &net, b"different-context");
            assert!(crate::verify::verify_bundle(&wire, &other).is_err());

            // A different network domain must not verify either (replay protection):
            // this bundle signed for network `net` is invalid on another chain.
            let other_net = sighash(&wire, &[0x23u8; 32], ctx);
            assert!(crate::verify::verify_bundle(&wire, &other_net).is_err());
        }

        /// Send → receive: a bundle built to a recipient's address is recovered by
        /// that recipient's incoming viewing key (and by no one else's).
        #[test]
        fn scan_recovers_sent_note() {
            let pk = ProvingKey::build(crate::verify::CIRCUIT_VERSION);
            let recipient = ShieldedKeys::from_seed([2u8; 32]).expect("valid seed");
            let wire =
                build_output_only_bundle(&pk, recipient.address(), 4242, &[0x33u8; 32], b"ctx", rand::rng()).expect("build");

            let ivk = crate::wallet::ivk_from_seed([2u8; 32]).unwrap();
            let received = crate::wallet::scan_bundle(&ivk, &wire);
            assert_eq!(received.len(), 1, "recipient recovers exactly the note sent to it");
            assert_eq!(received[0].value(), 4242);

            // A stranger's viewing key recovers nothing.
            let stranger = crate::wallet::ivk_from_seed([9u8; 32]).unwrap();
            assert!(crate::wallet::scan_bundle(&stranger, &wire).is_empty());
        }

        /// The crux of the compact-archive design: scanning the 148-byte compact
        /// records (no proof, no signatures) recovers the *identical* note as
        /// scanning the full bundle. If this holds, the node can prune the 76%
        /// verify-only bulk and still serve wallets a complete, scannable history.
        #[test]
        fn compact_scan_matches_full_scan() {
            use crate::wallet::CompactActionRecord;
            let pk = ProvingKey::build(crate::verify::CIRCUIT_VERSION);
            let recipient = ShieldedKeys::from_seed([2u8; 32]).expect("valid seed");
            let wire =
                build_output_only_bundle(&pk, recipient.address(), 4242, &[0x33u8; 32], b"ctx", rand::rng()).expect("build");

            let ivk = crate::wallet::ivk_from_seed([2u8; 32]).unwrap();

            // Baseline: full-bundle scan recovers the note.
            let full = crate::wallet::scan_bundle(&ivk, &wire);
            assert_eq!(full.len(), 1, "full scan recovers the note");

            // Distill every action to its 148-byte compact record; serialization roundtrips.
            let compact: Vec<CompactActionRecord> = wire.actions.iter().map(CompactActionRecord::from_wire).collect();
            for rec in &compact {
                assert_eq!(rec.to_bytes().len(), CompactActionRecord::SERIALIZED_LEN);
                assert_eq!(CompactActionRecord::from_bytes(&rec.to_bytes()), Some(*rec));
            }

            // Compact scan recovers the SAME note: same position, same value.
            let via_compact = crate::wallet::scan_compact(&ivk, &compact);
            assert_eq!(via_compact.len(), 1, "compact scan recovers exactly the note");
            assert_eq!(via_compact[0].action_index, full[0].action_index, "same action position");
            assert_eq!(via_compact[0].value(), full[0].value(), "compact recovers the same value");
            assert_eq!(via_compact[0].value(), 4242);

            // And the compact-recovered note is spendable-consistent: its commitment
            // equals the on-chain cmx carried in the compact record.
            let cmx = orchard::note::ExtractedNoteCommitment::from(via_compact[0].note.commitment());
            assert_eq!(cmx.to_bytes(), compact[via_compact[0].action_index].cmx, "recovered note commits to the archived cmx");

            // A stranger recovers nothing from the compact records either.
            let stranger = crate::wallet::ivk_from_seed([9u8; 32]).unwrap();
            assert!(crate::wallet::scan_compact(&stranger, &compact).is_empty());
        }

        /// The GPU scan path finds exactly what orchard finds — on real notes.
        ///
        /// `scan_compact_gpu` reimplements the cheap half of trial decryption (KDF,
        /// ChaCha20, plaintext parse, commitment check) so the expensive half (the
        /// Pallas key agreement) can run on a device. A mistake in that reimplementation
        /// means missed notes, which a user experiences as their coins vanishing — so it
        /// is checked against orchard on a real bundle rather than reasoned about.
        ///
        /// The key agreement is done on the CPU here, so this tests the pipeline itself
        /// and passes on any machine. The device is checked separately (`zkas-gpu`),
        /// where 1024 points came back byte-identical to `pasta_curves`.
        #[test]
        fn gpu_scan_path_finds_exactly_what_orchard_finds() {
            use crate::wallet::CompactActionRecord;
            use group::Curve;
            let pk = ProvingKey::build(crate::verify::CIRCUIT_VERSION);
            let recipient = ShieldedKeys::from_seed([2u8; 32]).expect("valid seed");
            let wire =
                build_output_only_bundle(&pk, recipient.address(), 4242, &[0x33u8; 32], b"ctx", rand::rng()).expect("build");
            let compact: Vec<CompactActionRecord> = wire.actions.iter().map(CompactActionRecord::from_wire).collect();

            let ivk = crate::wallet::ivk_from_seed([2u8; 32]).unwrap();
            let prepared = ivk.prepare();
            // Stand in for the device: the same ivk·epk, on the CPU.
            let ivk_scalar = crate::wallet::ivk_agreement_scalar(&ivk).unwrap();
            let agree = |epks: &[Option<pasta_curves::pallas::Point>]| {
                Some(epks.iter().map(|e| e.map(|p| (p * ivk_scalar).to_affine())).collect())
            };

            let via_gpu = crate::wallet::scan_compact_gpu(&prepared, &compact, agree).expect("path ran");
            let via_cpu = crate::wallet::scan_compact_prepared(&prepared, &compact);
            assert_eq!(via_gpu.len(), via_cpu.len(), "same number of notes");
            assert_eq!(via_gpu.len(), 1, "and it is the note we planted");
            assert_eq!(via_gpu[0].action_index, via_cpu[0].action_index, "same action position");
            assert_eq!(via_gpu[0].value(), via_cpu[0].value(), "same value");
            assert_eq!(via_gpu[0].value(), 4242);

            // A stranger's key finds nothing down the GPU path either — the filter must
            // not be loose in the direction that matters for privacy.
            let stranger = crate::wallet::ivk_from_seed([9u8; 32]).unwrap();
            let s_scalar = crate::wallet::ivk_agreement_scalar(&stranger).unwrap();
            let s_agree = |epks: &[Option<pasta_curves::pallas::Point>]| {
                Some(epks.iter().map(|e| e.map(|p| (p * s_scalar).to_affine())).collect())
            };
            let s_gpu = crate::wallet::scan_compact_gpu(&stranger.prepare(), &compact, s_agree).expect("ran");
            assert!(s_gpu.is_empty(), "a stranger recovers nothing");

            // A refusing device means "use the CPU", never "no notes".
            let refuse = |_: &[Option<pasta_curves::pallas::Point>]| None;
            assert!(crate::wallet::scan_compact_gpu(&prepared, &compact, refuse).is_none());

            // ---- the same contract for the path where the WHOLE filter is on the
            // ---- device and only a verdict byte comes back.
            //
            // The device is stood in for here by the host computing the same bytes, so
            // this runs on any machine and checks the plumbing: the slot table, the
            // ciphertext-byte gather, the mask-to-candidate mapping and the index
            // remap. The DEVICE's own arithmetic is checked against orchard on real
            // planted notes in `zkas-gpu/tests/device_filter.rs`, where it has a GPU.
            let epks: Vec<Option<pasta_curves::pallas::Point>> =
                compact.iter().map(|r| crate::wallet::decompress_epk(&r.ephemeral_key)).collect();
            let prep = crate::wallet::prepare_epks(&epks);
            assert_eq!(prep.len(), compact.len(), "one slot per action");

            // A stand-in device: the same key agreement, KDF, cipher and lead-byte test
            // the kernel does, on the host.
            let host_mask = |sc: pasta_curves::pallas::Scalar| {
                // Borrowed, not moved: the stand-in is built once per viewing key and
                // the page outlives both.
                let (compact, epks, prep) = (&compact, &epks, &prep);
                move |_xy: &[u32], rows: usize, ct0: &[u8]| -> Option<Vec<u8>> {
                    use blake2b_simd::Params;
                    use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
                    use group::GroupEncoding;
                    let mut out = vec![0u8; rows];
                    for (i, rec) in compact.iter().enumerate() {
                        let slot = prep.slot(i);
                        if slot < 0 {
                            continue;
                        }
                        let Some(epk) = epks[i] else { continue };
                        let secret = (epk * sc).to_affine();
                        let key = Params::new()
                            .hash_length(32)
                            .personal(b"Zcash_OrchardKDF")
                            .to_state()
                            .update(&secret.to_bytes())
                            .update(&rec.ephemeral_key)
                            .finalize();
                        let mut b = [ct0[slot as usize]];
                        let mut c = chacha20::ChaCha20::new(key.as_bytes().into(), &[0u8; 12].into());
                        c.seek(64u32);
                        c.apply_keystream(&mut b);
                        out[slot as usize] = (b[0] == 0x02) as u8;
                    }
                    Some(out)
                }
            };

            let via_filter =
                crate::wallet::scan_compact_gpu_filter(&prepared, &compact, &prep, host_mask(ivk_scalar)).expect("path ran");
            assert_eq!(via_filter.len(), via_cpu.len(), "verdict path: same number of notes");
            assert_eq!(via_filter[0].action_index, via_cpu[0].action_index, "verdict path: same action position");
            assert_eq!(via_filter[0].value(), 4242, "verdict path: the note we planted");

            // A stranger finds nothing down the verdict path either.
            let s_filter = crate::wallet::scan_compact_gpu_filter(&stranger.prepare(), &compact, &prep, host_mask(s_scalar))
                .expect("ran");
            assert!(s_filter.is_empty(), "a stranger recovers nothing from the verdict path");

            // A device that declines means the CPU runs -- NOT that the wallet owns
            // nothing. This is the assertion the whole design hangs on, so it is made
            // for the verdict path too and not only for the point path above.
            assert!(crate::wallet::scan_compact_gpu_filter(&prepared, &compact, &prep, |_, _, _| None).is_none());

            // A mask of the wrong length is refused rather than indexed into.
            assert!(crate::wallet::scan_compact_gpu_filter(&prepared, &compact, &prep, |_, r, _| Some(vec![1u8; r + 1]))
                .is_none());

            // An all-ones mask still gives orchard's answer: the filter widens the
            // candidate set, it never decides. A device stuck at 1 costs time only.
            let wide = crate::wallet::scan_compact_gpu_filter(&prepared, &compact, &prep, |_, r, _| Some(vec![1u8; r]))
                .expect("ran");
            assert_eq!(wide.len(), via_cpu.len(), "a permissive mask changes nothing but speed");
            assert_eq!(wide[0].action_index, via_cpu[0].action_index);
        }

        /// ATOMIC TWO-PARTY SETTLEMENT — the construction behind a marketplace sale.
        ///
        /// One bundle carries the seller's item note and the buyer's payment note. The
        /// seller is paid, the buyer receives the item, and a value-0 note records the
        /// sale in a public registry — all under ONE sighash, so neither side can sign
        /// the trade and then disagree about what was traded. Each party signs only the
        /// action spending its own note, and neither can complete the bundle alone.
        #[test]
        fn two_party_sale_verifies_with_each_party_signing_only_its_own_spend() {
            use orchard::keys::SpendAuthorizingKey;
            use orchard::value::NoteValue;

            let seller = ShieldedKeys::from_seed([11u8; 32]).expect("valid seed");
            let buyer = ShieldedKeys::from_seed([12u8; 32]).expect("valid seed");
            let registry = ShieldedKeys::from_seed([13u8; 32]).expect("valid seed");
            let ctx = b"zkas-two-party";
            let net = [0x77u8; 32];

            let mk = |owner: &ShieldedKeys, value: u64, a: u8, b: u8| {
                let rho = Option::<Rho>::from(Rho::from_bytes(&canon(a))).unwrap();
                let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(canon(b), &rho)).unwrap();
                Option::<Note>::from(Note::from_parts(
                    owner.address(),
                    NoteValue::from_raw(value),
                    rho,
                    rseed,
                    orchard::note::NoteVersion::V2,
                ))
                .unwrap()
            };

            // The item is a note the seller controls; the payment is a note the buyer
            // controls. They sit side by side in a two-leaf tree, so both parties
            // witness at the same anchor — which prepare_multiparty requires.
            let item = mk(&seller, 1, 1, 2);
            let payment = mk(&buyer, 10_000, 3, 4);
            let cmx_item = ExtractedNoteCommitment::from(item.commitment());
            let cmx_pay = ExtractedNoteCommitment::from(payment.commitment());
            let leaf_item = MerkleHashOrchard::from_cmx(&cmx_item);
            let leaf_pay = MerkleHashOrchard::from_cmx(&cmx_pay);
            let empty = |i: usize| <MerkleHashOrchard as Hashable>::empty_root(Level::from(i as u8));
            let path_item = MerklePath::from_parts(0, core::array::from_fn(|i| if i == 0 { leaf_pay } else { empty(i) }));
            let path_pay = MerklePath::from_parts(1, core::array::from_fn(|i| if i == 0 { leaf_item } else { empty(i) }));
            assert_eq!(path_item.root(cmx_item), path_pay.root(cmx_pay), "one anchor for both parties");

            let mut memo = [0u8; 512];
            memo[..21].copy_from_slice(b"ZRC721 sale 9000 item");

            let prepared = prepare_multiparty(
                vec![
                    MultiSpend { fvk: seller.fvk.clone(), note: item, path: path_item },
                    MultiSpend { fvk: buyer.fvk.clone(), note: payment, path: path_pay },
                ],
                vec![
                    // the buyer's money reaches the seller
                    MultiOutput { ovk: None, recipient: seller.address().to_raw_address_bytes(), value: 9_000, memo: [0u8; 512] },
                    // the item reaches the buyer
                    MultiOutput { ovk: None, recipient: buyer.address().to_raw_address_bytes(), value: 1, memo: [0u8; 512] },
                    // and the sale is recorded publicly, in the same signed bundle
                    MultiOutput { ovk: None, recipient: registry.address().to_raw_address_bytes(), value: 0, memo },
                ],
                1_000,
                &net,
                ctx,
            )
            .expect("a well-formed two-party bundle must prepare");

            assert_eq!(prepared.spend_owners.len(), 2, "two real spends, one per party");

            // Each party signs ONLY the action spending its own note.
            let alpha_for = |action: usize| {
                prepared.payment.spend_auth_requests.iter().find(|(i, _)| *i == action).expect("alpha for a real spend").1
            };
            let mut sigs = Vec::new();
            for (action, owner) in prepared.spend_owners.iter().copied() {
                let ask = if owner == 0 { SpendAuthorizingKey::from(&seller.sk) } else { SpendAuthorizingKey::from(&buyer.sk) };
                sigs.push((action, sign_spend_auth(&ask, alpha_for(action), prepared.payment.sighash).expect("sign")));
            }

            let wire = finalize_payment(prepared.payment, sigs).expect("finalize");
            let msg = sighash(&wire, &net, ctx);
            crate::verify::verify_bundle(&wire, &msg).expect("the two-party bundle must verify");
            assert_eq!(wire.value_balance, 1_000, "fee is the residual, and it is public");
        }

        /// Neither party can authorize the other's spend. Swapping the two signatures
        /// does not merely produce a bundle that fails verification — it produces no
        /// bundle at all, because each signature is checked against its action's `rk`
        /// as it is applied. That is what makes this a trade rather than a way to
        /// spend someone else's note.
        #[test]
        fn a_party_cannot_sign_the_other_partys_spend() {
            use orchard::keys::SpendAuthorizingKey;
            use orchard::value::NoteValue;

            let seller = ShieldedKeys::from_seed([21u8; 32]).expect("valid seed");
            let buyer = ShieldedKeys::from_seed([22u8; 32]).expect("valid seed");
            let ctx = b"zkas-two-party-neg";
            let net = [0x78u8; 32];

            let mk = |owner: &ShieldedKeys, value: u64, a: u8, b: u8| {
                let rho = Option::<Rho>::from(Rho::from_bytes(&canon(a))).unwrap();
                let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(canon(b), &rho)).unwrap();
                Option::<Note>::from(Note::from_parts(owner.address(), NoteValue::from_raw(value), rho, rseed, orchard::note::NoteVersion::V2)).unwrap()
            };
            let a_note = mk(&seller, 4_000, 5, 6);
            let b_note = mk(&buyer, 6_000, 7, 8);
            let cmx_a = ExtractedNoteCommitment::from(a_note.commitment());
            let cmx_b = ExtractedNoteCommitment::from(b_note.commitment());
            let leaf_a = MerkleHashOrchard::from_cmx(&cmx_a);
            let leaf_b = MerkleHashOrchard::from_cmx(&cmx_b);
            let empty = |i: usize| <MerkleHashOrchard as Hashable>::empty_root(Level::from(i as u8));
            let path_a = MerklePath::from_parts(0, core::array::from_fn(|i| if i == 0 { leaf_b } else { empty(i) }));
            let path_b = MerklePath::from_parts(1, core::array::from_fn(|i| if i == 0 { leaf_a } else { empty(i) }));

            let prepared = prepare_multiparty(
                vec![
                    MultiSpend { fvk: seller.fvk.clone(), note: a_note, path: path_a },
                    MultiSpend { fvk: buyer.fvk.clone(), note: b_note, path: path_b },
                ],
                vec![MultiOutput { ovk: None, recipient: buyer.address().to_raw_address_bytes(), value: 9_000, memo: [0u8; 512] }],
                1_000,
                &net,
                ctx,
            )
            .expect("prepare");

            let alpha_for = |action: usize| {
                prepared.payment.spend_auth_requests.iter().find(|(i, _)| *i == action).expect("alpha").1
            };
            // Deliberately sign each action with the WRONG party's key.
            let mut sigs = Vec::new();
            for (action, owner) in prepared.spend_owners.iter().copied() {
                let wrong = if owner == 0 { SpendAuthorizingKey::from(&buyer.sk) } else { SpendAuthorizingKey::from(&seller.sk) };
                sigs.push((action, sign_spend_auth(&wrong, alpha_for(action), prepared.payment.sighash).expect("sign")));
            }
            // Assembly itself refuses it: the PCZT checks each signature against its
            // action's `rk` as it applies it, so a bundle carrying the wrong party's
            // signature is never produced. There is nothing to broadcast, and nothing
            // for a verifier to have to catch later.
            let err = match finalize_payment(prepared.payment, sigs) {
                Err(e) => e,
                Ok(_) => panic!("a bundle signed by the wrong party must not assemble"),
            };
            match err {
                BuildError::Proof(m) => assert!(
                    m.contains("InvalidExternalSignature"),
                    "expected the signature to be refused against rk, got: {m}"
                ),
                other => panic!("expected a signature rejection, got {other:?}"),
            }
        }

        /// Both parties must witness at the same anchor. A mismatch is caught up front
        /// with a message that names the offending spend, rather than surfacing later
        /// as an unverifiable proof.
        #[test]
        fn mismatched_anchors_are_rejected_before_proving() {
            use orchard::value::NoteValue;

            let a = ShieldedKeys::from_seed([31u8; 32]).expect("valid seed");
            let b = ShieldedKeys::from_seed([32u8; 32]).expect("valid seed");
            let mk = |owner: &ShieldedKeys, value: u64, x: u8, y: u8| {
                let rho = Option::<Rho>::from(Rho::from_bytes(&canon(x))).unwrap();
                let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(canon(y), &rho)).unwrap();
                Option::<Note>::from(Note::from_parts(owner.address(), NoteValue::from_raw(value), rho, rseed, orchard::note::NoteVersion::V2)).unwrap()
            };
            let n1 = mk(&a, 5_000, 9, 10);
            let n2 = mk(&b, 5_000, 11, 12);
            // Two single-leaf trees: each roots to its own anchor.
            let solo: [MerkleHashOrchard; 32] =
                core::array::from_fn(|i| <MerkleHashOrchard as Hashable>::empty_root(Level::from(i as u8)));
            let p1 = MerklePath::from_parts(0, solo);
            let p2 = MerklePath::from_parts(0, solo);

            let res = prepare_multiparty(
                vec![
                    MultiSpend { fvk: a.fvk.clone(), note: n1, path: p1 },
                    MultiSpend { fvk: b.fvk.clone(), note: n2, path: p2 },
                ],
                vec![MultiOutput { ovk: None, recipient: b.address().to_raw_address_bytes(), value: 9_000, memo: [0u8; 512] }],
                1_000,
                &[0x79u8; 32],
                b"zkas-anchor-mismatch",
            );
            let err = match res {
                Err(e) => e,
                Ok(_) => panic!("differing anchors must be refused"),
            };
            match err {
                BuildError::Builder(m) => assert!(m.contains("different anchor"), "message names the problem: {m}"),
                other => panic!("expected an anchor error, got {other:?}"),
            }
        }

        /// Value must be conserved, and the caller is told which side is short instead
        /// of being handed a bundle whose binding signature will fail later.
        #[test]
        fn unbalanced_value_is_refused_with_both_totals() {
            use orchard::value::NoteValue;

            let a = ShieldedKeys::from_seed([41u8; 32]).expect("valid seed");
            let rho = Option::<Rho>::from(Rho::from_bytes(&canon(13))).unwrap();
            let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(canon(14), &rho)).unwrap();
            let note = Option::<Note>::from(Note::from_parts(a.address(), NoteValue::from_raw(1_000), rho, rseed, orchard::note::NoteVersion::V2)).unwrap();
            let solo: [MerkleHashOrchard; 32] =
                core::array::from_fn(|i| <MerkleHashOrchard as Hashable>::empty_root(Level::from(i as u8)));

            let res = prepare_multiparty(
                vec![MultiSpend { fvk: a.fvk.clone(), note, path: MerklePath::from_parts(0, solo) }],
                vec![MultiOutput { ovk: None, recipient: a.address().to_raw_address_bytes(), value: 900, memo: [0u8; 512] }],
                50, // 900 + 50 != 1000
                &[0x7au8; 32],
                b"zkas-unbalanced",
            );
            let err = match res {
                Err(e) => e,
                Ok(_) => panic!("an unbalanced bundle must be refused"),
            };
            match err {
                BuildError::Builder(m) => assert!(m.contains("value not conserved"), "message explains: {m}"),
                other => panic!("expected a value error, got {other:?}"),
            }
        }

        /// Totals that overflow `u64` are an ERROR, never a panic. Every value summed here is a
        /// counterparty's claim -- a spend offer's note value, a requested output -- and with
        /// `overflow-checks` on an overflowing `.sum()` panics, which `kaspad --wallet-api`
        /// turns into `process::exit(1)`.
        #[test]
        fn overflowing_totals_are_refused_not_panicked() {
            use orchard::value::NoteValue;

            let a = ShieldedKeys::from_seed([43u8; 32]).expect("valid seed");
            let half = u64::MAX / 2 + 1;
            let rho = Option::<Rho>::from(Rho::from_bytes(&canon(19))).unwrap();
            let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(canon(20), &rho)).unwrap();
            let note = Option::<Note>::from(Note::from_parts(a.address(), NoteValue::from_raw(half), rho, rseed, orchard::note::NoteVersion::V2)).unwrap();
            let solo: [MerkleHashOrchard; 32] =
                core::array::from_fn(|i| <MerkleHashOrchard as Hashable>::empty_root(Level::from(i as u8)));
            let spend = || MultiSpend { fvk: a.fvk.clone(), note, path: MerklePath::from_parts(0, solo) };
            let output = |value: u64| MultiOutput { ovk: None, recipient: a.address().to_raw_address_bytes(), value, memo: [0u8; 512] };

            // Two spends of the same note share one anchor, so the sum is what is reached first.
            let spends_overflow = prepare_multiparty(vec![spend(), spend()], vec![output(1)], 0, &[0x7cu8; 32], b"zkas-overflow-in");
            // Two outputs whose total does not fit.
            let outputs_overflow = prepare_multiparty(vec![spend()], vec![output(half), output(half)], 0, &[0x7cu8; 32], b"zkas-overflow-out");

            for (what, res) in [("spends", spends_overflow), ("outputs", outputs_overflow)] {
                match res {
                    Err(BuildError::Builder(m)) => assert!(m.contains("overflow"), "{what}: message names the overflow: {m}"),
                    Err(other) => panic!("{what}: expected an overflow error, got {other:?}"),
                    Ok(_) => panic!("{what}: an overflowing total must be refused"),
                }
            }
        }

        /// A spend contribution survives the round trip a counterparty puts it
        /// through, and a truncated or corrupt one is refused rather than
        /// half-parsed — this parses bytes supplied by the other side of a trade.
        #[test]
        fn a_spend_offer_round_trips_and_rejects_garbage() {
            use orchard::value::NoteValue;

            let owner = ShieldedKeys::from_seed([51u8; 32]).expect("valid seed");
            let rho = Option::<Rho>::from(Rho::from_bytes(&canon(15))).unwrap();
            let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(canon(16), &rho)).unwrap();
            let note = Option::<Note>::from(Note::from_parts(
                owner.address(), NoteValue::from_raw(4_242), rho, rseed, orchard::note::NoteVersion::V2)).unwrap();
            let auth: [MerkleHashOrchard; 32] =
                core::array::from_fn(|i| <MerkleHashOrchard as Hashable>::empty_root(Level::from(i as u8)));
            let path = MerklePath::from_parts(9, auth);

            let bytes = spend_offer_to_bytes(&note, &path);
            assert_eq!(bytes.len(), SPEND_OFFER_LEN);
            let (n2, p2) = spend_offer_from_bytes(&bytes).expect("round trip");
            assert_eq!(n2.value().inner(), 4_242);
            assert_eq!(n2.recipient().to_raw_address_bytes(), owner.address().to_raw_address_bytes());
            assert_eq!(p2.position(), 9);
            assert_eq!(
                p2.root(ExtractedNoteCommitment::from(n2.commitment())),
                path.root(ExtractedNoteCommitment::from(note.commitment())),
                "the decoded path roots to the same anchor"
            );

            assert!(spend_offer_from_bytes(&bytes[..bytes.len() - 1]).is_none(), "truncated is refused");

            // A non-canonical field element is refused by the parser.
            let mut bad = bytes.clone();
            for b in &mut bad[51..83] {
                *b = 0xff; // rho beyond the field modulus
            }
            assert!(spend_offer_from_bytes(&bad).is_none(), "a non-canonical rho is refused");

            // A tampered DIVERSIFIER is NOT caught here, and does not need to be: any
            // 11 bytes are a valid diversifier, so the parser has nothing to reject.
            // What catches it is the note commitment — change the recipient and the
            // commitment changes, so the supplied path no longer roots to the anchor
            // the other parties are building against, and `prepare_multiparty` refuses
            // the bundle. Integrity of a contribution comes from the anchor, not from
            // the encoding.
            let mut swapped = bytes.clone();
            swapped[0] ^= 0xff;
            let (tampered, tampered_path) = spend_offer_from_bytes(&swapped).expect("still parses");
            assert_ne!(
                tampered_path.root(ExtractedNoteCommitment::from(tampered.commitment())),
                path.root(ExtractedNoteCommitment::from(note.commitment())),
                "tampering with the recipient moves the anchor, which is what rejects it"
            );
        }


        /// The wire cap is enforced before any proving happens, so an over-large
        /// bundle costs a comparison rather than a Halo 2 proof.
        #[test]
        fn too_many_actions_is_refused_before_proving() {
            use orchard::value::NoteValue;

            let a = ShieldedKeys::from_seed([61u8; 32]).expect("valid seed");
            let rho = Option::<Rho>::from(Rho::from_bytes(&canon(17))).unwrap();
            let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(canon(18), &rho)).unwrap();
            let note = Option::<Note>::from(Note::from_parts(
                a.address(), NoteValue::from_raw(1_000), rho, rseed, orchard::note::NoteVersion::V2)).unwrap();
            let solo: [MerkleHashOrchard; 32] =
                core::array::from_fn(|i| <MerkleHashOrchard as Hashable>::empty_root(Level::from(i as u8)));

            let over = crate::bundle::MAX_ACTIONS_PER_BUNDLE + 1;
            let outputs: Vec<MultiOutput> = (0..over)
                .map(|_| MultiOutput { ovk: None, recipient: a.address().to_raw_address_bytes(), value: 1, memo: [0u8; 512] })
                .collect();

            let res = prepare_multiparty(
                vec![MultiSpend { fvk: a.fvk.clone(), note, path: MerklePath::from_parts(0, solo) }],
                outputs,
                0,
                &[0x7bu8; 32],
                b"zkas-too-many",
            );
            let err = match res {
                Err(e) => e,
                Ok(_) => panic!("an over-large bundle must be refused"),
            };
            match err {
                BuildError::Builder(m) => assert!(m.contains("exceeds"), "message names the cap: {m}"),
                other => panic!("expected a cap error, got {other:?}"),
            }
        }

    }
}

#[cfg(feature = "circuit-core")]
pub use build::{
    BuildError, PreparedPayment, ShieldedKeys, build_output_only_bundle, build_payment_bundle, build_spend_bundle, finalize_payment,
    prepare_payment, sign_spend_auth, to_wire,
};

/// The CPU path that reuses the cohort's decompressed ephemeral keys must find exactly
/// what orchard's own batch API finds, action for action. Built without a proof (only
/// note encryption is needed for a compact record), so it runs in the plain test build.
#[cfg(test)]
mod epk_reuse_tests {
    use super::scan::*;
    use orchard::{
        Address,
        keys::{FullViewingKey, Scope, SpendingKey},
        note::{ExtractedNoteCommitment, Note, NoteVersion, RandomSeed, Rho},
        note_encryption::{OrchardDomain, OrchardNoteEncryption},
        value::NoteValue,
    };
    use zcash_note_encryption::Domain;

    fn h(tag: &[u8], i: u32) -> [u8; 32] {
        let d = blake2b_simd::Params::new().hash_length(32).to_state().update(tag).update(&i.to_le_bytes()).finalize();
        let mut b = [0u8; 32];
        b.copy_from_slice(d.as_bytes());
        b
    }

    fn fvk(seed: u8) -> FullViewingKey {
        let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes([seed; 32])).expect("valid sk");
        FullViewingKey::from(&sk)
    }

    /// A compact record carrying a real note to `addr`, exactly as a node would distil
    /// it from an action (nf = the note's rho, the way `for_compact_action` reads it).
    fn plant(addr: Address, value: u64, i: u32) -> Option<CompactActionRecord> {
        let mut nf = h(b"nf", i);
        nf[31] &= 0x3f;
        let rho: Rho = Option::from(Rho::from_bytes(&nf))?;
        let rseed: RandomSeed = Option::from(RandomSeed::from_bytes(h(b"rseed", i), &rho))?;
        let note: Note = Option::from(Note::from_parts(addr, NoteValue::from_raw(value), rho, rseed, NoteVersion::V2))?;
        let enc = OrchardNoteEncryption::new(None, note, [0u8; 512]);
        let epk = OrchardDomain::epk_bytes(enc.epk()).0;
        let ct = enc.encrypt_note_plaintext();
        let mut c52 = [0u8; 52];
        c52.copy_from_slice(&ct[..52]);
        Some(CompactActionRecord { nullifier: nf, cmx: ExtractedNoteCommitment::from(note.commitment()).to_bytes(), ephemeral_key: epk, enc_ciphertext: c52 })
    }

    fn page(n_foreign: usize, mine: &[(usize, u64)], me: Address) -> Vec<CompactActionRecord> {
        let stranger = fvk(77).address_at(3u32, Scope::External);
        let uniq: Vec<CompactActionRecord> = (0..64u32).filter_map(|i| plant(stranger, 1000 + i as u64, 10_000 + i)).collect();
        let mut v: Vec<CompactActionRecord> = (0..n_foreign).map(|i| uniq[i % uniq.len()]).collect();
        // Hostile and degenerate encodings orchard must refuse, and so must we.
        if v.len() > 8 {
            v[1].ephemeral_key = [0u8; 32]; // the identity
            v[2].ephemeral_key = [0xff; 32]; // not a point
            v[3].nullifier = [0xff; 32]; // non-canonical nullifier
            v[4].cmx = [0xff; 32]; // non-canonical commitment
        }
        for (k, &(pos, value)) in mine.iter().enumerate() {
            let rec = plant(me, value, 20_000 + k as u32).expect("plant");
            v.insert(pos.min(v.len()), rec);
        }
        v
    }

    fn compare(actions: &[CompactActionRecord], ivk_seed: u8, expect: usize) {
        let fvk = fvk(ivk_seed);
        let ivk = fvk.to_ivk(Scope::External);
        let prepared = ivk.prepare();
        let sc = ivk_agreement_scalar(&ivk).expect("scalar");
        let epks: Vec<Option<pasta_curves::pallas::Point>> = actions.iter().map(|r| decompress_epk(&r.ephemeral_key)).collect();
        let old = scan_compact_cpu(&prepared, actions);
        let new = scan_compact_auto_cached(&prepared, Some(&sc), actions, Some(&epks));
        let key = |v: &[ReceivedNote]| -> Vec<(usize, u64, [u8; 32], [u8; 43])> {
            v.iter()
                .map(|n| {
                    (n.action_index, n.note.value().inner(), ExtractedNoteCommitment::from(n.note.commitment()).to_bytes(), n.note.recipient().to_raw_address_bytes())
                })
                .collect()
        };
        assert_eq!(key(&old), key(&new), "reuse path must find exactly what orchard finds");
        assert_eq!(old.len(), expect, "and that is the planted set");
        // The agreement itself is orchard's: same products as a plain scalar multiply.
        let agreed = cpu_agree_points(&sc, &epks);
        for (i, (e, a)) in epks.iter().zip(agreed.iter()).enumerate().take(80) {
            use group::{Curve, Group};
            let want = e.and_then(|p| (!bool::from(p.is_identity())).then(|| (p * sc).to_affine()));
            assert_eq!(*a, want, "agreement at {i}");
        }
    }

    /// The light filter keeps every note to an address this software issues (index below 2^64),
    /// judging from the first 12 bytes of ciphertext alone, and drops foreign actions.
    #[test]
    fn the_light_filter_keeps_notes_to_issued_addresses_and_drops_foreign_ones() {
        let f = fvk(5);
        let ivk = f.to_ivk(Scope::External);
        let sc = ivk_agreement_scalar(&ivk);
        let at = |j: u64| f.address_at(j, Scope::External);
        let mut v = page(600, &[], at(0));
        let planted = [(5usize, at(0)), (100, at(255)), (300, at(9_000)), (450, at(1u64 << 40)), (590, at(u64::MAX))];
        for (k, (pos, addr)) in planted.iter().enumerate() {
            v.insert(*pos, plant(*addr, 50 + k as u64, 30_000 + k as u32).expect("plant"));
        }
        let want: Vec<usize> = planted.iter().map(|p| p.0).collect();
        assert_eq!(light_filter(&ivk, sc.as_ref(), &v, None), want);
        // From light records: nothing but the first 12 ciphertext bytes is read.
        let light: Vec<CompactActionRecord> = v.iter().map(|r| crate::light::LightAction::of(r).padded()).collect();
        let epks: Vec<_> = light.iter().map(|r| decompress_epk(&r.ephemeral_key)).collect();
        assert_eq!(light_filter(&ivk, sc.as_ref(), &light, Some(&epks)), want);
        // An index past 2^64 is none this software issues: the filter drops it, though orchard
        // decrypts it from the whole record. That is the documented limit of light files.
        let mut far = [0u8; 11];
        far[9] = 1;
        let far_rec = plant(f.address_at(far, Scope::External), 1, 31_000).expect("plant");
        assert!(light_filter(&ivk, sc.as_ref(), &[far_rec], None).is_empty());
        assert_eq!(scan_compact_cpu(&ivk.prepare(), &[far_rec]).len(), 1);
    }

    /// A wallet's own spend is found in a light page by its nullifier's 8-byte prefix, and padded
    /// nullifiers are neither recorded nor checked as applied (a repeated prefix is no repeat).
    #[test]
    fn a_light_page_finds_own_spends_and_leaves_padded_nullifiers_out_of_the_applied_set() {
        let f = fvk(5);
        let mut db = crate::walletdb::WalletDb::from_fvk(&f.to_bytes()).expect("wallet");
        let mine = plant(f.address_at(0u32, Scope::External), 1234, 40_000).expect("plant");
        db.ingest_block_compact_with_meta(&[], &[vec![mine]], None);
        db.end_page();
        assert_eq!(db.notes().len(), 1);
        let nf = db.notes()[0].nullifier();
        let mut spend = plant(fvk(77).address_at(1u32, Scope::External), 5, 40_001).expect("plant");
        spend.nullifier = nf;
        let other = plant(fvk(77).address_at(2u32, Scope::External), 6, 40_002).expect("plant");
        let light: Vec<CompactActionRecord> = [other, spend].iter().map(|r| crate::light::LightAction::of(r).padded()).collect();
        assert_eq!(db.light_hits(&light, None), vec![1], "the own spend, by prefix; not the foreign output");
        db.ingest_block_compact_with_meta(&[], &[vec![light[0]]], None);
        db.ingest_block_compact_with_meta(&[], &[vec![light[0]]], None);
        db.end_page();
        assert!(!db.poisoned(), "a repeated prefix is not a repeated nullifier");
        assert!(!db.applied_nullifier(&light[0].nullifier));
        assert!(db.applied_nullifier(&mine.nullifier), "a whole record's nullifier is recorded as before");
        assert_eq!(db.size(), 3);
        assert_eq!(db.notes().len(), 1, "a padded record never decrypts to a note");
    }

    #[test]
    fn epk_reuse_matches_orchard_small_and_large_pages() {
        let me = fvk(5).address_at(0u32, Scope::External);
        let me_far = fvk(5).address_at(9_000u32, Scope::External);
        // Below the parallel threshold: the single-call path.
        compare(&page(300, &[(0, 7), (150, 8), (300, 9)], me), 5, 3);
        // Above it: the chunked path, notes on and around chunk boundaries.
        let mut big = page(4000, &[(0, 1), (127, 2), (128, 3), (1000, 4), (3999, 5)], me);
        big.insert(2048, plant(me_far, 6, 30_000).unwrap());
        compare(&big, 5, 6);
        // A stranger's key finds nothing on either path.
        compare(&big, 99, 0);
        // An empty page and a page with nothing decodable.
        compare(&[], 5, 0);
    }
}
