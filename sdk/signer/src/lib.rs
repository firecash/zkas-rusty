//! Software signing policy shared by native and WASM ZKas clients.
//!
//! The signer never proves transactions. It verifies a prover's disclosed
//! payment against the unsigned bundle, recomputes the sighash locally, and only
//! then authorizes the real Orchard spends.

use kaspa_shielded_core::{
    bundle::ShieldedBundle,
    message::{FVK_LEN, SignedMessage, fvk_bytes_from_seed, sign_message, sign_spend_auth_from_seed},
    payment_check::{ActionDisclosure, PaymentCheckError, check_prepared_multi, check_prepared_payment, check_prepared_payment_with_memo},
    verify::sighash,
    vote::{BallotError, Poll, PollError, SALT_LEN, ballot_sighash_with},
    wallet::address_bytes_from_seed,
};
use orchard::keys::FullViewingKey;
use zeroize::Zeroizing;

/// Payment the user explicitly approved in the application UI.
///
/// `max_fee` is a **ceiling**, not the fee itself. The fee a prepared payment
/// actually pays is read from the bundle it authorizes (its public value
/// balance), never from a number the prover reports out-of-band: a prover that
/// could name its own "agreed fee" could burn the user's entire change as fee
/// (collectable by a miner, plausibly the prover's own pool) while every
/// commitment check still passed. The signer refuses any fee above this bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaymentIntent {
    pub recipient: [u8; 43],
    pub amount: u64,
    /// Largest total fee the user approved for this transaction, in sompi.
    pub max_fee: u64,
}

/// What the prover *claims* the payment is, embedded in the prepared envelope so
/// a detached signer (hardware wallet, CLI, another device) can display the
/// payment from the envelope alone. Claims are cross-checked against both the
/// user's approved [`PaymentIntent`] and the bundle itself before signing — a
/// claim is never trusted, only required to be consistent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClaimedIntent {
    pub recipient: [u8; 43],
    pub amount: u64,
    pub fee: u64,
}

/// One real Orchard spend authorization requested by the prover.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpendAuthRequest {
    pub action_index: usize,
    pub alpha: [u8; 32],
}

/// Versioned, typed material a prover gives to a signer.
///
/// Bindings may encode this as JSON, CBOR, or another versioned wire format, but
/// all of them must construct this type before invoking signing policy.
#[derive(Clone, Debug)]
pub struct PreparedPayment {
    pub version: u16,
    pub network_domain: [u8; 32],
    pub tx_context: Vec<u8>,
    pub bundle: ShieldedBundle,
    pub disclosure: Vec<ActionDisclosure>,
    pub spend_auth: Vec<SpendAuthRequest>,
    /// The prover's own statement of what this payment is (recipient, amount,
    /// fee). Verified against the user's intent and the bundle before signing.
    pub claimed: ClaimedIntent,
}

impl PreparedPayment {
    /// Version 2 added the embedded [`ClaimedIntent`]; version 1 envelopes,
    /// which carried intent out-of-band, are no longer accepted.
    pub const VERSION: u16 = 2;
}

/// Signature returned for one action. The prover/finalizer applies it only at
/// the corresponding action index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceSignature {
    pub action_index: usize,
    pub signature: [u8; 64],
}

/// The vote the user explicitly approved in the application UI.
///
/// `poll_id` is the id of the poll definition the application showed (title, choices, snapshot),
/// computed by the application from that definition. The signer recomputes it from the
/// definition in the envelope, so a prover cannot swap in another poll.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BallotIntent {
    pub poll_id: [u8; 32],
    /// Index of the approved choice in the poll's list.
    pub choice: u8,
    /// For a sealed poll, the secret that seals the choice (made on the device; keep it, or
    /// nobody can reveal the ballot). `None` for an open poll.
    pub salt: Option<[u8; SALT_LEN]>,
}

/// Material a prover gives a signer to authorize one ballot
/// ([`kaspa_shielded_core::vote`]): the poll definition, the choice, the unsigned ballot bundle
/// and the spends to authorize.
#[derive(Clone, Debug)]
pub struct PreparedBallot {
    pub version: u16,
    /// Canonical poll definition bytes.
    pub poll: Vec<u8>,
    pub choice: u8,
    pub bundle: ShieldedBundle,
    pub spend_auth: Vec<SpendAuthRequest>,
}

impl PreparedBallot {
    pub const VERSION: u16 = 1;
}

/// A signed ballot authorization: the signatures, and the weight the ballot declares so the
/// application can show what was voted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BallotAuthorization {
    pub signatures: Vec<DeviceSignature>,
    pub weight: u64,
}

/// Material a prover gives a signer to authorize one voter-roll registration
/// ([`kaspa_shielded_core::vote_roll`]): the roll definition, the unsigned registration bundle,
/// the plaintext of its actions and the spends to authorize.
#[derive(Clone, Debug)]
pub struct PreparedRegistration {
    pub roll: Vec<u8>,
    pub bundle: ShieldedBundle,
    pub disclosure: Vec<ActionDisclosure>,
    pub spend_auth: Vec<SpendAuthRequest>,
    /// The pool notes the device asked for, in sompi (1 to 4): the registered value in these
    /// parts and no others. One part is the whole value.
    pub parts: Vec<u64>,
}

#[derive(Debug)]
pub enum SignerError {
    InvalidSeed,
    UnsupportedPreparedVersion(u16),
    WrongNetwork,
    InvalidViewingKey,
    PaymentRejected(PaymentCheckError),
    InvalidSpendRandomizer {
        action_index: usize,
    },
    DuplicateAction {
        action_index: usize,
    },
    MissingAction {
        action_index: usize,
    },
    /// The bundle's public value balance is zero or negative, so it pays no fee
    /// — a shielded payment always pays a positive public fee.
    NonPositiveFee {
        value_balance: i64,
    },
    /// The bundle pays a larger fee than the user approved.
    FeeAboveApprovedMaximum {
        fee: u64,
        max_fee: u64,
    },
    /// The envelope's claimed intent does not match what the user approved or
    /// what the bundle actually pays.
    ClaimedIntentMismatch(&'static str),
    /// The envelope's poll definition does not decode.
    InvalidPoll(PollError),
    /// The envelope's poll or choice is not the one the user approved.
    BallotIntentMismatch(&'static str),
    /// The bundle is not a ballot for the approved poll and choice.
    BallotRejected(BallotError),
    /// The bundle is not a registration of this wallet's coins on the approved roll.
    RegistrationRejected(&'static str),
}

impl core::fmt::Display for SignerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidSeed => f.write_str("seed is not a valid Orchard spending key"),
            Self::UnsupportedPreparedVersion(version) => write!(f, "unsupported prepared-payment version {version}"),
            Self::WrongNetwork => f.write_str("prepared payment belongs to a different network"),
            Self::InvalidViewingKey => f.write_str("derived full viewing key is invalid"),
            Self::PaymentRejected(error) => write!(f, "refusing to sign: {error}"),
            Self::InvalidSpendRandomizer { action_index } => write!(f, "action {action_index} has an invalid spend randomizer"),
            Self::DuplicateAction { action_index } => write!(f, "action {action_index} is requested more than once"),
            Self::MissingAction { action_index } => write!(f, "bundle action {action_index} does not exist"),
            Self::NonPositiveFee { value_balance } => {
                write!(f, "bundle's value balance is {value_balance}; a payment must pay a positive public fee")
            }
            Self::FeeAboveApprovedMaximum { fee, max_fee } => {
                write!(f, "refusing to sign: bundle pays a fee of {fee} sompi, above the approved maximum of {max_fee}")
            }
            Self::ClaimedIntentMismatch(what) => {
                write!(f, "refusing to sign: the envelope's claimed {what} does not match the approved payment")
            }
            Self::InvalidPoll(error) => write!(f, "refusing to sign: {error}"),
            Self::BallotIntentMismatch(what) => write!(f, "refusing to sign: the envelope's {what} is not the one approved"),
            Self::BallotRejected(error) => write!(f, "refusing to sign: {error}"),
            Self::RegistrationRejected(why) => write!(f, "refusing to sign the registration: {why}"),
        }
    }
}

impl std::error::Error for SignerError {}

/// In-memory software signer. Bindings should keep this object inside the
/// smallest available security boundary and avoid repeatedly converting seeds
/// to strings. Seed bytes are zeroized when it is dropped.
pub struct SoftwareSigner {
    seed: Zeroizing<[u8; 32]>,
}

impl SoftwareSigner {
    pub fn new(seed: [u8; 32]) -> Result<Self, SignerError> {
        address_bytes_from_seed(seed).ok_or(SignerError::InvalidSeed)?;
        Ok(Self { seed: Zeroizing::new(seed) })
    }

    pub fn address_bytes(&self) -> [u8; 43] {
        address_bytes_from_seed(*self.seed).expect("seed was validated at construction")
    }

    pub fn full_viewing_key(&self) -> [u8; FVK_LEN] {
        fvk_bytes_from_seed(*self.seed).expect("seed was validated at construction")
    }

    pub fn sign_message(&self, domain: &[u8], message: &[u8]) -> SignedMessage {
        sign_message(*self.seed, domain, message, rand::rng()).expect("seed was validated at construction")
    }

    /// Verify user intent and authorize a prepared payment. `expected_network`
    /// comes from trusted application configuration, never from the prover.
    ///
    /// This does not check the recipient's ciphertext, which needs the memo: prefer
    /// [`Self::verify_and_sign_with_memo`], which also refuses a payment its recipient would
    /// never find or would read with another memo.
    pub fn verify_and_sign(
        &self,
        expected_network: &[u8; 32],
        intent: &PaymentIntent,
        prepared: &PreparedPayment,
    ) -> Result<Vec<DeviceSignature>, SignerError> {
        self.verify_and_sign_inner(expected_network, intent, None, prepared)
    }

    /// [`Self::verify_and_sign`], and the recipient's note must be the disclosed note encrypted
    /// to them with `memo`: the 512 bytes the payment was asked to carry (the memo text's bytes,
    /// zero-padded; no memo is all zeros). See `check_prepared_payment_with_memo`.
    pub fn verify_and_sign_with_memo(
        &self,
        expected_network: &[u8; 32],
        intent: &PaymentIntent,
        memo: &[u8; 512],
        prepared: &PreparedPayment,
    ) -> Result<Vec<DeviceSignature>, SignerError> {
        self.verify_and_sign_inner(expected_network, intent, Some(memo), prepared)
    }

    fn verify_and_sign_inner(
        &self,
        expected_network: &[u8; 32],
        intent: &PaymentIntent,
        memo: Option<&[u8; 512]>,
        prepared: &PreparedPayment,
    ) -> Result<Vec<DeviceSignature>, SignerError> {
        if prepared.version != PreparedPayment::VERSION {
            return Err(SignerError::UnsupportedPreparedVersion(prepared.version));
        }
        if &prepared.network_domain != expected_network {
            return Err(SignerError::WrongNetwork);
        }

        // The fee is what the BUNDLE pays — its public value balance — never a
        // number the prover reported alongside it. The user bounds it; anything
        // above the bound is refused before any signature exists.
        let fee = match u64::try_from(prepared.bundle.value_balance) {
            Ok(fee) if fee > 0 => fee,
            _ => return Err(SignerError::NonPositiveFee { value_balance: prepared.bundle.value_balance }),
        };
        if fee > intent.max_fee {
            return Err(SignerError::FeeAboveApprovedMaximum { fee, max_fee: intent.max_fee });
        }

        // The claims a detached signer would display must be the payment the
        // user approved and the payment the bundle pays. A prover that shows one
        // thing and pays another is refused here.
        if prepared.claimed.recipient != intent.recipient {
            return Err(SignerError::ClaimedIntentMismatch("recipient"));
        }
        if prepared.claimed.amount != intent.amount {
            return Err(SignerError::ClaimedIntentMismatch("amount"));
        }
        if prepared.claimed.fee != fee {
            return Err(SignerError::ClaimedIntentMismatch("fee"));
        }

        let fvk = FullViewingKey::from_bytes(&self.full_viewing_key()).ok_or(SignerError::InvalidViewingKey)?;
        match memo {
            Some(memo) => check_prepared_payment_with_memo(&prepared.bundle, &prepared.disclosure, &fvk, &intent.recipient, intent.amount, fee, memo),
            None => check_prepared_payment(&prepared.bundle, &prepared.disclosure, &fvk, &intent.recipient, intent.amount, fee),
        }
        .map_err(SignerError::PaymentRejected)?;

        let action_count = prepared.bundle.actions.len();
        let mut seen = vec![false; action_count];
        let message = sighash(&prepared.bundle, &prepared.network_domain, &prepared.tx_context);
        let mut signatures = Vec::with_capacity(prepared.spend_auth.len());
        for request in &prepared.spend_auth {
            if request.action_index >= action_count {
                return Err(SignerError::MissingAction { action_index: request.action_index });
            }
            if core::mem::replace(&mut seen[request.action_index], true) {
                return Err(SignerError::DuplicateAction { action_index: request.action_index });
            }
            let signature = sign_spend_auth_from_seed(*self.seed, request.alpha, message)
                .ok_or(SignerError::InvalidSpendRandomizer { action_index: request.action_index })?;
            signatures.push(DeviceSignature { action_index: request.action_index, signature });
        }
        Ok(signatures)
    }

    /// Verify user intent and authorize a prepared ballot.
    ///
    /// The hash signed is recomputed here from the poll definition, the choice and (for a sealed
    /// poll) the salt ([`ballot_sighash_with`]): the bundle under the poll's own domain. No chain verifies
    /// transactions under that domain, so these signatures can never move funds, whatever the
    /// prover put in the bundle. That is why a ballot needs no output disclosure, unlike a
    /// payment. What the checks do protect is the vote: it is for the poll and the choice the
    /// user approved, on this network, anchored at that poll's snapshot.
    ///
    /// A prover can still build a ballot that will not count (a wrong witness, fewer notes than
    /// the wallet holds). The returned weight is what the ballot declares; whether it counts is
    /// decided by the tally, which anyone can run.
    pub fn sign_ballot(
        &self,
        expected_network: &[u8; 32],
        intent: &BallotIntent,
        prepared: &PreparedBallot,
    ) -> Result<BallotAuthorization, SignerError> {
        if prepared.version != PreparedBallot::VERSION {
            return Err(SignerError::UnsupportedPreparedVersion(prepared.version));
        }
        let poll = Poll::from_bytes(&prepared.poll).map_err(SignerError::InvalidPoll)?;
        if &poll.network != expected_network {
            return Err(SignerError::WrongNetwork);
        }
        if poll.id() != intent.poll_id {
            return Err(SignerError::BallotIntentMismatch("poll"));
        }
        if prepared.choice != intent.choice {
            return Err(SignerError::BallotIntentMismatch("choice"));
        }
        let message = ballot_sighash_with(&poll, prepared.choice, intent.salt.as_ref(), &prepared.bundle).map_err(SignerError::BallotRejected)?;
        // A poll voted from a roll's pool is signed with the wallet's vote key for that roll,
        // derived from the seed here: it never leaves the device either.
        let key = match poll.setup.roll {
            Some(roll) => kaspa_shielded_core::vote_roll::vote_seed(&self.seed, &roll),
            None => *self.seed,
        };
        // Defence in depth: the poll domain is a hash under its own personalization, so it is
        // never the network's domain; if it were, this would be a payment signature.
        if poll.domain() == *expected_network {
            return Err(SignerError::WrongNetwork);
        }
        let weight = u64::try_from(prepared.bundle.value_balance).map_err(|_| SignerError::BallotRejected(BallotError::TooLight))?;

        let action_count = prepared.bundle.actions.len();
        let mut seen = vec![false; action_count];
        let mut signatures = Vec::with_capacity(prepared.spend_auth.len());
        for request in &prepared.spend_auth {
            if request.action_index >= action_count {
                return Err(SignerError::MissingAction { action_index: request.action_index });
            }
            if core::mem::replace(&mut seen[request.action_index], true) {
                return Err(SignerError::DuplicateAction { action_index: request.action_index });
            }
            let signature = sign_spend_auth_from_seed(key, request.alpha, message)
                .ok_or(SignerError::InvalidSpendRandomizer { action_index: request.action_index })?;
            signatures.push(DeviceSignature { action_index: request.action_index, signature });
        }
        Ok(BallotAuthorization { signatures, weight })
    }

    /// Verify and authorize a prepared voter-roll registration.
    ///
    /// A registration spends the wallet's coins **under the roll's own domain**, which no chain
    /// accepts as a payment, so its signatures can never move funds. What the checks protect is
    /// the voting weight: the registration is for the roll the user approved, on this network,
    /// anchored at that roll's snapshot, and its whole value goes into pool notes of exactly the
    /// sizes the device asked for (`prepared.parts`), which only this wallet's vote key for the
    /// roll (derived from the seed here) can find and vote with. A prover that sent weight to
    /// another key, changed a size, or made a pool note unreadable is refused. Returns the
    /// signatures and the weight registered.
    pub fn sign_registration(&self, expected_network: &[u8; 32], roll_id: &[u8; 32], prepared: &PreparedRegistration) -> Result<BallotAuthorization, SignerError> {
        use kaspa_shielded_core::vote_roll::{Roll, registration_sighash, vote_seed};
        let roll = Roll::from_bytes(&prepared.roll).map_err(|_| SignerError::RegistrationRejected("the roll does not decode"))?;
        if &roll.network != expected_network {
            return Err(SignerError::WrongNetwork);
        }
        if roll.id() != *roll_id {
            return Err(SignerError::RegistrationRejected("it is for another roll"));
        }
        if roll.register_domain() == *expected_network {
            return Err(SignerError::WrongNetwork);
        }
        let bundle = &prepared.bundle;
        if bundle.anchor != roll.snapshot_root || bundle.anchor_block != Some(roll.snapshot_block) {
            return Err(SignerError::RegistrationRejected("it is not anchored at the roll's snapshot"));
        }
        if bundle.value_balance != 0 {
            return Err(SignerError::RegistrationRejected("a registration moves nothing and pays no fee"));
        }
        let total = prepared.disclosure.iter().try_fold(0u64, |a, d| a.checked_add(d.spend_value)).ok_or(SignerError::RegistrationRejected("its amounts overflow"))?;
        if total == 0 {
            return Err(SignerError::RegistrationRejected("it registers nothing"));
        }
        // The parts are the device's own: a few, each above zero, adding up to everything.
        let parts = &prepared.parts;
        if parts.is_empty() || parts.len() > kaspa_shielded_core::vote_roll::MAX_REGISTRATION_NOTES || parts.contains(&0) {
            return Err(SignerError::RegistrationRejected("it must name one to four pool notes"));
        }
        if parts.iter().try_fold(0u64, |a, p| a.checked_add(*p)) != Some(total) {
            return Err(SignerError::RegistrationRejected("the pool notes asked for do not add up to the coins registered"));
        }
        // Every pool note goes to the vote key this device derives, in exactly those sizes.
        let vote = SoftwareSigner::new(vote_seed(&self.seed, &roll.id()))?;
        let fvk = FullViewingKey::from_bytes(&self.full_viewing_key()).ok_or(SignerError::InvalidViewingKey)?;
        let vote_address = vote.address_bytes();
        let payees: Vec<([u8; 43], u64)> = parts.iter().map(|p| (vote_address, *p)).collect();
        check_prepared_multi(bundle, &prepared.disclosure, &fvk, &payees, 0).map_err(SignerError::PaymentRejected)?;
        // ...and the vote key can read each: a pool note with a garbled ciphertext is in the pool
        // but can never vote.
        let vote_fvk = FullViewingKey::from_bytes(&vote.full_viewing_key()).ok_or(SignerError::InvalidViewingKey)?;
        let mut readable: Vec<u64> = kaspa_shielded_core::wallet::scan::scan_bundle(&vote_fvk.to_ivk(orchard::keys::Scope::External), bundle).iter().map(|r| r.note.value().inner()).filter(|v| *v > 0).collect();
        let mut wanted = parts.clone();
        readable.sort_unstable();
        wanted.sort_unstable();
        if readable != wanted {
            return Err(SignerError::RegistrationRejected("a pool note does not decrypt with this wallet's vote key"));
        }

        let message = registration_sighash(&roll, bundle);
        let action_count = bundle.actions.len();
        let mut seen = vec![false; action_count];
        let mut signatures = Vec::with_capacity(prepared.spend_auth.len());
        for request in &prepared.spend_auth {
            if request.action_index >= action_count {
                return Err(SignerError::MissingAction { action_index: request.action_index });
            }
            if core::mem::replace(&mut seen[request.action_index], true) {
                return Err(SignerError::DuplicateAction { action_index: request.action_index });
            }
            let signature = sign_spend_auth_from_seed(*self.seed, request.alpha, message)
                .ok_or(SignerError::InvalidSpendRandomizer { action_index: request.action_index })?;
            signatures.push(DeviceSignature { action_index: request.action_index, signature });
        }
        Ok(BallotAuthorization { signatures, weight: total })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kaspa_shielded_core::vote::ballot_sighash;

    #[test]
    fn signer_derives_stable_public_material() {
        let signer = SoftwareSigner::new([7; 32]).unwrap();
        assert_eq!(signer.address_bytes(), address_bytes_from_seed([7; 32]).unwrap());
        assert_eq!(signer.full_viewing_key(), fvk_bytes_from_seed([7; 32]).unwrap());
    }

    fn prepared(value_balance: i64, claimed: ClaimedIntent) -> PreparedPayment {
        PreparedPayment {
            version: PreparedPayment::VERSION,
            network_domain: [1; 32],
            tx_context: vec![2, 0],
            bundle: ShieldedBundle {
                actions: vec![],
                flags: 0,
                value_balance,
                anchor: [0; 32],
                proof: vec![],
                binding_sig: [0; 64],
                burn: None,
                anchor_block: None,
            },
            disclosure: vec![],
            spend_auth: vec![],
            claimed,
        }
    }

    fn intent(signer: &SoftwareSigner, amount: u64, max_fee: u64) -> PaymentIntent {
        PaymentIntent { recipient: signer.address_bytes(), amount, max_fee }
    }

    #[test]
    fn fee_is_read_from_the_bundle_and_bounded_by_the_user() {
        let signer = SoftwareSigner::new([7; 32]).unwrap();
        let approved = intent(&signer, 1_000, 50);
        let claimed = ClaimedIntent { recipient: approved.recipient, amount: 1_000, fee: 100 };
        // The bundle pays 100 sompi of fee; the user approved at most 50.
        match signer.verify_and_sign(&[1; 32], &approved, &prepared(100, claimed)) {
            Err(SignerError::FeeAboveApprovedMaximum { fee: 100, max_fee: 50 }) => {}
            other => panic!("expected fee refusal, got {other:?}"),
        }
    }

    /// One action paying `to` `amount` out of a spent note worth `amount + fee`, its output
    /// encrypted with `memo` exactly as walletd's builder writes it, or left as zeros.
    fn paying(to: [u8; 43], amount: u64, fee: u64, memo: Option<[u8; 512]>) -> (ShieldedBundle, Vec<ActionDisclosure>) {
        use kaspa_shielded_core::bundle::ActionWire;
        use orchard::{
            Address, Note,
            note::{ExtractedNoteCommitment, RandomSeed, Rho},
            note_encryption::{OrchardDomain, OrchardNoteEncryption},
            value::{NoteValue, ValueCommitTrapdoor, ValueCommitment},
        };
        use zcash_note_encryption::Domain;
        let nullifier = [9u8; 32];
        let rho = Option::<Rho>::from(Rho::from_bytes(&nullifier)).unwrap();
        let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes([7; 32], &rho)).unwrap();
        let recipient = Option::<Address>::from(Address::from_raw_address_bytes(&to)).unwrap();
        let note = Option::<Note>::from(Note::from_parts(recipient, NoteValue::from_raw(amount), rho, rseed, orchard::note::NoteVersion::V2)).unwrap();
        let rcv = Option::<ValueCommitTrapdoor>::from(ValueCommitTrapdoor::from_bytes([3; 32])).unwrap();
        let mut act = ActionWire {
            nullifier,
            rk: [0; 32],
            cmx: ExtractedNoteCommitment::from(note.commitment()).to_bytes(),
            cv_net: ValueCommitment::derive(NoteValue::from_raw(amount + fee) - NoteValue::from_raw(amount), rcv).to_bytes(),
            ephemeral_key: [0; 32],
            enc_ciphertext: [0; 580],
            out_ciphertext: [0; 80],
            spend_auth_sig: [0; 64],
        };
        if let Some(memo) = memo {
            let enc = OrchardNoteEncryption::new(None, note, memo);
            act.ephemeral_key = OrchardDomain::epk_bytes(enc.epk()).0;
            act.enc_ciphertext.copy_from_slice(enc.encrypt_note_plaintext().as_ref());
        }
        let bundle = ShieldedBundle { actions: vec![act], flags: 3, value_balance: fee as i64, anchor: [0; 32], proof: vec![], binding_sig: [0; 64], burn: None, anchor_block: None };
        let disclosure = vec![ActionDisclosure { spend_value: amount + fee, out_value: amount, out_recipient: to, out_rseed: [7; 32], rcv: [3; 32] }];
        (bundle, disclosure)
    }

    #[test]
    fn the_memo_check_holds_the_recipients_note_to_the_memo_the_user_wrote() {
        let signer = SoftwareSigner::new([7; 32]).unwrap();
        let to = SoftwareSigner::new([8; 32]).unwrap().address_bytes();
        let approved = PaymentIntent { recipient: to, amount: 1_000, max_fee: 50 };
        let claimed = ClaimedIntent { recipient: to, amount: 1_000, fee: 30 };
        let mut memo = [0u8; 512];
        memo[..9].copy_from_slice(b"invoice 7");
        let envelope = |(bundle, disclosure): (ShieldedBundle, Vec<ActionDisclosure>)| PreparedPayment { bundle, disclosure, ..prepared(30, claimed) };

        let honest = envelope(paying(to, 1_000, 30, Some(memo)));
        assert!(signer.verify_and_sign_with_memo(&[1; 32], &approved, &memo, &honest).is_ok());
        match signer.verify_and_sign_with_memo(&[1; 32], &approved, &[0; 512], &honest) {
            Err(SignerError::PaymentRejected(PaymentCheckError::RecipientNoteMismatch(0))) => {}
            other => panic!("another memo must be refused, got {other:?}"),
        }
        // A recipient note nobody can decrypt passes the memo-less check and only this one.
        let garbled = envelope(paying(to, 1_000, 30, None));
        assert!(signer.verify_and_sign(&[1; 32], &approved, &garbled).is_ok());
        match signer.verify_and_sign_with_memo(&[1; 32], &approved, &memo, &garbled) {
            Err(SignerError::PaymentRejected(PaymentCheckError::RecipientNoteMismatch(0))) => {}
            other => panic!("an undecryptable recipient note must be refused, got {other:?}"),
        }
    }

    #[test]
    fn zero_or_negative_fee_bundles_are_refused() {
        let signer = SoftwareSigner::new([7; 32]).unwrap();
        let approved = intent(&signer, 1_000, 50);
        let claimed = ClaimedIntent { recipient: approved.recipient, amount: 1_000, fee: 0 };
        for value_balance in [0i64, -5] {
            match signer.verify_and_sign(&[1; 32], &approved, &prepared(value_balance, claimed)) {
                Err(SignerError::NonPositiveFee { .. }) => {}
                other => panic!("expected non-positive-fee refusal for {value_balance}, got {other:?}"),
            }
        }
    }

    #[test]
    fn claims_must_match_the_approved_payment_and_the_bundle() {
        let signer = SoftwareSigner::new([7; 32]).unwrap();
        let approved = intent(&signer, 1_000, 50);
        let honest = ClaimedIntent { recipient: approved.recipient, amount: 1_000, fee: 30 };

        let mut wrong_recipient = honest;
        wrong_recipient.recipient = [9; 43];
        let mut wrong_amount = honest;
        wrong_amount.amount = 999;
        let mut wrong_fee = honest;
        wrong_fee.fee = 20; // bundle pays 30

        for (claimed, what) in [(wrong_recipient, "recipient"), (wrong_amount, "amount"), (wrong_fee, "fee")] {
            match signer.verify_and_sign(&[1; 32], &approved, &prepared(30, claimed)) {
                Err(SignerError::ClaimedIntentMismatch(field)) => assert_eq!(field, what),
                other => panic!("expected claimed-{what} refusal, got {other:?}"),
            }
        }

        // Honest claims within the fee bound pass every intent gate; the empty
        // test bundle is then rejected by the commitment checks, proving the
        // full payment check still runs after the new gates.
        match signer.verify_and_sign(&[1; 32], &approved, &prepared(30, honest)) {
            Err(SignerError::PaymentRejected(PaymentCheckError::ValueImbalance)) => {}
            other => panic!("expected the payment check to run, got {other:?}"),
        }
    }

    #[test]
    fn a_registration_is_signed_only_for_the_roll_at_its_snapshot_moving_nothing() {
        use kaspa_shielded_core::vote_roll::Roll;
        let roll = Roll {
            network: [1; 32],
            snapshot_block: [3; 32],
            snapshot_daa: 10,
            snapshot_leaves: 100,
            snapshot_root: [4; 32],
            snapshot_nullifiers: 5,
            snapshot_spent_hash: [6; 32],
            register_open: 20,
            register_close: 30,
            lock_until: 10,
            standing: true,
            delegation: false,
            title: "r".into(),
        };
        let bundle = |anchor: [u8; 32], block: Option<[u8; 32]>, value_balance: i64| ShieldedBundle {
            actions: vec![],
            flags: 0,
            value_balance,
            anchor,
            proof: vec![],
            binding_sig: [0; 64],
            burn: None,
            anchor_block: block,
        };
        let prepared = |b: ShieldedBundle| PreparedRegistration { roll: roll.to_bytes(), bundle: b, disclosure: vec![], spend_auth: vec![], parts: vec![] };
        let signer = SoftwareSigner::new([7; 32]).unwrap();
        let good = prepared(bundle([4; 32], Some([3; 32]), 0));
        // Another network, another roll, another anchor, a bundle that moves value: all refused
        // before anything is signed.
        assert!(matches!(signer.sign_registration(&[2; 32], &roll.id(), &good), Err(SignerError::WrongNetwork)));
        assert!(matches!(signer.sign_registration(&[1; 32], &[9; 32], &good), Err(SignerError::RegistrationRejected(_))));
        assert!(matches!(signer.sign_registration(&[1; 32], &roll.id(), &prepared(bundle([5; 32], Some([3; 32]), 0))), Err(SignerError::RegistrationRejected(_))));
        assert!(matches!(signer.sign_registration(&[1; 32], &roll.id(), &prepared(bundle([4; 32], None, 0))), Err(SignerError::RegistrationRejected(_))));
        assert!(matches!(signer.sign_registration(&[1; 32], &roll.id(), &prepared(bundle([4; 32], Some([3; 32]), 5))), Err(SignerError::RegistrationRejected(_))));
        // Rightly anchored but registering nothing.
        assert!(matches!(signer.sign_registration(&[1; 32], &roll.id(), &good), Err(SignerError::RegistrationRejected("it registers nothing"))));
    }

    fn poll() -> Poll {
        Poll {
            network: [1; 32],
            snapshot_block: [3; 32],
            snapshot_daa: 10,
            snapshot_leaves: 100,
            snapshot_root: [4; 32],
            snapshot_nullifiers: 5,
            snapshot_spent_hash: [6; 32],
            open_daa: 20,
            close_daa: 30,
            min_weight: 1,
            text_hash: [0; 32],
            title: "t".into(),
            choices: vec!["yes".into(), "no".into()],
            setup: Default::default(),
        }
    }

    fn ballot(poll: &Poll, choice: u8) -> PreparedBallot {
        let mut bundle = prepared(700, ClaimedIntent { recipient: [0; 43], amount: 0, fee: 0 }).bundle;
        bundle.anchor = poll.snapshot_root;
        bundle.set_anchor_block(poll.snapshot_block);
        PreparedBallot { version: PreparedBallot::VERSION, poll: poll.to_bytes(), choice, bundle, spend_auth: vec![] }
    }

    #[test]
    fn a_ballot_is_signed_only_for_the_approved_poll_and_choice() {
        let signer = SoftwareSigner::new([7; 32]).unwrap();
        let p = poll();
        let intent = BallotIntent { poll_id: p.id(), choice: 1, salt: None };
        assert_eq!(signer.sign_ballot(&[1; 32], &intent, &ballot(&p, 1)).unwrap().weight, 700);

        // Another choice, another poll, another network.
        assert!(matches!(signer.sign_ballot(&[1; 32], &intent, &ballot(&p, 0)), Err(SignerError::BallotIntentMismatch("choice"))));
        let mut other = p.clone();
        other.title = "u".into();
        assert!(matches!(signer.sign_ballot(&[1; 32], &intent, &ballot(&other, 1)), Err(SignerError::BallotIntentMismatch("poll"))));
        assert!(matches!(signer.sign_ballot(&[2; 32], &intent, &ballot(&p, 1)), Err(SignerError::WrongNetwork)));

        // A bundle that is not anchored at the poll's snapshot, or carries no weight.
        let mut elsewhere = ballot(&p, 1);
        elsewhere.bundle.anchor = [9; 32];
        assert!(matches!(
            signer.sign_ballot(&[1; 32], &intent, &elsewhere),
            Err(SignerError::BallotRejected(BallotError::WrongSnapshot))
        ));
        let mut empty = ballot(&p, 1);
        empty.bundle.value_balance = 0;
        assert!(matches!(signer.sign_ballot(&[1; 32], &intent, &empty), Err(SignerError::BallotRejected(BallotError::TooLight))));

        // A poll definition with trailing bytes is not the poll.
        let mut padded = ballot(&p, 1);
        padded.poll.push(0);
        assert!(matches!(signer.sign_ballot(&[1; 32], &intent, &padded), Err(SignerError::InvalidPoll(_))));

        // An out-of-range or repeated action index is refused as for a payment.
        let mut bad = ballot(&p, 1);
        bad.spend_auth = vec![SpendAuthRequest { action_index: 0, alpha: [0; 32] }];
        assert!(matches!(signer.sign_ballot(&[1; 32], &intent, &bad), Err(SignerError::MissingAction { action_index: 0 })));
    }

    /// The signatures a ballot gets are over a hash no payment has: the same bundle hashed as a
    /// payment on the poll's own network gives a different message.
    #[test]
    fn a_ballot_hash_is_not_a_payment_hash() {
        let p = poll();
        let b = ballot(&p, 1);
        let as_ballot = ballot_sighash(&p, 1, &b.bundle).unwrap();
        for context in [&[2u8, 0][..], &[][..], &[1][..]] {
            assert_ne!(as_ballot, sighash(&b.bundle, &p.network, context));
        }
    }

    #[test]
    fn message_signing_is_bound_to_domain_and_message() {
        use kaspa_shielded_core::message::verify_message;

        let signer = SoftwareSigner::new([9; 32]).unwrap();
        let signed = signer.sign_message(b"zkas-mainnet", b"approved");
        assert!(verify_message(&signed.address, b"zkas-mainnet", b"approved", &signed.fvk, &signed.sig).is_ok());
        assert!(verify_message(&signed.address, b"zkas-mainnet", b"changed", &signed.fvk, &signed.sig).is_err());
    }
}
