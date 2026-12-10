//! Device-side payment verification — the guard against a malicious prover.
//!
//! In the non-custodial (mobile) flow a daemon builds and proves a payment from the
//! wallet's viewing key, then asks the device to sign it. If the device signs the
//! bare sighash the daemon hands back, a compromised daemon can substitute the
//! sighash of a payment to *itself* — the device would be blind-signing. This module
//! lets the device instead verify, from the daemon's disclosure and the unsigned
//! bundle, that the payment really is the one the user asked for, using only note and
//! value commitments — no proving circuit, so it is available to a WASM light wallet.

use crate::bundle::ShieldedBundle;
use orchard::{
    Address,
    keys::{FullViewingKey, Scope},
    note::{ExtractedNoteCommitment, Note},
    value::NoteValue,
};

/// What the prover must disclose about one action so the device can check the
/// payment **before** signing it. Every field is already in the PCZT the prover
/// built; disclosing them lets the device recompute the action's note commitment
/// and value commitment and compare them against the bundle it is about to
/// authorize. Without this the device signs a bare 32-byte hash it cannot
/// interpret — and a malicious prover can get a signature over a payment to
/// itself (blind signing).
///
/// None of it is secret to the device: it is the plaintext of a payment the
/// device's own key is about to authorize.
#[derive(Clone, Copy, Debug)]
pub struct ActionDisclosure {
    /// Value of the note this action spends (0 for a padding dummy).
    pub spend_value: u64,
    /// Value of the note this action creates.
    pub out_value: u64,
    /// Raw address the created note pays.
    pub out_recipient: [u8; 43],
    /// The created note's random seed — with the recipient, value and rho it
    /// reproduces the note commitment exactly.
    pub out_rseed: [u8; 32],
    /// Value-commitment trapdoor, so `cv_net` can be recomputed from the values.
    pub rcv: [u8; 32],
}

/// Why a device refused to sign a prepared payment. Every variant means the prover
/// handed over a bundle that does not match the payment the user asked for — i.e. a
/// buggy or malicious daemon — and the device must not sign.
#[derive(Debug, PartialEq, Eq)]
pub enum PaymentCheckError {
    /// Disclosure does not cover every action in the bundle.
    ActionCountMismatch,
    /// An action's output note commitment does not match the disclosed
    /// (recipient, value, rseed): the bundle pays something other than what the
    /// prover claims.
    CommitmentMismatch(usize),
    /// An action's `cv_net` does not match the disclosed values: the prover lied
    /// about an amount.
    ValueCommitmentMismatch(usize),
    /// Spends minus outputs does not equal the bundle's public value balance.
    ValueImbalance,
    /// The public value balance is not the fee the user agreed to.
    FeeMismatch { got: i64, want: u64 },
    /// No action pays the intended recipient the intended amount.
    RecipientNotPaid,
    /// More than one action pays the recipient the intended amount, so the bundle
    /// pays a multiple of what the user approved.
    RecipientPaidTwice { times: usize },
    /// The bundle pays someone who is neither the recipient nor this wallet.
    UnexpectedRecipient(usize),
    /// A disclosed field is not a valid Orchard value.
    Malformed(usize),
    /// A change output to this wallet does not decrypt under this wallet's viewing key to the
    /// disclosed note. The commitment can be right while the ciphertext is garbage; such a note
    /// exists on chain but no wallet can ever find it, so the change would be lost.
    ChangeNotDecryptable(usize),
    /// The payment goes to one of this wallet's own addresses (a consolidation, or one of its
    /// receive addresses) and does not decrypt under this wallet's key to the disclosed note. The
    /// whole amount would be on chain and found by nobody.
    PaymentToSelfNotDecryptable(usize),
    /// A second note, worth nothing, goes to the recipient. It carries a memo nobody approved, and
    /// the recipient's wallet may show that memo instead of the payment's.
    ExtraNoteToRecipient(usize),
    /// The recipient's note is not the disclosed note encrypted with the agreed memo: the recipient
    /// would never find the payment, or would read another memo.
    RecipientNoteMismatch(usize),
}

impl core::fmt::Display for PaymentCheckError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ActionCountMismatch => write!(f, "prover disclosed the wrong number of actions"),
            Self::ChangeNotDecryptable(i) => write!(f, "action {i}: the change note does not decrypt with this wallet's key"),
            Self::PaymentToSelfNotDecryptable(i) => {
                write!(f, "action {i}: the payment to this wallet's own address does not decrypt with this wallet's key")
            }
            Self::ExtraNoteToRecipient(i) => write!(f, "action {i} sends the recipient a second note the payment does not need"),
            Self::RecipientNoteMismatch(i) => {
                write!(f, "action {i}: the recipient's note is not encrypted to them with the agreed memo")
            }
            Self::CommitmentMismatch(i) => write!(f, "action {i}: the note it creates is not the one disclosed"),
            Self::ValueCommitmentMismatch(i) => write!(f, "action {i}: value commitment does not match the disclosed amounts"),
            Self::ValueImbalance => write!(f, "spends minus outputs does not equal the bundle's value balance"),
            Self::FeeMismatch { got, want } => write!(f, "bundle pays a fee of {got}, not the {want} agreed"),
            Self::RecipientNotPaid => write!(f, "no output pays the intended recipient the intended amount"),
            Self::RecipientPaidTwice { times } => {
                write!(f, "the bundle pays the recipient {times} times, moving a multiple of the approved amount")
            }
            Self::UnexpectedRecipient(i) => write!(f, "action {i} pays an address that is neither the recipient nor this wallet"),
            Self::Malformed(i) => write!(f, "action {i}: disclosed note fields are not valid"),
        }
    }
}

/// **The device's guard against a malicious prover.** Verifies that `wire` — the
/// unsigned bundle a daemon prepared — really is the payment the user asked for,
/// using only the wallet's own viewing key and the prover's disclosure. Call this
/// before signing anything; on `Ok`, sign the sighash **recomputed locally** from
/// `wire`, never a hash the prover supplies.
///
/// The prover cannot lie about anything that matters:
///
/// - Each action's output note commitment (`cmx`) is recomputed from the disclosed
///   `(recipient, value, rseed)` and rho (= that action's nullifier). `cmx` is in
///   the bundle and binds the note, so a hidden output paying an attacker cannot
///   masquerade as a zero-value dummy.
/// - Each `cv_net` is recomputed from the disclosed values and `rcv`, so the amounts
///   are pinned too.
/// - The declared values must sum to the bundle's public `value_balance`, which must
///   be exactly the agreed fee.
/// - Every created note must therefore pay either the intended recipient (exactly
///   once, exactly `amount`) or this wallet (change), or be worth zero.
///
/// A prover that forges any of these produces a bundle whose proof consensus
/// rejects, so the worst it can do is waste its own time.
pub fn check_prepared_payment(
    wire: &ShieldedBundle,
    disclosure: &[ActionDisclosure],
    fvk: &FullViewingKey,
    to: &[u8; 43],
    amount: u64,
    fee: u64,
) -> Result<(), PaymentCheckError> {
    use orchard::{
        note::{RandomSeed, Rho},
        value::{ValueCommitTrapdoor, ValueCommitment},
    };

    if disclosure.len() != wire.actions.len() {
        return Err(PaymentCheckError::ActionCountMismatch);
    }
    let mine = fvk.address_at(0u32, Scope::External).to_raw_address_bytes();
    // Stage W change (spec 02 W6) goes to the wallet's INTERNAL address 0. It is this wallet's
    // own money exactly as external change is, and it is held to the same decryptability check
    // (6) under the internal viewing key.
    let mine_internal = fvk.address_at(0u32, Scope::Internal).to_raw_address_bytes();
    // Whether the recipient is this wallet itself, at any of its addresses: a consolidation pays
    // address 0, and Receive hands out a new address of the same key each time.
    let to_scope = own_scope(fvk, to);

    let mut spent_total: i128 = 0;
    let mut out_total: i128 = 0;
    let mut paid_recipient = 0usize;

    for (i, (act, d)) in wire.actions.iter().zip(disclosure).enumerate() {
        // rho of the note an action creates IS the nullifier of the note it spends,
        // and the wire carries that nullifier — so the device derives rho from the
        // bundle itself, not from anything the prover asserts.
        let rho = Option::<Rho>::from(Rho::from_bytes(&act.nullifier)).ok_or(PaymentCheckError::Malformed(i))?;
        let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(d.out_rseed, &rho)).ok_or(PaymentCheckError::Malformed(i))?;
        let recipient =
            Option::<Address>::from(Address::from_raw_address_bytes(&d.out_recipient)).ok_or(PaymentCheckError::Malformed(i))?;
        let out_value = NoteValue::from_raw(d.out_value);
        let note = Option::<Note>::from(Note::from_parts(recipient, out_value, rho, rseed, orchard::note::NoteVersion::V2)).ok_or(PaymentCheckError::Malformed(i))?;

        // (1) The note this action really creates is the note the prover disclosed.
        if ExtractedNoteCommitment::from(note.commitment()).to_bytes() != act.cmx {
            return Err(PaymentCheckError::CommitmentMismatch(i));
        }

        // (2) ...and it moves exactly the disclosed amounts.
        let rcv =
            Option::<ValueCommitTrapdoor>::from(ValueCommitTrapdoor::from_bytes(d.rcv)).ok_or(PaymentCheckError::Malformed(i))?;
        let spend_value = NoteValue::from_raw(d.spend_value);
        if ValueCommitment::derive(spend_value - out_value, rcv).to_bytes() != act.cv_net {
            return Err(PaymentCheckError::ValueCommitmentMismatch(i));
        }

        // (3) Every created note goes to the recipient, back to us, or nowhere.
        if d.out_recipient == *to && d.out_value == amount {
            paid_recipient += 1;
        } else if d.out_recipient == *to && d.out_value == 0 && amount != 0 && to_scope.is_none() {
            // (3b) ...and nothing else goes to the recipient. A note worth nothing may go anywhere
            // (padding), but padding goes to random addresses, never to the recipient: a second
            // note there only carries a memo nobody approved, which the recipient may read as the
            // payment's. (Paying this wallet itself, a zero note to it is padding of its own.)
            return Err(PaymentCheckError::ExtraNoteToRecipient(i));
        } else if d.out_recipient != mine && d.out_recipient != mine_internal && d.out_value != 0 {
            return Err(PaymentCheckError::UnexpectedRecipient(i));
        }

        spent_total += d.spend_value as i128;
        out_total += d.out_value as i128;
    }

    // (4) Nothing leaks: what we spend, minus what the notes above carry, is the fee.
    let balance = spent_total - out_total;
    if balance != wire.value_balance as i128 {
        return Err(PaymentCheckError::ValueImbalance);
    }
    if wire.value_balance != fee as i64 {
        return Err(PaymentCheckError::FeeMismatch { got: wire.value_balance, want: fee });
    }
    // (5) EXACTLY one action pays the recipient.
    //
    // Requiring only "at least one" was a way to lose money. Two actions each
    // paying exactly `amount` to `to` both satisfied check (3), and every other
    // check still passed: the balance holds because the user own notes cover the
    // extra, and `value_balance` still equals the fee. So a prover could take a
    // payment the user approved for X and have the device sign one paying N*X —
    // to the intended recipient, which is what made it look legitimate, and up to
    // the wallet whole balance.
    //
    // Exactly one is the right bound, not a conservative one: an action creates a
    // single output note, so a payment of `amount` is one output of `amount`.
    // Splitting it produces outputs that are not equal to `amount`, which check
    // (3) already refuses as an unexpected recipient.
    if paid_recipient == 0 {
        return Err(PaymentCheckError::RecipientNotPaid);
    }
    if paid_recipient > 1 {
        return Err(PaymentCheckError::RecipientPaidTwice { times: paid_recipient });
    }
    // (6) Every non-zero note this wallet pays ITSELF decrypts, under its own viewing key, to
    // exactly the disclosed value: change, and the payment too when it goes to one of this
    // wallet's own addresses (a consolidation, which carries nearly the whole balance, or a move
    // to one of its receive addresses). Checks (1)-(2) pin the commitment and the amounts but say
    // nothing about the ciphertext the sighash signs over, so a malicious prover could otherwise
    // put those notes on chain where no wallet finds them, and hold them to ransom.
    let scope = |d: &ActionDisclosure| -> Option<Scope> {
        if d.out_value == 0 {
            None
        } else if d.out_recipient == mine {
            Some(Scope::External)
        } else if d.out_recipient == mine_internal {
            Some(Scope::Internal)
        } else if d.out_recipient == *to {
            to_scope
        } else {
            None
        }
    };
    let decrypts = own_notes_decrypt(fvk, wire, disclosure, |_, d| scope(d));
    for (i, d) in disclosure.iter().enumerate() {
        if scope(d).is_some() && !decrypts(i) {
            return Err(if d.out_recipient == *to && d.out_value == amount {
                PaymentCheckError::PaymentToSelfNotDecryptable(i)
            } else {
                PaymentCheckError::ChangeNotDecryptable(i)
            });
        }
    }
    Ok(())
}

/// Which of this wallet's scopes `raw` is an address of, at any diversifier index; `None` for
/// anyone else's address (or bytes that are no address).
fn own_scope(fvk: &FullViewingKey, raw: &[u8; 43]) -> Option<Scope> {
    let addr = Option::<Address>::from(Address::from_raw_address_bytes(raw))?;
    [Scope::External, Scope::Internal].into_iter().find(|s| fvk.to_ivk(*s).diversifier_index(&addr).is_some())
}

/// Trial-decrypt `wire` under each of this wallet's scopes that `scope_of` names for some action,
/// and answer, per action, whether it decrypted under its scope to exactly the disclosed value.
fn own_notes_decrypt<'a>(
    fvk: &FullViewingKey,
    wire: &ShieldedBundle,
    disclosure: &'a [ActionDisclosure],
    scope_of: impl Fn(usize, &ActionDisclosure) -> Option<Scope>,
) -> impl Fn(usize) -> bool + 'a {
    let wanted: Vec<Option<Scope>> = disclosure.iter().enumerate().map(|(i, d)| scope_of(i, d)).collect();
    let scan = |s: Scope| {
        if wanted.contains(&Some(s)) { crate::wallet::scan::scan_bundle(&fvk.to_ivk(s), wire) } else { Vec::new() }
    };
    let (external, internal) = (scan(Scope::External), scan(Scope::Internal));
    move |i: usize| {
        let pool = match wanted.get(i).copied().flatten() {
            Some(Scope::External) => &external,
            Some(Scope::Internal) => &internal,
            None => return false,
        };
        pool.iter().any(|r| r.action_index == i && r.note.value().inner() == disclosure[i].out_value)
    }
}

/// [`check_prepared_payment`], and the payment's own note is the one its recipient will find:
/// the disclosed note, encrypted to the recipient with `memo` (the 512 bytes the payment was
/// asked to carry: the memo text's bytes, zero-padded; no memo is all zeros, as walletd writes it).
///
/// Without this a prover can pass every other check and still write any ciphertext into the
/// recipient's output: the recipient never finds the payment (the amount is gone, and only the
/// prover knows the note), or reads a memo the user never wrote, which matters wherever a memo
/// routes a deposit. The note's encryption is deterministic from its own seed (ZIP 212), so the
/// device rebuilds it exactly, without any key of the recipient's.
///
/// A payment of 0 (a vote carrier's first chunk) carries what the vote puts there and is not
/// re-encrypted.
pub fn check_prepared_payment_with_memo(
    wire: &ShieldedBundle,
    disclosure: &[ActionDisclosure],
    fvk: &FullViewingKey,
    to: &[u8; 43],
    amount: u64,
    fee: u64,
    memo: &[u8; 512],
) -> Result<(), PaymentCheckError> {
    use orchard::note::{RandomSeed, Rho};
    use orchard::note_encryption::{OrchardDomain, OrchardNoteEncryption};
    use zcash_note_encryption::Domain;

    check_prepared_payment(wire, disclosure, fvk, to, amount, fee)?;
    if amount == 0 {
        return Ok(());
    }
    let i = disclosure.iter().position(|d| d.out_recipient == *to && d.out_value == amount).ok_or(PaymentCheckError::RecipientNotPaid)?;
    let (act, d) = (&wire.actions[i], &disclosure[i]);
    let rho = Option::<Rho>::from(Rho::from_bytes(&act.nullifier)).ok_or(PaymentCheckError::Malformed(i))?;
    let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(d.out_rseed, &rho)).ok_or(PaymentCheckError::Malformed(i))?;
    let recipient = Option::<Address>::from(Address::from_raw_address_bytes(&d.out_recipient)).ok_or(PaymentCheckError::Malformed(i))?;
    let note = Option::<Note>::from(Note::from_parts(recipient, NoteValue::from_raw(d.out_value), rho, rseed, orchard::note::NoteVersion::V2))
        .ok_or(PaymentCheckError::Malformed(i))?;
    // The outgoing key only shapes `out_ciphertext` (the sender's own copy); `epk` and the
    // recipient's ciphertext follow from the note and the memo alone.
    let enc = OrchardNoteEncryption::new(None, note, *memo);
    if OrchardDomain::epk_bytes(enc.epk()).0 != act.ephemeral_key || enc.encrypt_note_plaintext().as_ref() != act.enc_ciphertext.as_ref() {
        return Err(PaymentCheckError::RecipientNoteMismatch(i));
    }
    Ok(())
}

/// [`check_prepared_payment`] for a bundle that pays **several** approved outputs: every created
/// note that carries value must be one of `payees` (address and exact value; each entry is paid
/// exactly once) or change back to this wallet; a note worth nothing may go anywhere. The public
/// value balance must be exactly `fee`.
///
/// A voter-roll registration is checked with it: the registered coins' whole value goes to the
/// vote address in the parts the device chose, fee 0. A prover that adds a part, changes one,
/// leaves one out or sends one elsewhere is refused. The same commitment and value-commitment
/// checks as for a payment bind every disclosed note to the bundle.
pub fn check_prepared_multi(wire: &ShieldedBundle, disclosure: &[ActionDisclosure], fvk: &FullViewingKey, payees: &[([u8; 43], u64)], fee: u64) -> Result<(), PaymentCheckError> {
    use orchard::{
        note::{RandomSeed, Rho},
        value::{ValueCommitTrapdoor, ValueCommitment},
    };

    if disclosure.len() != wire.actions.len() {
        return Err(PaymentCheckError::ActionCountMismatch);
    }
    let mine = fvk.address_at(0u32, Scope::External).to_raw_address_bytes();
    let mine_internal = fvk.address_at(0u32, Scope::Internal).to_raw_address_bytes();
    let mut unpaid: Vec<([u8; 43], u64)> = payees.to_vec();
    // Notes this wallet pays itself, with the scope that must decrypt them: change, and any
    // approved payee that is one of this wallet's own addresses.
    let mut own: Vec<(usize, Scope)> = Vec::new();
    let mut spent_total: i128 = 0;
    let mut out_total: i128 = 0;

    for (i, (act, d)) in wire.actions.iter().zip(disclosure).enumerate() {
        let rho = Option::<Rho>::from(Rho::from_bytes(&act.nullifier)).ok_or(PaymentCheckError::Malformed(i))?;
        let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(d.out_rseed, &rho)).ok_or(PaymentCheckError::Malformed(i))?;
        let recipient = Option::<Address>::from(Address::from_raw_address_bytes(&d.out_recipient)).ok_or(PaymentCheckError::Malformed(i))?;
        let out_value = NoteValue::from_raw(d.out_value);
        let note = Option::<Note>::from(Note::from_parts(recipient, out_value, rho, rseed, orchard::note::NoteVersion::V2)).ok_or(PaymentCheckError::Malformed(i))?;
        // The note this action really creates is the note disclosed, and it moves the disclosed amounts.
        if ExtractedNoteCommitment::from(note.commitment()).to_bytes() != act.cmx {
            return Err(PaymentCheckError::CommitmentMismatch(i));
        }
        let rcv = Option::<ValueCommitTrapdoor>::from(ValueCommitTrapdoor::from_bytes(d.rcv)).ok_or(PaymentCheckError::Malformed(i))?;
        if ValueCommitment::derive(NoteValue::from_raw(d.spend_value) - out_value, rcv).to_bytes() != act.cv_net {
            return Err(PaymentCheckError::ValueCommitmentMismatch(i));
        }
        // Where it goes: an approved payee (once each), back to this wallet, or nowhere.
        if let Some(k) = unpaid.iter().position(|(a, v)| *a == d.out_recipient && *v == d.out_value) {
            unpaid.swap_remove(k);
            if d.out_value != 0 {
                if let Some(s) = own_scope(fvk, &d.out_recipient) {
                    own.push((i, s));
                }
            }
        } else if d.out_value == 0 {
        } else if d.out_recipient == mine || d.out_recipient == mine_internal {
            own.push((i, if d.out_recipient == mine_internal { Scope::Internal } else { Scope::External }));
        } else {
            return Err(PaymentCheckError::UnexpectedRecipient(i));
        }
        spent_total += d.spend_value as i128;
        out_total += d.out_value as i128;
    }

    if spent_total - out_total != wire.value_balance as i128 {
        return Err(PaymentCheckError::ValueImbalance);
    }
    if wire.value_balance != fee as i64 {
        return Err(PaymentCheckError::FeeMismatch { got: wire.value_balance, want: fee });
    }
    if !unpaid.is_empty() {
        return Err(PaymentCheckError::RecipientNotPaid);
    }
    // What this wallet pays itself must decrypt under its own key, as for a payment.
    if !own.is_empty() {
        let decrypts = own_notes_decrypt(fvk, wire, disclosure, |i, _| own.iter().find(|(j, _)| *j == i).map(|(_, s)| *s));
        for &(i, _) in &own {
            if !decrypts(i) {
                let to_change = disclosure[i].out_recipient == mine || disclosure[i].out_recipient == mine_internal;
                return Err(if to_change { PaymentCheckError::ChangeNotDecryptable(i) } else { PaymentCheckError::PaymentToSelfNotDecryptable(i) });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::ActionWire;
    use orchard::{
        keys::SpendingKey,
        note::{RandomSeed, Rho},
        value::{ValueCommitTrapdoor, ValueCommitment},
    };

    // This file guards the one thing a device cannot delegate: that the payment it
    // is about to sign is the payment the user asked for. It had NO tests.

    fn fvk_for(seed: [u8; 32]) -> FullViewingKey {
        FullViewingKey::from(&SpendingKey::from_bytes(seed).unwrap())
    }

    /// Build one action plus its disclosure, consistent by construction — the
    /// same derivation the checker performs, so anything it rejects is rejected
    /// on the merits rather than because the fixture was malformed.
    fn action(nullifier: [u8; 32], spend_value: u64, out_value: u64, to: [u8; 43]) -> (ActionWire, ActionDisclosure) {
        let rho = Option::<Rho>::from(Rho::from_bytes(&nullifier)).unwrap();
        let rseed_bytes = [7u8; 32];
        let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(rseed_bytes, &rho)).unwrap();
        let recipient = Option::<Address>::from(Address::from_raw_address_bytes(&to)).unwrap();
        let note = Option::<Note>::from(Note::from_parts(recipient, NoteValue::from_raw(out_value), rho, rseed, orchard::note::NoteVersion::V2)).unwrap();
        let cmx = ExtractedNoteCommitment::from(note.commitment()).to_bytes();

        let rcv_bytes = [3u8; 32];
        let rcv = Option::<ValueCommitTrapdoor>::from(ValueCommitTrapdoor::from_bytes(rcv_bytes)).unwrap();
        let cv_net =
            ValueCommitment::derive(NoteValue::from_raw(spend_value) - NoteValue::from_raw(out_value), rcv).to_bytes();

        (
            ActionWire {
                nullifier,
                cmx,
                cv_net,
                rk: [0; 32],
                ephemeral_key: [0; 32],
                enc_ciphertext: [0; 580],
                out_ciphertext: [0; 80],
                spend_auth_sig: [0; 64],
            },
            ActionDisclosure { spend_value, out_value, out_recipient: to, out_rseed: rseed_bytes, rcv: rcv_bytes },
        )
    }

    fn bundle(parts: Vec<(ActionWire, ActionDisclosure)>, fee: i64) -> (ShieldedBundle, Vec<ActionDisclosure>) {
        let (actions, disc): (Vec<_>, Vec<_>) = parts.into_iter().unzip();
        (
            ShieldedBundle {
                actions,
                flags: 3,
                value_balance: fee,
                anchor: [0; 32],
                proof: Vec::new(),
                binding_sig: [0; 64],
                burn: None,
                anchor_block: None,
            },
            disc,
        )
    }

    #[test]
    fn several_approved_outputs_are_each_paid_once_and_nothing_else_carries_value() {
        let fvk = fvk_for([1; 32]);
        let to = fvk_for([2; 32]).address_at(0u32, Scope::External).to_raw_address_bytes();
        let other = fvk_for([3; 32]).address_at(0u32, Scope::External).to_raw_address_bytes();
        // 1,600 in: 1,000 + 500 + 100 to `to`, nothing else, no fee.
        let parts = || vec![action([9; 32], 1_600, 1_000, to), action([8; 32], 0, 500, to), action([7; 32], 0, 100, to)];
        let (b, d) = bundle(parts(), 0);
        assert_eq!(check_prepared_multi(&b, &d, &fvk, &[(to, 1_000), (to, 500), (to, 100)], 0), Ok(()));
        // In another order, and with a note worth nothing to a stranger: still the same payment.
        assert_eq!(check_prepared_multi(&b, &d, &fvk, &[(to, 100), (to, 1_000), (to, 500)], 0), Ok(()));
        let mut with_dummy = parts();
        with_dummy.push(action([6; 32], 0, 0, other));
        let (b2, d2) = bundle(with_dummy, 0);
        assert_eq!(check_prepared_multi(&b2, &d2, &fvk, &[(to, 1_000), (to, 500), (to, 100)], 0), Ok(()));
        // A part the device did not approve (another size, another address, one too many, one missing).
        assert!(matches!(check_prepared_multi(&b, &d, &fvk, &[(to, 1_000), (to, 600)], 0), Err(PaymentCheckError::UnexpectedRecipient(_))));
        assert!(matches!(check_prepared_multi(&b, &d, &fvk, &[(to, 1_000), (to, 500), (other, 100)], 0), Err(PaymentCheckError::UnexpectedRecipient(_))));
        assert!(matches!(check_prepared_multi(&b, &d, &fvk, &[(to, 1_000), (to, 500)], 0), Err(PaymentCheckError::UnexpectedRecipient(_))));
        assert_eq!(check_prepared_multi(&b, &d, &fvk, &[(to, 1_000), (to, 500), (to, 100), (to, 100)], 0), Err(PaymentCheckError::RecipientNotPaid));
        // The same size twice is two payees: one output does not pay both.
        let (b3, d3) = bundle(vec![action([9; 32], 1_000, 500, to), action([8; 32], 0, 500, to)], 0);
        assert_eq!(check_prepared_multi(&b3, &d3, &fvk, &[(to, 500), (to, 500)], 0), Ok(()));
        assert_eq!(check_prepared_multi(&b3, &d3, &fvk, &[(to, 500), (to, 500), (to, 500)], 0), Err(PaymentCheckError::RecipientNotPaid));
        // A fee where none was approved, a lie about a value, a disclosure of the wrong length.
        let (b4, d4) = bundle(parts(), 5);
        assert!(matches!(check_prepared_multi(&b4, &d4, &fvk, &[(to, 1_000), (to, 500), (to, 100)], 0), Err(PaymentCheckError::ValueImbalance)));
        let mut lying = d.clone();
        lying[1].out_value = 400;
        assert!(matches!(check_prepared_multi(&b, &lying, &fvk, &[(to, 1_000), (to, 400), (to, 100)], 0), Err(PaymentCheckError::CommitmentMismatch(1))));
        assert_eq!(check_prepared_multi(&b, &d[..2], &fvk, &[(to, 1_000), (to, 500), (to, 100)], 0), Err(PaymentCheckError::ActionCountMismatch));
    }

    #[test]
    fn a_payment_of_the_approved_amount_is_accepted() {
        let fvk = fvk_for([1; 32]);
        let to = fvk_for([2; 32]).address_at(0u32, Scope::External).to_raw_address_bytes();
        let (b, d) = bundle(vec![action([9; 32], 1_100, 1_000, to)], 100);
        assert_eq!(check_prepared_payment(&b, &d, &fvk, &to, 1_000, 100), Ok(()));
    }

    #[test]
    fn paying_the_recipient_twice_is_refused() {
        // The hole this test exists for. Two actions each paying exactly the
        // approved amount used to satisfy every check: "at least one pays the
        // recipient" was true, the balance held because the user's own notes
        // covered the extra, and value_balance still equalled the fee. The user
        // approved 1,000 and the device would have signed 2,000.
        let fvk = fvk_for([1; 32]);
        let to = fvk_for([2; 32]).address_at(0u32, Scope::External).to_raw_address_bytes();
        let (b, d) = bundle(
            vec![action([9; 32], 1_050, 1_000, to), action([8; 32], 1_050, 1_000, to)],
            100,
        );
        assert_eq!(
            check_prepared_payment(&b, &d, &fvk, &to, 1_000, 100),
            Err(PaymentCheckError::RecipientPaidTwice { times: 2 })
        );
    }

    #[test]
    fn paying_a_stranger_is_refused() {
        let fvk = fvk_for([1; 32]);
        let to = fvk_for([2; 32]).address_at(0u32, Scope::External).to_raw_address_bytes();
        let stranger = fvk_for([3; 32]).address_at(0u32, Scope::External).to_raw_address_bytes();
        let (b, d) = bundle(vec![action([9; 32], 1_100, 1_000, stranger)], 100);
        assert!(matches!(
            check_prepared_payment(&b, &d, &fvk, &to, 1_000, 100),
            Err(PaymentCheckError::UnexpectedRecipient(0))
        ));
    }

    #[test]
    fn a_bundle_that_never_pays_the_recipient_is_refused() {
        let fvk = fvk_for([1; 32]);
        let to = fvk_for([2; 32]).address_at(0u32, Scope::External).to_raw_address_bytes();
        let mine = fvk.address_at(0u32, Scope::External).to_raw_address_bytes();
        let (b, d) = bundle(vec![action([9; 32], 1_100, 1_000, mine)], 100);
        assert_eq!(check_prepared_payment(&b, &d, &fvk, &to, 1_000, 100), Err(PaymentCheckError::RecipientNotPaid));
    }

    /// Change whose commitment and amount are right but whose ciphertext this wallet cannot decrypt
    /// is refused: the note would exist on chain and be found by nobody, so the change is burned.
    /// (Real, decryptable change is accepted; that path is exercised end to end by the
    /// `prepare_payment` tests in `wallet.rs`, which build genuine Orchard ciphertexts.)
    #[test]
    fn change_that_does_not_decrypt_for_this_wallet_is_refused() {
        let fvk = fvk_for([1; 32]);
        let to = fvk_for([2; 32]).address_at(0u32, Scope::External).to_raw_address_bytes();
        let mine = fvk.address_at(0u32, Scope::External).to_raw_address_bytes();
        let (b, d) = bundle(
            vec![action([9; 32], 1_100, 1_000, to), action([8; 32], 500, 400, mine)],
            200,
        );
        assert_eq!(check_prepared_payment(&b, &d, &fvk, &to, 1_000, 200), Err(PaymentCheckError::ChangeNotDecryptable(1)));
    }

    /// Internal-scope change (Stage W) is this wallet's own and is held to the same rule: the
    /// commitment check passes, the ciphertext does not decrypt under the INTERNAL key -> refused.
    #[test]
    fn internal_change_that_does_not_decrypt_is_refused() {
        let fvk = fvk_for([1; 32]);
        let to = fvk_for([2; 32]).address_at(0u32, Scope::External).to_raw_address_bytes();
        let mine_internal = fvk.address_at(0u32, Scope::Internal).to_raw_address_bytes();
        let (b, d) = bundle(vec![action([9; 32], 1_100, 1_000, to), action([8; 32], 500, 400, mine_internal)], 200);
        assert_eq!(check_prepared_payment(&b, &d, &fvk, &to, 1_000, 200), Err(PaymentCheckError::ChangeNotDecryptable(1)));
    }

    /// Another wallet's internal address is a stranger, not change.
    #[test]
    fn another_wallets_internal_address_is_a_stranger() {
        let fvk = fvk_for([1; 32]);
        let to = fvk_for([2; 32]).address_at(0u32, Scope::External).to_raw_address_bytes();
        let theirs = fvk_for([3; 32]).address_at(0u32, Scope::Internal).to_raw_address_bytes();
        let (b, d) = bundle(vec![action([9; 32], 1_100, 1_000, to), action([8; 32], 500, 400, theirs)], 200);
        assert_eq!(check_prepared_payment(&b, &d, &fvk, &to, 1_000, 200), Err(PaymentCheckError::UnexpectedRecipient(1)));
    }

    #[test]
    fn a_disclosure_that_does_not_cover_every_action_is_refused() {
        let fvk = fvk_for([1; 32]);
        let to = fvk_for([2; 32]).address_at(0u32, Scope::External).to_raw_address_bytes();
        let (b, mut d) = bundle(vec![action([9; 32], 1_100, 1_000, to)], 100);
        d.clear();
        assert_eq!(check_prepared_payment(&b, &d, &fvk, &to, 1_000, 100), Err(PaymentCheckError::ActionCountMismatch));
    }

    /// [`action`] as a wallet would read it: a valid `rk` (an identity `rk` makes the action
    /// unreadable before any decryption), and the output encrypted to its recipient with `memo` as
    /// walletd's builder does it, or, with `None`, a ciphertext of zeros that nobody decrypts.
    fn sealed_action(nullifier: [u8; 32], spend_value: u64, out_value: u64, to: [u8; 43], memo: Option<[u8; 512]>) -> (ActionWire, ActionDisclosure) {
        use orchard::note_encryption::{OrchardDomain, OrchardNoteEncryption};
        use zcash_note_encryption::Domain;
        let (mut act, d) = action(nullifier, spend_value, out_value, to);
        act.rk.copy_from_slice(&fvk_for([5; 32]).to_bytes()[..32]); // a spend validating key: a valid point
        let Some(memo) = memo else { return (act, d) };
        let rho = Option::<Rho>::from(Rho::from_bytes(&nullifier)).unwrap();
        let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(d.out_rseed, &rho)).unwrap();
        let recipient = Option::<Address>::from(Address::from_raw_address_bytes(&to)).unwrap();
        let note = Option::<Note>::from(Note::from_parts(recipient, NoteValue::from_raw(out_value), rho, rseed, orchard::note::NoteVersion::V2)).unwrap();
        let enc = OrchardNoteEncryption::new(None, note, memo);
        act.ephemeral_key = OrchardDomain::epk_bytes(enc.epk()).0;
        act.enc_ciphertext.copy_from_slice(enc.encrypt_note_plaintext().as_ref());
        (act, d)
    }

    fn memo_of(text: &str) -> [u8; 512] {
        let mut m = [0u8; 512];
        m[..text.len()].copy_from_slice(text.as_bytes());
        m
    }

    /// A consolidation pays the wallet's own address 0 nearly its whole balance. That note used to
    /// be exempt from the decryption check (it was "the payment", not change), so a prover could
    /// write garbage into it and the device signed: every coin merged, then found by nobody.
    #[test]
    fn a_payment_to_this_wallet_itself_must_decrypt_for_it() {
        let fvk = fvk_for([1; 32]);
        let mine = fvk.address_at(0u32, Scope::External).to_raw_address_bytes();
        let (b, d) = bundle(vec![sealed_action([9; 32], 5_000, 4_900, mine, None)], 100);
        assert_eq!(check_prepared_payment(&b, &d, &fvk, &mine, 4_900, 100), Err(PaymentCheckError::PaymentToSelfNotDecryptable(0)));
        let (b, d) = bundle(vec![sealed_action([9; 32], 5_000, 4_900, mine, Some([0; 512]))], 100);
        assert_eq!(check_prepared_payment(&b, &d, &fvk, &mine, 4_900, 100), Ok(()));
        // The same for one of the addresses Receive hands out (any index of the same key).
        let far = fvk.address_at(6_501_211_423_170_836_209u64, Scope::External).to_raw_address_bytes();
        let (b, d) = bundle(vec![sealed_action([9; 32], 5_000, 4_900, far, None)], 100);
        assert_eq!(check_prepared_payment(&b, &d, &fvk, &far, 4_900, 100), Err(PaymentCheckError::PaymentToSelfNotDecryptable(0)));
        let (b, d) = bundle(vec![sealed_action([9; 32], 5_000, 4_900, far, Some(memo_of("to myself")))], 100);
        assert_eq!(check_prepared_payment(&b, &d, &fvk, &far, 4_900, 100), Ok(()));
        // ...and in the several-payee check, where a payee can be this wallet too.
        let (b, d) = bundle(vec![sealed_action([9; 32], 5_000, 5_000, far, None)], 0);
        assert_eq!(check_prepared_multi(&b, &d, &fvk, &[(far, 5_000)], 0), Err(PaymentCheckError::PaymentToSelfNotDecryptable(0)));
        let (b, d) = bundle(vec![sealed_action([9; 32], 5_000, 5_000, far, Some([0; 512]))], 0);
        assert_eq!(check_prepared_multi(&b, &d, &fvk, &[(far, 5_000)], 0), Ok(()));
    }

    /// Padding notes (worth nothing) may go anywhere, but never a second note to the recipient: it
    /// would carry a memo nobody approved, read by the recipient as the payment's.
    #[test]
    fn a_second_note_to_the_recipient_is_refused() {
        let fvk = fvk_for([1; 32]);
        let to = fvk_for([2; 32]).address_at(0u32, Scope::External).to_raw_address_bytes();
        let stranger = fvk_for([3; 32]).address_at(0u32, Scope::External).to_raw_address_bytes();
        let (b, d) = bundle(vec![action([9; 32], 1_100, 1_000, to), action([8; 32], 0, 0, stranger)], 100);
        assert_eq!(check_prepared_payment(&b, &d, &fvk, &to, 1_000, 100), Ok(()));
        let (b, d) = bundle(vec![action([9; 32], 1_100, 1_000, to), action([8; 32], 0, 0, to)], 100);
        assert_eq!(check_prepared_payment(&b, &d, &fvk, &to, 1_000, 100), Err(PaymentCheckError::ExtraNoteToRecipient(1)));
        // A payment of 0 (a vote carrier) is not that case.
        let (b, d) = bundle(vec![action([9; 32], 100, 0, to), action([8; 32], 0, 0, to)], 100);
        assert_eq!(check_prepared_payment(&b, &d, &fvk, &to, 0, 100), Err(PaymentCheckError::RecipientPaidTwice { times: 2 }));
    }

    /// The recipient's note must be the disclosed note encrypted with the memo the user wrote. The
    /// commitment and amounts can all be right while the ciphertext is garbage (the recipient never
    /// finds the payment) or carries another memo.
    #[test]
    fn the_recipients_note_carries_the_agreed_memo_and_decrypts_for_them() {
        let fvk = fvk_for([1; 32]);
        let to_key = fvk_for([2; 32]);
        let to = to_key.address_at(0u32, Scope::External).to_raw_address_bytes();
        let memo = memo_of("invoice 7");
        let (b, d) = bundle(vec![sealed_action([9; 32], 1_100, 1_000, to, Some(memo))], 100);
        assert_eq!(check_prepared_payment_with_memo(&b, &d, &fvk, &to, 1_000, 100, &memo), Ok(()));
        // The recipient does find it, with that memo.
        let found = crate::wallet::scan::scan_bundle(&to_key.to_ivk(Scope::External), &b);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].memo, b"invoice 7".to_vec());
        // Another memo, no memo, or a ciphertext that is not the note's: refused.
        assert_eq!(check_prepared_payment_with_memo(&b, &d, &fvk, &to, 1_000, 100, &memo_of("invoice 8")), Err(PaymentCheckError::RecipientNoteMismatch(0)));
        assert_eq!(check_prepared_payment_with_memo(&b, &d, &fvk, &to, 1_000, 100, &[0; 512]), Err(PaymentCheckError::RecipientNoteMismatch(0)));
        let (garbled, gd) = bundle(vec![sealed_action([9; 32], 1_100, 1_000, to, None)], 100);
        assert_eq!(check_prepared_payment(&garbled, &gd, &fvk, &to, 1_000, 100), Ok(()), "the memo-less check cannot see this");
        assert_eq!(check_prepared_payment_with_memo(&garbled, &gd, &fvk, &to, 1_000, 100, &memo), Err(PaymentCheckError::RecipientNoteMismatch(0)));
        let mut other_epk = b.clone();
        other_epk.actions[0].ephemeral_key[0] ^= 1;
        assert_eq!(check_prepared_payment_with_memo(&other_epk, &d, &fvk, &to, 1_000, 100, &memo), Err(PaymentCheckError::RecipientNoteMismatch(0)));
        // Every other check still runs first.
        assert_eq!(check_prepared_payment_with_memo(&b, &d, &fvk, &to, 1_000, 50, &memo), Err(PaymentCheckError::FeeMismatch { got: 100, want: 50 }));
    }

    #[test]
    fn a_fee_that_is_not_the_one_agreed_is_refused() {
        let fvk = fvk_for([1; 32]);
        let to = fvk_for([2; 32]).address_at(0u32, Scope::External).to_raw_address_bytes();
        let (b, d) = bundle(vec![action([9; 32], 1_100, 1_000, to)], 100);
        assert!(matches!(
            check_prepared_payment(&b, &d, &fvk, &to, 1_000, 50),
            Err(PaymentCheckError::FeeMismatch { .. })
        ));
    }
}
