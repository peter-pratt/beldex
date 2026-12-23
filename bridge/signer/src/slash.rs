//! Accountability & slashing — signer side (**Phase F**).
//!
//! Converts a signing session's **identifiable abort** into a cryptographic,
//! transferable **slashing report** that `beldexd` can act on. **Penalty scope
//! (decided):** the accused's **100k bridge bond is forfeited and its seat ejected**
//! — the base masternode stake is untouched and the node is *not* deregistered as a
//! masternode, because a bridge seat is an opt-in duty and the penalty is scoped to
//! the bond that opts into it (plan §10 F.3). Both legs are attributable in
//! principle, but at very different fidelity with the pinned libraries:
//!
//!   * **`Pgw` (FROST) — precise (F.1′).** Every signature share is verifiable
//!     against its signer's published commitments + verifying share, so a bad share
//!     is *directly* attributed to its sender ([`detect_frost_faulty`]) — no MtA
//!     opening, simpler than the EVM leg.
//!   * **`Pevm` (CGGMP21) — coarse (F.1, interim).** `cggmp21 =0.6.3` has **no
//!     identifiable abort** (a tracked blocker), so a bad `Pevm` session yields
//!     only "the aggregate is invalid" with **no named party** — session exclusion +
//!     governance freeze, not a slash. [`coarse_pevm_fault`] records exactly that.
//!
//! A report is **rooted in the S4 consensus-agreed transcript** (`transcript_root`)
//! and **genesis-bound** (S6/S14, no cross-net replay). Because the evidence is
//! cryptographic, slashing does not depend on an honest-majority vote about facts —
//! only on verifying statements. F.2 evidence transport: the accusing quorum
//! (≥ `t+1`) signs the canonical report with their bridge-signer ed25519 keys
//! ([`SignedSlashReport`]); `beldexd` verifies the signatures + the named check
//! before forfeiting the bond (the C++ `bridge.slash_report` OMQ intake →
//! `tx_extra_bridge_slash` → `process_bridge_slash_tx` is the consensus follow-on).
//!
//! Built under `tss-integration` (FROST share verification + libsodium ed25519).

use crate::committee::CommitteeView;
use crate::ffi::{ed25519_sign_detached, ed25519_verify_consensus};
use frost_ed25519 as frost;
use std::collections::BTreeMap;

type Id = frost::Identifier;

/// Domain tag for the slashing-report signature (S6).
pub const SLASH_REPORT_DOMAIN: &[u8] = b"bridge_slash_report_v1";

/// Which committee key's session produced the fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Pgw,
    Pevm,
}

impl Scheme {
    pub fn to_u8(self) -> u8 {
        match self {
            Scheme::Pgw => 1,
            Scheme::Pevm => 0,
        }
    }

    pub fn from_u8(code: u8) -> Option<Scheme> {
        match code {
            1 => Some(Scheme::Pgw),
            0 => Some(Scheme::Pevm),
            _ => None,
        }
    }
}

/// The specific check that failed — the accusation's cryptographic ground. The codes are the
/// daemon's `failing_check` (see [`crate::detect`] for the constants).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailingCheck {
    /// 0 (R1): a FROST signature share did not verify against the signer's commitments (F.1′).
    InvalidSignatureShare,
    /// 1 (R2, R4): two FROST commitments, or two key-generation round-1 packages, in one slot.
    EquivocatedCommitment,
    /// 2 (R3): a bad key-generation package (proof of knowledge or secret share).
    InvalidDkgPackage,
    /// 3: coarse `Pevm` fault: the aggregate is invalid but no party is identified
    /// (cggmp21 0.6.3 limitation) — freeze/exclude, never slash a named member.
    InvalidAggregateUnattributed,
    /// 4 (R8): two proposals from the leader for one attempt.
    ConflictingProposals,
    /// 5 (R9): approvals of two different proposals in one attempt.
    ConflictingApprovals,
    /// 6 (R7): two Pevm signing contributions in one attempt.
    ConflictingContributions,
    /// 7 (R4): two key-generation echoes in one run.
    ConflictingEchoes,
    /// 8 (R5a): a bad Pevm key-generation or aux-info proof.
    PevmProof,
    /// 9 (R10a): an approval of a mint the chain contradicts.
    MintMismatch,
}

impl FailingCheck {
    pub fn to_u8(self) -> u8 {
        match self {
            FailingCheck::InvalidSignatureShare => 0,
            FailingCheck::EquivocatedCommitment => 1,
            FailingCheck::InvalidDkgPackage => 2,
            FailingCheck::InvalidAggregateUnattributed => 3,
            FailingCheck::ConflictingProposals => 4,
            FailingCheck::ConflictingApprovals => 5,
            FailingCheck::ConflictingContributions => 6,
            FailingCheck::ConflictingEchoes => 7,
            FailingCheck::PevmProof => 8,
            FailingCheck::MintMismatch => 9,
        }
    }

    pub fn from_u8(code: u8) -> Option<FailingCheck> {
        Some(match code {
            0 => FailingCheck::InvalidSignatureShare,
            1 => FailingCheck::EquivocatedCommitment,
            2 => FailingCheck::InvalidDkgPackage,
            3 => FailingCheck::InvalidAggregateUnattributed,
            4 => FailingCheck::ConflictingProposals,
            5 => FailingCheck::ConflictingApprovals,
            6 => FailingCheck::ConflictingContributions,
            7 => FailingCheck::ConflictingEchoes,
            8 => FailingCheck::PevmProof,
            9 => FailingCheck::MintMismatch,
            _ => return None,
        })
    }

    /// Whether this fault names a slashable member (vs. a coarse freeze).
    pub fn is_attributed(self) -> bool {
        !matches!(self, FailingCheck::InvalidAggregateUnattributed)
    }

    /// Whether t+1 members vote on it: only what a member must judge for itself (a bad share,
    /// package or proof). Everything else is proven by the accused's own messages.
    pub fn is_voted(self) -> bool {
        matches!(self, FailingCheck::InvalidSignatureShare | FailingCheck::InvalidDkgPackage | FailingCheck::PevmProof)
    }
}

/// Report version 3: the report carries its evidence (`tx_extra_bridge_slash::EVIDENCE_VERSION`).
pub const EVIDENCE_VERSION: u8 = 3;
/// Domain of a version-3 report's signed message.
pub const SLASH_EVIDENCE_DOMAIN: &[u8] = b"bridge_slash_evidence_v1";
/// The largest evidence a report may carry (the daemon's `MAX_BRIDGE_SLASH_EVIDENCE`).
pub const MAX_EVIDENCE_BYTES: usize = 16 * 1024;

/// What a version-3 report's evidence is.
pub mod evidence_kind {
    /// Two conflicting signed frames of the accused (no accusers).
    pub const FRAMES: u8 = 1;
    /// A bundle t+1 accusers checked themselves.
    pub const BUNDLE: u8 = 2;
    /// A leader's mint proposal and the accused's approval of it (no accusers).
    pub const MINT_APPROVAL: u8 = 3;
}

/// A version-3 report's evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportEvidence {
    pub kind: u8,
    pub bytes: Vec<u8>,
}

/// Frames as evidence carries them: for each `u32 LE len ‖ canonical ‖ sig(64)`.
pub fn encode_frames(frames: &[&crate::wire_auth::SignedFrame]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in frames {
        out.extend_from_slice(&(f.canonical.len() as u32).to_le_bytes());
        out.extend_from_slice(&f.canonical);
        out.extend_from_slice(&f.sig);
    }
    out
}

/// Inverse of [`encode_frames`] (`canonical`, `sig`); None for anything malformed.
pub fn decode_frames(mut b: &[u8]) -> Option<Vec<(Vec<u8>, [u8; 64])>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let len = u32::from_le_bytes(b.get(..4)?.try_into().ok()?) as usize;
        b = &b[4..];
        let canonical = b.get(..len)?.to_vec();
        let sig: [u8; 64] = b.get(len..len.checked_add(64)?)?.try_into().ok()?;
        b = &b[len + 64..];
        out.push((canonical, sig));
    }
    Some(out)
}

/// The accusation — the S4-transcript-rooted statement `beldexd` slashes on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlashReport {
    pub scheme: Scheme,
    /// Root of the consensus-agreed session transcript (S4); for a report carrying evidence,
    /// SHA-256 of the evidence.
    pub transcript_root: [u8; 32],
    pub failing_check: FailingCheck,
    /// Committee index of the accused member (meaningful iff `failing_check`
    /// [`is_attributed`](FailingCheck::is_attributed)).
    pub accused_index: u16,
    pub epoch: u64,
    pub height: u64,
    /// The standby round whose committee holds the key (its start): `accused_index` and the
    /// accusers are indices in that committee. 0 for an epoch committee.
    pub round_height: u64,
    /// The evidence a version-3 report carries; None for a version 0/2 report.
    pub evidence: Option<ReportEvidence>,
}

impl SlashReport {
    /// A version-3 report carrying `evidence` (transcript_root = SHA-256(evidence)).
    #[allow(clippy::too_many_arguments)]
    pub fn with_evidence(
        scheme: Scheme,
        failing_check: FailingCheck,
        accused_index: u16,
        epoch: u64,
        height: u64,
        round_height: u64,
        kind: u8,
        bytes: Vec<u8>,
    ) -> SlashReport {
        SlashReport {
            scheme,
            transcript_root: crate::coordinator::sha256(&bytes),
            failing_check,
            accused_index,
            epoch,
            height,
            round_height,
            evidence: Some(ReportEvidence { kind, bytes }),
        }
    }

    /// The report version: 3 with evidence, else 2 for a standby round's, else 0.
    pub fn version(&self) -> u8 {
        if self.evidence.is_some() {
            EVIDENCE_VERSION
        } else if self.round_height != 0 {
            2
        } else {
            0
        }
    }

    /// The canonical, **genesis-bound** bytes the accusing quorum signs and
    /// `beldexd` verifies (`bridge_slash_message`). Domain-separated (S6); the genesis binding
    /// prevents replay of a report across networks/forks (S14).
    pub fn canonical(&self, genesis: &[u8; 32]) -> Vec<u8> {
        if let Some(ev) = &self.evidence {
            // "bridge_slash_evidence_v1" ‖ genesis ‖ version ‖ scheme ‖ evidence_kind ‖
            // transcript_root ‖ failing_check ‖ accused(u16) ‖ epoch ‖ height ‖ round_height
            let mut v = Vec::with_capacity(SLASH_EVIDENCE_DOMAIN.len() + 32 + 3 + 32 + 1 + 2 + 24);
            v.extend_from_slice(SLASH_EVIDENCE_DOMAIN);
            v.extend_from_slice(genesis);
            v.push(EVIDENCE_VERSION);
            v.push(self.scheme.to_u8());
            v.push(ev.kind);
            v.extend_from_slice(&self.transcript_root);
            v.push(self.failing_check.to_u8());
            v.extend_from_slice(&self.accused_index.to_le_bytes());
            v.extend_from_slice(&self.epoch.to_le_bytes());
            v.extend_from_slice(&self.height.to_le_bytes());
            v.extend_from_slice(&self.round_height.to_le_bytes());
            return v;
        }
        let mut v = Vec::with_capacity(SLASH_REPORT_DOMAIN.len() + 32 + 1 + 32 + 1 + 2 + 8 + 8 + 8);
        v.extend_from_slice(SLASH_REPORT_DOMAIN);
        v.extend_from_slice(genesis);
        v.push(self.scheme.to_u8());
        v.extend_from_slice(&self.transcript_root);
        v.push(self.failing_check.to_u8());
        v.extend_from_slice(&self.accused_index.to_le_bytes());
        v.extend_from_slice(&self.epoch.to_le_bytes());
        v.extend_from_slice(&self.height.to_le_bytes());
        if self.round_height != 0 {
            v.extend_from_slice(&self.round_height.to_le_bytes());
        }
        v
    }

    /// Whether the report needs t+1 accusers: a version 0/2 report or a bundle.
    pub fn needs_accusers(&self) -> bool {
        self.evidence.as_ref().is_none_or(|e| e.kind == evidence_kind::BUNDLE)
    }
}

/// The self-proving report of a conflict (kind 1): the two frames, no accusers. `height` is
/// the committee's height as the report names it; `round_height` the standby round's, or 0.
pub fn report_for(c: &crate::detect::Conflict, height: u64, round_height: u64) -> Option<SlashReport> {
    // Only a code a report carries: never unattributed (3) or a reserved one.
    let check = FailingCheck::from_u8(c.check).filter(|c| c.is_attributed())?;
    let bytes = encode_frames(&[&c.first, &c.second]);
    if bytes.len() > MAX_EVIDENCE_BYTES {
        return None;
    }
    Some(SlashReport::with_evidence(
        match c.leg {
            crate::transport::Leg::Pevm => Scheme::Pevm,
            crate::transport::Leg::Pgw => Scheme::Pgw,
        },
        check,
        c.accused,
        c.epoch,
        height,
        round_height,
        evidence_kind::FRAMES,
        bytes,
    ))
}

/// Map a 0-based committee index to a FROST identifier (`index + 1`).
fn id_of(index: u16) -> Option<Id> {
    (index + 1).try_into().ok()
}

/// Invert [`id_of`] over a committee of size `n`.
fn index_of_id(id: Id, n: u16) -> Option<u16> {
    (0..n).find(|&i| id_of(i) == Some(id))
}

/// **F.1′ — FROST identifiable abort.** Verify every collected signature share
/// against its signer's verifying share + the shared signing package; return the
/// committee indices whose share **failed** (the directly-attributable faulters).
/// An honest session returns an empty vec.
pub fn detect_frost_faulty(
    n: u16,
    signing_package: &frost::SigningPackage,
    pubkey_package: &frost::keys::PublicKeyPackage,
    shares: &BTreeMap<Id, frost::round2::SignatureShare>,
) -> Vec<u16> {
    let vk = pubkey_package.verifying_key();
    let mut faulty = Vec::new();
    for (id, share) in shares {
        let Some(vshare) = pubkey_package.verifying_shares().get(id) else {
            // A share from a non-member identifier is itself a fault.
            if let Some(idx) = index_of_id(*id, n) {
                faulty.push(idx);
            }
            continue;
        };
        // verify_signature_share lives in frost-core (generic over ciphersuite);
        // the frost-ed25519 wrapper does not re-export it.
        if frost_core::verify_signature_share::<frost::Ed25519Sha512>(*id, vshare, share, signing_package, vk).is_err() {
            if let Some(idx) = index_of_id(*id, n) {
                faulty.push(idx);
            }
        }
    }
    faulty.sort_unstable();
    faulty
}

/// Build the F.1′ slashing report for the first identified FROST faulter, if any.
#[allow(clippy::too_many_arguments)]
pub fn frost_slash_report(
    n: u16,
    signing_package: &frost::SigningPackage,
    pubkey_package: &frost::keys::PublicKeyPackage,
    shares: &BTreeMap<Id, frost::round2::SignatureShare>,
    transcript_root: [u8; 32],
    epoch: u64,
    height: u64,
) -> Option<SlashReport> {
    let accused_index = *detect_frost_faulty(n, signing_package, pubkey_package, shares).first()?;
    Some(SlashReport {
        scheme: Scheme::Pgw,
        transcript_root,
        failing_check: FailingCheck::InvalidSignatureShare,
        accused_index,
        epoch,
        height,
        round_height: 0,
        evidence: None,
    })
}

/// **F.1 — coarse `Pevm`.** cggmp21 0.6.3 cannot name the faulter; record an
/// unattributed fault (→ session exclusion + governance freeze, not a slash).
pub fn coarse_pevm_fault(transcript_root: [u8; 32], epoch: u64, height: u64) -> SlashReport {
    SlashReport {
        scheme: Scheme::Pevm,
        transcript_root,
        failing_check: FailingCheck::InvalidAggregateUnattributed,
        accused_index: u16::MAX,
        epoch,
        height,
        round_height: 0,
        evidence: None,
    }
}

/// A slash report co-signed by the accusing quorum (F.2). Each accuser signs the
/// report's [`canonical`](SlashReport::canonical) bytes with its bridge-signer
/// ed25519 key — the same key consensus binds to it via `signer_keys` (S4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedSlashReport {
    pub report: SlashReport,
    /// `(committee_index, detached ed25519 signature)` per accuser.
    pub accusers: Vec<(u16, [u8; 64])>,
}

impl SignedSlashReport {
    /// Start an accusation from a report (no signatures yet).
    pub fn new(report: SlashReport) -> SignedSlashReport {
        SignedSlashReport { report, accusers: Vec::new() }
    }

    /// This node signs the report with its bridge-signer ed25519 secret and adds
    /// itself as an accuser.
    pub fn sign_as(
        &mut self,
        committee_index: u16,
        ed25519_sk64: &[u8; 64],
        genesis: &[u8; 32],
    ) -> Result<(), &'static str> {
        if self.accusers.iter().any(|(i, _)| *i == committee_index) {
            return Ok(()); // already signed
        }
        let sig = ed25519_sign_detached(ed25519_sk64, &self.report.canonical(genesis))?;
        self.accusers.push((committee_index, sig));
        Ok(())
    }

    /// Verify the accusation is admissible: an **attributed** report co-signed by
    /// **≥ threshold distinct committee members**, each signature valid over the
    /// canonical report under that member's consensus-published `signer_ed25519`.
    /// (`beldexd` re-runs this before forfeiting the bond.)
    pub fn verify(&self, committee: &CommitteeView, genesis: &[u8; 32]) -> bool {
        if !self.report.failing_check.is_attributed() {
            return false; // coarse faults are not slashable evidence
        }
        let msg = self.report.canonical(genesis);
        let mut seen = std::collections::BTreeSet::new();
        let mut valid = 0usize;
        for (index, sig) in &self.accusers {
            if !seen.insert(*index) {
                continue; // duplicate accuser
            }
            let Some(pk) = committee.signer_key(*index as usize) else {
                continue; // not a committee member with a published signer key
            };
            if ed25519_verify_consensus(sig, &msg, &pk) {
                valid += 1;
            }
        }
        valid >= committee.threshold
    }
}

impl SignedSlashReport {
    /// Serialize the accusation into the JSON body `beldexd`'s `bridge.slash_report`
    /// OMQ intake expects (F.2 evidence transport). The daemon re-verifies the
    /// evidence against the epoch committee and returns the `tx_extra` blob for the
    /// operator wallet to submit — the daemon cannot pay a fee, so it never builds
    /// the transaction itself.
    ///
    /// Accusers are emitted **sorted and deduplicated by committee index**: the C++
    /// verifier requires strictly-ascending indices as its canonical, no-double-count
    /// form, while [`sign_as`](Self::sign_as) appends in arrival order.
    pub fn to_submission_json(&self) -> String {
        let mut accusers: Vec<(u16, [u8; 64])> = self.accusers.clone();
        accusers.sort_by_key(|(i, _)| *i);
        accusers.dedup_by_key(|(i, _)| *i);

        let hex64 = |b: &[u8; 64]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let hex32 = |b: &[u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();

        let entries: Vec<String> = accusers
            .iter()
            .map(|(i, s)| format!(r#"{{"voter_index":{i},"signature":"{}"}}"#, hex64(s)))
            .collect();

        let evidence = match &self.report.evidence {
            Some(e) => format!(
                r#","evidence_kind":{},"evidence":"{}""#,
                e.kind,
                e.bytes.iter().map(|x| format!("{x:02x}")).collect::<String>()
            ),
            None => String::new(),
        };
        format!(
            concat!(
                r#"{{"version":{},"round_height":{},"scheme":{},"failing_check":{},"accused_index":{},"#,
                r#""epoch":{},"height":{},"transcript_root":"{}"{},"accusers":[{}]}}"#
            ),
            // 3 carries evidence; 2 names a standby round; the daemon refuses any other pairing.
            self.report.version(),
            self.report.round_height,
            self.report.scheme.to_u8(),
            self.report.failing_check.to_u8(),
            self.report.accused_index,
            self.report.epoch,
            self.report.height,
            hex32(&self.report.transcript_root),
            evidence,
            entries.join(","),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_report_about_a_rounds_key_names_the_round() {
        let report = SlashReport {
            scheme: Scheme::Pgw,
            transcript_root: [1; 32],
            failing_check: FailingCheck::InvalidSignatureShare,
            accused_index: 2,
            epoch: 1,
            height: 200,
            round_height: 0,
            evidence: None,
        };
        let round = SlashReport { round_height: 130, ..report.clone() };
        // An epoch committee's bytes are unchanged; the round is signed, at the end.
        let (m0, m1) = (report.canonical(&[9; 32]), round.canonical(&[9; 32]));
        assert_eq!(m1.len(), m0.len() + 8);
        assert_eq!(&m1[..m0.len()], &m0[..]);
        assert_eq!(&m1[m0.len()..], &130u64.to_le_bytes());

        let v0 = SignedSlashReport::new(report).to_submission_json();
        assert!(v0.contains(r#""version":0"#) && v0.contains(r#""round_height":0"#));
        let v2 = SignedSlashReport::new(round).to_submission_json();
        assert!(v2.contains(r#""version":2"#) && v2.contains(r#""round_height":130"#));
    }
    use crate::ffi::{ed25519_keypair, ensure_init};
    use std::collections::BTreeMap;

    fn committee_with_signer_keys(n: u16, t: u16) -> (CommitteeView, Vec<[u8; 64]>) {
        // Per-member bridge-signer ed25519 keypairs; signer_keys mirrors the pubs.
        let mut pks = Vec::new();
        let mut sks = Vec::new();
        for _ in 0..n {
            let (pk, sk) = ed25519_keypair().unwrap();
            pks.push(pk);
            sks.push(sk);
        }
        let c = CommitteeView {
            epoch: 2,
            height: 240,
            members: (0..n).map(|i| [i as u8; 32]).collect(),
            signer_keys: pks,
            member_ips: Vec::new(),
            member_x25519: Vec::new(),
            daemon_self_index: None,
            threshold: t as usize,
            round_height: 0,
        };
        (c, sks)
    }

    /// Run a real FROST signing over `t`-of-`n` dealer keys, optionally tampering one
    /// signer's share, and return the pieces the detector needs.
    fn frost_session(
        n: u16,
        t: u16,
        tamper: Option<u16>,
    ) -> (
        frost::SigningPackage,
        frost::keys::PublicKeyPackage,
        BTreeMap<Id, frost::round2::SignatureShare>,
    ) {
        let mut rng = rand::rngs::OsRng;
        let (shares, pubkey_package) =
            frost::keys::generate_with_dealer(n, t, frost::keys::IdentifierList::Default, &mut rng)
                .unwrap();
        let key_packages: BTreeMap<Id, frost::keys::KeyPackage> = shares
            .into_iter()
            .map(|(id, ss)| (id, frost::keys::KeyPackage::try_from(ss).unwrap()))
            .collect();

        let signers: Vec<Id> = key_packages.keys().copied().take(t as usize).collect();
        let mut nonces = BTreeMap::new();
        let mut commitments = BTreeMap::new();
        for id in &signers {
            let (nn, cc) = frost::round1::commit(key_packages[id].signing_share(), &mut rng);
            nonces.insert(*id, nn);
            commitments.insert(*id, cc);
        }
        let signing_package = frost::SigningPackage::new(commitments, b"a release digest");
        let mut sig_shares = BTreeMap::new();
        for id in &signers {
            let share = frost::round2::sign(&signing_package, &nonces[id], &key_packages[id]).unwrap();
            sig_shares.insert(*id, share);
        }

        // Tamper: replace one signer's share with a *different valid-shaped* share
        // (another signer's) — verification against the wrong verifying share fails.
        if let Some(bad) = tamper {
            let bad_id = id_of(bad).unwrap();
            let other = *signers.iter().find(|id| **id != bad_id).unwrap();
            let stolen = sig_shares[&other];
            sig_shares.insert(bad_id, stolen);
        }
        (signing_package, pubkey_package, sig_shares)
    }

    #[test]
    fn detects_the_faulty_frost_signer() {
        ensure_init().unwrap();
        let (n, t) = (6u16, 4u16);

        // Honest session → no faults.
        let (sp, pp, shares) = frost_session(n, t, None);
        assert!(detect_frost_faulty(n, &sp, &pp, &shares).is_empty());

        // Signer index 2 submits a bad share → named.
        let (sp, pp, shares) = frost_session(n, t, Some(2));
        assert_eq!(detect_frost_faulty(n, &sp, &pp, &shares), vec![2]);

        let report =
            frost_slash_report(n, &sp, &pp, &shares, [9u8; 32], 2, 240).expect("a fault → a report");
        assert_eq!(report.accused_index, 2);
        assert_eq!(report.scheme, Scheme::Pgw);
        assert_eq!(report.failing_check, FailingCheck::InvalidSignatureShare);
    }

    #[test]
    fn quorum_signed_report_verifies_and_needs_threshold() {
        ensure_init().unwrap();
        let (n, t) = (6u16, 4u16);
        let (committee, sks) = committee_with_signer_keys(n, t);
        let genesis = [7u8; 32];

        let report = SlashReport {
            scheme: Scheme::Pgw,
            transcript_root: [0xab; 32],
            failing_check: FailingCheck::InvalidSignatureShare,
            accused_index: 2,
            epoch: 2,
            height: 240,
            round_height: 0,
            evidence: None,
        };

        // Fewer than `threshold` accusers → not admissible.
        let mut signed = SignedSlashReport::new(report.clone());
        for i in [0u16, 1, 3] {
            signed.sign_as(i, &sks[i as usize], &genesis).unwrap();
        }
        assert!(!signed.verify(&committee, &genesis), "3 < threshold 4");

        // The 4th accuser makes it admissible.
        signed.sign_as(4, &sks[4], &genesis).unwrap();
        assert!(signed.verify(&committee, &genesis));

        // A signature over a different genesis (replay) is rejected.
        assert!(!signed.verify(&committee, &[0xff; 32]));
    }

    #[test]
    fn forged_accuser_signature_is_rejected() {
        ensure_init().unwrap();
        let (n, t) = (6u16, 4u16);
        let (committee, sks) = committee_with_signer_keys(n, t);
        let genesis = [7u8; 32];
        let report = SlashReport {
            scheme: Scheme::Pgw,
            transcript_root: [0xcd; 32],
            failing_check: FailingCheck::InvalidSignatureShare,
            accused_index: 1,
            epoch: 2,
            height: 240,
            round_height: 0,
            evidence: None,
        };
        let mut signed = SignedSlashReport::new(report);
        for i in [0u16, 2, 3] {
            signed.sign_as(i, &sks[i as usize], &genesis).unwrap();
        }
        // Member 4 "accuses" but with member 5's key → invalid under member 4's pubkey.
        let sig = ed25519_sign_detached(&sks[5], &signed.report.canonical(&genesis)).unwrap();
        signed.accusers.push((4, sig));
        assert!(!signed.verify(&committee, &genesis), "forged 4th signature does not count");
    }

    #[test]
    fn coarse_pevm_fault_is_not_slashable() {
        let (committee, _sks) = committee_with_signer_keys(6, 4);
        let f = coarse_pevm_fault([0x11; 32], 2, 240);
        assert_eq!(f.scheme, Scheme::Pevm);
        assert!(!f.failing_check.is_attributed());
        // Even if "signed", a coarse report is never admissible slashing evidence.
        let signed = SignedSlashReport::new(f);
        assert!(!signed.verify(&committee, &[7u8; 32]));
    }

    #[test]
    fn submission_json_is_ascending_and_deduped() {
        ensure_init().unwrap();
        let (n, t) = (6u16, 4u16);
        let (_committee, sks) = committee_with_signer_keys(n, t);
        let genesis = [7u8; 32];

        let mut signed = SignedSlashReport::new(SlashReport {
            scheme: Scheme::Pgw,
            transcript_root: [0xab; 32],
            failing_check: FailingCheck::InvalidSignatureShare,
            accused_index: 2,
            epoch: 42,
            height: 123456,
            round_height: 0,
            evidence: None,
        });
        // Sign out of order; sign_as also ignores a repeat from the same member.
        for i in [4u16, 0, 3, 1, 3] {
            signed.sign_as(i, &sks[i as usize], &genesis).unwrap();
        }

        let json = signed.to_submission_json();

        // `beldexd` requires strictly-ascending accuser indices.
        let order: Vec<usize> = [0usize, 1, 3, 4]
            .iter()
            .map(|i| json.find(&format!(r#""voter_index":{i},"#)).expect("accuser present"))
            .collect();
        assert!(order.windows(2).all(|w| w[0] < w[1]), "accusers must be ascending: {json}");
        assert_eq!(json.matches(r#""voter_index""#).count(), 4, "no duplicate accusers");

        // Scalar fields land in the shape the C++ intake parses.
        assert!(json.contains(r#""scheme":1"#));
        assert!(json.contains(r#""failing_check":0"#));
        assert!(json.contains(r#""accused_index":2"#));
        assert!(json.contains(r#""epoch":42"#));
        assert!(json.contains(r#""height":123456"#));
        assert!(json.contains(&format!(r#""transcript_root":"{}""#, "ab".repeat(32))));
        // 64-byte detached signatures → 128 hex chars each.
        for sig_hex in json.split(r#""signature":""#).skip(1) {
            assert_eq!(sig_hex.split('"').next().unwrap().len(), 128);
        }
    }

    // ---- version 3 (evidence) -------------------------------------------------------

    fn frame(canonical: &[u8], sig: u8) -> crate::wire_auth::SignedFrame {
        crate::wire_auth::SignedFrame { canonical: canonical.to_vec(), sig: [sig; 64], key_id: [0; 8] }
    }

    fn hexs(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// The shared vector (the daemon's `GatewayBridgeSlashEvidence.the_v3_vector_matches_the_signer`):
    /// scheme Pgw, check 4, accused 3, epoch 7, height 1234, kind 1, genesis 11 × 32,
    /// evidence = frame(aa × 5, sig 01 × 64) ‖ frame(bb × 6, sig 02 × 64).
    #[test]
    fn the_v3_vector_is_pinned() {
        let ev = encode_frames(&[&frame(&[0xaa; 5], 1), &frame(&[0xbb; 6], 2)]);
        let r = SlashReport::with_evidence(Scheme::Pgw, FailingCheck::ConflictingProposals, 3, 7, 1234, 0, evidence_kind::FRAMES, ev);
        assert_eq!(hexs(&r.transcript_root), "813498352f4646efca6888473bcb89a5094119a8d79e769876189648abd030b0");
        assert_eq!(
            hexs(&r.canonical(&[0x11; 32])),
            concat!(
                "6272696467655f736c6173685f65766964656e63655f7631",
                "1111111111111111111111111111111111111111111111111111111111111111",
                "030101",
                "813498352f4646efca6888473bcb89a5094119a8d79e769876189648abd030b0",
                "0403000700000000000000d204000000000000",
                "0000000000000000"
            )
        );
    }

    #[test]
    fn a_v3_report_commits_to_its_evidence() {
        let a = SlashReport::with_evidence(Scheme::Pevm, FailingCheck::ConflictingApprovals, 1, 2, 3, 0, evidence_kind::FRAMES, vec![1, 2]);
        let b = SlashReport::with_evidence(Scheme::Pevm, FailingCheck::ConflictingApprovals, 1, 2, 3, 0, evidence_kind::FRAMES, vec![1, 3]);
        assert_ne!(a.transcript_root, b.transcript_root);
        assert_ne!(a.canonical(&[0; 32]), b.canonical(&[0; 32]));
        assert_eq!(a.version(), 3);
        assert!(!a.needs_accusers());
        let mut standby = a.clone();
        standby.round_height = 900;
        assert_ne!(a.canonical(&[0; 32]), standby.canonical(&[0; 32]), "the standby round is signed");
        let bundle = SlashReport::with_evidence(Scheme::Pgw, FailingCheck::InvalidSignatureShare, 1, 2, 3, 0, evidence_kind::BUNDLE, vec![1]);
        assert!(bundle.needs_accusers());
    }

    #[test]
    fn a_v3_submission_carries_its_evidence() {
        let r = SlashReport::with_evidence(Scheme::Pgw, FailingCheck::ConflictingProposals, 3, 7, 1234, 0, evidence_kind::FRAMES, vec![0xab, 0xcd]);
        let j = SignedSlashReport::new(r).to_submission_json();
        assert!(j.starts_with(r#"{"version":3,"round_height":0,"scheme":1,"failing_check":4,"accused_index":3,"#), "{j}");
        assert!(j.contains(r#""evidence_kind":1,"evidence":"abcd""#), "{j}");
        assert!(j.ends_with(r#""accusers":[]}"#), "{j}");
    }

    #[test]
    fn frames_round_trip_and_refuse_junk() {
        let ev = encode_frames(&[&frame(&[1, 2, 3], 7), &frame(&[], 8)]);
        let back = decode_frames(&ev).unwrap();
        assert_eq!(back, vec![(vec![1, 2, 3], [7; 64]), (vec![], [8; 64])]);
        assert!(decode_frames(&ev[..ev.len() - 1]).is_none());
        assert!(decode_frames(&[5, 0, 0]).is_none());
        assert!(decode_frames(&[0xff, 0xff, 0xff, 0xff]).is_none());
    }

    #[test]
    fn policy_reason_codes_match_failing_checks() {
        for (name, code) in crate::slash_policy::REASONS {
            let c = FailingCheck::from_u8(code).unwrap_or_else(|| panic!("{name}"));
            assert_eq!(c.to_u8(), code);
            assert!(c.is_attributed());
        }
        assert!(FailingCheck::from_u8(10).is_none());
        for code in 0..=9 {
            let c = FailingCheck::from_u8(code).unwrap();
            assert_eq!(c.is_voted(), [0, 2, 8].contains(&code), "the daemon votes on 0, 2 and 8 only");
        }
    }

    #[test]
    fn a_conflict_becomes_a_report_carrying_both_messages() {
        let first = frame(&[1; 60], 1);
        let second = frame(&[2; 60], 2);
        let c = crate::detect::Conflict {
            accused: 4,
            leg: crate::transport::Leg::Pevm,
            epoch: 11,
            check: 6,
            first: first.clone(),
            second: second.clone(),
        };
        let r = report_for(&c, 1320, 0).unwrap();
        assert_eq!((r.scheme, r.failing_check, r.accused_index, r.epoch, r.height), (Scheme::Pevm, FailingCheck::ConflictingContributions, 4, 11, 1320));
        let ev = r.evidence.as_ref().unwrap();
        assert_eq!(ev.kind, evidence_kind::FRAMES);
        assert_eq!(decode_frames(&ev.bytes).unwrap(), vec![(first.canonical, first.sig), (second.canonical, second.sig)]);
        let huge = crate::detect::Conflict { first: frame(&vec![0; MAX_EVIDENCE_BYTES], 1), ..c };
        assert!(report_for(&huge, 1, 0).is_none(), "too big for the chain");
    }
}

