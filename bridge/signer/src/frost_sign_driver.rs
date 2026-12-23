//! Live-mesh FROST (`Pgw`) **signing** driver (**C.3**): runs the real
//! `frost-ed25519` 2-round signing (`commit` → `sign` → `aggregate`) across the
//! chosen signer set over the authenticated session mesh, producing the ordinary
//! ed25519 signature Beldex consensus accepts on a gateway release.
//!
//! This is the signing counterpart of [`crate::dkg_driver`] (which runs the DKG
//! over the same mesh). [`crate::frost_sign`] proves the 2-round signing math
//! produces a libsodium-verifiable signature in one process; this module is the
//! missing middle — the driver that actually **exchanges the round packages over a
//! [`SessionTransport`]**, so the same code runs in-process against a test bus and,
//! unchanged, over the curve-authenticated [`crate::omq_mesh`] on a live devnet.
//!
//! Flow (each participating signer runs this):
//!   1. **Commit** — `round1::commit` → broadcast our `SigningCommitments`.
//!   2. When every signer's commitments are in, build the identical
//!      `SigningPackage(commitments, message)`, run `round2::sign` → broadcast our
//!      `SignatureShare`.
//!   3. When every signer's share is in, `aggregate` → the group signature. Every
//!      signer aggregates independently (the aggregator role is not privileged), so
//!      all reach the identical signature with no single point of failure.
//!
//! The message being signed **is** the session identity: `payload_hash` = the
//! 32-byte gateway-release digest `H(GW_INPUT_SIG‖genesis‖tx_prefix)`, so all
//! signers route this ceremony's frames to one session and the frames inherit the
//! mesh's per-message ed25519 auth (S4) and per-leg isolation (S14). **No key or
//! nonce is ever shared (S1/S3):** each signer holds its own share and single-use
//! nonces; only public commitments and signature shares cross the wire.
//!
//! Built under `--features tss-integration` (transport-agnostic via
//! [`SessionTransport`]); the live binary path adds `omq-mesh` + `omq-client`.
//!
//! **Slashing (guide R2).** Before its commitment goes out, a signer claims the
//! `FrostCommit` slot in its slashing-protection record; anything but a fresh claim sits the
//! attempt out (the nonces of a commitment sent before a restart are gone). Every signed
//! commitment received, directly or forwarded by another signer, passes a [`Detector`]: two
//! versions from one signer end the run with [`DriverError::Equivocated`]. A split commitment
//! makes honest signers' packages and shares look bad, so a package that does not parse or an
//! aggregate that fails is never blamed at once: this node first forwards the commitments it
//! holds to the other signers and listens [`EVIDENCE_EXCHANGE`] for a second version.
//!
//! **Bad shares (guide R1).** Over wire v2 each signature share names the signing package
//! it was made for (`SIGN_SHARE ‖ share ‖ package_hash`). When the aggregate fails and the
//! evidence exchange shows no split commitment, every failing share is named
//! ([`DriverError::BadShares`]); one that named this node's own package is proven by its
//! signed share and every signer's signed commitment, which any member checks with
//! [`verify_bad_share`] before it co-signs the accusation.
//!
//! ADJUST-TO-PIN (frost-ed25519 2.x; web_fetch was down at authoring): the
//! `SigningCommitments` / `SignatureShare` `serialize`/`deserialize` calls follow
//! the same `Result`-returning shape as the DKG packages in [`crate::dkg_driver`].
//! If a type returns a fixed array instead, adjust the two call sites here.

use crate::committee::CommitteeView;
use crate::detect::Detector;
use crate::dkg_driver::{DriverError, Outbound};
use crate::protection::{Claim, Kind, Protection, Slot};
use crate::transport::Leg;
use crate::wire::{SessionMsg, SessionTransport, WireMsg};
use crate::wire_auth::SignedFrame;
use frost_ed25519 as frost;
use rand_core::{CryptoRng, RngCore};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

type Id = frost::Identifier;

/// Wire kinds inside a `SessionMsg::Round` payload for the signing protocol.
const SIGN_COMMIT: u8 = 1;
const SIGN_SHARE: u8 = 2;

/// How long a signer that hit a bad package or a failed aggregate listens for a second
/// version of a commitment, after forwarding the ones it holds (guide R2).
pub use crate::dkg_driver::EVIDENCE_EXCHANGE;

/// Map a 0-based committee index to a FROST identifier (`index + 1`).
fn id_of(index: u16) -> Result<Id, DriverError> {
    (index + 1).try_into().map_err(|_| DriverError::BadCommittee)
}

/// One signer's participation in a `t`-of-`n` FROST signing, driven a frame at a
/// time (like [`crate::dkg_driver::FrostDkgDriver`]).
pub struct FrostSignDriver {
    self_index: u16,
    self_id: Id,
    epoch: u64,
    attempt: u32,
    /// The 32-byte digest being signed (also the session `payload_hash`).
    message: [u8; 32],
    /// Committee indices of the participating signers (size = signing threshold).
    signer_index_set: Vec<u16>,

    key_package: frost::keys::KeyPackage,
    pubkey_package: frost::keys::PublicKeyPackage,

    // round state
    nonces: Option<frost::round1::SigningNonces>,
    commitments: BTreeMap<Id, frost::round1::SigningCommitments>,
    signing_package: Option<frost::SigningPackage>,
    shares: BTreeMap<Id, frost::round2::SignatureShare>,
    my_share_sent: bool,

    signature: Option<[u8; 64]>,

    /// Every signed commitment of this run, per slot: a second version is proof (R2).
    detector: Detector,
    /// The first signed commitment held from each signer, forwarded in an evidence exchange.
    commit_frames: BTreeMap<u16, SignedFrame>,
    /// Committee size (to name a culprit by its index).
    committee_size: u16,
    /// Whether this node's shares name their package (wire v2).
    name_package: bool,
    /// The hash of this node's signing package, once built.
    package_hash: Option<[u8; 32]>,
    /// Each signer's signed share, and the package hash it named (if any).
    share_frames: BTreeMap<u16, SignedFrame>,
    share_named: BTreeMap<u16, Option<[u8; 32]>>,
}

/// `SHA-256("BRIDGE_FROST_PACKAGE_V1" ‖ message ‖ for each signer in identifier order:
/// identifier ‖ commitments)` (guide 3.1): what a share names it was made for.
pub fn package_hash(
    message: &[u8; 32],
    commitments: &BTreeMap<Id, frost::round1::SigningCommitments>,
) -> Option<[u8; 32]> {
    let mut b = b"BRIDGE_FROST_PACKAGE_V1".to_vec();
    b.extend_from_slice(message);
    for (id, c) in commitments {
        b.extend_from_slice(&id.serialize());
        b.extend_from_slice(&c.serialize().ok()?);
    }
    Some(crate::coordinator::sha256(&b))
}

/// Check a bad-share accusation's evidence (guide R1), with `authenticate` checking each frame
/// strictly as wire v2 under its sender's key (`canonical ‖ sig` → the message). Proof only if:
/// every frame is authentic; the first is `accused`'s share of exactly 64 payload bytes, Pgw,
/// in `epoch`; the rest are commitments of the same session and attempt, one per signer, the
/// accused's among them; their package hashes to the one the share named; and the share
/// **fails** against that package and the accused's verifying share.
pub fn verify_bad_share(
    evidence: &[u8],
    accused: u16,
    epoch: u64,
    pubkey_package: &frost::keys::PublicKeyPackage,
    authenticate: &dyn Fn(&[u8]) -> Option<WireMsg>,
) -> bool {
    let Some(frames) = crate::slash::decode_frames(evidence) else { return false };
    let mut msgs = Vec::with_capacity(frames.len());
    for (canonical, sig) in frames {
        let mut b = canonical;
        b.extend_from_slice(&sig);
        match authenticate(&b) {
            Some(m) => msgs.push(m),
            None => return false,
        }
    }
    let Some((share_msg, rest)) = msgs.split_first() else { return false };
    if share_msg.from != accused || share_msg.leg != Leg::Pgw || share_msg.epoch != epoch {
        return false;
    }
    let SessionMsg::Round(b) = &share_msg.body else { return false };
    if b.len() != 65 || b[0] != SIGN_SHARE {
        return false;
    }
    let (share_bytes, named) = (&b[1..33], &b[33..65]);
    let mut commitments = BTreeMap::new();
    for m in rest {
        let ok_header = m.leg == Leg::Pgw
            && m.epoch == epoch
            && m.payload_hash == share_msg.payload_hash
            && m.attempt == share_msg.attempt;
        let SessionMsg::Round(c) = &m.body else { return false };
        if !ok_header || c.first() != Some(&SIGN_COMMIT) {
            return false;
        }
        let (Ok(id), Ok(parsed)) = (id_of(m.from), frost::round1::SigningCommitments::deserialize(&c[1..])) else {
            return false;
        };
        if commitments.insert(id, parsed).is_some() {
            return false; // one commitment per signer
        }
    }
    let Ok(accused_id) = id_of(accused) else { return false };
    if commitments.len() < 2 || !commitments.contains_key(&accused_id) {
        return false;
    }
    if package_hash(&share_msg.payload_hash, &commitments).as_ref().map(|h| &h[..]) != Some(named) {
        return false;
    }
    let Ok(share) = frost::round2::SignatureShare::deserialize(share_bytes) else { return false };
    let Some(vshare) = pubkey_package.verifying_shares().get(&accused_id) else { return false };
    let package = frost::SigningPackage::new(commitments, &share_msg.payload_hash);
    frost_core::verify_signature_share::<frost::Ed25519Sha512>(accused_id, vshare, &share, &package, pubkey_package.verifying_key())
        .is_err()
}

impl FrostSignDriver {
    /// Begin signing: run round 1 (commit) and return our commitment broadcast.
    /// `signers` are the committee indices participating (must include `self_index`
    /// and be of the signing-threshold size); `message` is the 32-byte digest.
    ///
    /// The commitment is claimed in `protection` (slot: Pgw, `message`, `attempt`,
    /// `FrostCommit`) before it is returned; anything but a fresh claim is
    /// [`DriverError::SitOut`], and nothing is sent.
    #[allow(clippy::too_many_arguments)]
    pub fn begin<R: RngCore + CryptoRng>(
        committee: &CommitteeView,
        self_index: u16,
        signers: &[u16],
        key_package: frost::keys::KeyPackage,
        pubkey_package: frost::keys::PublicKeyPackage,
        message: [u8; 32],
        attempt: u32,
        protection: &dyn Protection,
        rng: &mut R,
    ) -> Result<(FrostSignDriver, Vec<Outbound>), DriverError> {
        if !committee.can_sign() || !signers.contains(&self_index) {
            return Err(DriverError::BadCommittee);
        }
        if signers.len() < committee.threshold || signers.len() > committee.members.len() {
            return Err(DriverError::BadCommittee);
        }
        let self_id = id_of(self_index)?;
        // Validate every signer index maps to a FROST identifier up front.
        for &idx in signers {
            id_of(idx)?;
        }

        // Round 1: single-use nonces + public commitments (S3).
        let (nonces, commitments) = frost::round1::commit(key_package.signing_share(), rng);

        let mut driver = FrostSignDriver {
            self_index,
            self_id,
            epoch: committee.epoch,
            attempt,
            message,
            signer_index_set: signers.to_vec(),
            key_package,
            pubkey_package,
            nonces: Some(nonces),
            commitments: BTreeMap::new(),
            signing_package: None,
            shares: BTreeMap::new(),
            my_share_sent: false,
            signature: None,
            detector: Detector::new(),
            commit_frames: BTreeMap::new(),
            committee_size: committee.members.len() as u16,
            name_package: false,
            package_hash: None,
            share_frames: BTreeMap::new(),
            share_named: BTreeMap::new(),
        };
        // Serialize before moving into the map (serialize borrows; insert moves).
        let bytes = commitments
            .serialize()
            .map_err(|e| DriverError::Frost(format!("serialize commitments: {e}")))?;
        driver.commitments.insert(self_id, commitments);
        let broadcast = driver.wire(SIGN_COMMIT, &bytes);
        // One commitment per attempt, recorded before it is sent (guide R2).
        let SessionMsg::Round(body) = &broadcast.body else { unreachable!("wire() builds a Round") };
        let slot = Slot::new(Leg::Pgw, message, attempt, Kind::FrostCommit);
        match protection.claim(&slot, body) {
            Ok(Claim::Fresh) => {}
            Ok(Claim::Again) | Ok(Claim::Conflict { .. }) => {
                return Err(DriverError::SitOut(format!(
                    "a commitment for attempt {attempt} was sent before (its nonces are gone): sitting this attempt out"
                )))
            }
            Err(e) => return Err(DriverError::SitOut(format!("{e}: not committing for attempt {attempt}"))),
        }
        Ok((driver, vec![Outbound::Broadcast(broadcast)]))
    }

    /// The number of participating signers we wait for.
    fn need(&self) -> u16 {
        self.signer_index_set.len() as u16
    }

    /// Whether the group signature has been aggregated.
    pub fn is_complete(&self) -> bool {
        self.signature.is_some()
    }

    /// The aggregated 64-byte ed25519 signature, once complete.
    pub fn signature(&self) -> Option<[u8; 64]> {
        self.signature
    }

    /// The signers whose round-1 commitments have not arrived yet.
    pub fn missing_commitments(&self) -> Vec<u16> {
        self.signer_index_set
            .iter()
            .copied()
            .filter(|&i| id_of(i).map_or(true, |id| !self.commitments.contains_key(&id)))
            .collect()
    }

    /// Ingest one authenticated inbound frame; return any frames to send next.
    pub fn on_wire(&mut self, msg: &WireMsg) -> Result<Vec<Outbound>, DriverError> {
        self.on_signed(msg, None)
    }

    /// [`Self::on_wire`], with the frame the message came in when it was wire v2: a
    /// commitment's frame is checked for a second version first.
    pub fn on_signed(&mut self, msg: &WireMsg, frame: Option<&SignedFrame>) -> Result<Vec<Outbound>, DriverError> {
        if let Some(f) = frame {
            self.observe(msg, f)?;
        }
        if msg.leg != Leg::Pgw {
            return Err(DriverError::WrongLeg);
        }
        // Not this ceremony (different session / retry generation) — ignore.
        if msg.epoch != self.epoch || msg.payload_hash != self.message || msg.attempt != self.attempt
        {
            return Ok(vec![]);
        }
        // Only signers contribute; a frame from a non-signer is ignored.
        if !self.signer_index_set.contains(&msg.from) {
            return Ok(vec![]);
        }
        let SessionMsg::Round(payload) = &msg.body else {
            return Ok(vec![]);
        };
        let Some((kind, rest)) = payload.split_first() else {
            return Ok(vec![]);
        };
        match *kind {
            SIGN_COMMIT => self.ingest_commit(msg.from, rest),
            SIGN_SHARE => {
                if let Some(f) = frame {
                    self.share_frames.entry(msg.from).or_insert_with(|| f.clone());
                }
                self.ingest_share(msg.from, rest)
            }
            _ => Ok(vec![]),
        }
    }

    /// Name the signing package in this node's share (wire v2: guide 3.1). Before round 2.
    pub fn set_name_package(&mut self, on: bool) {
        self.name_package = on;
    }

    /// The proof against each of `culprits` that can be proven: its signed share named this
    /// node's own package, and every signer's signed commitment (this node's own included,
    /// as the others passed it on) is held.
    pub fn bad_share_proofs(&self, culprits: &[u16]) -> Vec<(u16, Vec<u8>)> {
        let Some(own) = self.package_hash else { return vec![] };
        let commitments: Option<Vec<&SignedFrame>> = self.signer_index_set.iter().map(|i| self.commit_frames.get(i)).collect();
        let Some(commitments) = commitments else { return vec![] };
        culprits
            .iter()
            .filter(|c| self.share_named.get(c) == Some(&Some(own)))
            .filter_map(|c| {
                let share = self.share_frames.get(c)?;
                let mut frames = vec![share];
                frames.extend(commitments.iter().copied());
                Some((*c, crate::slash::encode_frames(&frames)))
            })
            .collect()
    }

    /// Whether `msg` is a commitment of this run, from one of its signers.
    fn is_run_commitment(&self, msg: &WireMsg) -> bool {
        msg.leg == Leg::Pgw
            && msg.epoch == self.epoch
            && msg.payload_hash == self.message
            && msg.attempt == self.attempt
            && self.signer_index_set.contains(&msg.from)
            && matches!(&msg.body, SessionMsg::Round(b) if b.first() == Some(&SIGN_COMMIT))
    }

    /// A signed commitment of this run (received directly, or forwarded and verified against
    /// its signer's own signature): a second version from one signer ends the run.
    pub fn observe(&mut self, msg: &WireMsg, frame: &SignedFrame) -> Result<(), DriverError> {
        if !self.is_run_commitment(msg) {
            return Ok(());
        }
        if let Some(c) = self.detector.observe(msg, frame) {
            return Err(DriverError::Equivocated(c));
        }
        self.commit_frames.entry(msg.from).or_insert_with(|| frame.clone());
        Ok(())
    }

    /// The signed commitments held, one per signer (what an evidence exchange forwards).
    pub fn held_commitments(&self) -> Vec<SignedFrame> {
        self.commit_frames.values().cloned().collect()
    }

    fn ingest_commit(&mut self, from: u16, bytes: &[u8]) -> Result<Vec<Outbound>, DriverError> {
        let from_id = id_of(from)?;
        if self.commitments.contains_key(&from_id) {
            return Ok(vec![]); // own / duplicate
        }
        let c = frost::round1::SigningCommitments::deserialize(bytes)
            .map_err(|_| DriverError::BadPackage(from))?;
        self.commitments.insert(from_id, c);

        // Once every signer's commitments are in, produce and broadcast our share.
        if !self.my_share_sent && self.commitments.len() as u16 == self.need() {
            return self.run_round2();
        }
        Ok(vec![])
    }

    fn run_round2(&mut self) -> Result<Vec<Outbound>, DriverError> {
        // All signers build the identical SigningPackage from the same commitments.
        let signing_package = frost::SigningPackage::new(self.commitments.clone(), &self.message);
        let nonces = self.nonces.as_ref().ok_or(DriverError::BadCommittee)?;
        let share = frost::round2::sign(&signing_package, nonces, &self.key_package)
            .map_err(|e| DriverError::Frost(format!("round2 sign: {e}")))?;

        self.package_hash = package_hash(&self.message, &self.commitments);
        self.signing_package = Some(signing_package);
        self.my_share_sent = true;

        // Serialize before moving `share` into the map. (In frost-ed25519 2.x
        // SignatureShare::serialize is infallible and returns Vec<u8> directly.) Over wire v2
        // the share names the package it was made for (guide 3.1).
        let mut bytes = share.serialize();
        if self.name_package {
            let h = self.package_hash.ok_or_else(|| DriverError::Frost("serialize commitments for the package hash".into()))?;
            bytes.extend_from_slice(&h);
        }
        self.shares.insert(self.self_id, share);
        let mut outs = vec![Outbound::Broadcast(self.wire(SIGN_SHARE, &bytes))];
        // Shares that arrived before we finished round 1 can now be aggregated.
        outs.extend(self.try_aggregate()?);
        Ok(outs)
    }

    fn ingest_share(&mut self, from: u16, bytes: &[u8]) -> Result<Vec<Outbound>, DriverError> {
        let from_id = id_of(from)?;
        if self.shares.contains_key(&from_id) {
            return Ok(vec![]); // duplicate
        }
        // `share(32)`, or `share(32) ‖ package_hash(32)` over wire v2: both are accepted.
        let (share_bytes, named) = match bytes.len() {
            32 => (bytes, None),
            64 => (&bytes[..32], Some(<[u8; 32]>::try_from(&bytes[32..]).expect("32 bytes"))),
            _ => return Err(DriverError::BadPackage(from)),
        };
        let share = frost::round2::SignatureShare::deserialize(share_bytes)
            .map_err(|_| DriverError::BadPackage(from))?;
        self.shares.insert(from_id, share);
        self.share_named.insert(from, named);
        // Only aggregates once our own SigningPackage is built (all commitments in).
        self.try_aggregate()
    }

    fn try_aggregate(&mut self) -> Result<Vec<Outbound>, DriverError> {
        if self.signature.is_some() {
            return Ok(vec![]); // already done
        }
        let Some(signing_package) = self.signing_package.as_ref() else {
            return Ok(vec![]); // not through round 1 yet
        };
        if self.shares.len() as u16 != self.need() {
            return Ok(vec![]); // still collecting shares
        }
        let sig = match frost::aggregate(signing_package, &self.shares, &self.pubkey_package) {
            Ok(sig) => sig,
            Err(e) => {
                // Name every signer whose share fails, not only the first (guide R1).
                let culprits =
                    crate::slash::detect_frost_faulty(self.committee_size, signing_package, &self.pubkey_package, &self.shares);
                if culprits.is_empty() {
                    return Err(DriverError::Frost(format!("aggregate: {e}")));
                }
                return Err(DriverError::BadShares { culprits, proofs: vec![] });
            }
        };
        let v = sig
            .serialize()
            .map_err(|e| DriverError::Frost(format!("serialize signature: {e}")))?;
        let mut out = [0u8; 64];
        out.copy_from_slice(&v);
        self.signature = Some(out);
        Ok(vec![]) // completion has no outbound frames
    }

    /// Build a signing `WireMsg` (leg `Pgw`, session = the digest, our index).
    fn wire(&self, kind: u8, bytes: &[u8]) -> WireMsg {
        let mut payload = Vec::with_capacity(1 + bytes.len());
        payload.push(kind);
        payload.extend_from_slice(bytes);
        WireMsg {
            leg: Leg::Pgw,
            epoch: self.epoch,
            payload_hash: self.message,
            attempt: self.attempt,
            from: self.self_index,
            body: SessionMsg::Round(payload),
        }
    }
}

/// Blocking wrapper: run the FROST signing to completion over `transport`, returning
/// the aggregated 64-byte ed25519 signature. Pumps [`FrostSignDriver`] steps and the
/// transport until complete or `timeout` elapses. The transport is expected to
/// authenticate inbound frames (S4) — a forged `from` never reaches here.
#[allow(clippy::too_many_arguments)]
pub fn run_sign_over_transport<T, R>(
    committee: &CommitteeView,
    self_index: u16,
    signers: &[u16],
    key_package: frost::keys::KeyPackage,
    pubkey_package: frost::keys::PublicKeyPackage,
    message: [u8; 32],
    attempt: u32,
    protection: &dyn Protection,
    transport: &mut T,
    rng: &mut R,
    timeout: Duration,
) -> Result<[u8; 64], DriverError>
where
    T: SessionTransport,
    R: RngCore + CryptoRng,
{
    crate::dkg_driver::with_frame_budget(transport, |t| {
        run_frost_sign_unbudgeted(committee, self_index, signers, key_package, pubkey_package, message, attempt, protection, t, rng, timeout)
    })
}

fn run_frost_sign_unbudgeted<T, R>(
    committee: &CommitteeView,
    self_index: u16,
    signers: &[u16],
    key_package: frost::keys::KeyPackage,
    pubkey_package: frost::keys::PublicKeyPackage,
    message: [u8; 32],
    attempt: u32,
    protection: &dyn Protection,
    transport: &mut T,
    rng: &mut R,
    timeout: Duration,
) -> Result<[u8; 64], DriverError>
where
    T: SessionTransport,
    R: RngCore + CryptoRng,
{
    let (mut driver, first) = FrostSignDriver::begin(
        committee,
        self_index,
        signers,
        key_package,
        pubkey_package,
        message,
        attempt,
        protection,
        rng,
    )?;
    driver.set_name_package(transport.sends_v2());
    let result = match drive_sign(&mut driver, transport, signers, self_index, timeout, first) {
        // A split commitment makes honest packages and shares look bad: look for the split
        // before blaming anyone (guide R2).
        Err(e @ (DriverError::BadPackage(_) | DriverError::Frost(_))) => {
            Err(evidence_exchange(&mut driver, transport, signers, self_index, EVIDENCE_EXCHANGE).unwrap_or(e))
        }
        // No split: the shares are bad; prove what can be proven (guide R1).
        Err(DriverError::BadShares { culprits, .. }) => {
            Err(evidence_exchange(&mut driver, transport, signers, self_index, EVIDENCE_EXCHANGE).unwrap_or_else(|| {
                let proofs = driver.bad_share_proofs(&culprits);
                DriverError::BadShares { culprits, proofs }
            }))
        }
        r => r,
    };
    // The other signers may still be listening for the version they lack: show them both.
    if let Err(DriverError::Equivocated(c)) = &result {
        forward_to_signers(transport, &[c.first.clone(), c.second.clone()], signers, self_index);
    }
    result
}

/// Send each signed frame, as a `Forward`, to the run's other signers (best effort: the
/// evidence exchange is a window, not a round).
fn forward_to_signers<T: SessionTransport>(transport: &mut T, frames: &[SignedFrame], signers: &[u16], self_index: u16) {
    if !transport.sends_v2() {
        return;
    }
    for f in frames {
        let Some(inner) = f.msg() else { continue };
        let m = WireMsg { from: self_index, body: SessionMsg::Forward(f.wire_bytes()), ..inner };
        for &peer in signers.iter().filter(|&&p| p != self_index) {
            crate::wire::note_send_failure("pgw sign: commitment forward", transport.send_to(peer, &m));
        }
    }
}

fn drive_sign<T: SessionTransport>(
    driver: &mut FrostSignDriver,
    transport: &mut T,
    signers: &[u16],
    self_index: u16,
    timeout: Duration,
    first: Vec<Outbound>,
) -> Result<[u8; 64], DriverError> {
    let deadline = Instant::now() + timeout;
    // Every signer sends its commitments as soon as it enters the round, so one whose
    // commitments have not come by now is not in this round (signing another duty, or
    // down). Stop and name it, as the Pevm connection barrier does, instead of holding
    // this node's loop for the whole timeout while the others move on without it.
    let commit_deadline = Instant::now() + timeout.min(Duration::from_secs(60));
    send_all(transport, first, signers, self_index, deadline)?;

    while !driver.is_complete() {
        if Instant::now() >= commit_deadline {
            let missing = driver.missing_commitments();
            if !missing.is_empty() {
                return Err(DriverError::Protocol(format!("no commitments from signers {missing:?}")));
            }
        }
        if Instant::now() >= deadline {
            return Err(DriverError::Timeout);
        }
        match transport.poll_signed() {
            Ok(Some((msg, frame))) => {
                if let SessionMsg::Forward(inner) = &msg.body {
                    // Another signer's evidence exchange: a commitment it holds.
                    if let Some((m, f)) = transport.verify_forwarded(inner) {
                        driver.observe(&m, &f)?;
                    }
                    continue;
                }
                let outs = driver.on_signed(&msg, frame.as_ref())?;
                send_all(transport, outs, signers, self_index, deadline)?;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
    driver.signature().ok_or(DriverError::BadCommittee)
}

/// Forward every commitment this node holds to the other signers, then listen `window` for
/// a second version of any (sent directly or forwarded). Returns the proof, if one came. Only
/// over wire v2: a v1 frame is no evidence.
fn evidence_exchange<T: SessionTransport>(
    driver: &mut FrostSignDriver,
    transport: &mut T,
    signers: &[u16],
    self_index: u16,
    window: Duration,
) -> Option<DriverError> {
    if !transport.sends_v2() {
        return None;
    }
    forward_to_signers(transport, &driver.held_commitments(), signers, self_index);
    let end = Instant::now() + window;
    while Instant::now() < end {
        match transport.poll_signed() {
            Ok(Some((msg, frame))) => {
                let r = match &msg.body {
                    SessionMsg::Forward(inner) => match transport.verify_forwarded(inner) {
                        Some((m, f)) => driver.observe(&m, &f),
                        None => Ok(()),
                    },
                    _ => frame.as_ref().map_or(Ok(()), |f| driver.observe(&msg, f)),
                };
                if let Err(e @ DriverError::Equivocated(_)) = r {
                    return Some(e);
                }
            }
            _ => std::thread::sleep(Duration::from_millis(20)),
        }
    }
    None
}

/// Send a step's frames. The commitments and signature shares go out once each, so
/// every one must arrive: see [`crate::dkg_driver::send_round`].
///
/// A "broadcast" goes to this round's other signers, not to the whole committee mesh: only
/// they take part, and a member outside the round being offline must not stop it.
fn send_all<T: SessionTransport>(
    transport: &mut T,
    outs: Vec<Outbound>,
    signers: &[u16],
    self_index: u16,
    deadline: Instant,
) -> Result<(), DriverError> {
    use crate::dkg_driver::send_round;
    use crate::wire::Dest;
    for o in outs {
        match o {
            Outbound::Broadcast(m) => {
                for &peer in signers.iter().filter(|&&p| p != self_index) {
                    send_round(transport, "pgw sign", Dest::One(peer), &m, deadline)?;
                }
            }
            Outbound::To(idx, m) => send_round(transport, "pgw sign", Dest::One(idx), &m, deadline)?,
        }
    }
    Ok(())
}

/// Live-mesh assembly for `Pgw` signing: build the authenticated OMQ mesh (via the
/// shared [`crate::dkg_driver::live::assemble_mesh`]) and run the signing over it.
/// Mirrors [`crate::dkg_driver::live::run_live`].
///
/// The caller supplies the deserialized `key_package` (this node's DKG'd share) and
/// the group `pubkey_package` (public, produced at DKG time). Persisting the
/// `pubkey_package` alongside the share is a share-custody follow-on.
#[cfg(feature = "omq-mesh")]
pub mod live {
    use super::*;
    use crate::dkg_driver::live::{assemble_mesh, MeshIdentity, PeerTransportAddr};

    #[allow(clippy::too_many_arguments)]
    pub fn run_live_sign<R>(
        committee: &CommitteeView,
        self_index: u16,
        signers: &[u16],
        key_package: frost::keys::KeyPackage,
        pubkey_package: frost::keys::PublicKeyPackage,
        message: [u8; 32],
        attempt: u32,
        protection: &dyn Protection,
        wire: crate::wire_auth::WireCtx,
        identity: &MeshIdentity,
        peers: &[PeerTransportAddr],
        use_curve: bool,
        rng: &mut R,
        timeout: Duration,
    ) -> Result<[u8; 64], DriverError>
    where
        R: RngCore + CryptoRng,
    {
        let mut transport = assemble_mesh(committee, self_index, identity, peers, use_curve, wire)?;
        super::run_sign_over_transport(
            committee,
            self_index,
            signers,
            key_package,
            pubkey_package,
            message,
            attempt,
            protection,
            &mut transport,
            rng,
            timeout,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dkg_driver::FrostDkgDriver;
    use crate::ffi::{ed25519_verify_consensus, ensure_init};
    use crate::share_store::{MemoryShareStore, ShareStore};
    use std::collections::VecDeque;

    fn committee(n: u16, t: u16) -> CommitteeView {
        CommitteeView {
            epoch: 2,
            height: 240,
            members: (0..n).map(|i| [i as u8; 32]).collect(),
            signer_keys: Vec::new(),
            member_ips: Vec::new(),
            member_x25519: Vec::new(),
            daemon_self_index: None,
            threshold: t as usize,
            round_height: 0,
        }
    }

    /// An in-process bus: one inbox per committee index. Broadcast → every other
    /// index; To(idx) → that index. Mirrors the real transport routing.
    struct Bus {
        inboxes: Vec<VecDeque<WireMsg>>,
    }
    impl Bus {
        fn new(n: u16) -> Bus {
            Bus { inboxes: (0..n).map(|_| VecDeque::new()).collect() }
        }
        fn route(&mut self, from: u16, outs: Vec<Outbound>) {
            for o in outs {
                match o {
                    Outbound::Broadcast(m) => {
                        for (i, inbox) in self.inboxes.iter_mut().enumerate() {
                            if i as u16 != from {
                                inbox.push_back(m.clone());
                            }
                        }
                    }
                    Outbound::To(idx, m) => self.inboxes[idx as usize].push_back(m),
                }
            }
        }
    }

    /// Run a real DKG through the DKG driver over the bus, returning each node's
    /// stored `KeyPackage` and the reconstructed group `PublicKeyPackage`.
    fn dkg_key_material(
        c: &CommitteeView,
        n: u16,
    ) -> (BTreeMap<Id, frost::keys::KeyPackage>, frost::keys::PublicKeyPackage, [u8; 32]) {
        let mut rng = rand::rngs::OsRng;
        let mut drivers = Vec::new();
        let mut bus = Bus::new(n);
        for i in 0..n {
            let (d, first) = FrostDkgDriver::begin(c, i, 0, &mut rng).unwrap();
            bus.route(i, first);
            drivers.push(d);
        }
        let mut guard = 0;
        while !drivers.iter().all(|d| d.is_complete()) {
            for i in 0..n as usize {
                while let Some(msg) = bus.inboxes[i].pop_front() {
                    let outs = drivers[i].on_wire(&msg, &mut rng).unwrap();
                    bus.route(i as u16, outs);
                }
            }
            guard += 1;
            assert!(guard < 100, "DKG did not converge");
        }
        let vk0 = drivers[0].group_pubkey().unwrap();

        let mut key_packages = BTreeMap::new();
        for (i, d) in drivers.iter().enumerate() {
            let mut store = MemoryShareStore::new();
            d.store_share(&mut store);
            let (_v, blob) = store.get_latest("pgw.share").unwrap();
            let kp = frost::keys::KeyPackage::deserialize(&blob).expect("deserialize kp");
            key_packages.insert(((i as u16) + 1).try_into().unwrap(), kp);
        }
        let verifying_shares: BTreeMap<Id, _> = key_packages
            .iter()
            .map(|(id, kp)| (*id, kp.verifying_share().clone()))
            .collect();
        let group_vk = key_packages.values().next().unwrap().verifying_key().clone();
        let pubkey_package = frost::keys::PublicKeyPackage::new(verifying_shares, group_vk);
        (key_packages, pubkey_package, vk0)
    }

    /// DKG over the bus, then **sign over the bus through the driver**, and verify
    /// the aggregate under libsodium (the exact consensus check).
    fn run_sign(n: u16, t: u16) {
        ensure_init().unwrap();
        let c = committee(n, t);
        let (key_packages, pubkey_package, vk0) = dkg_key_material(&c, n);

        // Signer set: the first `t` committee members (the signing threshold).
        let signers: Vec<u16> = (0..t).collect();
        let message = [0x5au8; 32]; // stand-in gateway-release digest

        let mut bus = Bus::new(n);
        let mut drivers: BTreeMap<u16, FrostSignDriver> = BTreeMap::new();
        let mut rng = rand::rngs::OsRng;
        for &idx in &signers {
            let id: Id = (idx + 1).try_into().unwrap();
            let (d, first) = FrostSignDriver::begin(
                &c,
                idx,
                &signers,
                key_packages[&id].clone(),
                pubkey_package.clone(),
                message,
                0,
                &crate::protection::MemoryRecord::new(),
                &mut rng,
            )
            .unwrap();
            bus.route(idx, first);
            drivers.insert(idx, d);
        }

        let mut guard = 0;
        while !drivers.values().all(|d| d.is_complete()) {
            for &idx in &signers {
                while let Some(msg) = bus.inboxes[idx as usize].pop_front() {
                    let outs = drivers.get_mut(&idx).unwrap().on_wire(&msg).unwrap();
                    bus.route(idx, outs);
                }
            }
            guard += 1;
            assert!(guard < 100, "signing did not converge");
        }

        // All signers aggregated the identical signature, and libsodium accepts it.
        let sig0 = drivers[&signers[0]].signature().unwrap();
        assert!(drivers.values().all(|d| d.signature() == Some(sig0)));
        assert!(
            ed25519_verify_consensus(&sig0, &message, &vk0),
            "{t}-of-{n}: libsodium rejected the mesh-signed release signature"
        );
        eprintln!(
            "OK: {t}-of-{n} FROST signing over the bus -> libsodium-verified release signature under ed25519 owner_key {}",
            vk0.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
    }

    #[test]
    fn four_of_six_signing_over_the_bus_is_consensus_verifiable() {
        run_sign(6, 4); // the devnet committee shape
    }

    #[test]
    fn small_committees_signing_over_the_bus() {
        run_sign(3, 2);
        run_sign(5, 3);
    }

    /// A threaded in-memory mesh where a recipient can refuse frames: `refuse[to]` is how
    /// many more frames it turns away (`u32::MAX` = it is unreachable), the way a peer
    /// whose queue is full does.
    #[derive(Clone)]
    struct LossyMesh {
        inboxes: std::sync::Arc<Vec<std::sync::Mutex<VecDeque<WireMsg>>>>,
        refuse: std::sync::Arc<std::sync::Mutex<BTreeMap<u16, u32>>>,
    }
    struct LossyEndpoint {
        mesh: LossyMesh,
        me: u16,
    }
    impl LossyMesh {
        fn new(n: u16, refuse: BTreeMap<u16, u32>) -> LossyMesh {
            LossyMesh {
                inboxes: std::sync::Arc::new((0..n).map(|_| std::sync::Mutex::new(VecDeque::new())).collect()),
                refuse: std::sync::Arc::new(std::sync::Mutex::new(refuse)),
            }
        }
        fn put(&self, to: u16, msg: &WireMsg) -> Result<(), (u16, String)> {
            let mut r = self.refuse.lock().unwrap();
            if let Some(n) = r.get_mut(&to) {
                if *n > 0 {
                    if *n != u32::MAX {
                        *n -= 1;
                    }
                    return Err((to, "queue full".into()));
                }
            }
            self.inboxes[to as usize].lock().unwrap().push_back(msg.clone());
            Ok(())
        }
    }
    impl SessionTransport for LossyEndpoint {
        fn broadcast(&mut self, msg: &WireMsg) -> Result<(), crate::wire::MeshError> {
            let failed: Vec<_> = (0..self.mesh.inboxes.len() as u16)
                .filter(|&i| i != self.me)
                .filter_map(|i| self.mesh.put(i, msg).err())
                .collect();
            if failed.is_empty() { Ok(()) } else { Err(crate::wire::MeshError::Undelivered(failed)) }
        }
        fn send_to(&mut self, peer: u16, msg: &WireMsg) -> Result<(), crate::wire::MeshError> {
            self.mesh.put(peer, msg).map_err(|f| crate::wire::MeshError::Undelivered(vec![f]))
        }
        fn poll(&mut self) -> Result<Option<WireMsg>, crate::wire::MeshError> {
            Ok(self.mesh.inboxes[self.me as usize].lock().unwrap().pop_front())
        }
    }

    fn sign_threaded(
        n: u16,
        t: u16,
        signers: &[u16],
        refuse: BTreeMap<u16, u32>,
        timeout: Duration,
    ) -> (Vec<Result<[u8; 64], DriverError>>, [u8; 32], [u8; 32]) {
        ensure_init().unwrap();
        let c = committee(n, t);
        let (key_packages, pubkey_package, vk0) = dkg_key_material(&c, n);
        let message = [0x5au8; 32];
        let mesh = LossyMesh::new(n, refuse);
        let handles: Vec<_> = signers
            .iter()
            .map(|&idx| {
                let (c, signers, pk) = (c.clone(), signers.to_vec(), pubkey_package.clone());
                let kp = key_packages[&((idx + 1).try_into().unwrap())].clone();
                let mut ep = LossyEndpoint { mesh: mesh.clone(), me: idx };
                std::thread::spawn(move || {
                    let mut rng = rand::rngs::OsRng;
                    run_sign_over_transport(&c, idx, &signers, kp, pk, message, 0, &crate::protection::MemoryRecord::new(), &mut ep, &mut rng, timeout)
                })
            })
            .collect();
        (handles.into_iter().map(|h| h.join().unwrap()).collect(), message, vk0)
    }

    /// Frames a signer's queue turned away are delivered on retry, and a member outside
    /// the round being unreachable does not matter. Before, the refused commitment was
    /// dropped (`let _ =`) and both signers waited out the whole timeout.
    #[test]
    fn a_round_survives_refused_frames_and_an_offline_non_signer() {
        let refuse = BTreeMap::from([(1u16, 3u32), (2u16, u32::MAX)]); // 1 flaps; 2 is down
        let (results, message, vk0) = sign_threaded(3, 2, &[0, 1], refuse, Duration::from_secs(20));
        let sigs: Vec<[u8; 64]> = results.into_iter().map(|r| r.expect("signer completed")).collect();
        assert_eq!(sigs[0], sigs[1]);
        assert!(ed25519_verify_consensus(&sigs[0], &message, &vk0));
    }

    /// A signer that cannot be reached at all ends the round with its name, within the
    /// run's own deadline, instead of an anonymous timeout. (Signer 1 itself hears nothing
    /// and times out; what matters is that signer 0 says who it could not reach.)
    #[test]
    fn an_unreachable_signer_stops_the_round_by_name() {
        let refuse = BTreeMap::from([(1u16, u32::MAX)]);
        let started = std::time::Instant::now();
        let (results, _, _) = sign_threaded(3, 2, &[0, 1], refuse, Duration::from_secs(2));
        match &results[0] {
            Err(DriverError::Undelivered(why)) => assert!(why.contains("peer 1"), "{why}"),
            other => panic!("expected Undelivered naming peer 1, got {other:?}"),
        }
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    /// A signer that is reachable but never enters the round (it is signing another duty)
    /// is named once the commitment window ends, instead of an anonymous timeout.
    #[test]
    fn a_signer_busy_elsewhere_stops_the_round_by_name() {
        ensure_init().unwrap();
        let c = committee(3, 2);
        let (key_packages, pubkey_package, _) = dkg_key_material(&c, 3);
        let mut ep = LossyEndpoint { mesh: LossyMesh::new(3, BTreeMap::new()), me: 0 };
        let mut rng = rand::rngs::OsRng;
        let kp = key_packages[&1u16.try_into().unwrap()].clone();
        let started = std::time::Instant::now();
        let r = run_sign_over_transport(&c, 0, &[0, 1], kp, pubkey_package, [0x5a; 32], 0, &crate::protection::MemoryRecord::new(), &mut ep, &mut rng, Duration::from_secs(2));
        match r {
            Err(DriverError::Protocol(why)) => assert!(why.contains("[1]"), "{why}"),
            other => panic!("expected Protocol naming signer 1, got {other:?}"),
        }
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    // ---- Slashing (guide R2) ----

    use crate::coordinator::test_support::{mock_frame, mock_verify_frame};
    use crate::detect::CHECK_EQUIVOCATED_COMMITMENT;
    use crate::protection::MemoryRecord;

    /// A threaded wire-v2 mesh (mock signatures). `cheater` sends `alt` as its commitment
    /// body to odd-indexed peers instead of the real one, signed like any frame.
    #[derive(Clone)]
    struct V2Mesh {
        inboxes: std::sync::Arc<Vec<std::sync::Mutex<VecDeque<(WireMsg, SignedFrame)>>>>,
        cheater: u16,
        /// The commitment body the cheater sends odd peers (empty: none).
        alt: Vec<u8>,
        /// The cheater sends this share (32 bytes) instead of its own, to everyone.
        bad_share: Option<[u8; 32]>,
        /// Every frame sent: `(to, message, frame)`.
        log: std::sync::Arc<std::sync::Mutex<Vec<(u16, WireMsg, SignedFrame)>>>,
    }
    struct V2Endpoint {
        mesh: V2Mesh,
        me: u16,
    }
    impl SessionTransport for V2Endpoint {
        fn broadcast(&mut self, msg: &WireMsg) -> Result<(), crate::wire::MeshError> {
            let (n, me) = (self.mesh.inboxes.len() as u16, self.me);
            for p in (0..n).filter(|&p| p != me) {
                self.send_to(p, msg)?;
            }
            Ok(())
        }
        fn send_to(&mut self, peer: u16, msg: &WireMsg) -> Result<(), crate::wire::MeshError> {
            let mut m = msg.clone();
            let is_commit = matches!(&m.body, SessionMsg::Round(b) if b.first() == Some(&SIGN_COMMIT));
            if self.me == self.mesh.cheater && peer % 2 == 1 && is_commit && !self.mesh.alt.is_empty() {
                m.body = SessionMsg::Round(self.mesh.alt.clone());
            }
            if let (Some(bad), SessionMsg::Round(b)) = (self.mesh.bad_share, &mut m.body) {
                if self.me == self.mesh.cheater && b.first() == Some(&SIGN_SHARE) {
                    b[1..33].copy_from_slice(&bad);
                }
            }
            let f = mock_frame(self.me, &m);
            self.mesh.log.lock().unwrap().push((peer, m.clone(), f.clone()));
            self.mesh.inboxes[peer as usize].lock().unwrap().push_back((m, f));
            Ok(())
        }
        fn poll(&mut self) -> Result<Option<WireMsg>, crate::wire::MeshError> {
            Ok(self.poll_signed()?.map(|(m, _)| m))
        }
        fn poll_signed(&mut self) -> Result<Option<(WireMsg, Option<SignedFrame>)>, crate::wire::MeshError> {
            Ok(self.mesh.inboxes[self.me as usize].lock().unwrap().pop_front().map(|(m, f)| (m, Some(f))))
        }
        fn verify_forwarded(&self, inner: &[u8]) -> Option<(WireMsg, SignedFrame)> {
            mock_verify_frame(inner)
        }
        fn sends_v2(&self) -> bool {
            true
        }
    }

    /// Four of six sign; signer 2 shows odd peers a different commitment (`alt(its key package)`
    /// is the body it sends them). Returns each signer's result.
    fn sign_with_split(
        alt: impl Fn(&frost::keys::KeyPackage) -> Vec<u8>,
    ) -> BTreeMap<u16, Result<[u8; 64], DriverError>> {
        sign_with_cheater(alt, None).0
    }

    /// Four of six sign over a v2 mesh where signer 2 cheats: `alt` (its commitment to odd
    /// peers) and/or `bad_share`. Returns each signer's result, the mesh, and the group's
    /// public key package.
    fn sign_with_cheater(
        alt: impl Fn(&frost::keys::KeyPackage) -> Vec<u8>,
        bad_share: Option<[u8; 32]>,
    ) -> (BTreeMap<u16, Result<[u8; 64], DriverError>>, V2Mesh, frost::keys::PublicKeyPackage) {
        ensure_init().unwrap();
        let c = committee(6, 4);
        let (key_packages, pubkey_package, _) = dkg_key_material(&c, 6);
        let signers = vec![0u16, 1, 2, 3];
        let cheater = 2u16;
        let mesh = V2Mesh {
            inboxes: std::sync::Arc::new((0..6).map(|_| std::sync::Mutex::new(VecDeque::new())).collect()),
            cheater,
            alt: alt(&key_packages[&((cheater + 1).try_into().unwrap())]),
            bad_share,
            log: Default::default(),
        };
        let handles: Vec<_> = signers
            .iter()
            .map(|&idx| {
                let (c, signers, pk) = (c.clone(), signers.clone(), pubkey_package.clone());
                let kp = key_packages[&((idx + 1).try_into().unwrap())].clone();
                let mut ep = V2Endpoint { mesh: mesh.clone(), me: idx };
                std::thread::spawn(move || {
                    let mut rng = rand::rngs::OsRng;
                    let r = run_sign_over_transport(
                        &c, idx, &signers, kp, pk, [0x5a; 32], 0, &MemoryRecord::new(), &mut ep, &mut rng,
                        Duration::from_secs(30),
                    );
                    (idx, r)
                })
            })
            .collect();
        (handles.into_iter().map(|h| h.join().unwrap()).collect(), mesh, pubkey_package)
    }

    /// A share that deserializes but is not the signer's: the scalar 7.
    fn wrong_share() -> [u8; 32] {
        let mut b = [0u8; 32];
        b[0] = 7;
        b
    }

    fn bad_share_run() -> (BTreeMap<u16, Result<[u8; 64], DriverError>>, V2Mesh, frost::keys::PublicKeyPackage) {
        sign_with_cheater(|_| vec![], Some(wrong_share()))
    }

    fn authenticate(b: &[u8]) -> Option<WireMsg> {
        mock_verify_frame(b).map(|(m, _)| m)
    }

    #[test]
    fn a_bad_share_names_its_signer() {
        let (results, _, _) = bad_share_run();
        for idx in [0u16, 1, 3] {
            match &results[&idx] {
                Err(DriverError::BadShares { culprits, proofs }) => {
                    assert_eq!(culprits, &vec![2], "signer {idx} names signer 2 alone");
                    assert_eq!(proofs.iter().map(|(a, _)| *a).collect::<Vec<_>>(), vec![2], "signer {idx} can prove it");
                }
                other => panic!("signer {idx}: expected signer 2's bad share, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_bad_share_is_proven_with_the_signed_messages() {
        let (results, _, pk) = bad_share_run();
        let Err(DriverError::BadShares { proofs, .. }) = &results[&0] else { panic!("{:?}", results[&0]) };
        let evidence = &proofs[0].1;
        assert!(verify_bad_share(evidence, 2, 2, &pk, &authenticate), "the proof holds");
        // Every signer's proof holds, built from its own view.
        for idx in [1u16, 3] {
            let Err(DriverError::BadShares { proofs, .. }) = &results[&idx] else { panic!() };
            assert!(verify_bad_share(&proofs[0].1, 2, 2, &pk, &authenticate));
        }
        // Not against another member, another epoch, or with a frame that does not verify.
        assert!(!verify_bad_share(evidence, 1, 2, &pk, &authenticate));
        assert!(!verify_bad_share(evidence, 2, 3, &pk, &authenticate));
        assert!(!verify_bad_share(evidence, 2, 2, &pk, &|_| None));
        // Not with a commitment left out, or one repeated.
        let frames = crate::slash::decode_frames(evidence).unwrap();
        let rebuilt = |fs: &[(Vec<u8>, [u8; 64])]| {
            let sf: Vec<SignedFrame> =
                fs.iter().map(|(c, s)| SignedFrame { canonical: c.clone(), sig: *s, key_id: [7; 8] }).collect();
            crate::slash::encode_frames(&sf.iter().collect::<Vec<_>>())
        };
        assert!(!verify_bad_share(&rebuilt(&frames[..frames.len() - 1]), 2, 2, &pk, &authenticate));
        let mut twice = frames.clone();
        twice.push(frames[1].clone());
        assert!(!verify_bad_share(&rebuilt(&twice), 2, 2, &pk, &authenticate));
        assert!(!verify_bad_share(b"junk", 2, 2, &pk, &authenticate));
    }

    #[test]
    fn a_valid_share_is_not_proof() {
        let (results, mesh, pk) = bad_share_run();
        let Err(DriverError::BadShares { proofs, .. }) = &results[&0] else { panic!() };
        let frames = crate::slash::decode_frames(&proofs[0].1).unwrap();
        // Signer 1's own signed share to signer 0, with the same commitments.
        let log = mesh.log.lock().unwrap();
        let (_, _, share1) = log
            .iter()
            .find(|(to, m, _)| *to == 0 && m.from == 1 && matches!(&m.body, SessionMsg::Round(b) if b.first() == Some(&SIGN_SHARE)))
            .expect("signer 1 sent its share");
        let mut sf = vec![share1.clone()];
        sf.extend(frames[1..].iter().map(|(c, s)| SignedFrame { canonical: c.clone(), sig: *s, key_id: [7; 8] }));
        let evidence = crate::slash::encode_frames(&sf.iter().collect::<Vec<_>>());
        assert!(!verify_bad_share(&evidence, 1, 2, &pk, &authenticate), "an honest share proves nothing");
    }

    /// Each honest signer ends with the proof against signer 2, and blames nobody else.
    fn assert_proven_against_2(results: &BTreeMap<u16, Result<[u8; 64], DriverError>>) {
        for idx in [0u16, 1, 3] {
            match &results[&idx] {
                Err(DriverError::Equivocated(c)) => {
                    assert_eq!(c.accused, 2, "signer {idx} accused {}", c.accused);
                    assert_eq!(c.check, CHECK_EQUIVOCATED_COMMITMENT);
                    assert_eq!(c.leg, Leg::Pgw);
                    assert_ne!(c.first.canonical, c.second.canonical);
                    assert_eq!(c.first.msg().unwrap().from, 2, "the frames are signer 2's own");
                    assert_eq!(c.second.msg().unwrap().from, 2);
                }
                other => panic!("signer {idx}: expected the proof against signer 2, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_second_commitment_for_one_attempt_is_refused() {
        ensure_init().unwrap();
        let c = committee(3, 2);
        let (key_packages, pubkey_package, _) = dkg_key_material(&c, 3);
        let kp = key_packages[&1u16.try_into().unwrap()].clone();
        let record = MemoryRecord::new();
        let mut rng = rand::rngs::OsRng;
        let begin = |attempt: u32, rng: &mut rand::rngs::OsRng| {
            FrostSignDriver::begin(&c, 0, &[0, 1], kp.clone(), pubkey_package.clone(), [0x5a; 32], attempt, &record, rng)
        };
        let (_, first) = begin(0, &mut rng).expect("the first commitment is sent");
        assert_eq!(first.len(), 1);
        // A restart: new nonces, so a different commitment for the same attempt. Refused.
        match begin(0, &mut rng) {
            Err(DriverError::SitOut(why)) => assert!(why.contains("attempt 0"), "{why}"),
            other => panic!("expected SitOut, got {:?}", other.map(|_| ())),
        }
        // Another attempt is another slot.
        assert!(begin(1, &mut rng).is_ok());
        // A record that cannot be written refuses too.
        let refuse = crate::protection::RefuseAll("stopped".into());
        assert!(matches!(
            FrostSignDriver::begin(&c, 0, &[0, 1], kp.clone(), pubkey_package.clone(), [0x5a; 32], 2, &refuse, &mut rng),
            Err(DriverError::SitOut(_))
        ));
    }

    /// A valid second commitment makes the honest signers' shares fail at the peers holding
    /// the other version. Every honest signer must find the split, not blame a share.
    #[test]
    fn split_commitments_are_proven_not_blamed_on_honest_signers() {
        let results = sign_with_split(|kp| {
            let (_, other) = frost::round1::commit(kp.signing_share(), &mut rand::rngs::OsRng);
            let mut body = vec![SIGN_COMMIT];
            body.extend_from_slice(&other.serialize().unwrap());
            body
        });
        assert_proven_against_2(&results);
    }

    /// A second commitment that does not even parse is still the cheater's signed message:
    /// the peers that got it exchange evidence before reporting a bad package.
    #[test]
    fn an_unparseable_second_commitment_is_still_proven() {
        let results = sign_with_split(|_| vec![SIGN_COMMIT, 0xff, 0xee, 0xdd]);
        assert_proven_against_2(&results);
    }
}
