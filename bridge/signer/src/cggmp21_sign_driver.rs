//! Live-mesh `Pevm` (secp256k1 / CGGMP21) **signing** driver (**C.3**): runs the
//! real cggmp21 threshold-ECDSA signing MPC across the chosen signer set over the
//! authenticated session mesh, producing the standard `(r, s)` signature the wBDX
//! contract verifies with `ecrecover`.
//!
//! The signing counterpart of [`crate::cggmp21_driver`] (keygen over the mesh).
//! [`crate::cggmp21_sign`] proves the signing math + `ecrecover` recovery in one
//! process; this module drives it **over a [`SessionTransport`]** with the same
//! `round_based` sync state-machine pump and connection barrier as the keygen
//! driver. Each cggmp21 message rides inside a `SessionMsg::Round` frame on the
//! `Pevm` leg, inheriting per-message ed25519 auth (S4) and per-leg isolation (S14).
//!
//! **Index translation.** cggmp21 signing numbers the parties `0..t` *within the
//! signer set*, not by committee index: `signing(eid, i, parties, share)` takes
//! `i` = this signer's position in `parties`, and `parties[pos]` = that signer's
//! keygen index. The mesh, however, routes by committee index. So at the mesh
//! boundary this driver maps signing-position → committee index on send
//! (`OneParty(pos)` → `send_to(signers[pos])`) and committee index → signing
//! position on receive. `signers` is sorted so every node agrees on the mapping.
//!
//! Requires **complete** key shares (keygen + aux-info); producing those over the
//! mesh is the aux-info driver (a follow-on) — see [`crate::cggmp21_dkg_sign`] for
//! the full no-dealer chain proven in one process. Built under
//! `--features live-pevm-dkg` (cggmp21 + omq-mesh). Messages use `serde_json`.
//!
//! **Slashing (guide R7).** A signer claims the `PevmContribution` slot in its
//! slashing-protection record before its first HELLO; anything but a fresh claim sits the
//! attempt out. Every signed HELLO is kept and passes a [`Detector`]: a different
//! contribution from one signer, both signed, ends the run with
//! [`DriverError::Equivocated`]. A split shows to no single peer, so after the barrier the
//! signers pass on the signed HELLOs they hold for up to [`HELLO_EXCHANGE`] (again at half
//! time, with their own HELLO), ending early once every other signer has passed on its own.
//!
//! The `round_based 0.4` usage matches [`crate::cggmp21_driver`] exactly; the same
//! two adjust-to-pin spots apply (`MessageDestination` variant names; extra
//! `ProceedResult` arms).

use crate::committee::CommitteeView;
use crate::detect::Detector;
use crate::dkg_driver::{send_round, DriverError};
use crate::protection::{Claim, Kind, Protection, Slot};
use crate::transport::Leg;
use crate::wire::{Dest, SessionMsg, SessionTransport, WireMsg};
use crate::wire_auth::SignedFrame;
use cggmp21::security_level::SecurityLevel128;
use cggmp21::supported_curves::Secp256k1;
use cggmp21::{DataToSign, ExecutionId, KeyShare};
use round_based::state_machine::{wrap_protocol, ProceedResult, StateMachine};
use round_based::{Incoming, MessageDestination, MessageType, Outgoing};
use sha3::{Digest, Keccak256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// The cggmp21 signing-protocol message (see [`crate::cggmp21_sign`]).
type SigningMsg = cggmp21::signing::msg::Msg<Secp256k1, sha2::Sha256>;

const CGGMP_BCAST: u8 = 1;
const CGGMP_P2P: u8 = 2;
/// Connection barrier. Body: the sender's run contribution ([`RUN_CONTRIBUTION_LEN`] bytes).
const CGGMP_HELLO: u8 = 9;

/// Fresh randomness each signer adds to a run's execution id.
///
/// Everything else in the id (committee, signer set, attempt, message) repeats whenever the
/// same duty is signed again: after a restart the coordinator's attempt counter starts from
/// 0, and the `sign` subcommand always passes 0. cggmp21 requires the id to be unique per
/// execution, so each signer draws a new contribution for every run and announces it in its
/// barrier HELLO, and the id is derived from all of them. One honest signer's fresh
/// contribution is enough to make the id new; none can be held back to force an old one.
const RUN_CONTRIBUTION_LEN: usize = 32;

/// Whether `msg` is the echo round's message: what a signer sends only when reliable
/// broadcast is enforced.
fn is_reliability_check(msg: &SigningMsg) -> bool {
    matches!(msg, cggmp21::signing::msg::Msg::ReliabilityCheck(_))
}

/// A stable 32-byte signing-session tag: the keccak digest being signed (what
/// `ecrecover` checks), so all signers route this signing's barrier frames to one session.
fn sign_tag(digest32: &[u8; 32]) -> [u8; 32] {
    *digest32
}

/// The execution id of one signing run.
///
/// Unique per run: the committee, the key signing (its compressed group public key), the
/// exact signer set, the retry attempt and the payload identify the duty, and
/// `contributions` (one per signer, in `parties` order) make this run of it new. Two runs
/// of the same duty never share a transcript, and neither do runs under two keys one
/// committee holds at once (the outgoing and incoming key of a same-membership rotation).
fn signing_execution_id(
    committee_identity: &[u8],
    group_key: &[u8; 33],
    parties: &[u16],
    attempt: u32,
    preimage: &[u8],
    contributions: &[[u8; RUN_CONTRIBUTION_LEN]],
) -> [u8; 32] {
    let parties_bytes: Vec<u8> = parties.iter().flat_map(|p| p.to_le_bytes()).collect();
    let contributions_bytes: Vec<u8> = contributions.concat();
    crate::committee::execution_id(
        b"beldex-pevm-sign-v3",
        &[committee_identity, group_key, &parties_bytes, &attempt.to_le_bytes(), preimage, &contributions_bytes],
    )
}

/// The `payload_hash` the protocol rounds of one run travel under. Derived from the
/// execution id, so frames from any other run of the same duty (a run before a restart, a
/// peer still finishing an abandoned one) are not this run's and are never ingested.
fn round_tag(execution_id: &[u8; 32]) -> [u8; 32] {
    crate::committee::execution_id(b"beldex-pevm-sign-rounds-v1", &[execution_id])
}

/// A protocol frame that arrived during the barrier, kept with its tag until this run's
/// round tag is known: `(payload_hash, from, kind, body)`.
type EarlyFrame = ([u8; 32], u16, u8, Vec<u8>);

/// How long, after the barrier, signers pass on the signed HELLOs they hold (guide R7).
pub const HELLO_EXCHANGE: Duration = Duration::from_secs(3);

/// The signed HELLOs of one run: each signer's first, a [`Detector`] for a second version,
/// and which signers' HELLOs each other signer has passed on.
struct HelloBook {
    epoch: u64,
    tag: [u8; 32],
    attempt: u32,
    self_index: u16,
    signer_set: BTreeSet<u16>,
    detector: Detector,
    frames: BTreeMap<u16, SignedFrame>,
    passed_on: BTreeMap<u16, BTreeSet<u16>>,
}

impl HelloBook {
    fn new(epoch: u64, tag: [u8; 32], attempt: u32, self_index: u16, signer_set: &BTreeSet<u16>) -> HelloBook {
        HelloBook {
            epoch,
            tag,
            attempt,
            self_index,
            signer_set: signer_set.clone(),
            detector: Detector::new(),
            frames: BTreeMap::new(),
            passed_on: BTreeMap::new(),
        }
    }

    /// A HELLO of this run that carries a contribution: Pevm, this epoch, attempt and tag,
    /// from a signer. (Key-generation and aux-info HELLOs are empty: never a contribution.)
    fn is_run_hello(&self, m: &WireMsg) -> bool {
        m.leg == Leg::Pevm
            && m.epoch == self.epoch
            && m.attempt == self.attempt
            && m.payload_hash == self.tag
            && self.signer_set.contains(&m.from)
            && matches!(&m.body, SessionMsg::Round(b) if b.first() == Some(&CGGMP_HELLO) && b.len() > 1)
    }

    /// A signed HELLO, received or passed on: a second version from one signer is proof.
    fn observe(&mut self, m: &WireMsg, f: &SignedFrame) -> Result<(), DriverError> {
        if !self.is_run_hello(m) {
            return Ok(());
        }
        if let Some(c) = self.detector.observe(m, f) {
            return Err(DriverError::Equivocated(c));
        }
        self.frames.entry(m.from).or_insert_with(|| f.clone());
        Ok(())
    }

    /// A `Forward` from signer `outer.from`: used only if the inner frame verifies under its
    /// own sender's key and is a HELLO of this run.
    fn on_forward<T: SessionTransport + ?Sized>(&mut self, outer: &WireMsg, inner: &[u8], transport: &T) -> Result<(), DriverError> {
        let Some((m, f)) = transport.verify_forwarded(inner) else { return Ok(()) };
        if !self.is_run_hello(&m) {
            return Ok(());
        }
        if self.signer_set.contains(&outer.from) && outer.from != self.self_index {
            self.passed_on.entry(outer.from).or_default().insert(m.from);
        }
        self.observe(&m, &f)
    }

    /// Whether every other signer has passed on the HELLO of every signer but itself.
    fn all_passed_on(&self) -> bool {
        self.signer_set.iter().filter(|&&s| s != self.self_index).all(|&s| {
            self.passed_on
                .get(&s)
                .is_some_and(|got| self.signer_set.iter().filter(|&&x| x != s).all(|x| got.contains(x)))
        })
    }

    /// Pass on every signed HELLO held to the other signers (best effort: a window, not a round).
    fn pass_on<T: SessionTransport + ?Sized>(&self, transport: &mut T) {
        let frames: Vec<SignedFrame> = self.frames.values().cloned().collect();
        forward_to_signers(transport, &frames, &self.signer_set, self.self_index);
    }
}

/// Send each signed frame, as a `Forward`, to the other signers. Only over wire v2.
fn forward_to_signers<T: SessionTransport + ?Sized>(
    transport: &mut T,
    frames: &[SignedFrame],
    signer_set: &BTreeSet<u16>,
    self_index: u16,
) {
    if !transport.sends_v2() {
        return;
    }
    for f in frames {
        let Some(inner) = f.msg() else { continue };
        let m = WireMsg { from: self_index, body: SessionMsg::Forward(f.wire_bytes()), ..inner };
        for &peer in signer_set.iter().filter(|&&p| p != self_index) {
            crate::wire::note_send_failure("pevm sign: HELLO forward", transport.send_to(peer, &m));
        }
    }
}

/// The HELLO exchange (guide R7): pass on the signed HELLOs held, keep collecting (directly
/// and passed on) for up to `window`, again at half time with this node's own HELLO, and end
/// early once every other signer has passed on its own. A second version is proof.
fn hello_exchange<T: SessionTransport>(
    transport: &mut T,
    book: &mut HelloBook,
    hello: &WireMsg,
    contributions: &mut BTreeMap<u16, [u8; RUN_CONTRIBUTION_LEN]>,
    early: &mut Vec<EarlyFrame>,
    window: Duration,
) -> Result<(), DriverError> {
    if !transport.sends_v2() {
        return Ok(());
    }
    book.pass_on(transport);
    let start = Instant::now();
    let mut again = false;
    loop {
        poll_barrier(transport, book, contributions, early)?;
        if book.all_passed_on() || start.elapsed() >= window {
            return Ok(());
        }
        if !again && start.elapsed() >= window / 2 {
            again = true;
            crate::wire::note_send_failure("pevm sign: HELLO", transport.broadcast(hello));
            book.pass_on(transport);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Drain the transport during the connection barrier: record each signer's run
/// contribution from its HELLO, and keep protocol frames for later.
///
/// A signer that announces two different contributions has started this signing twice
/// (it restarted) or is telling peers different things. Either way the signers could derive
/// different execution ids, so the run is abandoned and the coordinator retries it.
///
/// Signed HELLOs (wire v2) and HELLOs other signers pass on go through `book` first, so a
/// second version from one signer is proof ([`DriverError::Equivocated`]).
fn poll_barrier<T: SessionTransport>(
    transport: &mut T,
    book: &mut HelloBook,
    contributions: &mut BTreeMap<u16, [u8; RUN_CONTRIBUTION_LEN]>,
    early: &mut Vec<EarlyFrame>,
) -> Result<(), DriverError> {
    let (epoch, tag, attempt) = (book.epoch, book.tag, book.attempt);
    while let Ok(Some((w, frame))) = transport.poll_signed() {
        if w.leg != Leg::Pevm || w.epoch != epoch || w.attempt != attempt || !book.signer_set.contains(&w.from) {
            continue; // not this duty, or not a signer
        }
        if let SessionMsg::Forward(inner) = &w.body {
            book.on_forward(&w, inner, &*transport)?;
            continue;
        }
        if let Some(f) = &frame {
            book.observe(&w, f)?;
        }
        let SessionMsg::Round(payload) = &w.body else { continue };
        let Some((kind, rest)) = payload.split_first() else { continue };
        if *kind != CGGMP_HELLO {
            early.push((w.payload_hash, w.from, *kind, rest.to_vec()));
            continue;
        }
        if w.payload_hash != tag {
            continue;
        }
        let Ok(c) = <[u8; RUN_CONTRIBUTION_LEN]>::try_from(rest) else {
            continue; // a HELLO without a contribution cannot take part
        };
        match contributions.get(&w.from) {
            Some(prev) if *prev != c => {
                return Err(DriverError::Protocol(format!(
                    "signer {} announced two different run contributions for this signing (it \
                     restarted mid-run, or it is equivocating); abandoning the run so it is retried",
                    w.from
                )));
            }
            Some(_) => {}
            None => {
                contributions.insert(w.from, c);
            }
        }
    }
    Ok(())
}

fn wire(epoch: u64, tag: [u8; 32], attempt: u32, from: u16, kind: u8, msg_bytes: &[u8]) -> WireMsg {
    let mut payload = Vec::with_capacity(1 + msg_bytes.len());
    payload.push(kind);
    payload.extend_from_slice(msg_bytes);
    WireMsg {
        leg: Leg::Pevm,
        epoch,
        payload_hash: tag,
        attempt,
        from,
        body: SessionMsg::Round(payload),
    }
}

/// Run the real cggmp21 threshold signing to completion over `transport`, returning
/// the standard ECDSA signature as `r ‖ s` (64 bytes) and the compressed group key
/// `X` (33 bytes, → the wBDX signer address) so the caller can `ecrecover`.
///
/// `signers` are the committee/keygen indices of the participating signers (any
/// order; sorted internally); `self_index` must be one of them. `key_share_blob` is
/// this node's serialized **complete** `KeyShare`. `preimage` is hashed with keccak
/// (as the contract does) to form the signed digest.
/// `attempt` namespaces the mesh frames for this signing round (the coordinator's session
/// attempt), so concurrent attempts of one duty keep apart. It does not have to be new for
/// the run to be: the attempt counter restarts from 0 with the process, so the execution id
/// and the round frames are also bound to fresh per-run contributions from every signer
/// (see [`RUN_CONTRIBUTION_LEN`]), and a run never ingests another run's rounds.
#[allow(clippy::too_many_arguments)]
pub fn run_cggmp21_sign_over_transport<T: SessionTransport>(
    committee: &CommitteeView,
    self_index: u16,
    signers: &[u16],
    key_share_blob: &[u8],
    preimage: &[u8],
    attempt: u32,
    protection: &dyn Protection,
    transport: &mut T,
    timeout: Duration,
) -> Result<([u8; 64], [u8; 33]), DriverError> {
    crate::dkg_driver::with_frame_budget(transport, |t| {
        let result = run_sign_unbudgeted(committee, self_index, signers, key_share_blob, preimage, attempt, protection, t, timeout);
        // The other signers may still be listening for the version they lack: show them both.
        if let Err(DriverError::Equivocated(c)) = &result {
            let set: BTreeSet<u16> = signers.iter().copied().collect();
            forward_to_signers(t, &[c.first.clone(), c.second.clone()], &set, self_index);
        }
        result
    })
}

#[allow(clippy::too_many_arguments)]
fn run_sign_unbudgeted<T: SessionTransport>(
    committee: &CommitteeView,
    self_index: u16,
    signers: &[u16],
    key_share_blob: &[u8],
    preimage: &[u8],
    attempt: u32,
    protection: &dyn Protection,
    transport: &mut T,
    timeout: Duration,
) -> Result<([u8; 64], [u8; 33]), DriverError> {
    if !committee.can_sign() || !signers.contains(&self_index) {
        return Err(DriverError::BadCommittee);
    }
    // Sorted signer set → a mapping every node agrees on (position ↔ committee idx).
    let mut parties: Vec<u16> = signers.to_vec();
    parties.sort_unstable();
    parties.dedup();
    if parties.len() < committee.threshold {
        return Err(DriverError::BadCommittee);
    }
    let self_pos = parties
        .iter()
        .position(|&x| x == self_index)
        .ok_or(DriverError::BadCommittee)? as u16;
    let signer_set: BTreeSet<u16> = parties.iter().copied().collect();

    let epoch = committee.epoch;
    let digest32: [u8; 32] = Keccak256::digest(preimage).into();
    let tag = sign_tag(&digest32);

    // This run's contribution, claimed before any HELLO carries it (guide R7): one per
    // attempt. A different one recorded means this node sent a HELLO for this attempt before
    // a restart; it sits the attempt out.
    let mut own_contribution = [0u8; RUN_CONTRIBUTION_LEN];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut own_contribution);
    let hello = wire(epoch, tag, attempt, self_index, CGGMP_HELLO, &own_contribution);
    let SessionMsg::Round(hello_body) = &hello.body else { unreachable!("wire() builds a Round") };
    match protection.claim(&Slot::new(Leg::Pevm, tag, attempt, Kind::PevmContribution), hello_body) {
        Ok(Claim::Fresh) => {}
        Ok(Claim::Again) | Ok(Claim::Conflict { .. }) => {
            return Err(DriverError::SitOut(format!(
                "a contribution for attempt {attempt} was sent before: sitting this attempt out"
            )))
        }
        Err(e) => return Err(DriverError::SitOut(format!("{e}: not signing attempt {attempt}"))),
    }

    // Deserialize this node's complete key share; capture the group key first.
    let key_share: KeyShare<Secp256k1, SecurityLevel128> = serde_json::from_slice(key_share_blob)
        .map_err(|e| DriverError::Protocol(format!("deserialize key share: {e}")))?;
    let x33: [u8; 33] = {
        use cggmp21::key_share::AnyKeyShare;
        let x = key_share.shared_public_key().to_bytes(true);
        let mut b = [0u8; 33];
        b.copy_from_slice(x.as_ref());
        b
    };

    // --- connection barrier (signer peers only) -------------------------------
    // Each HELLO carries this run's contribution to the execution id (see
    // RUN_CONTRIBUTION_LEN); the barrier ends once every signer's is known.
    let mut hello_failures = crate::wire::BarrierSendFailures::default();
    let mut contributions = BTreeMap::from([(self_index, own_contribution)]);
    let mut early: Vec<EarlyFrame> = Vec::new();
    let mut book = HelloBook::new(epoch, tag, attempt, self_index, &signer_set);
    let barrier_deadline = Instant::now() + timeout.min(Duration::from_secs(60));
    loop {
        crate::wire::note_barrier_send(&mut hello_failures, transport.broadcast(&hello));
        poll_barrier(transport, &mut book, &mut contributions, &mut early)?;
        if contributions.len() >= parties.len() {
            break;
        }
        if Instant::now() >= barrier_deadline {
            let missing: Vec<u16> = parties.iter().copied().filter(|p| !contributions.contains_key(p)).collect();
            return Err(DriverError::Protocol(format!(
                "connection barrier timed out: no HELLO from signers {missing:?}{}",
                hello_failures.describe()
            )));
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    // Keep announcing for peers still in their barrier, and keep checking that nobody
    // announces a second contribution.
    for _ in 0..6 {
        crate::wire::note_barrier_send(&mut hello_failures, transport.broadcast(&hello));
        poll_barrier(transport, &mut book, &mut contributions, &mut early)?;
        std::thread::sleep(Duration::from_millis(100));
    }
    // A split contribution shows to no single peer: pass on what each holds (guide R7).
    hello_exchange(transport, &mut book, &hello, &mut contributions, &mut early, HELLO_EXCHANGE)?;

    let ordered: Vec<[u8; RUN_CONTRIBUTION_LEN]> = parties.iter().map(|p| contributions[p]).collect();
    // A signer holding a share of another key derives another id, so its frames are never
    // taken as this run's: the run fails at once instead of mid-protocol.
    let eid_bytes = signing_execution_id(&committee.identity_bytes(), &x33, &parties, attempt, preimage, &ordered);
    let rtag = round_tag(&eid_bytes);

    // Channels bridge the protocol thread and this (mesh-pump) thread.
    let (out_tx, out_rx) = mpsc::channel::<Outgoing<SigningMsg>>();
    let (in_tx, in_rx) = mpsc::channel::<Incoming<SigningMsg>>();

    // Protocol thread: drive the cggmp21 signing state machine synchronously.
    let parties_for_proto = parties.clone();
    let preimage_owned = preimage.to_vec();

    let proto = std::thread::spawn(move || -> Result<[u8; 64], String> {
        let mut rng = rand::rngs::OsRng;
        let eid = ExecutionId::new(&eid_bytes);
        let data = DataToSign::<Secp256k1>::digest::<Keccak256>(&preimage_owned);
        let mut state = wrap_protocol(|party| async move {
            cggmp21::signing(eid, self_pos, &parties_for_proto, &key_share)
                // Round 1 must reach every signer identically. The mesh's broadcast is a send
                // to each peer, so a signer could hand peers different round-1 messages; the
                // extra echo round makes every signer confirm it saw what the others saw.
                // cggmp21 0.6.3 defaults this on; it is set here so the protection does not
                // rest on a library default.
                .enforce_reliable_broadcast(true)
                .sign(&mut rng, party, data)
                .await
        });
        // Whether this signer sent the echo round's message. A signature finished without
        // it was produced over an unchecked broadcast, so it is refused (see below).
        let mut sent_reliability_check = false;
        loop {
            match state.proceed() {
                ProceedResult::SendMsg(msg) => {
                    sent_reliability_check |= is_reliability_check(&msg.msg);
                    if out_tx.send(msg).is_err() {
                        return Err("outgoing channel closed".into());
                    }
                }
                ProceedResult::NeedsOneMoreMessage => match in_rx.recv() {
                    Ok(m) => {
                        if state.received_msg(m).is_err() {
                            return Err("state machine rejected a received message".into());
                        }
                    }
                    Err(_) => return Err("incoming channel closed (pump gone / timeout)".into()),
                },
                ProceedResult::Yielded => {}
                ProceedResult::Output(out) => {
                    let sig = out.map_err(|e| format!("signing failed: {e}"))?;
                    // Checked on every run, not assumed: if a cggmp21 upgrade ignored or
                    // renamed the option, signing would otherwise go on without the echo
                    // round and nothing would say so.
                    if !sent_reliability_check {
                        return Err("signing finished without the reliable-broadcast echo round; \
                                    refusing the signature"
                            .into());
                    }
                    let mut rs = [0u8; 64];
                    rs[..32].copy_from_slice(sig.r.to_be_bytes().as_ref());
                    rs[32..].copy_from_slice(sig.s.to_be_bytes().as_ref());
                    return Ok(rs);
                }
                ProceedResult::Error(err) => return Err(format!("state machine error: {err}")),
            }
        }
    });

    // Mesh pump.
    let deadline = Instant::now() + timeout;
    let mut next_id: u64 = 0;

    // Map a cggmp21 recipient position → committee index for mesh routing. Each frame is
    // sent once and never repeated, so every one must reach its recipients
    // (`send_round`). A broadcast goes to the other signers only: nobody else takes part,
    // and a committee member outside this round being offline must not stop it.
    let send_out = |transport: &mut T, out: Outgoing<SigningMsg>| -> Result<(), DriverError> {
        let bytes = serde_json::to_vec(&out.msg)
            .map_err(|e| DriverError::Protocol(format!("serialize outgoing: {e}")))?;
        match out.recipient {
            MessageDestination::AllParties => {
                let frame = wire(epoch, rtag, attempt, self_index, CGGMP_BCAST, &bytes);
                for &peer in parties.iter().filter(|&&p| p != self_index) {
                    send_round(transport, "sign", Dest::One(peer), &frame, deadline)?;
                }
            }
            MessageDestination::OneParty(pos) => {
                let &peer = parties.get(pos as usize).ok_or_else(|| {
                    DriverError::Protocol(format!("the protocol addressed signing position {pos}, outside the signer set"))
                })?;
                send_round(transport, "sign", Dest::One(peer), &wire(epoch, rtag, attempt, self_index, CGGMP_P2P, &bytes), deadline)?;
            }
        }
        Ok(())
    };

    // Replay barrier-buffered frames first (mapping sender committee idx → position). Only
    // this run's: a frame under another round tag belongs to another run of the duty.
    for (frame_tag, from, kind, bytes) in early.drain(..) {
        if frame_tag != rtag {
            continue;
        }
        if let (Some(sender_pos), Ok(msg)) = (
            parties.iter().position(|&x| x == from),
            serde_json::from_slice::<SigningMsg>(&bytes),
        ) {
            let msg_type = if kind == CGGMP_BCAST { MessageType::Broadcast } else { MessageType::P2P };
            let _ = in_tx.send(Incoming { id: next_id, sender: sender_pos as u16, msg_type, msg });
            next_id += 1;
        }
    }

    loop {
        while let Ok(out) = out_rx.try_recv() {
            if let Err(e) = send_out(transport, out) {
                drop(in_tx);
                let _ = proto.join();
                return Err(e);
            }
        }
        loop {
            let (w, frame) = match transport.poll_signed() {
                Ok(Some(w)) => w,
                Ok(None) => break,
                Err(_) => break,
            };
            // A late HELLO, or one passed on, can still prove a split.
            let proof = match &w.body {
                SessionMsg::Forward(inner) => book.on_forward(&w, inner, &*transport),
                _ => frame.as_ref().map_or(Ok(()), |f| book.observe(&w, f)),
            };
            if let Err(e) = proof {
                drop(in_tx);
                let _ = proto.join();
                return Err(e);
            }
            // Barrier HELLOs travel under `tag`, so this also drops any late ones.
            if w.leg != Leg::Pevm || w.epoch != epoch || w.payload_hash != rtag || w.attempt != attempt {
                continue;
            }
            let Some(sender_pos) = parties.iter().position(|&x| x == w.from) else {
                continue; // not a signer
            };
            let SessionMsg::Round(payload) = &w.body else { continue };
            let Some((kind, msg_bytes)) = payload.split_first() else { continue };
            if *kind == CGGMP_HELLO {
                continue;
            }
            let Ok(msg) = serde_json::from_slice::<SigningMsg>(msg_bytes) else { continue };
            let msg_type = if *kind == CGGMP_BCAST {
                MessageType::Broadcast
            } else {
                MessageType::P2P
            };
            let _ = in_tx.send(Incoming { id: next_id, sender: sender_pos as u16, msg_type, msg });
            next_id += 1;
        }

        if proto.is_finished() {
            break;
        }
        if Instant::now() >= deadline {
            drop(in_tx);
            let _ = proto.join();
            return Err(DriverError::Timeout);
        }
        std::thread::sleep(Duration::from_millis(2));
    }

    // Drain any final outgoing messages.
    while let Ok(out) = out_rx.try_recv() {
        send_out(transport, out)?;
    }

    match proto.join() {
        Ok(Ok(rs)) => Ok((rs, x33)),
        Ok(Err(e)) => Err(DriverError::Protocol(e)),
        Err(_) => Err(DriverError::Protocol("protocol thread panicked".into())),
    }
}

/// Live-mesh assembly for the `Pevm` signing leg: build the authenticated OMQ mesh
/// (via the shared [`crate::dkg_driver::live::assemble_mesh`]) and run the signing.
/// Mirrors [`crate::cggmp21_driver::live::run_live_pevm`].
pub mod live {
    use super::*;
    use crate::dkg_driver::live::{assemble_mesh, MeshIdentity, PeerTransportAddr};

    #[allow(clippy::too_many_arguments)]
    pub fn run_live_pevm_sign(
        committee: &CommitteeView,
        self_index: u16,
        signers: &[u16],
        key_share_blob: &[u8],
        preimage: &[u8],
        attempt: u32,
        protection: &dyn Protection,
        wire: crate::wire_auth::WireCtx,
        identity: &MeshIdentity,
        peers: &[PeerTransportAddr],
        use_curve: bool,
        timeout: Duration,
    ) -> Result<([u8; 64], [u8; 33]), DriverError> {
        let mut transport = assemble_mesh(committee, self_index, identity, peers, use_curve, wire)?;
        run_cggmp21_sign_over_transport(
            committee,
            self_index,
            signers,
            key_share_blob,
            preimage,
            attempt,
            protection,
            &mut transport,
            timeout,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{MeshError, WireMsg};
    use k256::ecdsa::{RecoveryId, Signature as K256Sig, VerifyingKey};
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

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

    fn eth_addr_from_x33(x33: &[u8; 33]) -> [u8; 20] {
        let vk = VerifyingKey::from_sec1_bytes(x33).expect("valid point");
        let enc = vk.to_encoded_point(false);
        let hash = Keccak256::digest(&enc.as_bytes()[1..]);
        let mut a = [0u8; 20];
        a.copy_from_slice(&hash[12..]);
        a
    }

    #[derive(Clone)]
    struct SharedBus {
        inboxes: Arc<Vec<Mutex<VecDeque<WireMsg>>>>,
        /// Every frame delivered, with its recipient: a recording of the run.
        log: Arc<Mutex<Vec<(u16, WireMsg)>>>,
    }
    struct BusEndpoint {
        bus: SharedBus,
        me: u16,
    }
    impl SharedBus {
        fn new(n: u16) -> SharedBus {
            SharedBus {
                inboxes: Arc::new((0..n).map(|_| Mutex::new(VecDeque::new())).collect()),
                log: Arc::new(Mutex::new(Vec::new())),
            }
        }
        fn endpoint(&self, me: u16) -> BusEndpoint {
            BusEndpoint { bus: self.clone(), me }
        }
    }
    impl SessionTransport for BusEndpoint {
        fn broadcast(&mut self, msg: &WireMsg) -> Result<(), MeshError> {
            for (i, inbox) in self.bus.inboxes.iter().enumerate() {
                if i as u16 != self.me {
                    inbox.lock().unwrap().push_back(msg.clone());
                    self.bus.log.lock().unwrap().push((i as u16, msg.clone()));
                }
            }
            Ok(())
        }
        fn send_to(&mut self, peer: u16, msg: &WireMsg) -> Result<(), MeshError> {
            self.bus.inboxes[peer as usize].lock().unwrap().push_back(msg.clone());
            self.bus.log.lock().unwrap().push((peer, msg.clone()));
            Ok(())
        }
        fn poll(&mut self) -> Result<Option<WireMsg>, MeshError> {
            Ok(self.bus.inboxes[self.me as usize].lock().unwrap().pop_front())
        }
    }

    /// Trusted-dealer complete shares → **sign over the shared-memory mesh through
    /// the real driver** → the aggregate `ecrecover`s to the wBDX signer address.
    /// (The share source is orthogonal; the no-dealer chain is `cggmp21_dkg_sign`.)
    /// Ignored (heavy MPC + threads).
    /// The check that refuses a signature made without the echo round must recognise the
    /// echo round's message; pinned here so a cggmp21 upgrade that renames or reshapes it
    /// fails to build or fails this test, rather than every signing at run time.
    #[test]
    fn the_echo_round_message_is_recognised() {
        let echo: SigningMsg = cggmp21::signing::msg::Msg::ReliabilityCheck(
            cggmp21::signing::msg::MsgReliabilityCheck(Default::default()),
        );
        assert!(is_reliability_check(&echo));
    }

    #[test]
    #[cfg(feature = "cggmp21-test-dealer")]
    #[ignore = "runs the full cggmp21 signing MPC across threads"]
    fn cggmp21_signing_over_the_mesh_recovers_wbdx_address() {
        let (n, t) = (3u16, 2u16);
        let mut rng = rand::rngs::OsRng;

        // Complete shares (with aux-info) via the trusted dealer.
        let shares = cggmp21::trusted_dealer::builder::<Secp256k1, SecurityLevel128>(n)
            .set_threshold(Some(t))
            .generate_shares(&mut rng)
            .expect("dealer shares");
        let blobs: Vec<Vec<u8>> =
            shares.iter().map(|s| serde_json::to_vec(s).expect("serialize share")).collect();

        let preimage = b"BELDEX_BRIDGE_MINT_V1 || chainid || wBDX || to || amount || beldexTxid";
        let digest32: [u8; 32] = Keccak256::digest(preimage).into();

        // Signer set: keygen indices 0 and 1.
        let signers = vec![0u16, 1u16];
        let bus = SharedBus::new(n);
        let committee = committee(n, t);

        let mut handles = Vec::new();
        for &idx in &signers {
            let mut ep = bus.endpoint(idx);
            let c = committee.clone();
            let blob = blobs[idx as usize].clone();
            let signers = signers.clone();
            let pre = preimage.to_vec();
            handles.push(std::thread::spawn(move || {
                run_cggmp21_sign_over_transport(
                    &c, idx, &signers, &blob, &pre, 0, &crate::protection::MemoryRecord::new(), &mut ep, Duration::from_secs(120),
                )
            }));
        }

        let mut results = Vec::new();
        for h in handles {
            results.push(h.join().unwrap().expect("node signing"));
        }
        // Every signer produced the identical (r, s) and the same group key.
        let (rs0, x33) = results[0];
        assert!(results.iter().all(|(rs, x)| *rs == rs0 && *x == x33));

        // ecrecover the signer address (low-S, brute-force v) → the wBDX address.
        let expected = eth_addr_from_x33(&x33);
        let k_sig = K256Sig::from_slice(&rs0).expect("k256 sig");
        let k_sig = k_sig.normalize_s().unwrap_or(k_sig);
        let mut recovered = None;
        for rec in [0u8, 1u8] {
            let id = RecoveryId::from_byte(rec).unwrap();
            if let Ok(vk) = VerifyingKey::recover_from_prehash(&digest32, &k_sig, id) {
                let enc = vk.to_encoded_point(false);
                let hash = Keccak256::digest(&enc.as_bytes()[1..]);
                let mut a = [0u8; 20];
                a.copy_from_slice(&hash[12..]);
                if a == expected {
                    recovered = Some(rec);
                    break;
                }
            }
        }
        assert!(recovered.is_some(), "ecrecover did not recover the wBDX signer address");
        eprintln!(
            "OK: {t}-of-{n} cggmp21 signing over the mesh -> ecrecover'd to wBDX signer 0x{} (v={})",
            expected.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            27 + recovered.unwrap()
        );
    }

    #[test]
    fn every_run_of_a_duty_has_its_own_execution_id() {
        let c = committee(3, 2).identity_bytes();
        let parties = [0u16, 1];
        let pre = b"mint";
        let key = [2u8; 33];
        let id = |cs: &[[u8; 32]]| signing_execution_id(&c, &key, &parties, 0, pre, cs);

        // Same duty, same attempt, same signers: only the runs' contributions differ.
        let first = id(&[[1; 32], [2; 32]]);
        assert_eq!(first, id(&[[1; 32], [2; 32]]), "every signer derives the same id from the same inputs");
        assert_ne!(first, id(&[[1; 32], [3; 32]]), "a fresh contribution from one signer makes a new id");
        assert_ne!(first, id(&[[2; 32], [1; 32]]), "contributions are bound to the signer that made them");

        // The duty's own identity still separates ids as before.
        assert_ne!(first, signing_execution_id(&c, &key, &parties, 1, pre, &[[1; 32], [2; 32]]));
        assert_ne!(first, signing_execution_id(&c, &key, &[0, 2], 0, pre, &[[1; 32], [2; 32]]));
        assert_ne!(first, signing_execution_id(&c, &key, &parties, 0, b"other", &[[1; 32], [2; 32]]));
        // Same committee, same everything, another key: the outgoing and incoming keys of a
        // same-membership rotation never share an id.
        assert_ne!(first, signing_execution_id(&c, &[3u8; 33], &parties, 0, pre, &[[1; 32], [2; 32]]));

        // Rounds travel under a tag of the run, distinct from the barrier's.
        assert_ne!(round_tag(&first), round_tag(&id(&[[1; 32], [3; 32]])));
        assert_ne!(round_tag(&first), first);
    }

    fn hello(from: u16, attempt: u32, tag: [u8; 32], body: &[u8]) -> WireMsg {
        wire(2, tag, attempt, from, CGGMP_HELLO, body)
    }

    #[test]
    fn the_barrier_collects_each_signers_contribution_and_keeps_round_frames() {
        let tag = [7u8; 32];
        let bus = SharedBus::new(4);
        let mut me = bus.endpoint(0);
        let mut peer1 = bus.endpoint(1);
        let mut outsider = bus.endpoint(3);
        let signer_set: BTreeSet<u16> = [0u16, 1, 2].into_iter().collect();

        peer1.send_to(0, &hello(1, 0, tag, &[11; 32])).unwrap();
        peer1.send_to(0, &hello(1, 0, tag, &[11; 32])).unwrap(); // repeated, as the barrier does
        peer1.send_to(0, &hello(1, 0, tag, &[])).unwrap(); // no contribution: ignored
        peer1.send_to(0, &hello(1, 1, tag, &[99; 32])).unwrap(); // another attempt: ignored
        outsider.send_to(0, &hello(3, 0, tag, &[33; 32])).unwrap(); // not a signer: ignored
        peer1.send_to(0, &wire(2, [5; 32], 0, 1, CGGMP_BCAST, b"round")).unwrap();

        let mut contributions = std::collections::BTreeMap::new();
        let mut early = Vec::new();
        let mut book = HelloBook::new(2, tag, 0, 0, &signer_set);
        poll_barrier(&mut me, &mut book, &mut contributions, &mut early).unwrap();
        assert_eq!(contributions, std::collections::BTreeMap::from([(1u16, [11u8; 32])]));
        assert_eq!(early, vec![([5u8; 32], 1u16, CGGMP_BCAST, b"round".to_vec())]);
    }

    #[test]
    fn a_signer_announcing_a_second_contribution_abandons_the_run() {
        let tag = [7u8; 32];
        let bus = SharedBus::new(3);
        let mut me = bus.endpoint(0);
        let mut peer1 = bus.endpoint(1);
        let signer_set: BTreeSet<u16> = [0u16, 1, 2].into_iter().collect();

        // Peer 1 restarted mid-run: its HELLO from before the restart, then a new one.
        peer1.send_to(0, &hello(1, 0, tag, &[11; 32])).unwrap();
        peer1.send_to(0, &hello(1, 0, tag, &[12; 32])).unwrap();

        let mut contributions = std::collections::BTreeMap::new();
        let mut early = Vec::new();
        let mut book = HelloBook::new(2, tag, 0, 0, &signer_set);
        let e = poll_barrier(&mut me, &mut book, &mut contributions, &mut early).unwrap_err();
        assert!(matches!(&e, DriverError::Protocol(m) if m.contains("two different run contributions")), "{e:?}");
    }

    /// The restart case end to end. A duty is signed once; then the same duty is signed
    /// again with the same attempt and signers — what happens after a restart, when the
    /// attempt counter is back at 0 — while every round frame of the first run is delivered
    /// to the signers again ahead of the second run's. The second run must ignore them all
    /// and produce a valid signature of its own. With an execution id that did not change
    /// between runs, those frames carried the same id and tags and were taken as this run's.
    #[test]
    #[cfg(feature = "cggmp21-test-dealer")]
    #[ignore = "runs the full cggmp21 signing MPC across threads, twice"]
    fn a_rerun_of_the_same_duty_ignores_the_earlier_runs_frames() {
        let (n, t) = (3u16, 2u16);
        let mut rng = rand::rngs::OsRng;
        let shares = cggmp21::trusted_dealer::builder::<Secp256k1, SecurityLevel128>(n)
            .set_threshold(Some(t))
            .generate_shares(&mut rng)
            .expect("dealer shares");
        let blobs: Vec<Vec<u8>> =
            shares.iter().map(|s| serde_json::to_vec(s).expect("serialize share")).collect();
        let preimage = b"the same mint, signed twice".to_vec();
        let signers = vec![0u16, 1u16];
        let committee = committee(n, t);

        let run = |bus: &SharedBus| -> Vec<([u8; 64], [u8; 33])> {
            let handles: Vec<_> = signers
                .iter()
                .map(|&idx| {
                    let mut ep = bus.endpoint(idx);
                    let (c, blob, signers, pre) =
                        (committee.clone(), blobs[idx as usize].clone(), signers.clone(), preimage.clone());
                    std::thread::spawn(move || {
                        run_cggmp21_sign_over_transport(&c, idx, &signers, &blob, &pre, 0, &crate::protection::MemoryRecord::new(), &mut ep, Duration::from_secs(120))
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap().expect("node signing")).collect()
        };

        let first_bus = SharedBus::new(n);
        let first = run(&first_bus);

        // The second run's signers find the first run's protocol rounds already waiting.
        let second_bus = SharedBus::new(n);
        let stale: Vec<(u16, WireMsg)> = first_bus.log.lock().unwrap().clone();
        let mut replayed = 0;
        for (to, msg) in stale {
            let SessionMsg::Round(p) = &msg.body else { continue };
            if p.first() != Some(&CGGMP_HELLO) {
                second_bus.inboxes[to as usize].lock().unwrap().push_back(msg);
                replayed += 1;
            }
        }
        assert!(replayed > 0, "the first run's rounds were recorded");
        let second = run(&second_bus);

        let digest32: [u8; 32] = Keccak256::digest(&preimage).into();
        let x33 = second[0].1;
        assert!(second.iter().all(|r| *r == second[0]), "the signers agree on the second signature");
        assert_eq!(x33, first[0].1);
        let sig = K256Sig::from_slice(&second[0].0).expect("k256 sig");
        let sig = sig.normalize_s().unwrap_or(sig);
        let recovers = [0u8, 1].iter().any(|&v| {
            VerifyingKey::recover_from_prehash(&digest32, &sig, RecoveryId::from_byte(v).unwrap())
                .map(|vk| eth_addr_from_x33(&vk.to_encoded_point(true).as_bytes().try_into().unwrap()) == eth_addr_from_x33(&x33))
                .unwrap_or(false)
        });
        assert!(recovers, "the second run's signature recovers to the wBDX signer");
        assert_ne!(first[0].0, second[0].0, "fresh nonces: a new signature, not the first one again");
    }

    // ---- Slashing (guide R7) ----

    use crate::coordinator::test_support::{mock_frame, mock_verify_frame};
    use crate::detect::CHECK_CONFLICTING_CONTRIBUTIONS;
    use crate::protection::MemoryRecord;

    /// A wire-v2 endpoint (mock signatures): what it sends is signed as `me`, and recorded.
    #[derive(Clone)]
    struct V2Bus {
        inboxes: Arc<Vec<Mutex<VecDeque<(WireMsg, SignedFrame)>>>>,
        sent: Arc<Mutex<Vec<(u16, u16, WireMsg)>>>,
    }
    struct V2Ep {
        bus: V2Bus,
        me: u16,
    }
    impl V2Bus {
        fn new(n: u16) -> V2Bus {
            V2Bus { inboxes: Arc::new((0..n).map(|_| Mutex::new(VecDeque::new())).collect()), sent: Default::default() }
        }
        fn ep(&self, me: u16) -> V2Ep {
            V2Ep { bus: self.clone(), me }
        }
        /// What `from` sent to `to`.
        fn sent(&self, from: u16, to: u16) -> Vec<WireMsg> {
            self.sent.lock().unwrap().iter().filter(|(f, t, _)| *f == from && *t == to).map(|(_, _, m)| m.clone()).collect()
        }
    }
    impl SessionTransport for V2Ep {
        fn broadcast(&mut self, msg: &WireMsg) -> Result<(), MeshError> {
            let (n, me) = (self.bus.inboxes.len() as u16, self.me);
            for p in (0..n).filter(|&p| p != me) {
                self.send_to(p, msg)?;
            }
            Ok(())
        }
        fn send_to(&mut self, peer: u16, msg: &WireMsg) -> Result<(), MeshError> {
            self.bus.sent.lock().unwrap().push((self.me, peer, msg.clone()));
            self.bus.inboxes[peer as usize].lock().unwrap().push_back((msg.clone(), mock_frame(self.me, msg)));
            Ok(())
        }
        fn poll(&mut self) -> Result<Option<WireMsg>, MeshError> {
            Ok(self.poll_signed()?.map(|(m, _)| m))
        }
        fn poll_signed(&mut self) -> Result<Option<(WireMsg, Option<SignedFrame>)>, MeshError> {
            Ok(self.bus.inboxes[self.me as usize].lock().unwrap().pop_front().map(|(m, f)| (m, Some(f))))
        }
        fn verify_forwarded(&self, inner: &[u8]) -> Option<(WireMsg, SignedFrame)> {
            mock_verify_frame(inner)
        }
        fn sends_v2(&self) -> bool {
            true
        }
    }

    /// `msg` as signer `by` passes on to `to` another signer's signed frame `f`.
    fn pass_on(bus: &V2Bus, by: u16, to: u16, f: &SignedFrame) {
        let inner = f.msg().unwrap();
        let m = WireMsg { from: by, body: SessionMsg::Forward(f.wire_bytes()), ..inner };
        bus.ep(by).send_to(to, &m).unwrap();
    }

    const TAG: [u8; 32] = [7u8; 32];

    fn signers4() -> BTreeSet<u16> {
        [0u16, 1, 2, 3].into_iter().collect()
    }

    fn barrier(bus: &V2Bus, book: &mut HelloBook) -> (Result<(), DriverError>, BTreeMap<u16, [u8; 32]>) {
        let mut contributions = BTreeMap::new();
        let mut early = Vec::new();
        let r = poll_barrier(&mut bus.ep(0), book, &mut contributions, &mut early);
        (r, contributions)
    }

    fn assert_proof_against_2(r: Result<(), DriverError>) {
        match r {
            Err(DriverError::Equivocated(c)) => {
                assert_eq!(c.accused, 2);
                assert_eq!(c.check, CHECK_CONFLICTING_CONTRIBUTIONS);
                assert_eq!(c.leg, Leg::Pevm);
                assert_ne!(c.first.canonical, c.second.canonical);
            }
            other => panic!("expected the proof against signer 2, got {other:?}"),
        }
    }

    #[test]
    fn two_signed_contributions_are_proof() {
        let bus = V2Bus::new(4);
        bus.ep(2).send_to(0, &hello(2, 0, TAG, &[21; 32])).unwrap();
        bus.ep(2).send_to(0, &hello(2, 0, TAG, &[22; 32])).unwrap();
        let mut book = HelloBook::new(2, TAG, 0, 0, &signers4());
        assert_proof_against_2(barrier(&bus, &mut book).0);
    }

    #[test]
    fn a_forwarded_contribution_that_differs_from_the_held_one_is_proof() {
        let bus = V2Bus::new(4);
        bus.ep(2).send_to(0, &hello(2, 0, TAG, &[21; 32])).unwrap();
        // Signer 2 told signer 1 something else; signer 1 passes it on.
        let other = mock_frame(2, &hello(2, 0, TAG, &[22; 32]));
        pass_on(&bus, 1, 0, &other);
        let mut book = HelloBook::new(2, TAG, 0, 0, &signers4());
        assert_proof_against_2(barrier(&bus, &mut book).0);
    }

    #[test]
    fn forwards_that_agree_or_are_not_this_runs_are_no_proof() {
        let bus = V2Bus::new(5);
        let held = hello(2, 0, TAG, &[21; 32]);
        bus.ep(2).send_to(0, &held).unwrap();
        // The same HELLO, passed on: agreement.
        pass_on(&bus, 1, 0, &mock_frame(2, &held));
        // Signer 2's HELLOs of other runs: another attempt, tag, epoch, leg.
        pass_on(&bus, 1, 0, &mock_frame(2, &hello(2, 1, TAG, &[22; 32])));
        pass_on(&bus, 1, 0, &mock_frame(2, &hello(2, 0, [8; 32], &[22; 32])));
        pass_on(&bus, 1, 0, &mock_frame(2, &wire(3, TAG, 0, 2, CGGMP_HELLO, &[22; 32])));
        let mut pgw = hello(2, 0, TAG, &[22; 32]);
        pgw.leg = Leg::Pgw;
        pass_on(&bus, 1, 0, &mock_frame(2, &pgw));
        // A HELLO without a contribution (key generation, aux info) never conflicts.
        pass_on(&bus, 1, 0, &mock_frame(2, &hello(2, 0, TAG, &[])));
        // A member outside the signer set.
        pass_on(&bus, 1, 0, &mock_frame(4, &hello(4, 0, TAG, &[44; 32])));
        // Not signed by signer 2 (signer 1 made it up).
        let forged = hello(2, 0, TAG, &[22; 32]);
        let mut f = mock_frame(1, &forged);
        f.canonical = forged.encode();
        pass_on(&bus, 1, 0, &f);

        let mut book = HelloBook::new(2, TAG, 0, 0, &signers4());
        let (r, contributions) = barrier(&bus, &mut book);
        assert_eq!(r, Ok(()));
        assert_eq!(contributions, BTreeMap::from([(2u16, [21u8; 32])]), "forwards are evidence, never contributions");
    }

    #[test]
    fn hellos_are_passed_on_for_every_other_signer() {
        let bus = V2Bus::new(4);
        let hellos: BTreeMap<u16, WireMsg> = (0u16..4).map(|i| (i, hello(i, 0, TAG, &[i as u8 + 10; 32]))).collect();
        for i in 1..4 {
            bus.ep(i).send_to(0, &hellos[&i]).unwrap();
        }
        let mut book = HelloBook::new(2, TAG, 0, 0, &signers4());
        let mut contributions = BTreeMap::new();
        let mut early = Vec::new();
        poll_barrier(&mut bus.ep(0), &mut book, &mut contributions, &mut early).unwrap();
        // Every other signer passes on what it holds: everyone's HELLO but its own.
        for by in 1u16..4 {
            for of in (0u16..4).filter(|&x| x != by) {
                pass_on(&bus, by, 0, &mock_frame(of, &hellos[&of]));
            }
        }
        let started = Instant::now();
        hello_exchange(&mut bus.ep(0), &mut book, &hellos[&0], &mut contributions, &mut early, HELLO_EXCHANGE).unwrap();
        assert!(started.elapsed() < HELLO_EXCHANGE / 2, "ends once every other signer has passed on its own");
        for to in 1u16..4 {
            let passed: BTreeSet<u16> = bus
                .sent(0, to)
                .iter()
                .filter_map(|m| match &m.body {
                    SessionMsg::Forward(inner) => mock_verify_frame(inner).map(|(m, _)| m.from),
                    _ => None,
                })
                .collect();
            assert_eq!(passed, [1u16, 2, 3].into_iter().collect(), "signer {to} gets every HELLO this node holds");
        }

        // Nobody passes anything on: the window runs out, with a second round at half time
        // that carries this node's own HELLO again.
        let bus = V2Bus::new(4);
        for i in 1..4 {
            bus.ep(i).send_to(0, &hellos[&i]).unwrap();
        }
        let mut book = HelloBook::new(2, TAG, 0, 0, &signers4());
        let (mut contributions, mut early) = (BTreeMap::new(), Vec::new());
        poll_barrier(&mut bus.ep(0), &mut book, &mut contributions, &mut early).unwrap();
        let window = Duration::from_millis(400);
        let started = Instant::now();
        hello_exchange(&mut bus.ep(0), &mut book, &hellos[&0], &mut contributions, &mut early, window).unwrap();
        assert!(started.elapsed() >= window);
        let to1 = bus.sent(0, 1);
        assert_eq!(to1.iter().filter(|m| matches!(m.body, SessionMsg::Forward(_))).count(), 6, "passed on twice");
        assert_eq!(to1.iter().filter(|m| **m == hellos[&0]).count(), 1, "own HELLO again at half time");
    }

    /// Honest signers over wire v2: the HELLO exchange runs, every signer passes on the others'
    /// HELLOs, nobody is accused, and the signature comes out as before.
    #[test]
    #[cfg(feature = "cggmp21-test-dealer")]
    #[ignore = "runs the full cggmp21 signing MPC across threads"]
    fn honest_signers_over_wire_v2_sign_after_the_hello_exchange() {
        let (n, t) = (3u16, 2u16);
        let shares = cggmp21::trusted_dealer::builder::<Secp256k1, SecurityLevel128>(n)
            .set_threshold(Some(t))
            .generate_shares(&mut rand::rngs::OsRng)
            .expect("dealer shares");
        let blobs: Vec<Vec<u8>> = shares.iter().map(|s| serde_json::to_vec(s).unwrap()).collect();
        let signers = vec![0u16, 1];
        let bus = V2Bus::new(n);
        let handles: Vec<_> = signers
            .iter()
            .map(|&idx| {
                let (c, blob, signers, mut ep) = (committee(n, t), blobs[idx as usize].clone(), signers.clone(), bus.ep(idx));
                std::thread::spawn(move || {
                    run_cggmp21_sign_over_transport(&c, idx, &signers, &blob, b"a mint", 0, &MemoryRecord::new(), &mut ep, Duration::from_secs(120))
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap().expect("signed")).collect();
        assert_eq!(results[0], results[1]);
        assert!(bus.sent(0, 1).iter().any(|m| matches!(m.body, SessionMsg::Forward(_))), "the exchange ran");
    }

    #[test]
    fn a_second_contribution_for_one_attempt_is_refused() {
        let c = committee(3, 2);
        let pre = b"a mint".to_vec();
        let record = MemoryRecord::new();
        let bus = V2Bus::new(3);
        let run = |attempt: u32| {
            run_cggmp21_sign_over_transport(&c, 0, &[0, 1], b"not a key share", &pre, attempt, &record, &mut bus.ep(0), Duration::from_secs(1))
        };
        // The first run claims its contribution (then stops on the bad share here).
        assert!(matches!(run(0), Err(DriverError::Protocol(m)) if m.contains("key share")));
        // A restart: a new contribution for the same attempt. Refused before anything is sent.
        assert!(matches!(run(0), Err(DriverError::SitOut(_))));
        assert!(bus.sent.lock().unwrap().is_empty());
        // Another attempt is another slot.
        assert!(matches!(run(1), Err(DriverError::Protocol(_))));
    }
}
