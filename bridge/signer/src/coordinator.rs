//! Autonomy **session coordination** (design: `bridge/docs/AUTONOMY_SESSION_COORDINATION.md`).
//!
//! The layer between the duty [`Orchestrator`](crate::orchestrator::Orchestrator) (which knows
//! *what* work exists) and the tested [`Session`](crate::session::Session) engine (which knows
//! how a committee agrees + signs a *known* payload). It closes the autonomy gap: with no
//! operator and no shared clock, every honest node must independently converge on the same
//! session, the same leader, and the same message for each observed duty.
//!
//! The load-bearing idea (§3 of the design): **decouple the coordination key from the signing
//! message.**
//!
//! * [`session_key`] — a 32-byte digest of the *duty* (`leg ‖ epoch ‖ kind ‖ on-chain id`),
//!   computable by every node the moment it observes the finalized event. It seeds
//!   `SessionId.payload_hash`, and therefore the deterministic leader — so leadership needs no
//!   election messages at all.
//! * The signing message is carried by the leader's `Propose` and admitted by each member's
//!   own [`ProposalPolicy::verify`] (the C.5 rule — never sign a leader blob you did not
//!   independently justify). For a mint the verifier is byte-equality against the member's own
//!   rebuilt preimage; for a release it is the R1–R6 semantic predicate (task #2).
//!
//! Everything here is std-only and driven through the [`SessionTransport`] trait, so the whole
//! multi-node flow is testable on an in-process bus; the curve-authenticated OMQ mesh slots in
//! unchanged (S4 authentication happens *below* this layer, in `wire_auth`/`omq_mesh`).

use crate::committee::CommitteeView;
use crate::detect::{Conflict, Detector};
use crate::instance::{heartbeat_session, InstanceWatch, HEARTBEAT_EVERY_SECS};
use crate::orchestrator::{Duty, DutyKey, DutyKind, DutyStatus, ExecOutcome, Orchestrator};
use crate::protection::{may_send, Guard, Kind, MemoryRecord, Protection, Slot};
use crate::session::{NackReason, Session, Stage};
use crate::transport::Leg;
use crate::wire::{apply, SessionMsg, SessionTransport, WireMsg};
use crate::wire_auth::SignedFrame;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

// ============================================================================
// session_key — the deterministic coordination handle (§3)
// ============================================================================

/// Domain prefix for [`session_key`] (versioned; a v2 derivation must change the string).
pub const DOMAIN_SESSION_KEY: &[u8] = b"BELDEX_BRIDGE_SESSION_KEY_V1";

/// The 32-byte coordination key for a duty: `SHA-256(DOMAIN ‖ leg ‖ epoch_le ‖ kind ‖ id)`.
///
/// Every honest node derives the identical key from the same finalized on-chain event, so the
/// key (and the leader picked from it) needs no coordination messages. `epoch` binds the
/// session to the committee active at observation time; `leg`/`kind` keep the S14 namespaces
/// disjoint even if a mint and a release ever shared a 32-byte id.
///
/// This hash only *names* sessions (leader selection + routing). It is not part of any
/// consensus digest — those remain keccak/`gateway_input_message` on their own paths.
pub fn session_key(leg: Leg, epoch: u64, key: &DutyKey) -> [u8; 32] {
    let mut buf = Vec::with_capacity(DOMAIN_SESSION_KEY.len() + 1 + 8 + 1 + 32 + 4);
    buf.extend_from_slice(DOMAIN_SESSION_KEY);
    buf.push(match leg {
        Leg::Pevm => 0,
        Leg::Pgw => 1,
    });
    buf.extend_from_slice(&epoch.to_le_bytes());
    buf.push(match key.kind {
        DutyKind::Mint => 0,
        DutyKind::Release => 1,
        DutyKind::Takeover => 2,
        DutyKind::Rotate => 3,
        DutyKind::Handover => 4,
    });
    buf.extend_from_slice(&key.id);
    // One transaction can carry several duties; without `sub` they share a session key.
    buf.extend_from_slice(&key.sub.to_le_bytes());
    sha256(&buf)
}

// ============================================================================
// ProposalPolicy — the leg-specific build/verify seam (C.5)
// ============================================================================

/// Why a proposal could not be built (leader side).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildError {
    /// The duty is permanently unactionable (e.g. mint to an unregistered chain) — abandon.
    Unactionable(String),
    /// A transient failure (RPC down, …) — leave the session; timeout/retry handles it.
    Transient(String),
}

/// A member's judgement of a leader proposal (C.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProposalVerdict {
    /// Independently justified — broadcast ACK and participate in signing.
    Accept,
    /// Provably wrong against local observation — broadcast NACK (feeds Phase F).
    Reject(NackReason),
    /// Cannot judge *right now* (e.g. the member's own daemon RPC is down, so the R5
    /// inspection is impossible). Stay **silent**: never NACK what might be honest, never ACK
    /// what is unjustified. The leader re-`Propose`s every tick, so the member re-verifies as
    /// soon as it can; a persistent abstainer simply isn't part of this attempt's `t+1`.
    Abstain,
}

/// Builds (leader) and verifies (member) the proposal for a duty, and derives the bytes the
/// threshold crypto signs from an **accepted** proposal.
///
/// The verify step is the security boundary (C.5): a member ACKs only a proposal it
/// independently justified from its own watcher state. Mint: byte-equality against the
/// member's own rebuilt preimage. Release: the R1–R6 semantic predicate (task #2).
pub trait ProposalPolicy {
    /// Cheap, **side-effect-free** actionability check every node runs *before opening a
    /// session* for a duty. `Unactionable` marks the duty `Done` everywhere without any
    /// session — sound because the inputs (the E.3 registry) are consensus-shared, so honest
    /// nodes agree; without this, non-leaders would wait forever on a `Propose` the leader can
    /// never build. `Transient` leaves the duty `Pending` for the next tick.
    fn actionable(&self, duty: &Duty) -> Result<(), BuildError>;
    /// Leader: the proposal bytes broadcast in `Propose`. May have side effects (a release
    /// leader builds the unsigned tx here) — only ever invoked on the current leader.
    fn build(&mut self, duty: &Duty) -> Result<Vec<u8>, BuildError>;
    /// Member: judge the leader's proposal against local observation.
    fn verify(&mut self, duty: &Duty, proposal: &[u8]) -> ProposalVerdict;
    /// The exact bytes the threshold scheme signs, from an accepted proposal.
    /// (Mint: the preimage itself — `Pevm` signing keccaks internally. Release: the
    /// 32-byte `hash_to_sign` extracted from the proposal.)
    fn signing_message(&self, duty: &Duty, proposal: &[u8]) -> Vec<u8>;
}

/// The mint-leg policy (task #1): the proposal **is** the deterministic mint preimage, so
/// verification is byte-equality against the member's own rebuild (C.5 exactly).
/// Releases are rejected as unactionable until the R1–R6 policy (task #2) lands.
pub struct MintPolicy {
    /// `chain_id` → wBDX contract address (from the E.3 registry).
    pub contracts: BTreeMap<u64, [u8; 20]>,
}

impl ProposalPolicy for MintPolicy {
    fn actionable(&self, duty: &Duty) -> Result<(), BuildError> {
        match duty {
            Duty::Mint(ev) => {
                if self.contracts.contains_key(&ev.dst_chain.0) {
                    Ok(())
                } else {
                    Err(BuildError::Unactionable(format!("no contract for chain {}", ev.dst_chain.0)))
                }
            }
            _ => Err(BuildError::Unactionable("not a mint".into())),
        }
    }

    fn build(&mut self, duty: &Duty) -> Result<Vec<u8>, BuildError> {
        match duty {
            Duty::Mint(ev) => {
                let contract = self
                    .contracts
                    .get(&ev.dst_chain.0)
                    .ok_or_else(|| BuildError::Unactionable(format!("no contract for chain {}", ev.dst_chain.0)))?;
                Ok(ev.mint_preimage(*contract))
            }
            _ => Err(BuildError::Unactionable("not a mint".into())),
        }
    }

    fn verify(&mut self, duty: &Duty, proposal: &[u8]) -> ProposalVerdict {
        match duty {
            Duty::Mint(ev) => {
                let Some(contract) = self.contracts.get(&ev.dst_chain.0) else {
                    return ProposalVerdict::Reject(NackReason::PayloadMismatch);
                };
                if ev.mint_preimage(*contract) == proposal {
                    ProposalVerdict::Accept
                } else {
                    ProposalVerdict::Reject(NackReason::PayloadMismatch)
                }
            }
            _ => ProposalVerdict::Reject(NackReason::PayloadMismatch),
        }
    }

    fn signing_message(&self, _duty: &Duty, proposal: &[u8]) -> Vec<u8> {
        proposal.to_vec() // Pevm signs the preimage (keccak happens inside the signer)
    }
}

// ============================================================================
// Coordinator — one Session per in-flight duty, driven each serve tick
// ============================================================================

/// Per-attempt local state alongside the engine (which tracks the *protocol*; this tracks what
/// **this node** has already done so actions are not repeated across ticks).
struct LiveSession {
    duty: Duty,
    session: Session,
    /// The accepted proposal (own build if leader; the verified `Propose` if member).
    proposal: Option<Vec<u8>>,
    /// This node broadcast its ACK for the current attempt.
    acked: bool,
    /// This node NACKed the current attempt's proposal (never signs / never submits).
    nacked: bool,
    /// The combined signature: this node's own signing result, or a `Signature` broadcast
    /// that verified under the group key against this node's own accepted proposal.
    signature: Option<Vec<u8>>,
    dist_acked: bool,
    /// Members that said they run this attempt's signing round (a `Ready` for it), this node
    /// included. A planned signer missing here when the Sign stage times out is excluded.
    ready_seen: BTreeSet<u16>,
    /// Ticks spent in the current stage (for the timeout → retry rotation).
    ticks_in_stage: u32,
    last_stage: Stage,
    last_attempt: u32,
    /// The leader's signed `Propose` this node judged in the current attempt (wire v2), to
    /// forward when an approval names another proposal or the policy rejects it.
    proposal_frame: Option<SignedFrame>,
    /// Named approvals that arrived before this node judged the current attempt's proposal;
    /// checked against it once it has (first per sender).
    early_acks: BTreeMap<u16, (WireMsg, Option<SignedFrame>)>,
    /// A signing round was started in the current attempt (never a second one: the drivers'
    /// own records would refuse it, and its peers have moved on).
    sign_tried: bool,
    /// Every proposal this node approved for this duty, in any attempt (guide section 8: an
    /// aggregate from another attempt completes the duty only over one of these).
    approved: Vec<Vec<u8>>,
}

impl LiveSession {
    fn new(duty: Duty, session: Session, approved: Vec<Vec<u8>>) -> LiveSession {
        let stage = session.stage();
        let attempt = session.attempt();
        LiveSession {
            duty,
            session,
            proposal: None,
            acked: false,
            nacked: false,
            signature: None,
            dist_acked: false,
            ready_seen: BTreeSet::new(),
            ticks_in_stage: 0,
            last_stage: stage,
            last_attempt: attempt,
            proposal_frame: None,
            early_acks: BTreeMap::new(),
            sign_tried: false,
            approved,
        }
    }

    fn approve(&mut self, proposal: &[u8]) {
        if !self.approved.iter().any(|p| p == proposal) {
            self.approved.push(proposal.to_vec());
        }
    }
}

/// A member's signed approval of a mint proposal this node's own policy rejected (R10a): the
/// leader's signed proposal and the approval naming it. Drained by the serve loop, which
/// excludes the approver and, if the policy allows, reports it (check 9, kind 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintApproval {
    pub approver: u16,
    pub proposal: SignedFrame,
    pub approval: SignedFrame,
}

/// How far ahead of its own attempt a member follows a `Propose` (guide section 8).
pub const MAX_ATTEMPT_CATCH_UP: u32 = 16;

/// Frames forwarded already (their hashes), remembered up to this many.
const MAX_FORWARDED: usize = 65536;
/// Accusations waiting for the collector, and rejected mints remembered, at most.
const MAX_INBOX: usize = 1024;
/// Duties whose next attempt is remembered, at most.
const MAX_FLOORS: usize = 65536;

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// What one [`Coordinator::step`] did (for the serve heartbeat + tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StepReport {
    pub opened: usize,
    pub proposed: usize,
    pub acked: usize,
    pub nacked: usize,
    pub signed: usize,
    pub completed: usize,
    pub requeued: usize,
    pub abandoned: usize,
    /// Always 0. A peer's announcement no longer settles a duty on its own: a verified
    /// aggregate goes through `complete`, and anything else waits for reconciliation.
    pub resolved: usize,
}

/// Drives every in-flight duty's [`Session`] over a [`SessionTransport`], one `step` per serve
/// tick: pump the inbox, open sessions for newly ready duties, then advance each session
/// (propose / verify / sign / distribute / complete / timeout-retry).
///
/// `sign(leg, message, signers, attempt)` runs the threshold crypto. `signers` is the
/// session's **canonical ACK set** — only members that independently justified the payload
/// (C.5) take part — and `attempt` namespaces the round's mesh frames so a retry cannot
/// ingest the failed attempt's messages. `complete(duty, proposal, signature)` performs the
/// leg's submission — the **accepted proposal** is passed because a release submitter needs
/// the proposed unsigned tx blob (decoded from it), not just the aggregate (emit the mint
/// `RelayPayload`; `gateway_submit_transfer` a release).
///
/// `verify(leg, message, signature)` checks an aggregate against the group key this node
/// loaded itself. Mesh authentication only proves which member sent a `Signature`, not that
/// the bytes are a threshold signature, so nothing is stored or acted on until this passes.
pub struct Coordinator<P, Sign, Complete>
where
    P: ProposalPolicy,
    Sign: FnMut(Leg, &[u8], &[u16], u32) -> Result<Vec<u8>, String>,
    Complete: FnMut(&Duty, &[u8], &[u8]) -> ExecOutcome,
{
    pub committee: CommitteeView,
    pub self_index: u16,
    pub policy: P,
    verify: Box<dyn Fn(Leg, &[u8], &[u8]) -> bool>,
    pub sign: Sign,
    pub complete: Complete,
    /// Ticks a session may sit in one stage before `on_timeout` rotates the leader.
    pub stage_timeout_ticks: u32,
    /// Steps to let ACKs settle after reaching `Sign` before reading the canonical signer
    /// set. ACKs are broadcast and drive runs after pump, so after one full step every live
    /// node holds the same ACK set — and therefore feeds the **same** participant set to the
    /// scheme driver, whose mesh barrier waits on exactly those peers. Must be ≥ 1 in a real
    /// mesh; tests with a synchronous bus can use 0.
    pub sign_settle_steps: u32,
    /// Rotation-ack signatures seen on the mesh, drained by the service loop.
    ///
    /// These are not session traffic: they carry the acknowledged fact's own hash as
    /// `payload_hash`, so no session ever claims them and `pump_inbox` would otherwise
    /// drop them as belonging to an unopened session. Held as `(fact hash, body)`.
    pub rotation_ack_inbox: Vec<([u8; 32], Vec<u8>)>,
    live: BTreeMap<[u8; 32], LiveSession>,
    /// The round each member, this one included, last said it runs next.
    ready: BTreeMap<u16, ReadyWord>,
    /// This node's steps so far, to tell how old a [`ReadyWord`] is.
    steps: u64,
    /// Session frames that some peers missed, re-sent to just those peers every step.
    resend: Vec<Resend>,
    /// Why signing is held, if it is (see [`crate::solvency::SolvencyGuard`]). While held,
    /// no session is opened and no signing round is run, on either leg: duties stay queued
    /// and proceed once the hold is lifted. Messages still flow, so a session already open
    /// keeps its place and simply times out and requeues if the hold outlasts it.
    pub hold: Option<String>,
    /// When new sessions may open (see [`OpenGate`]). `None` opens them on any step.
    pub open_gate: Option<OpenGate>,
    /// Why this node stopped signing, if it did (guide 7.5): proof that it signed two versions
    /// of one message, a heartbeat of another process on its seat, or its bond forfeited on
    /// chain. Unlike `hold` it lasts until the process restarts, covers takeovers too, and the
    /// protection record refuses every claim from then on. Set with [`Self::stop_signing`].
    pub stop: Option<String>,
    /// Record before send (guide 7.1): proposals and approvals are claimed here first. Shared
    /// with the signing drivers, so stopping it silences them too.
    pub protection: Arc<Guard>,
    /// Second signed versions of a once-only message, proven to this node. Fed by every
    /// signed message received, forwarded ones included.
    detector: Detector,
    /// Proven conflicts for the serve loop to save and report (drained there).
    pub conflicts: Vec<Conflict>,
    /// Members proven faulty or slashed: excluded from every session, new ones included.
    pub faulty: BTreeSet<u16>,
    /// Hashes of frames already forwarded, oldest first (each is forwarded once).
    forwarded: BTreeSet<[u8; 32]>,
    forwarded_order: VecDeque<[u8; 32]>,
    /// The duplicate-instance watch (guide 7.3), if this node runs one. Heartbeats are sent
    /// every [`HEARTBEAT_EVERY_SECS`] while the mesh sends wire v2.
    pub instance: Option<InstanceWatch>,
    next_heartbeat: u64,
    /// No session opens, and nothing is proposed, approved or signed, before this time
    /// (seconds on `clock`): the startup quiet period (guide 7.4).
    pub quiet_until: Option<u64>,
    /// Seconds, for the quiet period and the instance watch. Wall clock unless a test sets it.
    pub clock: Box<dyn Fn() -> u64>,
    /// Accusations (`SlashAccuseSig`) received: `(sender, body)`, drained by the collector.
    pub accuse_inbox: Vec<(u16, Vec<u8>)>,
    /// `(session, attempt)` → the hash and signed frame of a mint proposal this node rejected.
    rejected_mints: BTreeMap<([u8; 32], u32), ([u8; 32], SignedFrame)>,
    mint_approvals_seen: BTreeSet<(u16, [u8; 32])>,
    /// Approvals of a rejected mint (R10a), drained by the serve loop.
    pub mint_approvals: Vec<MintApproval>,
    /// The first attempt a reopened session may use (guide section 8): one past the last
    /// attempt of a session removed before its duty was done. Never reuses an attempt.
    attempt_floor: BTreeMap<[u8; 32], u32>,
    /// What this node approved in a session it removed, carried into the reopened one.
    approved_before: BTreeMap<[u8; 32], Vec<Vec<u8>>>,
    /// Test builds only (`replay-heartbeat`, fault.rs).
    #[cfg(feature = "fault-injection")]
    replayer: crate::fault::Replayer,
    /// Planned signers this node dropped from a signing attempt because they agreed to it but
    /// never said they run the round, by committee index, and how often (shown on `/status`).
    pub dropped_not_ready: BTreeMap<u16, u64>,
}

/// Holds new sessions back until the chain crosses a block boundary every node shares.
///
/// A session's attempts run on its node's own step count, and an attempt only hears proposals
/// and ACKs for itself. Nodes that open a duty at different moments stay that far apart through
/// every requeue, because each cycle is the same length, and nothing pulls them back together:
/// six holders settled three, two and one attempts apart, none reached the threshold of four,
/// and a mint looped for half an hour. Opening only on a boundary starts every node's cycle
/// together, each time. A cycle that runs into the next boundary starts over there: a step takes
/// as long as its chain reads, so no boundary can be sure to come after every node's cycle, and
/// two groups of three that each sat out the other's boundary never met again (seen on BSC
/// testnet). Attempts are numbered from the boundary, so a message of an earlier cycle is not
/// taken for this one's, and the leaders come in a new order each time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenGate {
    every_blocks: u64,
    height: Option<u64>,
    boundary: Option<u64>,
}

impl OpenGate {
    pub fn new(every_blocks: u64) -> Self {
        OpenGate { every_blocks: every_blocks.max(1), height: None, boundary: None }
    }

    /// Blocks between boundaries for a committee: a whole cycle of attempts, plus a third so
    /// that a cycle ending a little late still ends before the next boundary.
    pub fn blocks_for(committee_size: usize, threshold: usize, stage_timeout_ticks: u32, poll_secs: u64, block_secs: u64) -> u64 {
        let attempts = committee_size.saturating_sub(threshold) as u64 + 1;
        let cycle_secs = attempts * u64::from(stage_timeout_ticks) * poll_secs;
        (cycle_secs * 4 / 3).div_ceil(block_secs.max(1)).max(2)
    }

    /// The tip as this node's daemon reports it. A height lower than one already seen is ignored.
    pub fn observe(&mut self, height: u64) {
        self.height = Some(self.height.map_or(height, |h| h.max(height)));
    }

    /// True while a boundary has passed that `crossed` has not reported yet.
    fn due(&self) -> bool {
        self.height.zip(self.boundary).is_some_and(|(h, b)| h / self.every_blocks > b)
    }

    /// True once per boundary crossed. The first height seen only sets the starting point:
    /// a node that has just started waits for the next boundary like everyone else.
    fn crossed(&mut self) -> bool {
        let Some(height) = self.height else { return false };
        let boundary = height / self.every_blocks;
        let crossed = self.boundary.is_some_and(|b| boundary > b);
        self.boundary = Some(boundary);
        crossed
    }

    /// The number of the first attempt at the boundary last crossed. A cycle has fewer
    /// attempts than the committee has members, so no two boundaries share a number.
    fn first_attempt(&self, committee_size: usize) -> u32 {
        (self.boundary.unwrap_or(0) * committee_size as u64) as u32
    }
}

/// A member's word that it runs this round next, and the step of this node it arrived in.
#[derive(Debug, Clone, Copy)]
struct ReadyWord {
    session: [u8; 32],
    attempt: u32,
    step: u64,
}

/// Steps a [`ReadyWord`] stays good for. A member repeats its word every step until it starts
/// the round, so one gone quiet longer has started it, stopped, or given it up.
const READY_STEPS: u64 = 2;

/// A session frame sent once (an ACK/NACK, the aggregate, a DistributeAck) that did not
/// reach every peer. A peer that misses one cannot count it, so the session would sit
/// until its stage timed out and churned to a new attempt; instead the frame is re-sent
/// to the peers that missed it each step, for as long as its attempt is current.
struct Resend {
    session: [u8; 32],
    what: &'static str,
    msg: WireMsg,
    peers: Vec<u16>,
}

/// Broadcast a session frame that is sent once, queueing a re-send for any peers that
/// did not get it (see [`Resend`]).
fn send_once<T: SessionTransport>(
    resend: &mut Vec<Resend>,
    net: &mut T,
    session: [u8; 32],
    what: &'static str,
    msg: &WireMsg,
) {
    if let Err(e) = net.broadcast(msg) {
        match e.undelivered_peers() {
            Some(peers) => {
                eprintln!("  mesh: session {what} {e}; re-sending to them every step");
                resend.push(Resend { session, what, msg: msg.clone(), peers });
            }
            // Not something a re-send fixes (the frame could not be signed, say). The
            // session's stage timeout is what recovers from it; say why it will be needed.
            None => eprintln!("  mesh: session {what} could not be sent: {e}"),
        }
    }
}

impl<P, Sign, Complete> Coordinator<P, Sign, Complete>
where
    P: ProposalPolicy,
    Sign: FnMut(Leg, &[u8], &[u16], u32) -> Result<Vec<u8>, String>,
    Complete: FnMut(&Duty, &[u8], &[u8]) -> ExecOutcome,
{
    pub fn new<V>(
        committee: CommitteeView,
        self_index: u16,
        policy: P,
        verify: V,
        sign: Sign,
        complete: Complete,
    ) -> Self
    where
        V: Fn(Leg, &[u8], &[u8]) -> bool + 'static,
    {
        Coordinator {
            committee,
            self_index,
            policy,
            verify: Box::new(verify),
            sign,
            complete,
            stage_timeout_ticks: 10,
            sign_settle_steps: 1,
            rotation_ack_inbox: Vec::new(),
            live: BTreeMap::new(),
            ready: BTreeMap::new(),
            steps: 0,
            resend: Vec::new(),
            hold: None,
            open_gate: None,
            stop: None,
            protection: Guard::new(Box::new(MemoryRecord::new())),
            detector: Detector::new(),
            conflicts: Vec::new(),
            faulty: BTreeSet::new(),
            forwarded: BTreeSet::new(),
            forwarded_order: VecDeque::new(),
            instance: None,
            next_heartbeat: 0,
            quiet_until: None,
            clock: Box::new(now_secs),
            accuse_inbox: Vec::new(),
            rejected_mints: BTreeMap::new(),
            mint_approvals_seen: BTreeSet::new(),
            mint_approvals: Vec::new(),
            #[cfg(feature = "fault-injection")]
            replayer: Default::default(),
            attempt_floor: BTreeMap::new(),
            approved_before: BTreeMap::new(),
            dropped_not_ready: BTreeMap::new(),
        }
    }

    /// Number of live (in-flight) sessions.
    pub fn live_count(&self) -> usize {
        self.live.len()
    }

    /// In the startup quiet period.
    pub fn quiet(&self) -> bool {
        self.quiet_until.is_some_and(|t| (self.clock)() < t)
    }

    /// Stop signing until the process restarts (guide 7.5). Every claim in the protection
    /// record is refused from now on, so no path that records before it sends can send.
    pub fn stop_signing(&mut self, why: &str) {
        if self.stop.is_none() {
            eprintln!("  SIGNING STOPPED: {why}. This node proposes, approves and signs nothing until it is restarted.");
            self.stop = Some(why.to_string());
        }
        self.protection.stop(why);
    }

    /// Proof that `c.accused` signed two versions of one once-only message (guide 7.8). Against
    /// this node: stop signing. Otherwise exclude the member from every session (live and new),
    /// show both messages to everyone, and keep the conflict for the serve loop. Happens in every
    /// slashing mode: only reporting depends on the mode.
    pub fn learn_conflict<T: SessionTransport>(&mut self, c: Conflict, net: &mut T) {
        if c.accused == self.self_index {
            self.stop_signing(&format!(
                "this node's key signed two different versions of one message (check {})",
                c.check
            ));
            return;
        }
        let leg = match c.leg {
            Leg::Pevm => "Pevm",
            Leg::Pgw => "Pgw",
        };
        eprintln!(
            "  EQUIVOCATION: member {} signed two different {leg}-leg messages for one slot (check {})",
            c.accused, c.check
        );
        self.exclude(c.accused, "proven to have signed two versions of one message");
        self.forward(&c.first, net);
        self.forward(&c.second, net);
        self.conflicts.push(c);
    }

    /// Exclude a member proven faulty from every live session and every new one (guide 7.8),
    /// without forwarding anything (a bad share, an approval of a rejected mint, a slashed seat).
    pub fn exclude(&mut self, member: u16, why: &str) {
        if member == self.self_index || usize::from(member) >= self.committee.members.len() {
            return;
        }
        if self.faulty.insert(member) {
            eprintln!("  excluding member {member} from every session: {why}");
        }
        for live in self.live.values_mut() {
            live.session.exclude_running(usize::from(member));
        }
    }

    /// Members whose bond is forfeited on chain: excluded; if this node is one, it stops.
    pub fn exclude_slashed(&mut self, members: &[u16]) {
        for &m in members {
            if m == self.self_index {
                self.stop_signing("this node's bridge bond is forfeited on chain");
            } else if !self.faulty.contains(&m) {
                self.exclude(m, "its bridge bond is forfeited on chain");
            }
        }
    }

    /// Send another member's signed frame to everyone, once (wire v2 only). It travels with the
    /// inner message's session header and this node as sender; only the inner signature counts.
    fn forward<T: SessionTransport>(&mut self, frame: &SignedFrame, net: &mut T) {
        if !net.sends_v2() {
            return;
        }
        let Some(inner) = frame.msg() else { return };
        let bytes = frame.wire_bytes();
        let h = sha256(&bytes);
        if !self.forwarded.insert(h) {
            return;
        }
        self.forwarded_order.push_back(h);
        while self.forwarded_order.len() > MAX_FORWARDED {
            if let Some(old) = self.forwarded_order.pop_front() {
                self.forwarded.remove(&old);
            }
        }
        let m = WireMsg { from: self.self_index, body: SessionMsg::Forward(bytes), ..inner };
        crate::wire::note_send_failure("forward", net.broadcast(&m));
    }

    /// Broadcast this process's heartbeat when one is due (guide 7.3).
    fn heartbeat<T: SessionTransport>(&mut self, net: &mut T) {
        let Some(id) = self.instance.as_ref().map(InstanceWatch::own_id) else { return };
        let now = (self.clock)();
        if !net.sends_v2() || now < self.next_heartbeat {
            return;
        }
        self.next_heartbeat = now + HEARTBEAT_EVERY_SECS;
        let m = WireMsg {
            leg: Leg::Pgw,
            epoch: self.committee.epoch,
            payload_hash: heartbeat_session(),
            // Stamped with this clock: only a heartbeat sent since a process started proves
            // another runs its seat (instance.rs).
            attempt: crate::instance::heartbeat_stamp(now),
            from: self.self_index,
            body: SessionMsg::Probe(id),
        };
        crate::wire::note_send_failure("heartbeat", net.broadcast(&m));
    }

    /// Test builds only (`replay-heartbeat`): show every restarted member its earlier run's
    /// heartbeat. Sent past `forward`, which sends a frame once.
    #[cfg(feature = "fault-injection")]
    fn replay_heartbeats<T: SessionTransport>(&mut self, now: u64, net: &mut T) {
        if !crate::fault::process_plan().is_some_and(|p| p.replay_heartbeat) {
            return;
        }
        for (member, f) in self.replayer.due(now) {
            let Some(inner) = f.msg() else { continue };
            eprintln!("FAULT INJECTION: replaying an old heartbeat of member {member} (stamp {})", inner.attempt);
            let m = WireMsg { from: self.self_index, body: SessionMsg::Forward(f.wire_bytes()), ..inner };
            crate::wire::note_send_failure("replayed heartbeat", net.broadcast(&m));
        }
    }

    /// A signed message received, directly or forwarded: anything it proves is learnt.
    fn observe_signed<T: SessionTransport>(&mut self, msg: &WireMsg, frame: &SignedFrame, net: &mut T) {
        if let Some(c) = self.detector.observe(msg, frame) {
            self.learn_conflict(c, net);
        }
    }

    /// A conflict a signing or key-generation driver proved on its own mesh (R2, R7). Both
    /// frames go through this node's detector, so a conflict learnt again (from a peer's
    /// forward, or a second run) is acted on once.
    pub fn learn_from_driver<T: SessionTransport>(&mut self, c: Conflict, net: &mut T) {
        for f in [&c.first, &c.second] {
            if let Some(m) = f.msg() {
                self.observe_signed(&m, f, net);
            }
        }
    }

    /// A `Forward`: check the inner frame's own signature (strict v2), then use it as evidence
    /// only; it is never dispatched.
    fn on_forward<T: SessionTransport>(&mut self, inner: &[u8], net: &mut T) {
        let Some((msg, frame)) = net.verify_forwarded(inner) else { return };
        if let SessionMsg::Probe(id) = msg.body {
            let now = (self.clock)();
            let another = self.instance.as_ref().is_some_and(|w| {
                msg.payload_hash == heartbeat_session()
                    && w.proves_another_process(self.self_index, msg.from, id, msg.attempt, now)
            });
            // Test builds only: the drill sees the replay arrive, not just nothing happen.
            #[cfg(feature = "fault-injection")]
            if !another && msg.from == self.self_index && self.instance.as_ref().is_some_and(|w| w.own_id() != id) {
                eprintln!("  drill: an old heartbeat of this seat was shown to it (stamp {}, now {now}): not proof", msg.attempt);
            }
            if another {
                self.stop_signing("another process is running this seat (its signed heartbeat was shown to this node)");
            }
            return;
        }
        self.observe_signed(&msg, &frame, net);
    }

    /// A heartbeat: on alternation, show both signed heartbeats to everyone.
    fn on_probe<T: SessionTransport>(&mut self, msg: &WireMsg, id: [u8; 16], frame: Option<SignedFrame>, net: &mut T) {
        if msg.payload_hash != heartbeat_session() {
            return;
        }
        let now = (self.clock)();
        #[cfg(feature = "fault-injection")]
        self.replayer.note(msg.from, id, frame.as_ref());
        let Some(pair) = self.instance.as_mut().and_then(|w| w.observe(msg.from, id, frame, now)) else { return };
        eprintln!("  member {} runs two processes: showing both heartbeats to everyone", msg.from);
        for f in &pair {
            self.forward(f, net);
        }
    }

    /// One coordination step. Call once per serve tick, after the orchestrator ingested the
    /// watchers' events.
    ///
    /// Order matters: sessions are **opened before the inbox is pumped**, so a message that
    /// arrived in the same tick the duty became ready is routed, not dropped. (Found by
    /// simulation: with pump-first, nodes stepping after the leader dropped its first
    /// `Propose`+`Ack`; if the leader then reached `t+1` and left Consensus it never
    /// re-proposed, permanently orphaning the droppers.)
    pub fn step<T: SessionTransport>(
        &mut self,
        orch: &mut Orchestrator,
        net: &mut T,
    ) -> StepReport {
        let mut report = StepReport::default();
        self.steps += 1;
        let now = (self.clock)();
        if let Some(w) = self.instance.as_mut() {
            w.mark_started(now);
        }
        self.heartbeat(net);
        #[cfg(feature = "fault-injection")]
        self.replay_heartbeats(now, net);
        self.open_ready(orch, &mut report);
        self.pump_inbox(net, &mut report);
        self.resend_undelivered(net);
        self.drive_all(orch, net, &mut report);
        report
    }

    /// Re-send queued frames to the peers that missed them. A frame is dropped once all of
    /// them have it, or once its session is gone or has moved to another attempt (the
    /// frame belongs to an attempt nobody is running any more).
    fn resend_undelivered<T: SessionTransport>(&mut self, net: &mut T) {
        let live = &self.live;
        self.resend.retain_mut(|r| {
            let current = live
                .get(&r.session)
                .is_some_and(|l| l.session.attempt() == r.msg.attempt && !l.session.stage().is_terminal());
            if !current {
                return false;
            }
            let mut still = Vec::new();
            let mut last_err = None;
            for &peer in &r.peers {
                match net.send_to(peer, &r.msg) {
                    Ok(()) => {}
                    Err(e) => {
                        still.push(peer);
                        last_err = Some(e);
                    }
                }
            }
            if still.is_empty() {
                eprintln!("  mesh: session {} delivered to peers {:?} on re-send", r.what, r.peers);
                return false;
            }
            if let Some(e) = last_err.filter(|e| e.undelivered_peers().is_none()) {
                eprintln!("  mesh: session {} re-send gave up: {e}", r.what);
                return false;
            }
            r.peers = still;
            true
        });
    }

    // ---- 1) inbox ----------------------------------------------------------

    /// Route every queued inbound message into its session. Messages for a session this node
    /// has not opened (duty not yet observed locally) are dropped — the leader re-`Propose`s
    /// every tick while in Consensus, so laggards converge as soon as their watcher catches up.
    ///
    /// Every signed (wire v2) message is shown to the detector first, whatever happens to it
    /// next, so a second version of a once-only message is caught even when it is stale, out
    /// of stage, or for a session this node never opened.
    fn pump_inbox<T: SessionTransport>(&mut self, net: &mut T, report: &mut StepReport) {
        while let Ok(Some((msg, frame))) = net.poll_signed() {
            if let Some(f) = &frame {
                self.observe_signed(&msg, f, net);
            }
            match &msg.body {
                // Evidence only: never dispatched.
                SessionMsg::Forward(inner) => {
                    self.on_forward(inner, net);
                    continue;
                }
                SessionMsg::Probe(id) => {
                    self.on_probe(&msg, *id, frame, net);
                    continue;
                }
                SessionMsg::ProbeAnswer { .. } => continue,
                // Not session traffic: set aside for their collectors before the
                // unopened-session drop below would discard them.
                SessionMsg::SlashAccuseSig(body) => {
                    if self.accuse_inbox.len() < MAX_INBOX {
                        self.accuse_inbox.push((msg.from, body.clone()));
                    }
                    continue;
                }
                SessionMsg::RotationAckSig(body) => {
                    self.rotation_ack_inbox.push((msg.payload_hash, body.clone()));
                    continue;
                }
                SessionMsg::Ready => {
                    let word = ReadyWord { session: msg.payload_hash, attempt: msg.attempt, step: self.steps };
                    self.ready.insert(msg.from, word);
                    if let Some(live) = self.live.get_mut(&msg.payload_hash) {
                        Self::sync_attempt(live);
                        if msg.attempt == live.session.attempt() {
                            live.ready_seen.insert(msg.from);
                        }
                    }
                    continue;
                }
                _ => {}
            }
            let sk = msg.payload_hash;
            let Some(live) = self.live.get_mut(&sk) else {
                continue; // unopened session — benign drop (see doc above)
            };
            // Sync per-attempt local state BEFORE handling the message: the engine may have
            // retried (timeout in a previous drive, or a NACK storm applied earlier in this
            // very pump batch), and stale attempt-N state must never leak into attempt N+1 —
            // nor may a fresh attempt's ACK be clobbered by a later reset (the drive-start
            // sync alone had exactly that bug: pump ACKed the new leader's Propose, then
            // drive reset `acked`, and the node finished the round unable to complete).
            Self::sync_attempt(live);
            match &msg.body {
                // The ACK/NACK decision belongs to the policy (C.5), i.e. here.
                SessionMsg::Propose(proposal) => {
                    let proposal = proposal.clone();
                    self.on_propose(sk, &msg, frame, &proposal, net, report);
                }
                // Counted only if it names the proposal this node holds.
                SessionMsg::AckFor(hash) => {
                    let hash = *hash;
                    self.on_ack_for(sk, &msg, frame, hash, net);
                }
                // Never handed to the raw dispatcher: unverified bytes must not advance the
                // session.
                SessionMsg::Signature(bytes) => {
                    let bytes = bytes.clone();
                    self.on_signature(sk, &msg, &bytes);
                }
                // Everything else feeds the engine; stale/out-of-stage messages drop benignly.
                _ => {
                    let _ = apply(&mut live.session, &msg);
                }
            }
        }
    }

    /// Handle a leader `Propose`: verify against local observation, then broadcast + self-apply
    /// ACK or NACK exactly once per attempt.
    ///
    /// An approval is claimed in the protection record before it is sent (no record, no send),
    /// and names the proposal (`AckFor`) when the mesh sends wire v2. A proposal the policy
    /// rejects is shown to everyone (R8: a leader that sent another version to the others is
    /// proven by it; an honest proposal is two copies of one message and proves nothing), and
    /// a rejected mint is kept so approvals of it can be shown to the chain (R10a).
    fn on_propose<T: SessionTransport>(
        &mut self,
        sk: [u8; 32],
        msg: &WireMsg,
        frame: Option<SignedFrame>,
        proposal: &[u8],
        net: &mut T,
        report: &mut StepReport,
    ) {
        if self.stop.is_some() || self.quiet() {
            return;
        }
        let v2 = net.sends_v2();
        let me = self.self_index;
        let open_gate = self.open_gate;
        let Some(live) = self.live.get_mut(&sk) else { return };
        // Catch-up (guide section 8): the leader of a later attempt, not too far ahead, is
        // followed there. A member that missed an exclusion or a timeout the others saw would
        // otherwise sit in an attempt nobody runs. Only a member that has not approved anything
        // in its attempt: one that did may be in the signer set its peers derived, and they
        // may be waiting for it in that attempt's round.
        //
        // Not under the open gate, which already brings members out of step back together at
        // each boundary: with both, sessions reached Sign at more scattered moments, a member
        // re-named its next round after its signers had started the one it named before, and
        // rounds failed (`members_out_of_step_meet_at_the_next_boundary_however_slow_a_step_is`,
        // "duties seen apart", seed 28). A member that missed an exclusion there waits for the
        // next boundary instead.
        let current = live.session.attempt();
        if open_gate.is_none()
            && live.session.stage() == Stage::Consensus
            && !live.acked
            && msg.attempt > current
            && msg.attempt - current <= MAX_ATTEMPT_CATCH_UP
            && live.signature.is_none()
            && Self::catch_up(&mut live.session, msg.attempt, usize::from(msg.from))
        {
            Self::sync_attempt(live);
        }
        if live.session.stage() != Stage::Consensus
            || msg.attempt != live.session.attempt()
            || live.acked
            || live.nacked
        {
            return; // wrong stage / stale attempt / already answered
        }
        // Only the current deterministic leader's proposal is considered.
        if usize::from(msg.from) != live.session.leader() {
            return;
        }
        let hash = sha256(proposal);
        let attempt = live.session.attempt();
        let mut show = None;
        match self.policy.verify(&live.duty, proposal) {
            ProposalVerdict::Accept => {
                let slot = Slot::new(live.duty.leg(), sk, attempt, Kind::Approve);
                if !may_send(&*self.protection, &slot, &hash, "approval") {
                    return; // silent: no record, no send
                }
                live.proposal = Some(proposal.to_vec());
                live.proposal_frame = frame;
                live.acked = true;
                live.approve(proposal);
                let body = if v2 { SessionMsg::AckFor(hash) } else { SessionMsg::Ack };
                let m = Self::msg_for(&live.session, me, body);
                send_once(&mut self.resend, net, sk, "ACK", &m);
                let _ = apply(&mut live.session, &m); // count own ACK locally
                report.acked += 1;
            }
            ProposalVerdict::Reject(reason) => {
                live.nacked = true;
                let m = Self::msg_for(&live.session, me, SessionMsg::Nack(reason));
                send_once(&mut self.resend, net, sk, "NACK", &m);
                let _ = apply(&mut live.session, &m);
                report.nacked += 1;
                if let Some(f) = frame {
                    if matches!(live.duty, Duty::Mint(_)) && self.rejected_mints.len() < MAX_INBOX {
                        self.rejected_mints.entry((sk, attempt)).or_insert((hash, f.clone()));
                    }
                    live.proposal_frame = Some(f.clone());
                    show = Some(f);
                }
            }
            // Silent: re-verified on the leader's next re-Propose (see the enum doc).
            ProposalVerdict::Abstain => return,
        }
        let early = std::mem::take(&mut live.early_acks);
        if let Some(f) = show {
            self.forward(&f, net);
        }
        // Approvals that came before the proposal are judged against it now.
        for (_, (m, f)) in early {
            if let SessionMsg::AckFor(h) = m.body {
                self.on_ack_for(sk, &m, f, h, net);
            }
        }
    }

    /// Follow the leader of a later attempt. First as the timeouts this node has not had yet
    /// would have taken it there, each blaming its attempt's leader as its peers' timeouts did,
    /// so its exclusions, and so its signer sets, stay the same as theirs; failing that, with
    /// no blame, as after an exclusion. Taken only if `leader` leads `attempt` that way.
    fn catch_up(session: &mut Session, attempt: u32, leader: usize) -> bool {
        let mut timed_out = session.clone();
        while timed_out.attempt() < attempt && !timed_out.stage().is_terminal() {
            if timed_out.on_timeout().is_err() {
                break;
            }
        }
        if timed_out.attempt() == attempt && !timed_out.stage().is_terminal() && timed_out.leader() == leader {
            *session = timed_out;
            return true;
        }
        session.leader_for(attempt) == Some(leader) && session.advance_to(attempt)
    }

    /// A named approval (guide 7.8 step 4). Counted only if it names the proposal this node
    /// holds for the attempt. One naming another proposal is not counted: the leader's proposal
    /// and the approval are shown to everyone, so members holding the approver's other approval
    /// (R9), or the leader's other proposal (R8), have proof. An approval of a mint this node
    /// rejected is kept for R10a.
    fn on_ack_for<T: SessionTransport>(
        &mut self,
        sk: [u8; 32],
        msg: &WireMsg,
        frame: Option<SignedFrame>,
        hash: [u8; 32],
        net: &mut T,
    ) {
        let Some(live) = self.live.get_mut(&sk) else { return };
        if msg.attempt != live.session.attempt() {
            return; // another attempt's: the dispatcher would drop it too
        }
        if let (Some((rejected, proposal)), Some(approval)) = (self.rejected_mints.get(&(sk, msg.attempt)), &frame) {
            if *rejected == hash && self.mint_approvals_seen.insert((msg.from, hash)) {
                eprintln!("  member {} approved a mint proposal this node rejected", msg.from);
                self.mint_approvals.push(MintApproval {
                    approver: msg.from,
                    proposal: proposal.clone(),
                    approval: approval.clone(),
                });
            }
        }
        let mut show = Vec::new();
        match &live.proposal {
            Some(p) if sha256(p) == hash => {
                let _ = apply(&mut live.session, msg);
            }
            Some(_) => {
                eprintln!(
                    "  member {} approved another proposal than the one this node holds for attempt {}: not counted",
                    msg.from, msg.attempt
                );
                show.extend(live.proposal_frame.clone());
                show.extend(frame);
            }
            // A member that rejected the proposal never signs; the count only keeps its
            // session in step with the others'.
            None if live.nacked => {
                let _ = apply(&mut live.session, msg);
            }
            None => {
                live.early_acks.entry(msg.from).or_insert((msg.clone(), frame));
            }
        }
        for f in show {
            self.forward(&f, net);
        }
    }

    /// A distributed aggregate lets members outside the signing set complete too, but only
    /// once it verifies against a proposal this node accepted itself: the one of this attempt,
    /// or (guide section 8) one it approved in an earlier attempt of this duty.
    fn on_signature(&mut self, sk: [u8; 32], msg: &WireMsg, bytes: &[u8]) {
        if usize::from(msg.from) >= self.committee.members.len() {
            return;
        }
        let Some(live) = self.live.get_mut(&sk) else { return };
        if live.signature.is_some() {
            return;
        }
        let leg = live.duty.leg();
        if msg.attempt == live.session.attempt() && live.acked && !live.nacked {
            if let Some(proposal) = &live.proposal {
                let message = self.policy.signing_message(&live.duty, proposal);
                if (self.verify)(leg, &message, bytes) {
                    live.signature = Some(bytes.to_vec());
                    let _ = live.session.signature_ready(bytes.to_vec());
                }
            }
            return;
        }
        let policy = &self.policy;
        let verify = &self.verify;
        let duty = &live.duty;
        let found = live
            .approved
            .iter()
            .find(|p| verify(leg, &policy.signing_message(duty, p), bytes))
            .cloned();
        if let Some(proposal) = found {
            live.proposal = Some(proposal);
            live.acked = true;
            live.nacked = false;
            live.signature = Some(bytes.to_vec());
            let _ = live.session.signature_ready(bytes.to_vec());
        }
    }

    // ---- 2) open sessions for ready duties ---------------------------------

    fn open_ready(&mut self, orch: &mut Orchestrator, report: &mut StepReport) {
        // A stopped node takes on nothing, takeovers included; in the quiet period nothing
        // opens either (guide 7.4, 7.5).
        if self.stop.is_some() || self.quiet() {
            return;
        }
        let mut first_attempt = 0;
        if let Some(g) = self.open_gate.as_mut() {
            // A member that has just said it runs a round next may not leave it yet.
            if g.boundary.is_none() {
                g.crossed();
            }
            if !g.due() || Self::word_out(&self.ready, self.self_index, self.steps).is_some() {
                return;
            }
            g.crossed();
            first_attempt = g.first_attempt(self.committee.size());
            // What is still unsigned starts over with everyone else (see [`OpenGate`]).
            let (floor, before) = (&mut self.attempt_floor, &mut self.approved_before);
            self.live.retain(|sk, l| {
                let keep = l.signature.is_some();
                if !keep {
                    orch.requeue(&l.duty.key());
                    report.requeued += 1;
                    Self::note_removed(floor, before, *sk, l, false);
                }
                keep
            });
        }
        let ready: Vec<Duty> = orch.ready().into_iter().cloned().collect();
        for duty in ready {
            // Held: mints and releases wait in the orchestrator. A takeover cancel never
            // does: it moves no value, and a hold is exactly when a takeover must not slip
            // through.
            if self.hold.is_some() && !matches!(duty, Duty::Takeover(_)) {
                continue;
            }
            let key = duty.key();
            let sk = session_key(duty.leg(), self.committee.epoch, &key);
            if self.live.contains_key(&sk) {
                continue;
            }
            // Every node screens actionability locally (consensus-shared inputs) so an
            // unactionable duty never opens a session on any node — see the trait doc.
            match self.policy.actionable(&duty) {
                Ok(()) => {}
                Err(BuildError::Unactionable(_)) => {
                    orch.mark_done(&key);
                    report.abandoned += 1;
                    continue;
                }
                Err(BuildError::Transient(_)) => continue, // stay Pending, retry when next allowed
            }
            // payload is filled by the leader at propose time; the engine only needs the
            // coordination key (payload_hash = sk) to agree on identity + leader.
            let Ok(mut session) = Session::start_at(
                &self.committee,
                duty.leg(),
                Vec::new(),
                sk,
                self.self_index as usize,
                first_attempt,
            ) else {
                continue; // below threshold — leave Pending, retry next epoch/committee
            };
            // A reopened duty never reuses an attempt (guide section 8): the members that took
            // part in it recorded what they sent in it, and would refuse to send again.
            if let Some(&floor) = self.attempt_floor.get(&sk) {
                session.advance_to(floor);
            }
            // Every new session leaves out the members proven faulty.
            for &m in &self.faulty {
                session.exclude(usize::from(m));
            }
            if session.stage().is_terminal() {
                continue; // too few members left: stays Pending
            }
            orch.mark_in_flight(&key);
            let approved = self.approved_before.remove(&sk).unwrap_or_default();
            self.live.insert(sk, LiveSession::new(duty, session, approved));
            report.opened += 1;
        }
    }

    /// The round this member said it runs next, while its signers may still act on that.
    fn word_out(ready: &BTreeMap<u16, ReadyWord>, me: u16, steps: u64) -> Option<[u8; 32]> {
        ready.get(&me).filter(|w| w.step + READY_STEPS >= steps).map(|w| w.session)
    }

    // ---- 3) drive every live session ---------------------------------------

    fn drive_all<T: SessionTransport>(
        &mut self,
        orch: &mut Orchestrator,
        net: &mut T,
        report: &mut StepReport,
    ) {
        // A stopped node proposes, approves, signs and announces nothing more.
        if self.stop.is_some() {
            return;
        }
        let quiet = self.quiet();
        let v2 = net.sends_v2();
        let mut finished: Vec<[u8; 32]> = Vec::new();
        // A round blocks this node until it ends, so it must not start one whose other signers
        // are about to start another: each would wait at its own barrier for members blocked
        // in the other. The order of the map is shared, but which sessions are ready is not:
        // every node steps on its own clock, and one that saw a session's last ACK a step
        // later went on to the next session (seen on BSC testnet: two members in each of two
        // rounds, for ten minutes). So a signer says which round it runs next, and starts it
        // only once all its signers have said the same.
        let settle = self.sign_settle_steps;
        let hold = self.hold.is_some();
        let me = self.self_index;
        // The rounds this node could run: session, attempt, signers, steps in this stage.
        let runnable: Vec<([u8; 32], u32, Vec<u16>, u32)> = self
            .live
            .iter()
            .filter(|(_, l)| {
                l.session.stage() == Stage::Sign
                    && l.signature.is_none()
                    && l.acked
                    && !l.sign_tried
                    && !quiet
                    && (!hold || matches!(l.duty, Duty::Takeover(_)))
            })
            .filter_map(|(sk, l)| {
                let signers = l.session.canonical_signers().filter(|s| s.contains(&me))?;
                let ticks = if l.session.stage() == l.last_stage { l.ticks_in_stage } else { 0 };
                Some((*sk, l.session.attempt(), signers, ticks))
            })
            .collect();
        let said = |ready: &BTreeMap<u16, ReadyWord>, m: u16, sk: &[u8; 32], attempt: u32| {
            ready.get(&m).is_some_and(|w| {
                w.session == *sk && w.attempt == attempt && w.step + READY_STEPS >= self.steps
            })
        };
        let agreed = |ready: &BTreeMap<u16, ReadyWord>, r: &([u8; 32], u32, Vec<u16>, u32)| {
            r.3 >= settle && r.2.iter().all(|&m| said(ready, m, &r.0, r.1))
        };
        // Keep to the round this node named, if its signers all agree on it: they may have
        // started it already. Otherwise name the first, in the order all nodes share.
        let mut next = runnable.iter().find(|r| agreed(&self.ready, r));
        let mut turn = next.map(|r| r.0);
        if next.is_none() {
            next = runnable.first();
            // No new word for an attempt this node is about to leave: it leaves once the last
            // one is too old for the others to start on.
            let leaving = self.open_gate.as_ref().is_some_and(OpenGate::due);
            if let Some(r) = next.filter(|r| !leaving && r.3 < self.stage_timeout_ticks) {
                let word = ReadyWord { session: r.0, attempt: r.1, step: self.steps };
                self.ready.insert(me, word);
                if let Some(l) = self.live.get_mut(&r.0) {
                    l.ready_seen.insert(me);
                }
                let m = Self::msg_for(&self.live[&r.0].session, me, SessionMsg::Ready);
                // Repeated every step until the round starts, so a lost copy is replaced.
                crate::wire::note_send_failure("session ready", net.broadcast(&m));
                turn = agreed(&self.ready, r).then_some(r.0);
            }
        }
        // A round that waits for another's turn is not stuck: its stage clock stands still.
        let next = next.map(|r| r.0);
        let in_line = |sk: &[u8; 32]| Some(*sk) != next && runnable.iter().any(|r| r.0 == *sk);
        if let Some(sk) = turn {
            // Should the round fail, it starts again only on everyone's new word.
            self.ready.retain(|_, w| w.session != sk);
        }

        let word_out = Self::word_out(&self.ready, me, self.steps);
        for (sk, live) in self.live.iter_mut() {
            // Reset per-attempt local state after an engine retry (fresh leader, re-verify).
            // Idempotent with the pump-side sync — this catches retries that happened with
            // no inbound traffic (e.g. this node's own timeout).
            Self::sync_attempt(live);

            // Stage-change detection happens BEFORE the arms so `ticks_in_stage` is a true
            // "steps spent in the current stage". (Detecting it only after the arms let a
            // session that advanced during this step's pump inherit the previous stage's
            // count — which would skip the Sign settle delay entirely.)
            if live.session.stage() != live.last_stage {
                live.last_stage = live.session.stage();
                live.ticks_in_stage = 0;
            }

            // Repeated every step until the round has a signature. Members move to a new
            // attempt each on its own clock, a few steps apart, and one that gets there late
            // dropped the first copies as belonging to an attempt it was not in yet: without
            // the leader's proposal it cannot ACK, and without the others' ACKs it cannot reach
            // the threshold, so the attempt failed for it alone. (The leader's proposal is
            // already repeated in Consensus, below.)
            if live.signature.is_none() && matches!(live.session.stage(), Stage::Consensus | Stage::Sign) {
                if live.session.is_leader() && live.session.stage() == Stage::Sign {
                    if let Some(p) = live.proposal.clone() {
                        let m = Self::msg_for(&live.session, self.self_index, SessionMsg::Propose(p));
                        crate::wire::note_send_failure("session propose", net.broadcast(&m));
                    }
                }
                if live.acked && !live.nacked {
                    if let Some(p) = &live.proposal {
                        let body = if v2 { SessionMsg::AckFor(sha256(p)) } else { SessionMsg::Ack };
                        let m = Self::msg_for(&live.session, self.self_index, body);
                        crate::wire::note_send_failure("session ACK", net.broadcast(&m));
                    }
                }
            }

            match live.session.stage() {
                Stage::Consensus => {
                    // Straggler catch-up: a verified aggregate arrived before this node saw
                    // enough ACKs to leave Consensus. It accepted the proposal itself, so it
                    // completes like any signer rather than recording Done unsubmitted.
                    if live.signature.is_some() {
                        Self::complete_verified(&mut self.complete, live, orch, report);
                        finished.push(*sk);
                        continue;
                    }
                    if live.session.is_leader() && !live.nacked && !quiet {
                        // Build once per attempt; re-broadcast every tick so laggards converge.
                        // The proposal is recorded before it is first sent, and a leader that
                        // recorded one for this attempt (before a restart, say) sends that one
                        // again: one proposal per attempt, ever (R8).
                        if live.proposal.is_none() {
                            let slot = Slot::new(live.duty.leg(), *sk, live.session.attempt(), Kind::Propose);
                            match self.protection.recorded(&slot) {
                                Ok(Some(recorded)) => live.proposal = Some(recorded),
                                Ok(None) => match self.policy.build(&live.duty) {
                                    Ok(p) => match self.protection.claim(&slot, &p) {
                                        Ok(c) if c.may_send() => live.proposal = Some(p),
                                        Ok(crate::protection::Claim::Conflict { recorded }) => {
                                            live.proposal = Some(recorded)
                                        }
                                        Ok(_) => {}
                                        Err(e) => eprintln!(
                                            "  not proposing in attempt {}: the protection record refused: {}",
                                            live.session.attempt(),
                                            e.0
                                        ),
                                    },
                                    Err(BuildError::Unactionable(_)) => {
                                        orch.mark_done(&live.duty.key());
                                        finished.push(*sk);
                                        report.abandoned += 1;
                                        continue;
                                    }
                                    Err(BuildError::Transient(_)) => {} // timeout path handles it
                                },
                                Err(e) => eprintln!(
                                    "  not proposing in attempt {}: the protection record cannot be read: {}",
                                    live.session.attempt(),
                                    e.0
                                ),
                            }
                        }
                        if let Some(p) = live.proposal.clone() {
                            let m = Self::msg_for(
                                &live.session,
                                self.self_index,
                                SessionMsg::Propose(p.clone()),
                            );
                            // Re-broadcast every tick while in Consensus, so a lost copy
                            // is replaced by the next one.
                            crate::wire::note_send_failure("session propose", net.broadcast(&m));
                            report.proposed += 1;
                            let hash = sha256(&p);
                            let slot = Slot::new(live.duty.leg(), *sk, live.session.attempt(), Kind::Approve);
                            if !live.acked && may_send(&*self.protection, &slot, &hash, "approval") {
                                // The leader's own build passed its own policy by construction.
                                live.acked = true;
                                live.approve(&p);
                                let body = if v2 { SessionMsg::AckFor(hash) } else { SessionMsg::Ack };
                                let a = Self::msg_for(&live.session, self.self_index, body);
                                send_once(&mut self.resend, net, *sk, "ACK", &a);
                                let _ = apply(&mut live.session, &a);
                                report.acked += 1;
                            }
                        }
                    }
                }
                Stage::Sign => {
                    // Only members that accepted the proposal participate in signing (C.5).
                    // Gated on: (a) the ACK-settle delay, so every node derives the SAME
                    // canonical participant set (its peers' barriers wait on exactly that
                    // set); and (b) one signing round per step, the one all its signers have
                    // agreed to run next (`turn`) — the scheme drivers are blocking and bind a per-leg mesh
                    // port, so fanning out over several duties at once would have nodes
                    // waiting on each other's barriers.
                    if live.signature.is_none()
                        && live.acked
                        && !live.sign_tried
                        && !quiet
                        && (self.hold.is_none() || matches!(live.duty, Duty::Takeover(_)))
                        && turn == Some(*sk)
                        && live.ticks_in_stage >= self.sign_settle_steps
                    {
                        if let (Some(p), Some(signers)) =
                            (live.proposal.clone(), live.session.canonical_signers())
                        {
                            // A node outside the canonical set does not run the round; the
                            // set's members produce the aggregate and distribute it.
                            if signers.contains(&self.self_index) {
                                let message = self.policy.signing_message(&live.duty, &p);
                                let attempt = live.session.attempt();
                                live.sign_tried = true;
                                match (self.sign)(live.duty.leg(), &message, &signers, attempt) {
                                    Ok(sig) if (self.verify)(live.duty.leg(), &message, &sig) => {
                                        live.signature = Some(sig.clone());
                                        report.signed += 1;
                                        // The first canonical signer distributes; it is always a
                                        // participant, unlike the leader, which may sit outside the
                                        // set. Everyone advances locally so a lost broadcast costs
                                        // only the laggards.
                                        if signers.first() == Some(&self.self_index) {
                                            let m = Self::msg_for(
                                                &live.session,
                                                self.self_index,
                                                SessionMsg::Signature(sig.clone()),
                                            );
                                            send_once(&mut self.resend, net, *sk, "signature", &m);
                                        }
                                        let _ = live.session.signature_ready(sig);
                                    }
                                    // The stage timeout drives the retry; the log says why it
                                    // will be needed (a peer the round could not reach, say).
                                    Ok(_) => eprintln!(
                                        "  signing round for attempt {attempt}: the aggregate does not verify under the group key"
                                    ),
                                    Err(e) => eprintln!("  signing round for attempt {attempt} failed: {e}"),
                                }
                            }
                        }
                    }
                }
                Stage::Distribute => {
                    if !live.dist_acked {
                        live.dist_acked = true;
                        let m =
                            Self::msg_for(&live.session, self.self_index, SessionMsg::DistributeAck);
                        send_once(&mut self.resend, net, *sk, "DistributeAck", &m);
                        let _ = apply(&mut live.session, &m);
                    }
                }
                Stage::Finalize => {
                    Self::complete_verified(&mut self.complete, live, orch, report);
                    finished.push(*sk);
                }
                Stage::Finalized | Stage::Aborted => {
                    finished.push(*sk);
                }
            }

            // Timeout bookkeeping: a session stuck in one stage rotates its leader — unless
            // it already holds a verified aggregate, in which case a retry could only churn:
            // complete instead. (Covers a straggler stranded in Distribute after its peers
            // finalized — their DistributeAcks were dropped while it was still behind.) A
            // session an arm already completed this step is skipped so it never submits twice.
            if finished.contains(sk) {
                // completed above; only the Aborted requeue below still applies
            } else if live.session.stage() == live.last_stage {
                if !in_line(sk) {
                    live.ticks_in_stage += 1;
                }
                if live.ticks_in_stage >= self.stage_timeout_ticks
                    && word_out != Some(*sk)
                    && !live.session.stage().is_terminal()
                {
                    if live.signature.is_some() {
                        Self::complete_verified(&mut self.complete, live, orch, report);
                        finished.push(*sk);
                    } else {
                        // Planned signers that agreed but never said they run the round would
                        // be picked again on every attempt: drop them. Only when some did say
                        // so — if none did, this node is the one cut off, or held.
                        let not_ready: Vec<u16> = match live.session.canonical_signers() {
                            Some(signers) if live.session.stage() == Stage::Sign => {
                                let quiet: Vec<u16> =
                                    signers.iter().copied().filter(|m| !live.ready_seen.contains(m)).collect();
                                if quiet.len() < signers.len() { quiet } else { Vec::new() }
                            }
                            _ => Vec::new(),
                        };
                        if not_ready.is_empty() {
                            let _ = live.session.on_timeout();
                        } else {
                            eprintln!(
                                "  signing attempt {}: members {not_ready:?} agreed to sign but never said they were ready; retrying without them",
                                live.session.attempt()
                            );
                            for &m in &not_ready {
                                *self.dropped_not_ready.entry(m).or_default() += 1;
                            }
                            let quiet: Vec<usize> = not_ready.iter().map(|&m| usize::from(m)).collect();
                            let _ = live.session.on_sign_timeout(&quiet);
                        }
                        live.ticks_in_stage = 0;
                    }
                }
            } else {
                // The arms advanced the stage this step (e.g. Sign → Distribute).
                live.last_stage = live.session.stage();
                live.ticks_in_stage = 0;
            }

            if live.session.stage() == Stage::Aborted {
                orch.requeue(&live.duty.key());
                report.requeued += 1;
                if !finished.contains(sk) {
                    finished.push(*sk);
                }
            }
        }

        for sk in finished {
            if let Some(l) = self.live.remove(&sk) {
                let done = orch.status(&l.duty.key()) == Some(DutyStatus::Done);
                Self::note_removed(&mut self.attempt_floor, &mut self.approved_before, sk, &l, done);
                self.rejected_mints.retain(|(s, _), _| *s != sk);
            }
        }
    }

    /// A session leaves `live`. If its duty is not done, a reopened session starts past the
    /// attempts this one used and keeps what this node approved in them (guide section 8).
    fn note_removed(
        floor: &mut BTreeMap<[u8; 32], u32>,
        approved_before: &mut BTreeMap<[u8; 32], Vec<Vec<u8>>>,
        sk: [u8; 32],
        live: &LiveSession,
        done: bool,
    ) {
        if done {
            floor.remove(&sk);
            approved_before.remove(&sk);
            return;
        }
        let next = live.session.attempt().saturating_add(1);
        let f = floor.entry(sk).or_insert(next);
        *f = (*f).max(next);
        if !live.approved.is_empty() {
            approved_before.insert(sk, live.approved.clone());
        }
        while floor.len() > MAX_FLOORS {
            let Some(old) = floor.keys().next().copied() else { break };
            floor.remove(&old);
            approved_before.remove(&old);
        }
    }

    /// Hand a verified aggregate to `complete`. Done is recorded only when the leg reports
    /// the payload durably handed off; a node that never accepted the proposal itself has
    /// nothing to submit and leaves the duty to on-chain reconciliation.
    fn complete_verified(
        complete: &mut Complete,
        live: &mut LiveSession,
        orch: &mut Orchestrator,
        report: &mut StepReport,
    ) {
        let key = live.duty.key();
        let outcome = match (&live.proposal, &live.signature) {
            (Some(proposal), Some(sig)) if live.acked && !live.nacked => {
                complete(&live.duty, proposal, sig)
            }
            _ => ExecOutcome::Retry,
        };
        match outcome {
            ExecOutcome::Submitted => {
                let _ = live.session.finalize();
                orch.mark_done(&key);
                report.completed += 1;
            }
            ExecOutcome::Retry => {
                orch.requeue(&key);
                report.requeued += 1;
            }
            ExecOutcome::Abandon => {
                orch.mark_done(&key);
                report.abandoned += 1;
            }
        }
    }

    /// Reset per-attempt local state when the engine's attempt counter moved past ours
    /// (a retry happened: fresh leader, so re-verify, re-ack, re-sign). Idempotent; called
    /// from both the pump (before handling any message) and the drive (for retries with no
    /// inbound traffic), so per-attempt state is always synced *before* it is read or written.
    fn sync_attempt(live: &mut LiveSession) {
        if live.session.attempt() != live.last_attempt {
            live.last_attempt = live.session.attempt();
            live.proposal = None;
            live.acked = false;
            live.nacked = false;
            live.signature = None;
            live.dist_acked = false;
            live.proposal_frame = None;
            live.early_acks.clear();
            live.sign_tried = false;
            // A new attempt starts its stage clock over, even if it is back in the stage the
            // last one was in by now (an exclusion mid-Sign moves to the next attempt, whose
            // ACKs can bring it back to Sign within one pump): otherwise its settle delay is
            // skipped and the member starts the round before its signers.
            live.ticks_in_stage = 0;
            live.last_stage = live.session.stage();
            live.ready_seen.clear();
        }
    }

    /// A wire message stamped with a session's current identity.
    fn msg_for(session: &Session, from: u16, body: SessionMsg) -> WireMsg {
        let id = session.id();
        WireMsg {
            leg: id.leg,
            epoch: id.epoch,
            payload_hash: id.payload_hash,
            attempt: id.attempt,
            from,
            body,
        }
    }
}

// ============================================================================
// SHA-256 (std-only, for session_key naming only — see doc above)
// ============================================================================

/// FIPS 180-4 SHA-256. In-crate so the default (std-only) build needs no hash dependency;
/// pinned by the NIST "abc" vector in tests. Names sessions, and hashes what slashing
/// evidence commits to (wire key ids, approvals, evidence roots), where consensus
/// recomputes the same SHA-256 and the shared vectors pin both.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    // Padding: 0x80, zeros, 64-bit big-endian bit length.
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, c) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes(c.try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

// ============================================================================
// test support (shared with release_policy tests)
// ============================================================================

/// In-process multi-node harness: a [`Bus`] of per-node inbound queues whose
/// [`NodeNet`] endpoints implement [`SessionTransport`] (broadcast delivers to every *other*
/// node, like the real mesh — never to self). Used by this module's tests and by
/// `release_policy`'s multi-node tests.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::rc::Rc;

    pub(crate) fn committee(n: usize, t: usize) -> CommitteeView {
        CommitteeView {
            epoch: 2,
            height: 240,
            members: (0..n).map(|i| [i as u8; 32]).collect(),
            signer_keys: Vec::new(),
            member_ips: Vec::new(),
            member_x25519: Vec::new(),
            daemon_self_index: None,
            threshold: t,
            round_height: 0,
        }
    }

    #[derive(Clone)]
    pub(crate) struct Bus {
        queues: Rc<RefCell<Vec<VecDeque<Vec<u8>>>>>,
        /// `(from, to, kind)` frames the recipient turns away once each (its queue was
        /// full at that moment), reported to the sender as undelivered. See [`kind_of`].
        pub(crate) refuse_once: Rc<RefCell<std::collections::BTreeSet<(usize, usize, u8)>>>,
        /// Wire v2: every frame carries a mock signature by its sending seat, receivers get
        /// the signed frame with each message, and forwarded frames can be checked.
        v2: bool,
        /// A second process running this seat, if any: it has the last queue, and gets
        /// every frame sent to the seat.
        twin: Option<usize>,
        /// Every message sent: `(sending process, message)`; the twin is process `n`.
        pub(crate) sent: Rc<RefCell<Vec<(usize, WireMsg)>>>,
    }

    /// A message kind, for [`Bus::refuse_first`].
    pub(crate) fn kind_of(body: &SessionMsg) -> u8 {
        match body {
            SessionMsg::Ack => 1,
            SessionMsg::Signature(_) => 2,
            SessionMsg::DistributeAck => 3,
            SessionMsg::Nack(_) => 4,
            SessionMsg::AckFor(_) => 1,
            _ => 0,
        }
    }

    /// The key id every mock v2 frame carries.
    pub(crate) const MOCK_KEY_ID: [u8; 8] = [7; 8];

    /// A mock v2 signature: only `seat` produces it (in these tests), and anyone checks it.
    pub(crate) fn mock_wire_sig(seat: u16, canonical: &[u8]) -> crate::wire_auth::MsgSig {
        let mut b = b"MOCK_WIRE_SIG".to_vec();
        b.extend_from_slice(&seat.to_le_bytes());
        b.extend_from_slice(canonical);
        let h = sha256(&b);
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&h);
        sig[32..].copy_from_slice(&sha256(&h));
        sig
    }

    /// `msg` as `seat` would sign it in wire v2.
    pub(crate) fn mock_frame(seat: u16, msg: &WireMsg) -> SignedFrame {
        let canonical = msg.encode();
        SignedFrame { sig: mock_wire_sig(seat, &canonical), canonical, key_id: MOCK_KEY_ID }
    }

    /// A signed `canonical ‖ sig` checked against the seat its header names.
    pub(crate) fn mock_verify_frame(bytes: &[u8]) -> Option<(WireMsg, SignedFrame)> {
        let (canonical, sig) = crate::wire_auth::split_signed(bytes)?;
        let msg = WireMsg::decode(canonical).ok()?;
        (mock_wire_sig(msg.from, canonical) == sig)
            .then(|| (msg, SignedFrame { canonical: canonical.to_vec(), sig, key_id: MOCK_KEY_ID }))
    }

    pub(crate) struct NodeNet {
        bus: Bus,
        /// The seat this process signs as.
        index: usize,
        /// The queue it reads (its seat's, or the twin's).
        queue: usize,
    }
    impl Bus {
        pub(crate) fn new(n: usize) -> Bus {
            Bus {
                queues: Rc::new(RefCell::new(vec![VecDeque::new(); n])),
                refuse_once: Rc::new(RefCell::new(std::collections::BTreeSet::new())),
                v2: false,
                twin: None,
                sent: Rc::new(RefCell::new(Vec::new())),
            }
        }
        /// A wire-v2 bus.
        pub(crate) fn new_v2(n: usize) -> Bus {
            Bus { v2: true, ..Bus::new(n) }
        }
        /// A wire-v2 bus where a second process also runs seat `seat`.
        pub(crate) fn with_twin(n: usize, seat: usize) -> Bus {
            let bus = Bus::new_v2(n);
            bus.queues.borrow_mut().push(VecDeque::new());
            Bus { twin: Some(seat), ..bus }
        }
        fn seats(&self) -> usize {
            self.queues.borrow().len() - usize::from(self.twin.is_some())
        }
        /// Make `to` turn away the first frame of `kind` from `from`.
        pub(crate) fn refuse_first(&self, from: usize, to: usize, kind: u8) {
            self.refuse_once.borrow_mut().insert((from, to, kind));
        }
        fn refused(&self, from: usize, to: usize, msg: &WireMsg) -> bool {
            self.refuse_once.borrow_mut().remove(&(from, to, kind_of(&msg.body)))
        }
        pub(crate) fn node(&self, index: usize) -> NodeNet {
            NodeNet { bus: self.clone(), index, queue: index }
        }
        /// The second process of the twinned seat.
        pub(crate) fn twin_node(&self) -> NodeNet {
            let seat = self.twin.expect("a bus with a twin");
            NodeNet { bus: self.clone(), index: seat, queue: self.seats() }
        }
        /// Messages process `process` sent, in order.
        pub(crate) fn sent_by(&self, process: usize) -> Vec<WireMsg> {
            self.sent.borrow().iter().filter(|(p, _)| *p == process).map(|(_, m)| m.clone()).collect()
        }
        fn deliver(&self, seat: usize, bytes: &[u8]) {
            let mut q = self.queues.borrow_mut();
            q[seat].push_back(bytes.to_vec());
            if self.twin == Some(seat) {
                let last = q.len() - 1;
                q[last].push_back(bytes.to_vec());
            }
        }
    }
    impl NodeNet {
        fn bytes(&self, msg: &WireMsg) -> Vec<u8> {
            if self.bus.v2 {
                mock_frame(self.index as u16, msg).wire_bytes()
            } else {
                msg.encode()
            }
        }
    }
    impl SessionTransport for NodeNet {
        fn broadcast(&mut self, msg: &WireMsg) -> Result<(), crate::wire::MeshError> {
            self.bus.sent.borrow_mut().push((self.queue, msg.clone()));
            let bytes = self.bytes(msg);
            let n = self.bus.seats();
            let mut failed = Vec::new();
            for i in (0..n).filter(|&i| i != self.index) {
                if self.bus.refused(self.index, i, msg) {
                    failed.push((i as u16, "queue full".to_string()));
                } else {
                    self.bus.deliver(i, &bytes);
                }
            }
            if failed.is_empty() { Ok(()) } else { Err(crate::wire::MeshError::Undelivered(failed)) }
        }
        fn send_to(&mut self, peer: u16, msg: &WireMsg) -> Result<(), crate::wire::MeshError> {
            self.bus.sent.borrow_mut().push((self.queue, msg.clone()));
            if self.bus.refused(self.index, peer as usize, msg) {
                return Err(crate::wire::MeshError::Undelivered(vec![(peer, "queue full".into())]));
            }
            let bytes = self.bytes(msg);
            self.bus.deliver(peer as usize, &bytes);
            Ok(())
        }
        fn poll(&mut self) -> Result<Option<WireMsg>, crate::wire::MeshError> {
            Ok(self.poll_signed()?.map(|(m, _)| m))
        }
        fn poll_signed(&mut self) -> Result<Option<(WireMsg, Option<SignedFrame>)>, crate::wire::MeshError> {
            loop {
                let next = self.bus.queues.borrow_mut()[self.queue].pop_front();
                let Some(b) = next else { return Ok(None) };
                if !self.bus.v2 {
                    return Ok(Some((WireMsg::decode(&b).expect("decode"), None)));
                }
                // A frame whose signature does not match its sender is dropped, as the mesh would.
                if let Some((m, f)) = mock_verify_frame(&b) {
                    return Ok(Some((m, Some(f))));
                }
            }
        }
        fn verify_forwarded(&self, inner: &[u8]) -> Option<(WireMsg, SignedFrame)> {
            if self.bus.v2 { mock_verify_frame(inner) } else { None }
        }
        fn sends_v2(&self) -> bool {
            self.bus.v2
        }
    }

    /// A deterministic mock threshold signature: every honest node computes the same bytes
    /// for the same message (as the real aggregate would be). Asserts the invariant the real
    /// drivers depend on — the participant set is non-empty and the caller is in it.
    pub(crate) fn mock_sign(
        _leg: Leg,
        message: &[u8],
        signers: &[u16],
        _attempt: u32,
    ) -> Result<Vec<u8>, String> {
        assert!(!signers.is_empty(), "signing round must have a participant set");
        let d = sha256(message);
        let mut sig = Vec::with_capacity(64);
        sig.extend_from_slice(&d);
        sig.extend_from_slice(&d);
        Ok(sig)
    }

    /// The group-key check matching [`mock_sign`]: accepts exactly what it would produce.
    pub(crate) fn mock_verify(leg: Leg, message: &[u8], sig: &[u8]) -> bool {
        mock_sign(leg, message, &[0], 0).map(|s| s == sig).unwrap_or(false)
    }
}

// ============================================================================
// tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::test_support::{committee, mock_sign, mock_verify, Bus, NodeNet};
    use super::*;
    use crate::chain_registry::ChainId;
    use crate::watch::MintEvent;
    use std::cell::RefCell;
    use std::rc::Rc;

    // ---- sha256 / session_key ----------------------------------------------

    #[test]
    fn sha256_matches_the_nist_abc_vector() {
        let d = sha256(b"abc");
        let expect = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(d, expect);
        // Multi-block input exercises the padding/loop paths.
        let long = sha256(&[0xabu8; 200]);
        assert_ne!(long, sha256(&[0xabu8; 199]));
    }

    #[test]
    fn session_key_is_deterministic_and_input_sensitive() {
        let key = DutyKey { kind: DutyKind::Mint, id: [7u8; 32] , sub: 0};
        let a = session_key(Leg::Pevm, 2, &key);
        assert_eq!(a, session_key(Leg::Pevm, 2, &key), "same inputs, same key (all nodes agree)");
        // Two duties from the same transaction must not share a session.
        assert_ne!(
            a,
            session_key(Leg::Pevm, 2, &DutyKey { kind: DutyKind::Mint, id: [7u8; 32], sub: 1 }),
            "sub must be part of the session identity"
        );
        assert_ne!(a, session_key(Leg::Pgw, 2, &key), "leg-namespaced (S14)");
        assert_ne!(a, session_key(Leg::Pevm, 3, &key), "epoch-bound");
        assert_ne!(
            a,
            session_key(Leg::Pevm, 2, &DutyKey { kind: DutyKind::Release, id: [7u8; 32] , sub: 0}),
            "kind-namespaced"
        );
        assert_ne!(
            a,
            session_key(Leg::Pevm, 2, &DutyKey { kind: DutyKind::Mint, id: [8u8; 32] , sub: 0}),
            "id-sensitive"
        );
    }

    // ---- multi-node harness (Bus/NodeNet/committee/mock_sign in test_support) ----

    fn mint_ev(amount: u128) -> MintEvent {
        MintEvent { beldex_txid: [0x11; 32], output_index: 0, dst_chain: ChainId(1), to: [0x22; 20], amount }
    }

    fn contracts() -> BTreeMap<u64, [u8; 20]> {
        let mut m = BTreeMap::new();
        m.insert(1u64, [0x33u8; 20]);
        m
    }

    type TestCoordinator = Coordinator<
        MintPolicy,
        fn(Leg, &[u8], &[u16], u32) -> Result<Vec<u8>, String>,
        Box<dyn FnMut(&Duty, &[u8], &[u8]) -> ExecOutcome>,
    >;

    /// One node = a coordinator + its orchestrator + its transport + a completion log.
    struct Node {
        coord: TestCoordinator,
        orch: Orchestrator,
        net: NodeNet,
        completions: Rc<RefCell<Vec<(DutyKey, Vec<u8>)>>>,
    }

    fn make_node(n: usize, t: usize, index: usize, bus: &Bus) -> Node {
        let completions: Rc<RefCell<Vec<(DutyKey, Vec<u8>)>>> = Rc::new(RefCell::new(Vec::new()));
        let log = completions.clone();
        let mut coord = Coordinator::new(
            committee(n, t),
            index as u16,
            MintPolicy { contracts: contracts() },
            mock_verify,
            mock_sign as fn(Leg, &[u8], &[u16], u32) -> Result<Vec<u8>, String>,
            Box::new(move |d: &Duty, _proposal: &[u8], sig: &[u8]| {
                log.borrow_mut().push((d.key(), sig.to_vec()));
                ExecOutcome::Submitted
            }) as Box<dyn FnMut(&Duty, &[u8], &[u8]) -> ExecOutcome>,
        );
        // The in-process bus delivers synchronously, so ACKs need no settle delay.
        coord.sign_settle_steps = 0;
        Node { coord, orch: Orchestrator::new(), net: bus.node(index), completions }
    }

    fn run_steps(nodes: &mut [Node], live: &[usize], steps: usize) {
        for _ in 0..steps {
            for &i in live {
                let node = &mut nodes[i];
                node.coord.step(&mut node.orch, &mut node.net);
            }
        }
    }

    #[test]
    fn forged_signature_announcements_never_settle_a_duty() {
        // Any authenticated member can put bytes in a `Signature`. Empty, malformed or
        // wrong-key aggregates, plus forged DistributeAcks, must neither complete nor
        // record Done — before the fix the straggler and timeout paths did both.
        for forged in [vec![], vec![0u8; 64], vec![0xab; 65]] {
            let bus = Bus::new(6);
            let mut node = make_node(6, 4, 0, &bus);
            node.orch.observe(Duty::Mint(mint_ev(1000)));
            node.coord.step(&mut node.orch, &mut node.net);
            let live = node.coord.live.values().next().expect("session opened");
            let mut msg = TestCoordinator::msg_for(&live.session, 1, SessionMsg::Signature(forged));
            bus.node(1).send_to(0, &msg).unwrap();
            msg.body = SessionMsg::DistributeAck;
            for from in 1..6u16 {
                msg.from = from;
                bus.node(from as usize).send_to(0, &msg).unwrap();
            }
            for _ in 0..30 {
                let r = node.coord.step(&mut node.orch, &mut node.net);
                assert_eq!(r.completed + r.resolved, 0);
            }
            assert!(node.completions.borrow().is_empty(), "nothing may be submitted");
            assert_eq!(node.orch.counts().2, 0, "a forged announcement must not record Done");
        }
    }

    #[test]
    fn a_verified_announcement_completes_through_the_leg() {
        // A straggler that accepted the proposal and then receives the real aggregate
        // submits it like any signer, and records Done only on the leg's say-so.
        for outcome in [ExecOutcome::Retry, ExecOutcome::Submitted] {
            let bus = Bus::new(6);
            let mut node = make_node(6, 4, 0, &bus);
            let log = node.completions.clone();
            node.coord.complete = Box::new(move |d: &Duty, _p: &[u8], sig: &[u8]| {
                log.borrow_mut().push((d.key(), sig.to_vec()));
                outcome
            });
            let duty = Duty::Mint(mint_ev(1000));
            node.orch.observe(duty.clone());
            node.coord.step(&mut node.orch, &mut node.net);
            let proposal = node.coord.policy.build(&duty).unwrap();
            let live = node.coord.live.values().next().unwrap();
            let leader = live.session.leader() as u16;
            let propose =
                TestCoordinator::msg_for(&live.session, leader, SessionMsg::Propose(proposal.clone()));
            let message = node.coord.policy.signing_message(&duty, &proposal);
            let aggregate = mock_sign(duty.leg(), &message, &[0], 0).unwrap();
            let announce = TestCoordinator::msg_for(&live.session, 1, SessionMsg::Signature(aggregate));
            if leader != 0 {
                bus.node(leader as usize).send_to(0, &propose).unwrap();
                node.coord.step(&mut node.orch, &mut node.net);
            }
            bus.node(1).send_to(0, &announce).unwrap();
            node.coord.step(&mut node.orch, &mut node.net);
            assert_eq!(node.completions.borrow().len(), 1, "the aggregate reached `complete`");
            match outcome {
                ExecOutcome::Submitted => assert_eq!(node.orch.counts(), (0, 0, 1)),
                _ => assert_eq!(node.orch.counts().2, 0, "a failed hand-off is retried"),
            }
        }
    }

    #[test]
    fn six_nodes_complete_a_mint_autonomously() {
        let (n, t) = (6, 4);
        let bus = Bus::new(n);
        let mut nodes: Vec<Node> = (0..n).map(|i| make_node(n, t, i, &bus)).collect();
        let all: Vec<usize> = (0..n).collect();

        // Every node's watcher observes the same finalized deposit.
        for node in &mut nodes {
            node.orch.observe(Duty::Mint(mint_ev(1000)));
        }
        run_steps(&mut nodes, &all, 12);

        // Every node completed the duty exactly once, with the identical signature.
        let mut sigs = Vec::new();
        for node in &nodes {
            let done = node.completions.borrow();
            assert_eq!(done.len(), 1, "each node completes exactly once");
            sigs.push(done[0].1.clone());
            assert_eq!(node.orch.counts(), (0, 0, 1), "duty is Done everywhere");
        }
        assert!(sigs.iter().all(|s| s == &sigs[0]), "all nodes hold the same aggregate");
        assert!(nodes.iter().all(|nd| nd.coord.live_count() == 0), "sessions cleaned up");
    }

    /// Node 5 turns away the first ACK and the first aggregate every peer sends it. Each is
    /// sent once per attempt, so before the re-send queue node 5 never counted the ACKs nor
    /// saw the signature: its stage timed out, it moved to a new attempt the others (long
    /// finished) never joined, and it never completed. Now the missed frames are re-sent
    /// the next step, node 5 holds the verified aggregate on the first attempt, and it
    /// completes with it. (Being behind, it still misses the others' DistributeAcks, which
    /// reach it out of stage and are dropped; the stage timeout completes a session that
    /// holds a verified aggregate, as for any straggler.)
    #[test]
    fn frames_a_peer_turned_away_are_resent_until_it_has_them() {
        let (n, t) = (6, 4);
        let bus = Bus::new(n);
        for from in 0..5 {
            bus.refuse_first(from, 5, super::test_support::kind_of(&SessionMsg::Ack));
            bus.refuse_first(from, 5, super::test_support::kind_of(&SessionMsg::Signature(vec![])));
        }
        let mut nodes: Vec<Node> = (0..n).map(|i| make_node(n, t, i, &bus)).collect();
        for node in &mut nodes {
            node.orch.observe(Duty::Mint(mint_ev(1000)));
        }
        let all: Vec<usize> = (0..n).collect();
        run_steps(&mut nodes, &all, 5);
        let straggler = nodes[5].coord.live.values().next().expect("node 5 still working");
        assert_eq!(straggler.session.attempt(), 0, "no retry was needed");
        assert!(straggler.signature.is_some(), "node 5 holds the verified aggregate");
        run_steps(&mut nodes, &all, 30);

        for (i, node) in nodes.iter().enumerate() {
            assert_eq!(node.completions.borrow().len(), 1, "node {i} completed");
            assert_eq!(node.orch.counts(), (0, 0, 1), "node {i}: duty Done");
            assert!(node.coord.resend.is_empty(), "node {i}: nothing left to re-send");
        }
        // Every ACK refusal fired; of the signature refusals only the distributor's could.
        let left: Vec<u8> = bus.refuse_once.borrow().iter().map(|(_, _, k)| *k).collect();
        assert_eq!(left, vec![2; 4], "all ACK refusals and the distributor's signature refusal fired");
    }

    /// While signing is held nothing is signed or submitted on any node, the duty is not
    /// lost, and once the hold is lifted it completes everywhere.
    #[test]
    fn a_hold_stops_signing_and_lifting_it_lets_the_duty_complete() {
        let (n, t) = (6, 4);
        let bus = Bus::new(n);
        let mut nodes: Vec<Node> = (0..n).map(|i| make_node(n, t, i, &bus)).collect();
        let all: Vec<usize> = (0..n).collect();
        for node in &mut nodes {
            node.coord.hold = Some("wBDX total supply exceeds the gateway's balance".into());
            node.orch.observe(Duty::Mint(mint_ev(1000)));
        }
        run_steps(&mut nodes, &all, 40); // long enough for any session to have timed out
        for node in &nodes {
            assert!(node.completions.borrow().is_empty(), "nothing signed while held");
            assert_eq!(node.coord.live_count(), 0, "no session opened while held");
            assert_eq!(node.orch.counts().2, 0, "and the duty is not marked done");
        }

        for node in &mut nodes {
            node.coord.hold = None;
        }
        run_steps(&mut nodes, &all, 12);
        for node in &nodes {
            assert_eq!(node.completions.borrow().len(), 1, "completed once the hold lifted");
            assert_eq!(node.orch.counts(), (0, 0, 1));
        }
    }

    /// A hold that arrives mid-session stops the signing round from running; the session
    /// times out and requeues, and the duty completes after the hold lifts.
    #[test]
    fn a_hold_arriving_mid_session_requeues_the_duty() {
        let (n, t) = (6, 4);
        let bus = Bus::new(n);
        let mut nodes: Vec<Node> = (0..n).map(|i| make_node(n, t, i, &bus)).collect();
        let all: Vec<usize> = (0..n).collect();
        for node in &mut nodes {
            node.coord.sign_settle_steps = 2; // keep the session in Sign for a few steps
            node.orch.observe(Duty::Mint(mint_ev(1000)));
        }
        run_steps(&mut nodes, &all, 1);
        assert!(nodes.iter().all(|nd| nd.coord.live_count() == 1), "sessions open");
        for node in &mut nodes {
            node.coord.hold = Some("held".into());
        }
        run_steps(&mut nodes, &all, 40);
        for node in &nodes {
            assert!(node.completions.borrow().is_empty(), "no signature produced while held");
            assert_eq!(node.orch.counts().2, 0);
        }
        for node in &mut nodes {
            node.coord.hold = None;
        }
        run_steps(&mut nodes, &all, 20);
        for node in &nodes {
            assert_eq!(node.completions.borrow().len(), 1);
            assert_eq!(node.orch.counts(), (0, 0, 1));
        }
    }

    #[test]
    fn a_mismatched_observer_nacks_and_never_submits() {
        let (n, t) = (6, 4);
        let bus = Bus::new(n);
        let mut nodes: Vec<Node> = (0..n).map(|i| make_node(n, t, i, &bus)).collect();
        let all: Vec<usize> = (0..n).collect();

        // Five nodes saw amount 1000; node 5's (corrupted) view says 999. Same txid → same
        // duty key → same session; its C.5 rebuild differs from the leader's proposal.
        for node in nodes.iter_mut().take(5) {
            node.orch.observe(Duty::Mint(mint_ev(1000)));
        }
        nodes[5].orch.observe(Duty::Mint(mint_ev(999)));
        // Enough steps even if the dissenter happens to lead attempt 0 (NACK storm → the
        // engine rotates to a fresh leader, who proposes the honest preimage).
        run_steps(&mut nodes, &all, 12);

        // The five agreeing nodes complete; the dissenter never signs or submits.
        for node in nodes.iter().take(5) {
            assert_eq!(node.completions.borrow().len(), 1);
        }
        assert_eq!(
            nodes[5].completions.borrow().len(),
            0,
            "a NACKer must not submit a payload it disputed"
        );
        // The dissenter cannot check the aggregate against a proposal it rejected, so it
        // does not record Done on the peers' word; settlement reconciliation retires it.
        assert_eq!(nodes[5].orch.counts().2, 0);
    }

    #[test]
    fn leader_failure_rotates_deterministically_and_completes() {
        let (n, t) = (6, 4);
        let bus = Bus::new(n);
        let mut nodes: Vec<Node> = (0..n).map(|i| make_node(n, t, i, &bus)).collect();

        for node in &mut nodes {
            node.orch.observe(Duty::Mint(mint_ev(1000)));
            node.coord.stage_timeout_ticks = 3; // fail fast in the test
        }
        // Who leads this session? (Deterministic — read it off a probe.)
        let key = Duty::Mint(mint_ev(1000)).key();
        let sk = session_key(Leg::Pevm, 2, &key);
        let probe = Session::start(&committee(n, t), Leg::Pevm, Vec::new(), sk, 0).unwrap();
        let dead = probe.leader();

        // The leader is down: everyone else opens the session, hears nothing, times out,
        // rotates to the same fresh leader, and completes without the dead node.
        let live: Vec<usize> = (0..n).filter(|&i| i != dead).collect();
        run_steps(&mut nodes, &live, 16);

        for &i in &live {
            assert_eq!(
                nodes[i].completions.borrow().len(),
                1,
                "node {i} should complete after failover"
            );
            assert_eq!(nodes[i].orch.counts(), (0, 0, 1));
        }
        assert_eq!(nodes[dead].completions.borrow().len(), 0);
    }

    /// Six holders that saw a duty three, two and one attempts apart, as on the devnet.
    fn staggered_holders(timeout: u32, bus: &Bus, n: usize, t: usize) -> Vec<Node> {
        (0..n)
            .map(|i| {
                let mut node = make_node(n, t, i, bus);
                node.coord.stage_timeout_ticks = timeout;
                node
            })
            .collect()
    }

    /// One step per tick for each node, each seeing the duty at `seen[i]`; `height` gives the tip.
    fn run_staggered(nodes: &mut [Node], seen: &[usize], live: &[usize], ticks: usize, height: impl Fn(usize) -> u64) {
        for tick in 0..ticks {
            for &i in live {
                let node = &mut nodes[i];
                if tick == seen[i] {
                    node.orch.observe(Duty::Mint(mint_ev(1000)));
                }
                if let Some(g) = node.coord.open_gate.as_mut() {
                    g.observe(height(tick));
                }
                node.coord.step(&mut node.orch, &mut node.net);
            }
        }
    }

    #[test]
    fn holders_one_attempt_apart_meet_by_following_the_later_leader() {
        // What the gate is for. Each group is an attempt ahead of the next, so before catch-up
        // at most three of the six ever answered the same proposal, and every cycle ended as
        // the last one did (the split never healed). Without the gate, a member that has not
        // approved anything now follows the leader of a later attempt (guide section 8), and
        // the groups meet.
        let (n, t, timeout) = (6, 4, 4);
        let bus = Bus::new(n);
        let mut nodes = staggered_holders(timeout, &bus, n, t);
        let seen = [0, 0, 0, 4, 4, 8];
        let all: Vec<usize> = (0..n).collect();
        run_staggered(&mut nodes, &seen, &all, 600, |_| 0);
        // The last holder saw the duty after the others had signed it: it approved nothing
        // the aggregate could be checked against, so on-chain reconciliation settles it there.
        let done = nodes.iter().filter(|nd| nd.completions.borrow().len() == 1).count();
        assert!(done >= t, "the duty was signed: {done} holders completed it");
    }

    #[test]
    fn a_shared_block_boundary_brings_split_holders_together() {
        let (n, t, timeout) = (6, 4, 4);
        let bus = Bus::new(n);
        let mut nodes = staggered_holders(timeout, &bus, n, t);
        let every = OpenGate::blocks_for(n, t, timeout, 5, 30);
        assert_eq!(every, 3, "60s of attempts and a third, in 30s blocks");
        for node in &mut nodes {
            node.coord.open_gate = Some(OpenGate::new(every));
        }
        let seen = [0, 0, 0, 4, 4, 8];
        let all: Vec<usize> = (0..n).collect();
        // 5s ticks, 30s blocks: the third block is the first boundary.
        run_staggered(&mut nodes, &seen, &all, 30, |tick| tick as u64 / 6);
        for (i, node) in nodes.iter().enumerate() {
            assert_eq!(node.completions.borrow().len(), 1, "node {i} completed");
            assert_eq!(node.orch.counts(), (0, 0, 1));
        }
    }

    #[test]
    fn the_gate_recovers_with_a_dead_holder_and_a_late_one() {
        // A holder down, whichever it is, and two that saw the duty just after a boundary: the
        // three on time cannot reach four, and all five meet at the next boundary.
        let (n, t, timeout) = (6, 4, 4);
        for dead in 0..n {
            let bus = Bus::new(n);
            let mut nodes = staggered_holders(timeout, &bus, n, t);
            for node in &mut nodes {
                node.coord.open_gate = Some(OpenGate::new(3));
            }
            let mut seen = [0; 6];
            seen[(dead + 1) % n] = 19;
            seen[(dead + 2) % n] = 19;
            let live: Vec<usize> = (0..n).filter(|&i| i != dead).collect();
            run_staggered(&mut nodes, &seen, &live, 90, |tick| tick as u64 / 6);
            for &i in &live {
                assert_eq!(nodes[i].orch.counts().2, 1, "node {i} finished with holder {dead} down");
            }
        }
    }

    #[test]
    fn the_gate_opens_once_per_boundary_and_never_on_the_first_height() {
        let mut g = OpenGate::new(3);
        assert!(!g.crossed(), "no height yet");
        g.observe(100);
        assert!(!g.crossed(), "a node that just started waits for the next boundary");
        g.observe(101);
        assert!(!g.crossed());
        g.observe(102);
        assert!(g.crossed(), "102 is a boundary");
        assert!(!g.crossed(), "only once");
        g.observe(101);
        assert!(!g.crossed(), "a lower reading changes nothing");
        g.observe(109);
        assert!(g.crossed(), "boundaries skipped while busy still count");
    }

    #[test]
    fn the_boundary_is_longer_than_a_cycle_at_every_committee_size() {
        // Devnet: 6 of 4, 4 ticks of 5s. Mainnet: 20 of 14, the default 10 ticks of 5s.
        assert_eq!(OpenGate::blocks_for(6, 4, 4, 5, 30), 3);
        assert_eq!(OpenGate::blocks_for(20, 14, 10, 5, 30), 16);
        assert_eq!(OpenGate::blocks_for(1, 1, 1, 1, 30), 2, "never every block");
    }

    #[test]
    fn unactionable_mint_is_abandoned_not_retried_forever() {
        let (n, t) = (6, 4);
        let bus = Bus::new(n);
        let mut nodes: Vec<Node> = (0..n).map(|i| make_node(n, t, i, &bus)).collect();
        let all: Vec<usize> = (0..n).collect();

        // Chain 999 has no registered contract → the actionability screen (which every node
        // runs against the shared registry before opening a session) abandons it everywhere —
        // no session, no proposal, no waiting on a leader that could never build one.
        let ev = MintEvent { beldex_txid: [0x44; 32], output_index: 0, dst_chain: ChainId(999), to: [0x22; 20], amount: 5 };
        for node in &mut nodes {
            node.orch.observe(Duty::Mint(ev.clone()));
        }
        run_steps(&mut nodes, &all, 4);

        for node in &nodes {
            assert_eq!(node.completions.borrow().len(), 0, "nothing submitted");
            assert_eq!(node.coord.live_count(), 0, "no session was ever opened");
            let (pending, in_flight, done) = node.orch.counts();
            assert_eq!(
                (pending, in_flight, done),
                (0, 0, 1),
                "recorded Done — never retried, never stuck"
            );
        }
    }

    #[test]
    fn signing_participants_are_the_canonical_ack_set_agreed_by_all_nodes() {
        let (n, t) = (6, 4);
        let bus = Bus::new(n);
        // Record what participant set + attempt each node fed the scheme driver.
        let seen: Rc<RefCell<Vec<(usize, Vec<u16>, u32)>>> = Rc::new(RefCell::new(Vec::new()));

        struct Rec {
            coord: Coordinator<
                MintPolicy,
                Box<dyn FnMut(Leg, &[u8], &[u16], u32) -> Result<Vec<u8>, String>>,
                Box<dyn FnMut(&Duty, &[u8], &[u8]) -> ExecOutcome>,
            >,
            orch: Orchestrator,
            net: NodeNet,
        }

        let mut nodes: Vec<Rec> = (0..n)
            .map(|i| {
                let log = seen.clone();
                let mut coord = Coordinator::new(
                    committee(n, t),
                    i as u16,
                    MintPolicy { contracts: contracts() },
                    |_l: Leg, m: &[u8], sig: &[u8]| sha256(m).as_slice() == sig,
                    Box::new(move |_l: Leg, m: &[u8], s: &[u16], a: u32| {
                        log.borrow_mut().push((i, s.to_vec(), a));
                        Ok(sha256(m).to_vec())
                    })
                        as Box<dyn FnMut(Leg, &[u8], &[u16], u32) -> Result<Vec<u8>, String>>,
                    Box::new(|_d: &Duty, _p: &[u8], _s: &[u8]| ExecOutcome::Submitted)
                        as Box<dyn FnMut(&Duty, &[u8], &[u8]) -> ExecOutcome>,
                );
                // No settle delay: `canonical_signers` now withholds the set until it is
                // provably final (session.rs), so correctness no longer depends on a
                // timing guess. This used to need 2 and still deadlocked for some leaders.
                coord.sign_settle_steps = 0;
                Rec { coord, orch: Orchestrator::new(), net: bus.node(i) }
            })
            .collect();

        for nd in &mut nodes {
            nd.orch.observe(Duty::Mint(mint_ev(1000)));
        }
        for _ in 0..24 {
            for nd in &mut nodes {
                nd.coord.step(&mut nd.orch, &mut nd.net);
            }
        }

        let rounds = seen.borrow();
        assert!(!rounds.is_empty(), "some node ran a signing round");
        // Exactly `threshold` participants, ascending, and identical across every node that
        // signed — the real mesh barrier waits on exactly this set, so any divergence would
        // deadlock the round.
        let (_, first_set, _) = &rounds[0];
        assert_eq!(first_set.len(), t, "canonical set is exactly `threshold` members");
        assert!(first_set.windows(2).all(|w| w[0] < w[1]), "ascending committee order");
        for (node, set, attempt) in rounds.iter() {
            assert_eq!(set, first_set, "node {node} disagreed on the participant set");
            assert_eq!(*attempt, 0, "no retry happened, so attempt stays 0");
            assert!(set.contains(&(*node as u16)), "a node only signs if it is in the set");
        }
    }

    /// Two duties in flight whose signer sets differ: node 0 rejects mint A (its view of the
    /// amount differs), so A's signers are 1..=4 while B's are 0..=3. A signing round blocks
    /// at a barrier until all its signers join, so the duties must be signed one after the
    /// other in the order every node shares. The member that signs only the later one must
    /// not start it before the earlier one is done. Before, it skipped straight to the later
    /// one: on a real mesh it then waited at that barrier for members busy in the earlier
    /// round while they waited for it, and both rounds timed out (devnet: a takeover's EVM and
    /// gateway completes stalled for half an hour).
    #[test]
    fn a_member_outside_the_first_round_waits_instead_of_starting_another() {
        let (n, t) = (6, 4);
        let bus = Bus::new(n);
        // (step, node, signing message) per round started; (step, node, duty) per completion.
        let rounds: Rc<RefCell<Vec<(usize, usize, Vec<u8>)>>> = Rc::new(RefCell::new(Vec::new()));
        let completions: Rc<RefCell<Vec<(usize, usize, DutyKey)>>> = Rc::new(RefCell::new(Vec::new()));
        let step_no = Rc::new(RefCell::new(0usize));

        struct Rec {
            coord: Coordinator<
                MintPolicy,
                Box<dyn FnMut(Leg, &[u8], &[u16], u32) -> Result<Vec<u8>, String>>,
                Box<dyn FnMut(&Duty, &[u8], &[u8]) -> ExecOutcome>,
            >,
            orch: Orchestrator,
            net: NodeNet,
        }

        let mut nodes: Vec<Rec> = (0..n)
            .map(|i| {
                let (log, at) = (rounds.clone(), step_no.clone());
                let (done, at2) = (completions.clone(), step_no.clone());
                let mut coord = Coordinator::new(
                    committee(n, t),
                    i as u16,
                    MintPolicy { contracts: contracts() },
                    |_l: Leg, m: &[u8], sig: &[u8]| sha256(m).as_slice() == sig,
                    Box::new(move |_l: Leg, m: &[u8], _s: &[u16], _a: u32| {
                        log.borrow_mut().push((*at.borrow(), i, m.to_vec()));
                        Ok(sha256(m).to_vec())
                    })
                        as Box<dyn FnMut(Leg, &[u8], &[u16], u32) -> Result<Vec<u8>, String>>,
                    Box::new(move |d: &Duty, _p: &[u8], _s: &[u8]| {
                        done.borrow_mut().push((*at2.borrow(), i, d.key()));
                        ExecOutcome::Submitted
                    }) as Box<dyn FnMut(&Duty, &[u8], &[u8]) -> ExecOutcome>,
                );
                coord.sign_settle_steps = 1; // as in production: one step for ACKs to settle
                Rec { coord, orch: Orchestrator::new(), net: bus.node(i) }
            })
            .collect();

        let mint_a = Duty::Mint(mint_ev(1000));
        let mint_b = Duty::Mint(MintEvent { beldex_txid: [0x44; 32], ..mint_ev(2000) });
        nodes[0].orch.observe(Duty::Mint(mint_ev(999)));
        for nd in nodes.iter_mut().skip(1) {
            nd.orch.observe(mint_a.clone());
        }
        for nd in &mut nodes {
            nd.orch.observe(mint_b.clone());
        }
        for step in 0..40 {
            *step_no.borrow_mut() = step;
            for nd in &mut nodes {
                nd.coord.step(&mut nd.orch, &mut nd.net);
            }
        }

        // Which duty every node signs first, which member signs only the other, and that
        // member's view of when each happened.
        let epoch = nodes[1].coord.committee.epoch;
        let sk = |d: &Duty| session_key(d.leg(), epoch, &d.key());
        let signers_a: [usize; 4] = [1, 2, 3, 4];
        let signers_b: [usize; 4] = [0, 1, 2, 3];
        let (first, second, outsider) = if sk(&mint_b) < sk(&mint_a) {
            (&mint_b, &mint_a, *signers_a.iter().find(|i| !signers_b.contains(i)).unwrap())
        } else {
            (&mint_a, &mint_b, *signers_b.iter().find(|i| !signers_a.contains(i)).unwrap())
        };
        let policy = &mut nodes[1].coord.policy;
        let mut message = |d: &Duty| { let p = policy.build(d).unwrap(); policy.signing_message(d, &p) };
        let (first_msg, second_msg) = (message(first), message(second));
        let rounds = rounds.borrow();
        // (It may not run the second round at all: a quicker signer's aggregate can complete
        // it first. What it must never do is start it while a signer has the first to run.)
        if let Some(at) = rounds.iter().position(|(_, i, m)| *i == outsider && *m == second_msg) {
            assert!(
                rounds[at..].iter().all(|(_, _, m)| *m != first_msg),
                "node {outsider} started the second round before the first was over: {:?}",
                rounds.iter().map(|(s, i, m)| (s, i, *m == first_msg)).collect::<Vec<_>>()
            );
        }
        assert!(rounds.iter().any(|(_, _, m)| *m == first_msg));

        // Both mints still complete: A on the five that agreed, B everywhere.
        let done = completions.borrow();
        assert_eq!(done.iter().filter(|(_, i, _)| *i == 0).count(), 1, "node 0 completes B only");
        for i in 1..n {
            assert_eq!(done.iter().filter(|(_, j, _)| *j == i).count(), 2, "node {i} completes both");
        }
    }

    #[test]
    fn reobserved_duty_never_opens_a_second_session() {
        let (n, t) = (6, 4);
        let bus = Bus::new(n);
        let mut nodes: Vec<Node> = (0..n).map(|i| make_node(n, t, i, &bus)).collect();
        let all: Vec<usize> = (0..n).collect();

        for node in &mut nodes {
            node.orch.observe(Duty::Mint(mint_ev(1000)));
        }
        run_steps(&mut nodes, &all, 12);
        // The watchers re-emit the same finalized deposit forever — nothing reopens.
        for node in &mut nodes {
            node.orch.observe(Duty::Mint(mint_ev(1000)));
        }
        run_steps(&mut nodes, &all, 4);

        for node in &nodes {
            assert_eq!(node.completions.borrow().len(), 1, "completed exactly once, ever");
            assert_eq!(node.coord.live_count(), 0);
        }
    }

    // ---- committee simulation: each member on its own clock, a signing round blocking it ----

    /// Virtual time shared by the simulated members' threads. One member runs at a time, the
    /// one with the earliest wake-up, so a run is a function of its seed.
    struct SimClock {
        state: std::sync::Mutex<SimClockState>,
        turn: std::sync::Condvar,
    }
    struct SimClockState {
        now_ms: u64,
        wake: Vec<Option<u64>>,
        running: Option<usize>,
    }
    impl SimClock {
        fn next(s: &mut SimClockState) {
            s.running = s.wake.iter().enumerate().filter_map(|(i, w)| w.map(|t| (t, i))).min().map(|(t, i)| {
                s.now_ms = s.now_ms.max(t);
                i
            });
        }
        fn sleep_until(&self, i: usize, t: u64) -> u64 {
            let mut s = self.state.lock().unwrap();
            s.wake[i] = Some(t);
            if s.running == Some(i) {
                Self::next(&mut s);
                self.turn.notify_all();
            }
            while s.running != Some(i) {
                s = self.turn.wait(s).unwrap();
            }
            s.now_ms
        }
        fn now(&self) -> u64 {
            self.state.lock().unwrap().now_ms
        }
        fn leave(&self, i: usize) {
            let mut s = self.state.lock().unwrap();
            s.wake[i] = None;
            Self::next(&mut s);
            self.turn.notify_all();
        }
    }

    struct Rng(u64);
    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            if n == 0 { 0 } else { self.0 % n }
        }
    }

    #[derive(Clone)]
    struct SimBus {
        queues: std::sync::Arc<std::sync::Mutex<Vec<Vec<(u64, Vec<u8>)>>>>,
        clock: std::sync::Arc<SimClock>,
        index: usize,
        latency_ms: u64,
        mute: bool,
    }
    impl SessionTransport for SimBus {
        fn broadcast(&mut self, msg: &WireMsg) -> Result<(), crate::wire::MeshError> {
            let n = self.queues.lock().unwrap().len();
            let me = self.index;
            for i in (0..n).filter(|&i| i != me) {
                self.send_to(i as u16, msg)?;
            }
            Ok(())
        }
        fn send_to(&mut self, peer: u16, msg: &WireMsg) -> Result<(), crate::wire::MeshError> {
            if self.mute && msg.body == SessionMsg::Ready {
                return Ok(());
            }
            let at = self.clock.now() + self.latency_ms;
            self.queues.lock().unwrap()[peer as usize].push((at, msg.encode()));
            Ok(())
        }
        fn poll(&mut self) -> Result<Option<WireMsg>, crate::wire::MeshError> {
            let now = self.clock.now();
            let mut q = self.queues.lock().unwrap();
            let q = &mut q[self.index];
            match q.iter().position(|(at, _)| *at <= now) {
                Some(k) => Ok(Some(WireMsg::decode(&q.remove(k).1).expect("decode"))),
                None => Ok(None),
            }
        }
    }

    #[derive(Clone, Copy)]
    struct SimConfig {
        /// Members and how many sign.
        size: (usize, usize),
        stage_ticks: u32,
        duties: usize,
        /// A member's own work before each step (watcher and chain reads): at least this long,
        base_ms: u64,
        /// and up to this much longer.
        work_ms: u64,
        /// The time a round waits for its other signers.
        round_wait_ms: u64,
        /// Members starting up to this far apart.
        start_ms: u64,
        limit_ms: u64,
        /// A member first sees each duty up to this long after the start.
        seen_ms: u64,
        /// Members that never run (bit mask).
        dead: u32,
        /// Members that agree to every proposal but take part in no round.
        mute: u32,
        /// Members that say they run their first round, then stop for good (frozen in it).
        stalls: u32,
        /// Members that stop for good at this time.
        dies: u32,
        dies_ms: u64,
    }
    #[derive(Debug, Default)]
    struct SimResult {
        /// Rounds that gave up, per member entry.
        failed_rounds: usize,
        /// When each duty was first completed by any member.
        landed_ms: Vec<u64>,
        /// Each round that gave up: when, who, and which.
        log: Vec<String>,
    }

    fn simulate(seed: u64, cfg: SimConfig) -> SimResult {
        use std::collections::BTreeSet;
        use std::sync::{Arc, Condvar, Mutex};
        let (n, t) = cfg.size;
        let (poll_ms, stage_ticks) = (5_000u64, cfg.stage_ticks);
        let mut rng = Rng(seed.wrapping_mul(0x9E3779B97F4A7C15) | 1);
        for _ in 0..8 {
            rng.below(1);
        }
        let starts: Vec<u64> = (0..n).map(|_| rng.below(poll_ms) + rng.below(cfg.start_ms + 1)).collect();
        let clock = Arc::new(SimClock {
            state: Mutex::new(SimClockState { now_ms: 0, wake: starts.iter().map(|s| Some(*s)).collect(), running: None }),
            turn: Condvar::new(),
        });
        let queues = Arc::new(Mutex::new(vec![Vec::new(); n]));
        // (message, attempt) -> members waiting in that round; a round done for its signers
        type Rounds = BTreeMap<(Vec<u8>, u32), BTreeSet<u16>>;
        let rounds: Arc<Mutex<(Rounds, BTreeSet<(Vec<u8>, u32)>)>> = Arc::default();
        let result = Arc::new(Mutex::new(SimResult::default()));
        let landed: Arc<Mutex<BTreeMap<DutyKey, u64>>> = Arc::default();
        let duties: Vec<Duty> = (0..cfg.duties)
            .map(|k| {
                let mut txid = [0u8; 32];
                txid[0] = k as u8 + 1;
                txid[1..9].copy_from_slice(&seed.to_le_bytes());
                Duty::Mint(MintEvent { beldex_txid: txid, output_index: 0, dst_chain: ChainId(1), to: [0x22; 20], amount: 1000 })
            })
            .collect();
        SimClock::next(&mut clock.state.lock().unwrap());
        std::thread::scope(|scope| {
            for i in 0..n {
                let (clock, queues, rounds, result, landed, duties) =
                    (clock.clone(), queues.clone(), rounds.clone(), result.clone(), landed.clone(), duties.clone());
                let mut rng = Rng(rng.below(u64::MAX) | 1);
                let start = starts[i];
                let seen: Vec<u64> = duties.iter().map(|_| rng.below(cfg.seen_ms + 1)).collect();
                scope.spawn(move || {
                    clock.sleep_until(i, start);
                    if cfg.dead >> i & 1 == 1 {
                        clock.leave(i);
                        return;
                    }
                    let (c, r, res) = (clock.clone(), rounds, result.clone());
                    let stalled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                    let stop = stalled.clone();
                    let sign = move |_leg: Leg, message: &[u8], signers: &[u16], attempt: u32| -> Result<Vec<u8>, String> {
                        if cfg.mute >> i & 1 == 1 {
                            return Err("mute".into());
                        }
                        if cfg.stalls >> i & 1 == 1 {
                            stop.store(true, std::sync::atomic::Ordering::Relaxed);
                            return Err("stalled".into());
                        }
                        let key = (message.to_vec(), attempt);
                        let began = c.now();
                        r.lock().unwrap().0.entry(key.clone()).or_default().insert(i as u16);
                        loop {
                            {
                                let mut g = r.lock().unwrap();
                                if g.1.contains(&key) || signers.iter().all(|s| g.0[&key].contains(s)) {
                                    g.1.insert(key.clone());
                                    drop(g);
                                    c.sleep_until(i, c.now() + 3_000); // the round itself
                                    r.lock().unwrap().0.get_mut(&key).unwrap().remove(&(i as u16));
                                    return mock_sign(Leg::Pevm, message, signers, attempt);
                                }
                                if c.now() >= began + cfg.round_wait_ms {
                                    g.0.get_mut(&key).unwrap().remove(&(i as u16));
                                    drop(g);
                                    let mut res = res.lock().unwrap();
                                    res.failed_rounds += 1;
                                    res.log.push(format!("{:>6}s member {i}: round {:02x} attempt {attempt} gave up, signers {signers:?}", c.now() / 1000, sha256(message)[0]));
                                    return Err("no HELLO".into());
                                }
                            }
                            c.sleep_until(i, c.now() + 250);
                        }
                    };
                    let (c, land) = (clock.clone(), landed.clone());
                    let mut coord = Coordinator::new(
                        committee(n, t),
                        i as u16,
                        MintPolicy { contracts: contracts() },
                        mock_verify,
                        sign,
                        move |d: &Duty, _p: &[u8], _s: &[u8]| {
                            land.lock().unwrap().entry(d.key()).or_insert(c.now());
                            ExecOutcome::Submitted
                        },
                    );
                    coord.stage_timeout_ticks = stage_ticks;
                    coord.open_gate = Some(OpenGate::new(OpenGate::blocks_for(n, t, stage_ticks, poll_ms / 1000, 30)));
                    let mut orch = Orchestrator::new();
                    let mut net = SimBus { queues, clock: clock.clone(), index: i, latency_ms: 50, mute: cfg.mute >> i & 1 == 1 };
                    while clock.now() < (if cfg.dies >> i & 1 == 1 { cfg.dies_ms } else { cfg.limit_ms })
                        && landed.lock().unwrap().len() < duties.len()
                        && !stalled.load(std::sync::atomic::Ordering::Relaxed)
                    {
                        let now = clock.sleep_until(i, clock.now() + cfg.base_ms + rng.below(cfg.work_ms + 1));
                        for (d, seen) in duties.iter().zip(&seen) {
                            if now >= *seen {
                                orch.observe(d.clone());
                            }
                            // The chain shows it: every member's reconciliation settles it.
                            if landed.lock().unwrap().get(&d.key()).is_some_and(|at| now >= at + 15_000) {
                                orch.mark_done(&d.key());
                            }
                        }
                        if let Some(g) = coord.open_gate.as_mut() {
                            g.observe(1000 + now / 30_000);
                        }
                        coord.step(&mut orch, &mut net);
                        clock.sleep_until(i, clock.now() + poll_ms);
                    }
                    clock.leave(i);
                });
            }
        });
        let mut out = std::mem::take(&mut *result.lock().unwrap());
        out.landed_ms = landed.lock().unwrap().values().copied().collect();
        out
    }

    const SIM: SimConfig = SimConfig {
        size: (6, 4), stage_ticks: 4, duties: 2, base_ms: 0, work_ms: 3_000, round_wait_ms: 60_000, start_ms: 0, limit_ms: 3_600_000,
        seen_ms: 0, dead: 0, mute: 0, stalls: 0, dies: 0, dies_ms: 0,
    };

    /// Duties open together, and each member steps on its own clock: members that judged a
    /// session ready a step apart started different rounds and blocked each other (one run in
    /// three with two duties). They must all run the same one, in turn.
    #[test]
    fn members_on_their_own_clocks_never_start_different_rounds() {
        for duties in [1, 2, 4] {
            for seed in 1..=60 {
                let r = simulate(seed, SimConfig { duties, ..SIM });
                assert_eq!(r.failed_rounds, 0, "duties {duties} seed {seed}: {:?}", r.log);
                assert_eq!(r.landed_ms.len(), duties, "duties {duties} seed {seed}");
                let last = r.landed_ms.iter().max().unwrap();
                assert!(*last < 200_000, "duties {duties} seed {seed}: last signed at {last} ms");
            }
        }
    }

    /// Waiting for everyone's word must not let a member that is down, that stops, or that
    /// saw a duty later than the others, hold the duties up for good.
    #[test]
    fn duties_complete_with_members_down_stopping_or_late() {
        let cases = [
            ("two down", SimConfig { dead: 0b1010, ..SIM }),
            ("one stops", SimConfig { dies: 0b10, dies_ms: 102_000, ..SIM }),
            ("two stop", SimConfig { dies: 0b1010, dies_ms: 110_000, ..SIM }),
            ("duties seen apart", SimConfig { seen_ms: 120_000, ..SIM }),
            ("started apart", SimConfig { start_ms: 60_000, ..SIM }),
            ("a signer that is not needed never says ready", SimConfig { mute: 0b100000, ..SIM }),
        ];
        for (name, cfg) in cases {
            for duties in [1, 2, 4] {
                for seed in 1..=30 {
                    let r = simulate(seed, SimConfig { duties, ..cfg });
                    assert_eq!(r.landed_ms.len(), duties, "{name}, duties {duties} seed {seed}: {:?}", r.log);
                }
            }
        }
    }

    /// A signer that agrees to a proposal and then never says it runs the round was picked
    /// again on every attempt: the timeout excluded the leader, not it, so one such member
    /// held a duty for up to an hour, and two often for longer. It is excluded instead, and a
    /// duty signs on the next attempt (ten ticks a stage, the default).
    #[test]
    fn a_signer_that_agrees_but_never_says_ready_is_dropped() {
        let ten = SimConfig { stage_ticks: 10, ..SIM };
        let cases = [
            ("member 0", SimConfig { mute: 0b1, ..ten }),
            ("member 1", SimConfig { mute: 0b10, ..ten }),
            ("members 1 and 2", SimConfig { mute: 0b110, ..ten }),
            // 4 is needed only once 3 is dropped: found one after the other.
            ("members 3 and 4", SimConfig { mute: 0b11000, ..ten }),
            // Said it runs the round, then froze in it: the others' round fails waiting for it.
            ("member 1 stops in the round", SimConfig { stalls: 0b10, ..ten }),
        ];
        for (name, cfg) in cases {
            for duties in [1, 2, 4] {
                for seed in 1..=30 {
                    let r = simulate(seed, SimConfig { duties, ..cfg });
                    assert_eq!(r.landed_ms.len(), duties, "{name}, duties {duties} seed {seed}: {:?}", r.log);
                    let last = r.landed_ms.iter().max().unwrap();
                    // One frozen in a round holds that round up, so its duty signs in the next
                    // slot, where it no longer answers at all.
                    let bound = if cfg.stalls != 0 { 420_000 } else { 300_000 };
                    if duties == 1 {
                        assert!(*last < bound, "{name}, seed {seed}: signed at {last} ms");
                    }
                }
            }
        }
    }

    /// Steps made slow by their chain reads: a cycle of attempts ends after the next boundary.
    /// Members that once fell out of step (a duty seen late, a round that failed) stayed so,
    /// two groups of three each sitting out the other's boundary, and the duty never finished.
    #[test]
    fn members_out_of_step_meet_at_the_next_boundary_however_slow_a_step_is() {
        let slow = SimConfig { base_ms: 3_000, work_ms: 3_000, ..SIM };
        let cases = [
            ("in step", slow),
            ("uneven steps", SimConfig { base_ms: 1_000, work_ms: 20_000, ..SIM }),
            ("duties seen apart", SimConfig { seen_ms: 120_000, ..slow }),
            ("started apart", SimConfig { start_ms: 60_000, ..slow }),
            ("one stops", SimConfig { dies: 0b10, dies_ms: 102_000, ..slow }),
            ("two down", SimConfig { dead: 0b1010, ..slow }),
        ];
        for (name, cfg) in cases {
            for duties in [1, 2, 4] {
                for seed in 1..=30 {
                    let r = simulate(seed, SimConfig { duties, ..cfg });
                    assert_eq!(r.landed_ms.len(), duties, "{name}, duties {duties} seed {seed}: {:?}", r.log);
                    // A member leaves a round it said it would run only once nobody can start on
                    // its word, so only one that stops in a round fails it for the others.
                    if cfg.dies == 0 {
                        assert_eq!(r.failed_rounds, 0, "{name}, duties {duties} seed {seed}: {:?}", r.log);
                    }
                }
            }
        }
    }

    #[test]
    fn attempts_are_numbered_from_the_boundary() {
        let mut g = OpenGate::new(3);
        assert_eq!(g.first_attempt(6), 0);
        g.observe(100);
        assert!(!g.due(), "the first height only sets the starting point");
        g.crossed();
        assert!(!g.due());
        g.observe(102);
        assert!(g.due());
        g.crossed();
        assert!(!g.due());
        assert_eq!(g.first_attempt(6), 34 * 6, "the same on every node, and at least a cycle apart");
    }

    // ---- slashing (guide 7.8, 8 and the R9, R8, R10a tests) ------------------------------

    use super::test_support::mock_frame;
    use crate::instance::heartbeat_session;
    use std::cell::Cell;

    fn contracts_at(addr: u8) -> BTreeMap<u64, [u8; 20]> {
        let mut m = BTreeMap::new();
        m.insert(1u64, [addr; 20]);
        m
    }

    fn sk_of(duty: &Duty) -> [u8; 32] {
        session_key(duty.leg(), 2, &duty.key())
    }

    /// The leader of `attempt` as a fresh session sees it.
    fn leader_of(n: usize, t: usize, duty: &Duty, attempt: u32) -> usize {
        Session::start_at(&committee(n, t), duty.leg(), Vec::new(), sk_of(duty), 0, attempt).unwrap().leader()
    }

    fn wmsg(duty: &Duty, attempt: u32, from: usize, body: SessionMsg) -> WireMsg {
        WireMsg { leg: duty.leg(), epoch: 2, payload_hash: sk_of(duty), attempt, from: from as u16, body }
    }

    fn proposal_at(addr: u8, duty: &Duty) -> Vec<u8> {
        MintPolicy { contracts: contracts_at(addr) }.build(duty).unwrap()
    }

    fn is_signing_traffic(m: &WireMsg) -> bool {
        matches!(
            m.body,
            SessionMsg::Propose(_)
                | SessionMsg::Ack
                | SessionMsg::AckFor(_)
                | SessionMsg::Nack(_)
                | SessionMsg::Round(_)
                | SessionMsg::Signature(_)
                | SessionMsg::DistributeAck
                | SessionMsg::Ready
        )
    }

    fn set_clock(node: &mut Node, clock: &Rc<Cell<u64>>) {
        let c = clock.clone();
        node.coord.clock = Box::new(move || c.get());
    }

    fn probe(from: usize, id: [u8; 16]) -> WireMsg {
        WireMsg { leg: Leg::Pgw, epoch: 2, payload_hash: heartbeat_session(), attempt: 0, from: from as u16, body: SessionMsg::Probe(id) }
    }

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "bridge-coord-{tag}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// R9 prevention: a member that approved one proposal in an attempt never approves another
    /// in it, even after a restart with a view that accepts the other (the record says no).
    #[test]
    fn a_member_approves_only_one_proposal_per_attempt() {
        let (n, t) = (6, 4);
        let bus = Bus::new_v2(n);
        let duty = Duty::Mint(mint_ev(1000));
        let leader = leader_of(n, t, &duty, 0);
        let me = (leader + 1) % n;
        let mut node = make_node(n, t, me, &bus);
        node.orch.observe(duty.clone());
        node.coord.step(&mut node.orch, &mut node.net);
        let p = proposal_at(0x33, &duty);
        bus.node(leader).send_to(me as u16, &wmsg(&duty, 0, leader, SessionMsg::Propose(p.clone()))).unwrap();
        node.coord.step(&mut node.orch, &mut node.net);

        let mut restarted = make_node(n, t, me, &bus);
        restarted.coord.policy = MintPolicy { contracts: contracts_at(0x44) };
        restarted.coord.protection = node.coord.protection.clone();
        restarted.orch.observe(duty.clone());
        restarted.coord.step(&mut restarted.orch, &mut restarted.net);
        let p2 = proposal_at(0x44, &duty);
        bus.node(leader).send_to(me as u16, &wmsg(&duty, 0, leader, SessionMsg::Propose(p2))).unwrap();
        restarted.coord.step(&mut restarted.orch, &mut restarted.net);

        let mut approvals: Vec<SessionMsg> = bus
            .sent_by(me)
            .into_iter()
            .filter(|m| m.attempt == 0 && matches!(m.body, SessionMsg::AckFor(_) | SessionMsg::Ack))
            .map(|m| m.body)
            .collect();
        // An approval is repeated until the round has a signature: copies are the same one.
        approvals.dedup();
        assert_eq!(approvals.len(), 1, "one approval in the attempt: {approvals:?}");
        assert_eq!(approvals[0], SessionMsg::AckFor(sha256(&p)), "and it names what it approved");
    }

    #[test]
    fn six_nodes_complete_a_mint_with_named_approvals() {
        let (n, t) = (6, 4);
        let bus = Bus::new_v2(n);
        let mut nodes: Vec<Node> = (0..n).map(|i| make_node(n, t, i, &bus)).collect();
        for node in &mut nodes {
            node.orch.observe(Duty::Mint(mint_ev(1000)));
        }
        let all: Vec<usize> = (0..n).collect();
        run_steps(&mut nodes, &all, 12);
        for (i, node) in nodes.iter().enumerate() {
            assert_eq!(node.completions.borrow().len(), 1, "node {i} completed");
            assert!(node.coord.conflicts.is_empty() && node.coord.faulty.is_empty(), "node {i}: nobody is accused");
        }
        let sent = bus.sent.borrow();
        assert!(sent.iter().any(|(_, m)| matches!(m.body, SessionMsg::AckFor(_))), "approvals name the proposal");
        assert!(!sent.iter().any(|(_, m)| m.body == SessionMsg::Ack), "no bare ACK in wire v2");
        assert!(!sent.iter().any(|(_, m)| matches!(m.body, SessionMsg::Forward(_))), "nothing to show");
    }

    #[test]
    fn six_nodes_complete_a_mint_with_slashing_protection() {
        let (n, t) = (6, 4);
        let bus = Bus::new_v2(n);
        let dirs: Vec<_> = (0..n).map(|i| tmpdir(&format!("record{i}"))).collect();
        let mut nodes: Vec<Node> = (0..n).map(|i| make_node(n, t, i, &bus)).collect();
        for (node, dir) in nodes.iter_mut().zip(&dirs) {
            let record = crate::protection::DiskRecord::open(dir, true).unwrap();
            node.coord.protection = crate::protection::Guard::new(Box::new(record));
            node.orch.observe(Duty::Mint(mint_ev(1000)));
        }
        let all: Vec<usize> = (0..n).collect();
        run_steps(&mut nodes, &all, 12);
        let duty = Duty::Mint(mint_ev(1000));
        let leader = leader_of(n, t, &duty, 0);
        for (i, (node, dir)) in nodes.iter().zip(&dirs).enumerate() {
            assert_eq!(node.completions.borrow().len(), 1, "node {i} completed");
            let records = std::fs::read_dir(dir)
                .unwrap()
                .filter(|e| !e.as_ref().unwrap().file_name().to_string_lossy().starts_with('.'))
                .count();
            let expect = if i == leader { 2 } else { 1 }; // its approval (and the leader's proposal)
            assert_eq!(records, expect, "node {i}: what it sent is recorded");
        }
        for d in dirs {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    /// R8 through R9's rule: members holding different proposals of one leader approve each
    /// their own; an approval naming the other one is not counted, and both are shown.
    #[test]
    fn an_equivocating_leader_is_proven_by_forwarding() {
        let (n, t) = (6, 4);
        let bus = Bus::new_v2(n);
        let duty = Duty::Mint(mint_ev(1000));
        let leader = leader_of(n, t, &duty, 0);
        let honest: Vec<usize> = (0..n).filter(|&i| i != leader).collect();
        let mut nodes: Vec<Node> = (0..n).map(|i| make_node(n, t, i, &bus)).collect();
        // Two views, each accepting one of the leader's versions (a policy is strict).
        for &i in &honest[2..] {
            nodes[i].coord.policy = MintPolicy { contracts: contracts_at(0x44) };
        }
        for &i in &honest {
            nodes[i].orch.observe(duty.clone());
        }
        run_steps(&mut nodes, &honest, 1);
        let (p, p2) = (proposal_at(0x33, &duty), proposal_at(0x44, &duty));
        for (k, &i) in honest.iter().enumerate() {
            let body = SessionMsg::Propose(if k < 2 { p.clone() } else { p2.clone() });
            bus.node(leader).send_to(i as u16, &wmsg(&duty, 0, leader, body)).unwrap();
        }
        run_steps(&mut nodes, &honest, 6);
        for &i in &honest {
            let c = &nodes[i].coord;
            assert!(c.faulty.contains(&(leader as u16)), "node {i} excluded the leader");
            assert!(
                c.conflicts.iter().any(|x| x.accused == leader as u16 && x.check == crate::detect::CHECK_CONFLICTING_PROPOSALS),
                "node {i} holds the proof"
            );
        }
    }

    /// The fault-injection transport on a leader: odd peers get a second version, which a
    /// strict policy rejects and shows; the leader is proven, excluded, and stops itself.
    #[test]
    fn an_injected_split_proposal_is_proven_and_the_leader_excluded() {
        let (n, t) = (6, 4);
        let bus = Bus::new_v2(n);
        let duty = Duty::Mint(mint_ev(1000));
        let leader = leader_of(n, t, &duty, 0);
        let mut nodes: Vec<Node> = (0..n).map(|i| make_node(n, t, i, &bus)).collect();
        let plan = crate::fault::FaultPlan::parse("conflicting-proposals").unwrap();
        let mut faulty = crate::fault::FaultyTransport::new(bus.node(leader), plan, leader as u16, n);
        for node in &mut nodes {
            node.orch.observe(duty.clone());
        }
        for _ in 0..30 {
            for (i, node) in nodes.iter_mut().enumerate() {
                if i == leader {
                    node.coord.step(&mut node.orch, &mut faulty);
                } else {
                    node.coord.step(&mut node.orch, &mut node.net);
                }
            }
        }
        for (i, node) in nodes.iter().enumerate().filter(|(i, _)| *i != leader) {
            assert!(node.coord.faulty.contains(&(leader as u16)), "node {i} excluded the leader");
            assert!(node.coord.conflicts.iter().any(|c| c.accused == leader as u16 && c.check == 4), "node {i}");
            assert_eq!(node.completions.borrow().len(), 1, "node {i}: the duty still completes");
        }
        assert!(nodes[leader].coord.stop.is_some(), "shown its own two proposals, the leader stops");
    }

    /// R8's second rule: a member that rejects a proposal shows it, so one that accepted the
    /// leader's other version has proof, although nobody approved both.
    #[test]
    fn a_split_proposal_the_policy_rejects_is_still_proven() {
        let (n, t) = (6, 4);
        let bus = Bus::new_v2(n);
        let duty = Duty::Mint(mint_ev(1000));
        let leader = leader_of(n, t, &duty, 0);
        let (a, b) = ((leader + 1) % n, (leader + 2) % n);
        let mut nodes: Vec<Node> = (0..n).map(|i| make_node(n, t, i, &bus)).collect();
        for i in [a, b] {
            nodes[i].orch.observe(duty.clone());
        }
        run_steps(&mut nodes, &[a, b], 1);
        let p = proposal_at(0x33, &duty);
        let mut bad = p.clone();
        *bad.last_mut().unwrap() ^= 1;
        bus.node(leader).send_to(a as u16, &wmsg(&duty, 0, leader, SessionMsg::Propose(p))).unwrap();
        bus.node(leader).send_to(b as u16, &wmsg(&duty, 0, leader, SessionMsg::Propose(bad))).unwrap();
        run_steps(&mut nodes, &[a, b], 3);
        for i in [a, b] {
            assert!(nodes[i].coord.conflicts.iter().any(|c| c.accused == leader as u16 && c.check == 4), "node {i}");
        }
    }

    #[test]
    fn a_rejected_honest_proposal_proves_nothing() {
        let (n, t) = (6, 4);
        let bus = Bus::new_v2(n);
        let duty = Duty::Mint(mint_ev(1000));
        let dissenter = (leader_of(n, t, &duty, 0) + 1) % n;
        let mut nodes: Vec<Node> = (0..n).map(|i| make_node(n, t, i, &bus)).collect();
        nodes[dissenter].coord.policy = MintPolicy { contracts: contracts_at(0x44) };
        for node in &mut nodes {
            node.orch.observe(duty.clone());
        }
        let all: Vec<usize> = (0..n).collect();
        run_steps(&mut nodes, &all, 12);
        assert!(bus.sent_by(dissenter).iter().any(|m| matches!(m.body, SessionMsg::Forward(_))), "the rejected proposal was shown");
        for (i, node) in nodes.iter().enumerate() {
            assert!(node.coord.conflicts.is_empty() && node.coord.faulty.is_empty(), "node {i}: one message twice proves nothing");
            assert!(node.coord.stop.is_none());
            let expect = usize::from(i != dissenter);
            assert_eq!(node.completions.borrow().len(), expect, "node {i}");
        }
    }

    #[test]
    fn a_restarted_leader_proposes_what_it_proposed_before() {
        let (n, t) = (6, 4);
        let bus = Bus::new_v2(n);
        let duty = Duty::Mint(mint_ev(1000));
        let leader = leader_of(n, t, &duty, 0);
        let mut node = make_node(n, t, leader, &bus);
        node.orch.observe(duty.clone());
        node.coord.step(&mut node.orch, &mut node.net);
        let mut restarted = make_node(n, t, leader, &bus);
        restarted.coord.policy = MintPolicy { contracts: contracts_at(0x44) };
        restarted.coord.protection = node.coord.protection.clone();
        restarted.orch.observe(duty.clone());
        restarted.coord.step(&mut restarted.orch, &mut restarted.net);
        restarted.coord.step(&mut restarted.orch, &mut restarted.net);
        let proposals: Vec<Vec<u8>> = bus
            .sent_by(leader)
            .into_iter()
            .filter_map(|m| match m.body {
                SessionMsg::Propose(p) if m.attempt == 0 => Some(p),
                _ => None,
            })
            .collect();
        assert!(proposals.len() >= 2, "both processes proposed");
        assert!(proposals.iter().all(|p| *p == proposal_at(0x33, &duty)), "the recorded proposal, every time");
    }

    /// R10a: a member whose own view rejects a mint keeps every signed approval of it.
    #[test]
    fn approvals_of_a_mint_this_node_rejected_are_kept() {
        let (n, t) = (6, 4);
        let bus = Bus::new_v2(n);
        let duty = Duty::Mint(mint_ev(1000));
        let leader = leader_of(n, t, &duty, 0);
        let dissenter = (leader + 1) % n;
        let mut nodes: Vec<Node> = (0..n).map(|i| make_node(n, t, i, &bus)).collect();
        nodes[dissenter].coord.policy = MintPolicy { contracts: contracts_at(0x44) };
        for node in &mut nodes {
            node.orch.observe(duty.clone());
        }
        let all: Vec<usize> = (0..n).collect();
        run_steps(&mut nodes, &all, 12);
        let p = proposal_at(0x33, &duty);
        let kept = &nodes[dissenter].coord.mint_approvals;
        let approvers: BTreeSet<u16> = kept.iter().map(|a| a.approver).collect();
        assert_eq!(approvers.len(), kept.len(), "once per approver");
        assert!(approvers.len() >= t, "every approver it heard: {approvers:?}");
        assert!(approvers.contains(&(leader as u16)), "the leader approves its own proposal too");
        for a in kept {
            let (prop, appr) = (a.proposal.msg().unwrap(), a.approval.msg().unwrap());
            assert_eq!(prop.body, SessionMsg::Propose(p.clone()));
            assert_eq!(usize::from(prop.from), leader);
            assert_eq!(appr.body, SessionMsg::AckFor(sha256(&p)));
            assert_eq!(appr.from, a.approver);
        }
        for (i, node) in nodes.iter().enumerate().filter(|(i, _)| *i != dissenter) {
            assert!(node.coord.mint_approvals.is_empty(), "node {i} rejected nothing");
        }
    }

    #[test]
    fn a_member_behind_follows_the_leader_of_a_later_attempt() {
        let (n, t) = (6, 4);
        let bus = Bus::new(n);
        let duty = Duty::Mint(mint_ev(1000));
        let p = proposal_at(0x33, &duty);
        let me = (0..n).find(|&i| (0..=2).all(|a| leader_of(n, t, &duty, a) != i)).unwrap();
        let mut node = make_node(n, t, me, &bus);
        node.orch.observe(duty.clone());
        node.coord.step(&mut node.orch, &mut node.net);
        // The leader attempt 2 has for a member whose attempts 0 and 1 timed out (a third
        // timeout would leave fewer than t+1 members).
        let mut s = node.coord.live.values().next().unwrap().session.clone();
        while s.attempt() < 2 {
            s.on_timeout().unwrap();
        }
        let leader2 = s.leader();
        let other = (0..n).find(|&i| i != leader2 && i != me).unwrap();
        bus.node(other).send_to(me as u16, &wmsg(&duty, 2, other, SessionMsg::Propose(p.clone()))).unwrap();
        bus.node(leader2).send_to(me as u16, &wmsg(&duty, MAX_ATTEMPT_CATCH_UP + 1, leader2, SessionMsg::Propose(p.clone()))).unwrap();
        node.coord.step(&mut node.orch, &mut node.net);
        assert_eq!(node.coord.live.values().next().unwrap().session.attempt(), 0, "not a leader's, or too far ahead");
        bus.node(leader2).send_to(me as u16, &wmsg(&duty, 2, leader2, SessionMsg::Propose(p.clone()))).unwrap();
        node.coord.step(&mut node.orch, &mut node.net);
        let live = node.coord.live.values().next().unwrap();
        assert_eq!(live.session.attempt(), 2, "followed the leader of attempt 2");
        assert!(live.acked, "and approved its proposal there");
    }

    #[test]
    fn a_member_excluded_mid_signing_does_not_stall_the_duty() {
        let (n, t) = (6, 4);
        let bus = Bus::new(n);
        let mut nodes: Vec<Node> = (0..n).map(|i| make_node(n, t, i, &bus)).collect();
        for node in &mut nodes {
            node.coord.sign_settle_steps = 5; // stay in Sign for a few steps
            node.orch.observe(Duty::Mint(mint_ev(1000)));
        }
        let all: Vec<usize> = (0..n).collect();
        run_steps(&mut nodes, &all, 3);
        for (i, node) in nodes.iter().enumerate() {
            let live = node.coord.live.values().next().unwrap();
            assert_eq!(live.session.stage(), Stage::Sign, "node {i} is about to sign");
        }
        let live = nodes[0].coord.live.values().next().unwrap();
        let leader = live.session.leader();
        let signers = live.session.canonical_signers().unwrap();
        let m = signers.iter().copied().find(|&s| usize::from(s) != leader).unwrap();
        for (i, node) in nodes.iter_mut().enumerate() {
            if i != usize::from(m) {
                node.coord.exclude(m, "test");
            }
        }
        run_steps(&mut nodes, &all, 40);
        for (i, node) in nodes.iter().enumerate().filter(|(i, _)| *i != usize::from(m)) {
            assert_eq!(node.completions.borrow().len(), 1, "node {i} completed without member {m}");
        }
    }

    #[test]
    fn a_requeued_duty_never_reuses_an_attempt() {
        let (n, t) = (6, 4);
        let bus = Bus::new(n);
        let mut node = make_node(n, t, 0, &bus);
        node.coord.complete = Box::new(|_: &Duty, _: &[u8], _: &[u8]| ExecOutcome::Retry);
        let duty = Duty::Mint(mint_ev(1000));
        node.orch.observe(duty.clone());
        node.coord.step(&mut node.orch, &mut node.net);
        let live = node.coord.live.values().next().unwrap();
        let (leader, attempt) = (live.session.leader(), live.session.attempt());
        let p = proposal_at(0x33, &duty);
        if leader != 0 {
            bus.node(leader).send_to(0, &wmsg(&duty, attempt, leader, SessionMsg::Propose(p.clone()))).unwrap();
            node.coord.step(&mut node.orch, &mut node.net);
        }
        let aggregate = mock_sign(duty.leg(), &p, &[0], 0).unwrap();
        bus.node(1).send_to(0, &wmsg(&duty, attempt, 1, SessionMsg::Signature(aggregate))).unwrap();
        node.coord.step(&mut node.orch, &mut node.net);
        assert_eq!(node.coord.live_count(), 0, "the hand-off failed: the duty went back to the queue");
        node.coord.step(&mut node.orch, &mut node.net);
        let reopened = node.coord.live.values().next().expect("reopened");
        assert!(reopened.session.attempt() > attempt, "attempt {attempt} is never used again");
        assert_eq!(reopened.approved, vec![p], "what it approved comes along");
    }

    #[test]
    fn an_aggregate_from_another_attempt_completes_only_over_an_approved_proposal() {
        let (n, t) = (6, 4);
        let duty = Duty::Mint(mint_ev(1000));
        let p = proposal_at(0x33, &duty);
        let leader = leader_of(n, t, &duty, 0);
        let me = (leader + 1) % n;
        let other = (leader + 2) % n;
        let good = mock_sign(duty.leg(), &p, &[0], 0).unwrap();
        let wrong = mock_sign(duty.leg(), &proposal_at(0x44, &duty), &[0], 0).unwrap();
        for (approve, aggregate, completes) in [(true, &good, true), (false, &good, false), (true, &wrong, false)] {
            let bus = Bus::new(n);
            let mut node = make_node(n, t, me, &bus);
            node.orch.observe(duty.clone());
            node.coord.step(&mut node.orch, &mut node.net);
            if approve {
                bus.node(leader).send_to(me as u16, &wmsg(&duty, 0, leader, SessionMsg::Propose(p.clone()))).unwrap();
                node.coord.step(&mut node.orch, &mut node.net);
            }
            // This node moved on to attempt 1; the aggregate is attempt 0's.
            node.coord.live.values_mut().next().unwrap().session.on_timeout().unwrap();
            bus.node(other).send_to(me as u16, &wmsg(&duty, 0, other, SessionMsg::Signature(aggregate.clone()))).unwrap();
            node.coord.step(&mut node.orch, &mut node.net);
            assert_eq!(node.completions.borrow().len(), usize::from(completes), "approved {approve}, completes {completes}");
        }
    }

    #[test]
    fn a_restarted_process_is_not_a_duplicate() {
        let bus = Bus::new_v2(6);
        let mut node = make_node(6, 4, 0, &bus);
        let clock = Rc::new(Cell::new(1_000));
        set_clock(&mut node, &clock);
        node.coord.instance = Some(InstanceWatch::new([0; 16]));
        for id in [[0xa; 16], [0xb; 16], [0xb; 16], [0xb; 16]] {
            bus.node(1).send_to(0, &probe(1, id)).unwrap();
            node.coord.step(&mut node.orch, &mut node.net);
            clock.set(clock.get() + 60);
        }
        assert!(!bus.sent_by(0).iter().any(|m| matches!(m.body, SessionMsg::Forward(_))), "A then B is a restart");
        assert!(bus.sent_by(0).iter().any(|m| matches!(m.body, SessionMsg::Probe(_))), "its own heartbeats go out");
    }

    #[test]
    fn two_processes_of_one_seat_are_shown_and_stop() {
        let (n, t, seat) = (6, 4, 1);
        let bus = Bus::with_twin(n, seat);
        let clock = Rc::new(Cell::new(1_000));
        let mut nodes: Vec<Node> = (0..n).map(|i| make_node(n, t, i, &bus)).collect();
        let mut twin = make_node(n, t, seat, &bus);
        twin.net = bus.twin_node();
        for (i, node) in nodes.iter_mut().enumerate() {
            set_clock(node, &clock);
            node.coord.instance = Some(InstanceWatch::new([i as u8 + 1; 16]));
        }
        set_clock(&mut twin, &clock);
        twin.coord.instance = Some(InstanceWatch::new([0xee; 16]));
        for _ in 0..6 {
            for node in nodes.iter_mut() {
                node.coord.step(&mut node.orch, &mut node.net);
            }
            twin.coord.step(&mut twin.orch, &mut twin.net);
            clock.set(clock.get() + 60);
        }
        assert!(nodes[seat].coord.stop.is_some(), "shown the other process's heartbeat, the seat stops");
        assert!(twin.coord.stop.is_some(), "and so does the other process");
        assert!(twin.coord.protection.stopped().is_some(), "every claim is refused from now on");
        for (i, node) in nodes.iter().enumerate().filter(|(i, _)| *i != seat) {
            assert!(node.coord.stop.is_none(), "node {i} only shows, never acts against another");
            assert!(node.coord.faulty.is_empty(), "node {i}");
        }
    }

    #[test]
    fn a_replayed_heartbeat_of_an_earlier_run_does_not_stop_the_node() {
        let bus = Bus::new_v2(6);
        let mut node = make_node(6, 4, 0, &bus);
        let clock = Rc::new(Cell::new(10_000));
        set_clock(&mut node, &clock);
        node.coord.instance = Some(InstanceWatch::new([0xa; 16]));
        node.coord.step(&mut node.orch, &mut node.net);
        // Member 1 kept a heartbeat this seat signed in its earlier run (another id, stamped
        // before this process started) and forwards it to it.
        let show = |stamp: u32| {
            let hb = WireMsg { attempt: stamp, ..probe(0, [0xb; 16]) };
            let f = mock_frame(0, &hb);
            bus.node(1).send_to(0, &WireMsg { from: 1, body: SessionMsg::Forward(f.wire_bytes()), ..probe(1, [0; 16]) }).unwrap();
        };
        for stamp in [0, 9_000, 9_999] {
            show(stamp);
            clock.set(clock.get() + 60);
            node.coord.step(&mut node.orch, &mut node.net);
            assert!(node.coord.stop.is_none(), "stamped {stamp}: before this process started, so no proof");
        }
        // One stamped since its start is proof: another process is signing now.
        show(10_030);
        node.coord.step(&mut node.orch, &mut node.net);
        assert!(node.coord.stop.is_some(), "a heartbeat of another process, sent since this one started");
        // Its own heartbeats carry its clock.
        assert!(bus.sent_by(0).iter().any(|m| matches!(m.body, SessionMsg::Probe(_)) && m.attempt == 10_000));
    }

    #[test]
    fn proof_against_this_node_stops_signing() {
        let (n, t) = (6, 4);
        let bus = Bus::new_v2(n);
        let duty = Duty::Mint(mint_ev(1000));
        let mut node = make_node(n, t, 0, &bus);
        let first = mock_frame(0, &wmsg(&duty, 0, 0, SessionMsg::Propose(proposal_at(0x33, &duty))));
        let second = mock_frame(0, &wmsg(&duty, 0, 0, SessionMsg::Propose(proposal_at(0x44, &duty))));
        for f in [&first, &second] {
            bus.node(1).send_to(0, &wmsg(&duty, 0, 1, SessionMsg::Forward(f.wire_bytes()))).unwrap();
        }
        node.coord.step(&mut node.orch, &mut node.net);
        assert!(node.coord.stop.is_some(), "its own two signed versions stop it");
        assert!(node.coord.faulty.is_empty() && node.coord.conflicts.is_empty(), "it does not accuse itself");
        let slot = Slot::new(Leg::Pevm, [1; 32], 0, Kind::Approve);
        assert!(node.coord.protection.claim(&slot, b"x").is_err(), "no claim succeeds after a stop");
        node.orch.observe(duty);
        for _ in 0..10 {
            node.coord.step(&mut node.orch, &mut node.net);
        }
        assert_eq!(node.coord.live_count(), 0);
        assert!(!bus.sent_by(0).iter().any(is_signing_traffic), "a stopped node sends nothing of a session");
    }

    #[test]
    fn a_stop_outlasts_the_solvency_hold_and_silences_the_node() {
        let (n, t) = (6, 4);
        let bus = Bus::new_v2(n);
        let mut nodes: Vec<Node> = (0..n).map(|i| make_node(n, t, i, &bus)).collect();
        let stopped = 3;
        nodes[stopped].coord.stop_signing("test");
        for node in &mut nodes {
            node.coord.hold = Some("held".into());
            node.orch.observe(Duty::Mint(mint_ev(1000)));
        }
        let all: Vec<usize> = (0..n).collect();
        run_steps(&mut nodes, &all, 5);
        for node in &mut nodes {
            node.coord.hold = None;
        }
        run_steps(&mut nodes, &all, 40);
        assert!(nodes[stopped].coord.stop.is_some(), "lifting the hold does not lift a stop");
        assert!(nodes[stopped].completions.borrow().is_empty());
        assert_eq!(nodes[stopped].coord.live_count(), 0);
        assert!(!bus.sent_by(stopped).iter().any(is_signing_traffic), "the stopped node stayed silent");
        for (i, node) in nodes.iter().enumerate().filter(|(i, _)| *i != stopped) {
            assert_eq!(node.completions.borrow().len(), 1, "node {i} completed without it");
        }
    }

    #[test]
    fn the_quiet_period_opens_nothing() {
        let (n, t) = (6, 4);
        let bus = Bus::new_v2(n);
        let mut node = make_node(n, t, 0, &bus);
        let clock = Rc::new(Cell::new(1_000));
        set_clock(&mut node, &clock);
        node.coord.quiet_until = Some(1_300);
        node.coord.instance = Some(InstanceWatch::new([1; 16]));
        node.orch.observe(Duty::Mint(mint_ev(1000)));
        while clock.get() < 1_300 {
            node.coord.step(&mut node.orch, &mut node.net);
            clock.set(clock.get() + 30);
        }
        assert_eq!(node.coord.live_count(), 0, "no session opens while quiet");
        let sent = bus.sent_by(0);
        assert!(!sent.is_empty() && sent.iter().all(|m| matches!(m.body, SessionMsg::Probe(_))), "only heartbeats");
        node.coord.step(&mut node.orch, &mut node.net);
        assert_eq!(node.coord.live_count(), 1, "the duty opens once the quiet period is over");
    }

    #[test]
    fn a_seat_forfeited_on_chain_is_excluded() {
        let (n, t) = (6, 4);
        let bus = Bus::new_v2(n);
        let mut nodes: Vec<Node> = (0..n).map(|i| make_node(n, t, i, &bus)).collect();
        let slashed = 2u16;
        for node in &mut nodes {
            node.coord.exclude_slashed(&[slashed]);
            node.orch.observe(Duty::Mint(mint_ev(1000)));
        }
        assert!(nodes[2].coord.stop.is_some(), "the slashed node stops itself");
        let all: Vec<usize> = (0..n).collect();
        run_steps(&mut nodes, &all, 1);
        for (i, node) in nodes.iter().enumerate().filter(|(i, _)| *i != 2) {
            let live = node.coord.live.values().next().unwrap();
            assert!(live.session.excluded().contains(&2), "node {i}: a new session leaves it out");
        }
        run_steps(&mut nodes, &all, 20);
        for (i, node) in nodes.iter().enumerate().filter(|(i, _)| *i != 2) {
            assert_eq!(node.completions.borrow().len(), 1, "node {i} completed");
        }
    }
}
