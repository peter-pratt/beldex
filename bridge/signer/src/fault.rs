//! **Fault injection** (guide 7.13): makes this node send two versions of a once-only message,
//! so drills and tests can watch an equivocation be proven and slashed. Test builds only:
//! the `fault-injection` feature refuses to compile without debug assertions, and the module
//! exists only in tests and with that feature.
//!
//! `BRIDGE_SIGNER_FAULT` = a comma list of tier1 reason names, or `tier1`. The node sends the
//! real message to even-indexed peers and a second version (last body byte flipped, a Round's
//! sub-kind kept, signed like any frame) to odd-indexed ones.
//!
//! The list may also hold `bad-share` (R1, a drill the guide does not list; approved 2026-12-10):
//! this node's own Pgw FROST signature share, in its wire v2 form `2 ‖ share ‖ package_hash`, goes
//! to every peer with the share replaced by a scalar that deserializes but is not the signer's.
//! One version only: the package hash is kept, so the share names the honest package and every
//! signer that sees it can prove it (`frost_sign_driver::verify_bad_share`).
//!
//! And, for the live drills of 2026-12-16 (approved that day), each sent in one version only:
//! - `bad-dkg-share` (R3): the secret share in every addressed key-generation round-2 package is
//!   a scalar that does not match this node's round-1 commitment;
//! - `bad-pevm-proof` (R5a): this node's Pevm key-generation decommitment does not open its
//!   round-1 commitment;
//! - `bad-mint` (R10a): a mint this node proposes names one atomic unit more than the deposit,
//!   and its own approval names that proposal;
//! - `replay-heartbeat` (not a slashable fault): a member that restarted is shown the first
//!   heartbeat this node holds from its earlier run, once a minute ([`Replayer`]).
//!
//! std-only.

#[cfg(all(feature = "fault-injection", not(debug_assertions)))]
compile_error!("the fault-injection feature is for test builds only: it must not be built without debug assertions");

use crate::detect::once_only;
use crate::slash_policy::{parse_reasons, reason_name, TIER1};
use crate::wire::{MeshError, SessionMsg, SessionTransport, WireMsg};
use crate::wire_auth::SignedFrame;
use std::collections::{BTreeMap, BTreeSet};

/// The checks this node splits messages for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultPlan {
    pub checks: BTreeSet<u8>,
    /// `bad-share`: corrupt this node's own Pgw signature share (R1).
    pub bad_share: bool,
    /// `bad-dkg-share`: corrupt the secret shares this node deals in a Pgw key generation (R3).
    pub bad_dkg_share: bool,
    /// `bad-pevm-proof`: corrupt this node's Pevm key-generation decommitment (R5a).
    pub bad_pevm_proof: bool,
    /// `bad-mint`: propose, and approve, a mint of another amount than the deposit (R10a).
    pub bad_mint: bool,
    /// `replay-heartbeat`: show a restarted member its earlier run's heartbeat.
    pub replay_heartbeat: bool,
}

/// The fault token for R1 (not a reason name: R1 is not two versions of one message).
pub const BAD_SHARE: &str = "bad-share";
pub const BAD_DKG_SHARE: &str = "bad-dkg-share";
pub const BAD_PEVM_PROOF: &str = "bad-pevm-proof";
pub const BAD_MINT: &str = "bad-mint";
pub const REPLAY_HEARTBEAT: &str = "replay-heartbeat";
/// The fault tokens that are not reason names.
const TOKENS: [&str; 5] = [BAD_SHARE, BAD_DKG_SHARE, BAD_PEVM_PROOF, BAD_MINT, REPLAY_HEARTBEAT];
/// A FROST signing share's Round sub-kind (`frost_sign_driver` SIGN_SHARE) and its wire v2
/// length: sub-kind, 32-byte share, 32-byte package hash.
const SIGN_SHARE: u8 = 2;
const SIGN_SHARE_V2_LEN: usize = 1 + 32 + 32;

impl FaultPlan {
    /// Tier1 reason names, `tier1` or one of the tokens above; anything else is refused.
    pub fn parse(list: &str) -> Result<FaultPlan, String> {
        let has = |token: &str| list.split(',').any(|t| t.trim() == token);
        let mut plan = FaultPlan {
            checks: BTreeSet::new(),
            bad_share: has(BAD_SHARE),
            bad_dkg_share: has(BAD_DKG_SHARE),
            bad_pevm_proof: has(BAD_PEVM_PROOF),
            bad_mint: has(BAD_MINT),
            replay_heartbeat: has(REPLAY_HEARTBEAT),
        };
        let rest: Vec<&str> = list.split(',').map(str::trim).filter(|t| !t.is_empty() && !TOKENS.contains(t)).collect();
        if rest.is_empty() {
            return if TOKENS.iter().any(|t| has(t)) {
                Ok(plan)
            } else {
                Err("BRIDGE_SIGNER_FAULT: no reason named".into())
            };
        }
        let checks = parse_reasons(&rest.join(",")).map_err(|e| format!("BRIDGE_SIGNER_FAULT: {e}"))?;
        if let Some(c) = checks.iter().find(|c| !TIER1.contains(c)) {
            return Err(format!(
                "BRIDGE_SIGNER_FAULT: {} is not a tier1 reason (only a member's own two signed messages can be injected)",
                reason_name(*c).unwrap_or("?")
            ));
        }
        if checks.is_empty() {
            return Err("BRIDGE_SIGNER_FAULT: no reason named".into());
        }
        plan.checks = checks;
        Ok(plan)
    }

    /// The process plan, from `BRIDGE_SIGNER_FAULT` (None when unset or empty).
    pub fn from_env() -> Result<Option<FaultPlan>, String> {
        match std::env::var("BRIDGE_SIGNER_FAULT") {
            Ok(v) if !v.trim().is_empty() => {
                let plan = FaultPlan::parse(&v)?;
                eprintln!("################################################################");
                eprintln!("# FAULT INJECTION IS ON ({}): this node WILL misbehave", v.trim());
                eprintln!("# and be slashed. Test networks only.");
                eprintln!("################################################################");
                Ok(Some(plan))
            }
            _ => Ok(None),
        }
    }

    /// Whether `msg` is one this plan sends two versions of.
    pub fn splits(&self, msg: &WireMsg) -> bool {
        once_only(msg).is_some_and(|c| self.checks.contains(&c))
    }

    /// Whether `msg` is this node's own Pgw signature share and this plan corrupts it.
    pub fn corrupts(&self, msg: &WireMsg) -> bool {
        self.bad_share
            && msg.leg == crate::transport::Leg::Pgw
            && matches!(&msg.body, SessionMsg::Round(b) if b.len() == SIGN_SHARE_V2_LEN && b[0] == SIGN_SHARE)
    }

    /// The false message this plan sends to every peer in place of `msg`, if it forges it.
    pub fn forge(&self, msg: &WireMsg) -> Option<WireMsg> {
        if self.corrupts(msg) {
            note_bad_share(msg);
            return Some(bad_share_version(msg));
        }
        let (forged, what) = if self.bad_dkg_share {
            (bad_dkg_share_version(msg), "a bad key-generation secret share")
        } else {
            (None, "")
        };
        let (forged, what) = match forged {
            None if self.bad_pevm_proof => (bad_decommitment_version(msg), "a bad Pevm key-generation decommitment"),
            f => (f, what),
        };
        let (forged, what) = match forged {
            None if self.bad_mint => (bad_mint_version(msg), "a false mint proposal or its approval"),
            f => (f, what),
        };
        if forged.is_some() {
            eprintln!("FAULT INJECTION: sending {what} (attempt {}, from {})", msg.attempt, msg.from);
        }
        forged
    }
}

/// An addressed round-2 package (`4 ‖ recipient u16 LE ‖ package`) whose secret share, its last
/// 32 bytes, is the scalar 7 (8 if the real one is 7): it deserializes and fails against the
/// round-1 commitment. Nothing else is touched.
pub fn bad_dkg_share_version(msg: &WireMsg) -> Option<WireMsg> {
    let mut m = msg.clone();
    let SessionMsg::Round(b) = &mut m.body else { return None };
    if msg.leg != crate::transport::Leg::Pgw || b.first() != Some(&crate::dkg::DKG_ROUND2_TO) || b.len() < 3 + 32 {
        return None;
    }
    let at = b.len() - 32;
    let mut wrong = [0u8; 32];
    wrong[0] = 7;
    if b[at..] == wrong {
        wrong[0] = 8;
    }
    b[at..].copy_from_slice(&wrong);
    Some(m)
}

/// A Pevm key-generation round-2 broadcast (`kind ‖ JSON`, variant `Round2Broad`) whose
/// `decommit` has its first hex digit changed: it parses and does not open the commitment.
pub fn bad_decommitment_version(msg: &WireMsg) -> Option<WireMsg> {
    let mut m = msg.clone();
    let SessionMsg::Round(b) = &mut m.body else { return None };
    if msg.leg != crate::transport::Leg::Pevm {
        return None;
    }
    let find = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).position(|w| w == needle);
    find(b, b"{\"Round2Broad\":")?;
    let key = b"\"decommit\":\"";
    let at = find(b, key)? + key.len();
    let digit = b.get_mut(at)?;
    *digit = if *digit == b'0' { b'1' } else { b'0' };
    Some(m)
}

/// A mint proposal (7 ABI words, the mint tag first) with its amount one unit higher, and this
/// node's approval of that very proposal (same session and attempt) naming the false one.
pub fn bad_mint_version(msg: &WireMsg) -> Option<WireMsg> {
    type Key = ([u8; 32], u32, [u8; 32]);
    static FALSE_PROPOSALS: std::sync::Mutex<BTreeMap<Key, [u8; 32]>> = std::sync::Mutex::new(BTreeMap::new());
    const AMOUNT_END: usize = 5 * 32;
    if msg.leg != crate::transport::Leg::Pevm {
        return None;
    }
    let mut proposals = FALSE_PROPOSALS.lock().unwrap_or_else(|e| e.into_inner());
    let mut m = msg.clone();
    match &mut m.body {
        SessionMsg::Propose(p) if p.len() == 7 * 32 && p[..32] == crate::watch::MINT_TAG => {
            let honest = crate::coordinator::sha256(p);
            for byte in p[AMOUNT_END - 8..AMOUNT_END].iter_mut().rev() {
                *byte = byte.wrapping_add(1);
                if *byte != 0 {
                    break;
                }
            }
            proposals.insert((msg.payload_hash, msg.attempt, honest), crate::coordinator::sha256(p));
            Some(m)
        }
        SessionMsg::AckFor(h) => {
            *h = *proposals.get(&(msg.payload_hash, msg.attempt, *h))?;
            Some(m)
        }
        _ => None,
    }
}

/// `replay-heartbeat`: keeps the first signed heartbeat of every member, and once a minute gives
/// back those of members whose latest heartbeat carries another id (they restarted since).
#[derive(Debug, Default)]
pub struct Replayer {
    first: BTreeMap<u16, ([u8; 16], SignedFrame)>,
    latest: BTreeMap<u16, [u8; 16]>,
    next: u64,
}

/// How often an old heartbeat is replayed.
pub const REPLAY_EVERY_SECS: u64 = 60;

impl Replayer {
    pub fn note(&mut self, from: u16, id: [u8; 16], frame: Option<&SignedFrame>) {
        if let Some(f) = frame {
            self.first.entry(from).or_insert_with(|| (id, f.clone()));
            self.latest.insert(from, id);
        }
    }

    pub fn due(&mut self, now: u64) -> Vec<(u16, SignedFrame)> {
        if now < self.next {
            return vec![];
        }
        let out: Vec<_> = self
            .first
            .iter()
            .filter(|(m, (id, _))| self.latest.get(m).is_some_and(|l| l != id))
            .map(|(m, (_, f))| (*m, f.clone()))
            .collect();
        if !out.is_empty() {
            self.next = now + REPLAY_EVERY_SECS;
        }
        out
    }
}

/// `msg` with its signature share replaced by the scalar 7 (8 if the real share is 7): it
/// deserializes, names the same package, and fails its check.
pub fn bad_share_version(msg: &WireMsg) -> WireMsg {
    let mut m = msg.clone();
    if let SessionMsg::Round(b) = &mut m.body {
        if b.len() == SIGN_SHARE_V2_LEN {
            let mut wrong = [0u8; 32];
            wrong[0] = 7;
            if b[1..33] == wrong {
                wrong[0] = 8;
            }
            b[1..33].copy_from_slice(&wrong);
        }
    }
    m
}

/// Log one corrupted share, as the drills look for it.
pub fn note_bad_share(msg: &WireMsg) {
    eprintln!(
        "FAULT INJECTION: sending a bad Pgw signature share (attempt {}, from {})",
        msg.attempt, msg.from
    );
}

/// The process's plan, read from `BRIDGE_SIGNER_FAULT` once (the banner is printed then). A bad
/// value is fatal: a drill must not quietly run without its fault.
pub fn process_plan() -> Option<&'static FaultPlan> {
    static PLAN: std::sync::OnceLock<Option<FaultPlan>> = std::sync::OnceLock::new();
    PLAN.get_or_init(|| match FaultPlan::from_env() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    })
    .as_ref()
}

/// The second version of `msg`: its body's last byte flipped. A Round keeps its sub-kind (a
/// one-byte Round gets a byte appended instead), so it stays the same once-only kind.
pub fn second_version(msg: &WireMsg) -> WireMsg {
    fn flip(b: &mut Vec<u8>, keep: usize) {
        if b.len() > keep {
            let last = b.len() - 1;
            b[last] ^= 0x01;
        } else {
            b.push(0x01);
        }
    }
    let mut m = msg.clone();
    match &mut m.body {
        SessionMsg::Propose(b) => flip(b, 0),
        SessionMsg::Round(b) => flip(b, 1),
        SessionMsg::AckFor(h) => h[31] ^= 0x01,
        _ => {}
    }
    m
}

/// Log one split, as the drills look for it.
pub fn note_split(msg: &WireMsg) {
    let leg = match msg.leg {
        crate::transport::Leg::Pevm => "Pevm",
        crate::transport::Leg::Pgw => "Pgw",
    };
    eprintln!(
        "FAULT INJECTION: sending two versions of a {leg}-leg message (attempt {}, from {})",
        msg.attempt, msg.from
    );
}

/// A transport that applies a [`FaultPlan`] to what it broadcasts (in-process tests).
pub struct FaultyTransport<T> {
    pub inner: T,
    pub plan: FaultPlan,
    self_index: u16,
    peers: u16,
}

impl<T: SessionTransport> FaultyTransport<T> {
    pub fn new(inner: T, plan: FaultPlan, self_index: u16, committee_size: usize) -> Self {
        FaultyTransport { inner, plan, self_index, peers: committee_size as u16 }
    }
}

impl<T: SessionTransport> SessionTransport for FaultyTransport<T> {
    fn broadcast(&mut self, msg: &WireMsg) -> Result<(), MeshError> {
        if let Some(false_msg) = self.plan.forge(msg) {
            return self.inner.broadcast(&false_msg);
        }
        if !self.plan.splits(msg) {
            return self.inner.broadcast(msg);
        }
        note_split(msg);
        let second = second_version(msg);
        let mut failed = Vec::new();
        for p in (0..self.peers).filter(|&p| p != self.self_index) {
            let m = if p % 2 == 0 { msg } else { &second };
            if let Err(e) = self.inner.send_to(p, m) {
                failed.push((p, e.to_string()));
            }
        }
        if failed.is_empty() { Ok(()) } else { Err(MeshError::Undelivered(failed)) }
    }
    fn send_to(&mut self, peer: u16, msg: &WireMsg) -> Result<(), MeshError> {
        if let Some(false_msg) = self.plan.forge(msg) {
            return self.inner.send_to(peer, &false_msg);
        }
        if self.plan.splits(msg) && peer % 2 == 1 {
            note_split(msg);
            return self.inner.send_to(peer, &second_version(msg));
        }
        self.inner.send_to(peer, msg)
    }
    fn poll(&mut self) -> Result<Option<WireMsg>, MeshError> {
        self.inner.poll()
    }
    fn poll_signed(&mut self) -> Result<Option<(WireMsg, Option<crate::wire_auth::SignedFrame>)>, MeshError> {
        self.inner.poll_signed()
    }
    fn verify_forwarded(&self, inner: &[u8]) -> Option<(WireMsg, crate::wire_auth::SignedFrame)> {
        self.inner.verify_forwarded(inner)
    }
    fn sends_v2(&self) -> bool {
        self.inner.sends_v2()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::*;
    use crate::transport::Leg;

    fn msg(leg: Leg, body: SessionMsg) -> WireMsg {
        WireMsg { leg, epoch: 3, payload_hash: [9; 32], attempt: 0, from: 2, body }
    }

    #[test]
    fn parse_names_and_tier1() {
        assert_eq!(FaultPlan::parse("tier1").unwrap().checks, TIER1.into_iter().collect());
        let p = FaultPlan::parse("conflicting-proposals, conflicting-approvals").unwrap();
        assert_eq!(p.checks, [CHECK_CONFLICTING_PROPOSALS, CHECK_CONFLICTING_APPROVALS].into_iter().collect());
        assert!(FaultPlan::parse("invalid-share").is_err(), "attested reasons cannot be injected");
        assert!(FaultPlan::parse("mint-mismatch").is_err());
        assert!(FaultPlan::parse("all").is_err());
        assert!(FaultPlan::parse("nonsense").is_err());
        assert!(FaultPlan::parse("").is_err());
        assert!(!FaultPlan::parse("tier1").unwrap().bad_share);
    }

    #[test]
    fn bad_share_parses_alone_or_with_tier1() {
        let p = FaultPlan::parse("bad-share").unwrap();
        assert!(p.bad_share && p.checks.is_empty());
        let p = FaultPlan::parse("conflicting-proposals, bad-share").unwrap();
        assert!(p.bad_share);
        assert_eq!(p.checks, [CHECK_CONFLICTING_PROPOSALS].into_iter().collect());
        assert!(FaultPlan::parse("bad-share,invalid-share").is_err(), "the reason name is still refused");
        assert!(FaultPlan::parse(" , ").is_err());
    }

    fn share_msg(leg: Leg, share: [u8; 32]) -> WireMsg {
        let mut b = vec![SIGN_SHARE];
        b.extend_from_slice(&share);
        b.extend_from_slice(&[0x77; 32]);
        msg(leg, SessionMsg::Round(b))
    }

    #[test]
    fn a_bad_share_keeps_its_package_and_reaches_every_peer_alike() {
        let plan = FaultPlan::parse("bad-share").unwrap();
        let real = share_msg(Leg::Pgw, [0x11; 32]);
        assert!(plan.corrupts(&real));
        let bad = bad_share_version(&real);
        let (SessionMsg::Round(r), SessionMsg::Round(b)) = (&real.body, &bad.body) else { panic!() };
        assert_eq!(b[0], SIGN_SHARE);
        assert_ne!(b[1..33], r[1..33], "the share is replaced");
        assert_eq!(b[33..], r[33..], "the package hash is kept");
        #[cfg(feature = "tss-integration")]
        assert!(frost_ed25519::round2::SignatureShare::deserialize(&b[1..33]).is_ok(), "it still deserializes");
        // A real share of 7 is replaced too.
        let mut seven = [0u8; 32];
        seven[0] = 7;
        assert_ne!(bad_share_version(&share_msg(Leg::Pgw, seven)), share_msg(Leg::Pgw, seven));

        // Not touched: the Pevm leg, a v1 share, a key-generation round 2, a commitment.
        assert!(!plan.corrupts(&share_msg(Leg::Pevm, [0x11; 32])));
        assert!(!plan.corrupts(&msg(Leg::Pgw, SessionMsg::Round([vec![SIGN_SHARE], vec![0x11; 32]].concat()))));
        assert!(!plan.corrupts(&msg(Leg::Pgw, SessionMsg::Round([vec![SIGN_SHARE], vec![0x11; 200]].concat()))));
        assert!(!plan.corrupts(&msg(Leg::Pgw, SessionMsg::Round([vec![PGW_ROUND1_OR_COMMIT], vec![0; 64]].concat()))));
        assert!(!FaultPlan::parse("tier1").unwrap().corrupts(&real));

        let mut t = FaultyTransport::new(Tap::default(), plan, 2, 6);
        t.broadcast(&real).unwrap();
        t.send_to(1, &real).unwrap();
        t.send_to(4, &real).unwrap();
        assert!(!t.inner.sent.is_empty());
        assert!(t.inner.sent.iter().all(|(_, m)| m == &bad), "one version, to every peer");
    }

    #[test]
    fn the_drill_tokens_parse_and_forge_only_their_own_message() {
        for t in TOKENS {
            assert!(FaultPlan::parse(t).unwrap().checks.is_empty(), "{t}");
        }
        assert!(FaultPlan::parse("bad-mint, conflicting-proposals").unwrap().bad_mint);
        assert!(FaultPlan::parse("bad-mint, mint-mismatch").is_err(), "the reason name is still refused");
        let share = msg(Leg::Pgw, SessionMsg::Round([vec![crate::dkg::DKG_ROUND2_TO, 1, 0], vec![9; 5], vec![0x11; 32]].concat()));
        let decommit = msg(Leg::Pevm, SessionMsg::Round(b"\x01{\"Round2Broad\":{\"rid\":\"aa\",\"decommit\":\"ab12\"}}".to_vec()));
        let mut words = [0u8; 7 * 32];
        words[..32].copy_from_slice(&crate::watch::MINT_TAG);
        words[5 * 32 - 1] = 0xff;
        let propose = msg(Leg::Pevm, SessionMsg::Propose(words.to_vec()));
        let all = [&share, &decommit, &propose];
        for (token, own) in [(BAD_DKG_SHARE, 0), (BAD_PEVM_PROOF, 1), (BAD_MINT, 2), (REPLAY_HEARTBEAT, 9), (BAD_SHARE, 9)] {
            let plan = FaultPlan::parse(token).unwrap();
            for (i, m) in all.iter().enumerate() {
                assert_eq!(plan.forge(m).is_some(), i == own, "{token} and message {i}");
            }
        }
    }

    #[test]
    fn a_bad_dkg_share_keeps_its_recipient_and_header() {
        let real = msg(Leg::Pgw, SessionMsg::Round([vec![crate::dkg::DKG_ROUND2_TO, 1, 0], vec![9; 5], vec![0x11; 32]].concat()));
        let bad = bad_dkg_share_version(&real).unwrap();
        let (SessionMsg::Round(r), SessionMsg::Round(b)) = (&real.body, &bad.body) else { panic!() };
        assert_eq!(b[..8], r[..8]);
        assert_ne!(b[8..], r[8..]);
        assert_ne!(bad_dkg_share_version(&bad), Some(bad.clone()), "a real share of 7 is replaced too");
        // Other rounds, and an unaddressed round 2, are left alone.
        for kind in [0, 1, crate::dkg::DKG_ROUND2, crate::dkg::DKG_ECHO] {
            assert!(bad_dkg_share_version(&msg(Leg::Pgw, SessionMsg::Round(vec![kind; 40]))).is_none());
        }
    }

    #[test]
    fn a_false_mint_is_approved_by_its_own_hash() {
        let mut words = [0u8; 7 * 32];
        words[..32].copy_from_slice(&crate::watch::MINT_TAG);
        words[5 * 32 - 1] = 0xff;
        let sha = crate::coordinator::sha256;
        let ack = |attempt, h| WireMsg { attempt, ..msg(Leg::Pevm, SessionMsg::AckFor(h)) };
        assert!(bad_mint_version(&ack(5, sha(&words))).is_none(), "not proposed here yet");
        let m = WireMsg { attempt: 5, ..msg(Leg::Pevm, SessionMsg::Propose(words.to_vec())) };
        let SessionMsg::Propose(p) = bad_mint_version(&m).unwrap().body else { panic!() };
        let mut expect = words;
        expect[5 * 32 - 2] = 1;
        expect[5 * 32 - 1] = 0;
        assert_eq!(p, expect, "one unit more, and nothing else");
        assert_eq!(bad_mint_version(&ack(5, sha(&words))).unwrap().body, SessionMsg::AckFor(sha(&p)));
        assert!(bad_mint_version(&ack(6, sha(&words))).is_none(), "another attempt's approval is honest");
        // Not a mint: left alone.
        assert!(bad_mint_version(&msg(Leg::Pevm, SessionMsg::Propose(vec![0; 7 * 32]))).is_none());
    }

    #[test]
    fn only_a_restarted_members_first_heartbeat_is_replayed() {
        let f = |t: u8| SignedFrame { canonical: vec![t], sig: [t; 64], key_id: [0; 8] };
        let mut r = Replayer::default();
        r.note(1, [1; 16], Some(&f(1)));
        r.note(2, [2; 16], Some(&f(2)));
        assert!(r.due(0).is_empty(), "nobody restarted");
        r.note(1, [9; 16], Some(&f(9)));
        assert_eq!(r.due(10), vec![(1, f(1))]);
        assert!(r.due(10 + REPLAY_EVERY_SECS - 1).is_empty());
        assert_eq!(r.due(10 + REPLAY_EVERY_SECS), vec![(1, f(1))]);
    }

    #[test]
    fn a_round_message_keeps_its_sub_kind() {
        for (leg, body) in [
            (Leg::Pgw, vec![PGW_ROUND1_OR_COMMIT, 5, 6]),
            (Leg::Pgw, vec![PGW_ROUND1_OR_COMMIT]),
            (Leg::Pgw, vec![PGW_DKG_ECHO, 1]),
            (Leg::Pevm, vec![PEVM_HELLO, 1, 2]),
        ] {
            let m = msg(leg, SessionMsg::Round(body.clone()));
            let s = second_version(&m);
            let SessionMsg::Round(b) = &s.body else { panic!() };
            assert_eq!(b[0], body[0], "sub-kind kept");
            assert_ne!(*b, body, "a different version");
            assert_eq!(once_only(&s), once_only(&m), "the same once-only slot");
            assert_eq!(s.encode().len() >= m.encode().len(), true);
        }
    }

    /// Records what was sent to whom.
    #[derive(Default)]
    struct Tap {
        sent: Vec<(u16, WireMsg)>,
    }
    impl SessionTransport for Tap {
        fn broadcast(&mut self, msg: &WireMsg) -> Result<(), MeshError> {
            for p in 0..6 {
                self.sent.push((p, msg.clone()));
            }
            Ok(())
        }
        fn send_to(&mut self, peer: u16, msg: &WireMsg) -> Result<(), MeshError> {
            self.sent.push((peer, msg.clone()));
            Ok(())
        }
        fn poll(&mut self) -> Result<Option<WireMsg>, MeshError> {
            Ok(None)
        }
    }

    #[test]
    fn odd_peers_get_a_second_version_of_the_named_messages_only() {
        let plan = FaultPlan::parse("conflicting-proposals").unwrap();
        let mut t = FaultyTransport::new(Tap::default(), plan, 2, 6);
        let propose = msg(Leg::Pevm, SessionMsg::Propose(vec![1, 2, 3]));
        t.broadcast(&propose).unwrap();
        let sent = std::mem::take(&mut t.inner.sent);
        assert_eq!(sent.len(), 5, "every peer but this node");
        for (p, m) in &sent {
            assert_ne!(*p, 2);
            if p % 2 == 0 {
                assert_eq!(m, &propose);
            } else {
                assert_eq!(m, &second_version(&propose));
                assert_ne!(m, &propose);
            }
        }
        // Not named: sent unchanged, to everyone.
        let ack = msg(Leg::Pevm, SessionMsg::AckFor([4; 32]));
        t.broadcast(&ack).unwrap();
        assert!(t.inner.sent.iter().all(|(_, m)| m == &ack));
        let round = msg(Leg::Pgw, SessionMsg::Round(vec![PGW_ROUND1_OR_COMMIT, 1]));
        t.inner.sent.clear();
        t.broadcast(&round).unwrap();
        assert!(t.inner.sent.iter().all(|(_, m)| m == &round));
    }
}
