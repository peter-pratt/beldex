//! **Accusations and submission** (guide 7.10).
//!
//! - An attested report (kind 2, a bundle t+1 members checked themselves) travels between
//!   members as an [`Accusation`] in a `SlashAccuseSig` message: the report, one member's
//!   index and its signature over the report message (`SlashReport::canonical`).
//! - The [`Collector`] signs this node's own accusations and co-signs another member's
//!   **only after its own check of the evidence holds**; a report it refused once it never
//!   signs. A report with threshold valid, distinct signatures is handed out once.
//! - Only members the daemon counts as accusers count here ([`cannot_accuse`]): it refuses the
//!   whole report over the signature of one whose bond is forfeited. A report it still refuses
//!   over a signature ([`refused_accuser`]) is built again without that one.
//! - The [`Submissions`] queue holds one report per `(accused, check)`, due at once, and
//!   backs off `min(60 * 2^min(attempts, 6), 3600)` s after a failure. A refusal saying the
//!   bond is already slashed or forfeited is final.
//!
//! Needs `tss-integration` (ed25519 through libsodium, like the rest of `slash`).

use crate::committee::CommitteeView;
use crate::coordinator::sha256;
use crate::ffi::ed25519_verify_consensus;
use crate::slash::{evidence_kind, FailingCheck, Scheme, SignedSlashReport, SlashReport, MAX_EVIDENCE_BYTES};
use crate::transport::Leg;
use crate::wire::{SessionMsg, WireMsg};
use std::collections::{BTreeMap, BTreeSet};

/// One member's signature on a report, as it travels on the mesh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accusation {
    pub report: SlashReport,
    pub signer: u16,
    pub sig: [u8; 64],
}

impl Accusation {
    /// `scheme ‖ failing_check ‖ accused(u16) ‖ epoch(u64) ‖ height(u64) ‖ round_height(u64) ‖
    /// evidence_kind ‖ evidence_len(u32) ‖ evidence ‖ signer(u16) ‖ sig(64)`, little endian.
    /// (The guide's body plus `round_height`, which this tree's v3 report message carries.)
    pub fn encode(&self) -> Vec<u8> {
        let r = &self.report;
        let (kind, ev): (u8, &[u8]) = match &r.evidence {
            Some(e) => (e.kind, &e.bytes),
            None => (0, &[]),
        };
        let mut v = Vec::with_capacity(32 + ev.len() + 66);
        v.push(r.scheme.to_u8());
        v.push(r.failing_check.to_u8());
        v.extend_from_slice(&r.accused_index.to_le_bytes());
        v.extend_from_slice(&r.epoch.to_le_bytes());
        v.extend_from_slice(&r.height.to_le_bytes());
        v.extend_from_slice(&r.round_height.to_le_bytes());
        v.push(kind);
        v.extend_from_slice(&(ev.len() as u32).to_le_bytes());
        v.extend_from_slice(ev);
        v.extend_from_slice(&self.signer.to_le_bytes());
        v.extend_from_slice(&self.sig);
        v
    }

    /// Inverse of [`encode`](Self::encode). Lengths must match exactly; the evidence is a
    /// bundle of at most [`MAX_EVIDENCE_BYTES`].
    pub fn decode(b: &[u8]) -> Option<Accusation> {
        let mut at = 0usize;
        let mut take = |n: usize| -> Option<&[u8]> {
            let s = b.get(at..at.checked_add(n)?)?;
            at += n;
            Some(s)
        };
        let scheme = Scheme::from_u8(take(1)?[0])?;
        let check = FailingCheck::from_u8(take(1)?[0])?;
        let accused = u16::from_le_bytes(take(2)?.try_into().ok()?);
        let epoch = u64::from_le_bytes(take(8)?.try_into().ok()?);
        let height = u64::from_le_bytes(take(8)?.try_into().ok()?);
        let round_height = u64::from_le_bytes(take(8)?.try_into().ok()?);
        let kind = take(1)?[0];
        let len = u32::from_le_bytes(take(4)?.try_into().ok()?) as usize;
        if kind != evidence_kind::BUNDLE || len == 0 || len > MAX_EVIDENCE_BYTES {
            return None;
        }
        let evidence = take(len)?.to_vec();
        let signer = u16::from_le_bytes(take(2)?.try_into().ok()?);
        let sig: [u8; 64] = take(64)?.try_into().ok()?;
        if at != b.len() {
            return None;
        }
        let report = SlashReport::with_evidence(scheme, check, accused, epoch, height, round_height, kind, evidence);
        Some(Accusation { report, signer, sig })
    }

    /// The mesh message carrying it: Pgw, `payload_hash = SHA-256(body)`, attempt 0.
    pub fn to_wire(&self, epoch: u64, from: u16) -> WireMsg {
        let body = self.encode();
        WireMsg { leg: Leg::Pgw, epoch, payload_hash: sha256(&body), attempt: 0, from, body: SessionMsg::SlashAccuseSig(body) }
    }
}

/// What happened to an accusation [`Collector::absorb`] was given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Absorbed {
    /// Not one this collector takes (malformed, a bad signature, not a bundle, the accused
    /// signing against itself).
    Ignored,
    /// This node's own check of the evidence failed: never co-signed.
    Refused,
    /// The sender's signature was recorded. `Some` is this node's own, to send back once
    /// (the first time it co-signs the report).
    Recorded(Option<Accusation>),
}

struct Entry {
    signed: SignedSlashReport,
    refused: bool,
    handed_out: bool,
    /// This node's own check of the evidence held (or it made the report itself).
    checked: bool,
    own: Option<[u8; 64]>,
    /// Signers whose signature the daemon refused in this report: never counted in it again.
    struck: BTreeSet<u16>,
}

/// Collects signatures on attested reports until threshold (guide 7.10).
pub struct Collector {
    self_index: u16,
    genesis: [u8; 32],
    /// Signs a report message with this node's bridge-signer key (the key itself stays where
    /// it is kept).
    sign: Box<dyn Fn(&[u8]) -> Option<[u8; 64]>>,
    reports: BTreeMap<[u8; 32], Entry>,
    /// Members the chain does not count as accusers now ([`Collector::set_barred`]).
    barred: BTreeSet<u16>,
}

/// Reports remembered at most (oldest dropped first).
const MAX_REPORTS: usize = 256;

impl Collector {
    pub fn new(self_index: u16, genesis: [u8; 32], sign: Box<dyn Fn(&[u8]) -> Option<[u8; 64]>>) -> Collector {
        Collector { self_index, genesis, sign, reports: BTreeMap::new(), barred: BTreeSet::new() }
    }

    /// The members the chain does not count as accusers now ([`cannot_accuse`]), replacing the
    /// last view: their signatures are kept but not counted, and this node, if it is one of
    /// them, signs nothing more.
    pub fn set_barred(&mut self, members: &[u16]) {
        self.barred = members.iter().copied().collect();
    }

    /// The daemon refused `report` over member `signer`'s signature: count it no more there, and
    /// hand the report out again once threshold others have signed. False if it is not held.
    pub fn strike(&mut self, report: &SlashReport, signer: u16) -> bool {
        let k = self.key(report);
        let Some(e) = self.reports.get_mut(&k) else { return false };
        e.struck.insert(signer);
        e.handed_out = false;
        true
    }

    fn key(&self, report: &SlashReport) -> [u8; 32] {
        sha256(&report.canonical(&self.genesis))
    }

    fn entry(&mut self, report: &SlashReport) -> &mut Entry {
        let k = self.key(report);
        if !self.reports.contains_key(&k) && self.reports.len() >= MAX_REPORTS {
            if let Some(old) = self.reports.keys().next().copied() {
                self.reports.remove(&old);
            }
        }
        self.reports.entry(k).or_insert_with(|| Entry {
            signed: SignedSlashReport::new(report.clone()),
            refused: false,
            handed_out: false,
            checked: false,
            own: None,
            struck: BTreeSet::new(),
        })
    }

    fn sign_own(&mut self, report: &SlashReport) -> Option<Accusation> {
        if self.barred.contains(&self.self_index) {
            return None;
        }
        let msg = report.canonical(&self.genesis);
        let me = self.self_index;
        let sig = match self.entry(report).own {
            Some(s) => s,
            None => (self.sign)(&msg)?,
        };
        let e = self.entry(report);
        e.own = Some(sig);
        if !e.signed.accusers.iter().any(|(i, _)| *i == me) {
            e.signed.accusers.push((me, sig));
        }
        Some(Accusation { report: report.clone(), signer: me, sig })
    }

    /// This node's own accusation (it checked the evidence itself).
    pub fn accuse(&mut self, report: SlashReport) -> Option<Accusation> {
        if report.accused_index == self.self_index || report.evidence.as_ref().is_none_or(|e| e.kind != evidence_kind::BUNDLE) {
            return None;
        }
        self.entry(&report).checked = true;
        self.sign_own(&report)
    }

    /// Another member's accusation. `check` is this node's own verification of the report's
    /// evidence (scheme, check, epoch and height for this committee, and the evidence itself).
    pub fn absorb(&mut self, acc: &Accusation, committee: &CommitteeView, check: &dyn Fn(&SlashReport) -> bool) -> Absorbed {
        let r = &acc.report;
        if r.evidence.as_ref().is_none_or(|e| e.kind != evidence_kind::BUNDLE)
            || acc.signer == r.accused_index
            || usize::from(r.accused_index) >= committee.size()
        {
            return Absorbed::Ignored;
        }
        let Some(pk) = committee.signer_key(usize::from(acc.signer)) else { return Absorbed::Ignored };
        if !ed25519_verify_consensus(&acc.sig, &r.canonical(&self.genesis), &pk) {
            return Absorbed::Ignored;
        }
        let me = self.self_index;
        let first_look = {
            let e = self.entry(r);
            if e.refused {
                return Absorbed::Refused;
            }
            !e.checked
        };
        // Never co-sign what this node did not check for itself, and never against itself.
        if first_look && r.accused_index != me && !check(r) {
            self.entry(r).refused = true;
            eprintln!(
                "  refusing to co-sign an accusation against member {} (check {}): this node's own check of the evidence fails",
                r.accused_index,
                r.failing_check.to_u8()
            );
            return Absorbed::Refused;
        }
        let e = self.entry(r);
        e.checked |= r.accused_index != me;
        if !e.signed.accusers.iter().any(|(i, _)| *i == acc.signer) {
            e.signed.accusers.push((acc.signer, acc.sig));
        }
        if e.own.is_some() || r.accused_index == me {
            return Absorbed::Recorded(None);
        }
        Absorbed::Recorded(self.sign_own(r))
    }

    /// Reports with threshold valid, distinct signatures of members that count, each handed out
    /// once (again after a [`strike`](Self::strike)), carrying those signatures only.
    pub fn take_complete(&mut self, committee: &CommitteeView) -> Vec<SignedSlashReport> {
        let genesis = self.genesis;
        let mut out = Vec::new();
        for e in self.reports.values_mut() {
            if e.handed_out || e.refused {
                continue;
            }
            let counts = |i: &u16| !self.barred.contains(i) && !e.struck.contains(i);
            if e.signed.accusers.iter().filter(|(i, _)| counts(i)).count() < committee.threshold {
                continue;
            }
            let mut signed = e.signed.clone();
            signed.accusers.retain(|(i, _)| counts(i));
            if signed.verify(committee, &genesis) {
                e.handed_out = true;
                out.push(signed);
            }
        }
        out
    }

    /// This node's own accusations, for the periodic re-broadcast.
    pub fn own_accusations(&self) -> Vec<Accusation> {
        self.reports
            .values()
            .filter(|e| !e.handed_out && !self.barred.contains(&self.self_index) && !e.struck.contains(&self.self_index))
            .filter_map(|e| e.own.map(|sig| Accusation { report: e.signed.report.clone(), signer: self.self_index, sig }))
            .collect()
    }
}

/// The member whose signature the daemon refused a report over, from its reason
/// (`verify_bridge_slash_accusers`, gateway_utils.cpp).
pub fn refused_accuser(reason: &str) -> Option<u16> {
    let (_, rest) = reason.split_once("slash signature verification failed at accuser index ")?;
    rest.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()
}

/// A report waiting to be submitted.
struct Pending {
    report: SignedSlashReport,
    attempts: u32,
    due: u64,
    finished: bool,
}

/// Back-off after `attempts` failed submissions: `min(60 * 2^min(attempts, 6), 3600)` seconds.
pub fn backoff_secs(attempts: u32) -> u64 {
    (60u64 << attempts.min(6)).min(3600)
}

/// Whether a refusal is final: the bond is already gone, so retrying cannot help.
pub fn is_final_refusal(reason: &str) -> bool {
    let r = reason.to_ascii_lowercase();
    r.contains("already slashed") || r.contains("already forfeited")
}

/// One report per `(accused, check)`, submitted with back-off (guide 7.10).
#[derive(Default)]
pub struct Submissions {
    queue: BTreeMap<(u16, u8), Pending>,
}

impl Submissions {
    pub fn new() -> Submissions {
        Submissions::default()
    }

    /// Queue a report, due at once. A second one for the same `(accused, check)` is dropped.
    pub fn push(&mut self, report: SignedSlashReport, now: u64) -> bool {
        let key = (report.report.accused_index, report.report.failing_check.to_u8());
        if self.queue.contains_key(&key) {
            return false;
        }
        self.queue.insert(key, Pending { report, attempts: 0, due: now, finished: false });
        true
    }

    /// The reports due now.
    pub fn due(&self, now: u64) -> Vec<((u16, u8), SignedSlashReport)> {
        self.queue
            .iter()
            .filter(|(_, p)| !p.finished && p.due <= now)
            .map(|(k, p)| (*k, p.report.clone()))
            .collect()
    }

    /// How a submission went. Accepted, or refused for good: finished. Otherwise retried later.
    pub fn outcome(&mut self, key: (u16, u8), result: &Result<String, String>, now: u64) {
        let Some(p) = self.queue.get_mut(&key) else { return };
        match result {
            Ok(_) => p.finished = true,
            Err(e) if is_final_refusal(e) => {
                eprintln!("  slash report against member {} (check {}): {e}; not retried", key.0, key.1);
                p.finished = true;
            }
            Err(e) => {
                p.attempts += 1;
                p.due = now + backoff_secs(p.attempts);
                eprintln!(
                    "  slash report against member {} (check {}) failed: {e}; retrying in {} s",
                    key.0,
                    key.1,
                    backoff_secs(p.attempts)
                );
            }
        }
    }

    /// Forget a report: another may be queued for the same `(accused, check)`.
    pub fn withdraw(&mut self, key: (u16, u8)) {
        self.queue.remove(&key);
    }

    pub fn is_finished(&self, key: (u16, u8)) -> bool {
        self.queue.get(&key).is_some_and(|p| p.finished)
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}

#[cfg(feature = "evm-watcher")]
fn unhex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Whether a `bridge_get_seats` row's bond is forfeited; `unlock` names its unlock height.
#[cfg(feature = "evm-watcher")]
fn gone(e: &serde_json::Value, unlock: &str) -> bool {
    e.get("forfeited")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or_else(|| e.get(unlock).and_then(serde_json::Value::as_u64) == Some(u64::MAX))
}

/// The committee indices the daemon does not count as accusers, from a `bridge_get_seats`
/// result, by its own rule (`get_bridge_committee`, `bridge_signer_keys` in
/// master_node_list.cpp): a member counts while it holds a seat that is not forfeited, with
/// the signer key this committee knows it by. None if the reply carries no seats.
#[cfg(feature = "evm-watcher")]
pub fn cannot_accuse(seats: &serde_json::Value, committee: &CommitteeView) -> Option<Vec<u16>> {
    let rows = seats.get("seats")?.as_array()?;
    let field = |e: &serde_json::Value, name: &str| e.get(name).and_then(|v| v.as_str()).and_then(unhex32);
    let counts = |i: usize, member: &[u8; 32]| {
        rows.iter().any(|e| {
            field(e, "master_node_pubkey").as_ref() == Some(member)
                && !gone(e, "bond_unlock_height")
                && field(e, "signer_ed25519") == committee.signer_key(i)
        })
    };
    Some((0..).zip(&committee.members).filter(|(i, m)| !counts(usize::from(*i), m)).map(|(i, _)| i).collect())
}

/// The committee indices whose bond is forfeited on chain, from a `bridge_get_seats` result:
/// a seat, or a held bond of a departed node, marked `forfeited` (or, from a daemon without
/// that field, with an unlock height of `u64::MAX`), matched to the committee by master node.
#[cfg(feature = "evm-watcher")]
pub fn forfeited_seats(seats: &serde_json::Value, committee: &CommitteeView) -> Vec<u16> {
    let mut keys = Vec::new();
    for e in seats.get("seats").and_then(|v| v.as_array()).into_iter().flatten() {
        if gone(e, "bond_unlock_height") {
            keys.extend(e.get("master_node_pubkey").and_then(|v| v.as_str()).and_then(unhex32));
        }
    }
    for e in seats.get("departed_bonds").and_then(|v| v.as_array()).into_iter().flatten() {
        if gone(e, "unlock_height") {
            keys.extend(e.get("master_node").and_then(|v| v.as_str()).and_then(unhex32));
        }
    }
    let mut out: Vec<u16> = committee
        .members
        .iter()
        .enumerate()
        .filter(|(_, m)| keys.contains(m))
        .map(|(i, _)| i as u16)
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// The `slash_hex` of the daemon's `bridge.slash_report` reply.
#[cfg(feature = "evm-watcher")]
pub fn slash_hex_from_reply(reply: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(reply).ok()?;
    v.get("slash_hex")?.as_str().map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ffi::ed25519_sign_detached;

    /// Deterministic test keys: seed i → (sk64, pk32) through libsodium.
    fn keypair(i: u8) -> ([u8; 64], [u8; 32]) {
        let (pk, sk) = crate::ffi::ed25519_seed_keypair(&[i + 1; 32]).expect("keypair");
        (sk, pk)
    }

    fn committee(n: usize, t: usize) -> CommitteeView {
        CommitteeView {
            epoch: 7,
            height: 1234,
            members: (0..n).map(|i| [i as u8 + 0x40; 32]).collect(),
            signer_keys: (0..n).map(|i| keypair(i as u8).1).collect(),
            member_ips: Vec::new(),
            member_x25519: Vec::new(),
            daemon_self_index: None,
            threshold: t,
            round_height: 0,
        }
    }

    const GENESIS: [u8; 32] = [0x11; 32];

    fn bundle(accused: u16) -> SlashReport {
        SlashReport::with_evidence(Scheme::Pgw, FailingCheck::InvalidSignatureShare, accused, 7, 1234, 0, evidence_kind::BUNDLE, vec![0xab; 40])
    }

    fn collector(i: u16) -> Collector {
        let sk = keypair(i as u8).0;
        Collector::new(i, GENESIS, Box::new(move |m| ed25519_sign_detached(&sk, m).ok()))
    }

    #[test]
    fn an_accusation_round_trips() {
        let mut c = collector(1);
        let acc = c.accuse(bundle(3)).expect("signed");
        assert_eq!(Accusation::decode(&acc.encode()), Some(acc.clone()));
        let body = acc.encode();
        assert!(Accusation::decode(&body[..body.len() - 1]).is_none(), "truncated");
        let mut longer = body.clone();
        longer.push(0);
        assert!(Accusation::decode(&longer).is_none(), "trailing bytes");
        let w = acc.to_wire(7, 1);
        assert_eq!(w.payload_hash, sha256(&body));
        assert_eq!((w.leg, w.attempt), (Leg::Pgw, 0));
        // Only bundles travel as accusations.
        let frames = SlashReport::with_evidence(Scheme::Pgw, FailingCheck::ConflictingProposals, 3, 7, 1234, 0, evidence_kind::FRAMES, vec![1; 8]);
        assert!(c.accuse(frames).is_none());
        assert!(c.accuse(bundle(1)).is_none(), "never against itself");
    }

    #[test]
    fn members_co_sign_only_what_they_checked() {
        let (n, t) = (6, 4);
        let com = committee(n, t);
        let mut accuser = collector(0);
        let acc = accuser.accuse(bundle(5)).unwrap();

        // A member whose own check holds co-signs, once.
        let mut yes = collector(1);
        let Absorbed::Recorded(Some(reply)) = yes.absorb(&acc, &com, &|_| true) else { panic!("co-signs") };
        assert_eq!(reply.signer, 1);
        assert_eq!(yes.absorb(&acc, &com, &|_| true), Absorbed::Recorded(None), "only once");

        // A member whose own check fails refuses, and keeps refusing.
        let mut no = collector(2);
        assert_eq!(no.absorb(&acc, &com, &|_| false), Absorbed::Refused);
        assert_eq!(no.absorb(&acc, &com, &|_| true), Absorbed::Refused, "a refused report is never signed");

        // A forged signature is ignored.
        let mut forged = acc.clone();
        forged.sig[0] ^= 1;
        assert_eq!(collector(3).absorb(&forged, &com, &|_| true), Absorbed::Ignored);
        // The accused's own "accusation" of itself is ignored.
        let mut accused = collector(5);
        let self_acc = Accusation { signer: 5, sig: ed25519_sign_detached(&keypair(5).0, &bundle(5).canonical(&GENESIS)).unwrap(), report: bundle(5) };
        assert_eq!(accused.absorb(&self_acc, &com, &|_| true), Absorbed::Ignored);

        // Threshold: the accuser gathers t valid signatures, then the report is handed out once.
        for i in 1..t as u16 {
            let mut m = collector(i);
            let Absorbed::Recorded(Some(r)) = m.absorb(&acc, &com, &|_| true) else { panic!() };
            assert!(accuser.take_complete(&com).is_empty() || i == t as u16 - 1);
            assert!(matches!(accuser.absorb(&r, &com, &|_| true), Absorbed::Recorded(None)));
        }
        let done = accuser.take_complete(&com);
        assert_eq!(done.len(), 1);
        assert!(done[0].verify(&com, &GENESIS));
        assert!(accuser.take_complete(&com).is_empty(), "handed out once");
        assert!(accuser.own_accusations().is_empty(), "no re-broadcast once complete");
    }

    /// `c` hears every one of `from` accuse member 5.
    fn hear(c: &mut Collector, com: &CommitteeView, from: &[u16]) {
        for &i in from {
            let a = collector(i).accuse(bundle(5)).unwrap();
            assert!(matches!(c.absorb(&a, com, &|_| true), Absorbed::Recorded(_)));
        }
    }

    fn accusers(r: &SignedSlashReport) -> Vec<u16> {
        let mut v: Vec<u16> = r.accusers.iter().map(|(i, _)| *i).collect();
        v.sort_unstable();
        v
    }

    /// The daemon refuses a whole report over a forfeited member's signature: it is not
    /// counted, and not carried even when enough others signed.
    #[test]
    fn a_barred_members_signature_neither_counts_nor_travels() {
        let com = committee(6, 4);
        let mut c = collector(0);
        c.set_barred(&[2]);
        c.accuse(bundle(5)).unwrap();
        hear(&mut c, &com, &[1, 2, 3]);
        assert!(c.take_complete(&com).is_empty(), "four signatures, three that count");
        hear(&mut c, &com, &[4]);
        let done = c.take_complete(&com);
        assert_eq!(done.len(), 1);
        assert_eq!(accusers(&done[0]), vec![0, 1, 3, 4]);
        // The view is replaced, not added to: a forfeiture a reorg undid counts again.
        let mut c = collector(0);
        c.set_barred(&[2]);
        c.accuse(bundle(5)).unwrap();
        hear(&mut c, &com, &[1, 2, 3]);
        c.set_barred(&[]);
        assert_eq!(accusers(&c.take_complete(&com)[0]), vec![0, 1, 2, 3]);
    }

    /// A member that is barred itself signs nothing, but still completes the others' report.
    #[test]
    fn a_barred_member_does_not_co_sign() {
        let com = committee(6, 4);
        let mut me = collector(2);
        me.set_barred(&[2]);
        assert!(me.accuse(bundle(5)).is_none());
        let mut me = collector(2);
        me.set_barred(&[2]);
        let looks = std::cell::Cell::new(0);
        let look = |_: &SlashReport| {
            looks.set(looks.get() + 1);
            true
        };
        for i in [0, 1, 3, 4] {
            let a = collector(i).accuse(bundle(5)).unwrap();
            assert_eq!(me.absorb(&a, &com, &look), Absorbed::Recorded(None));
        }
        assert_eq!(looks.get(), 1, "the evidence is checked once");
        assert!(me.own_accusations().is_empty());
        assert_eq!(accusers(&me.take_complete(&com)[0]), vec![0, 1, 3, 4]);
    }

    /// A report refused over one signature is handed out again without it, also when the
    /// signature that replaces it came after the first hand-out.
    #[test]
    fn a_struck_signature_is_replaced() {
        let com = committee(6, 4);
        let mut c = collector(0);
        c.accuse(bundle(5)).unwrap();
        hear(&mut c, &com, &[1, 2, 3]);
        assert_eq!(accusers(&c.take_complete(&com)[0]), vec![0, 1, 2, 3]);
        assert!(c.strike(&bundle(5), 2));
        assert!(c.take_complete(&com).is_empty(), "three left");
        assert_eq!(c.own_accusations().len(), 1, "still collecting: sent again");
        hear(&mut c, &com, &[2]);
        assert!(c.take_complete(&com).is_empty(), "the struck member signing again changes nothing");
        hear(&mut c, &com, &[4]);
        assert_eq!(accusers(&c.take_complete(&com)[0]), vec![0, 1, 3, 4]);
        assert!(c.take_complete(&com).is_empty(), "handed out once");
        assert!(!c.strike(&bundle(4), 2), "a report it does not hold");
    }

    #[test]
    fn the_refused_accuser_is_read_from_the_daemons_reason() {
        // As logged on the devnet, 2026-12-21.
        let r = "daemon returned status 400: bridge.slash_report: slash signature verification failed at accuser index 2";
        assert_eq!(refused_accuser(r), Some(2));
        assert_eq!(refused_accuser(&format!("{r}; more")), Some(2));
        assert_eq!(refused_accuser("slash signature verification failed at accuser index "), None);
        assert_eq!(refused_accuser("insufficient slash accusers (3 < required 4)"), None);
    }

    /// The daemon's rule: a seat, not forfeited, with the key the committee knows.
    #[cfg(feature = "evm-watcher")]
    #[test]
    fn who_cannot_accuse_follows_the_daemons_rule() {
        let com = committee(6, 4);
        let hex = |b: &[u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let row = |i: usize, key: &[u8; 32], forfeited: bool| {
            serde_json::json!({"master_node_pubkey": hex(&com.members[i]), "signer_ed25519": hex(key), "forfeited": forfeited, "bond_unlock_height": 0})
        };
        let seats = serde_json::json!({
            "seats": [
                row(0, &com.signer_keys[0], false),
                row(1, &com.signer_keys[1], true),  // slashed
                row(2, &[9; 32], false),            // registered again with another key
                row(4, &com.signer_keys[4], false),
                row(5, &com.signer_keys[5], false)
            ],
            // Left, its bond still held: it can be slashed, but does not count as an accuser.
            "departed_bonds": [{"master_node": hex(&com.members[3]), "forfeited": false, "unlock_height": 9}]
        });
        assert_eq!(cannot_accuse(&seats, &com), Some(vec![1, 2, 3]));
        assert_eq!(cannot_accuse(&serde_json::json!({}), &com), None, "no seats in the reply: unknown");
    }

    fn signed(accused: u16, check: FailingCheck) -> SignedSlashReport {
        SignedSlashReport::new(SlashReport { failing_check: check, ..bundle(accused) })
    }

    #[test]
    fn submissions_dedupe_back_off_and_finish() {
        let mut q = Submissions::new();
        assert!(q.push(signed(3, FailingCheck::InvalidSignatureShare), 100));
        assert!(!q.push(signed(3, FailingCheck::InvalidSignatureShare), 100), "one per (accused, check)");
        assert!(q.push(signed(3, FailingCheck::InvalidDkgPackage), 100));
        assert_eq!(q.due(100).len(), 2, "due at once");
        let k = (3, FailingCheck::InvalidSignatureShare.to_u8());
        q.outcome(k, &Err("connection refused".into()), 100);
        assert_eq!(q.due(159).len(), 1);
        assert_eq!(q.due(220).len(), 2, "after 120 s");
        assert_eq!(backoff_secs(0), 60);
        assert_eq!(backoff_secs(1), 120);
        assert_eq!(backoff_secs(5), 1920);
        assert_eq!(backoff_secs(6), 3600);
        assert_eq!(backoff_secs(30), 3600);
        q.outcome(k, &Ok("slash_hex".into()), 220);
        assert!(q.is_finished(k));
        assert_eq!(q.due(1_000_000).len(), 1);
    }

    #[test]
    fn already_slashed_is_final() {
        let mut q = Submissions::new();
        q.push(signed(4, FailingCheck::ConflictingApprovals), 0);
        let k = (4, FailingCheck::ConflictingApprovals.to_u8());
        q.outcome(k, &Err("bridge.slash_report: the accused's bridge bond is Already Forfeited".into()), 0);
        assert!(q.is_finished(k));
        assert!(q.due(u64::MAX).is_empty());
        assert!(is_final_refusal("already slashed this epoch"));
        assert!(!is_final_refusal("timeout after 5000ms"));
    }

    /// A code no report carries (unattributed, reserved, unknown) gives no report and no
    /// accusation.
    #[test]
    fn codes_no_report_carries_give_none() {
        let frame = |b: u8| crate::wire_auth::SignedFrame { canonical: vec![b; 70], sig: [b; 64], key_id: [0; 8] };
        for code in [3u8, 10, 11, 200, 255] {
            let attributed = FailingCheck::from_u8(code).is_some_and(FailingCheck::is_attributed);
            assert!(!attributed, "code {code}");
            let c = crate::detect::Conflict { accused: 1, leg: Leg::Pgw, epoch: 7, check: code, first: frame(1), second: frame(2) };
            assert!(crate::slash::report_for(&c, 1234, 0).is_none(), "code {code}");
        }
        let mut body = collector(1).accuse(bundle(3)).unwrap().encode();
        body[1] = 10;
        assert!(Accusation::decode(&body).is_none(), "an unknown check does not decode");
    }

    #[cfg(feature = "evm-watcher")]
    #[test]
    fn forfeited_seats_are_read_from_seats_and_departed_bonds() {
        let com = committee(6, 4);
        let hex = |i: u8| [i + 0x40; 32].iter().map(|b| format!("{b:02x}")).collect::<String>();
        let seats = serde_json::json!({
            "seats": [
                {"master_node_pubkey": hex(1), "forfeited": true, "bond_unlock_height": 5},
                {"master_node_pubkey": hex(2), "forfeited": false, "bond_unlock_height": u64::MAX},
                {"master_node_pubkey": hex(3), "bond_unlock_height": u64::MAX},
                {"master_node_pubkey": "00".repeat(32), "forfeited": true}
            ],
            "departed_bonds": [
                {"master_node": hex(4), "forfeited": true, "unlock_height": 9},
                {"master_node": hex(5), "forfeited": false, "unlock_height": 9}
            ]
        });
        assert_eq!(forfeited_seats(&seats, &com), vec![1, 3, 4], "an explicit false wins; a non-member is ignored");
        assert!(forfeited_seats(&serde_json::json!({}), &com).is_empty());
        assert_eq!(slash_hex_from_reply(r#"{"slash_hex":"82ab","accused":"00"}"#).as_deref(), Some("82ab"));
    }
}
