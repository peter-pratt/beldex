//! **Slashing in the `serve` loop** (guide 7.11): what happens, each tick, to the proof the
//! coordinator collected.
//!
//! - Conflicts (kind 1): saved to the evidence directory if the mode detects; turned into a
//!   self-proving report if it builds reports; queued for submission if the reason is allowed,
//!   else printed.
//! - Approvals of a mint this node rejected (R10a, kind 3): the approver is excluded at once;
//!   the report is built and queued the same way.
//! - Bad signature shares a signing run named (R1): every culprit excluded at once; for each
//!   one proven, this node's own accusation (kind 2) is signed and broadcast.
//! - Accusations (kind 2): absorbed by the collector, co-signed only after this node's own
//!   check ([`SlashService::bundle_check`], which refuses what it cannot check), and queued
//!   once t+1 signed.
//! - At startup, conflicts saved by an earlier run of this committee are learnt again.
//!
//! Exclusion happens in every mode; only reporting depends on it.
//!
//! Needs `tss-integration`.

use crate::accuse::{refused_accuser, Absorbed, Accusation, Collector, Submissions};
use crate::coordinator::{Coordinator, ProposalPolicy};
use crate::orchestrator::{Duty, ExecOutcome};
use crate::transport::Leg;
use crate::detect::{load_conflicts, Conflict};
use crate::slash::{encode_frames, evidence_kind, report_for, FailingCheck, Scheme, SignedSlashReport, SlashReport};
use crate::slash_policy::SlashPolicy;
use crate::wire::SessionTransport;
use std::path::{Path, PathBuf};

pub struct SlashService {
    pub policy: SlashPolicy,
    pub evidence_dir: PathBuf,
    pub submissions: Submissions,
    /// Co-signs accusations; None where this node has no signing key to hand (tests).
    pub collector: Option<Collector>,
    /// This node's own check of an accusation's bundle. Refuses everything until the checks of
    /// R1, R3 and R5a are built: a member never co-signs what it did not check itself.
    pub bundle_check: Box<dyn Fn(&SlashReport) -> bool>,
}

impl SlashService {
    pub fn new(policy: SlashPolicy, evidence_dir: PathBuf) -> SlashService {
        SlashService {
            policy,
            evidence_dir,
            submissions: Submissions::new(),
            collector: None,
            bundle_check: Box::new(|_| false),
        }
    }

    /// Learn again the conflicts an earlier run saved for this committee: its epoch and its
    /// standby round (0 for an epoch's committee). Others stay on disk: their indices name
    /// another committee's members, and a standby round shares its epoch's number. One saved
    /// without its round (before the round was kept) is named and left: which committee of the
    /// epoch it names is unknown. Unreadable files are named and left. Returns how many were
    /// learnt.
    pub fn reload<P, S, C, T>(&self, coord: &mut Coordinator<P, S, C>, net: &mut T) -> usize
    where
        P: ProposalPolicy,
        S: FnMut(Leg, &[u8], &[u16], u32) -> Result<Vec<u8>, String>,
        C: FnMut(&Duty, &[u8], &[u8]) -> ExecOutcome,
        T: SessionTransport,
    {
        if !self.evidence_dir.exists() {
            return 0;
        }
        let (saved, bad) = load_conflicts(&self.evidence_dir);
        for (path, why) in bad {
            eprintln!("  evidence file {} could not be read ({why}); left as it is", path.display());
        }
        let mut learnt = 0;
        for s in saved {
            let c = s.conflict;
            if c.epoch != coord.committee.epoch {
                continue;
            }
            match s.round_height {
                Some(r) if r == coord.committee.round_height => {}
                Some(_) => continue,
                None => {
                    println!(
                        "  saved proof against member {} (check {}) names no standby round (saved before rounds were kept): not learnt, left on disk",
                        c.accused, c.check
                    );
                    continue;
                }
            }
            println!("  saved proof against member {} (check {}) learnt again", c.accused, c.check);
            coord.learn_conflict(c, net);
            learnt += 1;
        }
        learnt
    }

    /// Each tick: take the coordinator's conflicts and approvals of rejected mints.
    pub fn drain<P, S, C>(&mut self, coord: &mut Coordinator<P, S, C>, now: u64)
    where
        P: ProposalPolicy,
        S: FnMut(Leg, &[u8], &[u16], u32) -> Result<Vec<u8>, String>,
        C: FnMut(&Duty, &[u8], &[u8]) -> ExecOutcome,
    {
        let (height, round_height) = (coord.committee.height, coord.committee.round_height);
        for c in std::mem::take(&mut coord.conflicts) {
            self.keep(&c, round_height);
            if let Some(r) = report_for(&c, height, round_height) {
                self.report(r, now);
            }
        }
        for a in std::mem::take(&mut coord.mint_approvals) {
            coord.exclude(a.approver, "approved a mint proposal this node's own view of the deposit contradicts");
            let Some(epoch) = a.approval.msg().map(|m| m.epoch) else { continue };
            let bytes = encode_frames(&[&a.proposal, &a.approval]);
            let r = SlashReport::with_evidence(
                Scheme::Pevm,
                FailingCheck::MintMismatch,
                a.approver,
                epoch,
                height,
                round_height,
                evidence_kind::MINT_APPROVAL,
                bytes,
            );
            self.report(r, now);
        }
    }

    /// Bad signature shares a signing run of this committee named (R1): exclude every culprit;
    /// accuse each proven one (a bundle report, signed by this node, broadcast).
    pub fn bad_shares<P, S, C, T>(&mut self, coord: &mut Coordinator<P, S, C>, net: &mut T, culprits: &[u16], proofs: Vec<(u16, Vec<u8>)>)
    where
        P: ProposalPolicy,
        S: FnMut(Leg, &[u8], &[u16], u32) -> Result<Vec<u8>, String>,
        C: FnMut(&Duty, &[u8], &[u8]) -> ExecOutcome,
        T: SessionTransport,
    {
        for &c in culprits {
            coord.exclude(c, "sent a signature share that fails its check");
        }
        if !self.policy.builds_reports() {
            return;
        }
        let Some(collector) = self.collector.as_mut() else { return };
        let (epoch, height, round_height, me) =
            (coord.committee.epoch, coord.committee.height, coord.committee.round_height, coord.self_index);
        for (accused, evidence) in proofs {
            if evidence.len() > crate::slash::MAX_EVIDENCE_BYTES {
                eprintln!("  proof of member {accused}'s bad share is {} bytes, over the limit: not accused", evidence.len());
                continue;
            }
            let r = SlashReport::with_evidence(
                Scheme::Pgw,
                FailingCheck::InvalidSignatureShare,
                accused,
                epoch,
                height,
                round_height,
                evidence_kind::BUNDLE,
                evidence,
            );
            if let Some(own) = collector.accuse(r) {
                println!("  accusing member {accused} of a bad signature share (check 0); collecting co-signatures");
                crate::wire::note_send_failure("slash accusation", net.broadcast(&own.to_wire(epoch, me)));
            }
        }
    }

    /// Accusations received: co-sign what this node checked, reply with its signature,
    /// queue what reached t+1.
    pub fn accusations<P, S, C, T>(&mut self, coord: &mut Coordinator<P, S, C>, net: &mut T, now: u64)
    where
        P: ProposalPolicy,
        S: FnMut(Leg, &[u8], &[u16], u32) -> Result<Vec<u8>, String>,
        C: FnMut(&Duty, &[u8], &[u8]) -> ExecOutcome,
        T: SessionTransport,
    {
        let inbox = std::mem::take(&mut coord.accuse_inbox);
        let Some(collector) = self.collector.as_mut() else { return };
        if !self.policy.builds_reports() {
            return;
        }
        let (epoch, me) = (coord.committee.epoch, coord.self_index);
        for (from, body) in inbox {
            // The mesh authenticated the sender: its accusation must carry its own signature.
            let Some(acc) = Accusation::decode(&body).filter(|a| a.signer == from) else { continue };
            if let Absorbed::Recorded(Some(own)) = collector.absorb(&acc, &coord.committee, &*self.bundle_check) {
                crate::wire::note_send_failure("slash accusation", net.broadcast(&own.to_wire(epoch, me)));
                coord.exclude(acc.report.accused_index, "accused with evidence this node checked");
            }
        }
        for done in collector.take_complete(&coord.committee) {
            let check = done.report.failing_check.to_u8();
            if self.policy.may_submit(check) {
                self.submissions.push(done, now);
            } else {
                println!("slash report (complete, not submitted under {}): {}", self.policy.describe(), done.to_submission_json());
            }
        }
    }

    /// Re-send this node's own accusations still collecting (every sweep).
    pub fn rebroadcast<T: SessionTransport>(&self, epoch: u64, me: u16, net: &mut T) {
        for own in self.collector.iter().flat_map(Collector::own_accusations) {
            crate::wire::note_send_failure("slash accusation", net.broadcast(&own.to_wire(epoch, me)));
        }
    }

    /// Submit the reports due. `submit` hands one to the daemon and, with its `slash_hex`, to a
    /// wallet (or prints it); its result decides whether it is retried. One the daemon refuses
    /// over a member's signature would be refused for ever: it is withdrawn, and queued again
    /// once the collector has threshold signatures without that member's.
    pub fn submit_due(&mut self, now: u64, submit: &mut dyn FnMut(&SignedSlashReport) -> Result<String, String>) {
        for (key, report) in self.submissions.due(now) {
            let r = submit(&report);
            if let Ok(what) = &r {
                println!("slash report against member {} (check {}): {what}", key.0, key.1);
            }
            if let Some(signer) = r.as_ref().err().and_then(|e| refused_accuser(e)) {
                if self.collector.as_mut().is_some_and(|c| c.strike(&report.report, signer)) {
                    eprintln!(
                        "  slash report against member {} (check {}): the daemon does not count member {signer}'s signature; building it again without it",
                        key.0, key.1
                    );
                    self.submissions.withdraw(key);
                    continue;
                }
            }
            self.submissions.outcome(key, &r, now);
        }
    }

    fn keep(&self, c: &Conflict, round_height: u64) {
        if !self.policy.detects() {
            return;
        }
        match c.save(&self.evidence_dir, round_height) {
            Ok(path) => println!("  proof against member {} (check {}) saved to {}", c.accused, c.check, path.display()),
            Err(e) => eprintln!("  proof against member {} (check {}) could not be saved: {e}", c.accused, c.check),
        }
    }

    fn report(&mut self, r: SlashReport, now: u64) {
        if !self.policy.builds_reports() {
            return;
        }
        let check = r.failing_check.to_u8();
        let s = SignedSlashReport::new(r);
        if self.policy.may_submit(check) {
            self.submissions.push(s, now);
        } else {
            println!("slash report (not submitted under {}): {}", self.policy.describe(), s.to_submission_json());
        }
    }
}

/// What `dkg` does with a key-generation equivocation it proved (R4, checks 1 and 7). Guide 13
/// known limit 3 ("`dkg` does not save or submit an R4 equivocation proof"), closed with the
/// human's approval on 2026-12-11. The rules are serve's for its own conflicts (`keep`,
/// `drain`, `report`): saved when the policy detects; a self-proving report (kind 1, the two
/// signed frames, no accusers) when it builds reports; submitted only when it allows the reason.
#[derive(Debug)]
pub struct KeygenEquivocation {
    /// Where the proof was saved, or why it was not (None: the policy does not detect).
    pub saved: Option<Result<PathBuf, String>>,
    /// The report (None: the policy builds none, or the proof does not fit a report).
    pub report: Option<SignedSlashReport>,
    /// Whether to submit `report` (otherwise it is only printed).
    pub submit: bool,
}

/// See [`KeygenEquivocation`]. `height` and `round_height` are the key-generation committee's.
pub fn keygen_equivocation(
    c: &Conflict,
    policy: &SlashPolicy,
    evidence_dir: &Path,
    height: u64,
    round_height: u64,
) -> KeygenEquivocation {
    let saved = policy.detects().then(|| c.save(evidence_dir, round_height));
    let report =
        if policy.builds_reports() { report_for(c, height, round_height).map(SignedSlashReport::new) } else { None };
    let submit = report.is_some() && policy.may_submit(c.check);
    KeygenEquivocation { saved, report, submit }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coordinator::test_support::{committee, mock_frame, mock_sign, mock_verify, Bus};
    use crate::coordinator::{MintApproval, MintPolicy};
    use crate::wire::{SessionMsg, WireMsg};

    type C = Coordinator<MintPolicy, fn(Leg, &[u8], &[u16], u32) -> Result<Vec<u8>, String>, fn(&Duty, &[u8], &[u8]) -> ExecOutcome>;

    fn coord(index: u16) -> C {
        fn done(_: &Duty, _: &[u8], _: &[u8]) -> ExecOutcome {
            ExecOutcome::Submitted
        }
        Coordinator::new(
            committee(6, 4),
            index,
            MintPolicy { contracts: Default::default() },
            mock_verify,
            mock_sign as fn(Leg, &[u8], &[u16], u32) -> Result<Vec<u8>, String>,
            done as fn(&Duty, &[u8], &[u8]) -> ExecOutcome,
        )
    }

    fn propose(from: u16, body: u8) -> WireMsg {
        WireMsg { leg: Leg::Pevm, epoch: 2, payload_hash: [5; 32], attempt: 0, from, body: SessionMsg::Propose(vec![body; 8]) }
    }

    fn conflict(accused: u16, epoch: u64) -> Conflict {
        let (mut a, mut b) = (propose(accused, 1), propose(accused, 2));
        a.epoch = epoch;
        b.epoch = epoch;
        Conflict { accused, leg: Leg::Pevm, epoch, check: 4, first: mock_frame(accused, &a), second: mock_frame(accused, &b) }
    }

    /// Two signed round-1 packages of one key generation from one member (R4, check 1).
    fn split_round1(accused: u16, epoch: u64) -> Conflict {
        let round1 = |v: u8| WireMsg {
            leg: Leg::Pgw,
            epoch,
            payload_hash: [0; 32],
            attempt: 0,
            from: accused,
            body: SessionMsg::Round(vec![crate::detect::PGW_ROUND1_OR_COMMIT, v, v]),
        };
        Conflict {
            accused,
            leg: Leg::Pgw,
            epoch,
            check: crate::detect::CHECK_EQUIVOCATED_COMMITMENT,
            first: mock_frame(accused, &round1(1)),
            second: mock_frame(accused, &round1(2)),
        }
    }

    #[test]
    fn a_keygen_equivocation_is_saved_and_reported_as_serve_would() {
        let c = split_round1(2, 7);
        let policy = |mode: &str, reasons: &str| SlashPolicy::parse(Some(mode), Some(reasons)).unwrap();

        // Submit, reason allowed: saved, reported (kind 1, this committee), submitted.
        let dir = tmpdir("r4-submit");
        let out = keygen_equivocation(&c, &policy("submit", "equivocated-commitment"), &dir, 840, 0);
        let path = out.saved.expect("detects").expect("saved");
        assert!(path.starts_with(&dir));
        let (back, bad) = load_conflicts(&dir);
        assert!(bad.is_empty());
        assert_eq!(
            back,
            vec![crate::detect::SavedConflict { conflict: c.clone(), round_height: Some(0) }],
            "serve reads the same proof back, for this committee"
        );
        let r = out.report.expect("a report");
        assert!(out.submit);
        assert!(r.accusers.is_empty(), "kind 1 proves itself");
        assert_eq!(r.report, report_for(&c, 840, 0).unwrap());
        assert_eq!(
            (r.report.scheme, r.report.failing_check, r.report.accused_index, r.report.epoch, r.report.height),
            (Scheme::Pgw, FailingCheck::EquivocatedCommitment, 2, 7, 840)
        );
        let _ = std::fs::remove_dir_all(&dir);

        // Submit, but not this reason: reported, printed, not submitted.
        let dir = tmpdir("r4-other");
        let out = keygen_equivocation(&c, &policy("submit", "conflicting-proposals"), &dir, 840, 0);
        assert!(matches!(out.saved, Some(Ok(_))));
        assert!(out.report.is_some() && !out.submit);
        let _ = std::fs::remove_dir_all(&dir);

        // Detect: saved, no report.
        let dir = tmpdir("r4-detect");
        let out = keygen_equivocation(&c, &policy("detect", ""), &dir, 840, 0);
        assert!(matches!(out.saved, Some(Ok(_))));
        assert!(out.report.is_none() && !out.submit);
        let _ = std::fs::remove_dir_all(&dir);

        // Off: nothing kept, nothing written.
        let dir = tmpdir("r4-off");
        let out = keygen_equivocation(&c, &policy("off", ""), &dir, 840, 0);
        assert!(out.saved.is_none() && out.report.is_none() && !out.submit);
        assert!(!dir.exists());
    }

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("bridge-slash-service-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn bad_shares_exclude_every_culprit_and_accuse_the_proven_ones() {
        crate::ffi::ensure_init().unwrap();
        for mode in ["off", "submit"] {
            let reasons = if mode == "off" { "" } else { "invalid-share" };
            let mut s = SlashService::new(SlashPolicy::parse(Some(mode), Some(reasons)).unwrap(), tmpdir("r1"));
            let (_, sk) = crate::ffi::ed25519_seed_keypair(&[3; 32]).unwrap();
            s.collector = Some(Collector::new(0, [1; 32], Box::new(move |m| crate::ffi::ed25519_sign_detached(&sk, m).ok())));
            let mut c = coord(0);
            let bus = Bus::new_v2(6);
            let mut net = bus.node(0);
            // Members 2 and 4 failed; only 4's share can be proven.
            s.bad_shares(&mut c, &mut net, &[2, 4], vec![(4, vec![0xab; 40])]);
            assert!(c.faulty.contains(&2) && c.faulty.contains(&4), "{mode}: every culprit excluded");
            let accusations: Vec<Accusation> = bus
                .sent_by(0)
                .iter()
                .filter_map(|m| match &m.body {
                    SessionMsg::SlashAccuseSig(b) => Accusation::decode(b),
                    _ => None,
                })
                .collect();
            if mode == "off" {
                assert!(accusations.is_empty(), "off: no accusation");
            } else {
                assert_eq!(accusations.len(), 1, "submit: one accusation, for the proven share");
                let r = &accusations[0].report;
                assert_eq!((r.scheme, r.failing_check, r.accused_index), (Scheme::Pgw, FailingCheck::InvalidSignatureShare, 4));
                assert_eq!(r.evidence.as_ref().unwrap().kind, evidence_kind::BUNDLE);
                assert_eq!(accusations[0].signer, 0);
            }
        }
    }

    #[test]
    fn saved_conflicts_are_reloaded() {
        let dir = tmpdir("reload");
        conflict(3, 2).save(&dir, 0).unwrap();
        conflict(4, 1).save(&dir, 0).unwrap(); // another epoch's committee: left alone
        conflict(5, 2).save(&dir, 2 * 100 + 40).unwrap(); // a standby round of this epoch: left alone
        // Saved before rounds were kept: which committee of epoch 2 it names is unknown.
        std::fs::write(dir.join("conflict-1-4-old.json"), conflict(1, 2).to_json()).unwrap();
        std::fs::write(dir.join("conflict-9-4-0000000000000000.json"), "not json").unwrap();
        let service = SlashService::new(SlashPolicy::parse(Some("submit"), Some("tier1")).unwrap(), dir.clone());
        let mut c = coord(0);
        let bus = Bus::new_v2(6);
        let mut net = bus.node(0);
        assert_eq!(service.reload(&mut c, &mut net), 1);
        assert!(c.faulty.contains(&3), "this committee's proof is learnt");
        for other in [4, 5, 1] {
            assert!(!c.faulty.contains(&other), "member {other}: another committee's proof, or one naming none");
        }
        assert!(dir.join("conflict-1-4-old.json").exists(), "a proof naming no round is left");

        // The standby round of the same epoch learns its own proof only.
        let mut round = coord(0);
        round.committee.round_height = 2 * 100 + 40;
        let mut net = bus.node(0);
        assert_eq!(service.reload(&mut round, &mut net), 1);
        assert!(round.faulty.contains(&5), "the round's proof is learnt");
        for other in [3, 4, 1] {
            assert!(!round.faulty.contains(&other), "member {other}: not this round's proof");
        }
        assert_eq!(c.conflicts.len(), 1, "acted on again");
        assert!(dir.join("conflict-9-4-0000000000000000.json").exists(), "an unreadable file is left");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_mode_decides_what_is_kept_built_and_queued() {
        for (mode, reasons, saved, queued) in [
            ("off", "", false, 0),
            ("detect", "", true, 0),
            ("shadow", "all", true, 0),
            ("submit", "conflicting-approvals", true, 0),
            ("submit", "tier1", true, 1),
        ] {
            let dir = tmpdir(&format!("mode-{mode}-{queued}"));
            let mut s = SlashService::new(SlashPolicy::parse(Some(mode), Some(reasons)).unwrap(), dir.clone());
            let mut c = coord(0);
            c.conflicts.push(conflict(3, 2));
            s.drain(&mut c, 100);
            assert_eq!(dir.exists() && std::fs::read_dir(&dir).unwrap().count() == 1, saved, "{mode}: saved");
            assert_eq!(s.submissions.len(), queued, "{mode} {reasons}: queued");
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn an_approver_of_a_rejected_mint_is_excluded_in_every_mode() {
        for mode in ["off", "submit"] {
            let mut s = SlashService::new(SlashPolicy::parse(Some(mode), Some(if mode == "off" { "" } else { "mint-mismatch" })).unwrap(), tmpdir("r10a"));
            let mut c = coord(0);
            let approval = WireMsg { body: SessionMsg::AckFor([1; 32]), from: 2, ..propose(2, 0) };
            c.mint_approvals.push(MintApproval { approver: 2, proposal: mock_frame(1, &propose(1, 1)), approval: mock_frame(2, &approval) });
            s.drain(&mut c, 0);
            assert!(c.faulty.contains(&2), "{mode}: excluded");
            assert_eq!(s.submissions.len(), usize::from(mode == "submit"), "{mode}");
            if mode == "submit" {
                let due = s.submissions.due(0);
                let r = &due[0].1.report;
                assert_eq!((r.failing_check, r.accused_index), (FailingCheck::MintMismatch, 2));
                assert_eq!(r.evidence.as_ref().unwrap().kind, evidence_kind::MINT_APPROVAL);
                assert!(!r.needs_accusers());
            }
        }
    }

    #[test]
    fn a_failed_submission_is_retried_and_a_final_refusal_is_not() {
        let mut s = SlashService::new(SlashPolicy::parse(Some("submit"), Some("tier1")).unwrap(), tmpdir("submit"));
        let mut c = coord(0);
        c.conflicts.push(conflict(3, 2));
        c.conflicts.push(conflict(4, 2));
        s.drain(&mut c, 0);
        let mut calls = Vec::new();
        s.submit_due(0, &mut |r| {
            calls.push(r.report.accused_index);
            if r.report.accused_index == 3 { Err("timeout".into()) } else { Err("already forfeited".into()) }
        });
        assert_eq!(calls, vec![3, 4]);
        calls.clear();
        s.submit_due(119, &mut |r| {
            calls.push(r.report.accused_index);
            Ok("tx abc".into())
        });
        assert!(calls.is_empty(), "not before its back-off");
        s.submit_due(120, &mut |r| {
            calls.push(r.report.accused_index);
            Ok("tx abc".into())
        });
        assert_eq!(calls, vec![3], "the refused one is final; the failed one is retried after its back-off");
    }

    /// The devnet case of 2026-12-21: the first t+1 signatures include a slashed member's, the
    /// daemon refuses the report over it, and the report lands rebuilt without it.
    #[test]
    fn a_report_refused_over_a_signature_is_built_again_without_it() {
        crate::ffi::ensure_init().unwrap();
        let keys: Vec<_> = (0..6u8).map(|i| crate::ffi::ed25519_seed_keypair(&[i + 1; 32]).unwrap()).collect();
        let collector = |i: usize| {
            let sk = keys[i].1;
            Collector::new(i as u16, [1; 32], Box::new(move |m| crate::ffi::ed25519_sign_detached(&sk, m).ok()))
        };
        let mut s = SlashService::new(SlashPolicy::parse(Some("submit"), Some("invalid-share")).unwrap(), tmpdir("rebuild"));
        s.collector = Some(collector(0));
        s.bundle_check = Box::new(|_| true);
        let mut c = coord(0);
        c.committee.signer_keys = keys.iter().map(|k| k.0).collect();
        c.committee.threshold = 4;
        let bus = Bus::new_v2(6);
        let mut net = bus.node(0);
        s.bad_shares(&mut c, &mut net, &[5], vec![(5, vec![0xab; 40])]);
        let report = s.collector.as_ref().unwrap().own_accusations()[0].report.clone();
        let hear = |c: &mut Coordinator<_, _, _>, i: usize| {
            c.accuse_inbox.push((i as u16, collector(i).accuse(report.clone()).unwrap().encode()));
        };
        for i in 1..4 {
            hear(&mut c, i);
        }
        s.accusations(&mut c, &mut net, 0);

        // A daemon that counts everyone but member 2.
        let landed = std::cell::RefCell::new(Vec::new());
        let mut daemon = |r: &SignedSlashReport| {
            let signers: Vec<u16> = r.accusers.iter().map(|(i, _)| *i).collect();
            if signers.contains(&2) {
                return Err("daemon returned status 400: bridge.slash_report: slash signature verification failed at accuser index 2".to_string());
            }
            landed.borrow_mut().push(signers);
            Ok("submitted: tx abc".to_string())
        };
        s.submit_due(0, &mut daemon);
        assert!(s.submissions.is_empty(), "withdrawn: it would be refused for ever");
        s.accusations(&mut c, &mut net, 60);
        assert!(s.submissions.is_empty(), "three signatures left");
        hear(&mut c, 4);
        s.accusations(&mut c, &mut net, 120);
        s.submit_due(120, &mut daemon);
        assert_eq!(*landed.borrow(), vec![vec![0, 1, 3, 4]]);
        s.submit_due(1_000_000, &mut daemon);
        assert_eq!(landed.borrow().len(), 1, "landed once");
    }
}
