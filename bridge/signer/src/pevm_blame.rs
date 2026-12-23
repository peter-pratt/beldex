//! **Pevm blame proofs (guide R5a).** A member that broadcast an invalid proof during Pevm key
//! generation or aux-info generation.
//!
//! - The vendored cggmp21 (`third_party/`) says which check failed and whom it blames, with the
//!   ids the driver gave to the messages that show it. The drivers keep, per id, the sender,
//!   whether it came as a broadcast, and its signed frame ([`MessageLog`]), early messages
//!   included.
//! - Only checks whose messages are all **broadcasts** are accusable ([`KEYGEN_DECOMMITMENT`],
//!   [`KEYGEN_SCHNORR`], [`AUX_DECOMMITMENT`], [`AUX_PARAMETERS`], the last one also an undersized
//!   Paillier key): reliable broadcast is enforced, so every member checked the same messages.
//!   Any other blame names the members and proves nothing.
//! - Evidence is hashes only (aux-info messages exceed 16 KB):
//!   `0x01 ‖ check ‖ run tag (32) ‖ count ‖ count × SHA-256(canonical ‖ sig)`. The full frames
//!   are saved beside it ([`PevmProof::save`]).
//! - A member co-signs an accusation **only if its own run blamed the same member on identical
//!   evidence bytes** ([`co_signs`]): this node never re-runs a check on another's word.
//!
//! Needs `tss-integration` (like `slash` and `accuse`).

use crate::committee::CommitteeView;
use crate::coordinator::sha256;
use crate::slash::{evidence_kind, FailingCheck, Scheme, SlashReport};
use crate::wire_auth::SignedFrame;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The evidence layout's version byte.
pub const EVIDENCE_VERSION: u8 = 0x01;
/// Keygen: a round-2 decommitment that does not open its round-1 commitment.
pub const KEYGEN_DECOMMITMENT: u8 = 1;
/// Keygen: a round-3 Schnorr proof that does not verify against the round-2 data.
pub const KEYGEN_SCHNORR: u8 = 2;
/// Aux-info: a round-2 decommitment that does not open its round-1 commitment.
pub const AUX_DECOMMITMENT: u8 = 3;
/// Aux-info: invalid ring-Pedersen parameters, or a too-small Paillier modulus (R6).
pub const AUX_PARAMETERS: u8 = 4;
/// Messages one piece of evidence may name (a blame names at most two).
const MAX_MESSAGES: usize = 4;

/// One received protocol message, as the driver fed it to cggmp21.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    pub sender: u16,
    /// It came as a broadcast (the sender's own `kind` byte; every member got that frame).
    pub broadcast: bool,
    /// Its signed frame; `None` over wire v1 (then it is no evidence).
    pub frame: Option<SignedFrame>,
}

/// Every protocol message of one run, by the id the driver gave it.
#[derive(Debug, Default, Clone)]
pub struct MessageLog {
    by_id: BTreeMap<u64, Received>,
}

impl MessageLog {
    pub fn record(&mut self, id: u64, sender: u16, broadcast: bool, frame: Option<SignedFrame>) {
        self.by_id.insert(id, Received { sender, broadcast, frame });
    }

    pub fn get(&self, id: u64) -> Option<&Received> {
        self.by_id.get(&id)
    }

    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }
}

/// One party a run blamed, with the ids of its data and proof messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Blamed {
    pub party: u16,
    pub data_message: u64,
    pub proof_message: u64,
}

/// How a Pevm run ended badly, as the protocol thread reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolFailure {
    /// Aborted by parties cggmp21 names. `check` is the accusable code, or `None` for a check
    /// that is never accused (a message sent to one member, or no proof of a party's own).
    Blame { check: Option<u8>, what: String, blamed: Vec<Blamed> },
    /// Anything else.
    Other(String),
}

/// A proof against one member: the check, the evidence bytes, and the full frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PevmProof {
    pub accused: u16,
    pub check: u8,
    pub run_tag: [u8; 32],
    pub evidence: Vec<u8>,
    pub frames: Vec<SignedFrame>,
}

/// `0x01 ‖ check ‖ run tag ‖ count ‖ count × SHA-256(canonical ‖ sig)`.
pub fn evidence(check: u8, run_tag: &[u8; 32], frames: &[SignedFrame]) -> Vec<u8> {
    let mut v = Vec::with_capacity(35 + 32 * frames.len());
    v.push(EVIDENCE_VERSION);
    v.push(check);
    v.extend_from_slice(run_tag);
    v.push(frames.len() as u8);
    for f in frames {
        v.extend_from_slice(&sha256(&f.wire_bytes()));
    }
    v
}

/// What one run's blame proves: the members it names, and a proof against each one whose
/// messages are all its own signed broadcasts of this run (`check` accusable). Sorted by
/// member.
pub fn prove(check: Option<u8>, run_tag: &[u8; 32], log: &MessageLog, blamed: &[Blamed]) -> (Vec<u16>, Vec<PevmProof>) {
    let mut named: Vec<u16> = blamed.iter().map(|b| b.party).collect();
    named.sort_unstable();
    named.dedup();
    let Some(check) = check else { return (named, vec![]) };
    let mut proofs = Vec::new();
    for b in blamed {
        if proofs.iter().any(|p: &PevmProof| p.accused == b.party) {
            continue;
        }
        let mut ids = vec![b.data_message, b.proof_message];
        ids.dedup();
        let frames: Option<Vec<SignedFrame>> = ids
            .iter()
            .map(|id| {
                let r = log.get(*id)?;
                let f = r.frame.as_ref()?;
                let m = f.msg()?;
                (r.sender == b.party && r.broadcast && m.from == b.party && m.payload_hash == *run_tag).then(|| f.clone())
            })
            .collect();
        if let Some(frames) = frames.filter(|f| !f.is_empty() && f.len() <= MAX_MESSAGES) {
            proofs.push(PevmProof { accused: b.party, check, run_tag: *run_tag, evidence: evidence(check, run_tag, &frames), frames });
        }
    }
    proofs.sort_by_key(|p| p.accused);
    (named, proofs)
}

impl PevmProof {
    /// The report this node makes of it (Pevm, check 8, a bundle).
    pub fn report(&self, committee: &CommitteeView) -> SlashReport {
        SlashReport::with_evidence(
            Scheme::Pevm,
            FailingCheck::PevmProof,
            self.accused,
            committee.epoch,
            committee.height,
            committee.round_height,
            evidence_kind::BUNDLE,
            self.evidence.clone(),
        )
    }

    /// `{"accused":N,"epoch":E,"check":C,"run_tag":"<hex>","evidence":"<hex>","frames":["<canonical‖sig hex>",…]}`
    pub fn to_json(&self, epoch: u64) -> String {
        let frames: Vec<String> = self.frames.iter().map(|f| format!("\"{}\"", hex(&f.wire_bytes()))).collect();
        format!(
            "{{\"accused\":{},\"epoch\":{},\"check\":{},\"run_tag\":\"{}\",\"evidence\":\"{}\",\"frames\":[{}]}}",
            self.accused,
            epoch,
            self.check,
            hex(&self.run_tag),
            hex(&self.evidence),
            frames.join(",")
        )
    }

    /// Save the full frames to `<dir>/pevm-proof-<epoch>-<accused>.json`.
    pub fn save(&self, dir: &Path, epoch: u64) -> Result<PathBuf, String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        let path = dir.join(format!("pevm-proof-{epoch}-{}.json", self.accused));
        std::fs::write(&path, self.to_json(epoch)).map_err(|e| format!("write {}: {e}", path.display()))?;
        Ok(path)
    }
}

/// This node co-signs `report` only if it is Pevm, check 8, a bundle, for this committee's
/// epoch, height and round height, and its own run blamed the same member on identical
/// evidence bytes.
pub fn co_signs(own: &[PevmProof], committee: &CommitteeView, report: &SlashReport) -> bool {
    let Some(ev) = &report.evidence else { return false };
    report.scheme == Scheme::Pevm
        && report.failing_check == FailingCheck::PevmProof
        && ev.kind == evidence_kind::BUNDLE
        && report.epoch == committee.epoch
        && report.height == committee.height
        && report.round_height == committee.round_height
        && own.iter().any(|p| p.accused == report.accused_index && p.evidence == ev.bytes)
}

/// How long a member whose run proved a blame waits for t+1 signatures on its accusation.
pub const ACCUSE_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);

/// After a run whose blame proved `proofs` (this node's own): accuse the lowest proven member
/// and, on the run's mesh, co-sign the accusations [`co_signs`] allows, until a report has
/// t+1 signatures or `window` ends. Returns the completed reports.
pub fn accuse_on_mesh<T: crate::wire::SessionTransport + ?Sized>(
    transport: &mut T,
    committee: &CommitteeView,
    self_index: u16,
    collector: &mut crate::accuse::Collector,
    proofs: &[PevmProof],
    window: std::time::Duration,
    resend: std::time::Duration,
) -> Vec<crate::slash::SignedSlashReport> {
    let Some(lowest) = proofs.iter().filter(|p| p.accused != self_index).min_by_key(|p| p.accused) else { return vec![] };
    if collector.accuse(lowest.report(committee)).is_none() {
        return vec![];
    }
    let check = |r: &SlashReport| co_signs(proofs, committee, r);
    let mut acc = crate::dkg_driver::DkgAccusations {
        collector,
        check: &check,
        accuser_window: window,
        co_sign_window: window,
        resend,
    };
    crate::dkg_driver::exchange_accusations(&mut crate::wire::Budgeted::new(transport), committee, self_index, &mut acc, window)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A threaded wire-v2 mock mesh for the Pevm drivers' tests: every frame carries a mock
/// signature, and `tamper(from, &mut body)` may rewrite a `Round` body before it is signed
/// (the signature is the sender's, as a cheater's would be).
#[cfg(all(test, feature = "cggmp21-interop"))]
pub(crate) mod test_mesh {
    use crate::coordinator::test_support::{mock_frame, mock_verify_frame};
    use crate::wire::{MeshError, SessionMsg, SessionTransport, WireMsg};
    use crate::wire_auth::SignedFrame;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    pub type Tamper = Arc<dyn Fn(u16, &mut Vec<u8>) + Send + Sync>;

    #[derive(Clone)]
    pub struct Mesh {
        inboxes: Arc<Vec<Mutex<VecDeque<(WireMsg, SignedFrame)>>>>,
        tamper: Tamper,
    }

    impl Mesh {
        pub fn new(n: u16, tamper: Tamper) -> Mesh {
            Mesh { inboxes: Arc::new((0..n).map(|_| Mutex::new(VecDeque::new())).collect()), tamper }
        }
        pub fn endpoint(&self, me: u16) -> Ep {
            Ep { mesh: self.clone(), me }
        }
    }

    pub struct Ep {
        mesh: Mesh,
        me: u16,
    }

    impl SessionTransport for Ep {
        fn broadcast(&mut self, msg: &WireMsg) -> Result<(), MeshError> {
            let (n, me) = (self.mesh.inboxes.len() as u16, self.me);
            for p in (0..n).filter(|&p| p != me) {
                self.send_to(p, msg)?;
            }
            Ok(())
        }
        fn send_to(&mut self, peer: u16, msg: &WireMsg) -> Result<(), MeshError> {
            let mut m = msg.clone();
            if let SessionMsg::Round(b) = &mut m.body {
                (self.mesh.tamper)(self.me, b);
            }
            let f = mock_frame(self.me, &m);
            self.mesh.inboxes[peer as usize].lock().unwrap().push_back((m, f));
            Ok(())
        }
        fn poll(&mut self) -> Result<Option<WireMsg>, MeshError> {
            Ok(self.poll_signed()?.map(|(m, _)| m))
        }
        fn poll_signed(&mut self) -> Result<Option<(WireMsg, Option<SignedFrame>)>, MeshError> {
            Ok(self.mesh.inboxes[self.me as usize].lock().unwrap().pop_front().map(|(m, f)| (m, Some(f))))
        }
        fn verify_forwarded(&self, inner: &[u8]) -> Option<(WireMsg, SignedFrame)> {
            mock_verify_frame(inner)
        }
        fn sends_v2(&self) -> bool {
            true
        }
    }

    /// A tamper that flips the first hex digit of `field` inside the cheater's message
    /// variant `variant` (`kind ‖ JSON` bodies, as the Pevm drivers send them).
    pub fn flip_hex_field(cheater: u16, variant: &'static str, field: &'static str) -> Tamper {
        Arc::new(move |from, body: &mut Vec<u8>| {
            if from != cheater || body.len() < 2 {
                return;
            }
            let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(&body[1..]) else { return };
            let Some(s) = v.get_mut(variant).and_then(|m| m.get_mut(field)) else { return };
            let Some(text) = s.as_str() else { return };
            let mut chars: Vec<char> = text.chars().collect();
            chars[0] = if chars[0] == '0' { '1' } else { '0' };
            *s = serde_json::Value::String(chars.into_iter().collect());
            let mut out = vec![body[0]];
            out.extend_from_slice(&serde_json::to_vec(&v).unwrap());
            *body = out;
        })
    }

    /// Test signer keys: seed i → (sk64, pk32).
    pub fn signer_keypair(i: u16) -> ([u8; 64], [u8; 32]) {
        let (pk, sk) = crate::ffi::ed25519_seed_keypair(&[i as u8 + 1; 32]).expect("keypair");
        (sk, pk)
    }

    pub fn collector(i: u16, genesis: [u8; 32]) -> crate::accuse::Collector {
        let sk = signer_keypair(i).0;
        crate::accuse::Collector::new(i, genesis, Box::new(move |m| crate::ffi::ed25519_sign_detached(&sk, m).ok()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coordinator::test_support::mock_frame;
    use crate::transport::Leg;
    use crate::wire::{SessionMsg, WireMsg};

    const TAG: [u8; 32] = [0x51; 32];

    fn committee() -> CommitteeView {
        CommitteeView {
            epoch: 9,
            height: 1080,
            members: (0..4).map(|i| [i as u8; 32]).collect(),
            signer_keys: Vec::new(),
            member_ips: Vec::new(),
            member_x25519: Vec::new(),
            daemon_self_index: None,
            threshold: 3,
            round_height: 0,
        }
    }

    fn frame(from: u16, tag: [u8; 32], body: &[u8]) -> SignedFrame {
        let m = WireMsg { leg: Leg::Pevm, epoch: 9, payload_hash: tag, attempt: 0, from, body: SessionMsg::Round(body.to_vec()) };
        mock_frame(from, &m)
    }

    /// A log of one run: member 2's broadcasts (ids 0, 1), a message member 2 sent to this
    /// node alone (id 2), member 1's broadcast (id 3), and a v1 broadcast of member 3 (id 4).
    fn log() -> MessageLog {
        let mut l = MessageLog::default();
        l.record(0, 2, true, Some(frame(2, TAG, b"\x01commitment")));
        l.record(1, 2, true, Some(frame(2, TAG, b"\x01decommitment")));
        l.record(2, 2, false, Some(frame(2, TAG, b"\x02share")));
        l.record(3, 1, true, Some(frame(1, TAG, b"\x01commitment")));
        l.record(4, 3, true, None);
        l
    }

    #[test]
    fn a_blame_is_proven_only_by_the_accuseds_signed_broadcasts() {
        let l = log();
        let blame = |party, data_message, proof_message| Blamed { party, data_message, proof_message };
        // Member 2's two broadcasts: proven.
        let (named, proofs) = prove(Some(KEYGEN_DECOMMITMENT), &TAG, &l, &[blame(2, 0, 1)]);
        assert_eq!(named, vec![2]);
        assert_eq!(proofs.len(), 1);
        assert_eq!(proofs[0].frames, vec![l.get(0).unwrap().frame.clone().unwrap(), l.get(1).unwrap().frame.clone().unwrap()]);
        // A message sent to one member: named, not proven.
        assert!(prove(Some(KEYGEN_DECOMMITMENT), &TAG, &l, &[blame(2, 0, 2)]).1.is_empty());
        // Another member's message: not proven.
        assert!(prove(Some(KEYGEN_DECOMMITMENT), &TAG, &l, &[blame(2, 0, 3)]).1.is_empty());
        // No signed frame (wire v1), or an id nobody sent: not proven.
        assert!(prove(Some(AUX_PARAMETERS), &TAG, &l, &[blame(3, 4, 4)]).1.is_empty());
        assert!(prove(Some(KEYGEN_DECOMMITMENT), &TAG, &l, &[blame(2, 0, 99)]).1.is_empty());
        // Another run's frame: not proven.
        assert!(prove(Some(KEYGEN_DECOMMITMENT), &[0x52; 32], &l, &[blame(2, 0, 1)]).1.is_empty());
        // One message as both data and proof (the parameter check) is named once.
        let (_, one) = prove(Some(AUX_PARAMETERS), &TAG, &l, &[blame(2, 1, 1)]);
        assert_eq!(one[0].frames.len(), 1);
    }

    #[test]
    fn an_unprovable_blame_names_the_members_and_proves_nothing() {
        let l = log();
        let (named, proofs) = prove(None, &TAG, &l, &[Blamed { party: 2, data_message: 0, proof_message: 1 }, Blamed { party: 1, data_message: 3, proof_message: 3 }]);
        assert_eq!(named, vec![1, 2]);
        assert!(proofs.is_empty());
    }

    #[test]
    fn evidence_is_small_and_pinned_to_the_check_the_run_and_the_messages() {
        let l = log();
        let frames = vec![l.get(0).unwrap().frame.clone().unwrap(), l.get(1).unwrap().frame.clone().unwrap()];
        let ev = evidence(KEYGEN_SCHNORR, &TAG, &frames);
        assert_eq!(ev.len(), 1 + 1 + 32 + 1 + 2 * 32);
        assert_eq!((ev[0], ev[1], &ev[2..34], ev[34]), (EVIDENCE_VERSION, KEYGEN_SCHNORR, &TAG[..], 2));
        assert_eq!(&ev[35..67], &sha256(&frames[0].wire_bytes()));
        assert_ne!(ev, evidence(KEYGEN_DECOMMITMENT, &TAG, &frames), "the check");
        assert_ne!(ev, evidence(KEYGEN_SCHNORR, &[0x52; 32], &frames), "the run");
        assert_ne!(ev, evidence(KEYGEN_SCHNORR, &TAG, &frames[..1]), "the messages");
        let swapped = vec![frames[1].clone(), frames[0].clone()];
        assert_ne!(ev, evidence(KEYGEN_SCHNORR, &TAG, &swapped), "their order");
    }

    #[test]
    fn a_member_co_signs_only_what_its_own_run_blamed() {
        let c = committee();
        let l = log();
        let (_, own) = prove(Some(KEYGEN_DECOMMITMENT), &TAG, &l, &[Blamed { party: 2, data_message: 0, proof_message: 1 }]);
        let report = own[0].report(&c);
        assert!(co_signs(&own, &c, &report));
        // Same member, other evidence bytes.
        let (_, other) = prove(Some(KEYGEN_SCHNORR), &TAG, &l, &[Blamed { party: 2, data_message: 0, proof_message: 1 }]);
        assert!(!co_signs(&own, &c, &other[0].report(&c)));
        // Another member, the same evidence.
        assert!(!co_signs(&own, &c, &SlashReport { accused_index: 1, ..report.clone() }));
        // Another committee height, or round.
        assert!(!co_signs(&own, &c, &SlashReport { height: c.height + 1, ..report.clone() }));
        assert!(!co_signs(&own, &c, &SlashReport { round_height: 130, ..report.clone() }));
        // Another scheme or check.
        assert!(!co_signs(&own, &c, &SlashReport { scheme: Scheme::Pgw, ..report.clone() }));
        assert!(!co_signs(&own, &c, &SlashReport { failing_check: FailingCheck::InvalidDkgPackage, ..report.clone() }));
        // A run that blamed nobody co-signs nothing.
        assert!(!co_signs(&[], &c, &report));
    }

    #[test]
    fn a_proof_is_saved_with_its_full_frames() {
        let l = log();
        let (_, proofs) = prove(Some(KEYGEN_DECOMMITMENT), &TAG, &l, &[Blamed { party: 2, data_message: 0, proof_message: 1 }]);
        let dir = std::env::temp_dir().join(format!("pevm-proof-test-{}", std::process::id()));
        let path = proofs[0].save(&dir, 9).unwrap();
        assert!(path.ends_with("pevm-proof-9-2.json"));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains(&hex(&proofs[0].frames[1].wire_bytes())));
        assert!(text.contains(&hex(&proofs[0].evidence)));
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }
}
