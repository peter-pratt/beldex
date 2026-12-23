//! **Equivocation detector** (guide 7.7): two different signed messages from one member for
//! one slot of a message it may send only once.
//!
//! The once-only list ([`once_only`]) **must be the daemon's** (`bridge_once_only_check` in
//! `gateway_utils.cpp`): a conflict the chain would not accept is no proof, and a message that
//! may legitimately differ must never look like one.
//!
//! For each once-only message the detector keeps the first signed version per slot
//! `(leg, epoch, payload_hash, attempt, from, check, key id)`. A second, different one yields a
//! [`Conflict`] once per slot; an identical re-send is ignored. Bounded to [`MAX_SLOTS`] slots,
//! the oldest forgotten first.
//!
//! A conflict is saved atomically to `<evidence dir>/conflict-<accused>-<check>-<8 bytes>.json`
//! ([`Conflict::save`]), with the standby round of the committee it was seen in, and reloaded at
//! startup ([`load_conflicts`]), so a restart acts on it again. One share tree serves an epoch's
//! committee and the standby rounds of that epoch, whose members are numbered differently: a
//! proof is learnt again only by the committee it names (epoch and round).
//!
//! std-only.

use crate::coordinator::sha256;
use crate::transport::Leg;
use crate::wire::{SessionMsg, WireMsg};
use crate::wire_auth::SignedFrame;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

/// Check codes (the daemon's `failing_check`).
pub const CHECK_INVALID_SHARE: u8 = 0;
pub const CHECK_EQUIVOCATED_COMMITMENT: u8 = 1;
pub const CHECK_INVALID_DKG_PACKAGE: u8 = 2;
pub const CHECK_UNATTRIBUTED: u8 = 3;
pub const CHECK_CONFLICTING_PROPOSALS: u8 = 4;
pub const CHECK_CONFLICTING_APPROVALS: u8 = 5;
pub const CHECK_CONFLICTING_CONTRIBUTIONS: u8 = 6;
pub const CHECK_CONFLICTING_ECHOES: u8 = 7;
pub const CHECK_PEVM_PROOF: u8 = 8;
pub const CHECK_MINT_MISMATCH: u8 = 9;

/// Round sub-kinds the once-only list names (the first byte of a `Round` body).
/// Pgw: a FROST signing commitment (`frost_sign_driver` SIGN_COMMIT) and a key-generation
/// round-1 package (`dkg` DKG_ROUND1) are both 1.
pub const PGW_ROUND1_OR_COMMIT: u8 = 1;
/// Pgw: a key-generation echo (`dkg` DKG_ECHO).
pub const PGW_DKG_ECHO: u8 = 3;
/// Pevm: a CGGMP21 HELLO; in signing it carries this signer's contribution to the execution id.
pub const PEVM_HELLO: u8 = 9;

/// The check a second, different version of `msg` would prove, if `msg` may be sent only once
/// per slot. Mirrors `bridge_once_only_check` (gateway_utils.cpp).
pub fn once_only(msg: &WireMsg) -> Option<u8> {
    match &msg.body {
        SessionMsg::Propose(_) => Some(CHECK_CONFLICTING_PROPOSALS),
        SessionMsg::AckFor(_) => Some(CHECK_CONFLICTING_APPROVALS),
        SessionMsg::Round(b) => match (msg.leg, b.first().copied()) {
            (Leg::Pgw, Some(PGW_ROUND1_OR_COMMIT)) => Some(CHECK_EQUIVOCATED_COMMITMENT),
            (Leg::Pgw, Some(PGW_DKG_ECHO)) => Some(CHECK_CONFLICTING_ECHOES),
            (Leg::Pevm, Some(PEVM_HELLO)) if b.len() > 1 => Some(CHECK_CONFLICTING_CONTRIBUTIONS),
            _ => None,
        },
        _ => None,
    }
}

/// Two signed versions of one once-only slot from one member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    pub accused: u16,
    pub leg: Leg,
    pub epoch: u64,
    pub check: u8,
    pub first: SignedFrame,
    pub second: SignedFrame,
}

pub const MAX_SLOTS: usize = 65536;

type SlotKey = (u8, u64, [u8; 32], u32, u16, u8, [u8; 8]);

#[derive(Default)]
pub struct Detector {
    first: BTreeMap<SlotKey, SignedFrame>,
    order: VecDeque<SlotKey>,
    reported: BTreeSet<SlotKey>,
}

fn slot_key(msg: &WireMsg, check: u8, key_id: [u8; 8]) -> SlotKey {
    let leg = match msg.leg {
        Leg::Pevm => 0,
        Leg::Pgw => 1,
    };
    (leg, msg.epoch, msg.payload_hash, msg.attempt, msg.from, check, key_id)
}

impl Detector {
    pub fn new() -> Detector {
        Detector::default()
    }

    /// A signed message from its sender. Returns the conflict it proves, the first time.
    pub fn observe(&mut self, msg: &WireMsg, frame: &SignedFrame) -> Option<Conflict> {
        let check = once_only(msg)?;
        let key = slot_key(msg, check, frame.key_id);
        match self.first.get(&key) {
            None => {
                while self.first.len() >= MAX_SLOTS {
                    match self.order.pop_front() {
                        Some(old) => {
                            self.first.remove(&old);
                            self.reported.remove(&old);
                        }
                        None => break,
                    }
                }
                self.first.insert(key, frame.clone());
                self.order.push_back(key);
                None
            }
            Some(first) if first.canonical == frame.canonical => None,
            Some(first) => {
                if !self.reported.insert(key) {
                    return None;
                }
                Some(Conflict {
                    accused: msg.from,
                    leg: msg.leg,
                    epoch: msg.epoch,
                    check,
                    first: first.clone(),
                    second: frame.clone(),
                })
            }
        }
    }

    /// The first signed version held for `msg`'s slot (to forward it), under `key_id`.
    pub fn first_version(&self, msg: &WireMsg, key_id: [u8; 8]) -> Option<&SignedFrame> {
        let check = once_only(msg)?;
        self.first.get(&slot_key(msg, check, key_id))
    }

    pub fn slot_count(&self) -> usize {
        self.first.len()
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

/// Split `canonical ‖ sig` (as the conflict file holds a frame).
fn frame_from(hexed: &str, key_id: [u8; 8]) -> Option<SignedFrame> {
    let b = unhex(hexed)?;
    if b.len() < 64 + crate::wire::WIRE_HEADER_LEN {
        return None;
    }
    let (canonical, sig) = b.split_at(b.len() - 64);
    Some(SignedFrame { canonical: canonical.to_vec(), sig: sig.try_into().ok()?, key_id })
}

/// The value of `"key":` in a flat JSON object of numbers and strings.
fn json_field<'a>(s: &'a str, key: &str) -> Option<&'a str> {
    let at = s.find(&format!("\"{key}\":"))? + key.len() + 3;
    let rest = s[at..].trim_start();
    if let Some(r) = rest.strip_prefix('"') {
        Some(&r[..r.find('"')?])
    } else {
        let end = rest.find([',', '}']).unwrap_or(rest.len());
        Some(rest[..end].trim())
    }
}

impl Conflict {
    /// `{"accused":4,"leg":"pevm","epoch":11,"check":6,"key_id":"<16 hex>","first":"<canonical‖sig hex>","second":"<…>"}`
    pub fn to_json(&self) -> String {
        format!(
            "{{\"accused\":{},\"leg\":\"{}\",\"epoch\":{},\"check\":{},\"key_id\":\"{}\",\"first\":\"{}\",\"second\":\"{}\"}}",
            self.accused,
            match self.leg {
                Leg::Pevm => "pevm",
                Leg::Pgw => "pgw",
            },
            self.epoch,
            self.check,
            hex(&self.first.key_id),
            hex(&self.first.wire_bytes()),
            hex(&self.second.wire_bytes()),
        )
    }

    pub fn from_json(s: &str) -> Result<Conflict, String> {
        let num = |k: &str| -> Result<u64, String> {
            json_field(s, k).ok_or(format!("no {k}"))?.parse().map_err(|e| format!("{k}: {e}"))
        };
        let leg = match json_field(s, "leg").ok_or("no leg")? {
            "pevm" => Leg::Pevm,
            "pgw" => Leg::Pgw,
            other => return Err(format!("leg {other}")),
        };
        let key_id: [u8; 8] = unhex(json_field(s, "key_id").ok_or("no key_id")?)
            .and_then(|v| v.try_into().ok())
            .ok_or("key_id: not 8 hex bytes")?;
        let first = frame_from(json_field(s, "first").ok_or("no first")?, key_id).ok_or("first: not a frame")?;
        let second = frame_from(json_field(s, "second").ok_or("no second")?, key_id).ok_or("second: not a frame")?;
        Ok(Conflict {
            accused: u16::try_from(num("accused")?).map_err(|_| "accused out of range")?,
            leg,
            epoch: num("epoch")?,
            check: u8::try_from(num("check")?).map_err(|_| "check out of range")?,
            first,
            second,
        })
    }

    /// Save atomically (temporary file, then rename) as
    /// `<dir>/conflict-<accused>-<check>-<first 8 bytes of SHA-256(json), hex>.json`, naming the
    /// committee it was seen in: [`Conflict::to_json`] plus `"round_height"`, 0 for an epoch's
    /// committee, else its standby round's height.
    pub fn save(&self, dir: &Path, round_height: u64) -> Result<PathBuf, String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        let mut json = self.to_json();
        json.truncate(json.len() - 1);
        json.push_str(&format!(",\"round_height\":{round_height}}}"));
        let name = format!("conflict-{}-{}-{}.json", self.accused, self.check, hex(&sha256(json.as_bytes())[..8]));
        let path = dir.join(&name);
        let tmp = dir.join(format!(".{name}.tmp"));
        std::fs::write(&tmp, json.as_bytes()).map_err(|e| format!("write {}: {e}", tmp.display()))?;
        std::fs::File::open(&tmp).and_then(|f| f.sync_all()).map_err(|e| format!("sync {}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &path).map_err(|e| format!("rename {}: {e}", path.display()))?;
        Ok(path)
    }
}

/// A conflict as [`load_conflicts`] reads it back.
#[derive(Debug, PartialEq, Eq)]
pub struct SavedConflict {
    pub conflict: Conflict,
    /// The standby round of the committee it was seen in (0: an epoch's committee). None for a
    /// file saved before the round was kept: which committee of its epoch it names is unknown.
    pub round_height: Option<u64>,
}

/// Every conflict saved in `dir`, and the files that did not parse (left in place, named).
pub fn load_conflicts(dir: &Path) -> (Vec<SavedConflict>, Vec<(PathBuf, String)>) {
    let mut ok = Vec::new();
    let mut bad = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else { return (ok, bad) };
    let mut paths: Vec<PathBuf> = rd
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("conflict-") && n.ends_with(".json"))
        })
        .collect();
    paths.sort();
    for p in paths {
        let read = std::fs::read_to_string(&p).map_err(|e| e.to_string()).and_then(|s| {
            let conflict = Conflict::from_json(&s)?;
            let round_height = match json_field(&s, "round_height") {
                None => None,
                Some(v) => Some(v.parse::<u64>().map_err(|e| format!("round_height: {e}"))?),
            };
            Ok(SavedConflict { conflict, round_height })
        });
        match read {
            Ok(c) => ok.push(c),
            Err(e) => bad.push((p, e)),
        }
    }
    (ok, bad)
}

/// Where conflicts and accusations are kept: `BRIDGE_SIGNER_EVIDENCE_DIR`, else
/// `<share dir>/evidence`.
pub fn evidence_dir(share_dir: &Path) -> PathBuf {
    match std::env::var("BRIDGE_SIGNER_EVIDENCE_DIR") {
        Ok(d) if !d.trim().is_empty() => PathBuf::from(d.trim()),
        _ => share_dir.join("evidence"),
    }
}

/// Where a key generation that works in the temporary directory `work` keeps its proofs:
/// `BRIDGE_SIGNER_EVIDENCE_DIR`, else `keygen-evidence/<name of work>` beside `work`. Not inside
/// it: `work` is removed when the run fails, and only a failed run has proofs. One directory per
/// run, because the file names hold the epoch and not the attempt or the standby round.
pub fn keygen_evidence_dir(work: &Path) -> PathBuf {
    match std::env::var("BRIDGE_SIGNER_EVIDENCE_DIR") {
        Ok(d) if !d.trim().is_empty() => PathBuf::from(d.trim()),
        _ => {
            let name = work.file_name().map(|n| n.to_string_lossy().trim_start_matches('.').to_string()).unwrap_or_default();
            work.parent().unwrap_or(Path::new("")).join("keygen-evidence").join(name)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(leg: Leg, from: u16, attempt: u32, body: SessionMsg) -> WireMsg {
        WireMsg { leg, epoch: 11, payload_hash: [5; 32], attempt, from, body }
    }
    fn signed(m: &WireMsg) -> SignedFrame {
        SignedFrame { canonical: m.encode(), sig: [m.encode().len() as u8; 64], key_id: [7; 8] }
    }

    #[test]
    fn two_different_proposals_from_one_leader_conflict() {
        let mut d = Detector::new();
        let a = msg(Leg::Pevm, 4, 0, SessionMsg::Propose(vec![1]));
        let b = msg(Leg::Pevm, 4, 0, SessionMsg::Propose(vec![2, 2]));
        assert!(d.observe(&a, &signed(&a)).is_none());
        assert!(d.observe(&a, &signed(&a)).is_none(), "an identical re-send is no conflict");
        let c = d.observe(&b, &signed(&b)).expect("conflict");
        assert_eq!((c.accused, c.leg, c.epoch, c.check), (4, Leg::Pevm, 11, CHECK_CONFLICTING_PROPOSALS));
        assert_eq!(c.first.canonical, a.encode());
        assert_eq!(c.second.canonical, b.encode());
        assert!(d.observe(&b, &signed(&b)).is_none(), "emitted once per slot");
        assert_eq!(d.first_version(&b, [7; 8]).unwrap().canonical, a.encode());
    }

    #[test]
    fn each_once_only_kind_is_caught() {
        let cases: Vec<(Leg, SessionMsg, SessionMsg, u8)> = vec![
            (Leg::Pgw, SessionMsg::Propose(vec![1]), SessionMsg::Propose(vec![2]), 4),
            (Leg::Pevm, SessionMsg::AckFor([1; 32]), SessionMsg::AckFor([2; 32]), 5),
            (Leg::Pgw, SessionMsg::Round(vec![1, 1]), SessionMsg::Round(vec![1, 2]), 1),
            (Leg::Pgw, SessionMsg::Round(vec![3, 1]), SessionMsg::Round(vec![3, 2]), 7),
            (Leg::Pevm, SessionMsg::Round(vec![9, 1]), SessionMsg::Round(vec![9, 2]), 6),
        ];
        for (leg, a, b, check) in cases {
            let mut d = Detector::new();
            let (a, b) = (msg(leg, 1, 0, a), msg(leg, 1, 0, b));
            d.observe(&a, &signed(&a));
            assert_eq!(d.observe(&b, &signed(&b)).map(|c| c.check), Some(check), "{:?}", a.body);
        }
    }

    #[test]
    fn multi_message_kinds_are_ignored() {
        let cases: Vec<(Leg, SessionMsg, SessionMsg)> = vec![
            (Leg::Pgw, SessionMsg::Round(vec![2, 1]), SessionMsg::Round(vec![2, 2])), // per-recipient
            (Leg::Pevm, SessionMsg::Round(vec![1, 1]), SessionMsg::Round(vec![1, 2])), // cggmp21 rounds
            (Leg::Pevm, SessionMsg::Round(vec![9]), SessionMsg::Round(vec![9, 9])),    // an empty HELLO
            (Leg::Pgw, SessionMsg::Round(vec![9, 1]), SessionMsg::Round(vec![9, 2])),
            (Leg::Pgw, SessionMsg::Signature(vec![1]), SessionMsg::Signature(vec![2])),
            (Leg::Pgw, SessionMsg::RotationAckSig(vec![1]), SessionMsg::RotationAckSig(vec![2])),
            (Leg::Pgw, SessionMsg::Probe([1; 16]), SessionMsg::Probe([2; 16])), // instance.rs judges those
        ];
        for (leg, a, b) in cases {
            let mut d = Detector::new();
            let (a, b) = (msg(leg, 1, 0, a), msg(leg, 1, 0, b));
            d.observe(&a, &signed(&a));
            assert!(d.observe(&b, &signed(&b)).is_none(), "{:?}", a.body);
        }
    }

    #[test]
    fn another_attempt_sender_or_session_is_another_slot() {
        let mut d = Detector::new();
        let a = msg(Leg::Pgw, 1, 0, SessionMsg::Propose(vec![1]));
        d.observe(&a, &signed(&a));
        for b in [
            msg(Leg::Pgw, 1, 1, SessionMsg::Propose(vec![2])),
            msg(Leg::Pgw, 2, 0, SessionMsg::Propose(vec![2])),
            msg(Leg::Pevm, 1, 0, SessionMsg::Propose(vec![2])),
            WireMsg { payload_hash: [6; 32], ..msg(Leg::Pgw, 1, 0, SessionMsg::Propose(vec![2])) },
            WireMsg { epoch: 12, ..msg(Leg::Pgw, 1, 0, SessionMsg::Propose(vec![2])) },
        ] {
            assert!(d.observe(&b, &signed(&b)).is_none());
        }
        // Signed for another key: another conversation, not provable as one.
        let b = msg(Leg::Pgw, 1, 0, SessionMsg::Propose(vec![2]));
        let mut other_key = signed(&b);
        other_key.key_id = [8; 8];
        assert!(d.observe(&b, &other_key).is_none());
    }

    /// `dkg-auto` and the standby remove their work directory when a run fails, which is the only
    /// time a proof exists: the proof stays, readable, and no other run's files share its place.
    #[test]
    fn a_failed_key_generation_keeps_its_proofs() {
        let root = std::env::temp_dir().join(format!("bx-keygen-evidence-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let works = [".dkg-4-0", ".dkg-4-1", "shares-standby.dkg-4"].map(|n| root.join(n));
        let (a, b) = (msg(Leg::Pgw, 2, 0, SessionMsg::Propose(vec![1])), msg(Leg::Pgw, 2, 0, SessionMsg::Propose(vec![2])));
        let c = Conflict { accused: 2, leg: Leg::Pgw, epoch: 11, check: CHECK_CONFLICTING_PROPOSALS, first: signed(&a), second: signed(&b) };
        for work in &works {
            std::fs::create_dir_all(work).unwrap();
            let path = c.save(&keygen_evidence_dir(work), 0).unwrap();
            assert!(!path.starts_with(work), "{}", path.display());
            std::fs::remove_dir_all(work).unwrap();
        }
        for work in &works {
            let (ok, bad) = load_conflicts(&keygen_evidence_dir(work));
            assert_eq!((ok.len(), bad.len()), (1, 0), "{}", work.display());
            assert_eq!(ok[0].conflict, c);
        }
        assert_eq!(keygen_evidence_dir(&works[0]), root.join("keygen-evidence").join("dkg-4-0"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn memory_is_bounded() {
        let mut d = Detector::new();
        for i in 0..(MAX_SLOTS as u32 + 3) {
            let m = msg(Leg::Pgw, 1, i, SessionMsg::Propose(vec![1]));
            d.observe(&m, &signed(&m));
        }
        assert_eq!(d.slot_count(), MAX_SLOTS);
    }

    /// The markers the drivers use are the ones the list names.
    #[test]
    fn sub_kinds_match_the_key_generation_markers() {
        assert_eq!(PGW_ROUND1_OR_COMMIT, crate::dkg::DKG_ROUND1);
        assert_eq!(PGW_DKG_ECHO, crate::dkg::DKG_ECHO);
        assert_ne!(crate::dkg::DKG_ROUND2, PGW_ROUND1_OR_COMMIT);
        assert_ne!(crate::dkg::DKG_ROUND2_TO, PGW_DKG_ECHO);
        assert_ne!(crate::dkg::DKG_HELLO, PGW_ROUND1_OR_COMMIT);
    }

    #[test]
    fn a_conflict_is_kept_on_disk() {
        let dir = std::env::temp_dir().join(format!("bridge-detect-{}-{:?}", std::process::id(), std::thread::current().id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut d = Detector::new();
        let a = msg(Leg::Pevm, 4, 2, SessionMsg::Round(vec![9, 1, 2]));
        let b = msg(Leg::Pevm, 4, 2, SessionMsg::Round(vec![9, 1, 3]));
        d.observe(&a, &signed(&a));
        let c = d.observe(&b, &signed(&b)).unwrap();
        let path = c.save(&dir, 400).unwrap();
        assert!(path.file_name().unwrap().to_str().unwrap().starts_with("conflict-4-6-"));
        std::fs::write(dir.join("conflict-9-9-junk.json"), b"{not json").unwrap();
        // One saved before the round was kept: it loads, naming no round.
        std::fs::write(dir.join("conflict-4-6-old.json"), c.to_json()).unwrap();
        let (loaded, bad) = load_conflicts(&dir);
        assert_eq!(
            loaded,
            vec![
                SavedConflict { conflict: c.clone(), round_height: Some(400) },
                SavedConflict { conflict: c, round_height: None },
            ]
        );
        assert_eq!(bad.len(), 1, "an unparseable file is left and named");
        assert!(dir.join("conflict-9-9-junk.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
