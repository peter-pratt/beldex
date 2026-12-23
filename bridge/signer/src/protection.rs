//! **Slashing protection** (guide 7.1, 7.2): what this node has already said, kept on disk
//! **before** it says it, so it can never say two different things in one slot.
//!
//! An honest node can equivocate by accident: a restart forgets the nonces and contributions it
//! sent, a rebuilt release is not byte-for-byte the same, and a member answering an equivocating
//! leader could approve both versions. Each of those is a slashable pair of signed messages. So
//! before the first message of a kind goes out for `(leg, session, attempt)`, its body is written
//! durably; a later one for that slot goes out only if it is identical.
//!
//! [`Protection::claim`] answers [`Claim::Fresh`] (recorded now: send), [`Claim::Again`] (the
//! same body was recorded before: send it again) or [`Claim::Conflict`] (something else was
//! recorded: **do not send**). Any error means: send nothing.
//!
//! The disk record keeps one file per slot, created whole or not at all (written to a
//! temporary file, synced, then hard-linked into place, which fails if the slot exists) and
//! synced with its directory before `Fresh` is returned. A record directory holds a `.record`
//! marker written when its share tree was generated: a share tree whose record has neither the
//! marker nor any slot has lost its record (shares restored without it), and the signer refuses
//! to start on it rather than sign again what it may have signed before.
//!
//! [`ShareLock`]: one process per share tree. Two processes on one tree would each have their
//! own nonces and their own idea of what was sent.
//!
//! std-only.

use crate::coordinator::sha256;
use crate::transport::Leg;
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

/// What a slot holds (the record's kind code, part of the slot's name).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A leader's proposal; body = the proposal bytes.
    Propose = 1,
    /// An approval; body = SHA-256 of the approved proposal.
    Approve = 2,
    /// A FROST signing commitment; body = the commitment round payload.
    FrostCommit = 3,
    /// A CGGMP21 signing HELLO's contribution; body = the HELLO payload.
    PevmContribution = 4,
}

/// One slot: at most one body per `(leg, session, attempt, kind)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Slot {
    pub leg: Leg,
    pub session: [u8; 32],
    pub attempt: u32,
    pub kind: Kind,
}

impl Slot {
    pub fn new(leg: Leg, session: [u8; 32], attempt: u32, kind: Kind) -> Slot {
        Slot { leg, session, attempt, kind }
    }

    /// The slot's file name: hex SHA-256 of
    /// `"BRIDGE_PROTECT_V1" ‖ leg ‖ session ‖ attempt (u32 LE) ‖ kind`.
    pub fn file_name(&self) -> String {
        let mut b = Vec::with_capacity(17 + 1 + 32 + 4 + 1);
        b.extend_from_slice(b"BRIDGE_PROTECT_V1");
        b.push(match self.leg {
            Leg::Pevm => 0,
            Leg::Pgw => 1,
        });
        b.extend_from_slice(&self.session);
        b.extend_from_slice(&self.attempt.to_le_bytes());
        b.push(self.kind as u8);
        sha256(&b).iter().map(|x| format!("{x:02x}")).collect()
    }
}

/// The answer to a claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Claim {
    /// Nothing was recorded for the slot; this body now is. Send it.
    Fresh,
    /// This very body was recorded before. Sending it again says nothing new.
    Again,
    /// A different body was recorded: sending this one would be equivocation. Do not send.
    Conflict { recorded: Vec<u8> },
}

impl Claim {
    /// Whether the claimed body may be sent.
    pub fn may_send(&self) -> bool {
        matches!(self, Claim::Fresh | Claim::Again)
    }
}

/// A record that could not be read or written, or refuses every claim. Send nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectionError(pub String);

impl std::fmt::Display for ProtectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "slashing protection: {}", self.0)
    }
}

/// What this node has said, by slot.
pub trait Protection: Send + Sync {
    /// Record `body` for `slot` unless something is recorded there already (see [`Claim`]).
    fn claim(&self, slot: &Slot, body: &[u8]) -> Result<Claim, ProtectionError>;
    /// The body recorded for `slot`, if any (a restarted leader repeats its proposal).
    fn recorded(&self, slot: &Slot) -> Result<Option<Vec<u8>>, ProtectionError>;
}

/// Claim and say whether the body may be sent, logging why not. An error is a no.
pub fn may_send(p: &dyn Protection, slot: &Slot, body: &[u8], what: &str) -> bool {
    match p.claim(slot, body) {
        Ok(c) if c.may_send() => true,
        Ok(Claim::Conflict { .. }) => {
            eprintln!(
                "  slashing protection: not sending {what} for attempt {} ({:?}): a different one was sent before",
                slot.attempt, slot.leg
            );
            false
        }
        Ok(_) => false,
        Err(e) => {
            eprintln!("  {e}: not sending {what} for attempt {}", slot.attempt);
            false
        }
    }
}

/// The marker written into a share tree's record when the tree is generated.
pub const MARKER: &str = ".record";

/// The on-disk record (one file per slot).
pub struct DiskRecord {
    dir: PathBuf,
    lock: Mutex<()>,
}

impl DiskRecord {
    /// Open the record in `dir`, creating the directory (mode 0700) if needed.
    ///
    /// A record with neither the [`MARKER`] nor any slot belongs to a share tree restored
    /// without its record: refused, unless `first_start` (the operator says this tree never
    /// signed anything: `BRIDGE_SIGNER_FIRST_START=1`), which writes the marker.
    pub fn open(dir: &Path, first_start: bool) -> Result<DiskRecord, ProtectionError> {
        create_private_dir(dir)?;
        let rec = DiskRecord { dir: dir.to_path_buf(), lock: Mutex::new(()) };
        if !dir.join(MARKER).exists() && rec.slots()?.is_empty() {
            if !first_start {
                return Err(ProtectionError(format!(
                    "{} has no slashing-protection record (no {MARKER} marker and no entries): these shares \
                     may have been restored without the record of what they signed. Restore the record with \
                     the shares; only if this share tree has never signed anything, start once with \
                     BRIDGE_SIGNER_FIRST_START=1",
                    dir.display()
                )));
            }
            mark(dir)?;
        }
        Ok(rec)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn slots(&self) -> Result<Vec<PathBuf>, ProtectionError> {
        let rd = std::fs::read_dir(&self.dir).map_err(|e| ProtectionError(format!("read {}: {e}", self.dir.display())))?;
        Ok(rd
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| !n.starts_with('.')))
            .collect())
    }

    /// Remove slots older than `max_age` (by modification time). Dot files are never removed.
    /// Keep `max_age` well beyond the evidence window: a slot pruned too early lets a body be
    /// sent again that may differ from one still provable.
    pub fn prune(&self, max_age: Duration) -> Result<usize, ProtectionError> {
        let _g = self.lock.lock().map_err(|_| ProtectionError("lock poisoned".into()))?;
        let now = SystemTime::now();
        let mut removed = 0;
        for p in self.slots()? {
            let old = std::fs::metadata(&p)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| now.duration_since(t).ok())
                .is_some_and(|age| age > max_age);
            if old && std::fs::remove_file(&p).is_ok() {
                removed += 1;
            }
        }
        Ok(removed)
    }
}

impl Protection for DiskRecord {
    fn claim(&self, slot: &Slot, body: &[u8]) -> Result<Claim, ProtectionError> {
        let _g = self.lock.lock().map_err(|_| ProtectionError("lock poisoned".into()))?;
        let path = self.dir.join(slot.file_name());
        if let Some(recorded) = read_slot(&path)? {
            return Ok(if recorded == body { Claim::Again } else { Claim::Conflict { recorded } });
        }
        // Written whole to a temporary file, then linked into place: the link fails if another
        // process claimed the slot meanwhile, so exactly one body ever lands there.
        let tmp = self.dir.join(format!(".tmp-{}-{}", std::process::id(), slot.file_name()));
        let write = || -> std::io::Result<()> {
            let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).open(&tmp)?;
            f.write_all(body)?;
            f.sync_all()
        };
        write().map_err(|e| ProtectionError(format!("write {}: {e}", tmp.display())))?;
        let linked = std::fs::hard_link(&tmp, &path);
        let _ = std::fs::remove_file(&tmp);
        match linked {
            Ok(()) => {
                sync_dir(&self.dir)?;
                Ok(Claim::Fresh)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let recorded = read_slot(&path)?.ok_or_else(|| ProtectionError("slot vanished".into()))?;
                Ok(if recorded == body { Claim::Again } else { Claim::Conflict { recorded } })
            }
            Err(e) => Err(ProtectionError(format!("record {}: {e}", path.display()))),
        }
    }

    fn recorded(&self, slot: &Slot) -> Result<Option<Vec<u8>>, ProtectionError> {
        let _g = self.lock.lock().map_err(|_| ProtectionError("lock poisoned".into()))?;
        read_slot(&self.dir.join(slot.file_name()))
    }
}

fn read_slot(path: &Path) -> Result<Option<Vec<u8>>, ProtectionError> {
    match std::fs::read(path) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(ProtectionError(format!("read {}: {e}", path.display()))),
    }
}

fn sync_dir(dir: &Path) -> Result<(), ProtectionError> {
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| ProtectionError(format!("sync {}: {e}", dir.display())))
}

fn create_private_dir(dir: &Path) -> Result<(), ProtectionError> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir).map_err(|e| ProtectionError(format!("create {}: {e}", dir.display())))
}

/// Write the [`MARKER`] into a record directory (creating it): done when a share tree is
/// generated, so the tree's record is known to exist from its first signature on.
pub fn mark(dir: &Path) -> Result<(), ProtectionError> {
    create_private_dir(dir)?;
    let m = dir.join(MARKER);
    std::fs::write(&m, b"bridge signer slashing-protection record\n")
        .map_err(|e| ProtectionError(format!("write {}: {e}", m.display())))?;
    sync_dir(dir)
}

/// Where a share tree's record lives: `BRIDGE_SIGNER_PROTECTION_DIR`, else `<share dir>/protection`
/// (so it moves, and is backed up, with the shares).
pub fn record_dir(share_dir: &Path) -> PathBuf {
    match std::env::var("BRIDGE_SIGNER_PROTECTION_DIR") {
        Ok(d) if !d.trim().is_empty() => PathBuf::from(d.trim()),
        _ => share_dir.join("protection"),
    }
}

/// An in-memory record. **Tests only**: it forgets everything on restart.
#[derive(Default)]
pub struct MemoryRecord {
    slots: Mutex<HashMap<Slot, Vec<u8>>>,
}

impl MemoryRecord {
    pub fn new() -> MemoryRecord {
        MemoryRecord::default()
    }
}

impl Protection for MemoryRecord {
    fn claim(&self, slot: &Slot, body: &[u8]) -> Result<Claim, ProtectionError> {
        let mut s = self.slots.lock().map_err(|_| ProtectionError("lock poisoned".into()))?;
        Ok(match s.get(slot) {
            Some(r) if r == body => Claim::Again,
            Some(r) => Claim::Conflict { recorded: r.clone() },
            None => {
                s.insert(*slot, body.to_vec());
                Claim::Fresh
            }
        })
    }

    fn recorded(&self, slot: &Slot) -> Result<Option<Vec<u8>>, ProtectionError> {
        Ok(self.slots.lock().map_err(|_| ProtectionError("lock poisoned".into()))?.get(slot).cloned())
    }
}

/// The record of a node that has stopped signing: refuses every claim, so every path that
/// records before it sends declines.
pub struct RefuseAll(pub String);

impl Protection for RefuseAll {
    fn claim(&self, _: &Slot, _: &[u8]) -> Result<Claim, ProtectionError> {
        Err(ProtectionError(format!("signing stopped: {}", self.0)))
    }
    fn recorded(&self, _: &Slot) -> Result<Option<Vec<u8>>, ProtectionError> {
        Err(ProtectionError(format!("signing stopped: {}", self.0)))
    }
}

/// The record every part of a process shares (the coordinator and the signing drivers), with
/// the one switch that stops it: once [`Guard::stop`] is called every claim is refused, so every
/// path that records before it sends declines, wherever it holds the record.
pub struct Guard {
    inner: Box<dyn Protection>,
    stopped: Mutex<Option<String>>,
}

impl Guard {
    pub fn new(inner: Box<dyn Protection>) -> std::sync::Arc<Guard> {
        std::sync::Arc::new(Guard { inner, stopped: Mutex::new(None) })
    }

    /// Refuse every claim from now on (until the process restarts).
    pub fn stop(&self, why: &str) {
        if let Ok(mut s) = self.stopped.lock() {
            s.get_or_insert_with(|| why.to_string());
        }
    }

    pub fn stopped(&self) -> Option<String> {
        self.stopped.lock().ok().and_then(|s| s.clone())
    }
}

impl Protection for Guard {
    fn claim(&self, slot: &Slot, body: &[u8]) -> Result<Claim, ProtectionError> {
        if let Some(why) = self.stopped() {
            return RefuseAll(why).claim(slot, body);
        }
        self.inner.claim(slot, body)
    }
    fn recorded(&self, slot: &Slot) -> Result<Option<Vec<u8>>, ProtectionError> {
        if let Some(why) = self.stopped() {
            return RefuseAll(why).recorded(slot);
        }
        self.inner.recorded(slot)
    }
}

/// An exclusive lock on `<share dir>/signer.lock`, held for the life of the process.
pub struct ShareLock {
    _file: std::fs::File,
    path: PathBuf,
}

impl ShareLock {
    /// Take the lock, or fail if another process holds it.
    pub fn acquire(share_dir: &Path) -> Result<ShareLock, String> {
        let path = share_dir.join("signer.lock");
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(|e| format!("open {}: {e}", path.display()))?;
        match file.try_lock() {
            Ok(()) => Ok(ShareLock { _file: file, path }),
            Err(std::fs::TryLockError::WouldBlock) => Err(format!(
                "another signer process holds {}: one process per share tree (two would each sign with their \
                 own nonces, which is slashable)",
                path.display()
            )),
            Err(std::fs::TryLockError::Error(e)) => Err(format!("lock {}: {e}", path.display())),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "bridge-protect-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn slot(attempt: u32, kind: Kind) -> Slot {
        Slot::new(Leg::Pevm, [7; 32], attempt, kind)
    }

    fn claims(p: &dyn Protection) {
        let s = slot(0, Kind::Propose);
        assert_eq!(p.claim(&s, b"one").unwrap(), Claim::Fresh);
        assert_eq!(p.claim(&s, b"one").unwrap(), Claim::Again);
        assert_eq!(p.claim(&s, b"two").unwrap(), Claim::Conflict { recorded: b"one".to_vec() });
        assert_eq!(p.recorded(&s).unwrap(), Some(b"one".to_vec()));
        // Another attempt, kind, leg or session is another slot.
        assert_eq!(p.claim(&slot(1, Kind::Propose), b"two").unwrap(), Claim::Fresh);
        assert_eq!(p.claim(&slot(0, Kind::Approve), b"two").unwrap(), Claim::Fresh);
        assert_eq!(p.claim(&Slot::new(Leg::Pgw, [7; 32], 0, Kind::Propose), b"two").unwrap(), Claim::Fresh);
        assert_eq!(p.claim(&Slot::new(Leg::Pevm, [8; 32], 0, Kind::Propose), b"two").unwrap(), Claim::Fresh);
        assert_eq!(p.recorded(&slot(9, Kind::FrostCommit)).unwrap(), None);
    }

    #[test]
    fn memory_record_claims() {
        claims(&MemoryRecord::new());
    }

    #[test]
    fn disk_record_claims() {
        let d = tmpdir("claims");
        claims(&DiskRecord::open(&d, true).unwrap());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_disk_record_survives_a_restart() {
        let d = tmpdir("restart");
        {
            let r = DiskRecord::open(&d, true).unwrap();
            assert_eq!(r.claim(&slot(3, Kind::FrostCommit), b"nonce commitment A").unwrap(), Claim::Fresh);
        }
        let r = DiskRecord::open(&d, false).unwrap();
        assert_eq!(
            r.claim(&slot(3, Kind::FrostCommit), b"nonce commitment B").unwrap(),
            Claim::Conflict { recorded: b"nonce commitment A".to_vec() },
            "a restarted node must not commit to fresh nonces in an attempt it already committed in"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_record_without_its_marker_is_refused_unless_first_start() {
        let d = tmpdir("marker");
        assert!(DiskRecord::open(&d, false).is_err(), "no marker, no entries: shares restored without a record");
        assert!(DiskRecord::open(&d, true).is_ok(), "first start marks it");
        assert!(DiskRecord::open(&d, false).is_ok(), "marked from then on");

        // A tree generated with its record (`dkg` writes the marker) opens without first start.
        let g = tmpdir("generated");
        mark(&g).unwrap();
        assert!(DiskRecord::open(&g, false).is_ok());

        // Entries without the marker (a record kept before markers existed) are a record.
        let e = tmpdir("entries");
        std::fs::create_dir_all(&e).unwrap();
        std::fs::write(e.join(slot(0, Kind::Propose).file_name()), b"x").unwrap();
        assert!(DiskRecord::open(&e, false).is_ok());
        for x in [d, g, e] {
            let _ = std::fs::remove_dir_all(&x);
        }
    }

    #[cfg(unix)]
    #[test]
    fn an_unwritable_record_refuses() {
        use std::os::unix::fs::PermissionsExt;
        let d = tmpdir("ro");
        let r = DiskRecord::open(&d, true).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o500)).unwrap();
        // root ignores permissions; the test means nothing then.
        if std::fs::write(d.join("probe"), b"").is_ok() {
            let _ = std::fs::remove_file(d.join("probe"));
        } else {
            assert!(r.claim(&slot(0, Kind::Propose), b"x").is_err(), "no record, no send");
            assert!(!may_send(&r, &slot(0, Kind::Propose), b"x", "test"));
        }
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn concurrent_claims_have_exactly_one_winner() {
        let d = tmpdir("race");
        let r = Arc::new(DiskRecord::open(&d, true).unwrap());
        for round in 0..20u32 {
            let handles: Vec<_> = (0..8u8)
                .map(|i| {
                    let r = r.clone();
                    std::thread::spawn(move || r.claim(&slot(round, Kind::Approve), &[i]).unwrap())
                })
                .collect();
            let results: Vec<Claim> = handles.into_iter().map(|h| h.join().unwrap()).collect();
            assert_eq!(results.iter().filter(|c| **c == Claim::Fresh).count(), 1, "round {round}: {results:?}");
        }
        // And across two record handles on one directory (two processes).
        let other = DiskRecord::open(&d, false).unwrap();
        assert_eq!(r.claim(&slot(99, Kind::Approve), b"a").unwrap(), Claim::Fresh);
        assert!(matches!(other.claim(&slot(99, Kind::Approve), b"b").unwrap(), Claim::Conflict { .. }));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn pruning_removes_only_old_slots() {
        let d = tmpdir("prune");
        let r = DiskRecord::open(&d, true).unwrap();
        r.claim(&slot(0, Kind::Propose), b"x").unwrap();
        assert_eq!(r.prune(Duration::from_secs(3600)).unwrap(), 0, "a fresh slot is kept");
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(r.prune(Duration::from_millis(1)).unwrap(), 1);
        assert!(d.join(MARKER).exists(), "the marker is never pruned");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_share_dir_is_locked_by_one_process() {
        let d = tmpdir("lock");
        std::fs::create_dir_all(&d).unwrap();
        let held = ShareLock::acquire(&d).unwrap();
        // A second open file description stands in for a second process.
        assert!(ShareLock::acquire(&d).is_err());
        drop(held);
        assert!(ShareLock::acquire(&d).is_ok(), "released with its holder");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_stopped_node_records_nothing() {
        let r = RefuseAll("proof of equivocation against this node".into());
        assert!(r.claim(&slot(0, Kind::Propose), b"x").is_err());
        assert!(!may_send(&r, &slot(0, Kind::Propose), b"x", "test"));
    }
}
