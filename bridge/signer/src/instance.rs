//! **Duplicate-instance detection** (guide 7.3).
//!
//! Two processes running one seat each sign with their own nonces and contributions, which is
//! slashable, and neither can tell from its own state. So each process picks a random 16-byte id
//! and broadcasts it as a heartbeat ([`heartbeat_session`]: a Pgw `Probe(id)`, attempt 0) every
//! [`HEARTBEAT_EVERY`]. A peer that sees one member's ids **alternate** (A, B, A within
//! [`ALTERNATION_WINDOW`]) has seen two live processes, and forwards both signed heartbeats to
//! everyone. A clean restart (A, then B for good) never alternates.
//!
//! A member acts only on **proof**: a heartbeat signed with its own key that carries an id other
//! than its own, received forwarded (it never hears its own broadcasts directly), **and stamped
//! after this process started**. Then it stops signing. Peers only show; they never act against a
//! member on what they saw.
//!
//! The stamp: a heartbeat's `attempt` is the sender's clock in seconds when it sent it (the
//! signature covers it). Without it, any member could stop an honest one at will by forwarding
//! it a heartbeat from its own earlier run (another id, its own key), and again after every
//! restart. A heartbeat of an earlier run is stamped before this process started, so it proves
//! nothing; a second process alive now keeps stamping fresh ones. One stamped more than
//! [`MAX_STAMP_AHEAD_SECS`] past this node's clock is not proof either (it would stay "fresh"
//! for good). A pair is shown again after [`ALTERNATION_WINDOW`] while the alternation goes
//! on, so a second process whose clock is behind this one's is still proven once its stamps
//! pass this process's start. (Review fix, 2026-12-12; the guide's 7.3 has no stamp.)
//!
//! std-only.

use crate::coordinator::sha256;
use crate::wire_auth::SignedFrame;
use std::collections::BTreeMap;

/// How often a process says it is alive.
pub const HEARTBEAT_EVERY_SECS: u64 = 60;
/// A sighting older than this is forgotten: an id coming back after it is not alternation.
pub const ALTERNATION_WINDOW_SECS: u64 = 300;
pub const HEARTBEAT_EVERY: std::time::Duration = std::time::Duration::from_secs(HEARTBEAT_EVERY_SECS);
pub const ALTERNATION_WINDOW: std::time::Duration = std::time::Duration::from_secs(ALTERNATION_WINDOW_SECS);
/// How far past this node's clock a heartbeat's stamp may be and still prove anything.
pub const MAX_STAMP_AHEAD_SECS: u64 = 600;

/// The stamp a heartbeat sent at `now` (seconds) carries in its `attempt`.
pub fn heartbeat_stamp(now: u64) -> u32 {
    u32::try_from(now).unwrap_or(u32::MAX)
}

/// The `payload_hash` of every heartbeat: `SHA-256("BRIDGE_INSTANCE_HEARTBEAT_V1")`.
pub fn heartbeat_session() -> [u8; 32] {
    sha256(b"BRIDGE_INSTANCE_HEARTBEAT_V1")
}

#[derive(Debug, Clone)]
struct Sighting {
    id: [u8; 16],
    at: u64,
}

/// What this node has seen of every member's heartbeats.
pub struct InstanceWatch {
    own: [u8; 16],
    /// Recent sightings per member, oldest first, within the window.
    seen: BTreeMap<u16, Vec<Sighting>>,
    /// The latest signed heartbeat per (member, id): what is shown on alternation.
    frames: BTreeMap<(u16, [u8; 16]), SignedFrame>,
    /// Pairs already shown, and when: each is forwarded once per window.
    shown: BTreeMap<u16, Vec<(([u8; 16], [u8; 16]), u64)>>,
    /// When this process started watching (its first step): a proof must be stamped after it.
    started: Option<u64>,
}

impl InstanceWatch {
    /// `own` is this process's random id (fresh on every start).
    pub fn new(own: [u8; 16]) -> InstanceWatch {
        InstanceWatch { own, seen: BTreeMap::new(), frames: BTreeMap::new(), shown: BTreeMap::new(), started: None }
    }

    /// Note this process's start at `now` (seconds); later calls change nothing.
    pub fn mark_started(&mut self, now: u64) {
        self.started.get_or_insert(now);
    }

    pub fn own_id(&self) -> [u8; 16] {
        self.own
    }

    /// A heartbeat `id` from `from` at `now` (seconds), with its signed frame if it came as a v2
    /// message. Returns the two signed heartbeats to forward to everyone when this sighting
    /// completes an alternation (A, B, A within the window) that was not shown within the last
    /// window, and both were signed (without signed frames there is nothing to show).
    pub fn observe(&mut self, from: u16, id: [u8; 16], frame: Option<SignedFrame>, now: u64) -> Option<[SignedFrame; 2]> {
        if let Some(f) = frame {
            self.frames.insert((from, id), f);
        }
        let list = self.seen.entry(from).or_default();
        list.retain(|s| now.saturating_sub(s.at) <= ALTERNATION_WINDOW_SECS);
        // Alternation: this id was seen before, and since then another id was.
        let earlier = list.iter().rposition(|s| s.id == id);
        let between = earlier.and_then(|i| list[i + 1..].iter().rev().find(|s| s.id != id).map(|s| s.id));
        list.push(Sighting { id, at: now });
        if list.len() > 64 {
            list.remove(0);
        }
        let other = between?;
        let pair = if id < other { (id, other) } else { (other, id) };
        let shown = self.shown.entry(from).or_default();
        shown.retain(|(_, at)| now.saturating_sub(*at) < ALTERNATION_WINDOW_SECS);
        if shown.iter().any(|(p, _)| *p == pair) {
            return None;
        }
        let a = self.frames.get(&(from, id))?.clone();
        let b = self.frames.get(&(from, other))?.clone();
        shown.push((pair, now));
        Some([a, b])
    }

    /// Whether a heartbeat, received **forwarded** and verified under the signer key of
    /// `self_index`, proves another process runs this seat: it is this node's index, with an id
    /// that is not this process's, stamped (`stamp`, its `attempt`) at or after this process
    /// started and at most [`MAX_STAMP_AHEAD_SECS`] past `now`. Nothing proves anything before
    /// [`InstanceWatch::mark_started`].
    pub fn proves_another_process(&self, self_index: u16, from: u16, id: [u8; 16], stamp: u32, now: u64) -> bool {
        let stamp = u64::from(stamp);
        from == self_index
            && id != self.own
            && self.started.is_some_and(|s| stamp >= s)
            && stamp <= now.saturating_add(MAX_STAMP_AHEAD_SECS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(tag: u8) -> Option<SignedFrame> {
        Some(SignedFrame { canonical: vec![tag], sig: [tag; 64], key_id: [0; 8] })
    }
    const A: [u8; 16] = [0xa; 16];
    const B: [u8; 16] = [0xb; 16];

    #[test]
    fn a_clean_restart_is_not_a_duplicate() {
        let mut w = InstanceWatch::new([0; 16]);
        assert!(w.observe(3, A, frame(1), 0).is_none());
        assert!(w.observe(3, A, frame(1), 60).is_none());
        // Restarted: B from now on.
        for t in [120, 180, 240, 300] {
            assert!(w.observe(3, B, frame(2), t).is_none());
        }
    }

    #[test]
    fn two_live_processes_alternate_and_are_shown() {
        let mut w = InstanceWatch::new([0; 16]);
        assert!(w.observe(3, A, frame(1), 0).is_none());
        assert!(w.observe(3, B, frame(2), 30).is_none());
        let shown = w.observe(3, A, frame(1), 60).expect("A, B, A within the window");
        assert_eq!(shown[0].canonical, vec![1]);
        assert_eq!(shown[1].canonical, vec![2]);
        // Shown once.
        assert!(w.observe(3, B, frame(2), 90).is_none());
        assert!(w.observe(3, A, frame(1), 120).is_none());
        // Another member is another story.
        assert!(w.observe(4, A, frame(3), 120).is_none());
    }

    #[test]
    fn an_id_seen_long_ago_coming_back_is_not_proof() {
        let mut w = InstanceWatch::new([0; 16]);
        w.observe(3, A, frame(1), 0);
        w.observe(3, B, frame(2), 30);
        // A comes back long after: a process restarted twice, not two at once.
        assert!(w.observe(3, A, frame(1), 30 + ALTERNATION_WINDOW_SECS + 1).is_none());
    }

    #[test]
    fn without_signed_frames_there_is_nothing_to_show() {
        let mut w = InstanceWatch::new([0; 16]);
        w.observe(3, A, None, 0);
        w.observe(3, B, None, 30);
        assert!(w.observe(3, A, None, 60).is_none(), "v1 heartbeats prove nothing");
    }

    #[test]
    fn only_another_id_is_another_process() {
        let mut w = InstanceWatch::new(A);
        w.mark_started(1_000);
        assert!(!w.proves_another_process(2, 2, A, 1_000, 1_000), "its own heartbeat, forwarded back");
        assert!(w.proves_another_process(2, 2, B, 1_000, 1_000), "its own key, another id");
        assert!(!w.proves_another_process(2, 3, B, 1_000, 1_000), "another member's");
    }

    #[test]
    fn only_a_heartbeat_stamped_since_this_start_is_proof() {
        let mut w = InstanceWatch::new(A);
        assert!(!w.proves_another_process(2, 2, B, 1_000, 1_000), "nothing proves before the start is noted");
        w.mark_started(1_000);
        w.mark_started(5_000);
        assert!(!w.proves_another_process(2, 2, B, 999, 1_200), "its earlier run's heartbeat, replayed");
        assert!(!w.proves_another_process(2, 2, B, 0, 1_200), "an unstamped heartbeat");
        assert!(w.proves_another_process(2, 2, B, 1_000, 1_200), "the first call kept the start");
        assert!(w.proves_another_process(2, 2, B, 1_150, 1_200));
        assert!(w.proves_another_process(2, 2, B, 1_200 + 600, 1_200), "a clock somewhat ahead");
        assert!(!w.proves_another_process(2, 2, B, 1_200 + 601, 1_200), "too far ahead to be fresh");
        assert_eq!(heartbeat_stamp(1_234), 1_234);
        assert_eq!(heartbeat_stamp(u64::MAX), u32::MAX);
    }

    #[test]
    fn an_alternation_that_goes_on_is_shown_again_each_window() {
        let mut w = InstanceWatch::new([0; 16]);
        w.observe(3, A, frame(1), 0);
        w.observe(3, B, frame(2), 30);
        assert!(w.observe(3, A, frame(1), 60).is_some());
        assert!(w.observe(3, B, frame(2), 90).is_none(), "once per window");
        assert!(w.observe(3, A, frame(1), 120).is_none());
        let mut t = 120;
        let mut again = None;
        while t < 60 + ALTERNATION_WINDOW_SECS + 60 && again.is_none() {
            t += 30;
            again = w.observe(3, if (t / 30) % 2 == 0 { A } else { B }, frame(if (t / 30) % 2 == 0 { 1 } else { 2 }), t);
        }
        assert!(t >= 60 + ALTERNATION_WINDOW_SECS, "not before the window has passed");
        assert!(again.is_some(), "shown again while the alternation goes on");
    }

    #[test]
    fn heartbeat_session_is_fixed() {
        assert_eq!(heartbeat_session(), sha256(b"BRIDGE_INSTANCE_HEARTBEAT_V1"));
    }
}
