//! **Signed-frame store** (guide 7.6): every authenticated wire-v2 message this node received,
//! as the sender signed it, so what a member said can be shown to others and to the chain.
//!
//! Grouped by session `(leg, epoch, payload_hash)`, and bounded: [`MAX_SESSIONS`] sessions
//! (the oldest dropped first), [`MAX_FRAMES_PER_SESSION`] frames per session, frames up to
//! [`MAX_FRAME_BYTES`]. An exact duplicate is stored once. Only v2 frames are kept: a v1
//! message is not evidence of anything.
//!
//! std-only.

use crate::transport::Leg;
use crate::wire::WireMsg;
use crate::wire_auth::SignedFrame;
use std::collections::{BTreeMap, VecDeque};

pub const MAX_SESSIONS: usize = 256;
pub const MAX_FRAMES_PER_SESSION: usize = 1024;
pub const MAX_FRAME_BYTES: usize = 64 * 1024;

/// A session's identity as the wire carries it.
pub type SessionRef = (u8, u64, [u8; 32]);

pub fn session_ref(leg: Leg, epoch: u64, payload_hash: [u8; 32]) -> SessionRef {
    (leg_byte(leg), epoch, payload_hash)
}

pub fn leg_byte(leg: Leg) -> u8 {
    match leg {
        Leg::Pevm => 0,
        Leg::Pgw => 1,
    }
}

/// One stored frame and who sent it (from the frame's own header).
#[derive(Debug, Clone)]
struct Kept {
    from: u16,
    attempt: u32,
    frame: SignedFrame,
}

#[derive(Default)]
pub struct FrameStore {
    sessions: BTreeMap<SessionRef, Vec<Kept>>,
    order: VecDeque<SessionRef>,
}

impl FrameStore {
    pub fn new() -> FrameStore {
        FrameStore::default()
    }

    /// Keep `frame` (the signed form of `msg`). Returns false when it was not kept: too big,
    /// its session full, or already held.
    pub fn keep(&mut self, msg: &WireMsg, frame: &SignedFrame) -> bool {
        if frame.canonical.len() > MAX_FRAME_BYTES {
            return false;
        }
        let key = session_ref(msg.leg, msg.epoch, msg.payload_hash);
        if !self.sessions.contains_key(&key) {
            while self.sessions.len() >= MAX_SESSIONS {
                match self.order.pop_front() {
                    Some(old) => {
                        self.sessions.remove(&old);
                    }
                    None => break,
                }
            }
            self.order.push_back(key);
        }
        let frames = self.sessions.entry(key).or_default();
        if frames.len() >= MAX_FRAMES_PER_SESSION
            || frames.iter().any(|k| k.frame.canonical == frame.canonical && k.frame.sig == frame.sig)
        {
            return false;
        }
        frames.push(Kept { from: msg.from, attempt: msg.attempt, frame: frame.clone() });
        true
    }

    /// Every frame kept for a session, in arrival order.
    pub fn frames(&self, leg: Leg, epoch: u64, payload_hash: [u8; 32]) -> Vec<&SignedFrame> {
        self.sessions
            .get(&session_ref(leg, epoch, payload_hash))
            .map(|v| v.iter().map(|k| &k.frame).collect())
            .unwrap_or_default()
    }

    /// The frames one member sent in one attempt of a session.
    pub fn from_sender(&self, leg: Leg, epoch: u64, payload_hash: [u8; 32], attempt: u32, from: u16) -> Vec<&SignedFrame> {
        self.sessions
            .get(&session_ref(leg, epoch, payload_hash))
            .map(|v| v.iter().filter(|k| k.from == from && k.attempt == attempt).map(|k| &k.frame).collect())
            .unwrap_or_default()
    }

    /// Drop a session's frames.
    pub fn forget(&mut self, leg: Leg, epoch: u64, payload_hash: [u8; 32]) {
        let key = session_ref(leg, epoch, payload_hash);
        self.sessions.remove(&key);
        self.order.retain(|k| *k != key);
    }

    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::SessionMsg;

    fn msg(ph: u8, from: u16, attempt: u32, body: SessionMsg) -> WireMsg {
        WireMsg { leg: Leg::Pgw, epoch: 3, payload_hash: [ph; 32], attempt, from, body }
    }
    fn frame_of(m: &WireMsg, sig: u8) -> SignedFrame {
        SignedFrame { canonical: m.encode(), sig: [sig; 64], key_id: [1; 8] }
    }

    #[test]
    fn an_identical_frame_is_kept_once() {
        let mut s = FrameStore::new();
        let m = msg(1, 2, 0, SessionMsg::Propose(vec![1]));
        assert!(s.keep(&m, &frame_of(&m, 9)));
        assert!(!s.keep(&m, &frame_of(&m, 9)));
        assert_eq!(s.frames(Leg::Pgw, 3, [1; 32]).len(), 1);
    }

    #[test]
    fn keeps_frames_per_session_and_sender() {
        let mut s = FrameStore::new();
        let a = msg(1, 2, 0, SessionMsg::Propose(vec![1]));
        let b = msg(1, 2, 0, SessionMsg::Propose(vec![2]));
        let c = msg(1, 4, 0, SessionMsg::Ack);
        let d = msg(2, 2, 0, SessionMsg::Ack);
        let e = msg(1, 2, 1, SessionMsg::Ack);
        for m in [&a, &b, &c, &d, &e] {
            assert!(s.keep(m, &frame_of(m, 1)));
        }
        assert_eq!(s.frames(Leg::Pgw, 3, [1; 32]).len(), 4);
        assert_eq!(s.from_sender(Leg::Pgw, 3, [1; 32], 0, 2).len(), 2);
        assert_eq!(s.from_sender(Leg::Pgw, 3, [1; 32], 1, 2).len(), 1);
        assert_eq!(s.from_sender(Leg::Pgw, 3, [1; 32], 0, 4).len(), 1);
        assert_eq!(s.frames(Leg::Pevm, 3, [1; 32]).len(), 0, "another leg is another session");
    }

    #[test]
    fn forget_drops_a_session() {
        let mut s = FrameStore::new();
        let m = msg(1, 2, 0, SessionMsg::Ack);
        s.keep(&m, &frame_of(&m, 1));
        s.forget(Leg::Pgw, 3, [1; 32]);
        assert!(s.frames(Leg::Pgw, 3, [1; 32]).is_empty());
        assert_eq!(s.session_count(), 0);
    }

    #[test]
    fn limits_bound_memory() {
        let mut s = FrameStore::new();
        for i in 0..(MAX_SESSIONS + 10) {
            let mut ph = [0u8; 32];
            ph[..8].copy_from_slice(&(i as u64).to_le_bytes());
            let m = WireMsg { leg: Leg::Pgw, epoch: 3, payload_hash: ph, attempt: 0, from: 0, body: SessionMsg::Ack };
            s.keep(&m, &frame_of(&m, 1));
        }
        assert_eq!(s.session_count(), MAX_SESSIONS, "oldest sessions dropped first");
        assert!(s.frames(Leg::Pgw, 3, [0; 32]).is_empty());

        let mut s = FrameStore::new();
        for i in 0..(MAX_FRAMES_PER_SESSION + 5) {
            let m = msg(1, 0, 0, SessionMsg::Round((i as u32).to_le_bytes().to_vec()));
            s.keep(&m, &frame_of(&m, 1));
        }
        assert_eq!(s.frames(Leg::Pgw, 3, [1; 32]).len(), MAX_FRAMES_PER_SESSION);

        let big = msg(2, 0, 0, SessionMsg::Round(vec![0; MAX_FRAME_BYTES + 1]));
        assert!(!s.keep(&big, &frame_of(&big, 1)), "an oversized frame is not kept");
    }
}
