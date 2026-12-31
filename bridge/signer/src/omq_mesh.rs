//! Direct peer-to-peer session transport over curve-authenticated OMQ/ZMQ
//! (plan §2.3, C.4). Chosen architecture: each signer binds its own listener and
//! dials every peer directly, keyed by the masternodes' curve identities — no
//! relay through `beldexd`, which only supplies the peer address book.
//!
//! Wire model (deliberately simple, since both ends are our own signer process —
//! we do **not** need beldexd's category/REPLY command protocol here):
//!   * **inbound:** one `PULL` socket bound at `listen_endpoint`, `curve_server`,
//!     holding this node's curve secret. Every peer's `PUSH` connects to it.
//!   * **outbound:** one `PUSH` per peer, connected to that peer's endpoint with
//!     `curve_serverkey = peer_pubkey` (server-key pinning ⇒ you reach the
//!     intended peer, and the channel is encrypted + integrity-protected).
//!
//! A [`WireMsg`] is sent as a single ZMQ frame (its `encode()`); `poll` decodes
//! one frame if ready. Sends are non-blocking, so a slow or absent peer never wedges
//! the sender. A frame a peer's connection would not take (its queue is full, or a
//! socket error) is reported as [`MeshError::Undelivered`] naming that peer, never
//! passed off as sent: a broadcast still goes to every other peer, and the caller
//! re-sends to the ones that missed it ([`crate::wire::deliver`]).
//!
//! **Security (S4 hardening — now enforced):** curve gives confidentiality +
//! peer-key pinning on dial, but the `from` index inside a `WireMsg` is
//! self-declared, so on its own the mesh cannot stop a connected peer from
//! stamping another member's index on a message. This transport therefore signs
//! every outbound frame with this node's bridge-signer ed25519 key and verifies
//! every inbound frame against the sender's on-chain transport key
//! (see [`crate::wire_auth`]): a frame whose signature does not authenticate its
//! `from` is dropped **before** it reaches the session engine, so a forged `from`
//! cannot enter the transcript. Signing also makes the transcript transferable
//! evidence for Phase F slashing. Curve auth and per-message signing are
//! complementary: curve authenticates the *channel*, the signature authenticates
//! the *content and author*.
//!
//! Set a [`MeshAuth`] via [`OmqPeerTransport::with_auth`] to enable it; the
//! plain path (no auth) remains only for the curve-less plumbing test.
//!
//! **Protocol version.** Every frame starts with the sender's
//! [`PROTOCOL_VERSION`](crate::wire::PROTOCOL_VERSION) (u16 LE), outside the signed bytes, so
//! consensus and slashing evidence see the same frames as before. A frame of another version is
//! dropped before it is read, so old and new signers never mix in a round; each finds the other
//! silent, and the session timeouts leave it out. The version is recorded against the peer whose
//! CURVE connection carried the frame (the ZAP handler names it), never against the frame's own
//! `from`, so a peer cannot make another member's frames count as another version.
//!
//! Built under `--features omq-mesh` (needs libzmq).

use crate::wire::{MeshError, SessionTransport, WireMsg};
use crate::wire_auth::{AuthKeyBook, Ed25519, MsgSigner};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// The largest frame the listener accepts. Bigger ones make libzmq drop the connection
/// before the frame is held in memory: without a limit, anyone able to connect could send
/// one frame of any size and exhaust a signer's memory. The largest legitimate frame,
/// measured, is a cggmp21 aux-info message of about 217 KB; this leaves ~19x headroom.
pub const MAX_FRAME_BYTES: i64 = 4 * 1024 * 1024;

/// Answers libzmq's ZAP requests for this mesh's CURVE listener: a client is let in only
/// if its CURVE public key is one of the committee peers'. Without a ZAP handler a CURVE
/// server accepts any client that knows its public key, and those keys are published by
/// consensus, so anyone could connect and make the signer receive and check frames.
struct ZapHandler {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl ZapHandler {
    /// Bind the context's ZAP endpoint and answer from `allowed`. Must run before the
    /// listener binds, so no connection is ever accepted unchecked.
    fn start(ctx: &zmq::Context, allowed: BTreeSet<[u8; 32]>) -> Result<ZapHandler, MeshError> {
        let sock = ctx.socket(zmq::REP).map_err(|e| MeshError::Io(format!("zap socket: {e}")))?;
        sock.set_rcvtimeo(200).map_err(|e| MeshError::Io(format!("zap rcvtimeo: {e}")))?;
        sock.bind("inproc://zeromq.zap.01").map_err(|e| MeshError::Io(format!("zap bind: {e}")))?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let thread = std::thread::spawn(move || {
            while !stop_thread.load(Ordering::Relaxed) {
                let req = match sock.recv_multipart(0) {
                    Ok(r) => r,
                    Err(zmq::Error::EAGAIN) => continue,
                    Err(_) => break,
                };
                let _ = sock.send_multipart(zap_reply(&req, &allowed), 0);
            }
        });
        Ok(ZapHandler { stop, thread: Some(thread) })
    }
}

impl Drop for ZapHandler {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// The ZAP reply to one request (RFC 27): `200` for a CURVE client whose key is in
/// `allowed`, `400` for anything else.
fn zap_reply(req: &[Vec<u8>], allowed: &BTreeSet<[u8; 32]>) -> Vec<Vec<u8>> {
    // [version, request_id, domain, address, identity, mechanism, credentials...]
    let request_id = req.get(1).cloned().unwrap_or_default();
    let key = req.get(6).and_then(|k| <[u8; 32]>::try_from(k.as_slice()).ok());
    let admitted = req.first().map(Vec::as_slice) == Some(b"1.0")
        && req.get(5).map(Vec::as_slice) == Some(b"CURVE")
        && key.is_some_and(|k| allowed.contains(&k));
    let (code, text): (&[u8], &[u8]) = if admitted { (b"200", b"OK") } else { (b"400", b"not a committee peer") };
    // The user id: the client's key, which libzmq puts on every frame its connection carries
    // ("User-Id"), so a frame is known to come from that peer.
    let user_id = if admitted { key.map(|k| hex32(&k).into_bytes()).unwrap_or_default() } else { Vec::new() };
    vec![b"1.0".to_vec(), request_id, code.to_vec(), text.to_vec(), user_id, Vec::new()]
}

fn hex32(k: &[u8; 32]) -> String {
    k.iter().map(|b| format!("{b:02x}")).collect()
}

/// Bytes of the protocol version at the start of every frame.
const VERSION_LEN: usize = 2;

/// A peer's address book entry, as read from `beldexd`'s masternode list /
/// `bridge_get_seats`.
#[derive(Debug, Clone)]
pub struct PeerAddr {
    /// The peer's committee index (matches `WireMsg.from` / `self_index`).
    pub index: u16,
    /// ZMQ endpoint, e.g. `tcp://10.0.0.7:5580`.
    pub endpoint: String,
    /// The peer's 32-byte curve (x25519) public key (channel authentication).
    pub curve_pubkey: [u8; 32],
    /// The peer's 32-byte bridge-signer ed25519 public key (`signer_ed25519` from
    /// its on-chain `bridge_registration`) — used to authenticate the `from` on
    /// every message this peer sends (S4, [`crate::wire_auth`]).
    pub signer_ed25519: [u8; 32],
}

/// Message-authentication context for the mesh (S4): this node's signer plus the
/// key book that authenticates every peer's `from`. Uses boxed trait objects so
/// production injects the libsodium verifier/signer and tests inject a double,
/// without making the transport itself generic.
pub struct MeshAuth {
    /// Signs this node's outbound frames with its bridge-signer ed25519 key.
    pub signer: Box<dyn MsgSigner>,
    /// Verifies inbound frames against each member's transport key.
    pub book: AuthKeyBook<Box<dyn Ed25519>>,
}

impl MeshAuth {
    /// Build a mesh-auth context from this node's signer and a set of
    /// `(index, signer_ed25519)` transport keys (self + peers). `verifier` is the
    /// [`Ed25519`] backend (libsodium in production).
    pub fn new(
        signer: Box<dyn MsgSigner>,
        verifier: Box<dyn Ed25519>,
        members: impl IntoIterator<Item = (u16, [u8; 32])>,
    ) -> MeshAuth {
        MeshAuth { signer, book: AuthKeyBook::from_members(verifier, members) }
    }

    /// Sign and accept per `wire` (wire v2 binds every frame to the network and the key the
    /// mesh serves: see [`crate::wire_auth::WireCtx`]). Without it the mesh is wire v1.
    pub fn with_wire(mut self, wire: crate::wire_auth::WireCtx) -> MeshAuth {
        self.book = self.book.with_wire(wire);
        self
    }

    /// Build the mesh-auth context directly from a consensus committee view: the
    /// key book is keyed by each member's `signer_ed25519` as reported on
    /// `bridge.committee` (`CommitteeView::auth_members`). This is the intended
    /// wiring — the transport keys come from consensus, never from a peer.
    /// Returns `None` if the committee did not carry per-member signer keys (an
    /// older daemon, or a reply without `signer_keys`): the caller must treat that
    /// as a hard startup error rather than run an un-authenticated mesh.
    pub fn from_committee(
        signer: Box<dyn MsgSigner>,
        verifier: Box<dyn Ed25519>,
        committee: &crate::committee::CommitteeView,
    ) -> Option<MeshAuth> {
        if !committee.has_signer_keys() {
            return None;
        }
        Some(MeshAuth::new(signer, verifier, committee.auth_members()))
    }
}

/// Configuration for this node's mesh transport.
pub struct OmqMeshConfig {
    /// This node's committee index.
    pub self_index: u16,
    /// Where this node binds its inbound listener, e.g. `tcp://0.0.0.0:5580`.
    pub listen_endpoint: String,
    /// Enable CURVE authentication + encryption. **Production must set this true.**
    /// Requires a libzmq built with libsodium/tweetnacl; when false the transport
    /// runs plain (used only to test the plumbing where curve is unavailable).
    pub use_curve: bool,
    /// This node's 32-byte curve secret key (used iff `use_curve`).
    pub self_curve_secret: [u8; 32],
    /// This node's 32-byte curve public key (used iff `use_curve`).
    pub self_curve_public: [u8; 32],
    /// The other committee members' address book (excluding self).
    pub peers: Vec<PeerAddr>,
}

/// How long a peer's connection is left before it is made again on a full queue.
const REDIAL_AFTER: std::time::Duration = std::time::Duration::from_secs(30);

/// What the outbound sockets are made from, kept so one can be made again.
struct Redial {
    use_curve: bool,
    self_curve_public: [u8; 32],
    self_curve_secret: [u8; 32],
    peers: BTreeMap<u16, PeerAddr>,
    /// When each peer's socket was last made again.
    last: BTreeMap<u16, std::time::Instant>,
}

impl Redial {
    /// One outbound PUSH socket to `p`, curve client with the peer's key pinned.
    fn dial(&self, ctx: &zmq::Context, p: &PeerAddr) -> Result<zmq::Socket, MeshError> {
        let sock = ctx
            .socket(zmq::PUSH)
            .map_err(|e| MeshError::Io(format!("push socket: {e}")))?;
        if self.use_curve {
            sock.set_curve_serverkey(&p.curve_pubkey)
                .map_err(|e| MeshError::Io(format!("curve_serverkey: {e}")))?;
            sock.set_curve_publickey(&self.self_curve_public)
                .map_err(|e| MeshError::Io(format!("curve_publickey: {e}")))?;
            sock.set_curve_secretkey(&self.self_curve_secret)
                .map_err(|e| MeshError::Io(format!("curve_secretkey: {e}")))?;
        }
        // Don't block a broadcast on a slow/absent peer; drop instead.
        sock.set_sndtimeo(0)
            .map_err(|e| MeshError::Io(format!("sndtimeo: {e}")))?;
        sock.set_linger(0)
            .map_err(|e| MeshError::Io(format!("linger: {e}")))?;
        sock.connect(&p.endpoint)
            .map_err(|e| MeshError::Io(format!("connect {}: {e}", p.endpoint)))?;
        Ok(sock)
    }
}

/// A curve-authenticated peer-to-peer session transport.
pub struct OmqPeerTransport {
    /// The CURVE allow-list's handler (CURVE only). Dropped, and its thread joined, with
    /// the transport.
    _zap: Option<ZapHandler>,
    _ctx: zmq::Context,
    listener: zmq::Socket,
    /// Outbound PUSH sockets keyed by peer committee index.
    peers: BTreeMap<u16, zmq::Socket>,
    /// What each outbound socket was made from, to make it again (see [`Self::send_peer`]).
    redial: Redial,
    /// Message-authentication context (S4). `None` only on the curve-less
    /// plumbing test path; **production must set it** via [`Self::with_auth`].
    auth: Option<MeshAuth>,
    /// The protocol version this node sends and reads ([`crate::wire::PROTOCOL_VERSION`]).
    version: u16,
    /// Committee index by CURVE key (hex, as the ZAP handler names it), to tell which peer
    /// sent a frame.
    peer_by_key: BTreeMap<String, u16>,
    /// Peers whose last frame came on another protocol version, and that version.
    other_versions: BTreeMap<u16, u16>,
}

impl OmqPeerTransport {
    /// Attach the S4 message-authentication context: outbound frames are signed
    /// and inbound frames are verified against each member's transport key. A
    /// frame that fails authentication is dropped in [`Self::poll`], never
    /// delivered to a session.
    pub fn with_auth(mut self, auth: MeshAuth) -> Self {
        self.auth = Some(auth);
        self
    }

    /// Whether message authentication is enabled (production requires it).
    pub fn has_auth(&self) -> bool {
        self.auth.is_some()
    }

    /// Bind the inbound listener and dial every peer.
    pub fn bind(cfg: &OmqMeshConfig) -> Result<OmqPeerTransport, MeshError> {
        let ctx = zmq::Context::new();

        // With CURVE, only the committee peers' keys may connect (see ZapHandler). Started
        // before the listener binds, so nothing is ever accepted unchecked.
        let zap = if cfg.use_curve {
            Some(ZapHandler::start(&ctx, cfg.peers.iter().map(|p| p.curve_pubkey).collect())?)
        } else {
            None
        };

        // Inbound: PULL, curve server (if enabled), holding our secret. Peers PUSH to it.
        let listener = ctx
            .socket(zmq::PULL)
            .map_err(|e| MeshError::Io(format!("pull socket: {e}")))?;
        if cfg.use_curve {
            listener
                .set_curve_server(true)
                .map_err(|e| MeshError::Io(format!("curve_server: {e}")))?;
            listener
                .set_curve_secretkey(&cfg.self_curve_secret)
                .map_err(|e| MeshError::Io(format!("curve_secretkey: {e}")))?;
            listener
                .set_zap_domain("beldex-bridge-mesh")
                .map_err(|e| MeshError::Io(format!("zap_domain: {e}")))?;
        }
        listener
            .set_maxmsgsize(MAX_FRAME_BYTES)
            .map_err(|e| MeshError::Io(format!("maxmsgsize: {e}")))?;
        listener
            .set_rcvtimeo(0) // non-blocking recv (poll semantics)
            .map_err(|e| MeshError::Io(format!("rcvtimeo: {e}")))?;
        listener
            .bind(&cfg.listen_endpoint)
            .map_err(|e| MeshError::Io(format!("bind {}: {e}", cfg.listen_endpoint)))?;

        // Outbound: one PUSH per peer, curve client with the peer's key pinned.
        let redial = Redial {
            use_curve: cfg.use_curve,
            self_curve_public: cfg.self_curve_public,
            self_curve_secret: cfg.self_curve_secret,
            peers: cfg.peers.iter().map(|p| (p.index, p.clone())).collect(),
            last: BTreeMap::new(),
        };
        let mut peers = BTreeMap::new();
        for p in &cfg.peers {
            peers.insert(p.index, redial.dial(&ctx, p)?);
        }

        Ok(OmqPeerTransport {
            _zap: zap,
            _ctx: ctx,
            listener,
            peers,
            redial,
            auth: None,
            version: crate::wire::PROTOCOL_VERSION,
            peer_by_key: cfg.peers.iter().map(|p| (hex32(&p.curve_pubkey), p.index)).collect(),
            other_versions: BTreeMap::new(),
        })
    }

    /// Peers whose frames come on another protocol version (a rolling upgrade under way), by
    /// committee index, with that version. Their frames are dropped until both run the same.
    pub fn other_versions(&self) -> &BTreeMap<u16, u16> {
        &self.other_versions
    }

    /// Record the protocol version a peer's connection speaks, and say when it changes.
    fn note_version(&mut self, peer: Option<u16>, version: u16) {
        let Some(peer) = peer else { return };
        if version == self.version {
            if let Some(was) = self.other_versions.remove(&peer) {
                eprintln!("  mesh: member {peer} now speaks protocol {version} (was {was}): its frames are read again");
            }
        } else if self.other_versions.insert(peer, version) != Some(version) {
            eprintln!(
                "  mesh: member {peer} speaks protocol {version}, this signer {}: its frames are dropped until both run the same",
                self.version
            );
        }
    }

    /// Test builds: speak another protocol version, as an older or newer build would.
    #[cfg(test)]
    fn set_version(&mut self, version: u16) {
        self.version = version;
    }

    /// Hand one frame to peer `idx`. A full queue means the connection has not taken anything
    /// for a while. A peer that restarted on the same port can leave it so for good: the
    /// connection was refused by the process that held the port before (another committee's
    /// allow-list), and it does not recover once the new one listens. So the socket is made
    /// again — at most every [`REDIAL_AFTER`] per peer, the frames queued in it dropped (they
    /// are resent on schedule) — and the frame tried once more on the new one.
    fn send_peer(&mut self, idx: u16, bytes: &[u8]) -> Result<(), String> {
        let Some(sock) = self.peers.get(&idx) else { return Err("unknown peer".into()) };
        match Self::send_frame(sock, bytes) {
            Err(why) if why.starts_with("its send queue is full") => {
                let due = self.redial.last.get(&idx).is_none_or(|t| t.elapsed() >= REDIAL_AFTER);
                let Some(p) = self.redial.peers.get(&idx).cloned().filter(|_| due) else { return Err(why) };
                self.redial.last.insert(idx, std::time::Instant::now());
                match self.redial.dial(&self._ctx, &p) {
                    Ok(fresh) => {
                        self.peers.insert(idx, fresh);
                        let sock = self.peers.get(&idx).expect("just inserted");
                        Self::send_frame(sock, bytes).map_err(|e| format!("{why}; connected again, and {e}"))
                    }
                    Err(e) => Err(format!("{why}; connecting again failed: {e:?}")),
                }
            }
            other => other,
        }
    }

    /// Serialize a message for the wire: signed frame (`canonical ‖ sig`) when
    /// authentication is enabled, plain `encode()` otherwise (test path only).
    /// Either way it goes after this node's protocol version.
    fn frame_out(&self, msg: &WireMsg) -> Result<Vec<u8>, MeshError> {
        let body = match &self.auth {
            // v1 or v2 as this mesh's wire context says (see `MeshAuth::with_wire`).
            Some(a) => crate::wire_auth::sign_wire_ctx(a.signer.as_ref(), a.book.wire(), msg)
                .map_err(|e| MeshError::Io(format!("sign: {e}")))?,
            None => msg.encode(),
        };
        let mut out = Vec::with_capacity(VERSION_LEN + body.len());
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Decode-and-authenticate an inbound frame. With auth enabled, a frame that
    /// fails authentication is a [`MeshError::Auth`] (the caller drops it); with
    /// auth disabled it is a plain decode.
    fn frame_in(&self, bytes: &[u8]) -> Result<(WireMsg, Option<crate::wire_auth::SignedFrame>), MeshError> {
        match &self.auth {
            Some(a) => a
                .book
                .authenticate_with_proof(bytes)
                .map_err(|e| MeshError::Auth(format!("{e:?}"))),
            None => WireMsg::decode(bytes).map(|m| (m, None)).map_err(MeshError::Decode),
        }
    }

    /// Hand one frame to a peer's connection without blocking. `Err` carries the reason
    /// the frame did not leave. EAGAIN — the peer's queue is full, because it has been
    /// unreachable or slow for a while — is such a reason: the frame is gone, and calling
    /// it sent is what left rounds to fail as unexplained timeouts.
    fn send_frame(sock: &zmq::Socket, bytes: &[u8]) -> Result<(), String> {
        match sock.send(bytes, zmq::DONTWAIT) {
            Ok(()) => Ok(()),
            Err(zmq::Error::EAGAIN) => Err("its send queue is full: unreachable or not reading".into()),
            Err(e) => Err(format!("send: {e}")),
        }
    }
}

impl SessionTransport for OmqPeerTransport {
    /// Every peer is tried, whatever happens to the others: one peer that cannot take the
    /// frame must not keep it from the peers after it in the map.
    fn broadcast(&mut self, msg: &WireMsg) -> Result<(), MeshError> {
        // Test builds only (`bad-share` and the other forgeries): every peer gets the same one.
        #[cfg(feature = "fault-injection")]
        let bad;
        #[cfg(feature = "fault-injection")]
        let msg = match crate::fault::process_plan().and_then(|p| p.forge(msg)) {
            Some(forged) => {
                bad = forged;
                &bad
            }
            None => msg,
        };
        let bytes = self.frame_out(msg)?;
        // Test builds only (guide 7.13): odd-indexed peers get a second, properly signed version.
        #[cfg(feature = "fault-injection")]
        let second = match crate::fault::process_plan().filter(|p| p.splits(msg)) {
            Some(_) => {
                crate::fault::note_split(msg);
                Some(self.frame_out(&crate::fault::second_version(msg))?)
            }
            None => None,
        };
        let indices: Vec<u16> = self.peers.keys().copied().collect();
        let failed: Vec<(u16, String)> = indices
            .into_iter()
            .filter_map(|idx| {
                #[cfg(feature = "fault-injection")]
                if let (Some(second), 1) = (&second, idx % 2) {
                    return self.send_peer(idx, second).err().map(|why| (idx, why));
                }
                self.send_peer(idx, &bytes).err().map(|why| (idx, why))
            })
            .collect();
        if failed.is_empty() {
            Ok(())
        } else {
            Err(MeshError::Undelivered(failed))
        }
    }

    fn send_to(&mut self, peer_index: u16, msg: &WireMsg) -> Result<(), MeshError> {
        #[cfg(feature = "fault-injection")]
        let bad;
        #[cfg(feature = "fault-injection")]
        let msg = match crate::fault::process_plan().and_then(|p| p.forge(msg)) {
            Some(forged) => {
                bad = forged;
                &bad
            }
            None => msg,
        };
        #[cfg(feature = "fault-injection")]
        if peer_index % 2 == 1 && crate::fault::process_plan().is_some_and(|p| p.splits(msg)) {
            crate::fault::note_split(msg);
            let bytes = self.frame_out(&crate::fault::second_version(msg))?;
            if !self.peers.contains_key(&peer_index) {
                return Err(MeshError::UnknownPeer(peer_index));
            }
            return self.send_peer(peer_index, &bytes).map_err(|why| MeshError::Undelivered(vec![(peer_index, why)]));
        }
        let bytes = self.frame_out(msg)?;
        if !self.peers.contains_key(&peer_index) {
            return Err(MeshError::UnknownPeer(peer_index));
        }
        self.send_peer(peer_index, &bytes).map_err(|why| MeshError::Undelivered(vec![(peer_index, why)]))
    }

    fn poll(&mut self) -> Result<Option<WireMsg>, MeshError> {
        Ok(self.poll_signed()?.map(|(m, _)| m))
    }

    fn verify_forwarded(&self, inner: &[u8]) -> Option<(WireMsg, crate::wire_auth::SignedFrame)> {
        self.auth.as_ref()?.book.verify_forwarded(inner).ok()
    }

    fn sends_v2(&self) -> bool {
        self.auth.as_ref().is_some_and(|a| a.book.wire().sends_v2())
    }

    fn poll_signed(&mut self) -> Result<Option<(WireMsg, Option<crate::wire_auth::SignedFrame>)>, MeshError> {
        loop {
            let mut frame = match self.listener.recv_msg(zmq::DONTWAIT) {
                Ok(f) => f,
                Err(zmq::Error::EAGAIN) => return Ok(None), // nothing ready
                Err(e) => return Err(MeshError::Io(format!("recv: {e}"))),
            };
            // The peer whose connection carried it (CURVE only: the ZAP handler names it).
            let peer = frame.gets("User-Id").and_then(|k| self.peer_by_key.get(k).copied());
            let Some(version) = frame.get(..VERSION_LEN).map(|v| u16::from_le_bytes([v[0], v[1]])) else {
                continue;
            };
            self.note_version(peer, version);
            // Another version's frame is not read at all, so it never counts against its sender;
            // the next frame is tried, so it does not hold up the ones behind it either.
            if version != self.version {
                continue;
            }
            // Authenticate before delivering (S4): a frame with a forged `from`,
            // a tampered body, or an unknown sender surfaces as MeshError::Auth
            // and the caller drops it — it never reaches a session.
            return self.frame_in(&frame[VERSION_LEN..]).map(Some);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::NackReason;
    use crate::transport::Leg;
    use crate::wire::SessionMsg;

    fn wire(from: u16, body: SessionMsg) -> WireMsg {
        WireMsg { leg: Leg::Pgw, epoch: 2, payload_hash: [7u8; 32], attempt: 0, from, body }
    }

    /// Build a bidirectional 2-node pair on the given ports, curve on/off.
    fn pair(port_a: u16, port_b: u16, use_curve: bool) -> (OmqPeerTransport, OmqPeerTransport) {
        let (a_pk, a_sk, b_pk, b_sk) = if use_curve {
            let a = zmq::CurveKeyPair::new().expect("curve keypair (libzmq needs libsodium)");
            let b = zmq::CurveKeyPair::new().expect("curve keypair");
            (a.public_key, a.secret_key, b.public_key, b.secret_key)
        } else {
            ([0u8; 32], [0u8; 32], [0u8; 32], [0u8; 32])
        };
        let ep = |p: u16| format!("tcp://127.0.0.1:{p}");
        let cfg_a = OmqMeshConfig {
            self_index: 0,
            listen_endpoint: ep(port_a),
            use_curve,
            self_curve_secret: a_sk,
            self_curve_public: a_pk,
            peers: vec![PeerAddr {
                index: 1,
                endpoint: ep(port_b),
                curve_pubkey: b_pk,
                signer_ed25519: [0u8; 32],
            }],
        };
        let cfg_b = OmqMeshConfig {
            self_index: 1,
            listen_endpoint: ep(port_b),
            use_curve,
            self_curve_secret: b_sk,
            self_curve_public: b_pk,
            peers: vec![PeerAddr {
                index: 0,
                endpoint: ep(port_a),
                curve_pubkey: a_pk,
                signer_ed25519: [0u8; 32],
            }],
        };
        (
            OmqPeerTransport::bind(&cfg_a).expect("bind a"),
            OmqPeerTransport::bind(&cfg_b).expect("bind b"),
        )
    }

    fn exchange(ta: &mut OmqPeerTransport, tb: &mut OmqPeerTransport) {
        std::thread::sleep(std::time::Duration::from_millis(300)); // let connects settle
        ta.broadcast(&wire(0, SessionMsg::Ack)).unwrap();
        tb.broadcast(&wire(1, SessionMsg::Nack(NackReason::PayloadMismatch)))
            .unwrap();
        assert_eq!(poll_until(tb), Some(wire(0, SessionMsg::Ack)));
        assert_eq!(
            poll_until(ta),
            Some(wire(1, SessionMsg::Nack(NackReason::PayloadMismatch)))
        );
    }

    // Plain (no curve) — verifies the transport plumbing (encode/send/poll/decode)
    // even where libzmq lacks CURVE. Run:
    //   cargo test -p beldex-bridge-signer --features omq-mesh -- --ignored two_node_plain
    #[test]
    #[ignore = "binds real ZMQ sockets on localhost"]
    fn two_node_plain_roundtrip() {
        let (mut ta, mut tb) = pair(55810, 55811, false);
        exchange(&mut ta, &mut tb);
    }

    /// A peer that is down must not cost the others their frames, and must not be passed
    /// off as delivered. Peer 1 has no listener, so once its queue is full (the ZMQ
    /// high-water mark, 1000 frames) its connection is made again once, and once that
    /// queue is full too every frame to it is refused; peer 2 is up. Before,
    /// a refused frame was reported as sent (EAGAIN -> Ok), and any other send error
    /// returned from the broadcast before it reached the peers after it.
    #[test]
    #[ignore = "binds real ZMQ sockets on localhost"]
    fn a_down_peer_is_reported_and_does_not_cost_the_others_their_frames() {
        let ep = |p: u16| format!("tcp://127.0.0.1:{p}");
        let peer = |index: u16, port: u16| PeerAddr { index, endpoint: ep(port), curve_pubkey: [0; 32], signer_ed25519: [0; 32] };
        let mut a = OmqPeerTransport::bind(&OmqMeshConfig {
            self_index: 0,
            listen_endpoint: ep(55830),
            use_curve: false,
            self_curve_secret: [0; 32],
            self_curve_public: [0; 32],
            peers: vec![peer(1, 55831), peer(2, 55832)], // nothing listens on 55831
        })
        .expect("bind a");
        let mut b = OmqPeerTransport::bind(&OmqMeshConfig {
            self_index: 2,
            listen_endpoint: ep(55832),
            use_curve: false,
            self_curve_secret: [0; 32],
            self_curve_public: [0; 32],
            peers: vec![peer(0, 55830)],
        })
        .expect("bind b");
        std::thread::sleep(std::time::Duration::from_millis(300));

        let frames = 2200;
        let mut refused = 0;
        let mut got = 0;
        for _ in 0..frames {
            // Peer 2 reads as it goes, as a live signer does; peer 1 never will.
            while let Ok(Some(_)) = b.poll() {
                got += 1;
            }
            match a.broadcast(&wire(0, SessionMsg::Ack)) {
                Ok(()) => {}
                Err(MeshError::Undelivered(f)) => {
                    assert_eq!(f.iter().map(|(p, _)| *p).collect::<Vec<_>>(), vec![1], "only the down peer");
                    refused += 1;
                }
                Err(e) => panic!("unexpected {e:?}"),
            }
        }
        assert!(refused > 0, "frames the down peer's full queue refused are reported");
        while poll_until(&mut b).is_some() {
            got += 1;
        }
        assert_eq!(got, frames, "the live peer got every frame");
    }

    fn curve_node(index: u16, port: u16, keys: &zmq::CurveKeyPair, peers: Vec<PeerAddr>) -> OmqPeerTransport {
        OmqPeerTransport::bind(&OmqMeshConfig {
            self_index: index,
            listen_endpoint: format!("tcp://127.0.0.1:{port}"),
            use_curve: true,
            self_curve_secret: keys.secret_key,
            self_curve_public: keys.public_key,
            peers,
        })
        .expect("bind")
    }

    /// With CURVE, the listener admits only committee peers' keys. A stranger that knows
    /// the listener's public key (published by consensus) and holds a valid CURVE keypair
    /// of its own gets nothing through; the peer does.
    #[test]
    #[ignore = "binds real ZMQ sockets on localhost; needs libzmq+libsodium"]
    fn a_curve_client_outside_the_committee_cannot_deliver_frames() {
        if zmq::CurveKeyPair::new().is_err() {
            eprintln!("SKIP: linked libzmq has no CURVE support");
            return;
        }
        let (a, b, stranger) = (zmq::CurveKeyPair::new().unwrap(), zmq::CurveKeyPair::new().unwrap(), zmq::CurveKeyPair::new().unwrap());
        let ep = |p: u16| format!("tcp://127.0.0.1:{p}");
        let peer = |index: u16, port: u16, k: &zmq::CurveKeyPair| PeerAddr {
            index,
            endpoint: ep(port),
            curve_pubkey: k.public_key,
            signer_ed25519: [0; 32],
        };
        // A's committee is just B.
        let mut ta = curve_node(0, 55840, &a, vec![peer(1, 55841, &b)]);
        let mut tb = curve_node(1, 55841, &b, vec![peer(0, 55840, &a)]);
        // The stranger dials A with A's real public key pinned.
        let mut ts = curve_node(2, 55842, &stranger, vec![peer(0, 55840, &a)]);
        std::thread::sleep(std::time::Duration::from_millis(400));
        for _ in 0..5 {
            let _ = ts.broadcast(&wire(2, SessionMsg::Ack));
            tb.broadcast(&wire(1, SessionMsg::Ack)).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let mut from = Vec::new();
        while let Some(m) = poll_until(&mut ta) {
            from.push(m.from);
        }
        assert!(from.contains(&1), "the committee peer's frames arrive");
        assert!(!from.contains(&2), "the stranger's never do");
    }

    /// A peer restarted on the same port, on a key of a committee the sender belongs to, gets
    /// the sender's frames again. The process that held the port before allowed another
    /// committee, which did not include the sender: its connection was refused there, and
    /// on its own it stays refused after the new process listens. (Found on the devnet: one
    /// member never reached another after both moved to a new key, until both restarted.)
    #[test]
    #[ignore = "binds real ZMQ sockets on localhost; needs libzmq+libsodium"]
    fn a_peer_restarted_on_its_port_is_reached_again() {
        if zmq::CurveKeyPair::new().is_err() {
            eprintln!("SKIP: linked libzmq has no CURVE support");
            return;
        }
        let (a, b, other) = (zmq::CurveKeyPair::new().unwrap(), zmq::CurveKeyPair::new().unwrap(), zmq::CurveKeyPair::new().unwrap());
        let ep = |p: u16| format!("tcp://127.0.0.1:{p}");
        let peer = |index: u16, port: u16, k: &zmq::CurveKeyPair| PeerAddr {
            index,
            endpoint: ep(port),
            curve_pubkey: k.public_key,
            signer_ed25519: [0; 32],
        };
        // B's old process: its committee is B and `other`, not A.
        let old_b = curve_node(1, 55851, &b, vec![peer(2, 55852, &other)]);
        let mut ta = curve_node(0, 55850, &a, vec![peer(1, 55851, &b)]);
        std::thread::sleep(std::time::Duration::from_millis(400));
        for _ in 0..5 {
            let _ = ta.broadcast(&wire(0, SessionMsg::Ack));
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
        // B restarts on its new key's committee, A and B, on the same port.
        drop(old_b);
        std::thread::sleep(std::time::Duration::from_millis(300));
        let mut new_b = curve_node(1, 55851, &b, vec![peer(0, 55850, &a)]);
        std::thread::sleep(std::time::Duration::from_millis(600));
        let mut got = 0;
        for _ in 0..2500 {
            let _ = ta.broadcast(&wire(0, SessionMsg::Ack));
            while let Ok(Some(_)) = new_b.poll() {
                got += 1;
            }
            if got > 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        while poll_until(&mut new_b).is_some() {
            got += 1;
        }
        assert!(got > 0, "the restarted peer is reached again");
    }

    /// A frame over MAX_FRAME_BYTES is refused before it is held in memory, and the
    /// sender's ordinary frames still get through afterwards.
    #[test]
    #[ignore = "binds real ZMQ sockets on localhost"]
    fn a_frame_over_the_size_limit_is_never_delivered() {
        let (mut ta, mut tb) = pair(55843, 55844, false);
        std::thread::sleep(std::time::Duration::from_millis(300));
        let huge = wire(1, SessionMsg::Round(vec![7u8; MAX_FRAME_BYTES as usize + 1]));
        let _ = tb.broadcast(&huge);
        // libzmq drops the connection on the oversized frame and the PUSH side reconnects.
        let mut got_small = false;
        for _ in 0..40 {
            let _ = tb.broadcast(&wire(1, SessionMsg::Ack));
            std::thread::sleep(std::time::Duration::from_millis(100));
            while let Ok(Some(m)) = ta.poll() {
                assert!(!matches!(&m.body, SessionMsg::Round(b) if b.len() > MAX_FRAME_BYTES as usize), "the oversized frame was delivered");
                got_small |= m.body == SessionMsg::Ack;
            }
            if got_small {
                break;
            }
        }
        assert!(got_small, "ordinary frames still arrive");
    }

    /// A rolling upgrade: B runs a newer protocol. A drops B's frames unread, names B (by the
    /// connection that carried them) as on the other version, and still reads C's. B's frame
    /// claiming to be C does not put C on B's version. Once B speaks A's version again, A
    /// reads it and no peer is listed.
    #[test]
    #[ignore = "binds real ZMQ sockets on localhost; needs libzmq+libsodium"]
    fn a_peer_on_another_protocol_version_is_dropped_and_named() {
        if zmq::CurveKeyPair::new().is_err() {
            eprintln!("SKIP: linked libzmq has no CURVE support");
            return;
        }
        let (a, b, c) = (zmq::CurveKeyPair::new().unwrap(), zmq::CurveKeyPair::new().unwrap(), zmq::CurveKeyPair::new().unwrap());
        let ep = |p: u16| format!("tcp://127.0.0.1:{p}");
        let peer = |index: u16, port: u16, k: &zmq::CurveKeyPair| PeerAddr {
            index,
            endpoint: ep(port),
            curve_pubkey: k.public_key,
            signer_ed25519: [0; 32],
        };
        let mut ta = curve_node(0, 55860, &a, vec![peer(1, 55861, &b), peer(2, 55862, &c)]);
        let mut tb = curve_node(1, 55861, &b, vec![peer(0, 55860, &a)]);
        let mut tc = curve_node(2, 55862, &c, vec![peer(0, 55860, &a)]);
        let newer = crate::wire::PROTOCOL_VERSION + 1;
        tb.set_version(newer);
        std::thread::sleep(std::time::Duration::from_millis(400));

        tb.broadcast(&wire(1, SessionMsg::Ack)).unwrap();
        tb.broadcast(&wire(2, SessionMsg::Ack)).unwrap();
        tc.broadcast(&wire(2, SessionMsg::Nack(NackReason::PayloadMismatch))).unwrap();
        let mut got = Vec::new();
        while let Some(m) = poll_until(&mut ta) {
            got.push(m);
        }
        assert_eq!(got, vec![wire(2, SessionMsg::Nack(NackReason::PayloadMismatch))], "only C's frame is read");
        assert_eq!(ta.other_versions(), &BTreeMap::from([(1, newer)]), "B is named, C is not");

        tb.set_version(crate::wire::PROTOCOL_VERSION);
        tb.broadcast(&wire(1, SessionMsg::Ack)).unwrap();
        assert_eq!(poll_until(&mut ta), Some(wire(1, SessionMsg::Ack)), "B on A's version is read again");
        assert!(ta.other_versions().is_empty());
    }

    // Curve-authenticated — the production path. Skips (does not fail) if the
    // linked libzmq was built without CURVE support.
    //   cargo test -p beldex-bridge-signer --features omq-mesh -- --ignored two_node_curve
    #[test]
    #[ignore = "binds real ZMQ sockets on localhost; needs libzmq+libsodium"]
    fn two_node_curve_roundtrip() {
        if zmq::CurveKeyPair::new().is_err() {
            eprintln!("SKIP: linked libzmq has no CURVE support (rebuild libzmq with libsodium)");
            return;
        }
        let (mut ta, mut tb) = pair(55820, 55821, true);
        exchange(&mut ta, &mut tb);
    }

    fn poll_until(t: &mut OmqPeerTransport) -> Option<WireMsg> {
        for _ in 0..50 {
            if let Some(m) = t.poll().unwrap() {
                return Some(m);
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        None
    }
}
