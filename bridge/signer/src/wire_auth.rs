//! Session-message authentication (**S4 mesh hardening**).
//!
//! The curve-authenticated OMQ mesh ([`omq_mesh`](crate::omq_mesh)) gives
//! confidentiality and *dial-time* peer-key pinning, but the `from` index carried
//! **inside** a [`WireMsg`](crate::wire::WireMsg) is otherwise self-declared: a
//! peer that has a channel to us could stamp another member's index on a message
//! and forge an ACK/NACK/round-contribution "from" them. Until `from` is bound to
//! an authenticated identity, the session transcript is not attributable and the
//! Phase F slashing evidence built on it (S4) is forgeable.
//!
//! This module closes that gap by **signing every `WireMsg` with the sender's
//! bridge-signer ed25519 key** and verifying, on receipt, that the signature is
//! valid under the key registered on-chain for the claimed `from` index. Binding
//! `from` to a signature (rather than only to the transport's curve identity) has
//! two benefits over a ZAP allow-list: it is transport-agnostic (works in tests
//! with no sockets), and the signed message is itself **transferable evidence** —
//! exactly what a slashing report needs (S4 / Phase F).
//!
//! The signed region is the message's canonical [`WireMsg::encode`] output, which
//! already covers `leg`, `epoch`, `payload_hash`, `attempt`, `from`, and the body
//! — so a valid signature pins the sender *and* the full content, and an attacker
//! cannot lift a signature onto a different message or a different `from`.
//!
//! ## Layering (why this is a trait, not a hard libsodium dependency)
//!
//! The *binding logic* — "verify the signature under member[from]'s key, reject
//! otherwise" — is pure and must be tested without any crypto crate (the default
//! std-only build). So the ed25519 primitive is injected via [`Ed25519`]:
//!   * production wires it to libsodium ([`crate::ffi`], `--features tss-integration`),
//!     the *same* verifier the gateway consensus path uses;
//!   * tests use a deterministic in-crate double so the forge/tamper/stale cases
//!     run everywhere.
//!
//! The transport key is the member's **`signer_ed25519`** (the bridge-signer / TSS
//! transport identity bound in its on-chain `bridge_registration`), which the
//! signer learns per-member from the committee/seat view. It is a transport-auth
//! key, **not** a threshold share — S1 concerns the committee keys `Pevm`/`Pgw`,
//! which never live in this process in assembled form.

use crate::session::Session;
use crate::transport::Leg;
use crate::wire::{apply, DispatchError, WireMsg};
use std::collections::BTreeMap;

/// A 64-byte detached ed25519 signature over a [`WireMsg`]'s canonical bytes.
pub type MsgSig = [u8; 64];

/// The ed25519 primitive, injected so the binding logic is testable std-only.
///
/// Production supplies a libsodium-backed implementation (see
/// [`LibsodiumEd25519`], `--features tss-integration`); tests supply a
/// deterministic double.
pub trait Ed25519 {
    /// Verify `sig` over `msg` under the 32-byte ed25519 public key `pubkey`.
    fn verify(&self, sig: &MsgSig, msg: &[u8], pubkey: &[u8; 32]) -> bool;
}

/// Allow a boxed verifier to be used where an [`Ed25519`] is expected, so a
/// transport can hold `AuthKeyBook<Box<dyn Ed25519>>` and pick its verifier
/// (libsodium in production, a double in tests) at runtime.
impl Ed25519 for Box<dyn Ed25519> {
    fn verify(&self, sig: &MsgSig, msg: &[u8], pubkey: &[u8; 32]) -> bool {
        (**self).verify(sig, msg, pubkey)
    }
}

/// Produces the signature for an *outbound* message: this node's ed25519 key.
///
/// Kept separate from [`Ed25519`] (verification) because a signer holds a secret
/// key and a verifier does not; a node needs both, but a pure relay/test only
/// needs one.
pub trait MsgSigner {
    /// Sign `msg` (a [`WireMsg::encode`] output) with this node's transport key.
    fn sign(&self, msg: &[u8]) -> Result<MsgSig, &'static str>;
}

/// Outcome of authenticating an inbound message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    /// The claimed `from` index has no registered transport key in this view
    /// (not a current committee member, or the key book is stale).
    UnknownSender(u16),
    /// The signature did not verify under member[`from`]'s key — a forged `from`,
    /// a tampered body, or a corrupted signature. This is the security-relevant
    /// rejection: it means someone tried to speak *as* another member.
    BadSignature(u16),
}

/// Maps each committee member index to its authenticated transport public key
/// (`signer_ed25519`), and verifies inbound messages against it.
///
/// Built at epoch start from the committee/seat view (each seat's registration
/// binds its `signer_ed25519`), so a message's self-declared `from` can be
/// checked against the key consensus says that member holds.
pub struct AuthKeyBook<E: Ed25519> {
    keys: BTreeMap<u16, [u8; 32]>,
    ed: E,
    /// Which wire versions this book accepts, and what v2 binds to (see [`WireCtx`]).
    wire: WireCtx,
}

impl<E: Ed25519> AuthKeyBook<E> {
    /// Create an empty key book backed by ed25519 primitive `ed`.
    pub fn new(ed: E) -> Self {
        AuthKeyBook { keys: BTreeMap::new(), ed, wire: WireCtx::v1() }
    }

    /// Set the wire versions this book accepts and the binding a v2 signature is checked
    /// against (see [`WireCtx`]).
    pub fn with_wire(mut self, wire: WireCtx) -> Self {
        self.wire = wire;
        self
    }

    /// The wire context in force.
    pub fn wire(&self) -> &WireCtx {
        &self.wire
    }

    /// Build from `(index, signer_ed25519)` pairs (self + peers).
    pub fn from_members(ed: E, members: impl IntoIterator<Item = (u16, [u8; 32])>) -> Self {
        let mut b = AuthKeyBook::new(ed);
        for (i, k) in members {
            b.set_key(i, k);
        }
        b
    }

    /// Register (or replace) the transport key for committee index `index`.
    pub fn set_key(&mut self, index: u16, signer_ed25519: [u8; 32]) {
        self.keys.insert(index, signer_ed25519);
    }

    /// The transport key registered for `index`, if any.
    pub fn key_of(&self, index: u16) -> Option<&[u8; 32]> {
        self.keys.get(&index)
    }

    /// Number of members with a registered transport key.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether the key book is empty.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Verify that `sig` authenticates `canonical` (a [`WireMsg::encode`] output)
    /// as coming from committee member `from`. This is the load-bearing check:
    /// it binds the self-declared `from` to a signature under the key consensus
    /// says that member holds, so a peer can never speak as another member.
    pub fn verify_from(&self, from: u16, canonical: &[u8], sig: &MsgSig) -> Result<(), AuthError> {
        let pk = self.keys.get(&from).ok_or(AuthError::UnknownSender(from))?;
        if self.ed.verify(sig, canonical, pk) {
            Ok(())
        } else {
            Err(AuthError::BadSignature(from))
        }
    }

    /// Authenticate a fully-serialized, signed message: split the trailing
    /// signature, decode the [`WireMsg`], and verify the signature binds its
    /// `from`. Returns the decoded message only if authentic. `wire_decode` is
    /// injected to avoid a hard dependency cycle in the signature; callers pass
    /// [`WireMsg::decode`].
    pub fn authenticate(&self, signed: &[u8]) -> Result<WireMsg, AuthVerifyError> {
        self.authenticate_with_proof(signed).map(|(msg, _)| msg)
    }

    /// [`Self::authenticate`], also returning the frame as evidence when it was a v2
    /// message: a [`SignedFrame`] carrying the key id it verified under. A message accepted
    /// as v1 (in a mode that still accepts v1) returns `None`: v1 is never evidence.
    ///
    /// v2 is tried first, so a frame is only ever taken as v1 when it is not a valid v2
    /// signature for this book's binding.
    pub fn authenticate_with_proof(&self, signed: &[u8]) -> Result<(WireMsg, Option<SignedFrame>), AuthVerifyError> {
        let (canonical, sig) = split_signed(signed).ok_or(AuthVerifyError::Truncated)?;
        let msg = WireMsg::decode(canonical).map_err(AuthVerifyError::Decode)?;
        let pk = self.keys.get(&msg.from).ok_or(AuthVerifyError::Auth(AuthError::UnknownSender(msg.from)))?;
        if self.wire.mode.accepts_v2() {
            if let Some(b) = &self.wire.binding {
                let kid = b.key_id(msg.leg);
                if self.ed.verify(&sig, &v2_signed_bytes(&b.genesis, &kid, canonical), pk) {
                    let frame = SignedFrame { canonical: canonical.to_vec(), sig, key_id: kid };
                    return Ok((msg, Some(frame)));
                }
            }
        }
        if self.wire.mode.accepts_v1() && !msg.body.is_v2_only() && self.ed.verify(&sig, canonical, pk) {
            return Ok((msg, None));
        }
        Err(AuthVerifyError::Auth(AuthError::BadSignature(msg.from)))
    }

    /// Check a frame another member forwarded (`canonical ‖ sig`), in `strict` terms
    /// whatever this book's mode: only a v2 signature from the member the frame's own
    /// header names, under this book's binding, is accepted. The forwarder is only the
    /// carrier, so its own signature on the outer message says nothing about the inner one.
    pub fn verify_forwarded(&self, inner: &[u8]) -> Result<(WireMsg, SignedFrame), AuthVerifyError> {
        let strict = AuthKeyBookRef { keys: &self.keys, ed: &self.ed, binding: self.wire.binding.as_ref() };
        strict.verify_v2(inner)
    }
}

/// A borrowed, v2-only view of a key book, for frames that must be evidence.
struct AuthKeyBookRef<'a, E: Ed25519> {
    keys: &'a BTreeMap<u16, [u8; 32]>,
    ed: &'a E,
    binding: Option<&'a WireBinding>,
}

impl<E: Ed25519> AuthKeyBookRef<'_, E> {
    fn verify_v2(&self, signed: &[u8]) -> Result<(WireMsg, SignedFrame), AuthVerifyError> {
        let (canonical, sig) = split_signed(signed).ok_or(AuthVerifyError::Truncated)?;
        let msg = WireMsg::decode(canonical).map_err(AuthVerifyError::Decode)?;
        let pk = self.keys.get(&msg.from).ok_or(AuthVerifyError::Auth(AuthError::UnknownSender(msg.from)))?;
        let b = self.binding.ok_or(AuthVerifyError::Auth(AuthError::BadSignature(msg.from)))?;
        let kid = b.key_id(msg.leg);
        if self.ed.verify(&sig, &v2_signed_bytes(&b.genesis, &kid, canonical), pk) {
            Ok((msg, SignedFrame { canonical: canonical.to_vec(), sig, key_id: kid }))
        } else {
            Err(AuthVerifyError::Auth(AuthError::BadSignature(msg.from)))
        }
    }
}

// ============================================================================
// Wire v2: signatures bound to the network and the key (bridge/docs WIRE_V2_SPEC.md)
// ============================================================================

/// Domain of a v2 message signature.
pub const WIRE_V2_DOMAIN: &[u8] = b"BRIDGE_WIRE_V2";
/// Domain of a key id.
pub const KEY_ID_DOMAIN: &[u8] = b"BRIDGE_KEY_ID_V1";
/// The key id of a key-generation run, which has no key yet.
pub const NO_KEY_ID: [u8; 8] = [0u8; 8];

/// `SHA-256("BRIDGE_KEY_ID_V1" ‖ leg ‖ key)[0..8]`. `key` is what consensus knows for the
/// leg: the 32-byte ed25519 group key (Pgw) or the 20-byte wBDX signer address (Pevm), as
/// recorded by the committee's key attestation. Consensus recomputes it from those, so
/// evidence never needs to carry one.
pub fn key_id(leg: Leg, key: &[u8]) -> [u8; 8] {
    let mut buf = Vec::with_capacity(KEY_ID_DOMAIN.len() + 1 + key.len());
    buf.extend_from_slice(KEY_ID_DOMAIN);
    buf.push(leg_byte(leg));
    buf.extend_from_slice(key);
    let h = crate::coordinator::sha256(&buf);
    h[..8].try_into().expect("8 bytes")
}

/// The bytes a v2 signature covers: `"BRIDGE_WIRE_V2" ‖ genesis ‖ key_id ‖ canonical`.
pub fn v2_signed_bytes(genesis: &[u8; 32], key_id: &[u8; 8], canonical: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(WIRE_V2_DOMAIN.len() + 32 + 8 + canonical.len());
    out.extend_from_slice(WIRE_V2_DOMAIN);
    out.extend_from_slice(genesis);
    out.extend_from_slice(key_id);
    out.extend_from_slice(canonical);
    out
}

fn leg_byte(leg: Leg) -> u8 {
    match leg {
        Leg::Pevm => 0,
        Leg::Pgw => 1,
    }
}

/// A v2 message as it was received and verified: the evidence form. `key_id` is the id the
/// signature verified under; consensus checks it against the key it holds for the
/// committee the report names, never trusting this field.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SignedFrame {
    pub canonical: Vec<u8>,
    pub sig: MsgSig,
    pub key_id: [u8; 8],
}

impl SignedFrame {
    /// The frame as sent on the wire: `canonical ‖ sig`.
    pub fn wire_bytes(&self) -> Vec<u8> {
        frame_signed(&self.canonical, &self.sig)
    }

    /// The message the frame carries (it was decoded once already, so this cannot fail
    /// for a frame built by this module).
    pub fn msg(&self) -> Option<WireMsg> {
        WireMsg::decode(&self.canonical).ok()
    }
}

/// The rollout mode (`BRIDGE_SIGNER_WIRE_V2`). Move every signer to `accept`, then every
/// signer to `on`, then every signer to `strict`, starting each step only once all signers
/// finished the one before: no two signers then fail to understand each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireMode {
    /// `off` (default): send v1, accept v1.
    V1Only,
    /// `accept`: send v1, accept both.
    AcceptV2,
    /// `on`: send v2, accept both.
    SendV2,
    /// `strict`: send v2, accept v2 only.
    V2Only,
}

impl WireMode {
    /// Parse the `BRIDGE_SIGNER_WIRE_V2` value; empty means `off`.
    pub fn parse(s: &str) -> Result<WireMode, String> {
        match s.trim() {
            "" | "off" => Ok(WireMode::V1Only),
            "accept" => Ok(WireMode::AcceptV2),
            "on" => Ok(WireMode::SendV2),
            "strict" => Ok(WireMode::V2Only),
            other => Err(format!("BRIDGE_SIGNER_WIRE_V2: '{other}' is not one of off, accept, on, strict")),
        }
    }
    pub fn sends_v2(self) -> bool {
        matches!(self, WireMode::SendV2 | WireMode::V2Only)
    }
    pub fn accepts_v2(self) -> bool {
        !matches!(self, WireMode::V1Only)
    }
    pub fn accepts_v1(self) -> bool {
        !matches!(self, WireMode::V2Only)
    }
    pub fn name(self) -> &'static str {
        match self {
            WireMode::V1Only => "off",
            WireMode::AcceptV2 => "accept",
            WireMode::SendV2 => "on",
            WireMode::V2Only => "strict",
        }
    }
}

/// What a v2 signature binds to on one mesh: the network's genesis hash and, per leg, the
/// key id of the key that mesh's runs sign for (`NO_KEY_ID` for key generation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireBinding {
    pub genesis: [u8; 32],
    pub pevm_key_id: [u8; 8],
    pub pgw_key_id: [u8; 8],
}

impl WireBinding {
    pub fn key_id(&self, leg: Leg) -> [u8; 8] {
        match leg {
            Leg::Pevm => self.pevm_key_id,
            Leg::Pgw => self.pgw_key_id,
        }
    }
}

/// The mode and binding one mesh signs and verifies with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireCtx {
    pub mode: WireMode,
    pub binding: Option<WireBinding>,
}

impl WireCtx {
    /// Plain v1: what every mesh used before wire v2.
    pub fn v1() -> WireCtx {
        WireCtx { mode: WireMode::V1Only, binding: None }
    }

    /// The process's mode and genesis (see [`set_process_wire`]) with this mesh's key ids.
    /// Any mode but `off` needs the genesis hash: refused without it.
    pub fn for_keys(pevm_key_id: [u8; 8], pgw_key_id: [u8; 8]) -> Result<WireCtx, String> {
        let (mode, genesis) = process_wire();
        Self::new(mode, genesis, pevm_key_id, pgw_key_id)
    }

    /// The context of a key-generation mesh: both legs `NO_KEY_ID`.
    pub fn for_key_generation() -> Result<WireCtx, String> {
        Self::for_keys(NO_KEY_ID, NO_KEY_ID)
    }

    pub fn new(mode: WireMode, genesis: Option<[u8; 32]>, pevm_key_id: [u8; 8], pgw_key_id: [u8; 8]) -> Result<WireCtx, String> {
        match (mode, genesis) {
            (WireMode::V1Only, _) => Ok(WireCtx::v1()),
            (_, None) => Err(format!(
                "BRIDGE_SIGNER_WIRE_V2={} needs BRIDGE_SIGNER_GENESIS_HASH (the network's genesis hash)",
                mode.name()
            )),
            (_, Some(genesis)) => Ok(WireCtx { mode, binding: Some(WireBinding { genesis, pevm_key_id, pgw_key_id }) }),
        }
    }

    /// Whether this mesh's messages can be evidence: it sends v2.
    pub fn sends_v2(&self) -> bool {
        self.mode.sends_v2() && self.binding.is_some()
    }
}

/// The process's wire mode and genesis hash, set once at startup ([`set_process_wire`]).
static PROCESS_WIRE: std::sync::OnceLock<(WireMode, Option<[u8; 32]>)> = std::sync::OnceLock::new();

/// Set the process's wire mode and the network's genesis hash, once, at startup. Every mesh
/// the process builds then signs and verifies with them (with its own key ids). A second
/// call with other values is refused: one process speaks one wire.
pub fn set_process_wire(mode: WireMode, genesis: Option<[u8; 32]>) -> Result<(), String> {
    if mode != WireMode::V1Only && genesis.is_none() {
        return Err(format!(
            "BRIDGE_SIGNER_WIRE_V2={} needs BRIDGE_SIGNER_GENESIS_HASH (the network's genesis hash)",
            mode.name()
        ));
    }
    let set = *PROCESS_WIRE.get_or_init(|| (mode, genesis));
    if set != (mode, genesis) {
        return Err("the wire mode was already set differently in this process".into());
    }
    Ok(())
}

/// The process's wire mode and genesis: `off` and none until [`set_process_wire`] ran.
pub fn process_wire() -> (WireMode, Option<[u8; 32]>) {
    PROCESS_WIRE.get().copied().unwrap_or((WireMode::V1Only, None))
}

/// Read `BRIDGE_SIGNER_WIRE_V2` and `BRIDGE_SIGNER_GENESIS_HASH` and set the process's wire
/// from them. Returns the mode set.
pub fn set_process_wire_from_env() -> Result<WireMode, String> {
    let mode = WireMode::parse(&std::env::var("BRIDGE_SIGNER_WIRE_V2").unwrap_or_default())?;
    let genesis = match std::env::var("BRIDGE_SIGNER_GENESIS_HASH") {
        Ok(h) if !h.trim().is_empty() => Some(parse_hex32(h.trim()).ok_or("BRIDGE_SIGNER_GENESIS_HASH: expected 64 hex")?),
        _ => None,
    };
    set_process_wire(mode, genesis)?;
    Ok(mode)
}

fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Sign `msg` for the wire under `ctx`: v2 (bound to the genesis and the key id of the
/// message's leg) when the mode sends v2, else v1. A v2-only message type in a mode that
/// sends v1 is refused: a v1-only peer would refuse it as unknown.
pub fn sign_wire_ctx(signer: &dyn MsgSigner, ctx: &WireCtx, msg: &WireMsg) -> Result<Vec<u8>, &'static str> {
    let canonical = msg.encode();
    let sig = if ctx.sends_v2() {
        let b = ctx.binding.as_ref().expect("sends_v2 implies a binding");
        signer.sign(&v2_signed_bytes(&b.genesis, &b.key_id(msg.leg), &canonical))?
    } else {
        if msg.body.is_v2_only() {
            return Err("a wire v2 message type cannot be sent in a mode that sends v1");
        }
        signer.sign(&canonical)?
    };
    Ok(frame_signed(&canonical, &sig))
}

/// Failure decoding-and-authenticating a signed message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthVerifyError {
    /// Fewer than 64 bytes — no room for a signature.
    Truncated,
    /// The canonical region did not decode as a [`WireMsg`].
    Decode(crate::wire::WireError),
    /// Decoded, but the signature did not authenticate its `from`.
    Auth(AuthError),
}

/// Append `sig` after `canonical` to form the wire frame `canonical ‖ sig`.
pub fn frame_signed(canonical: &[u8], sig: &MsgSig) -> Vec<u8> {
    let mut out = Vec::with_capacity(canonical.len() + 64);
    out.extend_from_slice(canonical);
    out.extend_from_slice(sig);
    out
}

/// Split a `canonical ‖ sig` frame into `(canonical, sig)`. `None` if too short.
pub fn split_signed(signed: &[u8]) -> Option<(&[u8], MsgSig)> {
    if signed.len() < 64 {
        return None;
    }
    let split = signed.len() - 64;
    let (canonical, sig_bytes) = signed.split_at(split);
    let mut sig = [0u8; 64];
    sig.copy_from_slice(sig_bytes);
    Some((canonical, sig))
}

/// Sign `msg`'s canonical encoding and return the full `canonical ‖ sig` frame.
pub fn sign_wire(signer: &dyn MsgSigner, msg: &WireMsg) -> Result<Vec<u8>, &'static str> {
    let canonical = msg.encode();
    let sig = signer.sign(&canonical)?;
    Ok(frame_signed(&canonical, &sig))
}

/// Authenticate a signed frame **and** dispatch it into `session`, the secure
/// entry point the production mesh uses in place of a raw
/// [`apply`](crate::wire::apply). A message that fails authentication is *never*
/// applied — a forged-`from` or tampered message cannot reach the session engine
/// and therefore cannot enter the transcript (S4). Benign async-mesh drops
/// (stale attempt, duplicate, out-of-stage) are handled by [`apply`] as before.
pub fn apply_signed<E: Ed25519>(
    session: &mut Session,
    book: &AuthKeyBook<E>,
    signed: &[u8],
) -> Result<(), AuthDispatchError> {
    let msg = book.authenticate(signed).map_err(AuthDispatchError::Auth)?;
    apply(session, &msg).map_err(AuthDispatchError::Dispatch)
}

/// Failure from [`apply_signed`]: either the message was not authentic, or it was
/// authentic but the engine rejected it as a hard protocol violation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthDispatchError {
    /// The frame failed decode-and-authenticate — a forgery or corruption; the
    /// message was **not** applied.
    Auth(AuthVerifyError),
    /// The message authenticated but the engine surfaced a hard violation
    /// (e.g. unknown member / wrong leg / wrong session).
    Dispatch(DispatchError),
}

/// The production [`Ed25519`] backed by libsodium `crypto_sign_verify_detached`
/// — the exact verifier the gateway consensus path uses. Only under
/// `--features tss-integration` (needs libsodium at link time).
#[cfg(feature = "tss-integration")]
pub struct LibsodiumEd25519;

#[cfg(feature = "tss-integration")]
impl Ed25519 for LibsodiumEd25519 {
    fn verify(&self, sig: &MsgSig, msg: &[u8], pubkey: &[u8; 32]) -> bool {
        crate::ffi::ed25519_verify_consensus(sig, msg, pubkey)
    }
}

/// The production [`MsgSigner`]: this node's libsodium ed25519 transport secret
/// key. Only under `--features tss-integration`.
#[cfg(feature = "tss-integration")]
pub struct LibsodiumSigner {
    /// The 64-byte libsodium ed25519 secret key (seed‖pubkey) held by the signer
    /// process for transport authentication. NOT a threshold share.
    pub sk64: [u8; 64],
}

#[cfg(feature = "tss-integration")]
impl MsgSigner for LibsodiumSigner {
    fn sign(&self, msg: &[u8]) -> Result<MsgSig, &'static str> {
        crate::ffi::ed25519_sign_detached(&self.sk64, msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::NackReason;
    use crate::transport::Leg;
    use crate::wire::SessionMsg;

    // ---- a deterministic ed25519 double -------------------------------------
    //
    // A real ed25519 verify is exercised in `ffi.rs` and the integration test
    // below (behind tss-integration). Here we only need to test the *binding*
    // logic — "the signature must match member[from]'s key" — so we model a
    // signature as H(key ‖ msg): unforgeable without the key, deterministic,
    // std-only. (This is not a security primitive; it is a test stand-in for one.)
    struct MockEd;

    fn mock_sig(key: &[u8; 32], msg: &[u8]) -> MsgSig {
        // FNV-ish mix of key+msg spread across 64 bytes — collision-free enough
        // for a unit test and, crucially, a function of BOTH key and msg so a
        // wrong key or a tampered msg produces a different tag.
        let mut out = [0u8; 64];
        let mut h: u64 = 0xcbf29ce484222325;
        for b in key.iter().chain(msg.iter()) {
            h ^= *b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = (h.rotate_left(i as u32 * 7) & 0xff) as u8;
        }
        out
    }

    impl Ed25519 for MockEd {
        fn verify(&self, sig: &MsgSig, msg: &[u8], pubkey: &[u8; 32]) -> bool {
            *sig == mock_sig(pubkey, msg)
        }
    }

    struct MockSigner {
        key: [u8; 32],
    }
    impl MsgSigner for MockSigner {
        fn sign(&self, msg: &[u8]) -> Result<MsgSig, &'static str> {
            Ok(mock_sig(&self.key, msg))
        }
    }

    fn key(b: u8) -> [u8; 32] {
        [b; 32]
    }

    fn wire(from: u16, body: SessionMsg) -> WireMsg {
        WireMsg { leg: Leg::Pgw, epoch: 2, payload_hash: [7u8; 32], attempt: 0, from, body }
    }

    fn book() -> AuthKeyBook<MockEd> {
        // A 3-member committee: member i's transport key is key(0x10 + i).
        AuthKeyBook::from_members(MockEd, (0u16..3).map(|i| (i, key(0x10 + i as u8))))
    }

    #[test]
    fn genuine_message_authenticates() {
        let signer = MockSigner { key: key(0x11) }; // member 1's key
        let msg = wire(1, SessionMsg::Ack);
        let frame = sign_wire(&signer, &msg).unwrap();
        let got = book().authenticate(&frame).expect("authentic");
        assert_eq!(got, msg);
    }

    #[test]
    fn forged_from_is_rejected() {
        // Member 1 signs but stamps from=0 (claims to be member 0). The signature
        // is valid under member 1's key, but the book checks it under member 0's
        // key (because from=0) -> BadSignature. This is the core S4 guarantee.
        let signer = MockSigner { key: key(0x11) };
        let mut msg = wire(1, SessionMsg::Ack);
        msg.from = 0; // lie about identity
        let frame = sign_wire(&signer, &msg).unwrap();
        assert_eq!(
            book().authenticate(&frame),
            Err(AuthVerifyError::Auth(AuthError::BadSignature(0)))
        );
    }

    #[test]
    fn tampered_body_is_rejected() {
        // Sign an Ack, then flip the body byte to a Nack after signing.
        let signer = MockSigner { key: key(0x11) };
        let msg = wire(1, SessionMsg::Ack);
        let mut frame = sign_wire(&signer, &msg).unwrap();
        // The canonical region's last byte before the 64-byte sig is the msg type;
        // corrupt it so the decoded content no longer matches what was signed.
        let canonical_end = frame.len() - 64;
        frame[canonical_end - 1] ^= 0xff;
        // Either it fails to decode, or it decodes to something whose signature
        // no longer matches — both are rejections, never an accepted forgery.
        assert!(book().authenticate(&frame).is_err());
    }

    #[test]
    fn unknown_sender_is_rejected() {
        // Member 9 is not in the 3-member book.
        let signer = MockSigner { key: key(0x19) };
        let msg = wire(9, SessionMsg::Round(vec![1, 2, 3]));
        let frame = sign_wire(&signer, &msg).unwrap();
        assert_eq!(
            book().authenticate(&frame),
            Err(AuthVerifyError::Auth(AuthError::UnknownSender(9)))
        );
    }

    #[test]
    fn truncated_frame_is_rejected() {
        assert_eq!(book().authenticate(&[0u8; 10]), Err(AuthVerifyError::Truncated));
    }

    #[test]
    fn frame_split_round_trips() {
        let msg = wire(2, SessionMsg::Nack(NackReason::PayloadMismatch));
        let canonical = msg.encode();
        let sig = [0xABu8; 64];
        let framed = frame_signed(&canonical, &sig);
        let (back_canon, back_sig) = split_signed(&framed).unwrap();
        assert_eq!(back_canon, &canonical[..]);
        assert_eq!(back_sig, sig);
    }

    #[test]
    fn apply_signed_admits_genuine_and_blocks_forged() {
        use crate::committee::CommitteeView;
        use crate::session::{Session, Stage};

        let committee = CommitteeView {
            epoch: 2,
            height: 240,
            members: (0..3).map(|i| [i as u8; 32]).collect(),
            signer_keys: Vec::new(),
            member_ips: Vec::new(),
            member_x25519: Vec::new(),
            daemon_self_index: None,
            threshold: 2,
            round_height: 0,
        };
        let mut session =
            Session::start(&committee, Leg::Pgw, b"release".to_vec(), [7u8; 32], 0).unwrap();
        let b = book();

        // A forged ACK "from member 1" actually signed by member 2's key is
        // rejected and never reaches the engine — ack_count stays 0.
        let forger = MockSigner { key: key(0x12) }; // member 2's key
        let mut spoof = wire(1, SessionMsg::Ack); // but claims from=1
        spoof.payload_hash = [7u8; 32];
        let bad_frame = sign_wire(&forger, &spoof).unwrap();
        assert_eq!(
            apply_signed(&mut session, &b, &bad_frame),
            Err(AuthDispatchError::Auth(AuthVerifyError::Auth(AuthError::BadSignature(1))))
        );
        assert_eq!(session.ack_count(), 0, "a forged ACK must not enter the transcript");

        // Genuine ACKs from members 0 and 1 (each signed by its own key) advance
        // the session to Sign (t+1 = 2).
        for m in 0u16..2 {
            let signer = MockSigner { key: key(0x10 + m as u8) };
            let mut msg = wire(m, SessionMsg::Ack);
            msg.payload_hash = [7u8; 32];
            let frame = sign_wire(&signer, &msg).unwrap();
            apply_signed(&mut session, &b, &frame).expect("genuine ack applies");
        }
        assert_eq!(session.stage(), Stage::Sign);
        assert_eq!(session.ack_count(), 2);
    }

    #[test]
    fn every_body_type_authenticates() {
        let signer = MockSigner { key: key(0x12) }; // member 2
        for body in [
            SessionMsg::Propose(b"tx".to_vec()),
            SessionMsg::Ack,
            SessionMsg::Nack(NackReason::WrongEpoch),
            SessionMsg::Round(vec![9, 9, 9]),
            SessionMsg::Signature(vec![0xcd; 64]),
            SessionMsg::DistributeAck,
            SessionMsg::Ready,
        ] {
            let msg = wire(2, body);
            let frame = sign_wire(&signer, &msg).unwrap();
            assert_eq!(book().authenticate(&frame).unwrap(), msg);
        }
    }

    // ---- wire v2 ----------------------------------------------------------------

    const GENESIS: [u8; 32] = [0x11; 32];

    fn v2_book(mode: WireMode) -> AuthKeyBook<MockEd> {
        book().with_wire(WireCtx::new(mode, Some(GENESIS), [0xe1; 8], [0xe2; 8]).unwrap())
    }

    fn v2_ctx() -> WireCtx {
        WireCtx::new(WireMode::SendV2, Some(GENESIS), [0xe1; 8], [0xe2; 8]).unwrap()
    }

    #[test]
    fn a_v2_message_comes_back_with_its_proof() {
        let signer = MockSigner { key: key(0x11) };
        let msg = wire(1, SessionMsg::AckFor([5; 32]));
        let frame = sign_wire_ctx(&signer, &v2_ctx(), &msg).unwrap();
        let (got, proof) = v2_book(WireMode::SendV2).authenticate_with_proof(&frame).unwrap();
        assert_eq!(got, msg);
        let proof = proof.expect("a v2 message is evidence");
        assert_eq!(proof.key_id, [0xe2; 8], "Pgw leg: the Pgw key id");
        assert_eq!(proof.canonical, msg.encode());
        assert_eq!(proof.wire_bytes(), frame);
    }

    #[test]
    fn v2_binds_network_and_key() {
        let signer = MockSigner { key: key(0x11) };
        let msg = wire(1, SessionMsg::Ack);
        let frame = sign_wire_ctx(&signer, &v2_ctx(), &msg).unwrap();
        // Another network.
        let other_net = book().with_wire(WireCtx::new(WireMode::V2Only, Some([0x12; 32]), [0xe1; 8], [0xe2; 8]).unwrap());
        assert!(other_net.authenticate(&frame).is_err());
        // Another key for the leg (a member still on retired shares).
        let other_key = book().with_wire(WireCtx::new(WireMode::V2Only, Some(GENESIS), [0xe1; 8], [0xe3; 8]).unwrap());
        assert!(other_key.authenticate(&frame).is_err());
        // The key id of the message's own leg is the one used.
        let mut pevm = msg.clone();
        pevm.leg = Leg::Pevm;
        let f2 = sign_wire_ctx(&signer, &v2_ctx(), &pevm).unwrap();
        assert_eq!(v2_book(WireMode::V2Only).authenticate_with_proof(&f2).unwrap().1.unwrap().key_id, [0xe1; 8]);
    }

    #[test]
    fn v1_messages_are_never_evidence_and_end_with_strict_mode() {
        let signer = MockSigner { key: key(0x11) };
        let msg = wire(1, SessionMsg::Ack);
        let v1 = sign_wire(&signer, &msg).unwrap();
        for mode in [WireMode::AcceptV2, WireMode::SendV2] {
            let (got, proof) = v2_book(mode).authenticate_with_proof(&v1).unwrap();
            assert_eq!(got, msg);
            assert!(proof.is_none(), "{mode:?}: a v1 message is never evidence");
        }
        assert!(v2_book(WireMode::V2Only).authenticate(&v1).is_err(), "strict refuses v1");
        // And a mode that only accepts v1 refuses v2.
        let v2 = sign_wire_ctx(&signer, &v2_ctx(), &msg).unwrap();
        assert!(book().authenticate(&v2).is_err());
        // A forwarded frame is checked in strict terms whatever the book's mode.
        assert!(v2_book(WireMode::AcceptV2).verify_forwarded(&v1).is_err());
        assert!(v2_book(WireMode::AcceptV2).verify_forwarded(&v2).is_ok());
    }

    #[test]
    fn sending_v2_needs_a_binding() {
        assert!(WireCtx::new(WireMode::SendV2, None, NO_KEY_ID, NO_KEY_ID).is_err());
        assert!(WireCtx::new(WireMode::AcceptV2, None, NO_KEY_ID, NO_KEY_ID).is_err());
        assert_eq!(WireCtx::new(WireMode::V1Only, None, NO_KEY_ID, NO_KEY_ID).unwrap(), WireCtx::v1());
        // A v2-only type is never sent as v1.
        let signer = MockSigner { key: key(0x11) };
        assert!(sign_wire_ctx(&signer, &WireCtx::v1(), &wire(1, SessionMsg::AckFor([1; 32]))).is_err());
        assert!(sign_wire_ctx(&signer, &WireCtx::v1(), &wire(1, SessionMsg::Ack)).is_ok());
        for (s, m) in [("", WireMode::V1Only), ("off", WireMode::V1Only), ("accept", WireMode::AcceptV2), ("on", WireMode::SendV2), ("strict", WireMode::V2Only)] {
            assert_eq!(WireMode::parse(s).unwrap(), m);
        }
        assert!(WireMode::parse("yes").is_err());
    }

    #[test]
    fn a_forged_or_unknown_forward_is_refused() {
        let signer = MockSigner { key: key(0x12) }; // member 2's key
        let mut msg = wire(2, SessionMsg::Ack);
        let good = sign_wire_ctx(&signer, &v2_ctx(), &msg).unwrap();
        assert!(v2_book(WireMode::SendV2).verify_forwarded(&good).is_ok());
        msg.from = 1; // claims member 1
        let forged = sign_wire_ctx(&signer, &v2_ctx(), &msg).unwrap();
        assert!(v2_book(WireMode::SendV2).verify_forwarded(&forged).is_err());
        msg.from = 9;
        let unknown = sign_wire_ctx(&signer, &v2_ctx(), &msg).unwrap();
        assert!(v2_book(WireMode::SendV2).verify_forwarded(&unknown).is_err());
        assert!(v2_book(WireMode::SendV2).verify_forwarded(&good[..good.len() - 1]).is_err());
    }
}

/// The wire v2 vectors shared with the C++ suite (`GatewayBridgeWireV2.*` in
/// `tests/unit_tests/gateway_bridge.cpp`), signed with real libsodium.
#[cfg(all(test, feature = "tss-integration"))]
pub(crate) mod v2_vectors {
    use super::*;
    use crate::wire::SessionMsg;

    pub(crate) struct Vector {
        pub leg: Leg,
        pub epoch: u64,
        pub payload_hash: [u8; 32],
        pub attempt: u32,
        pub from: u16,
        pub body: SessionMsg,
        pub key: &'static [u8],
        pub key_id: &'static str,
        pub canonical: &'static str,
        pub sig: &'static str,
    }

    pub(crate) const GENESIS: [u8; 32] = [0x11; 32];
    /// `crypto_sign_seed_keypair(01 × 32)`.
    pub(crate) const SIGNER_PUBKEY: &str = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";

    pub(crate) fn pinned() -> [Vector; 2] {
        [
            // Pgw, AckFor (type 8 in this tree: type 7 is Ready).
            Vector {
                leg: Leg::Pgw,
                epoch: 7,
                payload_hash: [0x5a; 32],
                attempt: 2,
                from: 3,
                body: SessionMsg::AckFor([0x5c; 32]),
                key: &[0xa0; 32],
                key_id: "a44f06458dd3b188",
                canonical: "0107000000000000005a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a020000000300085c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c",
                sig: "434c05241f3494a54cd94e227f7f1b322b4fd9a629fbf8ec0b1c2a4efd91a53991e6e4c2dd6603f59262823f0e1abcef777ab87f70004fec551f09995786b407",
            },
            // Pevm, a signing HELLO round (identical to the guide's vector 2).
            Vector {
                leg: Leg::Pevm,
                epoch: 9,
                payload_hash: [0x33; 32],
                attempt: 0,
                from: 1,
                body: SessionMsg::Round(vec![9, 1, 2, 3, 4]),
                key: &[0xb0; 20],
                key_id: "74b62607a67df548",
                canonical: "000900000000000000333333333333333333333333333333333333333333333333333333333333333300000000010003050000000901020304",
                sig: "0742bde48f6a4d0bd54350ed07ef99600d3dfa63f9c6d0f97a72e0ff7e51abcee5cb47774958b2992f459a8e07692e0dd0966c93a48c89d24ff3b6ad15c1980b",
            },
        ]
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn vectors_are_pinned() {
        let (pk, sk) = crate::ffi::ed25519_seed_keypair(&[1u8; 32]).unwrap();
        assert_eq!(hex(&pk), SIGNER_PUBKEY);
        let signer = LibsodiumSigner { sk64: sk };
        for v in pinned() {
            let msg = WireMsg { leg: v.leg, epoch: v.epoch, payload_hash: v.payload_hash, attempt: v.attempt, from: v.from, body: v.body.clone() };
            let kid = key_id(v.leg, v.key);
            assert_eq!(hex(&kid), v.key_id);
            assert_eq!(hex(&msg.encode()), v.canonical);
            let (pevm, pgw) = match v.leg {
                Leg::Pevm => (kid, NO_KEY_ID),
                Leg::Pgw => (NO_KEY_ID, kid),
            };
            let ctx = WireCtx::new(WireMode::V2Only, Some(GENESIS), pevm, pgw).unwrap();
            let frame = sign_wire_ctx(&signer, &ctx, &msg).unwrap();
            assert_eq!(hex(&frame[frame.len() - 64..]), v.sig, "signature of {:?}", v.body);
            let book = AuthKeyBook::from_members(LibsodiumEd25519, [(v.from, pk)]).with_wire(ctx);
            let (_, proof) = book.authenticate_with_proof(&frame).unwrap();
            assert_eq!(proof.unwrap().key_id, kid);
        }
    }
}
