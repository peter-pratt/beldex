//! Standby takeover steps as committee duties.
//!
//! A standby key, named by the live key, may take the bridge over after a delay: that is for
//! a live key that has gone silent. Both committees act through their signers, never a
//! script or a person:
//!  - the live committee cancels any takeover begun against its key while it can sign (on
//!    each wBDX chain `cancelStandbyTakeover(sig)`, on the gateway a standalone cancel over
//!    the daemon's `takeover_cancel_message`). That is the defence against a standby that is
//!    compromised or mistaken.
//!  - the standby committee begins a takeover on every chain once its members each see the
//!    live key failing (a deposit final for the outage window and still unminted), and once
//!    every half is ready completes it on every chain, never one alone.
//!
//! What is signed is fixed by the chain: the contract's preimages on an EVM chain, the
//! daemon's messages on the gateway. So each member rebuilds it from its own view and
//! accepts only an identical proposal (C.5), as for mints. A member whose view does not show
//! that step as due does not sign it.

use crate::coordinator::{BuildError, ProposalPolicy, ProposalVerdict};
use crate::orchestrator::Duty;
use crate::reconcile::DutyReconciler;
use crate::session::NackReason;
use crate::watch::TakeoverStep;

/// What this node reads from its own chain view for a cancel duty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TakeoverView {
    /// The takeover is running against this committee's live key: the exact bytes to sign.
    Running(Vec<u8>),
    /// That takeover is not running any more (cancelled, completed, or never seen here),
    /// or this committee's key is no longer the live one.
    Ended,
}

/// Signs cancels. `read` asks this node's own RPCs about one cancel duty; an `Err` is a
/// transport failure, which decides nothing.
pub struct TakeoverPolicy<R: FnMut(&TakeoverStep) -> Result<TakeoverView, String>> {
    pub read: R,
}

impl<R: FnMut(&TakeoverStep) -> Result<TakeoverView, String>> ProposalPolicy for TakeoverPolicy<R> {
    fn actionable(&self, duty: &Duty) -> Result<(), BuildError> {
        match duty {
            Duty::Takeover(_) => Ok(()),
            _ => Err(BuildError::Unactionable("not a takeover cancel".into())),
        }
    }

    fn build(&mut self, duty: &Duty) -> Result<Vec<u8>, BuildError> {
        let Duty::Takeover(c) = duty else {
            return Err(BuildError::Unactionable("not a takeover cancel".into()));
        };
        match (self.read)(c) {
            Ok(TakeoverView::Running(bytes)) => Ok(bytes),
            Ok(TakeoverView::Ended) => Err(BuildError::Unactionable("the takeover is no longer running".into())),
            Err(e) => Err(BuildError::Transient(e)),
        }
    }

    fn verify(&mut self, duty: &Duty, proposal: &[u8]) -> ProposalVerdict {
        let Duty::Takeover(c) = duty else {
            return ProposalVerdict::Reject(NackReason::PayloadMismatch);
        };
        match (self.read)(c) {
            Ok(TakeoverView::Running(bytes)) if bytes == proposal => ProposalVerdict::Accept,
            Ok(TakeoverView::Running(_)) => ProposalVerdict::Reject(NackReason::PayloadMismatch),
            Ok(TakeoverView::Ended) => ProposalVerdict::Reject(NackReason::EventNotObserved),
            // This node cannot tell right now: stay silent, the leader re-proposes.
            Err(_) => ProposalVerdict::Abstain,
        }
    }

    fn signing_message(&self, _duty: &Duty, proposal: &[u8]) -> Vec<u8> {
        // EVM: the preimage (the Pevm signer hashes it, as for a mint). Gateway: the
        // 32-byte message itself.
        proposal.to_vec()
    }
}

/// Settles a cancel duty against the chain: done once that takeover is no longer running.
pub struct TakeoverReconciler<R: FnMut(&TakeoverStep) -> Result<TakeoverView, String>> {
    pub read: R,
}

impl<R: FnMut(&TakeoverStep) -> Result<TakeoverView, String>> DutyReconciler for TakeoverReconciler<R> {
    fn is_settled(&mut self, duty: &Duty) -> Option<bool> {
        let Duty::Takeover(c) = duty else { return Some(false) };
        match (self.read)(c) {
            Ok(TakeoverView::Ended) => Some(true),
            Ok(TakeoverView::Running(_)) => Some(false),
            Err(_) => None,
        }
    }
}

/// The wBDX contract's cancel preimage: `abi.encode(TAKEOVER_CANCEL_TAG, block.chainid,
/// address(this), keyEpoch, takeoverNonce)`. The Pevm signer hashes it with keccak256, as
/// it does a mint preimage, and the contract recovers the live key from that digest.
pub fn evm_cancel_preimage(tag: [u8; 32], chain_id: u64, contract: [u8; 20], key_epoch: u64, nonce: u64) -> Vec<u8> {
    let word_u64 = |x: u64| {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&x.to_be_bytes());
        w
    };
    let mut out = Vec::with_capacity(160);
    out.extend_from_slice(&tag);
    out.extend_from_slice(&word_u64(chain_id));
    let mut addr = [0u8; 32];
    addr[12..].copy_from_slice(&contract);
    out.extend_from_slice(&addr);
    out.extend_from_slice(&word_u64(key_epoch));
    out.extend_from_slice(&word_u64(nonce));
    out
}

/// The contract's begin preimage: `abi.encode(TAKEOVER_BEGIN_TAG, block.chainid,
/// address(this), keyEpoch, standbySigner, takeoverNonce + 1)`. The standby key signs it.
pub fn evm_begin_preimage(tag: [u8; 32], chain_id: u64, contract: [u8; 20], key_epoch: u64, standby: [u8; 20], next_nonce: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(192);
    out.extend_from_slice(&tag);
    out.extend_from_slice(&word_u64(chain_id));
    out.extend_from_slice(&word_address(contract));
    out.extend_from_slice(&word_u64(key_epoch));
    out.extend_from_slice(&word_address(standby));
    out.extend_from_slice(&word_u64(next_nonce));
    out
}

/// The contract's complete preimage: `abi.encode(TAKEOVER_COMPLETE_TAG, block.chainid,
/// address(this), keyEpoch + 1, standbySigner)`. The standby key signs it.
pub fn evm_complete_preimage(tag: [u8; 32], chain_id: u64, contract: [u8; 20], next_key_epoch: u64, standby: [u8; 20]) -> Vec<u8> {
    let mut out = Vec::with_capacity(160);
    out.extend_from_slice(&tag);
    out.extend_from_slice(&word_u64(chain_id));
    out.extend_from_slice(&word_address(contract));
    out.extend_from_slice(&word_u64(next_key_epoch));
    out.extend_from_slice(&word_address(standby));
    out
}

/// The contract's standby-naming preimage: `abi.encode(STANDBY_TAG, block.chainid,
/// address(this), keyEpoch, newStandby, nonce, deadline)`, nonce `rotationNonce + 1`. The live
/// key signs it.
pub fn evm_set_standby_preimage(
    tag: [u8; 32],
    chain_id: u64,
    contract: [u8; 20],
    key_epoch: u64,
    standby: [u8; 20],
    nonce: u64,
    deadline: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(224);
    out.extend_from_slice(&tag);
    out.extend_from_slice(&word_u64(chain_id));
    out.extend_from_slice(&word_address(contract));
    out.extend_from_slice(&word_u64(key_epoch));
    out.extend_from_slice(&word_address(standby));
    out.extend_from_slice(&word_u64(nonce));
    out.extend_from_slice(&word_u64(deadline));
    out
}

/// The standby, nonce and deadline back from an [`evm_set_standby_preimage`]: what the relayer
/// needs beside the signature.
pub fn evm_set_standby_fields(preimage: &[u8]) -> Option<([u8; 20], u64, u64)> {
    if preimage.len() != 224 {
        return None;
    }
    let u64_at = |w: usize| u64::from_be_bytes(preimage[w * 32 + 24..w * 32 + 32].try_into().expect("8 bytes"));
    let standby: [u8; 20] = preimage[4 * 32 + 12..5 * 32].try_into().ok()?;
    Some((standby, u64_at(5), u64_at(6)))
}

/// The deadline every live member puts in a standby naming: the end of the next whole hour of
/// the chain's clock. Members reading a few seconds apart agree on it (except across an hour
/// boundary, where the next round agrees), and it leaves at least an hour to relay.
pub fn standby_deadline(chain_now: u64) -> u64 {
    (chain_now / 3600 + 2) * 3600
}

/// A final deposit the standby watches for the live key's mint, by (txid, output index).
pub type DepositKey = ([u8; 32], u32);

/// One deposit in the standby's outage evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchedDeposit {
    pub chain: u64,
    pub amount: u128,
    /// When this node first saw it final.
    pub seen: std::time::Instant,
    /// When its outage clock started: `seen`, or later if something that is not the live
    /// key's fault (a pause, a full mint window, a solvency hold) restarted it.
    pub clock: std::time::Instant,
    /// Already found unminted past the window with nothing else to blame.
    pub no_blocker: bool,
}

/// What one look at the outage evidence found.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct OutageLook {
    /// The oldest deposit unminted past the window with nothing but the live key to blame,
    /// with its chain and how long its clock has run.
    pub stuck: Option<(DepositKey, u64, std::time::Duration)>,
    /// What the look decided about other deposits, for the log.
    pub notes: Vec<String>,
    /// Deposits the live key signed whose mint has not landed: a delivery problem (the
    /// relayer's gas, fee cap or RPC), for a person to fix, not a takeover.
    pub alarms: Vec<String>,
}

/// The standby's evidence that the live key has stopped minting: final deposits it watches.
///
/// Nothing is decided before a deposit's clock has run the whole outage window, so the
/// chains are read only then, and at most once per [`OutageWatch::RECHECK`]: one read per
/// deposit in the normal case, not one per deposit per poll. A deposit unminted past the
/// window is the live key's failure only when:
///  - no deposit seen after it has been minted (one that was shows the key can still mint);
///  - the live key has not signed its mint. A mint it signed that does not land is stuck in
///    delivery (the relayer's gas, fee cap or RPC), which a takeover cannot fix: the new key's
///    mints go through the same relayer;
///  - nothing else stops its mint: the contract paused, a mint window too full for it, or a
///    solvency hold. Each of those, like a signed mint, restarts its clock instead.
#[derive(Debug, Default)]
pub struct OutageWatch {
    pub pending: std::collections::BTreeMap<DepositKey, WatchedDeposit>,
    /// The key that signed each watched deposit's mint, as seen on the mint bus.
    signed: std::collections::BTreeMap<DepositKey, [u8; 20]>,
    /// When the newest deposit this node found minted was first seen: the live key minted
    /// after that moment.
    newest_minted: Option<std::time::Instant>,
    last_read: Option<std::time::Instant>,
}

impl OutageWatch {
    /// The longest a look waits for the next read once a deposit is due.
    pub const RECHECK: std::time::Duration = std::time::Duration::from_secs(60);

    /// A deposit seen final. A deposit already watched keeps its clock.
    pub fn saw(&mut self, key: DepositKey, chain: u64, amount: u128, now: std::time::Instant) {
        self.pending
            .entry(key)
            .or_insert(WatchedDeposit { chain, amount, seen: now, clock: now, no_blocker: false });
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// A mint for `key` signed by `signer`, seen on the mint bus. Kept while the deposit is
    /// watched; one that arrives before its deposit is seen comes again with the live
    /// committee's next re-delivery.
    pub fn signed_by(&mut self, key: DepositKey, signer: [u8; 20]) {
        self.signed.insert(key, signer);
    }

    /// Look at the evidence. `None`: no read was due, so nothing changed since the last
    /// look. `minted` answers whether a deposit is minted (`None`: could not tell);
    /// `live_signer` is a chain's current mint key; `blocked` names what stops its mint
    /// other than the live key. `Err` from either: could not tell. A deposit that cannot be
    /// told about decides nothing.
    pub fn look(
        &mut self,
        now: std::time::Instant,
        window: std::time::Duration,
        mut minted: impl FnMut(&DepositKey, &WatchedDeposit) -> Option<bool>,
        mut live_signer: impl FnMut(u64) -> Result<[u8; 20], String>,
        mut blocked: impl FnMut(&WatchedDeposit) -> Result<Option<String>, String>,
    ) -> Option<OutageLook> {
        let due = |d: &WatchedDeposit| now.saturating_duration_since(d.clock) >= window;
        if !self.pending.values().any(due) {
            return Some(OutageLook::default());
        }
        if self.last_read.is_some_and(|t| now.saturating_duration_since(t) < Self::RECHECK) {
            return None;
        }
        self.last_read = Some(now);

        // Every watched deposit is read once: minted ones leave, and date the key's last mint.
        let mut unknown = std::collections::BTreeSet::new();
        let mut newest = self.newest_minted;
        self.pending.retain(|k, d| match minted(k, d) {
            Some(true) => {
                newest = newest.max(Some(d.seen));
                false
            }
            Some(false) => true,
            None => {
                unknown.insert(*k);
                true
            }
        });
        self.newest_minted = newest;
        let pending = &self.pending;
        self.signed.retain(|k, _| pending.contains_key(k));

        let mut out = OutageLook::default();
        let mut keys: Vec<DepositKey> =
            self.pending.iter().filter(|(k, d)| due(d) && !unknown.contains(*k)).map(|(k, _)| *k).collect();
        keys.sort_by_key(|k| self.pending[k].clock);
        for k in keys {
            let name = format!("deposit {}:{}", k.0.iter().map(|b| format!("{b:02x}")).collect::<String>(), k.1);
            let d = self.pending.get_mut(&k).expect("listed above");
            if self.newest_minted.is_some_and(|m| m >= d.seen) {
                out.notes.push(format!(
                    "{name} is still unminted, but a deposit seen after it was minted, so the live key \
                     works: not an outage. This deposit needs a look by hand"
                ));
                self.pending.remove(&k);
                continue;
            }
            if let Some(signer) = self.signed.get(&k) {
                match live_signer(d.chain) {
                    Ok(live) if live == *signer => {
                        out.alarms.push(format!(
                            "{name}: the live key signed this mint but it has not landed after {} min. Check \
                             the relayer's BNB, its fee cap and its RPC. Not a takeover; its outage clock restarts",
                            now.saturating_duration_since(d.clock).as_secs() / 60
                        ));
                        d.clock = now;
                        continue;
                    }
                    Ok(_) => {} // signed by a key that is no longer live: it can never mint
                    Err(e) => {
                        out.notes.push(format!("{name}: could not read the live mint key ({e}); deciding nothing"));
                        continue;
                    }
                }
            }
            if !d.no_blocker {
                match blocked(d) {
                    Ok(Some(why)) => {
                        out.notes.push(format!("{name} is unminted because {why}; its outage clock restarts"));
                        d.clock = now;
                        continue;
                    }
                    Ok(None) => d.no_blocker = true,
                    Err(e) => {
                        out.notes.push(format!("{name}: could not tell what stops its mint ({e}); deciding nothing"));
                        continue;
                    }
                }
            }
            out.stuck = Some((k, d.chain, now.saturating_duration_since(d.clock)));
            break;
        }
        Some(out)
    }
}

fn word_u64(x: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&x.to_be_bytes());
    w
}

fn word_address(a: [u8; 20]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(&a);
    w
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    fn evm() -> TakeoverStep {
        TakeoverStep { chain_id: 31337, takeover_id: 3, key_epoch: 2, step: crate::watch::TakeoverStepKind::Cancel }
    }

    #[test]
    fn a_member_signs_only_what_its_own_chain_view_shows() {
        let view = Rc::new(RefCell::new(Ok(TakeoverView::Running(vec![1, 2, 3]))));
        let v = view.clone();
        let mut p = TakeoverPolicy { read: move |_: &TakeoverStep| v.borrow().clone() };
        let d = Duty::Takeover(evm());

        assert!(p.actionable(&d).is_ok());
        assert_eq!(p.build(&d).unwrap(), vec![1, 2, 3]);
        assert_eq!(p.verify(&d, &[1, 2, 3]), ProposalVerdict::Accept);
        assert_eq!(p.verify(&d, &[9]), ProposalVerdict::Reject(NackReason::PayloadMismatch));
        assert_eq!(p.signing_message(&d, &[1, 2, 3]), vec![1, 2, 3]);

        // The takeover ended (or this node never saw it): not signed, not built.
        *view.borrow_mut() = Ok(TakeoverView::Ended);
        assert_eq!(p.verify(&d, &[1, 2, 3]), ProposalVerdict::Reject(NackReason::EventNotObserved));
        assert!(matches!(p.build(&d), Err(BuildError::Unactionable(_))));

        // Its RPC is down: it stays silent rather than guess.
        *view.borrow_mut() = Err("rpc down".into());
        assert_eq!(p.verify(&d, &[1, 2, 3]), ProposalVerdict::Abstain);
        assert!(matches!(p.build(&d), Err(BuildError::Transient(_))));
    }

    #[test]
    fn a_cancel_is_settled_once_its_takeover_is_not_running() {
        let state = Rc::new(RefCell::new(Ok(TakeoverView::Running(vec![7]))));
        let s = state.clone();
        let mut r = TakeoverReconciler { read: move |_: &TakeoverStep| s.borrow().clone() };
        let d = Duty::Takeover(evm());
        assert_eq!(r.is_settled(&d), Some(false));
        *state.borrow_mut() = Ok(TakeoverView::Ended);
        assert_eq!(r.is_settled(&d), Some(true));
        *state.borrow_mut() = Err("rpc down".into());
        assert_eq!(r.is_settled(&d), None, "an unreadable chain decides nothing");
    }

    /// Byte for byte what the contract hashes: abi.encode of the five words (checked against
    /// `cast abi-encode 'f(bytes32,uint256,address,uint64,uint64)' …`).
    #[test]
    fn the_evm_preimage_is_the_contracts_abi_encoding() {
        let pre = evm_cancel_preimage([0x11; 32], 31337, [0x22; 20], 2, 3);
        assert_eq!(pre.len(), 160);
        let hex: String = pre.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            concat!(
                "1111111111111111111111111111111111111111111111111111111111111111",
                "0000000000000000000000000000000000000000000000000000000000007a69",
                "0000000000000000000000002222222222222222222222222222222222222222",
                "0000000000000000000000000000000000000000000000000000000000000002",
                "0000000000000000000000000000000000000000000000000000000000000003",
            )
        );
    }

    /// A solvency hold keeps mints and releases waiting. A cancel moves no value and must not
    /// wait: the hold is no time to let a takeover through.
    #[test]
    fn a_cancel_is_signed_while_a_hold_keeps_a_mint_waiting() {
        use crate::chain_registry::ChainId;
        use crate::coordinator::test_support::{committee, mock_sign, mock_verify, Bus};
        use crate::coordinator::{Coordinator, MintPolicy};
        use crate::orchestrator::{DutyKey, ExecOutcome, Orchestrator};
        use crate::release_policy::DualPolicy;
        use crate::transport::Leg;
        use crate::watch::MintEvent;
        use std::collections::BTreeMap;

        let (n, t) = (6, 4);
        let bus = Bus::new(n);
        let cancel = TakeoverStep { chain_id: TakeoverStep::GATEWAY, takeover_id: 5, key_epoch: 0, step: crate::watch::TakeoverStepKind::Cancel };
        let mint = MintEvent { beldex_txid: [7; 32], output_index: 0, dst_chain: ChainId(1), to: [3; 20], amount: 10 };
        let mut nodes = Vec::new();
        for i in 0..n {
            let done: Rc<RefCell<Vec<DutyKey>>> = Rc::new(RefCell::new(Vec::new()));
            let log = done.clone();
            let policy = DualPolicy {
                mint: MintPolicy { contracts: BTreeMap::from([(1u64, [0x22u8; 20])]) },
                release: MintPolicy { contracts: BTreeMap::new() },
                cancel: TakeoverPolicy { read: |_: &TakeoverStep| Ok(TakeoverView::Running(vec![0x42; 32])) },
                rotate: MintPolicy { contracts: BTreeMap::new() },
                handover: MintPolicy { contracts: BTreeMap::new() },
            };
            let mut coord = Coordinator::new(
                committee(n, t),
                i as u16,
                policy,
                mock_verify,
                mock_sign as fn(Leg, &[u8], &[u16], u32) -> Result<Vec<u8>, String>,
                Box::new(move |d: &Duty, _p: &[u8], _s: &[u8]| {
                    log.borrow_mut().push(d.key());
                    ExecOutcome::Submitted
                }) as Box<dyn FnMut(&Duty, &[u8], &[u8]) -> ExecOutcome>,
            );
            coord.sign_settle_steps = 0;
            coord.hold = Some("wBDX total supply exceeds the gateway's balance".into());
            let mut orch = Orchestrator::new();
            orch.observe(Duty::Mint(mint.clone()));
            orch.observe(Duty::Takeover(cancel));
            nodes.push((coord, orch, bus.node(i), done));
        }
        for _ in 0..30 {
            for (coord, orch, net, _) in nodes.iter_mut() {
                coord.step(orch, net);
            }
        }
        for (_, orch, _, done) in &nodes {
            assert_eq!(*done.borrow(), vec![Duty::Takeover(cancel).key()], "the cancel completes, the mint does not");
            assert_eq!(orch.counts(), (1, 0, 1), "the mint still waits");
        }
    }

    /// Byte for byte cast abi-encode's 'f(bytes32,uint256,address,uint64,address,uint64)' and
    /// 'f(bytes32,uint256,address,uint64,address)' of the same values.
    #[test]
    fn the_begin_and_complete_preimages_are_the_contracts_abi_encoding() {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let begin = evm_begin_preimage([0x11; 32], 31337, [0x22; 20], 2, [0x33; 20], 4);
        assert_eq!(
            hex(&begin),
            concat!(
                "1111111111111111111111111111111111111111111111111111111111111111",
                "0000000000000000000000000000000000000000000000000000000000007a69",
                "0000000000000000000000002222222222222222222222222222222222222222",
                "0000000000000000000000000000000000000000000000000000000000000002",
                "0000000000000000000000003333333333333333333333333333333333333333",
                "0000000000000000000000000000000000000000000000000000000000000004",
            )
        );
        let complete = evm_complete_preimage([0x11; 32], 31337, [0x22; 20], 3, [0x33; 20]);
        assert_eq!(
            hex(&complete),
            concat!(
                "1111111111111111111111111111111111111111111111111111111111111111",
                "0000000000000000000000000000000000000000000000000000000000007a69",
                "0000000000000000000000002222222222222222222222222222222222222222",
                "0000000000000000000000000000000000000000000000000000000000000003",
                "0000000000000000000000003333333333333333333333333333333333333333",
            )
        );
    }

    #[test]
    fn each_takeover_and_key_epoch_is_its_own_duty() {
        let a = evm();
        let b = TakeoverStep { takeover_id: 4, ..a };
        let c = TakeoverStep { key_epoch: 3, ..a };
        let g = TakeoverStep { chain_id: TakeoverStep::GATEWAY, takeover_id: 3, key_epoch: 0, step: crate::watch::TakeoverStepKind::Cancel };
        let keys = [a, b, c, g].map(|x| Duty::Takeover(x).key());
        for i in 0..keys.len() {
            for j in i + 1..keys.len() {
                assert_ne!(keys[i], keys[j]);
            }
        }
        assert_eq!(Duty::Takeover(g).leg(), crate::transport::Leg::Pgw);

        // Begin, complete and cancel of one takeover are three duties, and each survives the
        // round trip through its duty id (how a Done duty is restored after a restart).
        use crate::watch::TakeoverStepKind::{Begin, Cancel, Complete, NameStandby, StandbyAlive};
        let steps = [Cancel, Begin, Complete, NameStandby, StandbyAlive].map(|step| TakeoverStep { step, ..a });
        for i in 0..steps.len() {
            for j in i + 1..steps.len() {
                assert_ne!(Duty::Takeover(steps[i]).key(), Duty::Takeover(steps[j]).key());
            }
        }
        for st in steps {
            assert_eq!(TakeoverStep::from_id(&st.id()), st);
        }
        assert_eq!(Duty::Takeover(a).leg(), crate::transport::Leg::Pevm);
    }

    #[test]
    fn a_standby_naming_preimage_is_the_contracts_encoding_and_gives_its_fields_back() {
        let p = evm_set_standby_preimage([0x11; 32], 31337, [0x22; 20], 3, [0x33; 20], 8, 7200);
        assert_eq!(p.len(), 7 * 32);
        assert_eq!(&p[..32], &[0x11; 32]);
        assert_eq!(&p[4 * 32..4 * 32 + 12], &[0u8; 12], "an address is left-padded");
        assert_eq!(evm_set_standby_fields(&p), Some(([0x33; 20], 8, 7200)));
        assert_eq!(evm_set_standby_fields(&p[..200]), None);
    }

    #[test]
    fn members_reading_within_the_hour_agree_on_the_deadline() {
        assert_eq!(standby_deadline(3600 * 10), 3600 * 12);
        assert_eq!(standby_deadline(3600 * 10 + 3599), 3600 * 12);
        assert_eq!(standby_deadline(3600 * 11), 3600 * 13);
        assert!(standby_deadline(3600 * 10 + 3599) - (3600 * 10 + 3599) > 3600);
    }

    const HOUR: std::time::Duration = std::time::Duration::from_secs(3600);
    const MIN: std::time::Duration = std::time::Duration::from_secs(60);

    fn key(n: u8) -> DepositKey {
        ([n; 32], 0)
    }

    const LIVE: [u8; 20] = [0xbb; 20];

    fn live(_chain: u64) -> Result<[u8; 20], String> {
        Ok(LIVE)
    }

    #[test]
    fn nothing_is_read_or_decided_before_a_deposit_has_waited_the_window() {
        let t0 = std::time::Instant::now();
        let mut w = OutageWatch::default();
        w.saw(key(1), 97, 5, t0);
        let mut reads = 0;
        let look = w.look(t0 + 59 * MIN, HOUR, |_, _| { reads += 1; Some(false) }, live, |_| Ok(None));
        assert_eq!(look, Some(OutageLook::default()));
        assert_eq!(reads, 0, "no chain read before the window");

        let look = w.look(t0 + HOUR, HOUR, |_, _| { reads += 1; Some(false) }, live, |_| Ok(None)).unwrap();
        assert_eq!(look.stuck.map(|s| s.0), Some(key(1)), "unminted for the window with nothing to blame");
        assert_eq!(reads, 1);
        // A deposit seen again keeps its clock.
        w.saw(key(1), 97, 5, t0 + HOUR);
        assert_eq!(w.pending[&key(1)].clock, t0);
    }

    #[test]
    fn a_minted_deposit_leaves_and_reads_wait_for_the_recheck() {
        let t0 = std::time::Instant::now();
        let mut w = OutageWatch::default();
        w.saw(key(1), 97, 5, t0);
        assert!(w.look(t0 + HOUR, HOUR, |_, _| Some(false), live, |_| Ok(None)).unwrap().stuck.is_some());
        // Within RECHECK nothing is read again and nothing changes.
        assert_eq!(w.look(t0 + HOUR + MIN / 2, HOUR, |_, _| panic!("read too soon"), live, |_| Ok(None)), None);
        // Minted now: it leaves, and there is no outage.
        let look = w.look(t0 + HOUR + MIN, HOUR, |_, _| Some(true), live, |_| Ok(None)).unwrap();
        assert_eq!(look.stuck, None);
        assert!(w.is_empty());
    }

    #[test]
    fn a_later_deposit_minted_shows_the_key_works() {
        let t0 = std::time::Instant::now();
        let mut w = OutageWatch::default();
        w.saw(key(1), 97, 5, t0); // never mints (a revert nobody listed)
        w.saw(key(2), 97, 5, t0 + MIN); // minted
        let look = w.look(t0 + HOUR, HOUR, |k, _| Some(*k == key(2)), live, |_| panic!("no blocker read needed")).unwrap();
        assert_eq!(look.stuck, None);
        assert_eq!(look.notes.len(), 1, "the stuck deposit is logged for a look by hand");
        assert!(w.is_empty());
    }

    #[test]
    fn an_earlier_deposit_minted_proves_nothing_about_a_later_one() {
        let t0 = std::time::Instant::now();
        let mut w = OutageWatch::default();
        w.saw(key(1), 97, 5, t0); // minted
        w.saw(key(2), 97, 5, t0 + MIN); // stuck
        let look = w.look(t0 + HOUR, HOUR, |k, _| Some(*k == key(1)), live, |_| Ok(None)).unwrap();
        assert_eq!(look.stuck, None, "key 2 is not due yet");
        let look = w.look(t0 + HOUR + MIN, HOUR, |_, _| Some(false), live, |_| Ok(None)).unwrap();
        assert_eq!(look.stuck.map(|s| s.0), Some(key(2)));
    }

    #[test]
    fn a_pause_or_full_window_restarts_the_clock_instead_of_an_outage() {
        let t0 = std::time::Instant::now();
        let mut w = OutageWatch::default();
        w.saw(key(1), 97, 5, t0);
        let look = w
            .look(t0 + HOUR, HOUR, |_, _| Some(false), live, |_| Ok(Some("the mint window is full".into())))
            .unwrap();
        assert_eq!(look.stuck, None);
        assert_eq!(w.pending[&key(1)].clock, t0 + HOUR);
        // Not due again until a whole window after the restart.
        assert_eq!(w.look(t0 + 2 * HOUR - MIN, HOUR, |_, _| panic!("not due"), live, |_| Ok(None)), Some(OutageLook::default()));
        // The window reset and the live key still does not mint it: now it counts.
        let look = w.look(t0 + 2 * HOUR, HOUR, |_, _| Some(false), live, |_| Ok(None)).unwrap();
        assert_eq!(look.stuck.map(|s| s.0), Some(key(1)));
    }

    #[test]
    fn a_deposit_that_cannot_be_read_decides_nothing() {
        let t0 = std::time::Instant::now();
        let mut w = OutageWatch::default();
        w.saw(key(1), 97, 5, t0);
        assert_eq!(w.look(t0 + HOUR, HOUR, |_, _| None, live, |_| Ok(None)).unwrap().stuck, None);
        let look = w.look(t0 + HOUR + MIN, HOUR, |_, _| Some(false), live, |_| Err("rpc down".into())).unwrap();
        assert_eq!(look.stuck, None);
        assert_eq!(w.pending[&key(1)].clock, t0, "an unknown blocker does not restart the clock");
    }

    #[test]
    fn a_mint_the_live_key_signed_that_does_not_land_is_a_delivery_problem() {
        let t0 = std::time::Instant::now();
        let mut w = OutageWatch::default();
        w.saw(key(1), 97, 5, t0);
        w.signed_by(key(1), LIVE); // the relayer has no BNB: signed, never sent
        let look = w.look(t0 + HOUR, HOUR, |_, _| Some(false), live, |_| panic!("no blocker read needed")).unwrap();
        assert_eq!(look.stuck, None, "not a takeover");
        assert_eq!(look.alarms.len(), 1, "a person is told to look at the relayer");
        assert_eq!(w.pending[&key(1)].clock, t0 + HOUR, "its clock restarts");
        // Still not landed an hour later: the alarm again, still no takeover.
        let look = w.look(t0 + 2 * HOUR, HOUR, |_, _| Some(false), live, |_| Ok(None)).unwrap();
        assert_eq!((look.stuck, look.alarms.len()), (None, 1));
        // The relayer is funded and it lands: gone, signature and all.
        let look = w.look(t0 + 3 * HOUR, HOUR, |_, _| Some(true), live, |_| Ok(None)).unwrap();
        assert_eq!(look, OutageLook::default());
        assert!(w.is_empty() && w.signed.is_empty());
    }

    #[test]
    fn a_mint_signed_by_a_key_no_longer_live_proves_nothing() {
        let t0 = std::time::Instant::now();
        let mut w = OutageWatch::default();
        w.saw(key(1), 97, 5, t0);
        w.signed_by(key(1), [0xaa; 20]); // the key before a rotation: it can never mint
        let look = w.look(t0 + HOUR, HOUR, |_, _| Some(false), live, |_| Ok(None)).unwrap();
        assert_eq!(look.stuck.map(|s| s.0), Some(key(1)));
        assert!(look.alarms.is_empty());
    }

    #[test]
    fn a_dead_key_signs_nothing_so_its_deposits_are_an_outage() {
        let t0 = std::time::Instant::now();
        let mut w = OutageWatch::default();
        w.saw(key(1), 97, 5, t0); // signed before the key died, not landed: delivery
        w.signed_by(key(1), LIVE);
        w.saw(key(2), 97, 5, t0 + MIN); // after: nothing signs it
        let look = w.look(t0 + HOUR + MIN, HOUR, |_, _| Some(false), live, |_| Ok(None)).unwrap();
        assert_eq!(look.alarms.len(), 1);
        assert_eq!(look.stuck.map(|s| s.0), Some(key(2)));
    }

    #[test]
    fn an_unreadable_live_key_decides_nothing() {
        let t0 = std::time::Instant::now();
        let mut w = OutageWatch::default();
        w.saw(key(1), 97, 5, t0);
        w.signed_by(key(1), LIVE);
        let look = w.look(t0 + HOUR, HOUR, |_, _| Some(false), |_| Err("rpc down".into()), |_| Ok(None)).unwrap();
        assert_eq!(look.stuck, None);
        assert_eq!(w.pending[&key(1)].clock, t0, "no restart on an unknown");
    }
}
