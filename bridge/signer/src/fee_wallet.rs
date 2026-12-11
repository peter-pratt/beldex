//! G2-5: keep the seat's fee wallet able to pay several transactions in a row.
//!
//! One wallet pays every transaction a seat sends: rotation acks, key attestations, standby
//! check-ins and absence reports (`BRIDGE_SIGNER_ACK_WALLET_RPC`, shared by `serve`, `dkg-auto`
//! and the standby service). A wallet funded with one transfer holds one output. Paying a
//! transaction spends it, and its change is locked until it is a few blocks deep
//! (`DEFAULT_TX_SPENDABLE_AGE_V17`), so the wallet cannot pay the next transaction until then,
//! although its balance is fine. A standby check-in has only a few blocks to land, so a seat
//! that paid anything just before its round misses the check-in.
//!
//! The fix is to hold several outputs. When the wallet holds fewer than `want` outputs that are
//! spendable now or soon (locked change), it pays itself `want - have` outputs of `piece` atomic
//! units each, in one transaction. A problem is reported while the wallet cannot be kept split
//! (its unlocked funds do not cover the split).

use crate::evm_watcher::JsonRpcClient;
use serde_json::{json, Value};

/// Most destinations one split transaction carries (the wallet caps a transaction's outputs).
pub const MAX_SPLIT_DESTINATIONS: usize = 15;
/// Default number of outputs to keep: enough to pay an ack, an attestation, a check-in and an
/// absence report within one lock period, with room to spare.
pub const DEFAULT_WANT: usize = 8;
/// Default size of each output: 1 BDX, many times a bridge transaction's fee.
pub const DEFAULT_PIECE: u64 = 1_000_000_000;

/// The fee wallet's unspent, unfrozen outputs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Outputs {
    /// Spendable now.
    pub unlocked: usize,
    /// Change and new outputs still waiting for their blocks.
    pub locked: usize,
    /// The atomic units in the unlocked ones.
    pub unlocked_amount: u64,
}

impl Outputs {
    pub fn total(&self) -> usize {
        self.unlocked + self.locked
    }
}

/// Reads the wallet's outputs from `incoming_transfers` ("available": unspent).
pub fn read_outputs(wallet: &dyn JsonRpcClient) -> Result<Outputs, String> {
    let r = wallet
        .call("incoming_transfers", json!({ "transfer_type": "available", "account_index": 0 }))
        .map_err(|e| format!("incoming_transfers: {e:?}"))?;
    Ok(outputs_from_reply(&r))
}

/// Parses an `incoming_transfers` reply. A wallet with no outputs answers without `transfers`.
pub fn outputs_from_reply(reply: &Value) -> Outputs {
    let mut o = Outputs::default();
    for t in reply.get("transfers").and_then(Value::as_array).into_iter().flatten() {
        let flag = |k: &str| t.get(k).and_then(Value::as_bool).unwrap_or(false);
        if flag("spent") || flag("frozen") {
            continue;
        }
        if flag("unlocked") {
            o.unlocked += 1;
            o.unlocked_amount = o.unlocked_amount.saturating_add(t.get("amount").and_then(Value::as_u64).unwrap_or(0));
        } else {
            o.locked += 1;
        }
    }
    o
}

/// What to do about the wallet's outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    /// It holds enough.
    Enough,
    /// Pay itself this many outputs of `piece` each.
    Split(usize),
    /// Too few outputs, and its unlocked funds cannot make more now. The reason says why.
    Short(String),
    /// Too few outputs, but more are on the way (locked): wait for them.
    Wait,
}

/// Decides whether to split. Pure, so the policy is tested on its own.
///
/// A split spends one unlocked output (its inputs) and returns its change locked, so it needs
/// one unlocked output and enough unlocked funds for the pieces plus a fee (one piece is kept
/// back for it). While nothing is unlocked but outputs are locked, the next ones are coming:
/// wait rather than report.
pub fn plan(o: &Outputs, want: usize, piece: u64) -> Plan {
    let want = want.max(1);
    if o.total() >= want {
        return Plan::Enough;
    }
    if o.unlocked == 0 {
        return if o.locked > 0 {
            Plan::Wait
        } else {
            Plan::Short("the fee wallet holds no outputs: fund it".into())
        };
    }
    let missing = (want - o.total()).min(MAX_SPLIT_DESTINATIONS);
    // The pieces we can afford, keeping one piece back for the fee and the change.
    let affordable = (o.unlocked_amount / piece.max(1)).saturating_sub(1) as usize;
    let n = missing.min(affordable);
    if n == 0 {
        return Plan::Short(format!(
            "the fee wallet holds {} output(s) and {} unlocked atomic units, too little to split into pieces of {piece}: top it up",
            o.total(),
            o.unlocked_amount
        ));
    }
    Plan::Split(n)
}

/// The `transfer` parameters for a split of `n` pieces to `address` (the wallet's own).
pub fn split_params(address: &str, n: usize, piece: u64) -> Value {
    let destinations: Vec<Value> = (0..n).map(|_| json!({ "address": address, "amount": piece })).collect();
    json!({ "destinations": destinations, "account_index": 0, "priority": 1 })
}

/// Whether the wallet's balance (which counts change still in the mempool) is above zero.
fn pending_balance(wallet: &dyn JsonRpcClient) -> bool {
    wallet
        .call("get_balance", json!({ "account_index": 0 }))
        .ok()
        .and_then(|b| b.get("balance").and_then(Value::as_u64))
        .is_some_and(|b| b > 0)
}

/// What one check did, for the caller's status and log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    pub outputs: Outputs,
    /// The split transaction, if one was sent.
    pub split_tx: Option<String>,
    /// A problem to report while it lasts (None clears it).
    pub problem: Option<String>,
}

/// Reads the wallet, splits it if it holds too few outputs, and says what to report.
pub fn check_and_split(wallet: &dyn JsonRpcClient, address: &str, want: usize, piece: u64) -> Checked {
    let outputs = match read_outputs(wallet) {
        Ok(o) => o,
        Err(e) => return Checked { outputs: Outputs::default(), split_tx: None, problem: Some(format!("fee wallet outputs unreadable: {e}")) },
    };
    match plan(&outputs, want, piece) {
        Plan::Enough | Plan::Wait => Checked { outputs, split_tx: None, problem: None },
        // No output listed, but a balance: the wallet just paid with its only output and the
        // change is in a transaction not mined yet (outputs are listed once mined). It is coming.
        Plan::Short(_) if outputs.total() == 0 && pending_balance(wallet) => Checked { outputs, split_tx: None, problem: None },
        Plan::Short(why) => Checked { outputs, split_tx: None, problem: Some(why) },
        Plan::Split(n) => match wallet.call("transfer", split_params(address, n, piece)) {
            Ok(r) => Checked {
                outputs,
                split_tx: Some(r.get("tx_hash").and_then(Value::as_str).unwrap_or("?").to_string()),
                problem: None,
            },
            Err(e) => Checked {
                outputs,
                split_tx: None,
                problem: Some(format!("the fee wallet holds {} output(s) and could not split: {e:?}", outputs.total())),
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evm_watcher::RpcError;
    use std::cell::RefCell;

    fn out(unlocked: bool, amount: u64) -> Value {
        json!({ "amount": amount, "spent": false, "frozen": false, "unlocked": unlocked })
    }

    #[test]
    fn reply_counts_only_unspent_unfrozen_outputs() {
        let r = json!({ "transfers": [
            out(true, 3), out(true, 4), out(false, 100),
            { "amount": 7, "spent": true, "frozen": false, "unlocked": true },
            { "amount": 9, "spent": false, "frozen": true, "unlocked": true },
        ]});
        assert_eq!(outputs_from_reply(&r), Outputs { unlocked: 2, locked: 1, unlocked_amount: 7 });
        assert_eq!(outputs_from_reply(&json!({})), Outputs::default(), "an empty wallet answers without transfers");
    }

    #[test]
    fn the_single_output_wallet_is_split() {
        // The G2-5 case: funded once with 10 BDX, one output.
        let o = Outputs { unlocked: 1, locked: 0, unlocked_amount: 10 * DEFAULT_PIECE };
        assert_eq!(plan(&o, DEFAULT_WANT, DEFAULT_PIECE), Plan::Split(7));
    }

    #[test]
    fn enough_outputs_or_some_on_the_way() {
        let piece = DEFAULT_PIECE;
        assert_eq!(plan(&Outputs { unlocked: 8, locked: 0, unlocked_amount: 8 * piece }, 8, piece), Plan::Enough);
        // Right after paying: change locked, the rest unlocked, counted together.
        assert_eq!(plan(&Outputs { unlocked: 5, locked: 3, unlocked_amount: 5 * piece }, 8, piece), Plan::Enough);
        // Everything just paid or just split: nothing unlocked yet, but outputs are coming.
        assert_eq!(plan(&Outputs { unlocked: 0, locked: 2, unlocked_amount: 0 }, 8, piece), Plan::Wait);
    }

    #[test]
    fn a_short_wallet_is_reported_not_split() {
        let piece = DEFAULT_PIECE;
        assert!(matches!(plan(&Outputs::default(), 8, piece), Plan::Short(w) if w.contains("fund it")));
        // 1.5 BDX in one output: one piece would leave nothing for the fee.
        assert!(matches!(
            plan(&Outputs { unlocked: 1, locked: 0, unlocked_amount: piece + piece / 2 }, 8, piece),
            Plan::Short(w) if w.contains("top it up")
        ));
        // 3 BDX: two pieces, one kept back.
        assert_eq!(plan(&Outputs { unlocked: 1, locked: 0, unlocked_amount: 3 * piece }, 8, piece), Plan::Split(2));
    }

    #[test]
    fn a_split_never_exceeds_one_transaction() {
        let o = Outputs { unlocked: 1, locked: 0, unlocked_amount: 1000 * DEFAULT_PIECE };
        assert_eq!(plan(&o, 100, DEFAULT_PIECE), Plan::Split(MAX_SPLIT_DESTINATIONS));
    }

    #[test]
    fn split_pays_the_wallet_itself() {
        let p = split_params("bxADDR", 3, 5);
        let d = p["destinations"].as_array().unwrap();
        assert_eq!(d.len(), 3);
        assert!(d.iter().all(|x| x["address"] == "bxADDR" && x["amount"] == 5));
    }

    struct FakeWallet {
        transfers: Value,
        sent: RefCell<Vec<Value>>,
    }
    impl JsonRpcClient for FakeWallet {
        fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
            match method {
                "incoming_transfers" => Ok(self.transfers.clone()),
                "get_balance" => Ok(json!({ "balance": 0 })),
                "transfer" => {
                    self.sent.borrow_mut().push(params);
                    Ok(json!({ "tx_hash": "ab12" }))
                }
                m => panic!("unexpected call {m}"),
            }
        }
    }

    /// Against a real wallet RPC (devnet), with the evm-watcher-http transport:
    ///   BRIDGE_TEST_WALLET_RPC=http://127.0.0.1:PORT/json_rpc cargo test --features serve-live \
    ///     -- --ignored fee_wallet_live_split --nocapture
    #[cfg(feature = "evm-watcher-http")]
    #[test]
    #[ignore]
    fn fee_wallet_live_split() {
        let url = std::env::var("BRIDGE_TEST_WALLET_RPC").expect("set BRIDGE_TEST_WALLET_RPC");
        let w = crate::evm_watcher::HttpJsonRpc::new(url);
        let address = w.call("get_address", json!({ "account_index": 0 })).unwrap()["address"].as_str().unwrap().to_string();
        let c = check_and_split(&w, &address, DEFAULT_WANT, DEFAULT_PIECE);
        println!("{c:?}");
        assert_eq!(c.problem, None);
    }

    #[test]
    fn check_and_split_sends_one_split_and_clears_the_problem() {
        let w = FakeWallet { transfers: json!({ "transfers": [out(true, 10 * DEFAULT_PIECE)] }), sent: RefCell::new(vec![]) };
        let c = check_and_split(&w, "bxSELF", DEFAULT_WANT, DEFAULT_PIECE);
        assert_eq!(c.split_tx.as_deref(), Some("ab12"));
        assert_eq!(c.problem, None);
        let sent = w.sent.borrow();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0]["destinations"].as_array().unwrap().len(), 7);

        let full = FakeWallet {
            transfers: json!({ "transfers": (0..8).map(|_| out(true, DEFAULT_PIECE)).collect::<Vec<_>>() }),
            sent: RefCell::new(vec![]),
        };
        let c = check_and_split(&full, "bxSELF", DEFAULT_WANT, DEFAULT_PIECE);
        assert_eq!((c.split_tx, c.problem), (None, None));
        assert!(full.sent.borrow().is_empty(), "a wallet with enough outputs is left alone");
    }

    struct JustPaid {
        balance: u64,
    }
    impl JsonRpcClient for JustPaid {
        fn call(&self, method: &str, _: Value) -> Result<Value, RpcError> {
            match method {
                "incoming_transfers" => Ok(json!({})),
                "get_balance" => Ok(json!({ "balance": self.balance })),
                m => panic!("unexpected call {m}"),
            }
        }
    }

    #[test]
    fn change_in_the_mempool_is_not_an_empty_wallet() {
        // Its only output just paid a fee: no output listed until the change is mined, but the
        // balance shows it. Not a "fund it" problem.
        let c = check_and_split(&JustPaid { balance: 9 * DEFAULT_PIECE }, "bxSELF", DEFAULT_WANT, DEFAULT_PIECE);
        assert_eq!((c.split_tx, c.problem), (None, None));
        // Truly empty: reported.
        let c = check_and_split(&JustPaid { balance: 0 }, "bxSELF", DEFAULT_WANT, DEFAULT_PIECE);
        assert!(c.problem.is_some_and(|p| p.contains("fund it")));
    }
}
