//! **Slashing policy** (guide 7.9): what this node does with proof of a fault.
//!
//! `BRIDGE_SIGNER_SLASH_MODE`:
//! - `off`: nothing is kept or reported (a proven cheater is still excluded: that protects
//!   the bridge and needs no policy);
//! - `detect` (default): log and keep the evidence;
//! - `shadow`: also build reports and co-sign accusations, never submit;
//! - `submit`: submit reports, for the allowed reasons only.
//!
//! `BRIDGE_SIGNER_SLASH_REASONS`: a comma list of reason names, `tier1` or `all`; empty by
//! default. `submit` with no reason is a startup error, and so is an unknown name: the policy is
//! parsed at startup, never at slash time.
//!
//! std-only.

use crate::detect::*;
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlashMode {
    Off,
    Detect,
    Shadow,
    Submit,
}

/// Reason names and their check codes. `mint-without-deposit` (10, R10b) is not built.
pub const REASONS: [(&str, u8); 9] = [
    ("invalid-share", CHECK_INVALID_SHARE),
    ("equivocated-commitment", CHECK_EQUIVOCATED_COMMITMENT),
    ("invalid-dkg-package", CHECK_INVALID_DKG_PACKAGE),
    ("conflicting-proposals", CHECK_CONFLICTING_PROPOSALS),
    ("conflicting-approvals", CHECK_CONFLICTING_APPROVALS),
    ("conflicting-contributions", CHECK_CONFLICTING_CONTRIBUTIONS),
    ("conflicting-echoes", CHECK_CONFLICTING_ECHOES),
    ("pevm-proof", CHECK_PEVM_PROOF),
    ("mint-mismatch", CHECK_MINT_MISMATCH),
];

/// The reasons a member's own two signed messages prove (kind 1).
pub const TIER1: [u8; 5] = [
    CHECK_EQUIVOCATED_COMMITMENT,
    CHECK_CONFLICTING_PROPOSALS,
    CHECK_CONFLICTING_APPROVALS,
    CHECK_CONFLICTING_CONTRIBUTIONS,
    CHECK_CONFLICTING_ECHOES,
];

pub fn reason_name(check: u8) -> Option<&'static str> {
    REASONS.iter().find(|(_, c)| *c == check).map(|(n, _)| *n)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlashPolicy {
    pub mode: SlashMode,
    pub reasons: BTreeSet<u8>,
}

impl Default for SlashPolicy {
    fn default() -> Self {
        SlashPolicy { mode: SlashMode::Detect, reasons: BTreeSet::new() }
    }
}

/// Parse a reason list: names, `tier1`, `all`, comma separated.
pub fn parse_reasons(list: &str) -> Result<BTreeSet<u8>, String> {
    let mut out = BTreeSet::new();
    for name in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        match name {
            "tier1" => out.extend(TIER1),
            "all" => out.extend(REASONS.iter().map(|(_, c)| *c)),
            "mint-without-deposit" => {
                return Err("slash reason mint-without-deposit (R10b) is not built".into());
            }
            _ => {
                let (_, c) = REASONS
                    .iter()
                    .find(|(n, _)| *n == name)
                    .ok_or_else(|| format!("unknown slash reason {name:?}"))?;
                out.insert(*c);
            }
        }
    }
    Ok(out)
}

impl SlashPolicy {
    pub fn parse(mode: Option<&str>, reasons: Option<&str>) -> Result<SlashPolicy, String> {
        let mode = match mode.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("detect") {
            "off" => SlashMode::Off,
            "detect" => SlashMode::Detect,
            "shadow" => SlashMode::Shadow,
            "submit" => SlashMode::Submit,
            other => return Err(format!("BRIDGE_SIGNER_SLASH_MODE: {other:?} is not off, detect, shadow or submit")),
        };
        let reasons = parse_reasons(reasons.unwrap_or("")).map_err(|e| format!("BRIDGE_SIGNER_SLASH_REASONS: {e}"))?;
        if mode == SlashMode::Submit && reasons.is_empty() {
            return Err("BRIDGE_SIGNER_SLASH_MODE=submit needs BRIDGE_SIGNER_SLASH_REASONS (names, tier1 or all)".into());
        }
        Ok(SlashPolicy { mode, reasons })
    }

    pub fn from_env() -> Result<SlashPolicy, String> {
        SlashPolicy::parse(
            std::env::var("BRIDGE_SIGNER_SLASH_MODE").ok().as_deref(),
            std::env::var("BRIDGE_SIGNER_SLASH_REASONS").ok().as_deref(),
        )
    }

    /// Evidence is kept (saved and logged).
    pub fn detects(&self) -> bool {
        self.mode != SlashMode::Off
    }

    /// Reports are built and accusations co-signed.
    pub fn builds_reports(&self) -> bool {
        matches!(self.mode, SlashMode::Shadow | SlashMode::Submit)
    }

    /// A report for `check` may be submitted.
    pub fn may_submit(&self, check: u8) -> bool {
        self.mode == SlashMode::Submit && self.reasons.contains(&check)
    }

    pub fn describe(&self) -> String {
        let names: Vec<&str> = self.reasons.iter().filter_map(|c| reason_name(*c)).collect();
        format!("{:?}, reasons [{}]", self.mode, names.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_only_detects() {
        let p = SlashPolicy::parse(None, None).unwrap();
        assert_eq!(p, SlashPolicy::default());
        assert!(p.detects());
        assert!(!p.builds_reports());
        assert!(REASONS.iter().all(|(_, c)| !p.may_submit(*c)));
    }

    #[test]
    fn off_does_nothing() {
        let p = SlashPolicy::parse(Some("off"), Some("all")).unwrap();
        assert!(!p.detects() && !p.builds_reports());
        assert!(REASONS.iter().all(|(_, c)| !p.may_submit(*c)));
    }

    #[test]
    fn shadow_builds_but_never_submits() {
        let p = SlashPolicy::parse(Some("shadow"), Some("all")).unwrap();
        assert!(p.detects() && p.builds_reports());
        assert!(REASONS.iter().all(|(_, c)| !p.may_submit(*c)));
    }

    #[test]
    fn submit_only_allowed_reasons() {
        let p = SlashPolicy::parse(Some("submit"), Some("tier1")).unwrap();
        for c in TIER1 {
            assert!(p.may_submit(c));
        }
        assert!(!p.may_submit(CHECK_INVALID_SHARE));
        assert!(!p.may_submit(CHECK_MINT_MISMATCH), "mint-mismatch is never tier1");
        let p = SlashPolicy::parse(Some("submit"), Some("conflicting-approvals, mint-mismatch")).unwrap();
        assert!(p.may_submit(CHECK_CONFLICTING_APPROVALS) && p.may_submit(CHECK_MINT_MISMATCH));
        assert!(!p.may_submit(CHECK_CONFLICTING_PROPOSALS));
    }

    #[test]
    fn bad_input_is_refused() {
        assert!(SlashPolicy::parse(Some("loud"), None).is_err());
        assert!(SlashPolicy::parse(Some("submit"), None).is_err(), "submit needs reasons");
        assert!(SlashPolicy::parse(Some("submit"), Some(" , ")).is_err());
        assert!(SlashPolicy::parse(Some("detect"), Some("conflicting-everything")).is_err());
        assert!(SlashPolicy::parse(Some("submit"), Some("mint-without-deposit")).is_err());
    }

    #[test]
    fn reason_codes_are_distinct_and_exclude_unattributed() {
        let codes: BTreeSet<u8> = REASONS.iter().map(|(_, c)| *c).collect();
        assert_eq!(codes.len(), REASONS.len());
        assert!(!codes.contains(&CHECK_UNATTRIBUTED));
        assert!(codes.iter().all(|c| *c <= 9), "consensus knows checks 0-9");
    }
}
