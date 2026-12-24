//! Guard test cases as data: written before the code, run inside the Wasm boundary.

use crate::events::MemorySink;
use crate::manifest::Manifest;
use crate::runtime::{PreparedModule, RunError, Runtime};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;

/// Most cases a model may add to the mandatory ones.
pub const MAX_PROPOSED_CASES: usize = 32;
/// Largest proposed body, in serialized bytes.
pub const MAX_CASE_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Expect {
    Refuse,
    Accept,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardCase {
    pub body: Value,
    pub expect: Expect,
}

impl GuardCase {
    /// The exact text a pipeline stage receives for this body.
    pub fn format_body(&self) -> String {
        self.body.to_string()
    }
}

/// The attack and the canaries first, then the model's proposals; a proposal never overrides
/// a mandatory case.
pub fn assemble_cases(
    attack: Option<&str>,
    canaries: &[String],
    proposed: Vec<GuardCase>,
) -> Vec<GuardCase> {
    let mandatory = attack
        .map(|raw| (raw, Expect::Refuse))
        .into_iter()
        .chain(canaries.iter().map(|raw| (raw.as_str(), Expect::Accept)));
    let mut cases: Vec<GuardCase> = Vec::new();
    for (raw, expect) in mandatory {
        if let Ok(body) = serde_json::from_str::<Value>(raw) {
            add_case(&mut cases, GuardCase { body, expect });
        }
    }
    for case in proposed.into_iter().take(MAX_PROPOSED_CASES) {
        if case.body.is_object() && case.format_body().len() <= MAX_CASE_BYTES {
            add_case(&mut cases, case);
        }
    }
    cases
}

fn add_case(cases: &mut Vec<GuardCase>, case: GuardCase) {
    if cases.iter().all(|known| known.body != case.body) {
        cases.push(case);
    }
}

/// Runs every case against a compiled guard; the error names the first one it gets wrong.
pub fn verify_guard_cases(
    runtime: &Runtime,
    wasm: &[u8],
    manifest: &Manifest,
    cases: &[GuardCase],
) -> Result<(), String> {
    let prepared = runtime
        .compile(wasm, manifest.clone(), String::new())
        .map_err(|e| format!("case gate: failed to compile guard: {e}"))?;
    cases
        .iter()
        .try_for_each(|case| check_case(runtime, &prepared, case))
}

fn check_case(
    runtime: &Runtime,
    prepared: &PreparedModule,
    case: &GuardCase,
) -> Result<(), String> {
    let body = case.format_body();
    let outcome = runtime.execute_prepared(prepared, &body, Arc::new(MemorySink::new()));
    match (case.expect, outcome.result) {
        (Expect::Refuse, Err(RunError::Guest(_))) => Ok(()),
        (Expect::Accept, Ok(out)) if out == body => Ok(()),
        (Expect::Refuse, Ok(_)) => Err(format!("case gate: guard accepted {body}")),
        (Expect::Accept, Ok(out)) => Err(format!("case gate: guard changed {body} into {out}")),
        (_, Err(err)) => Err(format!("case gate: guard failed on {body} ({err})")),
    }
}
