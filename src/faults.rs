use std::fmt;

/// Internal message returned to callers for unexpected failures (never leaks driver details).
pub const INTERNAL_REASON: &str = "internal error";

/// Business failure categories, free of HTTP or transport protocol numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FaultKind {
    Unexpected,
    InvalidInput,
    ForbiddenModule,
    MissingRecord,
    UnavailableProvider,
}

/// Expected domain/application failure carrying its business classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fault {
    pub kind: FaultKind,
    pub reason: String,
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.reason)
    }
}

impl std::error::Error for Fault {}

/// Refuses caller input that violates wire or domain rules.
pub fn refuse_invalid_input(reason: impl Into<String>) -> Fault {
    Fault {
        kind: FaultKind::InvalidInput,
        reason: reason.into(),
    }
}

/// Refuses an unadmitted or quarantined module at an administrative boundary.
pub fn refuse_forbidden_module(reason: impl Into<String>) -> Fault {
    Fault {
        kind: FaultKind::ForbiddenModule,
        reason: reason.into(),
    }
}

/// Reports a route or record the caller asked for that does not exist.
pub fn report_missing_record(reason: impl Into<String>) -> Fault {
    Fault {
        kind: FaultKind::MissingRecord,
        reason: reason.into(),
    }
}

/// Reports a backing runtime or provider that cannot answer now.
pub fn report_unavailable_provider(reason: impl Into<String>) -> Fault {
    Fault {
        kind: FaultKind::UnavailableProvider,
        reason: reason.into(),
    }
}

/// Reports an unplanned internal failure without leaking internal error strings.
pub fn report_unexpected_fault() -> Fault {
    Fault {
        kind: FaultKind::Unexpected,
        reason: INTERNAL_REASON.to_string(),
    }
}

/// Extracts the business `FaultKind`.
pub fn read_fault_kind(fault: &Fault) -> FaultKind {
    fault.kind
}

/// Extracts the caller-safe reason, masking `Unexpected` faults with `INTERNAL_REASON`.
pub fn read_fault_reason(fault: &Fault) -> &str {
    if fault.kind == FaultKind::Unexpected {
        INTERNAL_REASON
    } else {
        &fault.reason
    }
}
