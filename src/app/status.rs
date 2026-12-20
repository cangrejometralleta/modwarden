use crate::faults::{read_fault_kind, Fault, FaultKind};

pub const STATUS_OK: u16 = 200;
pub const STATUS_BAD_REQUEST: u16 = 400;
pub const STATUS_FORBIDDEN: u16 = 403;
pub const STATUS_NOT_FOUND: u16 = 404;
pub const STATUS_INTERNAL_ERROR: u16 = 500;
pub const STATUS_SERVICE_UNAVAILABLE: u16 = 503;

/// The single place in the program that translates a business `Fault` into an HTTP status code.
pub fn read_fault_status(fault: &Fault) -> u16 {
    match read_fault_kind(fault) {
        FaultKind::InvalidInput => STATUS_BAD_REQUEST,
        FaultKind::ForbiddenModule => STATUS_FORBIDDEN,
        FaultKind::MissingRecord => STATUS_NOT_FOUND,
        FaultKind::UnavailableProvider => STATUS_SERVICE_UNAVAILABLE,
        FaultKind::Unexpected => STATUS_INTERNAL_ERROR,
    }
}
