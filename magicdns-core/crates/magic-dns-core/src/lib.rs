//! DNS domain types, zero-copy wire handling (ADR-009), RDATA encoding and LMDB storage (ADR-002).

pub mod encode;
pub mod journal;
pub mod name;
pub mod resolve;
pub mod store;
pub mod wire;
