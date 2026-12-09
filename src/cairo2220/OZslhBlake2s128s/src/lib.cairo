//! NOT AUDITED. Experimental code, for test keys only.
//!
//! An OpenZeppelin-style account that checks SLH-BLAKE2s-128s signatures.

pub mod account;
pub mod account_component;
#[cfg(test)]
mod hash_cases;
pub mod signature_verifier;
pub mod verifier;
