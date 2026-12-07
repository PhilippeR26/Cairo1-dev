//! NOT AUDITED. Experimental code, for test keys only.
//!
//! An OpenZeppelin-style account that checks SLH-DSA-BLAKE2s-128s signatures (Bramble's
//! non-standard scheme) with a gas-optimized verifier.

pub mod account;
pub mod account_component;
pub mod reference;
pub mod reference_account;
pub mod signature_verifier;
pub mod verifier;
