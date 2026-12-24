//! The extra rules of `policy.yaml` and the secret redactor.
//!
//! The crate does no I/O and reads no clock. The same policy, call, labels and
//! time always give the same answer, which is what makes `wyatt test` and
//! `wyatt eval` trustworthy.

pub mod check;
pub mod cond;
pub mod dlp;
pub mod engine;
pub mod envfile;
pub mod error;
pub mod keys;
pub mod labels;
pub mod net;
pub mod policy;
pub mod private_key;
pub mod sites;
pub mod standin;
pub mod swap;
mod words;

pub use engine::{Overlay, Verdict, overlay};
pub use policy::{Policy, PolicyError, PolicyErrors};
