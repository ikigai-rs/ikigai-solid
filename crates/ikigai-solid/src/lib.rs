//! A Solid server's documents, access rules and changes as resources, under `urn:solid:`.
//!
//! A scaffold. A pod is a set of documents one person owns. This crate will give each document,
//! folder and access rule a name, answer them through the kernel under the authority of whoever
//! asks, and hand an HTTP front what the Solid Protocol says to send. The proposed design is
//! <https://github.com/ikigai-rs/ikigai-core/pull/458>.
#![forbid(unsafe_code)]

pub mod address;
pub mod fetch;
