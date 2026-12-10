//! pqtools — post-quantum cryptography migration toolkit.
//!
//! Discover quantum-vulnerable cryptography in code, certificates, keys,
//! configuration, infrastructure-as-code, dependencies and live endpoints,
//! assess the risk against regulatory timelines and plan the migration.

pub mod cli;
pub mod config;
pub mod diff;
pub mod explain;
pub mod exposure;
pub mod fix;
pub mod i18n;
pub mod kb;
pub mod model;
pub mod owners;
pub mod plan;
pub mod probe;
pub mod report;
pub mod risk;
pub mod scan;
pub mod sizes;
pub mod sniff;
pub mod snippets;
pub mod validate;
