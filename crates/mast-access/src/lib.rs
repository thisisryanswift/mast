//! Access decisions shared by every MAST surface.
//!
//! The HTTP API, the MCP gateway, and the brokers each authenticate Agents and check
//! their Grants; the HTTP API and the JIT coordinator both unlock Vaults; the gateway and
//! the brokers read and write encrypted Credentials. They all call this crate, so a rule
//! added here applies to all of them. Callers only translate a refusal into their own
//! protocol's response.

pub mod agent;
pub mod credential;
pub mod vault;
