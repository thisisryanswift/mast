//! Access decisions shared by every MAST surface.
//!
//! The HTTP API, the MCP gateway, and the brokers each authenticate Agents and check
//! their Grants. They all call this crate, so a rule added here applies to all of them.
//! Callers only translate a refusal into their own protocol's response.

pub mod agent;
