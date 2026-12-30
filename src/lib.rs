#![forbid(unsafe_code)]

//! Data types for explicit authority declarations and scoped evidence claims.
//!
//! Constructing these types does not establish workload identity, authorize an
//! operation, or authenticate evidence of enforcement. Policy evaluation, evidence
//! verification and runtime enforcement are separate work.

pub mod agent_broker;
pub mod airgate;
pub mod alerter;
pub mod analyzer;
pub mod authority;
pub mod aws;
pub mod awsfed;
pub mod binding;
pub mod buildorch;
pub mod candidate;
pub mod compile;
pub mod conformance;
pub mod connector;
pub mod cosign;
pub mod decider;
pub mod deploy;
pub mod devprofile;
pub mod egress_rules;
pub mod enforce;
pub mod enforcement;
pub mod evidence;
pub mod evidence_envelope;
pub mod grant;
pub mod graph;
pub mod identity;
pub mod inference;
pub mod injection;
pub mod jsonreport;
pub mod learn;
pub mod lifecycle;
pub mod lock;
pub mod manifest;
pub mod oci;
pub mod oidc;
pub mod oidc_verify;
pub mod operator;
pub mod pgbridge;
pub mod pgreport;
pub mod pgrole;
pub mod policy_generator;
pub mod policy_revision;
pub mod provenance;
pub mod provereport;
pub mod provider;
pub mod revisions;
pub mod s3;
pub mod sandbox;
pub mod sbom;
pub mod secret_egress;
pub mod secrets;
pub mod spiffe;
pub mod strictjson;
pub mod tailscale;
pub mod telemetry;
pub mod terraform;
pub mod vault;
pub mod vpcroute;
