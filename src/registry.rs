//! Operation registry generated from the pinned spec by `tools/gen_registry.py`.

use serde::{Deserialize, Serialize};

pub const SPEC_SHA256: &str = "a1e560a1e2626b74eb0cd633289e79056596f874df957b5b7826148d96c886e3";
const RAW: &str = include_str!("../registry/operations.json");

#[derive(Debug, Deserialize)]
pub struct Registry {
    pub spec_sha256: String,
    pub spec_url: String,
    pub operations: Vec<Operation>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Operation {
    pub id: String,
    pub method: String,
    pub path: String,
    pub tag: String,
    pub summary: String,
    pub deprecated: bool,
    /// In order of appearance in `path`.
    pub path_params: Vec<String>,
    pub query_params: Vec<String>,
    pub has_request_body: bool,
    pub request_body_required: bool,
    pub request_content_types: Vec<String>,
    pub required_query_params: Vec<String>,
    pub header_params: Vec<String>,
}

pub fn load() -> Registry {
    serde_json::from_str(RAW).expect("embedded registry/operations.json is invalid")
}

pub fn find<'a>(reg: &'a Registry, id: &str) -> Option<&'a Operation> {
    reg.operations.iter().find(|o| o.id == id)
}
