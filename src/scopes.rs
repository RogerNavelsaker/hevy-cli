//! Which OAuth scopes each operation needs (from developers.hevy.com/authentication).
//! `modify-*` includes everything `read-*` allows, so each list is "any of".

use crate::registry::{Operation, Registry};

/// Scopes (any one suffices) for a registry operation id.
pub fn for_operation(id: &str) -> &'static [&'static str] {
    const RW: &[&str] = &["read-workout", "modify-workout"];
    const MW: &[&str] = &["modify-workout"];
    const RR: &[&str] = &["read-routine", "modify-routine"];
    const MR: &[&str] = &["modify-routine"];
    const RE: &[&str] = &["read-exercise", "modify-exercise"];
    const ME: &[&str] = &["modify-exercise"];
    const RB: &[&str] = &["read-body-measurement", "modify-body-measurement"];
    const MB: &[&str] = &["modify-body-measurement"];
    const RP: &[&str] = &["read-profile"];
    match id {
        "list-workouts"
        | "count-workouts"
        | "list-workout-events"
        | "get-workout"
        | "get-exercise-history" => RW,
        "create-workout" | "update-workout" | "upload-workout-image" => MW,
        "list-routines" | "get-routine" | "list-routine-folders" | "get-routine-folder" => RR,
        "create-routine" | "update-routine" | "create-routine-folder" => MR,
        "list-exercise-templates" | "get-exercise-template" | "list-pinned-notes" => RE,
        "create-exercise-template"
        | "create-pinned-note"
        | "update-pinned-note"
        | "delete-pinned-note" => ME,
        "list-body-measurements" | "get-body-measurement" => RB,
        "create-body-measurement" | "update-body-measurement" | "upload-body-measurement-image" => {
            MB
        }
        "get-user-info" => RP,
        _ => &[],
    }
}

/// Find the registry operation a concrete `METHOD /v1/...` request corresponds to.
pub fn match_request<'a>(reg: &'a Registry, method: &str, target: &str) -> Option<&'a Operation> {
    let path = target.split('?').next().unwrap_or_default();
    let segs: Vec<&str> = path.split('/').collect();
    reg.operations
        .iter()
        .filter(|o| {
            o.method.eq_ignore_ascii_case(method) && {
                let t: Vec<&str> = o.path.split('/').collect();
                t.len() == segs.len()
                    && t.iter()
                        .zip(&segs)
                        .all(|(a, b)| a == b || (a.starts_with('{') && !b.is_empty()))
            }
        })
        // A literal segment (`/workouts/count`) beats a template (`/workouts/{id}`).
        .min_by_key(|o| o.path.matches('{').count())
}

pub fn satisfied(granted: &[String], needed: &[&str]) -> bool {
    needed.iter().any(|n| granted.iter().any(|g| g == n))
}
