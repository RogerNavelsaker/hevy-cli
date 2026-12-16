use std::collections::{BTreeSet, HashSet};

use hevy_cli::registry;

const SPEC: &str = include_str!("../spec/openapi.json");
const METHODS: [&str; 8] = [
    "get", "put", "post", "patch", "delete", "head", "options", "trace",
];

fn spec_operations() -> BTreeSet<(String, String)> {
    let doc: serde_json::Value = serde_json::from_str(SPEC).unwrap();
    let mut set = BTreeSet::new();
    for (path, item) in doc["paths"].as_object().unwrap() {
        for m in METHODS {
            if item.get(m).is_some() {
                set.insert((m.to_uppercase(), path.clone()));
            }
        }
    }
    set
}

#[test]
fn each_spec_method_path_has_exactly_one_registry_entry() {
    let reg = registry::load();
    let mut seen = HashSet::new();
    for o in &reg.operations {
        assert!(
            seen.insert((o.method.clone(), o.path.clone())),
            "duplicate registry entry for {} {}",
            o.method,
            o.path
        );
    }
    let registered: BTreeSet<_> = seen.into_iter().collect();
    let spec = spec_operations();
    let missing: Vec<_> = spec.difference(&registered).collect();
    let extra: Vec<_> = registered.difference(&spec).collect();
    assert!(missing.is_empty(), "in spec, not in registry: {missing:?}");
    assert!(extra.is_empty(), "in registry, not in spec: {extra:?}");
    assert_eq!(reg.operations.len(), spec.len());
    assert_eq!(spec.len(), 28);
}

#[test]
fn ids_are_unique_sorted_and_executable_shaped() {
    let reg = registry::load();
    let ids: HashSet<_> = reg.operations.iter().map(|o| &o.id).collect();
    assert_eq!(ids.len(), reg.operations.len(), "duplicate ids");
    for o in &reg.operations {
        assert!(
            o.id.chars().all(|c| c.is_ascii_lowercase() || c == '-'),
            "bad id {}",
            o.id
        );
        assert!(o.path.starts_with("/v1/"));
        // path params appear in path order
        let mut pos = 0;
        for p in &o.path_params {
            let at = o.path.find(&format!("{{{p}}}")).expect("param in path");
            assert!(at >= pos);
            pos = at;
        }
    }
    let keys: Vec<_> = reg
        .operations
        .iter()
        .map(|o| (&o.path, &o.method))
        .collect();
    assert!(keys.windows(2).all(|w| w[0] < w[1]), "registry not sorted");
}

#[test]
fn registry_is_pinned_to_the_vendored_spec_hash() {
    let reg = registry::load();
    assert_eq!(reg.spec_sha256, registry::SPEC_SHA256);
    assert_eq!(reg.spec_url, "https://developers.hevy.com/openapi.json");
    let readme = include_str!("../spec/README.md");
    assert!(readme.contains(registry::SPEC_SHA256));
}
