#!/usr/bin/env python3
"""Generate registry/operations.json from spec/openapi.json.

Run: python3 -I tools/gen_registry.py [--check]
Stdlib only. Fails if the spec changed (sha256) or an operation has no CLI id.
"""
import hashlib, json, pathlib, sys

SPEC_SHA256 = "a1e560a1e2626b74eb0cd633289e79056596f874df957b5b7826148d96c886e3"
SPEC_URL = "https://developers.hevy.com/openapi.json"
METHODS = ("get", "put", "post", "patch", "delete", "head", "options", "trace")

IDS = {
    ("GET", "/v1/workouts"): "list-workouts",
    ("POST", "/v1/workouts"): "create-workout",
    ("GET", "/v1/workouts/count"): "count-workouts",
    ("GET", "/v1/workouts/events"): "list-workout-events",
    ("GET", "/v1/workouts/{workoutId}"): "get-workout",
    ("PUT", "/v1/workouts/{workoutId}"): "update-workout",
    ("POST", "/v1/workouts/{workoutId}/images"): "upload-workout-image",
    ("GET", "/v1/user/info"): "get-user-info",
    ("GET", "/v1/routines"): "list-routines",
    ("POST", "/v1/routines"): "create-routine",
    ("GET", "/v1/routines/{routineId}"): "get-routine",
    ("PUT", "/v1/routines/{routineId}"): "update-routine",
    ("GET", "/v1/exercise_templates"): "list-exercise-templates",
    ("POST", "/v1/exercise_templates"): "create-exercise-template",
    ("GET", "/v1/exercise_templates/{exerciseTemplateId}"): "get-exercise-template",
    ("GET", "/v1/routine_folders"): "list-routine-folders",
    ("POST", "/v1/routine_folders"): "create-routine-folder",
    ("GET", "/v1/routine_folders/{folderId}"): "get-routine-folder",
    ("GET", "/v1/exercise_history/{exerciseTemplateId}"): "get-exercise-history",
    ("GET", "/v1/body_measurements"): "list-body-measurements",
    ("POST", "/v1/body_measurements"): "create-body-measurement",
    ("GET", "/v1/body_measurements/{date}"): "get-body-measurement",
    ("PUT", "/v1/body_measurements/{date}"): "update-body-measurement",
    ("PUT", "/v1/body_measurements/{date}/image"): "upload-body-measurement-image",
    ("GET", "/v1/pinned_notes"): "list-pinned-notes",
    ("POST", "/v1/pinned_notes"): "create-pinned-note",
    ("PUT", "/v1/pinned_notes/{noteId}"): "update-pinned-note",
    ("DELETE", "/v1/pinned_notes/{noteId}"): "delete-pinned-note",
}

root = pathlib.Path(__file__).resolve().parent.parent
raw = (root / "spec/openapi.json").read_bytes()
if hashlib.sha256(raw).hexdigest() != SPEC_SHA256:
    sys.exit("spec/openapi.json sha256 differs from SPEC_SHA256; review the change and update both")
spec = json.loads(raw)


def resolve(node):
    while "$ref" in node:
        cur = spec
        for part in node["$ref"].lstrip("#/").split("/"):
            cur = cur[part]
        node = cur
    return node


def path_order(path):
    return [seg[1:-1] for seg in path.split("/") if seg.startswith("{")]


ops = []
for path, item in spec["paths"].items():
    shared = [resolve(p) for p in item.get("parameters", [])]
    for method in METHODS:
        if method not in item:
            continue
        o = item[method]
        key = (method.upper(), path)
        if key not in IDS:
            sys.exit(f"no CLI id for {key}; add it to IDS")
        params = shared + [resolve(p) for p in o.get("parameters", [])]
        body = resolve(o["requestBody"]) if "requestBody" in o else None
        ops.append({
            "id": IDS[key],
            "method": method.upper(),
            "path": path,
            "tag": (o.get("tags") or [""])[0],
            "summary": o.get("summary", ""),
            "deprecated": bool(o.get("deprecated", False)),
            "path_params": path_order(path),
            "query_params": sorted(p["name"] for p in params if p["in"] == "query"),
            "has_request_body": body is not None,
            "request_body_required": bool(body.get("required", False)) if body else False,
            "request_content_types": sorted(body.get("content", {})) if body else [],
            "required_query_params": sorted(p["name"] for p in params if p["in"] == "query" and p.get("required")),
            "header_params": sorted(p["name"] for p in params if p["in"] == "header"),
        })
ops.sort(key=lambda o: (o["path"], o["method"]))
if len({o["id"] for o in ops}) != len(ops) or len(IDS) != len(ops):
    sys.exit("duplicate ids or stale IDS entries")
out = json.dumps({"spec_sha256": SPEC_SHA256, "spec_url": SPEC_URL, "operations": ops}, indent=2) + "\n"
target = root / "registry/operations.json"
if "--check" in sys.argv:
    sys.exit(0 if target.read_text() == out else "registry/operations.json is stale; rerun tools/gen_registry.py")
target.write_text(out)
print(f"wrote {len(ops)} operations")
