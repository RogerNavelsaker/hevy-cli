# Vendored Hevy OpenAPI spec

- File: `openapi.json` (byte-for-byte as served, unmodified)
- Source: https://developers.hevy.com/openapi.json (fetched by the official docs page at https://api.hevyapp.com/docs, which is a SPA on developers.hevy.com assets)
- Retrieved: 2026-12-16; OpenAPI 3.0.0, `info.title` "Hevy Public API Docs", `info.version` 0.0.1
- SHA-256: `a1e560a1e2626b74eb0cd633289e79056596f874df957b5b7826148d96c886e3`
- The spec declares no `operationId`s. `tools/gen_registry.py` assigns stable CLI ids from an explicit table and fails when a spec operation has no id.
- `registry/operations.json` is derived by `python3 -I tools/gen_registry.py`; CI runs it with `--check`.
- The spec also lists an OAuth bearer scheme. OAuth is out of scope for this CLI (API key only).

To update: re-download, update the SHA-256 above and `SPEC_SHA256` in `tools/gen_registry.py`, add ids for new operations, regenerate.
