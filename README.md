# hevy-cli

<img src="assets/logo.png" alt="hevy-cli (unofficial)" width="96" height="96">

Unofficial community tool; not affiliated with or endorsed by Hevy. Logo is an original design.

Rust CLI (`hevy`) for the official [Hevy public REST API](https://api.hevyapp.com/docs) (`https://api.hevyapp.com`, header `api-key`). Needs a Hevy Pro account and an API key (see <https://developers.hevy.com>).

- One executable route per documented operation (28), generated from the pinned official OpenAPI document.
- Generic `request` escape hatch for any `/v1/...` path.
- Profiles; the API key lives only in the OS keyring.
- Typed exit statuses, `--output json`, key redaction, same-origin-only key delivery.

## Install

```sh
cargo install --path . --locked      # installs the `hevy` binary
# or: cargo build --release  ->  target/release/hevy
```

Requires a Secret Service / Keychain / Credential Manager provider for `auth login`.

## Auth

```sh
hevy auth create main                  # profile, default base URL https://api.hevyapp.com
hevy auth login main                   # hidden prompt for the key (or first stdin line when piped)
hevy auth use main                     # optional explicit default profile
hevy auth list
hevy --profile main auth status        # whether a key is stored; no network
hevy auth logout main                  # delete the stored key, keep the profile
```

Profile selection: `--profile NAME`, else `HEVY_PROFILE`, else the default set by `hevy auth use`. An unknown profile is an error; nothing is guessed. The key is never taken from a flag or from the environment (an env `HEVY_API_KEY` is ignored on purpose), is never printed, and is redacted from error output. It is only sent to the profile's validated origin (https, or http on loopback for tests); cross-origin redirects are refused.

Config: `$HEVY_CONFIG_DIR/profiles.json`, else `$XDG_CONFIG_HOME/hevy-cli/`, else `~/.config/hevy-cli/` (metadata only, mode 0600).

## Usage

```sh
hevy api list [--tag workouts] [--output json]
hevy api describe get-workout
hevy --profile main api count-workouts
hevy --profile main api list-workouts --page 1 --page-size 5
hevy --profile main api get-workout WORKOUT_ID
hevy --profile main api list-exercise-templates --page 1 --page-size 10
hevy --profile main api create-routine --json @routine.json
hevy --profile main api upload-workout-image WORKOUT_ID --file photo.jpg
hevy --profile main request GET /v1/user/info
hevy --profile main request PUT /v1/pinned_notes/ID --json '{"content":"..."}'
```

Path parameters are positional (in path order) or `--path NAME=VALUE`; query parameters via `--page`, `--page-size` or `-q NAME=VALUE`; JSON bodies via `--json` (literal, `@file`, or `-` for stdin); image bodies via `--file` (content type from extension or `--content-type`). `--out-file FILE` writes the response body to a file. `--profile` and `--output` may appear anywhere.

Write operations (`create-*`, `update-*`, `upload-*`, `delete-*`) change your real Hevy account when run against the real API. The test-suite exercises them only against a local mock server.

## Exit statuses

| code | meaning |
| ---- | ------- |
| 0 | success |
| 2 | usage error / unknown operation or profile / invalid request (nothing sent) |
| 3 | transport error (connect, TLS, refused cross-origin redirect) |
| 4 | HTTP 401 (auth) |
| 5 | HTTP 403 (permission, e.g. no Hevy Pro) |
| 6 | HTTP 404 (not found) |
| 7 | HTTP 429 (rate limit) |
| 8 | HTTP 5xx (server) |
| 9 | any other non-2xx HTTP status |
| 10 | local profile or credential-store problem |

With `--output json`, failures are a JSON object on stderr: `{"error":{"kind","status","message","body"}}`.

## Spec and registry

`spec/openapi.json` is the official document, vendored unmodified (source URL and SHA-256 in `spec/README.md`). The spec declares no `operationId`s, so `tools/gen_registry.py` assigns stable ids from an explicit table and fails on any spec operation without one. `registry/operations.json` is generated (`python3 -I tools/gen_registry.py`); CI checks it is current, and `tests/registry.rs` rejects missing, duplicate or extra method+path entries.

## Development

Toolchain is pinned by devenv (`devenv.yaml`/`devenv.lock`; cargo, rustc, rustfmt, clippy from nixpkgs-multiverse). Enter it with `devenv shell` (or direnv via `.envrc`), then:

```sh
devenv shell
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

CI also enforces line coverage >= 90% and no coverage drop versus the base branch.

## Limitations / future work

- **OAuth is not supported.** The spec lists an OAuth bearer scheme; this CLI is API-key only. OAuth login is future work.
- Image upload requests send the raw file (the API resizes/converts); no client-side validation of size or dimensions.
- No automatic multi-page fetching (`--all`); paginate with `--page`. The spec caps `pageSize` per endpoint (e.g. 10 for workouts).
- No automatic retry/backoff on 429; the exit status (7) lets callers decide.
- The credential store must be available; there is deliberately no plaintext fallback.
