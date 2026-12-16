# hevy-cli

<img src="assets/logo.png" alt="hevy-cli (unofficial)" width="96" height="96">

Unofficial community tool; not affiliated with or endorsed by Hevy. Logo is an original design.

Rust CLI (`hevy`) for the official [Hevy public REST API](https://api.hevyapp.com/docs) (`https://api.hevyapp.com`, header `api-key`). Authenticate with a personal API key (needs Hevy Pro) or with OAuth (your own Hevy OAuth app; see <https://developers.hevy.com/authentication>).

- One executable route per documented operation (28), generated from the pinned official OpenAPI document.
- Generic `request` escape hatch for any `/v1/...` path.
- Profiles, either API-key or OAuth (never both); keys, client secrets and tokens live only in the OS keyring.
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

### API key or OAuth?

| | API key | OAuth |
| - | - | - |
| Setup | create a key at developers.hevy.com (Hevy Pro) | create an OAuth app at developers.hevy.com/apps |
| Access | everything, as your account | only the scopes the app was registered with |
| Header | `api-key` | `Authorization: Bearer` (1 h access token, auto-refreshed) |
| Use when | your own scripts | scoped access, or you want revocable per-app grants |

### OAuth setup

1. Create an app at <https://developers.hevy.com/apps>. Choose its scopes (fixed at creation: `read-workout`, `modify-workout`, `read-routine`, `modify-routine`, `read-exercise`, `modify-exercise`, `read-body-measurement`, `modify-body-measurement`, `read-profile`; `modify-*` includes `read-*`). Register exactly one redirect URI: `http://127.0.0.1:8765/callback`. Until Hevy reviews an app it is limited to 10 accounts.
2. Create and log in (the client ID is not secret; the **client secret** is asked once at a hidden prompt, never via flag, env or file, and stored in the OS keyring):

```sh
hevy auth create me --oauth --client-id <CLIENT_ID> [--redirect-port 8765] [--scopes read-workout,read-profile]
hevy auth login me           # opens the browser, loopback callback on 127.0.0.1:8765, state-checked
hevy --profile me auth status   # mode, username, user id, token expiry; never tokens
hevy --profile me api count-workouts
hevy auth logout me          # clears local tokens + client secret
```

The loopback listener binds `127.0.0.1:<redirect-port>` and the `redirect_uri` must match the registered one byte for byte. Authorize/token requests go only to `https://hevy.com` (`/oauth/authorize`, `/api/token`); API calls go to `https://api.hevyapp.com`. Hevy has no PKCE and documents no revocation endpoint, so `logout` only clears local credentials (revoke the app in your Hevy account if needed). Hevy does not report granted scopes: `--scopes` is informational, and a `403` names the scope the operation needs (exit status 5).

Access tokens expire after one hour and are renewed automatically before expiry and once after a `401`. Each refresh token works **once**: the next one is stored in the keyring before the new access token is used, under a cross-process lock so parallel invocations never refresh the same token twice. If Hevy rejects the refresh token, tokens are cleared and you must `hevy auth login` again.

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

- OAuth needs your own registered app (client ID + secret); there is no shared app. Token revocation is not available (not documented by Hevy).
- Image upload requests send the raw file (the API resizes/converts); no client-side validation of size or dimensions.
- No automatic multi-page fetching (`--all`); paginate with `--page`. The spec caps `pageSize` per endpoint (e.g. 10 for workouts).
- No automatic retry/backoff on 429; the exit status (7) lets callers decide.
- The credential store must be available; there is deliberately no plaintext fallback.
