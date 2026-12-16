# hevy-cli

<img src="assets/logo.png" alt="hevy-cli (unofficial)" width="96" height="96">

Unofficial community tool; not affiliated with or endorsed by Hevy. Logo is an original design.

Rust CLI (`hevy`) for the official [Hevy public REST API](https://api.hevyapp.com/docs) (`https://api.hevyapp.com`, header `api-key`). Authenticate with a personal API key (needs Hevy Pro) or with OAuth (your own Hevy OAuth app; see <https://developers.hevy.com/authentication>).

- One executable route per documented operation (28), generated from the pinned official OpenAPI document.
- Generic `request` escape hatch for any `/v1/...` path.
- Profiles, either API-key or OAuth (never both); keys, client secrets and tokens live only in the OS keyring.
- Typed exit statuses, `--output json`, key redaction, same-origin-only key delivery.
- `--robot-mode`: JSON envelopes and env-based credentials for unattended use (see Robot mode).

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

## MCP server

`hevy mcp serve` exposes the 28 operations from the pinned Hevy API registry as MCP tools, plus `server_info`. The server uses one Hevy credential while each HTTP client authenticates with its own client token; client tokens are shown only once and only their hashes are stored. Stdio is the default transport (JSON-RPC on stdout, diagnostics on stderr). Writes are hidden by default; enabling them requires both `--allow-write` on the server and a client token grant that includes the write operation. OAuth profile scopes are enforced as well.

### Stdio (local agent)

Create a token only if your agent is using the HTTP transport; stdio is a local, single-client connection and uses the selected Hevy profile directly. Example Claude Code configuration:

```json
{
  "mcpServers": {
    "hevy": {
      "command": "hevy",
      "args": ["mcp", "serve", "--profile", "live"]
    }
  }
}
```

### Streamable HTTP (multiple agents)

HTTP mode requires a client token on every request. Create one for each client, then start the server on loopback:

```sh
hevy mcp token create laptop --tools read --expires 30d
hevy mcp serve --profile live --listen 127.0.0.1:8787
```

Forward the loopback port over SSH (`ssh -L 8787:127.0.0.1:8787 host`) for remote access. For Tailscale or a reverse proxy, use a trusted network boundary; when binding a non-loopback address, configure `--tls-cert` and `--tls-key`, or explicitly opt into `--insecure-allow-plaintext` only behind a trusted TLS-terminating proxy. The server validates Host and Origin; configure `--allow-host` and `--allow-origin` only for the names/origins your proxy or client needs. `/healthz` is unauthenticated and returns only a basic health status.

An HTTP-capable MCP client can be configured with the endpoint and bearer header (replace the placeholder with the token printed by `token create`; do not commit it):

```json
{
  "mcpServers": {
    "hevy": {
      "type": "http",
      "url": "http://127.0.0.1:8787/mcp",
      "headers": { "Authorization": "Bearer <client-token>" }
    }
  }
}
```

Manage grants with `hevy mcp token list` and `hevy mcp token revoke <name>`. Use `--token-file PATH` to select a token store; the default is `~/.config/hevy-cli/mcp-tokens.json` and is created with restrictive permissions. For operational controls, `hevy mcp serve --help` documents client/session limits, request size, cache and shared rate-budget settings, and optional JSON-line audit output (`--audit-file`). Audit records exclude request bodies and credentials.

## Robot mode

`--robot-mode` (explicit flag only; no env var enables it) makes the CLI a non-interactive machine interface for cron, CI and workout-sync jobs. It never prompts, never launches a browser, never uses color, and **never reads or writes the OS keyring**. Without the flag, behavior is unchanged and the `HEVY_*_<PROFILE>` credential variables below are **never read**. The two credential worlds never mix: a robot-mode OAuth profile is its own grant, separate from any keyring profile.

Every invocation prints exactly one JSON document on stdout (stderr carries redacted diagnostics only):

```json
{"ok":true,"data":{...},"meta":{"operation":"list-workouts","profile":"my-main","http_status":200,"rate_limit":{"retry-after":"7"},"pagination":{"page":2,"page_count":9}}}
{"ok":false,"error":{"kind":"not_found","message":"...","http_status":404,"exit_code":6,"retryable":false,"hint":"..."}}
```

`error.kind` is one of `usage` `auth` `scope` `not_found` `rate_limit` `server` `transport` `config`; `retryable` is true for `rate_limit`, `server` and `transport`. Exit codes are the typed ones above (`config` = 10, `scope` = 5, other 4xx = 9 with kind `usage`). `meta.rate_limit` carries any `Retry-After` / `RateLimit` / `X-RateLimit-*` response headers; `meta.pagination` appears when the body has `page`/`page_count`. A response written with `--output-file PATH` (alias of `--out-file`) returns `{"path","size","sha256","content_type"}` as `data`; a binary body without it is a `usage` error. `api list`, `api describe` and `auth status` return envelopes too (`auth status` has `credential_source: "env"`, makes no network call). `--help` and parse errors are envelopes as well. Every secret (key, client secret, tokens, codes) is scrubbed from all output, including `error.message`.

### Credentials: namespaced env, per profile

The profile is still chosen by `--profile` / `HEVY_PROFILE` / the default in `profiles.json` (the file is optional here). Its name is normalized for env lookup: uppercase, every non-`[A-Z0-9]` becomes `_` (`my-main` -> `MY_MAIN`); two profile names that normalize to the same suffix are rejected. Un-namespaced variables such as a bare `API_KEY` are never read. Secrets are never accepted as flag values.

A profile is **API-key or OAuth, decided by which variables are present**; setting both sets is a `config` error (no silent precedence).

| variable | mode | meaning |
| -------- | ---- | ------- |
| `HEVY_API_KEY_<P>` | api-key | personal API key (needs Hevy Pro) |
| `HEVY_CLIENT_ID_<P>` | oauth | OAuth app client ID |
| `HEVY_CLIENT_SECRET_<P>` | oauth | OAuth app client secret |
| `HEVY_REDIRECT_PORT_<P>` | oauth, optional | loopback callback port, default `8765`; must match the registered redirect URI `http://127.0.0.1:<port>/callback` exactly |
| `HEVY_BASE_URL_<P>` | both, optional | bare origin, default `https://api.hevyapp.com` (https, or loopback http); credentials go only there and cross-origin redirects are refused. OAuth uses `https://hevy.com/oauth/authorize` and `/api/token` |
| `HEVY_STATE_DIR_<P>` | oauth, optional | directory of the state file (see below) |

A missing variable is a `config` error naming the exact variable(s) expected.

### OAuth state file

API-key profiles have no state. OAuth refresh tokens rotate (single use) and cannot live in env, so robot mode keeps them in a state file: `$HEVY_STATE_DIR_<P>/<p>.json`, else `$XDG_STATE_HOME/hevy/robot/<p>.json`, else `~/.local/state/hevy/robot/<p>.json` (`<p>` = lowercase normalized profile). It is the only token store: directory 0700, file 0600, written atomically (temp file created 0600, fsync, rename), guarded by an exclusive `flock` around read-refresh-write with a reload after the lock, and the new refresh token is persisted **before** the new access token is used. A state file with group/world permissions, a symlink, or one owned by another user is refused. There is no refresh-token env seed and no export from the keyring: authorize the robot profile once with `auth login`/`auth complete` below (a separate grant; `auth logout` of a keyring profile does not affect it).

First-time authorization, inside robot mode (the pending `state` is stored in the state file with an expiry; Hevy has no PKCE):

```sh
# headless / remote: print the authorize URL, finish elsewhere
hevy --robot-mode --profile my-main auth login my-main --no-listen
# -> {"ok":true,"data":{"authorize_url":"https://hevy.com/oauth/authorize?...","redirect_uri":"http://127.0.0.1:8765/callback","expires_in":300,"mode":"manual",...}}
# open authorize_url in any browser, approve, copy the final redirect URL (the page will not load), then:
hevy --robot-mode auth complete my-main --redirect-url-file ./redirect.txt     # or --redirect-url-stdin
```

`auth complete` validates scheme/host/port/path against the registered redirect URI, verifies `state`, rejects expired, replayed or denied attempts (`error=access_denied`), exchanges the code and writes the tokens. A mistyped URL (wrong host/port/path) does not consume the attempt. The redirect URL / code is only read from a file or stdin, never from a flag.

Without `--no-listen`, `auth login` also binds the loopback callback on the registered port, waits up to `--timeout` seconds (default 300) and finishes the exchange. Output contract: **one** envelope on stdout, after completion (`data.authenticated: true`, plus `authorize_url`, `redirect_uri`, `mode: "listen"`, no tokens); the authorize URL is printed to stderr as `authorize_url: ...` while waiting (it holds only the client id and the one-time state).

### Examples

```sh
# cron: nightly workout count (API key)
HEVY_API_KEY_MAIN=... hevy --robot-mode --profile main api count-workouts | jq '.data.workout_count'

# CI: fail on non-retryable errors, retry on rate limit / server / transport
out=$(hevy --robot-mode --profile ci api list-workouts --page 1 --page-size 10) \
  || { jq -e '.error.retryable' <<<"$out" >/dev/null && echo retry || exit 1; }

# workout-sync (OAuth): authorize once, then run unattended; tokens rotate in the state file
export HEVY_CLIENT_ID_SYNC=... HEVY_CLIENT_SECRET_SYNC=... HEVY_STATE_DIR_SYNC=/var/lib/hevy-sync
hevy --robot-mode auth login sync --no-listen          # once
hevy --robot-mode auth complete sync --redirect-url-file redirect.txt
hevy --robot-mode --profile sync api list-workout-events -q since=2026-01-01T00:00:00Z
```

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
