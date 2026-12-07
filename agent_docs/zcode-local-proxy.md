# ZCode local signing proxy

## Purpose

`zproxy` is a standalone Node.js HTTP proxy for the ZCode coding-plan gateway. It speaks the Anthropic wire format. Point a compatible harness at the loopback listener with `ZPROXY_KEY` as its API key. The server holds the upstream coding-plan key or project-access token in `ZCODE_API_KEY`.

The signing handshake must run from local egress. No Cloudflare runtime or deployment is included.

Source snapshot: `llm-proxy` revision `3f7f0a6b8068dbb09758402cf4e7e88a2a8ee2f6`.

## Setup and commands

Requires Windows and Node.js 22 or newer.

```powershell
npm ci
npm run zcode 127.0.0.1:8787
```

`npm run zcode [--ignore-contract] IP:PORT` accepts loopback, LAN, `0.0.0.0`, and bracketed IPv6 bind targets. It requires one bind argument and requires `ZPROXY_KEY` (at least 16 characters) plus a valid `ZCODE_API_KEY`. Startup prints the resolved gateway, source allowlist, signing mode, and identity headers, never a key.

Before listening, the entry point uses `netstat` to find a TCP listener on the port and `taskkill /F` to terminate that PID. Use an unused port. Binding beyond loopback lets every allowlisted client that knows `ZPROXY_KEY` submit requests. The upstream identity is always the server-held `ZCODE_API_KEY`.

Use the environment table in the root README for the full configuration reference. Important defaults:

- `ZCODE_GATEWAY_BASE=https://zcode.z.ai/api/v1/ultra/anthropic`
- `ZPROXY_KEY` is required for client authentication; `ZCODE_API_KEY` is the required server-held upstream credential.
- `ZPROXY_ALLOW_CIDRS` replaces the default source allowlist when set.
- `ZCODE_SIGNING=auto`; `always` signs without the gate and `never` skips signing.
- `ZCODE_LOG=state`; `debug` adds one line per request.
- `ZCODE_BUNDLE_PATH` overrides the bundle checked before startup.
- `ZCODE_IGNORE_CONTRACT=1` or `--ignore-contract` continues after a failed contract check.

When an outbound proxy is configured, the entry point re-execs once with `NODE_USE_ENV_PROXY=1`. Node's built-in fetch otherwise ignores `HTTP_PROXY`, `HTTPS_PROXY`, and `ALL_PROXY`. `NO_PROXY` remains honored.

## Routes

### Streaming route

`POST /v1/messages` preserves the caller's `stream` field and streams the upstream response. A gateway disconnect reaches the harness as a socket error with any partial output; this route does not retry a broken stream.

Request bodies up to 8 MiB are buffered so a signing retry can replay the same bytes. Larger bodies stream through without retry support. A gateway `401` that arrives while such a body is still in flight can surface as undici's `TypeError: fetch failed` instead of the gateway response.

### Buffered route

Point the harness at `http://127.0.0.1:8787/buffered`. It appends `/v1/messages`; only the whole `buffered` path segment is removed before forwarding.

- Only `POST /v1/messages` is rewritten. The body must be a JSON object no larger than 8 MiB. Larger bodies return `413` without an upstream call.
- `stream` is forced to `false`. A reply is buffered up to 8 MiB and replayed as SSE: `message_start`, content blocks, `message_delta`, and `message_stop`.
- Other paths under `/buffered` keep passthrough behavior with the slug removed.
- Before headers are sent, an upstream failure returns its HTTP status and JSON body. After 10 seconds, the proxy commits SSE headers and sends `ping` events every 10 seconds. Later failures become in-band `error` events.
- Client disconnect aborts the upstream request.

This route sacrifices first-byte latency and partial output so a failed turn can be retried cleanly.

## Request admission

Each proxy server allows at most three active generation requests globally, including loopback clients. It also allows at most two active generation requests from the same non-loopback source IP.

- Only `POST /v1/messages` is limited, including `/messages`, `/buffered/v1/messages`, and `/buffered/messages` after path normalization. `OPTIONS`, requests with a missing or wrong client key, other HTTP methods, and other paths are not limited.
- The source is `req.socket.remoteAddress`. Forwarded headers are ignored. `::1`, IPv4-mapped loopback such as `::ffff:127.0.0.1`, and `127.0.0.0/8` are exempt from the per-IP limit only. They still count toward the global limit.
- Admission is atomic after client-key validation and route classification, before body reading or other asynchronous work. A rejected request returns `429` with `Retry-After: 1`. Requests are not queued.
- One slot covers body reading, signing, retries, buffered-route buffering, and complete response streaming. Signing retries stay inside the same slot. The slot is released exactly once on success, error, or client disconnect.

The limiter does not cache responses, coalesce requests, or join duplicate requests. Session affinity is unchanged.

## Model rewrites

Both routes map every Claude model in a `POST /v1/messages` JSON body:

| Input | Upstream model |
| --- | --- |
| `claude-opus-*` | `glm-5.4` |
| `claude-sonnet-*` | `glm-5.3` |
| Other `claude-*` names | `glm-5.3-flash` |

Non-Claude models pass through byte-for-byte. On the streaming route, bodies above the 8 MiB replay cap are not rewritten. Debug logs show `model <from> -> <to>`.

The paths `/messages` and `/buffered/messages` normalize to `/v1/messages` for clients that append only `/messages`.

## Authentication and headers

Every request must present the client key from `ZPROXY_KEY` as `x-api-key`, falling back to `Authorization: Bearer`. The comparison hashes both values and uses a timing-safe compare. A missing or wrong key returns `401` with `{"error":"missing or invalid ZPROXY_KEY"}` before any body read.

The source allowlist runs before authentication and before `OPTIONS`. Only `req.socket.remoteAddress` counts; `X-Forwarded-For` and `CF-Connecting-IP` are ignored. Sources outside the allowlist get `403` with `{"error":"source not allowed"}`. The default allowlist is `127.0.0.0/8`, `::1/128`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `fe80::/10`, `fc00::/7`, and `100.64.0.0/10`; `ZPROXY_ALLOW_CIDRS` replaces it. The listener has no TLS. A tunnel in front of the listener collapses every client to one source address.

The upstream credential comes only from the server-held `ZCODE_API_KEY`, parsed at startup as a coding-plan key (`<id>.<secret>`) or a project-access JWT with `token_use=project_access` and an `api_key` claim. Client credentials and cookies are never forwarded. A missing key, a malformed key, or an invalid `ZPROXY_ALLOW_CIDRS` exits startup before listening.

Identity is replaced wholesale. Only `content-type`, `accept`, and `anthropic-version` pass through from the caller. Inbound session-named headers are consumed for affinity and dropped. `anthropic-beta` is dropped and never synthesized because unexpected beta values can route GLM-5.4 requests to an overloaded response. Caching and tools remain in the request body.

Other upstream statuses and bodies pass through. Unexpected proxy errors return `500`.

## Session affinity

1. The first inbound header whose lowercase name contains `session` wins. A UUID is kept verbatim; another value maps to a stable UUID. The cache is capped at 1,000 values and cleared wholesale when full.
2. Without a session header, the session is deterministic from the client source address and the server-held upstream key. Reconnects and proxy restarts keep the same session. Clients sharing an address share a session.
3. Out-of-band helpers without client identity use a sticky per-key session. `ZCODE_SESSION_TTL_MS` sets its idle TTL; `0` rotates every request.

The proxy always supplies an upstream session for normal requests.

## Signing and retries

The default `auto` mode checks `GET https://zcode.z.ai/api/v1/agent/configs` for `data.codingPlanSignature.enable`. A well-formed verdict is cached per key for one hour. Transport, HTTP, JSON, and envelope failures read as unknown and are not cached.

- Gate disabled or unknown: send unsigned.
- `ZCODE_SIGNING=always`: skip the gate and sign every request.
- `ZCODE_SIGNING=never`: skip the signing ladder.
- Handshake or signing failure: degrade to unsigned; never fail the caller for signing alone.
- Signing keys are cached for the server-held upstream key for one hour. The first signed request performs the handshake.
- The signature covers key ID, timestamp, client version, session, and nonce. It does not cover the body or path.

A gateway `401` carrying exactly `VERIFY_SIGNATURE_INVALID` or `VERIFY_APIKEY_EXPIRED` evicts the signing key and retries once after a new handshake. A second consecutive verification failure permanently bypasses signing for that key until proxy restart, then makes one final unsigned attempt. Other `401` responses evict and retry once before surfacing to the caller.

## Balance polling

Polling starts when `ZCODE_API_KEY` is set or the linked desktop app credential store is readable. It runs once at startup and every 30 minutes. The timer is unref'd.

Two independent sources are checked:

- Coding-plan quota windows from `https://api.z.ai/api/monitor/usage/quota/limit`, authenticated with `ZCODE_API_KEY`.
- Start Plan balance from `https://zcode.z.ai/api/v1/zcode-plan/billing/balance`, authenticated with the linked app's decrypted OAuth token and device ID.

The app credential store and telemetry state are re-read on every poll. `ZCODE_CREDENTIAL_SECRET` overrides the machine-bound decryption secret. One line prints only when a value changes. A failed source contributes no segment; only failure of both enabled sources prints an error.

## Startup contract

Before touching the port, the proxy scans the installed ZCode bundle for pinned protocol constants: KDF/HKDF/HMAC labels, handshake path and fields, project-access claim, verification reasons, gate and balance paths, gateway bases, and signing header names. Power-of-work values are bare minified numbers and are not checked.

A missing or unreadable bundle skips the check with a warning. Missing constants abort startup unless `--ignore-contract` or `ZCODE_IGNORE_CONTRACT=1` is set.

## Diagnostics

`npm run zcode:debug` prints the bundle path, app version, and contract result. Without `ZCODE_API_KEY`, it skips gateway probes.

- `--signed` runs the gate, handshake, and request-signing ladder.
- `--non-stream` sends `stream:false` explicitly.
- Positional base URLs replace the default probe targets.

Each probe uses an 8-token diagnostic body and prints status, signing outcome, and a short response head. The credential is never printed.

## Safety

- The listener requires `ZPROXY_KEY` and an allowlisted source on every bind address. Prefer loopback or a trusted LAN.
- Startup forcibly terminates an existing listener on the chosen port.
- Balance polling reads the desktop app's local credential store. Do not expose or commit its contents.
- Capture tooling can mutate desktop provider caches and weaken TLS verification. Read `zcode-capture.md` before using it.
