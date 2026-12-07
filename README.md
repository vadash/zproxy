# zproxy

Private, standalone Windows proxy for the ZCode coding-plan gateway. It accepts Anthropic-compatible requests on a local Node.js HTTP listener, rewrites Claude model names, applies ZCode identity headers, and runs the fail-open signing and retry ladder.

Source snapshot: `llm-proxy` revision `3f7f0a6b8068dbb09758402cf4e7e88a2a8ee2f6`. This repository has independent history and no upstream remote.

## Requirements and setup

- Windows
- Node.js 22 or newer
- ZCode desktop installation for bundle checks, app-version detection, and capture launching

```powershell
npm ci
```

No `.env` file is loaded. Set environment variables in the shell. Never commit credentials, captures, or generated CA keys.

## Commands

```powershell
# Start the streaming proxy on loopback.
npm run zcode 127.0.0.1:8787

# Print bundle/app-version checks; probe only when ZCODE_API_KEY is set.
npm run zcode:debug
npm run zcode:debug -- --signed --non-stream

# Capture real desktop-client requests. This can launch ZCode by default.
npm run zcode:capture -- --no-launch
```

`npm run zcode` requires exactly one `IP:PORT` argument. `--ignore-contract` may appear anywhere. Bracketed IPv6 literals such as `[::]:8787` are accepted.

The entry point checks for an existing TCP listener on the chosen port and forcibly terminates its PID with `taskkill /F`. Use an unused port. Every request must present `ZPROXY_KEY`, and the listener accepts only sources inside `ZPROXY_ALLOW_CIDRS`. The listener has no TLS. Keep it on loopback or a trusted LAN.

## Windows launchers

Double-click `start_zcode.vbs` to start `start_zcode.cmd` relative to the repository without opening a visible window. The CMD changes to its own directory, runs `npm run zcode 0.0.0.0:8888`, and waits 15 seconds after the proxy exits.

The launcher binds all IPv4 interfaces, not loopback. Set `ZPROXY_KEY`, `ZCODE_API_KEY`, and `ZPROXY_ALLOW_CIDRS` in the environment before starting it, and use it only on a trusted network. Startup also forcibly terminates any existing listener on port 8888.

## Environment

| Variable | Behavior |
| --- | --- |
| `ZCODE_API_KEY` | Required server-held upstream credential: a coding-plan key (`<id>.<secret>`) or a project-access token. Used for gateway requests, signing, `zcode:debug`, and balance polling. Never printed. |
| `ZPROXY_KEY` | Required client key, at least 16 characters. Clients send it as `x-api-key` or `Authorization: Bearer`. Never printed. |
| `ZPROXY_ALLOW_CIDRS` | Comma-separated CIDRs that replace the default source allowlist. |
| `ZCODE_GATEWAY_BASE` | Proxy upstream base. Default: `https://zcode.z.ai/api/v1/ultra/anthropic`. |
| `ZCODE_EXE_PATH` | ZCode executable used for app-version detection and capture launching. Default: `%LOCALAPPDATA%\Programs\ZCode\ZCode.exe`. |
| `ZCODE_BUNDLE_PATH` | Bundle checked at proxy startup. Default: `%LOCALAPPDATA%\Programs\ZCode\resources\glm\zcode.cjs`. |
| `ZCODE_IGNORE_CONTRACT` | `1` starts despite missing pinned bundle constants. |
| `ZCODE_SIGNING` | `auto` (default), `always`/`force`, or `never`/`off`. Controls the per-key feature gate and signing ladder. |
| `ZCODE_SESSION_TTL_MS` | Idle TTL for sticky helper sessions. Default: two hours; `0` rotates every request. |
| `ZCODE_LOG` | `state` (default), `debug`/`1`/`all`, or `off`/`0`/`silent`. Diagnostics go to stderr. |
| `ZCODE_CREDENTIAL_SECRET` | Optional secret for decrypting the linked desktop app's credential store. |
| `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` | Outbound proxy settings. The proxy entry point re-execs once with `NODE_USE_ENV_PROXY=1` when needed. Lowercase variants are also recognized. |
| `NO_PROXY` | Honored by Node's environment-proxy support. |
| `ZCODE_BASE_URL`, `ZCODE_ENDPOINT_ORIGIN` | Set by reverse capture mode for the launched app. |
| `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `NODE_TLS_REJECT_UNAUTHORIZED` | Set by MITM capture mode. These weaken TLS verification; see the capture safety warning. |

## Loopback requests

A request without a credential returns `401`:

```powershell
curl.exe -i http://127.0.0.1:8787/v1/messages `
  -H "content-type: application/json" `
  -d '{"model":"claude-sonnet-4-5","max_tokens":8,"messages":[{"role":"user","content":"say ok"}]}'
```

Use the client key without echoing it:

```powershell
curl.exe -N http://127.0.0.1:8787/v1/messages `
  -H "content-type: application/json" `
  -H "anthropic-version: 2023-06-01" `
  -H "x-api-key: $env:ZPROXY_KEY" `
  -d '{"model":"claude-sonnet-4-5","max_tokens":8,"stream":true,"messages":[{"role":"user","content":"say ok"}]}'
```

Use `http://127.0.0.1:8787/buffered/v1/messages` for the buffered route. It forces `stream:false`, waits for the complete reply, and replays it as SSE. Both routes accept the client key as `x-api-key` or as `Authorization: Bearer`. The server sends only the server-held `ZCODE_API_KEY` upstream.

## OpenCode Go

`npm run opencode 0.0.0.0:8899` starts the OpenAI-compatible OpenCode Go gateway. It requires exactly one `IP:PORT` argument. The client base URL is `http://<bind>/v1`. `POST /v1/chat/completions` streams SSE only (`stream: true` is required), and `GET /v1/models` lists the two served model ids.

| Model | Notes |
| --- | --- |
| `deepseek-v4.1-flash` | Denied Mon-Fri 01:00-04:00 and 06:00-10:00 UTC (peak hours). |
| `muse-spark-1.3-contributor` | Served 24/7, subject to quota. |

| Variable | Behavior |
| --- | --- |
| `OPENCODE_API_KEY` | Required server-side opencode.ai key. It is used as the upstream bearer token and is never printed. |
| `ZPROXY_KEY` | Required client key, at least 16 characters. Clients send `Authorization: Bearer <ZPROXY_KEY>`. |
| `ZPROXY_ALLOW_CIDRS` | Comma-separated CIDRs that replace the default allowlist. |
| `OPENCODE_USER_AGENT` | Upstream User-Agent override. Otherwise `omp --version` when it matches `omp/<token>`, then `omp/19.4.8`. |
| `OPENCODE_UPSTREAM_BASE` | Upstream base. Default: `https://opencode.ai/inference/go`. |
| `OPENCODE_USAGE_URL` | Usage endpoint override. Default: `https://opencode.ai/inference/go/v1/usage`. |
| `OPENCODE_LOG` | `state` (default), `debug`/`1`/`all`, or `off`/`0`/`silent`. Diagnostics go to stderr. |

Client credentials are not forwarded. The proxy sends only the server-held `OPENCODE_API_KEY`, a mapped `x-opencode-session`, the resolved User-Agent, and fixed content headers. Request bodies are limited to 32 MiB and forwarded as exact bytes.

The proxy polls the usage endpoint at startup (one success is required), every 300 seconds, and five seconds after each completed generation. A snapshot older than 600 seconds makes generation admission unavailable. Admission is refused when the rolling or weekly meter is at least 75 percent, or the monthly meter is at the declining ceiling (100 minus three points per remaining day, clamped to 50-100). Peak and quota denials return 429 with `Retry-After`; an unavailable quota returns 503. Concurrency is capped at five active generations globally and two per client IP, returning 409 with `reason` set to `per_ip` or `global`. A slot is held from admission until the response ends or the client disconnects. Use a blocking orchestrator: finish a generation before spawning subagents. A streaming orchestrator plus two subagents already holds three slots.

The listener is LAN only and has no TLS. The allowlist checks the TCP peer address before authentication and never trusts `X-Forwarded-For` or `CF-Connecting-IP`. The default allowlist covers loopback plus `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`, `127.0.0.0/8`, `::1/128`, `fe80::/10`, and `fc00::/7`. A tunnel in front of the listener collapses every client to one source address.

## Checks

```powershell
npm test
npm run type-check
npm run type-check:scripts
```

See [the local proxy guide](agent_docs/zcode-local-proxy.md) for routes, model rewrites, signing, retries, and session behavior. See [the capture guide](agent_docs/zcode-capture.md) before running capture tooling.

## Safety

- **LAN bind:** every client must present `ZPROXY_KEY`, and the source allowlist must admit its address. Prefer `127.0.0.1` or a trusted LAN. Do not expose the proxy to an untrusted network.
- **Listener termination:** startup forcibly kills the process already listening on the selected port. Confirm that the port is unused.
- **Capture sensitivity:** captures can contain account identifiers. `--with-body` stores full prompts and other chat content. `.zcode-capture/` is ignored and must never be committed.
- **MITM TLS risk:** capture MITM mode generates a local CA, can install it in the CurrentUser root store, disables Node TLS verification, and launches Chromium with certificate errors ignored. Use only on an isolated trusted machine, and remove the CA and captured keys afterward.
