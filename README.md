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

The entry point checks for an existing TCP listener on the chosen port and forcibly terminates its PID with `taskkill /F`. Use an unused port. The proxy has no caller authentication on any bind address. Keep it on loopback unless every client that can reach the listener is trusted.

## Windows launchers

Double-click `start_zcode.vbs` to start `start_zcode.cmd` relative to the repository without opening a visible window. The CMD changes to its own directory, runs `npm run zcode 0.0.0.0:8888`, and waits 15 seconds after the proxy exits.

The launcher binds all IPv4 interfaces, not loopback. The proxy has no caller authentication, so use it only on a trusted network. Startup also forcibly terminates any existing listener on port 8888.

## Environment

| Variable | Behavior |
| --- | --- |
| `ZCODE_API_KEY` | Credential for `zcode:debug` and balance polling. Inbound proxy requests still supply their own key per request. Never printed. |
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

Use an existing credential without echoing it:

```powershell
curl.exe -N http://127.0.0.1:8787/v1/messages `
  -H "content-type: application/json" `
  -H "anthropic-version: 2023-06-01" `
  -H "x-api-key: $env:ZCODE_API_KEY" `
  -d '{"model":"claude-sonnet-4-5","max_tokens":8,"stream":true,"messages":[{"role":"user","content":"say ok"}]}'
```

Use `http://127.0.0.1:8787/buffered/v1/messages` for the buffered route. It forces `stream:false`, waits for the complete reply, and replays it as SSE. Both routes accept `x-api-key` or an `Authorization: Bearer` credential.

## Checks

```powershell
npm test
npm run type-check
npm run type-check:scripts
```

See [the local proxy guide](agent_docs/zcode-local-proxy.md) for routes, model rewrites, signing, retries, and session behavior. See [the capture guide](agent_docs/zcode-capture.md) before running capture tooling.

## Safety

- **Unauthenticated bind:** any client that can reach the listener can submit requests. Prefer `127.0.0.1`. Do not expose the proxy to an untrusted network.
- **Listener termination:** startup forcibly kills the process already listening on the selected port. Confirm that the port is unused.
- **Capture sensitivity:** captures can contain account identifiers. `--with-body` stores full prompts and other chat content. `.zcode-capture/` is ignored and must never be committed.
- **MITM TLS risk:** capture MITM mode generates a local CA, can install it in the CurrentUser root store, disables Node TLS verification, and launches Chromium with certificate errors ignored. Use only on an isolated trusted machine, and remove the CA and captured keys afterward.
