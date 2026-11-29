# ZCode request capture

Capture tooling runs the real ZCode desktop client against a local proxy and records its upstream requests. Use it to compare current client headers and routes with the identity headers in `src/zcode-headers.ts`.

Source snapshot: `llm-proxy` revision `3f7f0a6b8068dbb09758402cf4e7e88a2a8ee2f6`.

## Safety warnings

**Captures are sensitive.** Credential-bearing header values are redacted, but records can still contain account identifiers, session IDs, signatures, nonces, paths, and body metadata. `--with-body` stores full request bodies, including prompts and chat content. Treat every capture as private. Never commit `.zcode-capture/`, its CA private key, leaf private keys, or captures.

**MITM mode weakens TLS verification.** It generates a local CA, can install that CA in the CurrentUser root store, sets `NODE_TLS_REJECT_UNAUTHORIZED=0`, and launches Chromium with `--ignore-certificate-errors`. Anyone with the CA private key can impersonate TLS services for processes that trust it. Use MITM mode only on an isolated, trusted machine. Remove the installed CA and generated keys afterward.

Capture mode can also mutate desktop provider state. By default it seeds provider catalogs and clears refresh backoff files under `~/.zcode/v2/runtime/provider`. Close ZCode first and use `--keep-provider-cache` to skip those changes.

## Modes

| Mode | Traffic captured | TLS behavior |
| --- | --- | --- |
| `reverse` (default) | Calls to the configurable ZCode origin, including config, balance, and model requests | The app speaks plaintext HTTP to the loopback proxy. The proxy forwards to the HTTPS upstream. No local CA is needed. |
| `mitm` | Any HTTPS host reached through the proxy, including `api.z.ai` | The proxy terminates TLS with per-host leaf certificates and forwards decrypted HTTP/1.1 requests. |

Reverse mode sets `ZCODE_BASE_URL` and `ZCODE_ENDPOINT_ORIGIN` for the launched process tree. Start the app through the helper, or restart it from a shell with those variables, so the CLI child inherits them.

MITM mode sets `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, and loopback `NO_PROXY`. It also sets `NODE_USE_ENV_PROXY=1`, `NODE_EXTRA_CA_CERTS`, and `SSL_CERT_FILE` to the generated CA. Chromium receives `--proxy-server=http://127.0.0.1:<port>` and `--ignore-certificate-errors`.

## Usage

Requires Windows, Node.js 22 or newer, ZCode desktop, and OpenSSL on `PATH` for MITM mode.

```powershell
npm ci

# Reverse mode; launches ZCode.
npm run zcode:capture

# Run only the proxy and print the environment for a manual launch.
npm run zcode:capture -- --no-launch

# MITM mode; optionally install the CA for CurrentUser.
npm run zcode:capture -- --mitm
npm run zcode:capture -- --mitm --install-ca

# Compare the newest captured model request with proxy headers.
npm run zcode:capture -- --diff .zcode-capture/captures.jsonl
```

| Argument | Behavior |
| --- | --- |
| `--mitm` | Use HTTPS CONNECT interception instead of reverse mode. |
| `--no-launch` | Run the proxy without starting ZCode. |
| `--install-ca` | Install the MITM CA in `CurrentUser\Root` with `certutil`. |
| `--port <n>` | Listen port, `1-65535`. Default: `8899`. |
| `--upstream <url>` | Reverse-mode target. Default: `https://zcode.z.ai`. |
| `--out <file>` | JSONL capture path. Default: `.zcode-capture/captures.jsonl`. |
| `--with-body` | Store full request bodies. Default: body hash and parsed keys only. |
| `--keep-provider-cache` | Skip provider catalog seeding and refresh-backoff reset. |
| `--diff <file>` | Print a header diff for the newest captured `POST /v1/messages` request with a model. |

Send one model turn in ZCode, then stop the helper. The diff groups headers into missing from the proxy, extra in the proxy, and static value differences. Transport noise such as `host`, `content-length`, `accept-encoding`, and `sec-fetch-*` is ignored.

## Provider catalogs

Provider state is keyed by endpoint origin. A loopback reverse-proxy origin can create a fresh provider directory from an older packaged fallback. Its remote catalog refresh can also fail, leaving newer models absent from the picker even when captured model requests succeed.

Unless `--keep-provider-cache` is set, the helper:

- Copies each app version's newest `zcode-builtin.json` into older `endpoint-*` directories for that version.
- Clears `leaseUntil`, `nextEligibleAt`, and `failureCount` in every `zcode-builtin-refresh.json`.

These writes affect desktop provider state. A normal ZCode launch must have refreshed a newer catalog before one can be copied.

## Capture format

Each line is one JSON object containing mode, host, method, path, status, duration, request headers, body byte count, body SHA-256, parsed top-level keys, and model when available. `--with-body` adds the full body text.

`authorization`, `x-api-key`, `x-zcode-authorization`, `cookie`, and `set-cookie` values are replaced with `<redacted len=N>`. Signatures and nonces remain for header-shape comparison. Bodies larger than the 2 MiB logging cap are forwarded intact but only their buffered prefix contributes to the hash and parsed metadata; `reqBodyTruncated` marks this.

## Files

- Default log: `.zcode-capture/captures.jsonl`
- MITM CA and leaf files: `.zcode-capture/ca/`
- The whole directory is gitignored.

Reverse mode needs no CA. MITM mode supports HTTP/1.1 only, matching the client's Node fetch path. Delete generated CA material and captures when they are no longer needed.
