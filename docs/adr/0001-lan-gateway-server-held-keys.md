# LAN gateway with server-held provider keys

zproxy shares paid coding-plan subscriptions with a few trusted clients on a LAN. It holds the provider credentials and accepts one client key; it is not a public gateway.

**Upstream credentials are server-held.** The proxy reads the ZCode and OpenCode subscription credentials from its environment and uses them upstream. Clients authenticate with one proxy key; per-request upstream credentials are not accepted. Rejected alternative: keep per-request credentials and hide only the OpenCode key — two auth models and the ZCode key stays exposed.

**The proxy is LAN-only plain HTTP.** It binds all interfaces but accepts only source addresses in the configured allowlist. The default covers loopback, RFC 1918, link-local, IPv6 ULA, and CGNAT/Tailscale ranges. It trusts only the socket address, never forwarded headers, and keys per-IP admission on that address. There is no TLS. Rejected alternatives: TLS termination or a tunnel (more setup, and a reverse proxy hides the real client address); trusting forwarded headers (spoofable without a trusted terminator).

A tunnel or reverse proxy in front collapses every client to one source address; remote access needs WireGuard/Tailscale. LAN sniffers can see the client key and prompts. Clients migrate to the proxy key.
