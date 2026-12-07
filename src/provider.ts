/**
 * The seam between the shared HTTP listener and one gateway protocol.
 *
 * A provider owns everything protocol-specific: authentication, routing,
 * request bodies, models, eligibility, upstream calls, streaming, and session
 * identity. The listener only creates the server and guards the request entry
 * point.
 */

import http from "node:http";

export interface Provider {
  id: string;
  handle(req: http.IncomingMessage, res: http.ServerResponse): void | Promise<void>;
}

function sendTopLevelError(res: http.ServerResponse, err: unknown): void {
  if (res.destroyed) return;
  if (res.headersSent) {
    res.destroy(err instanceof Error ? err : new Error(String(err)));
    return;
  }
  res.writeHead(500, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
}

/**
 * The shared listener. Each provider handles its own request lifecycle, so
 * only an exception that escapes `handle` becomes a top-level 500 here.
 */
export function createProviderServer(provider: Provider): http.Server {
  return http.createServer((req, res) => {
    try {
      const pending = provider.handle(req, res);
      if (pending) pending.catch((err: unknown) => sendTopLevelError(res, err));
    } catch (err) {
      sendTopLevelError(res, err);
    }
  });
}
