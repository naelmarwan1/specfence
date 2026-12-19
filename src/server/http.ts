import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import { createServer as createHttpServer, type IncomingMessage, type Server as HttpServer, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import type { Server } from "@modelcontextprotocol/sdk/server/index.js";
import type { Limits } from "../policy/policy.js";
import { Budget, createServer, RateBucket, type Fence } from "./server.js";

export const DEFAULT_MAX_SESSIONS = 10;
export const MIN_TOKEN_LENGTH = 32;
const LOOPBACK = ["localhost", "127.0.0.1", "[::1]"];

export interface HttpOptions {
  host: string; // the interface to bind; loopback by default
  port: number; // 0 picks a free port
  token: string; // every request must carry "Authorization: Bearer <token>"
}

export interface HttpFence {
  server: HttpServer;
  url: string; // the MCP endpoint
  close(): Promise<void>;
}

/** Builds one session's MCP server around its own budget; bind() hands it the session id once initialize is handled. */
export type Opener = (budget: Budget) => { server: Server; bind(session: string): void };

/** The Opener for an OpenAPI fence. */
export const openFence =
  (base: Fence): Opener =>
  (budget) => {
    const fence: Fence = { ...base, budget };
    return { server: createServer(fence), bind: (id) => (fence.session = id) };
  };

export const isLoopback = (host: string) => LOOPBACK.includes(host) || host === "::1" || /^127\./.test(host);

/**
 * Serves the fence over MCP Streamable HTTP at /mcp. Before a request reaches the MCP transport it must name an allowed
 * Host (DNS rebinding), come from no browser origin or an allowed one, and carry the client token. Each MCP session gets
 * its own fence: its own max_calls_per_session count and audit session id. The rate limit is shared, and the process
 * accepts at most limits.max_sessions sessions in its lifetime, so opening sessions can't multiply the budget.
 */
export async function serveHttp(open: Opener, limits: Limits, opts: HttpOptions): Promise<HttpFence> {
  if (opts.token.length < MIN_TOKEN_LENGTH) throw new Error(`the client token must be at least ${MIN_TOKEN_LENGTH} characters`);
  const want = digest(`Bearer ${opts.token}`);
  const maxSessions = limits.max_sessions ?? DEFAULT_MAX_SESSIONS;
  const rate = new RateBucket(limits.requests_per_minute);
  const sessions = new Map<string, StreamableHTTPServerTransport>();
  let started = 0;
  let pending = 0;
  let allowedHosts: string[] = [];

  const handle = async (req: IncomingMessage, res: ServerResponse) => {
    if (!allowedHosts.includes(String(req.headers.host).toLowerCase()))
      return reject(res, 403, "host_not_allowed", "the Host header names no address this server listens on");
    const origin = req.headers.origin;
    if (origin !== undefined && !allowedHosts.some((h) => origin.toLowerCase() === `http://${h}`))
      return reject(res, 403, "origin_not_allowed", "requests from browser pages on other origins are refused");
    if (!timingSafeEqual(digest(String(req.headers.authorization ?? "")), want))
      return reject(res, 401, "unauthorized", "send Authorization: Bearer <SPECFENCE_TOKEN>", { "www-authenticate": "Bearer" });
    if (new URL(req.url ?? "/", "http://x").pathname !== "/mcp") return reject(res, 404, "not_found", "the MCP endpoint is /mcp");

    const id = req.headers["mcp-session-id"];
    if (typeof id === "string") {
      const transport = sessions.get(id);
      if (!transport) return reject(res, 404, "unknown_session", "no such session: start a new one");
      return transport.handleRequest(req, res);
    }
    if (req.method !== "POST") return reject(res, 400, "no_session", "send an initialize request first");
    if (started + pending >= maxSessions)
      return reject(res, 429, "session_limit", `this server has accepted all ${maxSessions} sessions it will: restart specfence or raise limits.max_sessions`);

    // The session id exists only once initialize is handled; calls read it when they're audited.
    const opened = open(new Budget(limits, undefined, rate));
    let session: string | undefined;
    const transport: StreamableHTTPServerTransport = new StreamableHTTPServerTransport({
      sessionIdGenerator: randomUUID,
      onsessioninitialized: (sid) => {
        started++;
        session = sid;
        opened.bind(sid);
        sessions.set(sid, transport);
      },
    });
    transport.onclose = () => {
      if (session) sessions.delete(session);
    };
    pending++;
    try {
      await opened.server.connect(transport);
      await transport.handleRequest(req, res);
    } finally {
      pending--;
    }
  };

  const server = createHttpServer((req, res) => {
    handle(req, res).catch((e) => {
      if (!res.headersSent) reject(res, 500, "internal_error", (e as Error).message);
    });
  });
  await new Promise<void>((ok, fail) => {
    server.once("error", fail);
    server.listen(opts.port, opts.host, ok);
  });
  const port = (server.address() as AddressInfo).port;
  const bound = opts.host.includes(":") ? `[${opts.host}]` : opts.host;
  allowedHosts = [...new Set([...LOOPBACK, bound.toLowerCase()])].map((h) => `${h}:${port}`);
  return {
    server,
    url: `http://${bound}:${port}/mcp`,
    close: async () => {
      await Promise.all([...sessions.values()].map((t) => t.close()));
      await new Promise<void>((ok) => server.close(() => ok()));
    },
  };
}

const digest = (s: string) => createHash("sha256").update(s).digest();

function reject(res: ServerResponse, status: number, error: string, reason: string, headers: Record<string, string> = {}): void {
  res.writeHead(status, { "content-type": "application/json", ...headers });
  res.end(JSON.stringify({ jsonrpc: "2.0", error: { code: -32000, message: `${error}: ${reason}` }, id: null }));
}
