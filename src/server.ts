import fs from "node:fs";
import http, { type IncomingMessage, type ServerResponse } from "node:http";
import path from "node:path";
import * as adminAuth from "./controllers/admin-auth";
import * as adminExport from "./controllers/admin-export";
import * as adminOverview from "./controllers/admin-overview";
import * as authCallback from "./controllers/auth-callback";
import * as authSession from "./controllers/auth-session";
import { handleBootstrapGet } from "./controllers/bootstrap";
import * as filesDownload from "./controllers/files-download";
import * as paymentsManual from "./controllers/payments-manual";
import * as paymentsRazorpay from "./controllers/payments-razorpay";
import * as queries from "./controllers/queries";
import * as razorpayWebhook from "./controllers/razorpay-webhook";
import * as superAdmin from "./controllers/super-admin";
import * as e2ee from "./controllers/e2ee";
import * as teams from "./controllers/teams";
import { isSupabaseConfigured } from "./db/config";
import { jsonResponse } from "./http/response";
import { resolveCorsOrigin } from "./security/security";

const MAX_UPLOAD_BODY_BYTES = 28 * 1024 * 1024; // 28 MB (25 MB file + multipart boundary overhead)
const MAX_JSON_BODY_BYTES = 1024 * 1024; // 1 MB

function loadLocalEnvFallback(): void {
  for (const filename of [".env.local", ".env"]) {
    const filePath = path.join(process.cwd(), filename);
    if (!fs.existsSync(filePath)) continue;
    try {
      const content = fs.readFileSync(filePath, "utf8");
      for (const rawLine of content.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line || line.startsWith("#")) continue;
        const eqIdx = line.indexOf("=");
        if (eqIdx === -1) continue;
        const key = line.slice(0, eqIdx).trim();
        let val = line.slice(eqIdx + 1).trim();
        if (
          (val.startsWith('"') && val.endsWith('"')) ||
          (val.startsWith("'") && val.endsWith("'"))
        ) {
          val = val.slice(1, -1);
        }
        if (key && process.env[key] === undefined) {
          process.env[key] = val;
        }
      }
    } catch {
      // Ignore unreadable local env files
    }
  }
}

function applySecurityAndCorsHeaders(
  request: Request,
  response: Response
): Response {
  const headers = new Headers(response.headers);
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("X-Frame-Options", "DENY");
  headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
  headers.set(
    "Permissions-Policy",
    "camera=(), microphone=(), geolocation=(), interest-cohort=()"
  );

  const corsOrigin = resolveCorsOrigin(request);
  if (corsOrigin) {
    headers.set("Access-Control-Allow-Origin", corsOrigin);
    headers.set("Access-Control-Allow-Credentials", "true");
    headers.set(
      "Access-Control-Allow-Methods",
      "GET, POST, PATCH, DELETE, OPTIONS"
    );
    headers.set(
      "Access-Control-Allow-Headers",
      "Content-Type, Authorization, X-Requested-With"
    );
    headers.append("Vary", "Origin");
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

export async function handleBackendRequest(request: Request): Promise<Response> {
  const method = request.method.toUpperCase();
  const { pathname } = new URL(request.url);
  const normalizedPath =
    pathname.length > 1 ? pathname.replace(/\/+$/, "") : pathname;

  if (method === "OPTIONS") {
    const preflight = new Response(null, { status: 204 });
    return applySecurityAndCorsHeaders(request, preflight);
  }

  let response: Response;

  if (normalizedPath === "/health" && method === "GET") {
    response = jsonResponse(
      {
        status: "ok",
        service: "genesis-27-backend",
        supabaseConfigured: isSupabaseConfigured(),
        timestamp: new Date().toISOString(),
      },
      { headers: { "Cache-Control": "no-store" } }
    );
  } else if (normalizedPath === "/api/bootstrap" && method === "GET") {
    response = await handleBootstrapGet(request);
  } else if (normalizedPath === "/api/auth/session") {
    if (method === "GET") response = await authSession.GET(request);
    else if (method === "POST") response = await authSession.POST(request);
    else if (method === "DELETE") response = await authSession.DELETE(request);
    else response = jsonResponse({ error: "Method not allowed" }, { status: 405 });
  } else if (
    (normalizedPath === "/api/auth/callback" || normalizedPath === "/auth/callback") &&
    method === "GET"
  ) {
    response = await authCallback.GET(request);
  } else if (normalizedPath === "/api/admin/auth") {
    if (method === "GET") response = await adminAuth.GET(request);
    else if (method === "POST") response = await adminAuth.POST(request);
    else if (method === "DELETE") response = await adminAuth.DELETE(request);
    else response = jsonResponse({ error: "Method not allowed" }, { status: 405 });
  } else if (normalizedPath === "/api/admin/export" && method === "GET") {
    response = await adminExport.GET(request);
  } else if (normalizedPath === "/api/admin/overview") {
    if (method === "GET") response = await adminOverview.GET(request);
    else if (method === "PATCH") response = await adminOverview.PATCH(request);
    else response = jsonResponse({ error: "Method not allowed" }, { status: 405 });
  } else if (normalizedPath === "/api/teams") {
    if (method === "GET") response = await teams.GET(request);
    else if (method === "POST") response = await teams.POST(request);
    else response = jsonResponse({ error: "Method not allowed" }, { status: 405 });
  } else if (normalizedPath === "/api/payments/manual" && method === "POST") {
    response = await paymentsManual.POST(request);
  } else if (normalizedPath === "/api/payments/razorpay/order" && method === "POST") {
    response = await paymentsRazorpay.createOrder(request);
  } else if (normalizedPath === "/api/payments/razorpay/verify" && method === "POST") {
    response = await paymentsRazorpay.verifyPayment(request);
  } else if (normalizedPath === "/api/queries" && method === "POST") {
    response = await queries.POST(request);
  } else if (normalizedPath === "/api/files/download" && method === "GET") {
    response = await filesDownload.GET(request);
  } else if (normalizedPath === "/api/webhooks/razorpay" && method === "POST") {
    response = await razorpayWebhook.handleRazorpayWebhook(request);
  } else if (normalizedPath === "/api/super-admin/overview" && method === "GET") {
    response = await superAdmin.handleSuperAdminOverview(request);
  } else if (normalizedPath === "/api/super-admin/users" && method === "PATCH") {
    response = await superAdmin.handleSuperAdminUsers(request);
  } else if (normalizedPath === "/api/super-admin/transactions" && method === "PATCH") {
    response = await superAdmin.handleSuperAdminTransactions(request);
  } else if (normalizedPath === "/api/super-admin/website" && method === "PATCH") {
    response = await superAdmin.handleSuperAdminWebsite(request);
  } else if (normalizedPath === "/api/e2ee/keys" && (method === "GET" || method === "POST")) {
    response = await e2ee.handleE2eeKeys(request);
  } else if (normalizedPath === "/api/e2ee/messages" && (method === "GET" || method === "POST")) {
    response = await e2ee.handleE2eeMessages(request);
  } else {
    response = jsonResponse({ error: "Not found" }, { status: 404 });
  }

  return applySecurityAndCorsHeaders(request, response);
}

async function readIncomingBody(
  req: IncomingMessage,
  maxBytes: number
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;

    req.on("data", (chunk: Buffer) => {
      total += chunk.length;
      if (total > maxBytes) {
        req.destroy();
        reject(new Error("PAYLOAD_TOO_LARGE"));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", (err) => reject(err));
  });
}

async function toWebRequest(req: IncomingMessage): Promise<Request> {
  const proto =
    (req.headers["x-forwarded-proto"] as string | undefined)
      ?.split(",")[0]
      ?.trim() || "http";
  const host =
    (req.headers["x-forwarded-host"] as string | undefined)
      ?.split(",")[0]
      ?.trim() ||
    req.headers.host ||
    "localhost:8080";
  const url = `${proto}://${host}${req.url || "/"}`;
  const method = (req.method || "GET").toUpperCase();

  const headers = new Headers();
  for (const [key, value] of Object.entries(req.headers)) {
    if (value === undefined) continue;
    if (Array.isArray(value)) {
      for (const item of value) headers.append(key, item);
    } else {
      headers.set(key, value);
    }
  }

  if (method === "GET" || method === "HEAD" || method === "OPTIONS") {
    return new Request(url, { method, headers });
  }

  const maxBytes = (req.url || "").startsWith("/api/teams")
    ? MAX_UPLOAD_BODY_BYTES
    : MAX_JSON_BODY_BYTES;
  const bodyBuffer = await readIncomingBody(req, maxBytes);
  return new Request(url, {
    method,
    headers,
    body: new Uint8Array(bodyBuffer),
  });
}

async function sendWebResponse(
  res: ServerResponse,
  webRes: Response
): Promise<void> {
  const setCookies =
    typeof webRes.headers.getSetCookie === "function"
      ? webRes.headers.getSetCookie()
      : [];

  const outgoingHeaders: Record<string, string | string[]> = {};
  webRes.headers.forEach((value, key) => {
    if (key.toLowerCase() === "set-cookie") return;
    outgoingHeaders[key] = value;
  });
  if (setCookies.length > 0) {
    outgoingHeaders["set-cookie"] = setCookies;
  }

  res.writeHead(webRes.status, outgoingHeaders);
  if (!webRes.body) {
    res.end();
    return;
  }

  const arrayBuffer = await webRes.arrayBuffer();
  res.end(Buffer.from(arrayBuffer));
}

if (require.main === module) {
  loadLocalEnvFallback();

  const port = Number(process.env.PORT || 8080);
  const host = process.env.HOST || "0.0.0.0";

  const server = http.createServer(async (req, res) => {
    try {
      const webReq = await toWebRequest(req);
      const webRes = await handleBackendRequest(webReq);
      await sendWebResponse(res, webRes);
    } catch (error) {
      if (error instanceof Error && error.message === "PAYLOAD_TOO_LARGE") {
        res.writeHead(413, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ error: "Payload exceeds maximum allowed size." }));
        return;
      }
      res.writeHead(500, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ error: "Internal server error." }));
    }
  });

  server.requestTimeout = 30_000;
  server.headersTimeout = 15_000;
  server.keepAliveTimeout = 65_000;

  process.on("unhandledRejection", (reason) => {
    console.error("Unhandled promise rejection:", reason);
  });

  process.on("uncaughtException", (err) => {
    console.error("Uncaught exception:", err);
  });

  const shutdown = (signal: string) => {
    console.log(`Received ${signal}, closing HTTP server gracefully...`);
    server.close(() => {
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10_000).unref();
  };

  process.on("SIGTERM", () => shutdown("SIGTERM"));
  process.on("SIGINT", () => shutdown("SIGINT"));

  server.listen(port, host, () => {
    console.log(
      `GENESIS '27 Backend API listening on http://${host}:${port} (supabase=${isSupabaseConfigured()})`
    );
  });
}
