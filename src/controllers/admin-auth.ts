import crypto from "node:crypto";
import {
  ADMIN_SESSION_COOKIE,
  isAdminAuthenticated,
  revokeCurrentAdminCookie,
} from "../auth/auth";
import { signToken } from "../auth/crypto";
import { jsonResponse, type PendingCookie } from "../http/response";
import { checkRateLimit } from "../security/rate-limit";
import { getClientIp, verifySameOrigin } from "../security/security";

function safeCompare(a: string, b: string): boolean {
  const hashA = crypto.createHash("sha256").update(a, "utf8").digest();
  const hashB = crypto.createHash("sha256").update(b, "utf8").digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

function shouldUseSecureCookie(request: Request): boolean {
  if (process.env.NODE_ENV === "production") return true;
  const proto = request.headers.get("x-forwarded-proto");
  return proto === "https" || request.url.startsWith("https://");
}

export async function GET(request: Request): Promise<Response> {
  const pendingCookies: PendingCookie[] = [];
  const authenticated = await isAdminAuthenticated(request, pendingCookies);
  return jsonResponse(
    { authenticated },
    { headers: { "Cache-Control": "no-store" } },
    pendingCookies
  );
}

export async function POST(request: Request): Promise<Response> {
  if (!verifySameOrigin(request)) {
    return jsonResponse({ error: "Forbidden origin." }, { status: 403 });
  }

  const ip = getClientIp(request);
  const rl = checkRateLimit(`admin-auth:${ip}`, 5, 15 * 60 * 1000);
  if (!rl.allowed) {
    return jsonResponse(
      { error: "Too many authentication attempts. Please try again later." },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSeconds) } }
    );
  }

  try {
    const body = (await request.json().catch(() => null)) as {
      passcode?: unknown;
    } | null;
    const expected = process.env.ADMIN_SECRET?.trim();

    if (!expected || expected.length < 12) {
      return jsonResponse(
        { error: "Administrator authentication is not configured." },
        { status: 503 }
      );
    }

    const passcode =
      typeof body?.passcode === "string" ? body.passcode.trim() : "";

    if (!passcode || !safeCompare(passcode, expected)) {
      return jsonResponse(
        { error: "Invalid administrator credentials." },
        { status: 401 }
      );
    }

    const token = await signToken({ role: "admin" }, "admin_session", 60 * 60 * 4);
    return jsonResponse({ ok: true }, {}, [
      {
        name: ADMIN_SESSION_COOKIE,
        value: token,
        options: {
          httpOnly: true,
          sameSite: "lax",
          secure: shouldUseSecureCookie(request),
          path: "/",
          maxAge: 60 * 60 * 4,
        },
      },
    ]);
  } catch {
    return jsonResponse({ error: "Invalid request." }, { status: 400 });
  }
}

export async function DELETE(request: Request): Promise<Response> {
  if (!verifySameOrigin(request)) {
    return jsonResponse({ error: "Forbidden origin." }, { status: 403 });
  }
  await revokeCurrentAdminCookie(request);
  return jsonResponse({ ok: true }, {}, [
    {
      name: ADMIN_SESSION_COOKIE,
      value: "",
      options: {
        httpOnly: true,
        sameSite: "lax",
        secure: shouldUseSecureCookie(request),
        path: "/",
        maxAge: 0,
      },
    },
  ]);
}
