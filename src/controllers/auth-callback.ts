import { LOCAL_SESSION_COOKIE } from "../auth/auth";
import { consumeMagicJti, signToken, verifyToken } from "../auth/crypto";
import { isSupabaseConfigured } from "../db/config";
import { createSupabaseRequestClient } from "../db/supabase";
import { redirectResponse, type PendingCookie } from "../http/response";
import { sanitizeRedirectPath } from "../security/security";

function resolveFrontendOrigin(request: Request): string {
  const configured = process.env.FRONTEND_URL?.trim().replace(/\/+$/, "");
  if (configured && configured.startsWith("http")) {
    return configured;
  }
  const forwardedHost = request.headers.get("x-forwarded-host")?.split(",")[0]?.trim();
  const forwardedProto = request.headers.get("x-forwarded-proto")?.split(",")[0]?.trim();
  if (forwardedHost) {
    return `${forwardedProto || "https"}://${forwardedHost}`;
  }
  return new URL(request.url).origin;
}

export async function GET(request: Request): Promise<Response> {
  const reqUrl = new URL(request.url);
  const frontendOrigin = resolveFrontendOrigin(request);
  const nextPath = sanitizeRedirectPath(reqUrl.searchParams.get("next"), "/portal");
  const pendingCookies: PendingCookie[] = [];

  if (isSupabaseConfigured()) {
    const code = reqUrl.searchParams.get("code");
    if (code) {
      const supabase = createSupabaseRequestClient(request, pendingCookies);
      const { error } = await supabase.auth.exchangeCodeForSession(code);
      if (!error) {
        return redirectResponse(`${frontendOrigin}${nextPath}`, 307, pendingCookies);
      }
    }
    return redirectResponse(`${frontendOrigin}/?error=auth_callback_failed`);
  }

  if (process.env.NODE_ENV === "production") {
    return redirectResponse(`${frontendOrigin}/?error=auth_callback_unavailable`);
  }

  const token = reqUrl.searchParams.get("token");
  const payload = await verifyToken<{ sub: string; email: string }>(
    token,
    "magiclink"
  );
  if (!payload || !consumeMagicJti(payload.jti, payload.exp)) {
    return redirectResponse(
      `${frontendOrigin}/?error=invalid_or_expired_magic_link`
    );
  }

  const sessionToken = await signToken(
    { sub: payload.sub, email: payload.email, role: "participant" },
    "participant_session",
    60 * 60 * 24
  );

  return redirectResponse(`${frontendOrigin}${nextPath}`, 307, [
    {
      name: LOCAL_SESSION_COOKIE,
      value: sessionToken,
      options: {
        httpOnly: true,
        sameSite: "lax",
        secure: false,
        path: "/",
        maxAge: 60 * 60 * 24,
      },
    },
  ]);
}
