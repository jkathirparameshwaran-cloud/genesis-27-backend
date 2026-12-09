import { revokeTokenJti, verifyToken } from "../auth/crypto";
import { getCookie } from "../http/cookies";
import type { PendingCookie } from "../http/response";
import { isSupabaseConfigured } from "../db/config";
import { createSupabaseRequestClient } from "../db/supabase";
import type { SessionUser, UserRole } from "../types/genesis";

export const LOCAL_SESSION_COOKIE = "genesis27_session";
export const ADMIN_SESSION_COOKIE = "genesis27_admin";

export async function getCurrentUser(
  request: Request,
  pendingCookies: PendingCookie[] = []
): Promise<SessionUser | null> {
  if (isSupabaseConfigured()) {
    try {
      const supabase = createSupabaseRequestClient(request, pendingCookies);
      const {
        data: { user },
      } = await supabase.auth.getUser();
      if (!user || !user.email) return null;
      const role: UserRole =
        user.app_metadata?.role === "admin" ? "admin" : "participant";
      return { id: user.id, email: user.email, role };
    } catch {
      return null;
    }
  }

  const token = getCookie(request, LOCAL_SESSION_COOKIE);
  const payload = await verifyToken<{ sub: string; email: string; role?: UserRole }>(
    token,
    "participant_session"
  );
  if (!payload || !payload.sub || !payload.email) return null;
  return {
    id: payload.sub,
    email: payload.email,
    role: payload.role === "admin" ? "admin" : "participant",
  };
}

export async function isAdminAuthenticated(
  request: Request,
  pendingCookies: PendingCookie[] = []
): Promise<boolean> {
  const token = getCookie(request, ADMIN_SESSION_COOKIE);
  const payload = await verifyToken<{ role: string }>(token, "admin_session");
  if (payload?.role === "admin") {
    return true;
  }

  if (isSupabaseConfigured()) {
    const user = await getCurrentUser(request, pendingCookies);
    if (user?.role === "admin") return true;
  }

  return false;
}

export async function revokeCurrentAdminCookie(request: Request): Promise<void> {
  const token = getCookie(request, ADMIN_SESSION_COOKIE);
  const payload = await verifyToken<{ role: string }>(token, "admin_session");
  if (payload) {
    revokeTokenJti(payload.jti, payload.exp);
  }
}

export async function revokeCurrentSessionCookie(request: Request): Promise<void> {
  const token = getCookie(request, LOCAL_SESSION_COOKIE);
  const payload = await verifyToken<{ sub: string }>(token, "participant_session");
  if (payload) {
    revokeTokenJti(payload.jti, payload.exp);
  }
}
