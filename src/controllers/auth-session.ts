import crypto from "node:crypto";
import { z } from "zod";
import {
  getCurrentUser,
  LOCAL_SESSION_COOKIE,
  revokeCurrentSessionCookie,
} from "../auth/auth";
import { signToken } from "../auth/crypto";
import { isSupabaseConfigured } from "../db/config";
import {
  hashPassword,
  readLocalDb,
  verifyPassword,
  writeLocalDb,
} from "../db/local-store";
import { createSupabaseRequestClient } from "../db/supabase";
import { jsonResponse, type PendingCookie } from "../http/response";
import { checkRateLimit } from "../security/rate-limit";
import { getClientIp, normalizeEmail, verifySameOrigin } from "../security/security";

const authRequestSchema = z.object({
  action: z.enum(["signin", "signup", "magiclink"]),
  email: z.string().trim().email("Enter a valid email address").max(254),
  password: z.string().max(128).optional(),
});

const UNIFORM_OTP_MESSAGE =
  "If your email is eligible for sign-in, a verification / OTP magic link has been sent. Please check your inbox and spam folder.";

const UNIFORM_SIGNUP_MESSAGE =
  "If this email can be registered, verification instructions have been sent to your inbox. Already registered? Sign in or use Email OTP.";

function resolvePublicOrigin(request: Request): string {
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

function shouldUseSecureCookie(request: Request): boolean {
  if (process.env.NODE_ENV === "production") return true;
  const proto = request.headers.get("x-forwarded-proto");
  return proto === "https" || request.url.startsWith("https://");
}

export async function GET(request: Request): Promise<Response> {
  const pendingCookies: PendingCookie[] = [];
  const user = await getCurrentUser(request, pendingCookies);
  return jsonResponse(
    {
      user,
      supabaseEnabled: isSupabaseConfigured(),
    },
    { headers: { "Cache-Control": "private, no-store" } },
    pendingCookies
  );
}

export async function POST(request: Request): Promise<Response> {
  if (!verifySameOrigin(request)) {
    return jsonResponse({ error: "Forbidden origin." }, { status: 403 });
  }

  const ip = getClientIp(request);
  const ipRl = checkRateLimit(`auth-ip:${ip}`, 20, 15 * 60 * 1000);
  if (!ipRl.allowed) {
    return jsonResponse(
      { error: "Too many authentication requests. Please wait before trying again." },
      { status: 429, headers: { "Retry-After": String(ipRl.retryAfterSeconds) } }
    );
  }

  const pendingCookies: PendingCookie[] = [];

  try {
    const body = await request.json().catch(() => null);
    if (!body) {
      return jsonResponse({ error: "Invalid JSON payload." }, { status: 400 });
    }
    const parsed = authRequestSchema.safeParse(body);
    if (!parsed.success) {
      return jsonResponse(
        { error: parsed.error.issues[0]?.message ?? "Invalid input" },
        { status: 400 }
      );
    }

    const { action, password } = parsed.data;
    const email = normalizeEmail(parsed.data.email);
    const origin = resolvePublicOrigin(request);

    const emailRl = checkRateLimit(`auth-email:${action}:${email}`, 8, 15 * 60 * 1000);
    if (!emailRl.allowed) {
      return jsonResponse(
        { error: "Too many attempts for this email. Please wait and try again." },
        { status: 429, headers: { "Retry-After": String(emailRl.retryAfterSeconds) } }
      );
    }

    if (isSupabaseConfigured()) {
      const supabase = createSupabaseRequestClient(request, pendingCookies);

      if (action === "magiclink") {
        const { error } = await supabase.auth.signInWithOtp({
          email,
          options: {
            emailRedirectTo: `${origin}/auth/callback`,
          },
        });
        if (error) {
          if (error.status === 429) {
            return jsonResponse(
              { error: "Email rate limit reached. Please try again in a few minutes." },
              { status: 429 },
              pendingCookies
            );
          }
          return jsonResponse(
            { ok: true, message: UNIFORM_OTP_MESSAGE },
            {},
            pendingCookies
          );
        }
        return jsonResponse(
          { ok: true, message: UNIFORM_OTP_MESSAGE },
          {},
          pendingCookies
        );
      }

      if (action === "signup") {
        if (!password || password.length < 8) {
          return jsonResponse(
            { error: "Password must be at least 8 characters." },
            { status: 400 }
          );
        }

        const { data, error } = await supabase.auth.signUp({
          email,
          password,
          options: {
            emailRedirectTo: `${origin}/auth/callback`,
          },
        });

        if (error) {
          if (error.message.toLowerCase().includes("already")) {
            return jsonResponse(
              {
                ok: true,
                needsEmailConfirmation: true,
                message: UNIFORM_SIGNUP_MESSAGE,
              },
              {},
              pendingCookies
            );
          }
          return jsonResponse(
            {
              error:
                "Unable to create account. Check your password strength and try again.",
            },
            { status: 400 },
            pendingCookies
          );
        }

        const emptyIdentities =
          Array.isArray(data.user?.identities) && data.user.identities.length === 0;
        if (!data.session || emptyIdentities) {
          return jsonResponse(
            {
              ok: true,
              needsEmailConfirmation: true,
              message: UNIFORM_SIGNUP_MESSAGE,
            },
            {},
            pendingCookies
          );
        }
        return jsonResponse({ ok: true, redirectTo: "/portal" }, {}, pendingCookies);
      }

      if (!password || password.length < 6) {
        return jsonResponse({ error: "Invalid email or password." }, { status: 401 });
      }

      const { error } = await supabase.auth.signInWithPassword({ email, password });
      if (error) {
        return jsonResponse(
          { error: "Invalid email or password." },
          { status: 401 },
          pendingCookies
        );
      }
      return jsonResponse({ ok: true, redirectTo: "/portal" }, {}, pendingCookies);
    }

    // Local Standalone Mode
    const db = readLocalDb();
    const secureCookie = shouldUseSecureCookie(request);

    if (action === "magiclink") {
      if (process.env.NODE_ENV === "production") {
        return jsonResponse(
          { error: "Email OTP service is unavailable in standalone production mode." },
          { status: 503 }
        );
      }

      let existingUser = db.users.find((u) => normalizeEmail(u.email) === email);
      if (!existingUser) {
        existingUser = {
          id: crypto.randomUUID(),
          email,
          passwordHash: hashPassword(crypto.randomBytes(16).toString("hex")),
          created_at: new Date().toISOString(),
        };
        db.users.push(existingUser);
        writeLocalDb(db);
      }
      const magicToken = await signToken(
        { sub: existingUser.id, email: existingUser.email },
        "magiclink",
        60 * 10
      );
      return jsonResponse({
        ok: true,
        demoMagicUrl: `/auth/callback?token=${encodeURIComponent(magicToken)}`,
        message: UNIFORM_OTP_MESSAGE,
      });
    }

    if (action === "signup") {
      if (!password || password.length < 8) {
        return jsonResponse(
          { error: "Password must be at least 8 characters." },
          { status: 400 }
        );
      }

      const existing = db.users.find((u) => normalizeEmail(u.email) === email);
      if (existing) {
        return jsonResponse({
          ok: true,
          needsEmailConfirmation: true,
          message: UNIFORM_SIGNUP_MESSAGE,
        });
      }

      const user = {
        id: crypto.randomUUID(),
        email,
        passwordHash: hashPassword(password),
        created_at: new Date().toISOString(),
      };
      db.users.push(user);
      writeLocalDb(db);

      const sessionToken = await signToken(
        { sub: user.id, email: user.email, role: "participant" },
        "participant_session",
        60 * 60 * 24
      );
      return jsonResponse(
        {
          ok: true,
          user: { id: user.id, email: user.email, role: "participant" },
          redirectTo: "/portal",
        },
        {},
        [
          {
            name: LOCAL_SESSION_COOKIE,
            value: sessionToken,
            options: {
              httpOnly: true,
              sameSite: "lax",
              secure: secureCookie,
              path: "/",
              maxAge: 60 * 60 * 24,
            },
          },
        ]
      );
    }

    if (!password || password.length < 6) {
      return jsonResponse({ error: "Invalid email or password." }, { status: 401 });
    }

    const user = db.users.find((u) => normalizeEmail(u.email) === email);
    if (!user || !verifyPassword(password, user.passwordHash)) {
      return jsonResponse({ error: "Invalid email or password." }, { status: 401 });
    }

    const sessionToken = await signToken(
      { sub: user.id, email: user.email, role: "participant" },
      "participant_session",
      60 * 60 * 24
    );
    return jsonResponse(
      {
        ok: true,
        user: { id: user.id, email: user.email, role: "participant" },
        redirectTo: "/portal",
      },
      {},
      [
        {
          name: LOCAL_SESSION_COOKIE,
          value: sessionToken,
          options: {
            httpOnly: true,
            sameSite: "lax",
            secure: secureCookie,
            path: "/",
            maxAge: 60 * 60 * 24,
          },
        },
      ]
    );
  } catch {
    return jsonResponse(
      { error: "Authentication service error. Please try again." },
      { status: 500 }
    );
  }
}

export async function DELETE(request: Request): Promise<Response> {
  if (!verifySameOrigin(request)) {
    return jsonResponse({ error: "Forbidden origin." }, { status: 403 });
  }

  const pendingCookies: PendingCookie[] = [];
  await revokeCurrentSessionCookie(request);

  if (isSupabaseConfigured()) {
    try {
      const supabase = createSupabaseRequestClient(request, pendingCookies);
      await supabase.auth.signOut();
    } catch {
      // Ignore upstream cookie errors during logout cleanup
    }
  }

  pendingCookies.push({
    name: LOCAL_SESSION_COOKIE,
    value: "",
    options: {
      httpOnly: true,
      sameSite: "lax",
      secure: shouldUseSecureCookie(request),
      path: "/",
      maxAge: 0,
    },
  });

  return jsonResponse({ ok: true }, {}, pendingCookies);
}
