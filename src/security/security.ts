const ALLOWED_REDIRECT_PREFIXES = [
  "/",
  "/portal",
  "/dashboard",
  "/coordinators",
  "/faq",
  "/query",
  "/admin",
] as const;

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export function isUuid(value: string | null | undefined): value is string {
  return Boolean(value && UUID_REGEX.test(value.trim()));
}

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export function sanitizeRedirectPath(
  raw: string | null | undefined,
  fallback = "/portal"
): string {
  if (!raw || typeof raw !== "string") return fallback;
  const trimmed = raw.trim();
  if (
    !trimmed.startsWith("/") ||
    trimmed.startsWith("//") ||
    trimmed.startsWith("/\\") ||
    trimmed.includes("\\") ||
    trimmed.includes("\0") ||
    trimmed.includes("\r") ||
    trimmed.includes("\n")
  ) {
    return fallback;
  }

  const pathnameOnly = trimmed.split(/[?#]/)[0] || "/";
  if (/^[a-zA-Z]+:/.test(pathnameOnly) || pathnameOnly.includes(":")) {
    return fallback;
  }

  const allowed = ALLOWED_REDIRECT_PREFIXES.some(
    (prefix) =>
      pathnameOnly === prefix ||
      (prefix !== "/" && pathnameOnly.startsWith(`${prefix}/`))
  );

  return allowed ? trimmed : fallback;
}

export function getClientIp(request: Request): string {
  const forwardedFor = request.headers.get("x-forwarded-for");
  if (forwardedFor) {
    const first = forwardedFor.split(",")[0]?.trim();
    if (first) return first.slice(0, 64);
  }
  const realIp = request.headers.get("x-real-ip")?.trim();
  if (realIp) return realIp.slice(0, 64);
  return "127.0.0.1";
}

export function getAllowedOrigins(): Set<string> {
  const allowed = new Set<string>();
  const rawCors = process.env.CORS_ALLOWED_ORIGINS?.trim();
  if (rawCors) {
    for (const entry of rawCors.split(",")) {
      const cleaned = entry.trim().replace(/\/+$/, "");
      if (cleaned) allowed.add(cleaned.toLowerCase());
    }
  }
  const frontendUrl = process.env.FRONTEND_URL?.trim().replace(/\/+$/, "");
  if (frontendUrl) {
    allowed.add(frontendUrl.toLowerCase());
  }
  return allowed;
}

export function resolveCorsOrigin(request: Request): string | null {
  const origin = request.headers.get("origin")?.trim();
  if (!origin || origin === "null") return null;
  const allowed = getAllowedOrigins();
  if (allowed.has(origin.toLowerCase())) {
    return origin;
  }
  return null;
}

/**
 * Verifies same-origin or explicitly whitelisted CORS_ALLOWED_ORIGINS for mutating
 * API requests (POST / PATCH / DELETE) to mitigate cross-site request forgery (CSRF).
 */
export function verifySameOrigin(request: Request): boolean {
  const originHeader = request.headers.get("origin");
  const refererHeader = request.headers.get("referer");
  const hostHeader =
    request.headers.get("x-forwarded-host")?.split(",")[0]?.trim() ||
    request.headers.get("host")?.trim();

  if (!originHeader && !refererHeader) {
    return true;
  }

  try {
    const expectedHosts = new Set<string>();
    if (hostHeader) expectedHosts.add(hostHeader.toLowerCase());
    const reqUrl = new URL(request.url);
    expectedHosts.add(reqUrl.host.toLowerCase());

    const allowedOrigins = getAllowedOrigins();

    if (originHeader) {
      if (originHeader === "null") return false;
      const parsedOrigin = new URL(originHeader);
      const originStr = parsedOrigin.origin.toLowerCase();
      if (allowedOrigins.has(originStr)) return true;
      return expectedHosts.has(parsedOrigin.host.toLowerCase());
    }

    if (refererHeader) {
      const parsedReferer = new URL(refererHeader);
      const originStr = parsedReferer.origin.toLowerCase();
      if (allowedOrigins.has(originStr)) return true;
      return expectedHosts.has(parsedReferer.host.toLowerCase());
    }
  } catch {
    return false;
  }

  return false;
}
