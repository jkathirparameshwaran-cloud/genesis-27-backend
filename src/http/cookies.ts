export interface CookieEntry {
  name: string;
  value: string;
}

export interface CookieSerializeOptions {
  httpOnly?: boolean;
  secure?: boolean;
  sameSite?: "lax" | "strict" | "none" | boolean;
  path?: string;
  maxAge?: number;
  expires?: Date;
  domain?: string;
}

export function parseCookieHeader(headerValue: string | null | undefined): CookieEntry[] {
  if (!headerValue) return [];
  const list: CookieEntry[] = [];
  for (const part of headerValue.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const name = part.slice(0, idx).trim();
    if (!name) continue;
    const rawVal = part.slice(idx + 1).trim();
    try {
      list.push({ name, value: decodeURIComponent(rawVal) });
    } catch {
      list.push({ name, value: rawVal });
    }
  }
  return list;
}

export function getCookie(request: Request, name: string): string | undefined {
  const cookies = parseCookieHeader(request.headers.get("cookie"));
  return cookies.find((c) => c.name === name)?.value;
}

export function serializeCookie(
  name: string,
  value: string,
  options: CookieSerializeOptions = {}
): string {
  const parts: string[] = [`${name}=${encodeURIComponent(value)}`];
  parts.push(`Path=${options.path ?? "/"}`);
  if (options.maxAge !== undefined) {
    parts.push(`Max-Age=${Math.floor(options.maxAge)}`);
  }
  if (options.expires instanceof Date) {
    parts.push(`Expires=${options.expires.toUTCString()}`);
  }
  if (options.domain) {
    parts.push(`Domain=${options.domain}`);
  }
  if (options.httpOnly) {
    parts.push("HttpOnly");
  }
  if (options.secure) {
    parts.push("Secure");
  }
  if (options.sameSite) {
    const val =
      options.sameSite === true
        ? "Strict"
        : options.sameSite.charAt(0).toUpperCase() + options.sameSite.slice(1);
    parts.push(`SameSite=${val}`);
  }
  return parts.join("; ");
}
