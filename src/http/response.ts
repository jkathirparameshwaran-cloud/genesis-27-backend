import { serializeCookie, type CookieSerializeOptions } from "./cookies";

export interface PendingCookie {
  name: string;
  value: string;
  options?: CookieSerializeOptions;
}

export function applyPendingCookies(
  headers: Headers,
  cookiesToSet: PendingCookie[]
): void {
  for (const c of cookiesToSet) {
    headers.append("Set-Cookie", serializeCookie(c.name, c.value, c.options));
  }
}

export function jsonResponse(
  body: unknown,
  init: { status?: number; headers?: Record<string, string> } = {},
  cookiesToSet: PendingCookie[] = []
): Response {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    ...(init.headers ?? {}),
  });
  applyPendingCookies(headers, cookiesToSet);
  return new Response(JSON.stringify(body), {
    status: init.status ?? 200,
    headers,
  });
}

export function redirectResponse(
  targetUrl: string,
  status = 307,
  cookiesToSet: PendingCookie[] = []
): Response {
  const headers = new Headers({ Location: targetUrl });
  applyPendingCookies(headers, cookiesToSet);
  return new Response(null, { status, headers });
}
