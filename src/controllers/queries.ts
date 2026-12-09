import { AppError, createQuery } from "../db/repository";
import { jsonResponse } from "../http/response";
import { checkRateLimit } from "../security/rate-limit";
import { getClientIp, verifySameOrigin } from "../security/security";
import { querySubmissionSchema } from "../validation/validations";

export async function POST(request: Request): Promise<Response> {
  if (!verifySameOrigin(request)) {
    return jsonResponse({ error: "Forbidden origin." }, { status: 403 });
  }

  const ip = getClientIp(request);
  const rl = checkRateLimit(`query-submit:${ip}`, 8, 15 * 60 * 1000);
  if (!rl.allowed) {
    return jsonResponse(
      {
        error:
          "Too many support queries submitted. Please wait before sending another.",
      },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSeconds) } }
    );
  }

  try {
    const body = await request.json().catch(() => null);
    if (!body) {
      return jsonResponse({ error: "Invalid JSON payload." }, { status: 400 });
    }
    const parsed = querySubmissionSchema.safeParse(body);
    if (!parsed.success) {
      return jsonResponse(
        { error: parsed.error.issues[0]?.message ?? "Invalid query fields" },
        { status: 400 }
      );
    }

    const query = await createQuery(parsed.data);
    return jsonResponse({ query }, { status: 201 });
  } catch (error) {
    if (error instanceof AppError) {
      return jsonResponse({ error: error.message }, { status: error.status });
    }
    return jsonResponse({ error: "Failed to submit query" }, { status: 500 });
  }
}
