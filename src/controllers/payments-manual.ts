import { getCurrentUser } from "../auth/auth";
import { AppError, submitManualPayment } from "../db/repository";
import { jsonResponse, type PendingCookie } from "../http/response";
import { checkRateLimit } from "../security/rate-limit";
import { getClientIp, verifySameOrigin } from "../security/security";
import { manualPaymentSchema } from "../validation/validations";

export async function POST(request: Request): Promise<Response> {
  if (!verifySameOrigin(request)) {
    return jsonResponse({ error: "Forbidden origin." }, { status: 403 });
  }

  const pendingCookies: PendingCookie[] = [];

  try {
    const user = await getCurrentUser(request, pendingCookies);
    if (!user) {
      return jsonResponse(
        { error: "Unauthorized" },
        { status: 401 },
        pendingCookies
      );
    }

    const ip = getClientIp(request);
    const rl = checkRateLimit(`payment:${user.id}:${ip}`, 10, 15 * 60 * 1000);
    if (!rl.allowed) {
      return jsonResponse(
        { error: "Too many payment submission attempts. Please try again later." },
        { status: 429, headers: { "Retry-After": String(rl.retryAfterSeconds) } }
      );
    }

    const body = await request.json().catch(() => null);
    if (!body) {
      return jsonResponse({ error: "Invalid JSON payload." }, { status: 400 });
    }
    const parsed = manualPaymentSchema.safeParse(body);
    if (!parsed.success) {
      return jsonResponse(
        { error: parsed.error.issues[0]?.message ?? "Invalid payment details" },
        { status: 400 }
      );
    }

    const payment = await submitManualPayment({
      userId: user.id,
      userEmail: user.email,
      team_id: parsed.data.team_id,
      payer_name: parsed.data.payer_name,
      payer_email: parsed.data.payer_email,
      transaction_id: parsed.data.transaction_id,
    });

    return jsonResponse({ payment }, { status: 201 }, pendingCookies);
  } catch (error) {
    if (error instanceof AppError) {
      return jsonResponse({ error: error.message }, { status: error.status });
    }
    return jsonResponse(
      { error: "Payment submission failed. Please try again." },
      { status: 500 }
    );
  }
}
