import crypto from "node:crypto";
import { getCurrentUser } from "../auth/auth";
import {
  AppError,
  getEventSettings,
  getTeamForUser,
  submitManualPayment,
  verifyRound2Payment,
} from "../db/repository";
import { jsonResponse, type PendingCookie } from "../http/response";
import { checkRateLimit } from "../security/rate-limit";
import { getClientIp, verifySameOrigin } from "../security/security";

function getRazorpayConfig(): { keyId: string; keySecret: string } | null {
  const keyId = process.env.RAZORPAY_KEY_ID?.trim();
  const keySecret = process.env.RAZORPAY_KEY_SECRET?.trim();
  if (!keyId || !keySecret) return null;
  return { keyId, keySecret };
}

export async function createOrder(request: Request): Promise<Response> {
  if (!verifySameOrigin(request)) {
    return jsonResponse({ error: "Forbidden origin." }, { status: 403 });
  }

  const pendingCookies: PendingCookie[] = [];

  try {
    const user = await getCurrentUser(request, pendingCookies);
    if (!user) {
      return jsonResponse({ error: "Unauthorized" }, { status: 401 }, pendingCookies);
    }

    const ip = getClientIp(request);
    const rl = checkRateLimit(`rzp_order:${user.id}:${ip}`, 10, 15 * 60 * 1000);
    if (!rl.allowed) {
      return jsonResponse(
        { error: "Too many payment attempts. Please try again later." },
        { status: 429, headers: { "Retry-After": String(rl.retryAfterSeconds) } }
      );
    }

    const rzp = getRazorpayConfig();
    if (!rzp) {
      return jsonResponse(
        { error: "Razorpay card gateway is not configured on the backend." },
        { status: 503 },
        pendingCookies
      );
    }

    const body = (await request.json().catch(() => null)) as { team_id?: string } | null;
    const teamId = body?.team_id?.trim();
    if (!teamId) {
      return jsonResponse({ error: "team_id is required." }, { status: 400 }, pendingCookies);
    }

    const [team, settings] = await Promise.all([
      getTeamForUser(user.id, user.email),
      getEventSettings(),
    ]);

    if (!team || team.id !== teamId) {
      return jsonResponse({ error: "Team not found for this account." }, { status: 404 }, pendingCookies);
    }
    if (
      team.round_status !== "SHORTLISTED_ROUND_2" &&
      team.round_status !== "VC_FINALIST"
    ) {
      return jsonResponse(
        { error: "Team is not shortlisted for Round 2 yet." },
        { status: 403 },
        pendingCookies
      );
    }
    if (team.is_paid) {
      return jsonResponse(
        { error: "Round 2 fee is already verified for this team." },
        { status: 409 },
        pendingCookies
      );
    }

    const authHeader = Buffer.from(`${rzp.keyId}:${rzp.keySecret}`).toString("base64");
    const orderRes = await fetch("https://api.razorpay.com/v1/orders", {
      method: "POST",
      headers: {
        Authorization: `Basic ${authHeader}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        amount: settings.round2_fee_inr * 100,
        currency: "INR",
        receipt: `gen27_${team.id.slice(0, 12)}`,
        notes: {
          team_id: team.id,
          team_name: team.team_name,
          leader_email: team.leader_email,
        },
      }),
      signal: AbortSignal.timeout(12_000),
    });

    const orderData = (await orderRes.json()) as {
      id?: string;
      amount?: number;
      currency?: string;
      error?: { description?: string };
    };

    if (!orderRes.ok || !orderData.id) {
      return jsonResponse(
        { error: orderData.error?.description ?? "Failed to create Razorpay order." },
        { status: 502 },
        pendingCookies
      );
    }

    return jsonResponse(
      {
        orderId: orderData.id,
        amount: orderData.amount ?? settings.round2_fee_inr * 100,
        currency: orderData.currency ?? "INR",
        keyId: rzp.keyId,
      },
      { status: 200 },
      pendingCookies
    );
  } catch (error) {
    if (error instanceof AppError) {
      return jsonResponse({ error: error.message }, { status: error.status }, pendingCookies);
    }
    return jsonResponse(
      { error: "Could not initialize card payment." },
      { status: 500 },
      pendingCookies
    );
  }
}

export async function verifyPayment(request: Request): Promise<Response> {
  if (!verifySameOrigin(request)) {
    return jsonResponse({ error: "Forbidden origin." }, { status: 403 });
  }

  const pendingCookies: PendingCookie[] = [];

  try {
    const user = await getCurrentUser(request, pendingCookies);
    if (!user) {
      return jsonResponse({ error: "Unauthorized" }, { status: 401 }, pendingCookies);
    }

    const ip = getClientIp(request);
    const rl = checkRateLimit(`rzp_verify:${user.id}:${ip}`, 10, 15 * 60 * 1000);
    if (!rl.allowed) {
      return jsonResponse(
        { error: "Too many verification attempts. Please try again later." },
        { status: 429, headers: { "Retry-After": String(rl.retryAfterSeconds) } }
      );
    }

    const rzp = getRazorpayConfig();
    if (!rzp) {
      return jsonResponse(
        { error: "Razorpay card gateway is not configured on the backend." },
        { status: 503 },
        pendingCookies
      );
    }

    const body = (await request.json().catch(() => null)) as {
      team_id?: string;
      razorpay_order_id?: string;
      razorpay_payment_id?: string;
      razorpay_signature?: string;
      payer_name?: string;
      payer_email?: string;
    } | null;

    const teamId = body?.team_id?.trim() ?? "";
    const orderId = body?.razorpay_order_id?.trim() ?? "";
    const paymentId = body?.razorpay_payment_id?.trim() ?? "";
    const signature = body?.razorpay_signature?.trim() ?? "";

    if (
      !teamId ||
      !/^order_[A-Za-z0-9]{6,40}$/.test(orderId) ||
      !/^pay_[A-Za-z0-9]{6,40}$/.test(paymentId) ||
      !/^[a-f0-9]{64}$/i.test(signature)
    ) {
      return jsonResponse(
        { error: "Invalid Razorpay verification payload." },
        { status: 400 },
        pendingCookies
      );
    }

    const expectedSig = crypto
      .createHmac("sha256", rzp.keySecret)
      .update(`${orderId}|${paymentId}`)
      .digest("hex");

    const sigBuf = Buffer.from(signature.toLowerCase(), "utf8");
    const expectedBuf = Buffer.from(expectedSig, "utf8");
    if (
      sigBuf.length !== expectedBuf.length ||
      !crypto.timingSafeEqual(sigBuf, expectedBuf)
    ) {
      return jsonResponse(
        { error: "Payment signature verification failed." },
        { status: 400 },
        pendingCookies
      );
    }

    const [team, settings] = await Promise.all([
      getTeamForUser(user.id, user.email),
      getEventSettings(),
    ]);
    if (!team || team.id !== teamId) {
      return jsonResponse({ error: "Team not found." }, { status: 404 }, pendingCookies);
    }
    if (
      team.round_status !== "SHORTLISTED_ROUND_2" &&
      team.round_status !== "VC_FINALIST"
    ) {
      return jsonResponse(
        { error: "Team is not shortlisted for Round 2." },
        { status: 403 },
        pendingCookies
      );
    }
    if (team.is_paid) {
      return jsonResponse(
        { error: "Round 2 fee is already verified for this team." },
        { status: 409 },
        pendingCookies
      );
    }

    // Cross-check order ownership, amount, and paid status directly with Razorpay API
    const authHeader = Buffer.from(`${rzp.keyId}:${rzp.keySecret}`).toString("base64");
    const orderCheckRes = await fetch(
      `https://api.razorpay.com/v1/orders/${encodeURIComponent(orderId)}`,
      {
        method: "GET",
        headers: { Authorization: `Basic ${authHeader}` },
        signal: AbortSignal.timeout(12_000),
      }
    );
    const orderCheck = (await orderCheckRes.json()) as {
      id?: string;
      amount?: number;
      amount_paid?: number;
      currency?: string;
      status?: string;
      notes?: { team_id?: string };
    };
    const expectedAmountPaise = settings.round2_fee_inr * 100;
    if (
      !orderCheckRes.ok ||
      orderCheck.id !== orderId ||
      orderCheck.currency !== "INR" ||
      orderCheck.amount !== expectedAmountPaise ||
      (orderCheck.amount_paid ?? 0) < expectedAmountPaise ||
      orderCheck.status !== "paid" ||
      orderCheck.notes?.team_id !== team.id
    ) {
      return jsonResponse(
        { error: "Razorpay order verification failed (amount or team mismatch)." },
        { status: 400 },
        pendingCookies
      );
    }

    const leader = team.teammates.find((m) => m.is_leader);
    const payment = await submitManualPayment({
      userId: user.id,
      userEmail: user.email,
      team_id: team.id,
      payer_name: body?.payer_name?.trim() || leader?.full_name || team.team_name,
      payer_email: body?.payer_email?.trim() || team.leader_email,
      transaction_id: paymentId.toUpperCase(),
    });

    await verifyRound2Payment(payment.id, "VERIFIED");

    return jsonResponse({ ok: true, paymentId }, { status: 200 }, pendingCookies);
  } catch (error) {
    if (error instanceof AppError) {
      return jsonResponse({ error: error.message }, { status: error.status }, pendingCookies);
    }
    return jsonResponse(
      { error: "Payment verification failed." },
      { status: 500 },
      pendingCookies
    );
  }
}
