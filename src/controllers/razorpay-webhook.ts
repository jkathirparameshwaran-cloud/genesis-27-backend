import crypto from "crypto";
import { createSupabaseAdminClient } from "../db/supabase";
import { isSupabaseConfigured } from "../db/config";
import { jsonResponse } from "../http/response";
import { recordSecurityEvent } from "../security/audit";

export async function handleRazorpayWebhook(
  request: Request
): Promise<Response> {
  const webhookSecret = process.env.RAZORPAY_WEBHOOK_SECRET?.trim();
  if (!webhookSecret) {
    return jsonResponse(
      { error: "Razorpay webhook secret is not configured." },
      { status: 503 }
    );
  }

  const signature = request.headers.get("x-razorpay-signature")?.trim() ?? "";
  if (!signature) {
    return jsonResponse({ error: "Missing webhook signature." }, { status: 400 });
  }

  const rawBody = await request.text();
  const expectedSig = crypto
    .createHmac("sha256", webhookSecret)
    .update(rawBody)
    .digest("hex");

  const sigBuf = Buffer.from(signature, "utf8");
  const expBuf = Buffer.from(expectedSig, "utf8");
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    await recordSecurityEvent({
      eventType: "RAZORPAY_WEBHOOK_INVALID_SIGNATURE",
      severity: "HIGH",
    });
    return jsonResponse({ error: "Invalid webhook signature." }, { status: 401 });
  }

  type WebhookEvent = {
    event?: string;
    payload?: {
      payment?: {
        entity?: {
          id?: string;
          order_id?: string;
          status?: string;
          amount?: number;
          currency?: string;
        };
      };
    };
  };

  let event: WebhookEvent;
  try {
    event = JSON.parse(rawBody) as WebhookEvent;
  } catch {
    return jsonResponse({ error: "Malformed webhook JSON payload." }, { status: 400 });
  }

  const payment = event.payload?.payment?.entity;
  if (event.event === "payment.captured" && payment?.id && payment?.order_id) {
    if (isSupabaseConfigured()) {
      const admin = createSupabaseAdminClient();
      await admin
        .from("round2_payments")
        .update({
          payment_status: "VERIFIED",
          gateway_payment_id: payment.id,
          gateway_order_id: payment.order_id,
        })
        .eq("transaction_id", payment.id);
    }
    await recordSecurityEvent({
      eventType: "RAZORPAY_WEBHOOK_CAPTURED",
      severity: "INFO",
      metadata: { paymentId: payment.id, orderId: payment.order_id },
    });
  }

  return jsonResponse({ received: true });
}
