import { getCurrentUser } from "../auth/auth";
import {
  AppError,
  createTeamWithSubmission,
  getTeamForUser,
} from "../db/repository";
import { jsonResponse, type PendingCookie } from "../http/response";
import { validatePresentationFile } from "../security/file-validation";
import { checkRateLimit } from "../security/rate-limit";
import { getClientIp, normalizeEmail, verifySameOrigin } from "../security/security";
import { teamRegistrationSchema } from "../validation/validations";

export async function GET(request: Request): Promise<Response> {
  const pendingCookies: PendingCookie[] = [];
  const user = await getCurrentUser(request, pendingCookies);
  if (!user) {
    return jsonResponse(
      { error: "Unauthorized" },
      { status: 401 },
      pendingCookies
    );
  }
  const team = await getTeamForUser(user.id, user.email, request, pendingCookies);
  return jsonResponse(
    { team },
    { headers: { "Cache-Control": "private, no-store" } },
    pendingCookies
  );
}

export async function POST(request: Request): Promise<Response> {
  if (!verifySameOrigin(request)) {
    return jsonResponse({ error: "Forbidden origin." }, { status: 403 });
  }

  const pendingCookies: PendingCookie[] = [];

  try {
    const user = await getCurrentUser(request, pendingCookies);
    if (!user) {
      return jsonResponse(
        { error: "Please sign in with your participant email first." },
        { status: 401 },
        pendingCookies
      );
    }

    const ip = getClientIp(request);
    const rl = checkRateLimit(`teams-create:${user.id}:${ip}`, 10, 15 * 60 * 1000);
    if (!rl.allowed) {
      return jsonResponse(
        { error: "Too many submission attempts. Please try again shortly." },
        { status: 429, headers: { "Retry-After": String(rl.retryAfterSeconds) } }
      );
    }

    const formData = await request.formData().catch(() => null);
    if (!formData) {
      return jsonResponse(
        { error: "Invalid multipart form upload." },
        { status: 400 }
      );
    }

    const rawPayload = formData.get("payload");
    const pptxEntry = formData.get("pptx");

    if (typeof rawPayload !== "string") {
      return jsonResponse(
        { error: "Missing team registration payload." },
        { status: 400 }
      );
    }

    if (!(pptxEntry instanceof File) || pptxEntry.size === 0) {
      return jsonResponse(
        { error: "Please upload your Round 1 .ppt or .pptx presentation file." },
        { status: 400 }
      );
    }

    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(rawPayload);
    } catch {
      return jsonResponse(
        { error: "Malformed team registration JSON payload." },
        { status: 400 }
      );
    }

    if (!parsedJson || typeof parsedJson !== "object") {
      return jsonResponse(
        { error: "Invalid registration payload." },
        { status: 400 }
      );
    }

    const normalizedEmail = normalizeEmail(user.email);
    const candidatePayload = {
      ...(parsedJson as Record<string, unknown>),
      leader:
        (parsedJson as { leader?: Record<string, unknown> }).leader &&
        typeof (parsedJson as { leader?: Record<string, unknown> }).leader === "object"
          ? {
              ...(parsedJson as { leader: Record<string, unknown> }).leader,
              email: normalizedEmail,
            }
          : { email: normalizedEmail },
    };

    const validated = teamRegistrationSchema.safeParse(candidatePayload);
    if (!validated.success) {
      return jsonResponse(
        { error: validated.error.issues[0]?.message ?? "Invalid form fields" },
        { status: 400 }
      );
    }

    const arrayBuffer = await pptxEntry.arrayBuffer();
    const buffer = Buffer.from(arrayBuffer);
    const fileCheck = validatePresentationFile(buffer, pptxEntry.name);
    if (!fileCheck.valid || !fileCheck.mimeType || !fileCheck.sanitizedName) {
      return jsonResponse(
        { error: fileCheck.error ?? "Invalid presentation file." },
        { status: 400 }
      );
    }

    const team = await createTeamWithSubmission({
      userId: user.id,
      leaderEmail: normalizedEmail,
      team_name: validated.data.team_name,
      selected_theme: validated.data.selected_theme,
      project_title: validated.data.project_title,
      abstract: validated.data.abstract,
      pptxFile: {
        name: fileCheck.sanitizedName,
        buffer,
        mimeType: fileCheck.mimeType,
      },
      leader: {
        ...validated.data.leader,
        email: normalizedEmail,
      },
      teammates: validated.data.teammates,
    });

    return jsonResponse({ team }, { status: 201 }, pendingCookies);
  } catch (error) {
    if (error instanceof AppError) {
      return jsonResponse({ error: error.message }, { status: error.status });
    }
    return jsonResponse(
      { error: "Team registration failed. Please try again." },
      { status: 500 }
    );
  }
}
