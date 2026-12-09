import { getCurrentUser, isAdminAuthenticated } from "../auth/auth";
import { AppError, getTeamPptxDownload } from "../db/repository";
import {
  jsonResponse,
  redirectResponse,
  type PendingCookie,
} from "../http/response";
import { sanitizeUploadFilename } from "../security/file-validation";
import { isUuid, normalizeEmail } from "../security/security";

export async function GET(request: Request): Promise<Response> {
  const pendingCookies: PendingCookie[] = [];

  try {
    const reqUrl = new URL(request.url);
    const teamId = reqUrl.searchParams.get("teamId");
    if (!isUuid(teamId)) {
      return jsonResponse(
        { error: "Invalid or missing teamId parameter" },
        { status: 400 }
      );
    }

    const [user, isAdmin] = await Promise.all([
      getCurrentUser(request, pendingCookies),
      isAdminAuthenticated(request, pendingCookies),
    ]);

    if (!user && !isAdmin) {
      return jsonResponse(
        { error: "Unauthorized" },
        { status: 401 },
        pendingCookies
      );
    }

    const result = await getTeamPptxDownload(teamId);

    const isOwner =
      Boolean(user) &&
      (result.team.user_id === user?.id ||
        normalizeEmail(result.team.leader_email) ===
          normalizeEmail(user?.email ?? ""));

    if (!isAdmin && !isOwner) {
      return jsonResponse({ error: "Forbidden" }, { status: 403 });
    }

    if (result.signedUrl) {
      return redirectResponse(result.signedUrl, 307, pendingCookies);
    }

    if (!result.buffer) {
      return jsonResponse({ error: "File unavailable" }, { status: 404 });
    }

    const safeFileName = sanitizeUploadFilename(result.fileName);
    const mime = safeFileName.toLowerCase().endsWith(".ppt")
      ? "application/vnd.ms-powerpoint"
      : "application/vnd.openxmlformats-officedocument.presentationml.presentation";

    return new Response(new Uint8Array(result.buffer), {
      status: 200,
      headers: {
        "Content-Type": mime,
        "Content-Disposition": `attachment; filename="${safeFileName}"`,
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "private, no-store",
      },
    });
  } catch (error) {
    if (error instanceof AppError) {
      return jsonResponse({ error: error.message }, { status: error.status });
    }
    return jsonResponse(
      { error: "Unable to download presentation" },
      { status: 500 }
    );
  }
}
