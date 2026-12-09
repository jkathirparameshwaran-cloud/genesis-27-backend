import {
  getCurrentUser,
  isAdminAuthenticated,
} from "../auth/auth";
import { getEventSettings, getTeamForUser } from "../db/repository";
import { jsonResponse, type PendingCookie } from "../http/response";

export async function handleBootstrapGet(request: Request): Promise<Response> {
  const pendingCookies: PendingCookie[] = [];
  const reqUrl = new URL(request.url);
  const includeTeam = reqUrl.searchParams.get("includeTeam") === "1";
  const includeAdmin = reqUrl.searchParams.get("includeAdmin") === "1";

  const [user, settings, isAdmin] = await Promise.all([
    getCurrentUser(request, pendingCookies),
    getEventSettings(request, pendingCookies),
    includeAdmin ? isAdminAuthenticated(request, pendingCookies) : Promise.resolve(false),
  ]);

  const team =
    includeTeam && user
      ? await getTeamForUser(user.id, user.email, request, pendingCookies)
      : null;

  return jsonResponse(
    {
      user,
      settings,
      team,
      isAdmin,
    },
    { headers: { "Cache-Control": "private, no-store" } },
    pendingCookies
  );
}
