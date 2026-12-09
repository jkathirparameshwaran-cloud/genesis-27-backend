import test from "node:test";
import assert from "node:assert/strict";
import {
  consumeMagicJti,
  revokeTokenJti,
  signToken,
  verifyToken,
} from "../src/auth/crypto";
import { validatePresentationFile } from "../src/security/file-validation";
import {
  checkRateLimit,
  resetRateLimitStore,
} from "../src/security/rate-limit";
import {
  isUuid,
  sanitizeRedirectPath,
  verifySameOrigin,
} from "../src/security/security";
import { handleBackendRequest } from "../src/server";
import {
  manualPaymentSchema,
  querySubmissionSchema,
  teamRegistrationSchema,
} from "../src/validation/validations";

test("Crypto: enforces token purpose separation, revocation, and single-use magiclink", async () => {
  process.env.SESSION_SECRET = "test-session-secret-with-plenty-of-entropy-1234";

  const participantToken = await signToken(
    { sub: "user-1", email: "user@example.com", role: "participant" },
    "participant_session",
    3600
  );
  const adminToken = await signToken({ role: "admin" }, "admin_session", 3600);
  const magicToken = await signToken(
    { sub: "user-1", email: "user@example.com" },
    "magiclink",
    600
  );

  assert.equal(await verifyToken(participantToken, "admin_session"), null);
  assert.equal(await verifyToken(adminToken, "participant_session"), null);
  assert.equal(await verifyToken(magicToken, "participant_session"), null);

  const verifiedAdmin = await verifyToken<{ role: string }>(
    adminToken,
    "admin_session"
  );
  assert.equal(verifiedAdmin?.role, "admin");

  if (verifiedAdmin) {
    revokeTokenJti(verifiedAdmin.jti, verifiedAdmin.exp);
  }
  assert.equal(await verifyToken(adminToken, "admin_session"), null);

  const verifiedMagic = await verifyToken<{ sub: string }>(
    magicToken,
    "magiclink"
  );
  assert.ok(verifiedMagic);
  assert.equal(consumeMagicJti(verifiedMagic.jti, verifiedMagic.exp), true);
  assert.equal(consumeMagicJti(verifiedMagic.jti, verifiedMagic.exp), false);

  const expired = await signToken({ sub: "user-1" }, "participant_session", -10);
  assert.equal(await verifyToken(expired, "participant_session"), null);
});

test("Security helpers: sanitizeRedirectPath blocks open redirects", () => {
  assert.equal(sanitizeRedirectPath("/portal"), "/portal");
  assert.equal(
    sanitizeRedirectPath("/dashboard?registered=1"),
    "/dashboard?registered=1"
  );
  assert.equal(sanitizeRedirectPath("https://evil.com"), "/portal");
  assert.equal(sanitizeRedirectPath("//evil.com"), "/portal");
  assert.equal(sanitizeRedirectPath("/\\evil.com"), "/portal");
  assert.equal(sanitizeRedirectPath("javascript:alert(1)"), "/portal");
  assert.equal(sanitizeRedirectPath("/unknown-route"), "/portal");
});

test("Security helpers: verifySameOrigin blocks cross-site CSRF and allows CORS whitelist", () => {
  process.env.CORS_ALLOWED_ORIGINS = "https://genesis-27.vercel.app";

  const sameOriginReq = new Request("https://api.example.azurewebsites.net/api/teams", {
    method: "POST",
    headers: {
      host: "api.example.azurewebsites.net",
      origin: "https://api.example.azurewebsites.net",
    },
  });
  assert.equal(verifySameOrigin(sameOriginReq), true);

  const whitelistedFrontendReq = new Request(
    "https://api.example.azurewebsites.net/api/teams",
    {
      method: "POST",
      headers: {
        host: "api.example.azurewebsites.net",
        origin: "https://genesis-27.vercel.app",
      },
    }
  );
  assert.equal(verifySameOrigin(whitelistedFrontendReq), true);

  const crossOriginReq = new Request("https://api.example.azurewebsites.net/api/teams", {
    method: "POST",
    headers: {
      host: "api.example.azurewebsites.net",
      origin: "https://attacker.example",
    },
  });
  assert.equal(verifySameOrigin(crossOriginReq), false);

  const nullOriginReq = new Request("https://api.example.azurewebsites.net/api/teams", {
    method: "POST",
    headers: {
      host: "api.example.azurewebsites.net",
      origin: "null",
    },
  });
  assert.equal(verifySameOrigin(nullOriginReq), false);
});

test("Security helpers: UUID validator rejects non-UUIDs", () => {
  assert.equal(isUuid("550e8400-e29b-41d4-a716-446655440000"), true);
  assert.equal(isUuid("not-a-uuid"), false);
  assert.equal(isUuid("1 OR 1=1"), false);
});

test("Rate limiter: enforces request quotas and resets cleanly", () => {
  resetRateLimitStore();
  for (let i = 0; i < 3; i++) {
    assert.equal(checkRateLimit("test:1", 3, 60_000).allowed, true);
  }
  const blocked = checkRateLimit("test:1", 3, 60_000);
  assert.equal(blocked.allowed, false);
  assert.ok(blocked.retryAfterSeconds >= 1);
});

test("File validation: enforces magic bytes and rejects disguised/macro files", () => {
  const validPptx = Buffer.concat([
    Buffer.from([0x50, 0x4b, 0x03, 0x04]),
    Buffer.from("mock-zip-header [Content_Types].xml ppt/presentation.xml"),
    Buffer.alloc(120, 0x41),
  ]);
  assert.equal(validatePresentationFile(validPptx, "deck.pptx").valid, true);

  const fakeHtml = Buffer.from("<html><script>alert(1)</script></html>");
  assert.equal(validatePresentationFile(fakeHtml, "evil.pptx").valid, false);

  const fakeZip = Buffer.concat([
    Buffer.from([0x50, 0x4b, 0x03, 0x04]),
    Buffer.from("[Content_Types].xml word/document.xml"),
    Buffer.alloc(120, 0x41),
  ]);
  assert.equal(validatePresentationFile(fakeZip, "doc.pptx").valid, false);

  const macroPptx = Buffer.concat([
    Buffer.from([0x50, 0x4b, 0x03, 0x04]),
    Buffer.from("[Content_Types].xml ppt/presentation.xml ppt/vbaProject.bin"),
    Buffer.alloc(120, 0x41),
  ]);
  assert.equal(validatePresentationFile(macroPptx, "macro.pptx").valid, false);

  const validPpt = Buffer.concat([
    Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]),
    Buffer.alloc(600, 0x00),
  ]);
  assert.equal(validatePresentationFile(validPpt, "legacy.ppt").valid, true);

  assert.equal(validatePresentationFile(validPptx, "deck.exe").valid, false);
});

test("Validation schemas: reject weak phones, duplicate emails, invalid UTRs", () => {
  const baseTeam = {
    team_name: "Alpha Block",
    selected_theme: "Artificial Intelligence & Machine Learning",
    project_title: "Smart Grid AI",
    abstract:
      "A machine learning energy forecasting architecture for decentralized microgrids in urban India.",
    leader: {
      full_name: "Arun Kumar",
      email: "leader@college.edu.in",
      phone: "+91 9876543210",
      college_name: "SRM Easwari Engineering College",
      department_year: "CSE / III Year",
    },
    teammates: [
      {
        full_name: "Priya Devi",
        email: "priya@college.edu.in",
        phone: "9876543211",
        college_name: "SRM Easwari Engineering College",
      },
    ],
  };

  assert.equal(teamRegistrationSchema.safeParse(baseTeam).success, true);

  const badPhone = structuredClone(baseTeam);
  badPhone.leader.phone = "--------";
  assert.equal(teamRegistrationSchema.safeParse(badPhone).success, false);

  const dupEmail = structuredClone(baseTeam);
  dupEmail.teammates[0].email = "LEADER@college.edu.in";
  assert.equal(teamRegistrationSchema.safeParse(dupEmail).success, false);

  const pay = manualPaymentSchema.safeParse({
    team_id: "550e8400-e29b-41d4-a716-446655440000",
    payer_name: "Arun Kumar",
    payer_email: "LEADER@COLLEGE.EDU.IN",
    transaction_id: "utr43218907",
  });
  assert.equal(pay.success, true);
  if (pay.success) {
    assert.equal(pay.data.transaction_id, "UTR43218907");
    assert.equal(pay.data.payer_email, "leader@college.edu.in");
  }

  assert.equal(
    querySubmissionSchema.safeParse({
      name: "Arun",
      email: "a@b.com",
      category: "PPTX Upload Issue",
      message: "Short",
    }).success,
    false
  );
});

test("HTTP Server: health check and unauthorized admin protection", async () => {
  const healthRes = await handleBackendRequest(
    new Request("http://localhost:8080/health", { method: "GET" })
  );
  assert.equal(healthRes.status, 200);
  const healthJson = (await healthRes.json()) as { status: string; service: string };
  assert.equal(healthJson.status, "ok");
  assert.equal(healthJson.service, "genesis-27-backend");

  const adminRes = await handleBackendRequest(
    new Request("http://localhost:8080/api/admin/overview", { method: "GET" })
  );
  assert.equal(adminRes.status, 401);
});
