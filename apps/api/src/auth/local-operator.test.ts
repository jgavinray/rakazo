import { Hono } from "hono";
import { describe, expect, it, vi } from "vitest";
import {
  handleLocalOperatorAuth,
  isDisabledLocalAuthPath,
  LOCAL_OPERATOR_EMAIL,
  LOCAL_OPERATOR_NAME,
  LOCAL_OPERATOR_SESSION_ID,
  LOCAL_OPERATOR_USER_ID,
} from "./local-operator.js";

function makeFakePrisma() {
  const now = new Date("2026-12-25T00:00:00.000Z");
  const userState = {
    id: LOCAL_OPERATOR_USER_ID,
    name: LOCAL_OPERATOR_NAME,
    email: LOCAL_OPERATOR_EMAIL,
    emailVerified: true,
    serverAdmin: true,
    canManageMessaging: true,
    image: null as string | null,
    createdAt: now,
    updatedAt: now,
    labs: [] as string[],
  };
  const sessionState = {
    id: LOCAL_OPERATOR_SESSION_ID,
    token: "local-operator-session-token",
    userId: LOCAL_OPERATOR_USER_ID,
    expiresAt: new Date("2099-12-31T23:59:59.000Z"),
    createdAt: now,
    updatedAt: now,
    ipAddress: null,
    userAgent: null,
    activeOrganizationId: "space-1",
  };
  let created = false;

  const prisma = {
    user: {
      findUnique: vi.fn(async () => (created ? userState : null)),
      findFirst: vi.fn(async () => null),
      create: vi.fn(async () => {
        created = true;
        return userState;
      }),
      update: vi.fn(async ({ data }: { data: { name?: string; image?: string | null } }) => {
        if (data.name !== undefined) userState.name = data.name;
        if (data.image !== undefined) userState.image = data.image;
        return userState;
      }),
    },
    session: {
      upsert: vi.fn(async () => sessionState),
      findUnique: vi.fn(async () => (created ? { ...sessionState, user: { ...userState } } : null)),
    },
    $transaction: vi.fn(async (fn: (tx: unknown) => Promise<unknown>) =>
      fn({
        $queryRaw: vi.fn(async () => [{ deactivatedAt: null }]),
        spaceMember: {
          findFirst: vi.fn(async () => ({ spaceId: "space-1" })),
        },
      }),
    ),
  };
  return { prisma: prisma as never, userState };
}

describe("local operator auth", () => {
  it("disables signup, signin, password, passkey, and account deletion paths", () => {
    for (const path of [
      "/sign-up/email",
      "/sign-in/email",
      "/sign-in/social",
      "/first-account",
      "/forget-password",
      "/request-password-reset",
      "/reset-password",
      "/email-otp/send-verification-otp",
      "/passkey/verify-registration",
      "/callback/google",
      "/delete-user",
      "/change-password",
      "/account-switching/switch",
    ]) {
      expect(isDisabledLocalAuthPath(path)).toBe(true);
    }
    expect(isDisabledLocalAuthPath("/get-session")).toBe(false);
    expect(isDisabledLocalAuthPath("/mcp/token")).toBe(false);
  });

  it("serves local operator session, profile update, and blocks sign-up/sign-in", async () => {
    const { prisma } = makeFakePrisma();
    const app = new Hono();
    app.on(["GET", "POST"], "/api/auth/*", async (c) => {
      const handled = await handleLocalOperatorAuth(c, prisma);
      return handled ?? c.json({ passthrough: true }, 200);
    });

    const sessionRes = await app.request("/api/auth/get-session");
    expect(sessionRes.status).toBe(200);
    const sessionBody = (await sessionRes.json()) as {
      user: { id: string; email: string; name: string };
      session: { id: string };
    };
    expect(sessionBody.user.id).toBe(LOCAL_OPERATOR_USER_ID);
    expect(sessionBody.user.email).toBe(LOCAL_OPERATOR_EMAIL);
    expect(sessionBody.session.id).toBe(LOCAL_OPERATOR_SESSION_ID);

    const signupRes = await app.request("/api/auth/sign-up/email", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: "a@b.com", password: "secret", name: "A" }),
    });
    expect(signupRes.status).toBe(404);

    const signinRes = await app.request("/api/auth/sign-in/email", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: "a@b.com", password: "secret" }),
    });
    expect(signinRes.status).toBe(404);

    const updateRes = await app.request("/api/auth/update-user", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: "Gavin" }),
    });
    expect(updateRes.status).toBe(200);

    const updatedSession = (await (await app.request("/api/auth/get-session")).json()) as {
      user: { name: string };
    };
    expect(updatedSession.user.name).toBe("Gavin");

    const securityRes = await app.request("/api/auth/account-security");
    expect(securityRes.status).toBe(200);
    expect(await securityRes.json()).toMatchObject({
      hasPassword: false,
      passwordChangeEnabled: false,
      emailDeletion: false,
    });
  });
});
