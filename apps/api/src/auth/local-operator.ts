import type { PrismaClient } from "@rakazo/db";
import { bootstrapSessionSpace, runAsSystem } from "@rakazo/db";
import type { Context } from "hono";
import { z } from "zod";

export const LOCAL_OPERATOR_USER_ID = "local-operator";
export const LOCAL_OPERATOR_SESSION_ID = "local-operator-session";
const LOCAL_OPERATOR_SESSION_TOKEN = "local-operator-session-token";
export const LOCAL_OPERATOR_EMAIL = "operator@rakazo.local";
export const LOCAL_OPERATOR_NAME = "Local Operator";

const LOCAL_SESSION_EXPIRES_AT = new Date("2099-12-31T23:59:59.000Z");

const DISABLED_AUTH_EXACT_PATHS = new Set([
  "/first-account",
  "/forget-password",
  "/request-password-reset",
  "/reset-password",
  "/send-verification-email",
  "/verify-email",
  "/link-social",
  "/delete-user",
  "/change-password",
  "/set-password",
]);

const DISABLED_AUTH_PREFIXES = [
  "/sign-up",
  "/sign-in",
  "/forget-password/",
  "/reset-password/",
  "/email-otp/",
  "/passkey/",
  "/callback/",
  "/delete-user/",
  "/account-switching/",
];

const updateUserInput = z.object({
  name: z.string().trim().min(1).max(80).optional(),
  image: z.string().nullable().optional(),
});

const bootstrapped = new WeakMap<PrismaClient, Promise<void>>();

type LocalOperatorSession = {
  session: {
    id: string;
    token: string;
    userId: string;
    expiresAt: Date;
    createdAt: Date;
    updatedAt: Date;
    ipAddress: string | null;
    userAgent: string | null;
    activeOrganizationId: string | null;
  };
  user: {
    id: string;
    name: string;
    email: string;
    emailVerified: boolean;
    image: string | null;
    createdAt: Date;
    updatedAt: Date;
    labs: string[];
  };
};

async function bootstrapLocalOperator(prisma: PrismaClient): Promise<void> {
  await runAsSystem("bootstrap local operator account", async () => {
    let user = await prisma.user.findUnique({
      where: { id: LOCAL_OPERATOR_USER_ID },
      select: { id: true, emailVerified: true, serverAdmin: true, canManageMessaging: true },
    });

    if (!user) {
      user = await prisma.user.findFirst({
        where: { deactivatedAt: null, accountTeardownStarted: false },
        orderBy: { createdAt: "asc" },
        select: { id: true, emailVerified: true, serverAdmin: true, canManageMessaging: true },
      });
    }

    if (!user) {
      user = await prisma.user.create({
        data: {
          id: LOCAL_OPERATOR_USER_ID,
          name: LOCAL_OPERATOR_NAME,
          email: LOCAL_OPERATOR_EMAIL,
          emailVerified: true,
          serverAdmin: true,
          canManageMessaging: true,
        },
        select: { id: true, emailVerified: true, serverAdmin: true, canManageMessaging: true },
      });
    } else if (!user.emailVerified || !user.serverAdmin || !user.canManageMessaging) {
      await prisma.user.update({
        where: { id: user.id },
        data: { emailVerified: true, serverAdmin: true, canManageMessaging: true },
      });
    }

    const { spaceId } = await bootstrapSessionSpace(prisma, { id: user.id });

    await prisma.session.upsert({
      where: { id: LOCAL_OPERATOR_SESSION_ID },
      create: {
        id: LOCAL_OPERATOR_SESSION_ID,
        token: LOCAL_OPERATOR_SESSION_TOKEN,
        userId: user.id,
        expiresAt: LOCAL_SESSION_EXPIRES_AT,
        activeOrganizationId: spaceId,
      },
      update: {
        userId: user.id,
        expiresAt: LOCAL_SESSION_EXPIRES_AT,
      },
    });
  });
}

async function readLocalOperatorSession(
  prisma: PrismaClient,
): Promise<LocalOperatorSession | null> {
  const row = await runAsSystem("read local operator session", () =>
    prisma.session.findUnique({
      where: { id: LOCAL_OPERATOR_SESSION_ID },
      select: {
        id: true,
        token: true,
        userId: true,
        expiresAt: true,
        createdAt: true,
        updatedAt: true,
        ipAddress: true,
        userAgent: true,
        activeOrganizationId: true,
        user: {
          select: {
            id: true,
            name: true,
            email: true,
            emailVerified: true,
            image: true,
            createdAt: true,
            updatedAt: true,
            labs: true,
          },
        },
      },
    }),
  );
  if (!row?.user) return null;
  const { user, ...session } = row;
  return { session, user };
}

/**
 * Resolves the single local operator session, provisioning the operator user,
 * default Space, and durable session row on first use.
 */
export async function ensureLocalOperatorSession(
  prisma: PrismaClient,
): Promise<LocalOperatorSession> {
  let ready = bootstrapped.get(prisma);
  if (!ready) {
    ready = bootstrapLocalOperator(prisma).catch((error) => {
      bootstrapped.delete(prisma);
      throw error;
    });
    bootstrapped.set(prisma, ready);
  }
  await ready;

  const existing = await readLocalOperatorSession(prisma);
  if (existing) return existing;

  // Heal if the local session row was cleared (e.g. DB reset during development).
  bootstrapped.delete(prisma);
  await bootstrapLocalOperator(prisma);
  const healed = await readLocalOperatorSession(prisma);
  if (!healed) throw new Error("Failed to initialize local operator session");
  return healed;
}

export function isDisabledLocalAuthPath(path: string): boolean {
  if (DISABLED_AUTH_EXACT_PATHS.has(path)) return true;
  return DISABLED_AUTH_PREFIXES.some((prefix) => path === prefix || path.startsWith(prefix));
}

/**
 * Intercepts `/api/auth/*` in local operator mode: always serves the local
 * operator session, handles profile updates locally, and blocks all account
 * creation / sign-in / password / passkey / social-auth flows.
 */
export async function handleLocalOperatorAuth(
  c: Context,
  prisma: PrismaClient,
): Promise<Response | null> {
  const path = new URL(c.req.url).pathname.replace(/^\/api\/auth/, "") || "/";

  if (c.req.method === "GET" && path === "/get-session") {
    const session = await ensureLocalOperatorSession(prisma);
    return c.json(session, 200, { "cache-control": "no-store" });
  }

  if (c.req.method === "POST" && path === "/sign-out") {
    return c.json({ success: true }, 200, { "cache-control": "no-store" });
  }

  if (c.req.method === "GET" && path === "/account-security") {
    return c.json(
      {
        hasPassword: false,
        passwordChangeEnabled: false,
        emailDeletion: false,
        sso: null,
        ssoLinked: false,
        linkedProviderIds: [],
        freshOidcAuth: false,
      },
      200,
      { "cache-control": "no-store" },
    );
  }

  if (c.req.method === "GET" && path === "/account-switching/accounts") {
    return c.json([], 200, { "cache-control": "no-store" });
  }

  if (c.req.method === "POST" && path === "/update-user") {
    let body: unknown;
    try {
      body = await c.req.json();
    } catch (error) {
      if (!(error instanceof SyntaxError)) throw error;
      return c.json({ message: "Invalid profile update" }, 400);
    }
    const parsed = updateUserInput.safeParse(body);
    if (!parsed.success) {
      return c.json({ message: "Invalid profile update" }, 400);
    }
    const { user } = await ensureLocalOperatorSession(prisma);
    await runAsSystem("update local operator profile", () =>
      prisma.user.update({
        where: { id: user.id },
        data: {
          ...(parsed.data.name !== undefined ? { name: parsed.data.name } : {}),
          ...(parsed.data.image !== undefined ? { image: parsed.data.image } : {}),
        },
      }),
    );
    return c.json({ status: true }, 200, { "cache-control": "no-store" });
  }

  if (isDisabledLocalAuthPath(path)) {
    return c.json(
      { error: "Account registration and sign-in are disabled in local operator mode." },
      404,
    );
  }

  return null;
}
