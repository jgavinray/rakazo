import type { TransactionalEmailProvider } from "@rakazo/adapter-kit";
import type { Auth } from "@rakazo/auth";
import { MOBILE_PASSKEY_SIGN_IN_PATH, publicSignInProviders } from "@rakazo/auth";
import type { AuthCapabilities } from "@rakazo/contracts";
import type { Db } from "@rakazo/db";
import type { Hono } from "hono";
import type { BillingService } from "../billing/billing.js";
import type { AppEnv } from "../env.js";
import { nativePasskeys } from "../http/app-association.js";
import { mountFirstAccount } from "./first-account.js";
import { cacheFirstAccountAvailability, firstAccountAvailable } from "./first-account-link.js";

/** `GET /api/auth/capabilities`: the sign-in options this deployment offers. */
export function mountAuthCapabilities(
  app: Hono,
  {
    env,
    auth,
    email,
    billing,
    prisma,
    localOperator = false,
  }: {
    env: AppEnv;
    auth: Auth;
    email: TransactionalEmailProvider | undefined;
    billing: BillingService | undefined;
    prisma: Db;
    localOperator?: boolean;
  },
) {
  const setupAvailability = cacheFirstAccountAvailability(() => firstAccountAvailable(prisma));
  app.get("/api/auth/capabilities", async (c) => {
    if (localOperator) {
      return c.json({
        sso: null,
        providers: [],
        passwordAuth: false,
        passwordReset: false,
        resetUrl: null,
        emailCode: false,
        registrationOpen: false,
        firstAccountSetup: undefined,
        billing: false,
        passkeyRpId: null,
        nativePasskeys: { ios: false, android: false },
        passkeySignInUrl: null,
        crispWebsiteId: null,
        demoAccount: null,
      } satisfies AuthCapabilities);
    }
    const registrationOpen = !env.firstAccountSetup && auth.registrationOpen(c.req.raw.headers);
    return c.json({
      sso: env.oidc
        ? { name: env.oidc.name, availability: auth.ssoAvailability() ?? "checking" }
        : null,
      providers: publicSignInProviders(env.social, env.oidc),
      passwordAuth: env.passwordAuth !== false,
      passwordReset: env.passwordAuth !== false && Boolean(email),
      resetUrl:
        env.passwordAuth !== false && email ? new URL("/reset-password", env.webOrigin).href : null,
      emailCode: auth.emailCodeSignIn,
      // Desktop admission can vary by request. Other deployments only need to signal closure.
      registrationOpen: env.desktopStackToken || !registrationOpen ? registrationOpen : undefined,
      firstAccountSetup: env.firstAccountSetup ? await setupAvailability.read() : undefined,
      billing: Boolean(billing),
      passkeyRpId: auth.passkeyRpId,
      nativePasskeys: nativePasskeys(env, auth.passkeyRpId),
      passkeySignInUrl: auth.passkeyRpId
        ? new URL(MOBILE_PASSKEY_SIGN_IN_PATH, env.webOrigin).href
        : null,
      crispWebsiteId: billing ? (env.crispWebsiteId ?? null) : null,
      demoAccount: env.demoAccount ?? null,
    } satisfies AuthCapabilities);
  });
  if (!localOperator) {
    mountFirstAccount(app, { env, auth, prisma, onSetupClosed: setupAvailability.close });
  }
}
