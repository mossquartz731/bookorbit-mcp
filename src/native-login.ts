import { createHash, randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { z } from "zod";
import type { AppConfig } from "./config.js";
import { credentialsSchema, SessionStore, SessionIdentityError } from "./session.js";
import { BookOrbitClient, BookOrbitError } from "./bookorbit-client.js";

const providerSchema = z.object({
  slug: z.string(),
  clientId: z.string(),
  scopes: z.string(),
});

const linkedIdentitiesSchema = z.array(
  z.object({
    providerSlug: z.string(),
    oidcIssuer: z.string(),
    oidcSubject: z.string(),
  }),
);

class UnexpectedEnrollmentIdentityError extends Error {}

export const ENROLLMENT_PATH = "/mcp/enroll";
const MAX_PENDING_ATTEMPTS = 16;

class InvalidCallbackError extends Error {
  constructor(readonly reason: "invalid_state" | "invalid_code" | "idp_error") {
    super("Invalid SSO callback.");
  }
}

function expectedOidcIdentity(env: NodeJS.ProcessEnv) {
  const issuer = env.SSO_EXPECTED_ISSUER?.trim();
  const subject = env.SSO_EXPECTED_SUBJECT?.trim();
  if (Boolean(issuer) !== Boolean(subject))
    throw new Error("Set SSO_EXPECTED_ISSUER and SSO_EXPECTED_SUBJECT together.");
  return issuer && subject ? { issuer, subject } : undefined;
}

async function matchesExpectedOidcIdentity(
  client: BookOrbitClient,
  expected: NonNullable<ReturnType<typeof expectedOidcIdentity>>,
  providerSlug?: string,
): Promise<boolean> {
  const identities = linkedIdentitiesSchema.parse(await client.getLinkedOidcIdentities());
  return identities.some(
    (identity) =>
      (!providerSlug || identity.providerSlug === providerSlug) &&
      identity.oidcIssuer === expected.issuer &&
      identity.oidcSubject === expected.subject,
  );
}

/** Check the saved access credential before exposing MCP tools to the gateway. */
export async function loadVerifiedSavedSession(
  store: SessionStore,
  env: NodeJS.ProcessEnv = process.env,
) {
  const expected = expectedOidcIdentity(env);
  let session;
  try {
    session = await store.load();
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw error;
  }
  if (!expected) return session;
  let reason = "missing_credentials";
  if (session.credentials) {
    // Verify the existing access token without rotating or revoking credentials
    // that the operator may need to restore.
    const client = new BookOrbitClient({
      baseUrl: store.baseUrl,
      token: session.credentials.accessToken,
    });
    try {
      if (await matchesExpectedOidcIdentity(client, expected, env.SSO_PROVIDER))
        return session;
      reason = "unexpected_oidc_identity";
    } catch (error) {
      if (!(error instanceof BookOrbitError) || ![401, 403].includes(error.status))
        throw new Error(
          "BookOrbit is unavailable for saved-session identity verification.",
          { cause: error },
        );
      reason = "access_credential_denied";
    }
  }
  await store.archive();
  console.error(`Stored BookOrbit session archived (${reason}).`);
  return undefined;
}

/** Reuse BookOrbit's allowed web callback without taking over its normal reader callback. */
export function validateRedirect(baseUrl: string, raw: string): URL {
  const redirect = new URL(raw);
  const base = new URL(baseUrl);
  if (
    redirect.protocol !== "https:" ||
    redirect.origin !== base.origin ||
    redirect.pathname !== "/oauth2-callback" ||
    redirect.username ||
    redirect.password ||
    redirect.hash ||
    redirect.search !== "?bookorbit_mcp=1"
  ) {
    throw new Error(
      "SSO_REDIRECT_URI must be BOOKORBIT_URL's HTTPS origin + /oauth2-callback?bookorbit_mcp=1. Route only this query variant to the enrollment listener and allow it in your existing IdP client.",
    );
  }
  return redirect;
}

/** State is checked before BookOrbit receives the code; the PKCE verifier stays in this process. */
export function callbackCode(url: URL, state: string): string {
  if (
    url.searchParams.getAll("state").length !== 1 ||
    url.searchParams.get("state") !== state
  )
    throw new InvalidCallbackError("invalid_state");
  if (url.searchParams.has("error")) throw new InvalidCallbackError("idp_error");
  const [code, ...duplicates] = url.searchParams.getAll("code");
  if (!code || duplicates.length || code.length > 2048)
    throw new InvalidCallbackError("invalid_code");
  return code;
}

/** Serve native enrollment until sign-in succeeds or a one-shot attempt expires. */
export async function nativeLogin(
  config: AppConfig,
  { env = process.env, continuous = false } = {},
): Promise<void> {
  if (!config.sessionFile) throw new Error("Set BOOKORBIT_SESSION_FILE for native SSO.");
  const ttlSeconds = Number(env.SSO_ENROLLMENT_TTL_SECONDS ?? "300");
  if (!Number.isInteger(ttlSeconds) || ttlSeconds < 1 || ttlSeconds > 1800)
    throw new Error("SSO_ENROLLMENT_TTL_SECONDS must be an integer from 1 to 1800.");
  const expected = expectedOidcIdentity(env);
  const store = new SessionStore(config.sessionFile, config.client.baseUrl);
  let existing;
  try {
    existing = await store.load();
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }
  if (existing?.credentials)
    throw new Error(
      "A usable native session already exists; revoke it in BookOrbit before re-enrollment.",
    );
  if (continuous && !expected && !existing)
    throw new Error(
      "Configure the expected OIDC identity or use the local login command for first enrollment.",
    );
  const redirect = validateRedirect(config.client.baseUrl, env.SSO_REDIRECT_URI ?? "");
  const api = `${config.client.baseUrl}/api/v1`;
  async function json(path: string, body?: unknown): Promise<unknown> {
    const headers = new Headers({ "Content-Type": "application/json" });
    const response = await fetch(`${api}${path}`, {
      method: body === undefined ? "GET" : "POST",
      redirect: "error",
      signal: AbortSignal.timeout(30_000),
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (!response.ok)
      throw new Error(`BookOrbit SSO request failed (${response.status}).`);
    return response.json();
  }
  async function prepareAttempt() {
    const providers = z
      .array(providerSchema)
      .parse(await json("/app-settings/oidc/providers/public"));
    const provider = env.SSO_PROVIDER
      ? providers.find((p) => p.slug === env.SSO_PROVIDER)
      : providers.length === 1
        ? providers[0]
        : undefined;
    if (!provider)
      throw new Error("Set SSO_PROVIDER to an enabled BookOrbit provider slug.");
    const { slug, clientId, scopes } = provider;
    const expiresAt = Date.now() + ttlSeconds * 1000;
    const { state, authorizationEndpoint } = z
      .object({ state: z.string().min(1), authorizationEndpoint: z.string().url() })
      .parse(await json(`/auth/oidc/${encodeURIComponent(slug)}/state`, {}));
    const verifier = randomBytes(32).toString("base64url");
    const nonce = randomBytes(32).toString("base64url");
    const authorization = new URL(authorizationEndpoint);
    if (
      authorization.protocol !== "https:" ||
      authorization.username ||
      authorization.password
    )
      throw new Error("SSO requires an HTTPS authorization endpoint.");
    for (const [key, value] of Object.entries({
      response_type: "code",
      client_id: clientId,
      redirect_uri: redirect.href,
      scope: scopes,
      state,
      nonce,
      code_challenge: createHash("sha256").update(verifier).digest("base64url"),
      code_challenge_method: "S256",
    }))
      authorization.searchParams.set(key, value);
    return { state, verifier, nonce, authorization, slug, expiresAt };
  }

  const cliAttempt = continuous ? undefined : await prepareAttempt();
  const allowedHosts = config.allowedHosts ?? [
    `127.0.0.1:${config.port}`,
    `localhost:${config.port}`,
    `[::1]:${config.port}`,
  ];
  await new Promise<void>((resolve, reject) => {
    const pending = new Map<string, Awaited<ReturnType<typeof prepareAttempt>>>();
    let starting = 0;
    let exchanging = false;
    let closing = false;
    let timer: ReturnType<typeof setTimeout>;
    const server = createServer(async (req, res) => {
      res.setHeader("Cache-Control", "no-store");
      res.setHeader("Referrer-Policy", "no-referrer");
      res.setHeader("Content-Type", "text/plain; charset=utf-8");
      const url = new URL(req.url ?? "/", redirect.origin);
      if (continuous && url.pathname === ENROLLMENT_PATH) {
        if (req.headers.host !== redirect.host) {
          res.writeHead(403).end();
          return;
        }
        if (req.method !== "GET") {
          res.writeHead(405, { Allow: "GET" }).end();
          return;
        }
        for (const [state, attempt] of pending) {
          if (attempt.expiresAt <= Date.now()) pending.delete(state);
        }
        if (closing || exchanging || pending.size + starting >= MAX_PENDING_ATTEMPTS) {
          res
            .writeHead(503, { "Retry-After": "60" })
            .end("Try enrollment again shortly.");
          return;
        }
        starting++;
        try {
          const attempt = await prepareAttempt();
          if (closing || exchanging || attempt.expiresAt <= Date.now()) {
            res.writeHead(503).end("Try enrollment again shortly.");
            return;
          }
          pending.set(attempt.state, attempt);
          res.writeHead(302, { Location: attempt.authorization.href }).end();
        } catch {
          console.error("Native SSO could not start an enrollment attempt.");
          res.writeHead(503).end("BookOrbit sign-in is temporarily unavailable.");
        } finally {
          starting--;
        }
        return;
      }
      if (continuous && url.pathname === "/mcp") {
        if (
          req.headers.origin !== undefined ||
          !allowedHosts.includes(req.headers.host ?? "")
        ) {
          res.writeHead(403).end();
          return;
        }
        res
          .writeHead(503)
          .end("BookOrbit MCP unavailable until native SSO enrollment completes.");
        return;
      }
      if (
        req.method !== "GET" ||
        url.pathname !== redirect.pathname ||
        url.searchParams.getAll("bookorbit_mcp").length !== 1 ||
        url.searchParams.get("bookorbit_mcp") !== "1"
      ) {
        res.writeHead(404).end();
        return;
      }
      const requestedState = url.searchParams.get("state");
      const attempt = cliAttempt
        ? pending.get(cliAttempt.state)
        : pending.get(requestedState ?? "");
      if (!attempt || attempt.expiresAt <= Date.now()) {
        const reason = attempt
          ? "expired_attempt"
          : pending.size
            ? "invalid_state"
            : "no_pending_attempt";
        if (attempt) pending.delete(attempt.state);
        console.error(`Native SSO callback rejected (${reason}).`);
        res.writeHead(400).end("Invalid or expired sign-in callback.");
        return;
      }
      const { state, verifier, nonce, slug } = attempt;
      let code: string;
      try {
        code = callbackCode(url, state);
      } catch (error) {
        const reason =
          error instanceof InvalidCallbackError ? error.reason : "invalid_callback";
        console.error(`Native SSO callback rejected (${reason}).`);
        res.writeHead(400).end("Invalid or expired sign-in callback.");
        return;
      }
      if (closing || exchanging) {
        res
          .writeHead(503, { "Retry-After": "1" })
          .end("An enrollment is finishing. Try again shortly.");
        return;
      }
      // BookOrbit accepts a single credential writer, and each attempt is used once.
      exchanging = true;
      pending.delete(state);
      clearTimeout(timer);
      let stage = "code_exchange";
      try {
        const body = await json("/auth/oidc/callback", {
          code,
          codeVerifier: verifier,
          redirectUri: redirect.href,
          nonce,
          state,
          clientKind: "native",
          deviceLabel: "bookorbit-mcp",
        });
        stage = "session_validation";
        const credentials = credentialsSchema.parse(body);
        const { user } = z
          .object({
            user: z.object({
              id: z.number().int().positive(),
              username: z.string().min(1),
            }),
          })
          .parse(body);
        try {
          if (expected) {
            // BookOrbit links the validated callback identity to this session's user.
            const client = new BookOrbitClient({
              baseUrl: config.client.baseUrl,
              token: credentials.accessToken,
            });
            if (!(await matchesExpectedOidcIdentity(client, expected, slug)))
              throw new UnexpectedEnrollmentIdentityError(
                "Sign in with the configured OIDC account to enroll Books MCP.",
              );
          }
          await store.save({
            credentials,
            baseUrl: config.client.baseUrl,
            userId: user.id,
            username: user.username,
          });
        } catch (error) {
          // Retire a newly issued session that cannot become this connector's identity.
          await json("/auth/logout", { refreshToken: credentials.refreshToken }).catch(
            () => undefined,
          );
          throw error;
        }
        res.end("BookOrbit MCP enrolled. You can close this window.");
        finish();
      } catch (error) {
        if (
          error instanceof SessionIdentityError ||
          error instanceof UnexpectedEnrollmentIdentityError
        ) {
          res
            .writeHead(403)
            .end(
              error instanceof UnexpectedEnrollmentIdentityError
                ? error.message
                : "Sign in with the previously enrolled BookOrbit account.",
            );
          if (continuous) {
            console.error(error.message);
          } else {
            finish(error);
          }
          return;
        }
        res
          .writeHead(502)
          .end(
            "Enrollment failed. Return to the terminal; no credentials are displayed here.",
          );
        const message = `Native SSO enrollment failed (${stage}).`;
        if (continuous) console.error(message);
        else finish(new Error(message));
      } finally {
        exchanging = false;
      }
    });
    function finish(error?: Error) {
      closing = true;
      clearTimeout(timer);
      server.close(() => {
        if (error) reject(error);
        else resolve();
      });
    }
    server.requestTimeout = 30_000;
    server.on("error", (error) => finish(error));
    server.listen(config.port, config.host, () => {
      if (!cliAttempt) {
        console.error(
          `BookOrbit MCP enrollment is waiting at ${redirect.origin}${ENROLLMENT_PATH}.`,
        );
        return;
      }
      pending.set(cliAttempt.state, cliAttempt);
      console.error(
        `Complete native BookOrbit sign-in:\n${cliAttempt.authorization.href}\nWaiting up to ${ttlSeconds} seconds.`,
      );
      timer = setTimeout(
        () => finish(new Error(`SSO enrollment expired after ${ttlSeconds} seconds.`)),
        Math.max(0, cliAttempt.expiresAt - Date.now()),
      );
    });
  });
}
