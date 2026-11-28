import { createHash, randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { z } from "zod";
import type { AppConfig } from "./config.js";
import { credentialsSchema, SessionStore, SessionIdentityError } from "./session.js";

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

class InvalidCallbackError extends Error {
  constructor(readonly reason: "invalid_state" | "invalid_code" | "idp_error") {
    super("Invalid SSO callback.");
  }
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
  const expectedIssuer = env.SSO_EXPECTED_ISSUER?.trim();
  const expectedSubject = env.SSO_EXPECTED_SUBJECT?.trim();
  if (Boolean(expectedIssuer) !== Boolean(expectedSubject))
    throw new Error("Set SSO_EXPECTED_ISSUER and SSO_EXPECTED_SUBJECT together.");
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
  const redirect = validateRedirect(config.client.baseUrl, env.SSO_REDIRECT_URI ?? "");
  const api = `${config.client.baseUrl}/api/v1`;
  async function json(
    path: string,
    body?: unknown,
    accessToken?: string,
  ): Promise<unknown> {
    const headers = new Headers({ "Content-Type": "application/json" });
    if (accessToken) headers.set("Authorization", `Bearer ${accessToken}`);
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
  const statePath = `/auth/oidc/${encodeURIComponent(slug)}/state`;
  async function prepareAttempt() {
    const { state, authorizationEndpoint } = z
      .object({ state: z.string().min(1), authorizationEndpoint: z.string().url() })
      .parse(await json(statePath, {}));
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
    return { state, verifier, nonce, authorization };
  }

  const firstAttempt = await prepareAttempt();
  const allowedHosts = config.allowedHosts ?? [
    `127.0.0.1:${config.port}`,
    `localhost:${config.port}`,
    `[::1]:${config.port}`,
  ];
  await new Promise<void>((resolve, reject) => {
    let attempt: typeof firstAttempt | undefined;
    let timer: ReturnType<typeof setTimeout>;
    const server = createServer(async (req, res) => {
      res.setHeader("Cache-Control", "no-store");
      res.setHeader("Referrer-Policy", "no-referrer");
      res.setHeader("Content-Type", "text/plain; charset=utf-8");
      const url = new URL(req.url ?? "/", redirect.origin);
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
      if (!attempt) {
        console.error("Native SSO callback rejected (no_pending_attempt).");
        res.writeHead(400).end("Invalid or expired sign-in callback.");
        return;
      }
      const { state, verifier, nonce } = attempt;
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
      // A valid callback consumes its attempt before the async exchange.
      attempt = undefined;
      clearTimeout(timer);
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
          if (expectedIssuer && expectedSubject) {
            // BookOrbit links the validated callback identity to this session's user.
            const identities = linkedIdentitiesSchema.parse(
              await json("/auth/oidc/identities", undefined, credentials.accessToken),
            );
            if (
              !identities.some(
                (identity) =>
                  identity.providerSlug === slug &&
                  identity.oidcIssuer === expectedIssuer &&
                  identity.oidcSubject === expectedSubject,
              )
            )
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
            renewAttempt();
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
        finish(new Error("Native SSO enrollment failed."));
      }
    });
    function startAttempt(next: typeof firstAttempt) {
      attempt = next;
      console.error(
        `Complete native BookOrbit sign-in:\n${next.authorization.href}\nWaiting up to ${ttlSeconds} seconds.`,
      );
      timer = setTimeout(() => {
        attempt = undefined;
        if (!continuous) {
          finish(new Error(`SSO enrollment expired after ${ttlSeconds} seconds.`));
          return;
        }
        renewAttempt();
      }, ttlSeconds * 1000);
    }
    function renewAttempt() {
      void prepareAttempt().then(startAttempt, finish);
    }
    function finish(error?: Error) {
      clearTimeout(timer);
      server.close(() => {
        if (error) reject(error);
        else resolve();
      });
    }
    server.requestTimeout = 30_000;
    server.on("error", (error) => finish(error));
    server.listen(config.port, config.host, () => startAttempt(firstAttempt));
  });
}
