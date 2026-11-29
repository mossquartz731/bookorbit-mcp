import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readdir, readFile, rm, stat, chmod } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer as createTcpServer } from "node:net";
import { createHash } from "node:crypto";
import { get, type IncomingMessage } from "node:http";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { BookOrbitClient } from "../src/bookorbit-client.js";
import { BookCache } from "../src/cache.js";
import { BookService } from "../src/book-service.js";
import { registerTools } from "../src/tools.js";
import { httpHandler } from "../src/http.js";
import { parsePdf } from "../src/pdf-text.js";
import {
  callbackCode,
  loadVerifiedSavedSession,
  nativeLogin,
  validateRedirect,
} from "../src/native-login.js";
import { SessionStore } from "../src/session.js";

const pdf = await readFile(new URL("./fixtures/outline.pdf", import.meta.url));

test("real PDF extraction preserves outline ranges, complete text and blank-page OCR signals", async () => {
  const { parsed, texts } = await parsePdf(pdf, 7, "Sample", "Writer");
  assert.deepEqual(
    parsed.sections.map((s) => [s.label, s.pageStart, s.pageEnd]),
    [
      ["One", 1, 1],
      ["Two", 2, 3],
    ],
  );
  assert.deepEqual(parsed.requiresOcrPages, [3]);
  assert.match(texts[0], /Chapter One: A book without inference\./);
  assert.match(texts[1], /Chapter Two: Notes remain in the reader\./);
  assert.match(texts[1], /\[Page 3\]/);
  assert.equal(
    parsed.totalChars,
    texts.reduce((n, t) => n + t.length, 0),
  );
});

test("native SSO callback accepts only the existing marked HTTPS callback and exact state", () => {
  assert.equal(
    validateRedirect(
      "https://books.example",
      "https://books.example/oauth2-callback?bookorbit_mcp=1",
    ).hostname,
    "books.example",
  );
  for (const raw of [
    "https://evil.example/oauth2-callback?bookorbit_mcp=1",
    "http://books.example/oauth2-callback?bookorbit_mcp=1",
    "https://books.example/oauth2-callback",
    "https://books.example/mcp?bookorbit_mcp=1",
  ])
    assert.throws(() => validateRedirect("https://books.example", raw));
  assert.equal(
    callbackCode(
      new URL("https://books.example/oauth2-callback?state=expected&code=one"),
      "expected",
    ),
    "one",
  );
  for (const query of [
    "state=wrong&code=x",
    "state=expected&state=wrong&code=x",
    "state=expected&code=x&code=y",
    "state=expected&error=denied",
  ])
    assert.throws(() =>
      callbackCode(new URL(`https://books.example/?${query}`), "expected"),
    );
});

test("startup verifies saved sessions, archives definitive rejections privately, and preserves records during outages", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "bookorbit-startup-identity-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const store = new SessionStore(join(dir, "session.json"), "https://books.example");
  const issuer = "https://sso.example/application/o/books/";
  const expected = {
    SSO_EXPECTED_ISSUER: issuer,
    SSO_EXPECTED_SUBJECT: "approved-subject",
  };
  const prior = {
    baseUrl: store.baseUrl,
    userId: 7,
    username: "previous-reader",
    credentials: { accessToken: "previous-token", refreshToken: "a".repeat(64) },
  };
  await store.save(prior);
  const original = await readFile(store.path, "utf8");
  let mode: "matched" | "wrong" | "outage" = "matched";
  t.mock.method(globalThis, "fetch", async (input: string, init?: RequestInit) => {
    assert.equal(new URL(input).pathname, "/api/v1/auth/oidc/identities");
    assert.equal(
      new Headers(init?.headers).get("Authorization"),
      "Bearer previous-token",
    );
    if (mode === "outage") return new Response(null, { status: 503 });
    return Response.json([
      {
        providerSlug: "fixture",
        oidcIssuer: issuer,
        oidcSubject: mode === "matched" ? "approved-subject" : "previous-subject",
      },
    ]);
  });
  assert.deepEqual(await loadVerifiedSavedSession(store, expected), prior);
  assert.equal(await readFile(store.path, "utf8"), original);

  mode = "outage";
  await assert.rejects(loadVerifiedSavedSession(store, expected), /unavailable/);
  assert.equal(await readFile(store.path, "utf8"), original);
  assert.deepEqual(await readdir(dir), ["session.json"]);

  mode = "wrong";
  assert.equal(await loadVerifiedSavedSession(store, expected), undefined);
  await assert.rejects(store.load(), { code: "ENOENT" });
  const [archive, ...others] = await readdir(dir);
  assert.equal(others.length, 0);
  assert.match(archive, /^session[.]json[.]unverified[.]/);
  assert.equal(await readFile(join(dir, archive), "utf8"), original);
  assert.equal((await stat(join(dir, archive))).mode & 0o077, 0);
  await store.save({ ...prior, userId: 8, username: "approved-reader" });
  assert.equal((await store.load()).userId, 8);
});

test("startup refreshes an expired access credential before deciding whether to archive", async (t) => {
  for (const scenario of [
    "matching",
    "wrong_identity",
    "revoked_refresh",
    "refresh_outage",
    "verification_outage",
    "network_outage",
  ] as const) {
    await t.test(scenario, async (t) => {
      const dir = await mkdtemp(join(tmpdir(), "bookorbit-startup-refresh-"));
      t.after(() => rm(dir, { recursive: true, force: true }));
      const store = new SessionStore(join(dir, "session.json"), "https://books.example");
      const issuer = "https://sso.example/application/o/books/";
      const expected = {
        SSO_EXPECTED_ISSUER: issuer,
        SSO_EXPECTED_SUBJECT: "approved-subject",
      };
      const original = {
        baseUrl: store.baseUrl,
        userId: 7,
        credentials: { accessToken: "expired-token", refreshToken: "a".repeat(64) },
      };
      const rotated = {
        ...original,
        credentials: { accessToken: "rotated-token", refreshToken: "b".repeat(64) },
      };
      await store.save(original);
      let refreshes = 0;
      t.mock.method(globalThis, "fetch", async (input: string, init?: RequestInit) => {
        const { pathname } = new URL(input);
        if (pathname === "/api/v1/auth/refresh") {
          refreshes++;
          assert.equal(
            JSON.parse(String(init?.body)).refreshToken,
            original.credentials.refreshToken,
          );
          if (scenario === "revoked_refresh") return new Response(null, { status: 401 });
          if (scenario === "refresh_outage") return new Response(null, { status: 503 });
          if (scenario === "network_outage")
            throw new TypeError("synthetic network failure");
          return Response.json(rotated.credentials);
        }
        assert.equal(pathname, "/api/v1/auth/oidc/identities");
        const token = new Headers(init?.headers).get("Authorization");
        if (token === "Bearer expired-token") return new Response(null, { status: 401 });
        assert.equal(token, "Bearer rotated-token");
        assert.deepEqual(await store.load(), rotated);
        if (scenario === "verification_outage")
          return new Response(null, { status: 503 });
        return Response.json([
          {
            providerSlug: "fixture",
            oidcIssuer: issuer,
            oidcSubject:
              scenario === "wrong_identity" ? "previous-subject" : "approved-subject",
          },
        ]);
      });

      if (scenario === "matching") {
        assert.deepEqual(await loadVerifiedSavedSession(store, expected), rotated);
        assert.deepEqual(await readdir(dir), ["session.json"]);
      } else if (scenario === "wrong_identity" || scenario === "revoked_refresh") {
        assert.equal(await loadVerifiedSavedSession(store, expected), undefined);
        await assert.rejects(store.load(), { code: "ENOENT" });
        const [backup, ...others] = await readdir(dir);
        assert.equal(others.length, 0);
        assert.match(backup, /^session[.]json[.]unverified[.]/);
        assert.deepEqual(
          JSON.parse(await readFile(join(dir, backup), "utf8")),
          scenario === "wrong_identity" ? rotated : original,
        );
        assert.equal((await stat(join(dir, backup))).mode & 0o077, 0);
      } else {
        await assert.rejects(loadVerifiedSavedSession(store, expected), /unavailable/);
        assert.deepEqual(await readdir(dir), ["session.json"]);
        assert.deepEqual(
          await store.load(),
          scenario === "verification_outage" ? rotated : original,
        );
      }
      assert.equal(refreshes, 1);
    });
  }
});

test(
  "HTTP enrollment starts on demand, keeps attempts independent and saves only the expected account",
  { timeout: 10_000 },
  async (t) => {
    const dir = await mkdtemp(join(tmpdir(), "bookorbit-enrollment-"));
    t.after(() => rm(dir, { recursive: true, force: true }));
    const store = new SessionStore(join(dir, "session.json"), "https://books.example");
    await store.save({
      baseUrl: store.baseUrl,
      userId: 7,
      username: "approved-reader",
      credentials: null,
    });
    const port = await new Promise<number>((resolve, reject) => {
      const socket = createTcpServer();
      socket.on("error", reject);
      socket.listen(0, "127.0.0.1", () => {
        const address = socket.address();
        assert.ok(address && typeof address === "object");
        socket.close(() => resolve(address.port));
      });
    });
    const origin = `http://127.0.0.1:${port}`;
    const redirect = `${store.baseUrl}/oauth2-callback?bookorbit_mcp=1`;
    const listening = Promise.withResolvers<void>();
    const issuer = "https://sso.example/application/o/books/";
    const subject = "approved-subject";
    const diagnostics: string[] = [];
    const localFetch = globalThis.fetch;
    const revoked: string[] = [];
    const authorizations = new Map<string, URL>();
    let attempts = 0;
    let exchanged = 0;
    t.mock.method(console, "error", (message: string) => {
      if (message.startsWith("BookOrbit MCP enrollment is waiting at")) {
        listening.resolve();
      } else {
        diagnostics.push(message);
      }
    });
    t.mock.method(globalThis, "fetch", async (input: string, init?: RequestInit) => {
      const { pathname } = new URL(input);
      if (pathname.endsWith("/providers/public"))
        return Response.json([
          { slug: "fixture", clientId: "fixture", scopes: "openid" },
        ]);
      if (pathname.endsWith("/state")) {
        const state = `state-${++attempts}`;
        return Response.json({
          state,
          authorizationEndpoint: "https://sso.example/authorize",
        });
      }
      if (pathname.endsWith("/logout")) {
        revoked.push(JSON.parse(String(init?.body)).refreshToken);
        return Response.json({});
      }
      if (pathname === "/api/v1/auth/oidc/identities") {
        const token = new Headers(init?.headers).get("Authorization");
        assert.equal(init?.method ?? "GET", "GET");
        assert.match(token ?? "", /^Bearer [a-z-]+$/);
        return Response.json([
          {
            providerSlug: "fixture",
            oidcIssuer:
              token === "Bearer wrong-issuer" ? "https://other.example/" : issuer,
            oidcSubject: token === "Bearer wrong-subject" ? "another-subject" : subject,
          },
        ]);
      }
      assert.equal(pathname, "/api/v1/auth/oidc/callback");
      const { code, codeVerifier, nonce, state } = JSON.parse(String(init?.body));
      const authorization = authorizations.get(state);
      assert.equal(
        createHash("sha256").update(codeVerifier).digest("base64url"),
        authorization?.searchParams.get("code_challenge"),
      );
      assert.equal(nonce, authorization?.searchParams.get("nonce"));
      const savedUser = code !== "wrong-local-user";
      exchanged++;
      return Response.json({
        user: {
          id: savedUser ? 7 : 8,
          username: savedUser ? "approved-reader" : "other",
        },
        accessToken: code,
        refreshToken: (code === "correct" ? "b" : "a").repeat(64),
      });
    });
    t.mock.timers.enable({ apis: ["Date"] });
    const enrollment = nativeLogin(
      {
        client: { baseUrl: store.baseUrl },
        cacheMaxMiB: 64,
        sessionFile: store.path,
        transport: "http",
        host: "127.0.0.1",
        port,
      },
      {
        env: {
          SSO_REDIRECT_URI: redirect,
          SSO_ENROLLMENT_TTL_SECONDS: "1800",
          SSO_EXPECTED_ISSUER: issuer,
          SSO_EXPECTED_SUBJECT: subject,
        },
        continuous: true,
      },
    );
    function callback(state: string | null, code: string) {
      return localFetch(
        `${origin}/oauth2-callback?bookorbit_mcp=1&state=${state}&code=${code}`,
      );
    }
    async function startAttempt() {
      const response = await new Promise<IncomingMessage>((resolve, reject) => {
        get(
          {
            hostname: "127.0.0.1",
            port,
            path: "/mcp/enroll",
            headers: { Host: "books.example" },
          },
          resolve,
        ).on("error", reject);
      });
      response.resume();
      assert.equal(response.statusCode, 302);
      assert.equal(response.headers["cache-control"], "no-store");
      const location = response.headers.location;
      assert.ok(location);
      const authorization = new URL(location);
      assert.equal(authorization.origin, "https://sso.example");
      assert.equal(authorization.searchParams.has("prompt"), false);
      assert.equal(authorization.searchParams.get("code_challenge_method"), "S256");
      const state = authorization.searchParams.get("state");
      assert.ok(state);
      authorizations.set(state, authorization);
      return authorization;
    }
    await listening.promise;
    assert.equal(attempts, 0);
    assert.equal((await localFetch(`${origin}/mcp`, { method: "POST" })).status, 503);
    assert.equal((await localFetch(`${origin}/mcp/enroll`)).status, 403);
    assert.equal((await callback("unsolicited", "code")).status, 400);
    const first = await startAttempt();
    const second = await startAttempt();
    for (const parameter of ["state", "nonce", "code_challenge"]) {
      assert.ok(first.searchParams.get(parameter));
      assert.notEqual(
        first.searchParams.get(parameter),
        second.searchParams.get(parameter),
      );
    }
    assert.equal((await callback("wrong-state", "code")).status, 400);
    const secondState = second.searchParams.get("state");
    for (const query of ["code=one&code=duplicate", "error=synthetic-idp-denial"]) {
      const response = await localFetch(
        `${origin}/oauth2-callback?bookorbit_mcp=1&state=${secondState}&${query}`,
      );
      assert.equal(response.status, 400);
      assert.equal(await response.text(), "Invalid or expired sign-in callback.");
    }
    assert.deepEqual(diagnostics, [
      "Native SSO callback rejected (no_pending_attempt).",
      "Native SSO callback rejected (invalid_state).",
      "Native SSO callback rejected (invalid_code).",
      "Native SSO callback rejected (idp_error).",
    ]);
    assert.equal(exchanged, 0);
    t.mock.timers.tick(300_000);
    const wrongUser = await callback(first.searchParams.get("state"), "wrong-local-user");
    assert.equal(wrongUser.status, 403);
    assert.doesNotMatch(await wrongUser.text(), /"approved-reader"/);
    assert.match(diagnostics.join("\n"), /username "approved-reader"/);
    assert.equal((await store.load()).credentials, null);
    assert.equal(
      (await callback(first.searchParams.get("state"), "wrong-local-user")).status,
      400,
    );
    const wrongIssuer = await callback(second.searchParams.get("state"), "wrong-issuer");
    assert.equal(wrongIssuer.status, 403);
    assert.match(await wrongIssuer.text(), /configured OIDC account/);
    assert.equal((await store.load()).credentials, null);
    const third = await startAttempt();
    t.mock.timers.tick(1_800_000);
    assert.equal(
      (await callback(third.searchParams.get("state"), "expired")).status,
      400,
    );
    assert.ok(diagnostics.includes("Native SSO callback rejected (expired_attempt)."));
    const fourth = await startAttempt();
    const wrongSubject = await callback(
      fourth.searchParams.get("state"),
      "wrong-subject",
    );
    assert.equal(wrongSubject.status, 403);
    assert.equal((await store.load()).credentials, null);
    assert.deepEqual(revoked, Array(3).fill("a".repeat(64)));
    const fifth = await startAttempt();
    const signedIn = await callback(fifth.searchParams.get("state"), "correct");
    assert.equal(signedIn.status, 200);
    assert.match(await signedIn.text(), /BookOrbit MCP enrolled/);
    await enrollment;
    assert.equal((await store.load()).username, "approved-reader");
    assert.equal((await store.load()).credentials?.refreshToken, "b".repeat(64));
  },
);

test("rotated native sessions survive restart privately, and concurrent 401s refresh once", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "bookorbit-session-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const store = new SessionStore(join(dir, "session.json"), "https://books.example");
  const initial = {
    baseUrl: "https://books.example",
    userId: 1,
    credentials: { accessToken: "expired", refreshToken: "a".repeat(64) },
  };
  await store.save(initial);
  let refreshes = 0;
  const client = new BookOrbitClient({
    baseUrl: initial.baseUrl,
    session: await store.load(),
    sessionStore: store,
    fetchImpl: async (input, init) => {
      if (String(input).endsWith("/auth/refresh")) {
        refreshes++;
        await new Promise((resolve) => setImmediate(resolve));
        return Response.json({ accessToken: "renewed", refreshToken: "b".repeat(64) });
      }
      if (new Headers(init?.headers).get("Authorization") !== "Bearer renewed")
        return new Response(null, { status: 401 });
      assert.equal(
        (await store.load()).credentials?.accessToken,
        "renewed",
        "rotation is durable before retry",
      );
      return Response.json({ id: 7 });
    },
  });
  const books = await Promise.all([
    client.getBook(7),
    client.getBook(7),
    client.getBook(7),
  ]);
  assert.ok(books.every((book) => book.id === 7));
  assert.equal(refreshes, 1);
  assert.equal(
    (await new SessionStore(store.path, initial.baseUrl).load()).credentials
      ?.refreshToken,
    "b".repeat(64),
  );
  assert.equal((await stat(store.path)).mode & 0o077, 0);
  await assert.rejects(
    new SessionStore(store.path, "https://other.example").load(),
    /another BookOrbit/,
  );
  await chmod(store.path, 0o644);
  await assert.rejects(store.load(), /private/);
});

test("SDK HTTP contract reads a PDF through pagination, downloads exact bytes, and denies revoked cached access", async () => {
  let authorized = true;
  let canDownload = false;
  const client = new BookOrbitClient({
    baseUrl: "https://books.example",
    token: "fixture",
    fetchImpl: async (input) => {
      if (!authorized) return new Response(null, { status: 403 });
      if (String(input).endsWith("/books/7"))
        return Response.json({
          id: 7,
          title: "Sample",
          authors: [{ id: 1, name: "Writer" }],
          files: [
            {
              id: 12,
              format: "pdf",
              sizeBytes: pdf.length,
              fileHash: "fixture-pdf",
              contentVersion: "1",
            },
          ],
        });
      if (String(input).endsWith("/books/files/12/serve")) return new Response(pdf);
      if (String(input).endsWith("/books/files/12/download"))
        return canDownload ? new Response(pdf) : new Response(null, { status: 403 });
      throw new Error("Unexpected fixture endpoint");
    },
  });
  const service = new BookService(client, new BookCache());
  const handler = httpHandler(() => {
    const server = new McpServer({ name: "fixture", version: "1" });
    registerTools(server, client, service);
    return server;
  }, ["connector.internal:3000"]);
  async function rpc(method: string, params?: unknown) {
    const response = await handler(
      new Request("http://connector.internal:3000/mcp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      }),
    );
    assert.equal(response.status, 200);
    return (await response.json()).result;
  }
  const init = await rpc("initialize", {
    protocolVersion: "2025-03-26",
    capabilities: {},
    clientInfo: { name: "offline", version: "1" },
  });
  assert.equal(init.serverInfo.name, "fixture");
  const list = await rpc("tools/list");
  assert.ok(list.tools.some((tool: { name: string }) => tool.name === "get_book_file"));
  const chapters = await rpc("tools/call", {
    name: "list_chapters",
    arguments: { bookId: 7 },
  });
  assert.equal(JSON.parse(chapters.content[0].text).author, "Writer");
  let offset: number | null = 0;
  let full = "";
  while (offset !== null) {
    const result = await rpc("tools/call", {
      name: "get_book_text",
      arguments: { bookId: 7, fileId: 12, offset, maxChars: 23 },
    });
    assert.ok(!result.isError, JSON.stringify(result));
    const page = JSON.parse(result.content[0].text);
    full += page.text;
    assert.ok(page.nextOffset === null || page.nextOffset > offset);
    offset = page.nextOffset;
  }
  const expected = (await parsePdf(pdf, 7, "Sample", "Writer")).texts.join("\n\n");
  assert.equal(full, expected, "continuation loses and duplicates no characters");
  const noDownload = await rpc("tools/call", {
    name: "get_book_file",
    arguments: { bookId: 7, fileId: 12 },
  });
  assert.equal(
    noDownload.isError,
    true,
    "PDF text access does not grant original-file download",
  );
  canDownload = true;
  const file = await rpc("tools/call", {
    name: "get_book_file",
    arguments: { bookId: 7, fileId: 12 },
  });
  assert.equal(file.content[0].resource.mimeType, "application/pdf");
  assert.deepEqual(Buffer.from(file.content[0].resource.blob, "base64"), pdf);
  authorized = false;
  const denied = await rpc("tools/call", {
    name: "get_book_text",
    arguments: { bookId: 7 },
  });
  assert.equal(denied.isError, true);
  assert.match(denied.content[0].text, /403/);
  for (const headers of [
    { Host: "attacker.example" },
    { Origin: "https://attacker.example" },
  ])
    assert.equal(
      (
        await handler(
          new Request("http://connector.internal:3000/mcp", { method: "POST", headers }),
        )
      ).status,
      403,
    );
  assert.equal(
    (await handler(new Request("http://connector.internal:3000/mcp"))).status,
    405,
  );
});

test("only a definitively rejected refresh retires credentials and permits same-account re-enrollment", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "bookorbit-expiry-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const store = new SessionStore(join(dir, "session.json"), "https://books.example");
  const original = {
    baseUrl: store.baseUrl,
    userId: 1,
    credentials: { accessToken: "expired", refreshToken: "a".repeat(64) },
  };
  for (const status of [503, 401]) {
    await store.save(original);
    let reenrollments = 0;
    const client = new BookOrbitClient({
      baseUrl: store.baseUrl,
      session: await store.load(),
      sessionStore: store,
      onSessionExpired: () => {
        reenrollments++;
      },
      fetchImpl: async (input) =>
        new Response(null, {
          status: String(input).endsWith("/auth/refresh") ? status : 401,
        }),
    });
    await assert.rejects(client.getBook(7));
    const retained = await store.load();
    assert.equal(reenrollments, status === 401 ? 1 : 0);
    assert.deepEqual(retained.credentials, status === 401 ? null : original.credentials);
    assert.equal(retained.userId, original.userId);
  }
  await assert.rejects(store.save({ ...original, userId: 2 }), /previously enrolled/);
  await store.save({
    ...original,
    credentials: { accessToken: "reenrolled", refreshToken: "b".repeat(64) },
  });
  assert.equal((await store.load()).credentials?.accessToken, "reenrolled");
});
