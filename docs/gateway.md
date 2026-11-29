# Gateway and native BookOrbit SSO

| Connection                 | Authentication owner                                  | What this connector stores                       |
| -------------------------- | ----------------------------------------------------- | ------------------------------------------------ |
| MCP client → LiteLLM       | Existing LiteLLM authentication and MCP access grants | Nothing                                          |
| LiteLLM → connector `/mcp` | Private gateway-only network boundary                 | Nothing                                          |
| Connector → BookOrbit      | BookOrbit native OIDC session                         | Rotating access/refresh tokens in a private file |
| Reader → BookOrbit         | Existing web/native login                             | Nothing changes                                  |

LiteLLM tokens are not BookOrbit tokens. Reusing the gateway removes the need
for another MCP OAuth server; it does not replace BookOrbit's upstream session.
This is a single-account connector: grant its tools only to clients allowed to
read that account's books and annotations.

## Deployment checklist

| Owner      | Required setting                                                                                                                  |
| ---------- | --------------------------------------------------------------------------------------------------------------------------------- |
| Deployment | Install/build the locked package once; run `node /opt/bookorbit-mcp/dist/server.js` from a persistent release directory           |
| Network    | Permit only LiteLLM to connector TCP 3000; do not publish `/mcp` through the public proxy                                         |
| Connector  | `MCP_TRANSPORT=http`, private bind address, exact `MCP_ALLOWED_HOSTS` including port                                              |
| Storage    | One process / one writable session file; private persistent session directory; bounded in-process text cache; one serving process |
| Proxy      | Route `GET /mcp/enroll` and only the marked BookOrbit callback below to the connector                                             |
| IdP        | Add the exact marked redirect URI to the **existing BookOrbit OIDC client**, keeping its existing redirect URIs                   |
| Operations | Disable/redact callback query access logs at proxy/IdP; never log native tokens                                                   |

Example connector environment (values are deployment configuration, not secrets):

```dotenv
BOOKORBIT_URL=https://books.example.com
BOOKORBIT_SESSION_FILE=/var/lib/bookorbit-mcp/session.json
CACHE_MAX_MIB=64
MCP_TRANSPORT=http
MCP_HOST=0.0.0.0
MCP_PORT=3000
MCP_ALLOWED_HOSTS=bookorbit-mcp.internal:3000
SSO_PROVIDER=authentik
SSO_REDIRECT_URI=https://books.example.com/oauth2-callback?bookorbit_mcp=1
```

Set `SSO_EXPECTED_ISSUER` and `SSO_EXPECTED_SUBJECT` together to require a specific OIDC identity. Before HTTP or stdio serves a saved session, the connector checks BookOrbit's linked identities. A 401 triggers one refresh and the rotated credential is saved before retrying the identity check. It moves a wrong-account record or a definitively denied session to a private sibling backup and waits for enrollment. A transient error leaves the active record in place and startup fails closed. The backup keeps the last saved credential for rollback while the operator verifies the new account's library.

Keep the enrollment start and callback on the existing BookOrbit access boundary. The serving process reports enrollment status at the start address after sign-in.

## Container first start

When the connector needs a session, open `https://books.example.com/mcp/enroll` in a private browser window and sign in with the expected account. Each visit starts a new attempt and redirects to the identity provider. Reopen the same address if an attempt expires. The start address requires a configured OIDC identity or an existing BookOrbit account binding. Use the local login command to bootstrap a deployment without either. During enrollment, the gateway receives HTTP 503 from `/mcp`. A TCP probe checks callback reachability. Verify MCP tool discovery after sign-in.

The window defaults to five minutes. For an attended 30-minute window, set the BookOrbit server's `OIDC_STATE_TTL_SECS=1860` and the connector's `SSO_ENROLLMENT_TTL_SECONDS=1800`. The extra minute gives BookOrbit's state time to survive the callback exchange. The BookOrbit setting applies to all its OIDC sign-ins. Each attempt remains single-use and bound to its own state, nonce and PKCE verifier. HTTP 400 diagnostics log only which check failed.

## Native SSO enrollment

BookOrbit 3.7 accepts its existing web callback origin/path or its exact native
app URI. It rejects arbitrary localhost callback URLs. The distinct query marker
keeps the ordinary reader callback untouched; BookOrbit already allows query
parameters on its web callback. The IdP must separately allow the exact marked URI.

Example Caddy matcher inside the existing BookOrbit site; retain the normal
BookOrbit handler after this narrowly matched handler:

```caddyfile
@mcpEnrollmentStart {
    path /mcp/enroll
    method GET
}
handle @mcpEnrollmentStart {
    reverse_proxy bookorbit-mcp.internal:3000
}

@mcpEnrollment {
    path /oauth2-callback
    query bookorbit_mcp=1
}
handle @mcpEnrollment {
    reverse_proxy bookorbit-mcp.internal:3000
}
# Existing BookOrbit handler remains here.
```

With the normal connector stopped and its configured environment available, run:

```sh
node /opt/bookorbit-mcp/dist/server.js login
```

Open the printed authorization URL and complete the existing BookOrbit provider's
sign-in. This bounded command uses BookOrbit's public provider discovery and
server-generated state, PKCE S256 and nonce, then calls BookOrbit's native OIDC
callback API. BookOrbit owns code exchange, IdP credentials, identity validation
and account mapping. The connector stores a mode-0600 native session atomically
and exits after success or the configured enrollment timeout. It refuses to replace an existing credential-bearing session and pins re-enrollment to the previous BookOrbit user ID. No password, IdP client secret, copied browser cookie or
standalone authentication bridge is involved.

Start the normal connector using the same installed entry point. On an expired
access token, concurrent requests share one refresh; rotated credentials reach disk
before retries. A definitive native refresh401 retires credentials while preserving
the BookOrbit account ID. HTTP drains its current responses and re-enters native SSO
on the same listener; the owner signs in again without editing a PVC or copying a
token. Network/5xx failures retain the credential for retry. Normal inactivity expiry
is respected, with no background keepalive. Re-enrollment with another account is
refused and its newly issued session is revoked. The connector logs the expected username, or the BookOrbit user ID for older session files. Never share the rotating session
file between processes or replicas. Stdio clients re-run the native login command
and restart after such expiry.

Derived text is held in a bounded in-process LRU, keyed by file content revision.
Metadata edits do not duplicate text. Each operation owns its immutable snapshot
through completion, including cache eviction and oversized uncached books. Restart
reparses locally on demand; no inference or cache-volume maintenance is required.

PDF text extraction uses BookOrbit's native inline `/serve` route and needs only
the account's normal library reading access. `get_book_file` uses the original-file
`/download` route and honors BookOrbit's additional `LibraryDownload` permission.

## Existing LiteLLM registration

Use the gateway's normal MCP registration and access-grant workflow. For a
private connector, the equivalent LiteLLM configuration is:

```yaml
mcp_servers:
  books:
    url: http://bookorbit-mcp.internal:3000/mcp
    transport: http
    auth_type: none
```

`auth_type: none` describes the **private upstream hop**, not client access to
LiteLLM. Keep gateway authentication and per-key MCP grants enabled. Do not
forward caller credentials to BookOrbit. HTTP here is stateless request/response
using the MCP SDK; no sticky sessions, per-client process, public callback daemon
or extra model runner is needed.

References: [LiteLLM MCP configuration](https://docs.litellm.ai/docs/mcp_config_reference),
[LiteLLM MCP authentication](https://docs.litellm.ai/docs/mcp_authentication),
[BookOrbit 3.7 redirect policy](https://github.com/bookorbit/bookorbit/blob/v3.7.0/server/src/modules/auth/oidc/redirect-uri.ts),
[BookOrbit native auth DTO](https://github.com/bookorbit/bookorbit/blob/v3.7.0/server/src/modules/auth/dto/auth-client.dto.ts).
