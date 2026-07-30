# Better Auth Parity Inventory

Source checkout: `.codex-tmp/better-auth` at `cf591360e72a8d01741618cd61cdeea84cf8398a`.

This is an input inventory, not a conformance target. `@kuratchi/auth` is a Cloudflare Workers starter package with a smaller public surface and a DO-per-organization path, so Better Auth tests are useful when they expose security or ergonomics we also want.

## Adopted Now

- `packages/better-auth/src/api/middlewares/origin-check.test.ts`
- `packages/better-auth/src/api/routes/sign-in.test.ts`
- `packages/better-auth/src/api/routes/sign-up.test.ts`
- `packages/better-auth/src/cookies/cookies.test.ts`

Adapted coverage:

- Fetch Metadata blocks cross-site top-level credential POSTs.
- Same-origin navigation and fetch/XHR credential POSTs are allowed.
- Cookie-bearing unsafe requests validate `Origin` against same-origin or configured trusted origins.
- Trusted origin wildcards support tenant subdomains.
- Cookie parsing strips surrounding quotes and preserves values containing `=` padding.
- Credentials normalize emails, reject duplicate signups across casing, enforce password length, reject invalid passwords, and reject unverified sign-in when configured.
- Middleware config can map a custom secret env binding into the shared auth runtime.
- Sessions can be created, resolved into a safe current user, expired and deleted, and removed on sign-out with a clear-cookie header.
- Email verification accepts valid tokens, removes consumed tokens, marks the user verified, sends welcome callbacks, and rejects invalid or expired tokens.
- Rate limiting matches route + method, emits retry/rate headers, keys by Cloudflare's `cf-connecting-ip`, reports in-memory info for the current request IP, uses KV when configured, and falls back to isolate memory when KV is unavailable.
- Password recovery requests do not reveal whether an account exists; reset consumes valid tokens, rejects expired tokens, updates the password, and invalidates existing sessions.
- Magic-link and one-time-code flows send only for existing users by default, preserve enumeration-resistant redirects, create sessions on valid token/code consumption, and reject invalid or expired credentials.
- OAuth starts provider redirects with signed state, rejects invalid callbacks, rejects provider profiles without email, creates verified users with explicit IDs, stores encrypted provider tokens, links accounts with explicit IDs, and reuses linked accounts on later callbacks.
- Org-mode covers DO-backed signup/session lookup, duplicate normalized-email rejection, email verification routed through `organizationId`, and invite acceptance via the org Durable Object.
- Guards, role permissions, wildcard expansion, Turnstile token extraction, expected-action checks, and Cloudflare-IP-only verification are covered.

Implementation note: these are exposed through opt-in `csrf` middleware config rather than enabled by default, to avoid breaking existing apps that have not declared their credential routes.

## Good Candidates Next

- Optional enumeration-resistant duplicate signup behavior if we decide it fits the starter package. Current behavior intentionally throws for duplicate signup unless a future product decision changes it.
- Session refresh and multi-session management if Kuratchi grows that surface.
- OAuth callback URL validation if `startOAuth` grows app-supplied callback URLs. Today it uses configured `loginRedirect` inside signed state rather than accepting arbitrary callback URLs from the request.

## Mostly Out Of Scope

- Adapter suites for Prisma, Drizzle, Kysely, Mongo, Redis, and generic memory adapters.
- Better Auth client SDK behavior and endpoint-generation internals.
- Passkeys, two-factor, SSO/SAML, SCIM, Stripe, OAuth provider, OIDC provider, MCP, phone, SIWE, anonymous users, and admin plugin tests unless Kuratchi explicitly grows those features.
- Cookie-cache strategies such as JWT/JWE/compact/chunking. Kuratchi currently stores only encrypted `{ doName, tokenHash }` routing data in the cookie and keeps session/user data in D1 or org Durable Objects.
- Framework smoke suites for Deno, Bun, Vite, esbuild, Next, Expo, Electron, and SSR clients. Kuratchi's framework/package integration is verified through `apps/web` and the package build.
