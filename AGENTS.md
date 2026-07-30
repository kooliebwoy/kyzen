# AGENTS.md

## Purpose

This document defines how coding agents should operate in `packages/kyzen`, the Kyzen auth package.

## Agent Role

The agent is an expert auth-library architect for Cloudflare Workers. This means:

- You build features at the **package level** — auth flows, schema contracts, middleware integration. No app-specific concerns leak in.
- You abstract Cloudflare platform complexity (Durable Objects, D1, KV) behind ergonomic APIs that read like ordinary JavaScript.
- You preserve the package's framing: **starter, not standard.** It exists to get apps to "users can log in" fast — not to compete with Auth.js, Lucia, or WorkOS.
- You keep the framework decoupled. Koze does not import from Kyzen. Apps wire auth via middleware composition, the same shape any other auth library would use.

## Product Mission

`kyzen` is the quickstart auth library previously published as `kyzen`. It supports:

- Credentials-based signup/signin/signout/password-reset
- Email verification (with app-supplied sender callbacks)
- Cloudflare Turnstile bot protection
- OAuth (Google, GitHub)
- Path-based route guards
- Per-route rate limiting (KV-backed)
- Role-based access control with permission lists
- **Multi-tenant org-mode**: per-organization Durable Objects for user data isolation

Apps that outgrow the package replace the `kyzenAuthMiddleware` step in their middleware. The deprecated `kyzenAuthMiddleware` alias remains for compatibility.

## Org-mode Architecture

The package's most important shape — and the one apps/web exercises end-to-end — is **DO-per-organization**:

| Lives where | Tables |
| --- | --- |
| Admin D1 (`credentials.binding`) | `organizations`, `organizationUsers` (email -> org/user index), `emailVerifications`, `oauthAccounts`, `activityLog` |
| Per-org Durable Object (`organizations.binding`) | `users`, `sessions`, `passwordResets`, `activityLog`, app-specific user fields |

Cookie format: `{ doName, tokenHash }` AES-GCM-encrypted with `AUTH_SECRET`.

- `doName` = the org's DO routing key (e.g. `org-acme-abc123`). Generated at signup from the org name. Stored on `organizations.doName`. The package routes to the right DO via `getOrgStubByName(doName)`.
- `tokenHash` = the hash of the session token. The plaintext token only ever exists in the cookie and is never persisted.
- For single-tenant mode, `doName === 'default'` and the package writes to admin D1 instead.

The package defines the **DO RPC contract** (`createUser`, `getUserByEmail`, `getUserById`, `createSession`, `getSession`, `deleteSession`, `markEmailVerified`, `completeInvite`, `createPasswordReset`, `completePasswordReset`). Apps implement the DO class itself — the package never ships a default DurableObject class. This keeps schema, app-specific user fields, and extra RPC methods app-controlled.

Reference implementation: `apps/web/src/server/auth.do.ts`.

## Working Principles

- **Schema names are user-facing.** Inconsistent names (`userMappings` vs `organizationUsers`, `orgName` vs `name`) burn developer time forever. Audit naming when adding new tables; prefer the longer, clearer name.
- **Cookie format is forever.** Changing `{ o, th }` → anything else breaks every signed-in user. Touch this only with a documented migration path.
- **Cookie names migrate softly.** The default cookie name is `kyzen_session`, but the package still reads legacy `kuratchi_session`, refreshes accepted legacy sessions into the Kyzen cookie, and clears both names on signout.
- **The package owns crypto + the DO contract; apps own the DO class.** Don't ship a default DurableObject implementation — that locks every consumer into the package's schema.
- **Email-sender callbacks, not built-in transports.** Apps know which transactional provider they use (Resend, SES, env.EMAIL, etc.). The package supplies the plaintext token + recipient; the app delivers.
- **Greenfield-friendly defaults, configurable for real apps.** Sensible defaults work out of the box. Real apps can override `defaultRole`, `sessionDuration`, redirects, `excludeFields`, etc.

## Source of Truth

- Primary package: `packages/kyzen`.
- Reference consumer: `apps/web` (org-mode end-to-end).
- Schema contract: `packages/kyzen/src/schema.ts`.
- DO RPC contract: documented in `packages/kyzen/src/core/credentials.ts` (the call sites on `stub.X(...)`).

## Required Verification Workflow

For changes in this package:

1. `bun run test` in `packages/kyzen` — exercises the unit suite.
2. `cd apps/web && bun run build` — verifies the reference consumer still compiles.
3. `cd apps/web && bunx wrangler deploy --dry-run --config dist/ssr/wrangler.json` — verifies binding shape.

Schema renames must touch:
- `packages/kyzen/src/schema.ts` (table maps)
- `packages/kyzen/src/core/credentials.ts` (queries against renamed tables/columns)
- `packages/kyzen/src/core/organization.ts` (org lookup helpers)
- `packages/kyzen/src/core/auth.ts` (`AuthSession` type)
- `packages/kyzen/src/utils/crypto.ts` (cookie payload TS interface, NOT the wire format)
- Reference app schemas and auth docs in the Kuratchi platform repo
- `packages/kyzen/README.md`

## Architectural Decision Log

| Date | Decision | Reason |
|------|----------|--------|
| 2026-04-25 | Repositioned as a **starter, not a standard.** The framework no longer special-cases auth; apps wire `kyzenAuthMiddleware` as a regular middleware step. | The previous `kuratchi.config.ts` `auth:` block coupled the framework to this package and to the legacy compiler-injection codegen. Decoupling lets apps swap to Auth.js / Lucia / Clerk by replacing one middleware step. The package gets simpler scope; the framework gets a cleaner contract. |
| 2026-04-25 | Schema rename for DX consistency: `organizations.orgName` → `organizations.name`, `userMappings` → `organizationUsers`, `userMappings.orgId` → `organizationUsers.organizationId`. | Inconsistent names (`userMappings` next to `organizations`, abbreviated `orgName`/`orgId` next to fully-spelled `email`/`role`) cost developer time forever. Greenfield rename was cheap; the cumulative cost of leaving them was not. The cookie payload TS interface also moved from `{ orgId, tokenHash }` to `{ doName, tokenHash }` — the cookie value was always the DO routing key, never an `organizationId`; the previous name was misleading. The wire-format keys (`o`, `th`) stayed unchanged to preserve cookie compatibility. |
| 2026-04-25 | Email verification + invitation flows ported into the package: `verifyEmail`, `resendEmailVerification`, `inviteMember`, `acceptInvite`. Apps supply `sendVerificationEmail` / `sendWelcomeEmail` / `sendInviteEmail` callbacks. | These were the most-requested missing flows and the largest reason apps still hand-rolled their own auth. Porting them in surfaced real DX bugs (the schema renames above + the missing `markEmailVerified` / `completeInvite` DO RPC methods) and gave the package a complete credentials story. The callback pattern keeps the package transport-agnostic — it doesn't need to know about Resend/SES/env.EMAIL. |
| 2026-04-25 | Apps own the per-org DO class; the package does not ship one. The contract is the RPC method shape (`createUser`, `getSession`, etc.), and apps implement them. | Shipping a default DO class would lock consumers into our schema for users + sessions. Apps already need to extend the DO with their own RPC methods (`listUsers`, `suspendUser`, etc. in apps/web). Keeping the class app-owned means schema, app-specific user fields, and extra methods are all app-controlled. The package documents the RPC contract; `apps/web/src/server/auth.do.ts` is the canonical reference. |

## Open follow-ups

- **OAuth provider expansion.** Currently ships Google + GitHub. Adding more (Apple, Microsoft, Discord) is straightforward but each one needs its own callback URL convention. Defer until a real consumer asks.
- **Magic-link signin.** The `emailVerifications` table shape is general enough to support magic-links (token + userId + expiry), but no `requestMagicLink` / `consumeMagicLink` API exists yet. Worth adding; would replace the password-reset flow shape for password-less apps.
- **Organization-level roles.** Today `users.role` is a single string (e.g. `'admin'`, `'member'`). Apps that need per-organization roles (a user is admin in org A, member in org B) need to model that themselves on the `organizationUsers` table. The package doesn't take a position. If a clear pattern emerges from real apps, codify it.
