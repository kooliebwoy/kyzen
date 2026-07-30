import type { SchemaDsl } from '@kuratchi/kunii';

/**
 * Tables `kyzen` expects on the **admin** database (the central
 * D1 binding configured via `credentials.binding`). When you're using
 * org-mode (per-org Durable Objects), the admin DB stores org records
 * and the email→org routing index. When you're not, `users` and
 * `sessions` live here too.
 *
 * Use these as a starting point — spread them into your full schema and
 * add app-specific tables alongside:
 *
 * ```ts
 * import { authAdminTables } from '@kuratchi/kyzen';
 *
 * export const adminSchema = {
 *   name: 'admin',
 *   tables: {
 *     ...authAdminTables,
 *     // your app tables
 *     databases: { ... },
 *     sites: { ... },
 *   },
 * } satisfies SchemaDsl;
 * ```
 */
export const authAdminTables: NonNullable<SchemaDsl['tables']> = {
  users: {
    id: 'text primary key not null',
    email: 'text not null unique',
    name: 'text',
    role: 'text',
    passwordHash: 'text',
    image: 'text',
    emailVerified: 'timestamp_ms',
    createdAt: 'text default now',
    updatedAt: 'text default now',
    deletedAt: 'text',
  },
  sessions: {
    sessionToken: 'text primary key not null',
    userId: 'text not null',
    expires: 'timestamp_ms not null',
    createdAt: 'text default now',
    updatedAt: 'text default now',
    deletedAt: 'text',
  },
  passwordResets: {
    userId: 'text not null',
    tokenHash: 'text not null',
    expiresAt: 'timestamp_ms not null',
    createdAt: 'text default now',
    updatedAt: 'text default now',
    deletedAt: 'text',
  },
  magicLinks: {
    id: 'text primary key not null',
    email: 'text not null',
    userId: 'text',
    organizationId: 'text',
    tokenHash: 'text not null unique',
    expiresAt: 'timestamp_ms not null',
    consumedAt: 'timestamp_ms',
    createdAt: 'text default now',
    updatedAt: 'text default now',
    deletedAt: 'text',
  },
  emailVerifications: {
    id: 'text primary key not null',
    token: 'text not null unique',
    userId: 'text not null',
    organizationId: 'text',
    email: 'text not null',
    expires: 'timestamp_ms not null',
    createdAt: 'text default now',
    updatedAt: 'text default now',
    deletedAt: 'text',
  },
  oauthAccounts: {
    id: 'text primary key not null',
    userId: 'text not null',
    provider: 'text not null',
    providerAccountId: 'text not null',
    accessToken: 'text',
    refreshToken: 'text',
    idToken: 'text',
    createdAt: 'text default now',
    updatedAt: 'text default now',
    deletedAt: 'text',
  },
  organizations: {
    id: 'text primary key not null',
    name: 'text',
    /**
     * Stable routing key for the org's Durable Object instance.
     * Generated at signup from the org name (e.g. `org-acme-abc123`).
     * Used as the argument to `idFromName()` when resolving the DO stub.
     */
    doName: 'text unique',
    email: 'text unique',
    createdAt: 'text default now',
    updatedAt: 'text default now',
    deletedAt: 'text',
  },
  organizationUsers: {
    id: 'text primary key not null',
    organizationId: 'text not null',
    /**
     * Tenant-local user id. This is routing metadata, not the source of
     * user auth state; the user row still lives in D1 (single-tenant) or
     * the tenant Durable Object (org-mode).
     */
    userId: 'text',
    email: 'text not null unique',
    createdAt: 'text default now',
    updatedAt: 'text default now',
    deletedAt: 'text',
  },
  activityLog: {
    id: 'text primary key not null',
    userId: 'text',
    action: 'text not null',
    detail: 'text',
    ip: 'text',
    userAgent: 'text',
    createdAt: 'text default now',
  },
};

/**
 * Tables `kyzen` expects on a **per-organization** Durable Object's
 * SQLite storage. Use these in the schema you pass to `autoMigrate(ctx.storage, ...)`
 * inside your DO constructor.
 */
export const authOrgTables: NonNullable<SchemaDsl['tables']> = {
  users: {
    id: 'text primary key not null',
    email: 'text not null unique',
    name: 'text',
    role: 'text',
    passwordHash: 'text',
    image: 'text',
    emailVerified: 'timestamp_ms',
    createdAt: 'text default now',
    updatedAt: 'text default now',
    deletedAt: 'text',
  },
  sessions: {
    sessionToken: 'text primary key not null',
    userId: 'text not null',
    expires: 'timestamp_ms not null',
    createdAt: 'text default now',
    updatedAt: 'text default now',
    deletedAt: 'text',
  },
  emailVerifications: {
    id: 'text primary key not null',
    token: 'text not null unique',
    userId: 'text not null',
    organizationId: 'text',
    email: 'text not null',
    expires: 'timestamp_ms not null',
    createdAt: 'text default now',
    updatedAt: 'text default now',
    deletedAt: 'text',
  },
  passwordResets: {
    userId: 'text not null',
    tokenHash: 'text not null',
    expiresAt: 'timestamp_ms not null',
    createdAt: 'text default now',
    updatedAt: 'text default now',
    deletedAt: 'text',
  },
  magicLinks: {
    id: 'text primary key not null',
    email: 'text not null',
    userId: 'text',
    organizationId: 'text',
    tokenHash: 'text not null unique',
    expiresAt: 'timestamp_ms not null',
    consumedAt: 'timestamp_ms',
    createdAt: 'text default now',
    updatedAt: 'text default now',
    deletedAt: 'text',
  },
  activityLog: {
    id: 'text primary key not null',
    userId: 'text',
    action: 'text not null',
    detail: 'text',
    ip: 'text',
    userAgent: 'text',
    createdAt: 'text default now',
  },
};
