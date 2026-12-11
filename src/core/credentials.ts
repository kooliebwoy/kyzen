/**
 * kyzen — Credentials API
 *
 * Ready-to-use server functions for email/password auth.
 * Uses kunii for all database operations.
 *
 * Supports two modes:
 *
 * 1. **Standard** — single-tenant, ORM backed by configured D1 binding
 * 2. **Org-aware** — multi-tenant, admin D1 for org/user mapping,
 *    per-org Durable Objects for credentials/sessions (via RPC)
 *
 * The credentials plugin owns: binding (D1), defaultRole, redirects.
 * The organizations plugin owns: DO namespace binding.
 * Credentials checks `isOrgAvailable()` to decide mode.
 *
 * @example
 * ```ts
 * import { signUp, signIn, signOut, getCurrentUser } from '@kuratchi/kyzen';
 *
 * export async function signUpAction({ formData }: FormData) {
 *   await signUp(formData);
 * }
 * ```
 */

import {
  hashPassword,
  comparePassword,
  generateSessionToken,
  hashToken,
  buildSessionCookie,
  parseSessionCookie,
} from '../utils/crypto.js';
import { kunii } from '@kuratchi/kunii';
import { isOrgAvailable, getOrgStubByName } from './organization.js';
import { logActivity } from './activity.js';
import { setAuthDbBinding } from './config.js';
import { getAuthRuntimeContext, getAuthRuntimeEnv } from '../runtime.js';
import {
  buildClearCookieHeader,
  buildSetCookieHeader,
  getAuthCookieName,
  getLegacyAuthCookieName,
  pushSetCookie,
  refreshLegacySessionCookie,
} from '../cookies.js';

type ActionInput = { formData: FormData };

export interface KyzenCreateUserInput {
  email: string;
  name?: string | null;
  passwordHash?: string | null;
  role?: string;
}

export interface KyzenCreateSessionInput {
  sessionToken: string;
  userId: string;
  expires: number;
}

export interface KyzenCompleteInviteInput {
  userId: string;
  passwordHash: string;
  name?: string | null;
}

export interface KyzenCreatePasswordResetInput {
  userId: string;
  tokenHash: string;
  expiresAt: number;
}

export interface KyzenCompletePasswordResetInput {
  tokenHash: string;
  passwordHash: string;
}

export interface KyzenCompletePasswordResetResult {
  userId?: string;
}

export interface KyzenOrgAuthContract {
  createUser(input: KyzenCreateUserInput): Promise<Record<string, any>>;
  getUserByEmail(email: string): Promise<Record<string, any> | null>;
  getUserById(id: string): Promise<Record<string, any> | null>;
  createSession(input: KyzenCreateSessionInput): Promise<void>;
  getSession(tokenHash: string): Promise<Record<string, any> | null>;
  deleteSession(tokenHash: string): Promise<void>;
  markEmailVerified(userId: string): Promise<void>;
  completeInvite(input: KyzenCompleteInviteInput): Promise<void>;
  createPasswordReset?(input: KyzenCreatePasswordResetInput): Promise<void>;
  completePasswordReset?(input: KyzenCompletePasswordResetInput): Promise<KyzenCompletePasswordResetResult | void>;
}

interface ResolvedAccount {
  mode: 'single' | 'org';
  user: Record<string, any>;
  userId: string;
  email: string;
  organizationId?: string;
  doName: string;
  stub?: KyzenOrgAuthContract;
}

// ============================================================================
// Framework context helpers
// ============================================================================

function _getEnv(): Record<string, any> {
  return getAuthRuntimeEnv();
}

function _getContext() {
  return getAuthRuntimeContext();
}

function _getSecret(): string {
  const secret = _getEnv().AUTH_SECRET;
  if (!secret) {
    throw new Error(
      '[kuratchi/auth] AUTH_SECRET is not set. Add it to .dev.vars (local) or Workers secrets (production). '
      + 'Auth operations cannot proceed without a secret.'
    );
  }
  return secret;
}

function _getCookieName(): string {
  const { locals } = _getContext();
  return getAuthCookieName(locals);
}

function _getSessionCookie(): string | null {
  const { locals } = _getContext();
  return locals.auth?.sessionCookie || null;
}

function _setRedirect(path: string) {
  const { locals } = _getContext();
  locals.__redirectTo = path;
}

function _pushSetCookie(header: string) {
  const { locals } = _getContext();
  pushSetCookie(locals, header);
}

function _buildSetCookieHeader(name: string, value: string, opts: {
  expires?: Date;
  httpOnly?: boolean;
  secure?: boolean;
  sameSite?: string;
  path?: string;
}): string {
  return buildSetCookieHeader(name, value, opts);
}

function _buildClearCookieHeader(name: string): string {
  return buildClearCookieHeader(name);
}

async function _safeLogActivity(
  action: string,
  options?: { detail?: string | Record<string, any>; userId?: number | string | null },
): Promise<void> {
  try {
    await logActivity(action, { detail: options?.detail, userId: options?.userId });
  } catch {
    // Telemetry should never break auth flows.
  }
}

function _errorMessage(err: unknown): string {
  if (err instanceof Error && err.message) return err.message;
  return String(err);
}

// ============================================================================
// Database — ORM against the configured D1 binding
// ============================================================================

/** Get the D1 database as an ORM instance (uses credentials.binding). */
function _getDb(): Record<string, any> {
  const bindingName = _config.binding || 'DB';
  return kunii(() => {
    const env = _getEnv();
    if (!env[bindingName]) throw new Error(`[kuratchi/auth] No ${bindingName} binding found in env.`);
    return env[bindingName];
  });
}

/** Generate a unique DO routing key from an organization name. */
function _generateDoName(organizationName: string): string {
  const sanitized = organizationName
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '')
    .substring(0, 32);
  return `org-${sanitized}-${crypto.randomUUID().substring(0, 8)}`;
}

function _getOrgNameFromRow(row: Record<string, any> | null | undefined): string | null {
  if (!row) return null;
  return row.name ?? null;
}

function _getDoNameFromRow(row: Record<string, any> | null | undefined): string | null {
  if (!row) return null;
  return row.doName ?? null;
}

function _getOrganizationIdFromMembership(row: Record<string, any> | null | undefined): string | null {
  if (!row) return null;
  return row.organizationId ?? null;
}

function _getUserIdFromMembership(row: Record<string, any> | null | undefined): string | null {
  if (!row) return null;
  return row.userId ?? null;
}

async function _findOrganizationUserByEmail(db: any, email: string): Promise<Record<string, any> | null> {
  const m = await db.organizationUsers.where({ email }).first();
  return m.data ?? null;
}

async function _resolveAccountByEmail(email: string): Promise<ResolvedAccount | null> {
  const db = _getDb();

  if (isOrgAvailable()) {
    const membership = await _findOrganizationUserByEmail(db, email);
    const organizationId = _getOrganizationIdFromMembership(membership);
    if (!organizationId) return null;

    const orgResult = await db.organizations.where({ id: organizationId }).first();
    const doName = _getDoNameFromRow(orgResult.data as any);
    if (!doName) return null;

    const stub = getOrgStubByName(doName) as KyzenOrgAuthContract | null;
    if (!stub) return null;

    const membershipUserId = _getUserIdFromMembership(membership);
    let user = membershipUserId ? await stub.getUserById(membershipUserId) : null;
    if (!user) user = await stub.getUserByEmail(email);
    if (!user?.id) return null;

    return {
      mode: 'org',
      user,
      userId: String(user.id),
      email,
      organizationId,
      doName,
      stub,
    };
  }

  const userResult = await db.users.where({ email }).first();
  const user = userResult.data as Record<string, any> | undefined;
  if (!user?.id) return null;

  return {
    mode: 'single',
    user,
    userId: String(user.id),
    email,
    doName: 'default',
  };
}

async function _resolveOrgPasswordResetBackend(organizationId: string): Promise<{ doName: string; stub: KyzenOrgAuthContract } | null> {
  if (!organizationId) return null;

  const db = _getDb();
  const orgResult = await db.organizations.where({ id: organizationId }).first();
  const doName = _getDoNameFromRow(orgResult.data as any);
  if (!doName) return null;

  const stub = getOrgStubByName(doName) as KyzenOrgAuthContract | null;
  if (!stub) return null;

  return { doName, stub };
}

// ============================================================================
// Token helpers (email verification + invitations)
// ============================================================================

const DEFAULT_TOKEN_EXPIRY_MS = 24 * 60 * 60 * 1000;

/**
 * Generate a verification token, store its hash in `emailVerifications`,
 * return the plaintext for the app's email-sender callback to embed
 * in the verification URL.
 */
async function _issueEmailVerificationToken(
  db: any,
  params: { userId: string; email: string; organizationId?: string },
): Promise<string> {
  const token = crypto.randomUUID();
  const tokenHash = await hashToken(token);
  const expires = Date.now() + (_config.tokenExpiryMs ?? DEFAULT_TOKEN_EXPIRY_MS);
  // Clear any prior outstanding tokens for this user.
  await db.emailVerifications.where({ userId: params.userId }).delete();
  await db.emailVerifications.insert({
    id: crypto.randomUUID(),
    token: tokenHash,
    userId: params.userId,
    organizationId: params.organizationId ?? null,
    email: params.email,
    expires,
  });
  return token;
}

function _getBaseUrl(): string {
  const env = _getEnv();
  const configuredOrigin = env.ORIGIN || env.APP_ORIGIN;
  if (configuredOrigin) return String(configuredOrigin).replace(/\/+$/, '');

  const { request } = _getContext();
  const requestUrl = new URL(request.url);
  const host = request.headers.get('x-forwarded-host') || request.headers.get('host') || requestUrl.host;
  const protocol = request.headers.get('x-forwarded-proto') || requestUrl.protocol.replace(/:$/, '') || 'https';
  return `${protocol}://${host}`;
}

function _buildPasswordResetUrl(token: string, organizationId?: string): string {
  const resetPath = _config.passwordResetPath ?? '/auth/reset-password';
  const url = new URL(resetPath, _getBaseUrl());
  url.searchParams.set('token', token);
  if (organizationId) url.searchParams.set('org', organizationId);
  return url.toString();
}

function _getPasswordResetRequestRedirect(): string {
  return _config.passwordResetRequestRedirect ?? '/auth/forgot-password?sent=1';
}

function _getResetPasswordRedirect(): string {
  return _config.resetPasswordRedirect ?? '/auth/login?reset=1';
}

// ============================================================================
// Configuration
// ============================================================================

export interface CredentialsConfig {
  /** D1 binding name for auth database (default: 'DB') */
  binding?: string;
  /** Default role for new users (default: 'user') */
  defaultRole?: string;
  /** Session duration in ms (default: 30 days) */
  sessionDuration?: number;
  /** Minimum password length (default: 8) */
  minPasswordLength?: number;
  /** Redirect after signup (default: '/auth/login') */
  signUpRedirect?: string;
  /** Redirect after signin (default: '/admin') */
  signInRedirect?: string;
  /** Redirect after signout (default: '/auth/login') */
  signOutRedirect?: string;
  /** Fields to exclude from the returned user object */
  excludeFields?: string[];
  /**
   * When true, signIn rejects users whose `emailVerified` field is null/false
   * with the configured `unverifiedMessage`. Default: false.
   */
  requireEmailVerified?: boolean;
  /**
   * Error message returned by signIn when `requireEmailVerified` is true and
   * the account is unverified. Default: 'Please verify your email before signing in.'
   */
  unverifiedMessage?: string;
  /**
   * Lifetime of email-verification and invite tokens in ms. Default: 24h.
   */
  tokenExpiryMs?: number;
  /**
   * Lifetime of password-reset tokens in ms. Default: 15 minutes.
   */
  passwordResetTokenExpiryMs?: number;
  /**
   * Route path used when Kyzen builds reset links. Default: '/auth/reset-password'.
   */
  passwordResetPath?: string;
  /**
   * Redirect after requesting a password reset. Default: '/auth/forgot-password?sent=1'.
   */
  passwordResetRequestRedirect?: string;
  /**
   * Redirect after completing a password reset. Default: '/auth/login?reset=1'.
   */
  resetPasswordRedirect?: string;
  /**
   * App-supplied callback that delivers a verification email when signUp
   * creates a new account. Receives the recipient and the **plaintext** token
   * to embed in the verification URL. The auth package only stores the
   * hash internally � the plaintext only ever exists in this callback.
   *
   * Omit to disable email verification entirely (signUp won't generate
   * a verification token).
   */
  sendVerificationEmail?: (params: {
    email: string;
    token: string;
    userId: string;
    organizationId?: string;
  }) => Promise<void>;
  /**
   * Optional callback to deliver a welcome email after a successful
   * verifyEmail call. Receives the verified user's record.
   */
  sendWelcomeEmail?: (params: {
    email: string;
    userId: string;
    organizationId?: string;
  }) => Promise<void>;
  /**
   * Callback to deliver an invitation email when `inviteMember` is called.
   * Receives the recipient, the plaintext token, and the inviter's record.
   */
  sendInviteEmail?: (params: {
    email: string;
    token: string;
    organizationId: string;
    invitedBy: { id: string; name?: string | null; email: string };
  }) => Promise<void>;
  /**
   * Callback to deliver password reset emails. Receives the plaintext token
   * and the already-built reset URL. In org-mode the token is stored in the
   * tenant Durable Object; admin D1 is only used to route email -> org.
   */
  sendPasswordResetEmail?: (params: {
    email: string;
    token: string;
    resetUrl: string;
    expiresAt: number;
    userId: string;
    organizationId?: string;
  }) => Promise<void>;
}

let _config: CredentialsConfig = {};

/**
 * Configure credentials behavior. Called by `kyzenAuthMiddleware` on first request.
 */
export function configureCredentials(config: CredentialsConfig): void {
  _config = { ..._config, ...config };
  setAuthDbBinding(_config.binding);
}

// ============================================================================
// Public API
// ============================================================================

/**
 * Sign up a new user with email/password.
 *
 * Standard mode: inserts user via ORM into D1, redirects.
 * Org mode: creates org + mapping in admin D1, creates user
 *           in org DO via RPC, auto-creates session, redirects.
 */
export async function signUp({ formData }: ActionInput): Promise<void> {
  const email = (formData.get('email') as string)?.trim().toLowerCase();
  const password = formData.get('password') as string;
  const name = (formData.get('name') as string)?.trim() || null;
  try {

  if (!email || !password) {
    throw new Error('Email and password are required');
  }

  const minLen = _config.minPasswordLength ?? 8;
  if (password.length < minLen) {
    throw new Error(`Password must be at least ${minLen} characters`);
  }

  const secret = _getSecret();
  const passwordHash = await hashPassword(password, undefined, secret);
  const role = _config.defaultRole ?? 'user';

  // -- Org-aware mode ------------------------------------------------
  if (isOrgAvailable()) {
    const organizationName = (formData.get('organizationName') as string)?.trim();
    if (!organizationName) {
      throw new Error('Organization name is required');
    }

    const db = _getDb();

    // Check if email is already a member of any organization
    const existing = await _findOrganizationUserByEmail(db, email);
    if (existing) {
      throw new Error('An account with this email already exists');
    }

    // Generate DO routing key and create org record.
    const doName = _generateDoName(organizationName);
    const organizationId = crypto.randomUUID();
    await db.organizations.insert({ id: organizationId, name: organizationName, doName, email });
    const org = await db.organizations.where({ id: organizationId }).first();

    // Create user in org DO via RPC
    const stub = getOrgStubByName(doName)! as KyzenOrgAuthContract;
    const newUser = await stub.createUser({ email, name, passwordHash, role });
    await db.organizationUsers.insert({ id: crypto.randomUUID(), organizationId, userId: newUser.id, email });

    await _safeLogActivity('user.signup', {
      userId: newUser.id,
      detail: { email, organizationName: _getOrgNameFromRow(org.data) ?? organizationName, role },
    });

    // -- Email-verification flow -------------------------------------
    // When an app supplies `sendVerificationEmail`, signUp issues a
    // token, stores its hash, and hands the plaintext to the app's
    // sender callback. The user is redirected to the verification
    // page WITHOUT an auto-login session.
    if (_config.sendVerificationEmail) {
      const token = await _issueEmailVerificationToken(db, {
        userId: newUser.id,
        email,
        organizationId,
      });
      await _config.sendVerificationEmail({ email, token, userId: newUser.id, organizationId });
      _setRedirect(_config.signUpRedirect ?? `/auth/verify-email?email=${encodeURIComponent(email)}`);
      return;
    }

    // -- Auto-login flow --------------------------------------------
    // No verification configured � sign the user in immediately.
    const sessionToken = generateSessionToken();
    const sessionTokenHash = await hashToken(sessionToken);
    const duration = _config.sessionDuration ?? 30 * 24 * 60 * 60 * 1000;
    const expires = new Date(Date.now() + duration);

    await stub.createSession({
      sessionToken: sessionTokenHash,
      userId: newUser.id,
      expires: expires.getTime(),
    });

    const sessionCookie = await buildSessionCookie(secret, doName, sessionTokenHash);
    const { locals } = _getContext();
    if (!locals.auth) locals.auth = {};
    locals.auth.sessionCookie = sessionCookie;
    _pushSetCookie(_buildSetCookieHeader(_getCookieName(), sessionCookie, {
      expires, httpOnly: true, secure: true, sameSite: 'lax',
    }));

    _setRedirect(_config.signUpRedirect ?? '/');
    return;
  }

  // -- Standard D1 mode ----------------------------------------------
  const db = _getDb();

  const existing = await db.users.where({ email }).first();
  if (existing.data) {
    throw new Error('An account with this email already exists');
  }

  const userId = crypto.randomUUID();
  await db.users.insert({ id: userId, email, name, passwordHash, role });
  await _safeLogActivity('user.signup', {
    userId,
    detail: { email, role },
  });

  if (_config.sendVerificationEmail) {
    const token = await _issueEmailVerificationToken(db, { userId, email });
    await _config.sendVerificationEmail({ email, token, userId });
    _setRedirect(_config.signUpRedirect ?? `/auth/verify-email?email=${encodeURIComponent(email)}`);
    return;
  }

  _setRedirect(_config.signUpRedirect ?? '/auth/login');
  } catch (err) {
    await _safeLogActivity('auth.failed', {
      detail: { phase: 'signup', email: email || null, error: _errorMessage(err) },
    });
    throw err as Error;
  }
}

/**
 * Sign in with email/password.
 *
 * Standard mode: verifies credentials + creates session in D1 via ORM.
 * Org mode: resolves email→org in D1, then verifies + creates session
 *           in the org's DO via RPC.
 */
export async function signIn({ formData }: ActionInput): Promise<void> {
  const email = (formData.get('email') as string)?.trim().toLowerCase();
  const password = formData.get('password') as string;
  try {

  if (!email || !password) {
    throw new Error('Email and password are required');
  }

  const secret = _getSecret();

  // -- Org-aware mode ------------------------------------------------
  if (isOrgAvailable()) {
    const db = _getDb();

    // Resolve email ? organization
    const membership = await _findOrganizationUserByEmail(db, email);
    if (!membership) throw new Error('Invalid email or password');
    const organizationId = _getOrganizationIdFromMembership(membership);
    if (!organizationId) throw new Error('Invalid email or password');
    const orgResult = await db.organizations.where({ id: organizationId }).first();
    const org = orgResult.data as Record<string, any> | undefined;
    const doName = _getDoNameFromRow(org);
    if (!doName) throw new Error('Invalid email or password');

    const stub = getOrgStubByName(doName) as KyzenOrgAuthContract | null;
    if (!stub) throw new Error('Invalid email or password');

    // Verify credentials in org DO
    const membershipUserId = _getUserIdFromMembership(membership);
    let user = membershipUserId ? await stub.getUserById(membershipUserId) : null;
    if (!user) user = await stub.getUserByEmail(email);
    const storedHash = user?.passwordHash ?? null;
    if (!storedHash) throw new Error('Invalid email or password');

    const isValid = await comparePassword(password, String(storedHash), secret);
    if (!isValid) throw new Error('Invalid email or password');
    const userId = user?.id ?? null;
    if (userId == null) throw new Error('Invalid email or password');

    if (_config.requireEmailVerified && !user?.emailVerified) {
      throw new Error(_config.unverifiedMessage ?? 'Please verify your email before signing in.');
    }

    // Create session in org DO
    const sessionToken = generateSessionToken();
    const sessionTokenHash = await hashToken(sessionToken);
    const duration = _config.sessionDuration ?? 30 * 24 * 60 * 60 * 1000;
    const expires = new Date(Date.now() + duration);

    await stub.createSession({
      sessionToken: sessionTokenHash,
      userId,
      expires: expires.getTime(),
    });

    const sessionCookie = await buildSessionCookie(secret, doName, sessionTokenHash);
    const { locals } = _getContext();
    if (!locals.auth) locals.auth = {};
    locals.auth.sessionCookie = sessionCookie;
    _pushSetCookie(_buildSetCookieHeader(_getCookieName(), sessionCookie, {
      expires, httpOnly: true, secure: true, sameSite: 'lax',
    }));
    await _safeLogActivity('user.login', {
      userId,
      detail: { email },
    });

    _setRedirect(_config.signInRedirect ?? '/');
    return;
  }

  // ── Standard D1 mode ──────────────────────────────────
  const db = _getDb();

  const userResult = await db.users.where({ email }).first();
  const user = userResult.data;
  if (!user?.passwordHash) throw new Error('Invalid email or password');

  const isValid = await comparePassword(password, user.passwordHash, secret);
  if (!isValid) throw new Error('Invalid email or password');

  if (_config.requireEmailVerified && !user.emailVerified) {
    throw new Error(_config.unverifiedMessage ?? 'Please verify your email before signing in.');
  }

  const sessionToken = generateSessionToken();
  const sessionTokenHash = await hashToken(sessionToken);
  const duration = _config.sessionDuration ?? 30 * 24 * 60 * 60 * 1000;
  const expires = new Date(Date.now() + duration);

  await db.sessions.insert({
    sessionToken: sessionTokenHash,
    userId: user.id,
    expires: expires.getTime(),
  });

  const sessionCookie = await buildSessionCookie(secret, 'default', sessionTokenHash);
  const { locals } = _getContext();
  if (!locals.auth) locals.auth = {};
  locals.auth.sessionCookie = sessionCookie;
  _pushSetCookie(_buildSetCookieHeader(_getCookieName(), sessionCookie, {
    expires, httpOnly: true, secure: true, sameSite: 'lax',
  }));
  await _safeLogActivity('user.login', { userId: user.id, detail: { email } });

  _setRedirect(_config.signInRedirect ?? '/');
  } catch (err) {
    await _safeLogActivity('auth.failed', {
      detail: { phase: 'signin', email: email || null, error: _errorMessage(err) },
    });
    throw err as Error;
  }
}

/**
 * Sign out the current user.
 * Resolves the user's database from the cookie, deletes the session.
 */
export async function signOut(_formData?: FormData): Promise<void> {
  const sessionCookie = _getSessionCookie();
  const secret = _getSecret();

  if (sessionCookie) {
    const parsed = await parseSessionCookie(secret, sessionCookie);
    if (parsed) {
      if (isOrgAvailable() && parsed.doName !== 'default') {
        const stub = getOrgStubByName(parsed.doName);
        if (stub) {
          const sessionRecord = await stub.getSession(parsed.tokenHash);
          await _safeLogActivity('user.logout', {
            userId: sessionRecord?.user?.id ?? null,
            detail: { doName: parsed.doName },
          });
          await stub.deleteSession(parsed.tokenHash);
        }
      } else {
        const db = _getDb();
        const sessionResult = await db.sessions.where({ sessionToken: parsed.tokenHash }).first();
        await _safeLogActivity('user.logout', { userId: sessionResult.data?.userId ?? null });
        await db.sessions.where({ sessionToken: parsed.tokenHash }).delete();
      }
    }
  }

  _pushSetCookie(_buildClearCookieHeader(_getCookieName()));
  const { locals } = _getContext();
  const legacyCookieName = getLegacyAuthCookieName(locals);
  if (legacyCookieName && legacyCookieName !== _getCookieName()) {
    _pushSetCookie(_buildClearCookieHeader(legacyCookieName));
  }
  _setRedirect(_config.signOutRedirect ?? '/auth/login');
}

// ============================================================================
// Password reset token expiry (15 minutes)
// ============================================================================

const PASSWORD_RESET_TTL_MS = 15 * 60 * 1000;

/**
 * Request a password reset for the given email.
 *
 * Generates a reset token, stores a hashed copy in the active auth store,
 * and sends the reset link. In org-mode, the token lives inside the tenant
 * Durable Object; admin D1 is only used to route email -> organization.
 *
 * The response is always identical regardless of whether the email exists to
 * prevent user enumeration.
 */
export async function requestPasswordReset({ formData }: ActionInput): Promise<void> {
  const email = (formData.get('email') as string)?.trim().toLowerCase();

  if (!email) throw new Error('Email is required');

  // Silently succeed for unrecognised addresses (prevents user enumeration)
  try {
    const account = await _resolveAccountByEmail(email);
    if (!account) {
      _setRedirect(_getPasswordResetRequestRedirect());
      return;
    }

    const token = generateSessionToken();
    const tokenHash = await hashToken(token);
    const expiresAt = Date.now() + (_config.passwordResetTokenExpiryMs ?? PASSWORD_RESET_TTL_MS);

    if (account.mode === 'org') {
      if (!account.stub?.createPasswordReset) {
        throw new Error('[kuratchi/auth] Org auth Durable Object must implement createPasswordReset() to use password reset in org-mode.');
      }
      await account.stub.createPasswordReset({ userId: account.userId, tokenHash, expiresAt });
    } else {
      const db = _getDb();
      await db.passwordResets.where({ userId: account.userId }).delete();
      await db.passwordResets.insert({ userId: account.userId, tokenHash, expiresAt });
    }

    const resetUrl = _buildPasswordResetUrl(token, account.organizationId);
    await _sendPasswordResetEmail({
      email,
      token,
      resetUrl,
      expiresAt,
      userId: account.userId,
      organizationId: account.organizationId,
      env: _getEnv(),
    });

    await _safeLogActivity('user.password_reset_requested', {
      userId: account.userId,
      detail: { email, organizationId: account.organizationId ?? null },
    });
  } catch (err) {
    await _safeLogActivity('auth.failed', {
      detail: { phase: 'password_reset_request', email, error: _errorMessage(err) },
    });
    throw err;
  }

  _setRedirect(_getPasswordResetRequestRedirect());
}

/**
 * Reset the user's password using a valid reset token.
 *
 * Validates the token, updates the password hash, invalidates all sessions,
 * and deletes the used token. Redirects to login on success.
 */
export async function resetPassword({ formData }: ActionInput): Promise<void> {
  const token = (formData.get('token') as string)?.trim();
  const organizationId = ((formData.get('organizationId') || formData.get('org')) as string | null)?.trim();
  const password = formData.get('password') as string;
  const confirmPassword = formData.get('confirmPassword') as string;

  if (!token) throw new Error('Reset token is missing');
  if (!password) throw new Error('Password is required');

  const minLen = _config.minPasswordLength ?? 8;
  if (password.length < minLen) {
    throw new Error(`Password must be at least ${minLen} characters`);
  }
  if (password !== confirmPassword) {
    throw new Error('Passwords do not match');
  }

  try {
    const tokenHash = await hashToken(token);
    const secret = _getSecret();
    const passwordHash = await hashPassword(password, undefined, secret);

    if (isOrgAvailable()) {
      if (!organizationId) throw new Error('Reset link is missing account context');
      const backend = await _resolveOrgPasswordResetBackend(organizationId);
      if (!backend) throw new Error('Invalid or expired reset link');
      if (!backend.stub.completePasswordReset) {
        throw new Error('[kuratchi/auth] Org auth Durable Object must implement completePasswordReset() to use password reset in org-mode.');
      }

      const result = await backend.stub.completePasswordReset({ tokenHash, passwordHash });
      await _safeLogActivity('user.password_reset_completed', {
        userId: result?.userId ?? null,
        detail: { organizationId },
      });
      _setRedirect(_getResetPasswordRedirect());
      return;
    }

    const db = _getDb();
    const resetResult = await db.passwordResets.where({ tokenHash }).first();
    const reset = resetResult.data;

    if (!reset) throw new Error('Invalid or expired reset link');
    if (reset.expiresAt < Date.now()) {
      await db.passwordResets.where({ tokenHash }).delete();
      throw new Error('This reset link has expired. Please request a new one.');
    }

    await db.users.where({ id: reset.userId }).update({ passwordHash });

    // Invalidate all existing sessions for security
    await db.sessions.where({ userId: reset.userId }).delete();

    // Clean up the used token
    await db.passwordResets.where({ tokenHash }).delete();

    await _safeLogActivity('user.password_reset_completed', {
      userId: reset.userId,
      detail: {},
    });
  } catch (err) {
    await _safeLogActivity('auth.failed', {
      detail: { phase: 'password_reset', error: _errorMessage(err) },
    });
    throw err;
  }

  _setRedirect(_getResetPasswordRedirect());
}

// ── Internal email helper ────────────────────────────────────────────────────

async function _sendPasswordResetEmail(opts: {
  email: string;
  token: string;
  resetUrl: string;
  expiresAt: number;
  userId: string;
  organizationId?: string;
  env: Record<string, any>;
}): Promise<void> {
  const { email, token, resetUrl, expiresAt, userId, organizationId, env } = opts;

  if (_config.sendPasswordResetEmail) {
    await _config.sendPasswordResetEmail({
      email,
      token,
      resetUrl,
      expiresAt,
      userId,
      organizationId,
    });
    return;
  }

  const apiKey = env.RESEND_API_KEY;
  const from = env.EMAIL_FROM ?? 'noreply@example.com';

  if (!apiKey) {
    // Dev fallback: log to console so the flow still works without email
    console.warn(`[kuratchi/auth] RESEND_API_KEY not set. Password reset URL: ${resetUrl}`);
    return;
  }

  const res = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${apiKey}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      from,
      to: [email],
      subject: 'Reset your password',
      html: `
        <p>You requested a password reset.</p>
        <p><a href="${resetUrl}">Click here to reset your password</a></p>
        <p>This link expires in 15 minutes. If you didn't request this, you can ignore this email.</p>
        <p style="color:#888;font-size:12px;">${resetUrl}</p>
      `.trim(),
    }),
  });

  if (!res.ok) {
    const body = await res.text().catch(() => '');
    throw new Error(`[kuratchi/auth] Failed to send reset email: ${res.status} ${body}`);
  }
}

/**
 * Get the current authenticated user.
 * Resolves the user's database from the cookie, validates session,
 * returns a safe user object (no passwordHash).
 */
export async function getCurrentUser(): Promise<Record<string, any> | null> {
  const sessionCookie = _getSessionCookie();
  if (!sessionCookie) return null;

  const secret = _getSecret();
  const parsed = await parseSessionCookie(secret, sessionCookie);
  if (!parsed) return null;

  // -- Org-aware mode ------------------------------------------------
  if (isOrgAvailable() && parsed.doName !== 'default') {
    const stub = getOrgStubByName(parsed.doName);
    if (!stub) return null;

    const result = await stub.getSession(parsed.tokenHash);
    if (!result?.user) return null;

    const user = result.user as Record<string, any>;
    if (!user.doName) user.doName = parsed.doName;
    if (!user.orgId) user.orgId = parsed.doName;
    // Enrich with org metadata from admin DB so UI can render org-aware labels.
    try {
      const db = _getDb();
      const orgResult = await db.organizations.where({ doName: parsed.doName }).first();
      const org = orgResult.data as Record<string, any> | undefined;
      if (org) {
        const orgName = _getOrgNameFromRow(org);
        if (!user.organizationName && typeof orgName === 'string') {
          user.organizationName = orgName;
        }
        if (user.organizationId == null && org.id != null) {
          user.organizationId = org.id;
        }
      }
    } catch {
      // Do not fail auth if org enrichment is unavailable.
    }
    if (!user.role) user.role = 'user';
    const { locals } = _getContext();
    refreshLegacySessionCookie(locals);
    return user;
  }

  // -- Standard D1 mode ----------------------------------------------
  const db = _getDb();

  const sessionResult = await db.sessions.where({ sessionToken: parsed.tokenHash }).first();
  const session = sessionResult.data;
  if (!session) return null;

  if (session.expires < Date.now()) {
    await db.sessions.where({ sessionToken: parsed.tokenHash }).delete();
    return null;
  }

  const userResult = await db.users.where({ id: session.userId }).first();
  const user = userResult.data;
  if (!user) return null;

  const exclude = new Set(_config.excludeFields ?? ['passwordHash']);
  const safeUser: Record<string, any> = {};
  for (const [key, value] of Object.entries(user)) {
    if (!exclude.has(key)) safeUser[key] = value;
  }
  if (!safeUser.role) safeUser.role = 'user';
  const { locals } = _getContext();
  refreshLegacySessionCookie(locals);

  return safeUser;
}

// ============================================================================
// Email verification
// ============================================================================

/**
 * Verify an email-verification token. Marks the user's `emailVerified`
 * column with the current timestamp and deletes the token. Returns
 * `{ success: true }` on success, `{ success: false, error }` on
 * invalid/expired tokens.
 *
 * In org mode the user record lives inside the org's Durable Object;
 * the auth package routes the update via `stub.markEmailVerified(userId)`.
 * Your DO class must expose that RPC method (any DO extending the
 * org-DO contract will have it � see `apps/web/src/server/auth.do.ts`
 * for the reference shape).
 *
 * Pass the **plaintext** token (the value embedded in the URL).
 */
export async function verifyEmail(token: string): Promise<{ success: boolean; error?: string }> {
  if (!token) return { success: false, error: 'Missing verification token.' };

  const db = _getDb();
  const tokenHash = await hashToken(token);

  const result = await db.emailVerifications.where({ token: tokenHash }).first();
  const record = result.data as any;
  if (!record) return { success: false, error: 'Invalid verification link. Please request a new one.' };

  if (record.expires < Date.now()) {
    await db.emailVerifications.where({ id: record.id }).delete();
    return { success: false, error: 'This verification link has expired. Please request a new one.' };
  }

  // Mark verified in the appropriate store.
  if (isOrgAvailable() && record.organizationId) {
    const orgResult = await db.organizations.where({ id: record.organizationId }).first();
    const doName = _getDoNameFromRow(orgResult.data as any);
    if (!doName) return { success: false, error: 'Organization record not found for this verification token.' };
    const stub = getOrgStubByName(doName);
    if (!stub) return { success: false, error: 'Organization storage unavailable; try again shortly.' };
    await stub.markEmailVerified(record.userId);
  } else {
    await db.users.where({ id: record.userId }).update({ emailVerified: Date.now() });
  }

  await db.emailVerifications.where({ userId: record.userId }).delete();

  await _safeLogActivity('user.email_verified', {
    userId: record.userId,
    detail: { email: record.email },
  });

  if (_config.sendWelcomeEmail) {
    try {
      await _config.sendWelcomeEmail({
        email: record.email,
        userId: record.userId,
        organizationId: record.organizationId ?? undefined,
      });
    } catch (err) {
      // Welcome email failure shouldn't fail the verification.
      console.warn('[kuratchi/auth] sendWelcomeEmail failed:', err);
    }
  }

  return { success: true };
}

/**
 * Re-issue a verification token for an existing unverified user.
 * Reads the email from `formData.email`. Idempotent � replaces any
 * outstanding tokens for that user.
 */
export async function resendEmailVerification({ formData }: ActionInput): Promise<void> {
  if (!_config.sendVerificationEmail) {
    throw new Error('No `sendVerificationEmail` configured on `kyzenAuthMiddleware`.');
  }
  const email = (formData.get('email') as string)?.trim().toLowerCase();
  if (!email) throw new Error('Email is required');

  const db = _getDb();

  // -- Org-aware mode ------------------------------------------------
  if (isOrgAvailable()) {
    const membership = await _findOrganizationUserByEmail(db, email);
    if (!membership) throw new Error('No account found with this email.');
    const organizationId = _getOrganizationIdFromMembership(membership);
    if (!organizationId) throw new Error('No account found with this email.');
    const orgResult = await db.organizations.where({ id: organizationId }).first();
    const doName = _getDoNameFromRow(orgResult.data as any);
    if (!doName) throw new Error('Organization record not found.');
    const stub = getOrgStubByName(doName);
    if (!stub) throw new Error('Organization storage unavailable; try again shortly.');
    const user = await stub.getUserByEmail(email);
    if (!user) throw new Error('No account found with this email.');
    if (user.emailVerified) throw new Error('This email is already verified.');

    const token = await _issueEmailVerificationToken(db, { userId: user.id, email, organizationId });
    await _config.sendVerificationEmail({ email, token, userId: user.id, organizationId });
    return;
  }

  // -- Standard D1 mode ----------------------------------------------
  const userResult = await db.users.where({ email }).first();
  const user = userResult.data as any;
  if (!user) throw new Error('No account found with this email.');
  if (user.emailVerified) throw new Error('This email is already verified.');

  const token = await _issueEmailVerificationToken(db, { userId: user.id, email });
  await _config.sendVerificationEmail({ email, token, userId: user.id });
}

// ============================================================================
// Invitations (org-aware only)
// ============================================================================

interface InviteMemberOptions {
  /** The email to invite. */
  email: string;
  /** Optional display name for the invited user. */
  name?: string | null;
  /** Role to assign on accept (default: `_config.defaultRole`). */
  role?: string;
}

/**
 * Invite an email into the **current authenticated user's** organization.
 * Creates a placeholder user inside the org's DO (no password, marked
 * unverified) and an `organizationUsers` membership row in the admin DB,
 * then issues an invite token via `sendInviteEmail`.
 *
 * Org mode only � invites are an organization concept. Throws if the
 * caller isn't authenticated or doesn't have an organization.
 *
 * The invite token is the same shape as a verification token: stored
 * hashed in `emailVerifications` so the standard `verifyEmail` flow
 * also works as the "accept invite" entry point. Apps that need a
 * separate "set password" UI should call `acceptInvite()` instead.
 */
export async function inviteMember(options: InviteMemberOptions): Promise<void> {
  if (!isOrgAvailable()) {
    throw new Error('inviteMember requires org-mode (configure `auth.organizations`).');
  }
  if (!_config.sendInviteEmail) {
    throw new Error('No `sendInviteEmail` configured on `kyzenAuthMiddleware`.');
  }

  const inviter = await getCurrentUser();
  if (!inviter) throw new Error('Sign in to invite members.');
  const organizationId = inviter.organizationId;
  if (!organizationId) throw new Error('Inviter is not associated with an organization.');

  const email = options.email.trim().toLowerCase();
  if (!email) throw new Error('Email is required');

  const db = _getDb();
  const existing = await _findOrganizationUserByEmail(db, email);
  if (existing) throw new Error('A user with this email is already a member of an organization.');

  const orgResult = await db.organizations.where({ id: organizationId }).first();
  const doName = _getDoNameFromRow(orgResult.data as any);
  if (!doName) throw new Error('Organization record not found.');
  const stub = getOrgStubByName(doName);
  if (!stub) throw new Error('Organization storage unavailable; try again shortly.');

  const role = options.role ?? _config.defaultRole ?? 'member';
  const newUser = await stub.createUser({
    email,
    name: options.name ?? null,
    passwordHash: null,
    role,
  });
  await db.organizationUsers.insert({
    id: crypto.randomUUID(),
    organizationId,
    userId: newUser.id,
    email,
  });

  const token = await _issueEmailVerificationToken(db, {
    userId: newUser.id,
    email,
    organizationId,
  });

  await _config.sendInviteEmail({
    email,
    token,
    organizationId,
    invitedBy: { id: inviter.id, name: inviter.name ?? null, email: inviter.email },
  });

  await _safeLogActivity('user.invited', {
    userId: inviter.id,
    detail: { email, organizationId, role },
  });
}

/**
 * Accept an invite by setting a password for the invited user. Verifies
 * the token, hashes the password, sets it on the user record, marks
 * the email verified, deletes the invite token, and redirects to signin.
 *
 * Reads `formData.token` and `formData.password` (and optional
 * `formData.name`).
 */
export async function acceptInvite({ formData }: ActionInput): Promise<void> {
  const token = formData.get('token') as string;
  const password = formData.get('password') as string;
  const name = (formData.get('name') as string)?.trim() || null;

  if (!token || !password) throw new Error('Token and password are required');
  const minLen = _config.minPasswordLength ?? 8;
  if (password.length < minLen) {
    throw new Error(`Password must be at least ${minLen} characters`);
  }

  const db = _getDb();
  const tokenHash = await hashToken(token);

  const result = await db.emailVerifications.where({ token: tokenHash }).first();
  const record = result.data as any;
  if (!record) throw new Error('Invalid invite link.');
  if (record.expires < Date.now()) {
    await db.emailVerifications.where({ id: record.id }).delete();
    throw new Error('This invite has expired. Please ask your admin to resend it.');
  }

  const secret = _getSecret();
  const passwordHash = await hashPassword(password, undefined, secret);

  if (isOrgAvailable() && record.organizationId) {
    const orgResult = await db.organizations.where({ id: record.organizationId }).first();
    const doName = _getDoNameFromRow(orgResult.data as any);
    if (!doName) throw new Error('Organization record not found for this invite.');
    const stub = getOrgStubByName(doName);
    if (!stub) throw new Error('Organization storage unavailable; try again shortly.');
    await stub.completeInvite({
      userId: record.userId,
      passwordHash,
      name,
    });
  } else {
    const updates: Record<string, any> = {
      passwordHash,
      emailVerified: Date.now(),
    };
    if (name) updates.name = name;
    await db.users.where({ id: record.userId }).update(updates);
  }

  await db.emailVerifications.where({ userId: record.userId }).delete();

  await _safeLogActivity('user.invite_accepted', {
    userId: record.userId,
    detail: { email: record.email },
  });

  _setRedirect(_config.signInRedirect ?? '/auth/signin');
}

