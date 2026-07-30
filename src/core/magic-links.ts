import { generateSessionToken, hashToken, buildSessionCookie, parseSessionCookie } from '../utils/crypto.js';
import { kunii } from '@kuratchi/kunii';
import { isOrgAvailable, getOrgStubByName } from './organization.js';
import { logActivity } from './activity.js';
import { setAuthDbBinding } from './config.js';
import { getAuthRuntimeContext, getAuthRuntimeEnv } from '../runtime.js';
import { getAuthCookieName } from '../cookies.js';

type ActionInput = { formData: FormData };

export interface MagicLinksConfig {
  binding?: string;
  emailBinding?: string;
  from?: string;
  fromName?: string;
  appName?: string;
  subject?: string;
  linkLabel?: string;
  requestRedirect?: string;
  verifyPath?: string;
  signInRedirect?: string;
  tokenExpiryMs?: number;
  sessionDuration?: number;
  requireExistingUser?: boolean;
  fallbackToConsoleOnSendFailure?: boolean;
  sendMagicLinkEmail?: (params: {
    email: string;
    token: string;
    magicUrl: string;
    expiresAt: number;
    organizationId?: string;
    userId?: string;
  }) => Promise<void>;
}

let _config: MagicLinksConfig = {};

const DEFAULT_TOKEN_EXPIRY_MS = 15 * 60 * 1000;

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
  if (!locals.__setCookieHeaders) locals.__setCookieHeaders = [];
  locals.__setCookieHeaders.push(header);
}

function _buildSetCookieHeader(name: string, value: string, opts: {
  expires?: Date;
  httpOnly?: boolean;
  secure?: boolean;
  sameSite?: string;
  path?: string;
}): string {
  const parts = [`${name}=${value}`];
  parts.push(`Path=${opts.path || '/'}`);
  if (opts.httpOnly !== false) parts.push('HttpOnly');
  if (opts.secure !== false) parts.push('Secure');
  parts.push(`SameSite=${opts.sameSite || 'Lax'}`);
  if (opts.expires) parts.push(`Expires=${opts.expires.toUTCString()}`);
  return parts.join('; ');
}

function _errorMessage(err: unknown): string {
  if (err instanceof Error && err.message) return err.message;
  return String(err);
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

function _getDb(): Record<string, any> {
  const bindingName = _config.binding || 'DB';
  return kunii(() => {
    const runtimeEnv = _getEnv();
    if (!runtimeEnv[bindingName]) throw new Error(`[kuratchi/auth] No ${bindingName} binding found in env.`);
    return runtimeEnv[bindingName];
  });
}

function _getBaseUrl(): string {
  const { request } = _getContext();
  const runtimeEnv = _getEnv();
  const source = runtimeEnv.ORIGIN || request?.url;
  return source ? new URL(source).origin : 'http://localhost:8787';
}

function _getVerifyPath(): string {
  return _config.verifyPath || '/auth/verify-email';
}

function _isLocalLikeRequest(): boolean {
  const base = _getBaseUrl();
  try {
    const url = new URL(base);
    return url.hostname === 'localhost' || url.hostname === '127.0.0.1';
  } catch {
    return false;
  }
}

function _buildMagicUrl(token: string, email: string): string {
  const base = _getBaseUrl();
  const path = _getVerifyPath();
  return `${base}${path}?token=${encodeURIComponent(token)}&email=${encodeURIComponent(email)}`;
}

async function _sendMagicLinkEmail(params: {
  email: string;
  token: string;
  magicUrl: string;
  expiresAt: number;
  organizationId?: string;
  userId?: string;
}): Promise<void> {
  if (_config.sendMagicLinkEmail) {
    await _config.sendMagicLinkEmail(params);
    return;
  }

  const runtimeEnv = _getEnv();
  const bindingName = _config.emailBinding || 'EMAIL';
  const emailBinding = runtimeEnv[bindingName];
  if (!emailBinding?.send) {
    console.warn(`[kuratchi/auth] No ${bindingName} email binding found. Magic link: ${params.magicUrl}`);
    return;
  }

  const from = _config.from || runtimeEnv.EMAIL_FROM;
  if (!from) {
    console.warn(`[kuratchi/auth] No sender configured for magic links. Magic link: ${params.magicUrl}`);
    return;
  }

  const appName = _config.appName || 'your account';
  const linkLabel = _config.linkLabel || 'Sign in';
  const subject = _config.subject || `Your ${appName} sign in link`;
  const minutes = Math.max(1, Math.round((params.expiresAt - Date.now()) / 60000));

  try {
    await emailBinding.send({
      to: params.email,
      from: _config.fromName ? { email: from, name: _config.fromName } : from,
      subject,
      html: `<p>Sign in to ${appName} by clicking the link below:</p>
<p><a href="${params.magicUrl}">${linkLabel}</a></p>
<p>This link expires in ${minutes} minute${minutes === 1 ? '' : 's'}.</p>`,
      text: `Sign in to ${appName}: ${params.magicUrl}\n\nThis link expires in ${minutes} minute${minutes === 1 ? '' : 's'}.`,
    });
  } catch (err) {
    const shouldFallback = _config.fallbackToConsoleOnSendFailure ?? _isLocalLikeRequest();
    if (shouldFallback) {
      console.warn(`[kuratchi/auth] Magic link email send failed (${err instanceof Error ? err.message : String(err)}). Falling back to console output: ${params.magicUrl}`);
      return;
    }
    throw err;
  }
}

async function _createSession(params: {
  doName: string;
  userId: string;
}): Promise<void> {
  const secret = _getSecret();
  const sessionToken = generateSessionToken();
  const sessionTokenHash = await hashToken(sessionToken);
  const duration = _config.sessionDuration ?? 30 * 24 * 60 * 60 * 1000;
  const expires = new Date(Date.now() + duration);

  if (isOrgAvailable() && params.doName !== 'default') {
    const stub = getOrgStubByName(params.doName);
    if (!stub) throw new Error('Organization session backend is unavailable.');
    await stub.createSession({
      sessionToken: sessionTokenHash,
      userId: params.userId,
      expires: expires.getTime(),
    });
  } else {
    const db = _getDb();
    await db.sessions.insert({
      sessionToken: sessionTokenHash,
      userId: params.userId,
      expires: expires.getTime(),
    });
  }

  const sessionCookie = await buildSessionCookie(secret, params.doName, sessionTokenHash);
  const { locals } = _getContext();
  if (!locals.auth) locals.auth = {};
  locals.auth.sessionCookie = sessionCookie;
  _pushSetCookie(_buildSetCookieHeader(_getCookieName(), sessionCookie, {
    expires, httpOnly: true, secure: true, sameSite: 'lax',
  }));
}

export function configureMagicLinks(config: MagicLinksConfig): void {
  _config = { ..._config, ...config };
  setAuthDbBinding(_config.binding);
}

export async function requestMagicLink({ formData }: ActionInput): Promise<void> {
  const email = (formData.get('email') as string)?.trim().toLowerCase();
  if (!email) throw new Error('Email is required');

  const db = _getDb();
  const requireExistingUser = _config.requireExistingUser !== false;
  let organizationId: string | undefined;
  let userId: string | undefined;
  let doName = 'default';
  let shouldSend = true;

  try {
    if (isOrgAvailable()) {
      const membership = await db.organizationUsers.where({ email }).first();
      const member = membership.data as Record<string, any> | undefined;
      if (!member?.organizationId) {
        shouldSend = !requireExistingUser;
      } else {
        organizationId = member.organizationId;
        const orgResult = await db.organizations.where({ id: organizationId }).first();
        const org = orgResult.data as Record<string, any> | undefined;
        doName = org?.doName ?? 'default';
        const stub = doName !== 'default' ? getOrgStubByName(doName) : null;
        const user = stub ? await stub.getUserByEmail(email) : null;
        userId = user?.id ?? undefined;
        if (!userId && requireExistingUser) shouldSend = false;
      }
    } else {
      const userResult = await db.users.where({ email }).first();
      const user = userResult.data as Record<string, any> | undefined;
      userId = user?.id ?? undefined;
      if (!userId && requireExistingUser) shouldSend = false;
    }

    if (shouldSend) {
      const token = crypto.randomUUID();
      const tokenHash = await hashToken(token);
      const expiresAt = Date.now() + (_config.tokenExpiryMs ?? DEFAULT_TOKEN_EXPIRY_MS);

      await db.magicLinks.where({ email }).delete();
      if (userId) await db.magicLinks.where({ userId }).delete();

      await db.magicLinks.insert({
        id: crypto.randomUUID(),
        email,
        userId: userId ?? null,
        organizationId: organizationId ?? null,
        tokenHash,
        expiresAt,
        consumedAt: null,
      });

      const magicUrl = _buildMagicUrl(token, email);
      await _sendMagicLinkEmail({
        email,
        token,
        magicUrl,
        expiresAt,
        organizationId,
        userId,
      });
    }

    await _safeLogActivity('auth.magic_link_requested', {
      userId: userId ?? null,
      detail: { email, delivered: shouldSend },
    });
  } catch (err) {
    await _safeLogActivity('auth.failed', {
      detail: { phase: 'magic_link_request', email, error: _errorMessage(err) },
    });
    throw err;
  }

  const redirectTarget = _config.requestRedirect || `${_getVerifyPath()}?email=${encodeURIComponent(email)}`;
  _setRedirect(redirectTarget);
}

export async function consumeMagicLink(token: string): Promise<{ success: boolean; error?: string; email?: string }> {
  if (!token) return { success: false, error: 'Missing magic link token.' };

  const db = _getDb();
  const tokenHash = await hashToken(token);
  const result = await db.magicLinks.where({ tokenHash }).first();
  const record = result.data as Record<string, any> | undefined;

  if (!record) return { success: false, error: 'Invalid sign-in link. Please request a new one.' };
  if (record.consumedAt) return { success: false, error: 'This sign-in link has already been used.' };
  if (Number(record.expiresAt) < Date.now()) {
    await db.magicLinks.where({ id: record.id }).delete();
    return { success: false, error: 'This sign-in link has expired. Please request a new one.' };
  }

  try {
    let userId = record.userId ? String(record.userId) : '';
    let doName = 'default';

    if (isOrgAvailable() && record.organizationId) {
      const orgResult = await db.organizations.where({ id: record.organizationId }).first();
      const org = orgResult.data as Record<string, any> | undefined;
      doName = org?.doName ?? 'default';
      if (!doName || doName === 'default') {
        return { success: false, error: 'Organization record not found for this sign-in link.' };
      }

      const stub = getOrgStubByName(doName);
      if (!stub) return { success: false, error: 'Organization session backend is unavailable.' };

      if (!userId) {
        const user = await stub.getUserByEmail(String(record.email));
        userId = user?.id ?? '';
      } else {
        const user = await stub.getUserById?.(userId);
        if (!user?.id) userId = '';
      }
    } else {
      if (!userId) {
        const userResult = await db.users.where({ email: String(record.email) }).first();
        userId = userResult.data?.id ? String(userResult.data.id) : '';
      } else {
        const userResult = await db.users.where({ id: userId }).first();
        if (!userResult.data?.id) userId = '';
      }
    }

    if (!userId) {
      return { success: false, error: 'No active user account matches this sign-in link.' };
    }

    await _createSession({ doName, userId });
    await db.magicLinks.where({ id: record.id }).update({
      consumedAt: Date.now(),
      updatedAt: new Date().toISOString(),
    });
    await db.magicLinks.where({ email: String(record.email) }).delete();

    await _safeLogActivity('user.login', {
      userId,
      detail: { email: record.email, method: 'magic_link' },
    });

    return { success: true, email: String(record.email) };
  } catch (err) {
    await _safeLogActivity('auth.failed', {
      detail: { phase: 'magic_link_consume', email: record.email, error: _errorMessage(err) },
    });
    return { success: false, error: _errorMessage(err), email: String(record.email) };
  }
}

export async function signOutMagicLinkSession(): Promise<void> {
  const sessionCookie = _getSessionCookie();
  const secret = _getSecret();
  if (!sessionCookie) return;
  const parsed = await parseSessionCookie(secret, sessionCookie);
  if (!parsed) return;

  if (isOrgAvailable() && parsed.doName !== 'default') {
    const stub = getOrgStubByName(parsed.doName);
    await stub?.deleteSession?.(parsed.tokenHash);
    return;
  }

  const db = _getDb();
  await db.sessions.where({ sessionToken: parsed.tokenHash }).delete();
}
