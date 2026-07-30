import { generateSessionToken, hashToken, buildSessionCookie } from '../utils/crypto.js';
import { kunii } from '@kuratchi/kunii';
import { isOrgAvailable, getOrgStubByName } from './organization.js';
import { logActivity } from './activity.js';
import { setAuthDbBinding } from './config.js';
import { getAuthRuntimeContext, getAuthRuntimeEnv } from '../runtime.js';
import { getAuthCookieName } from '../cookies.js';

type ActionInput = { formData: FormData };

export interface OneTimeConfig {
  binding?: string;
  emailBinding?: string;
  from?: string;
  fromName?: string;
  appName?: string;
  subject?: string;
  linkLabel?: string;
  codeLength?: number;
  requestRedirect?: string;
  verifyPath?: string;
  signInRedirect?: string;
  tokenExpiryMs?: number;
  sessionDuration?: number;
  requireExistingUser?: boolean;
  fallbackToConsoleOnSendFailure?: boolean;
  sendOneTimeCodeEmail?: (params: {
    email: string;
    code: string;
    verifyUrl: string;
    expiresAt: number;
    organizationId?: string;
    userId?: string;
  }) => Promise<void>;
}

let _config: OneTimeConfig = {};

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

function _buildVerifyUrl(email: string): string {
  const base = _getBaseUrl();
  const path = _getVerifyPath();
  return `${base}${path}?email=${encodeURIComponent(email)}`;
}

function _buildRequestRedirect(email: string): string {
  const base = _getBaseUrl();
  const configured = _config.requestRedirect || _getVerifyPath();
  const url = new URL(configured, base);
  url.searchParams.set('email', email);
  url.searchParams.set('sent', '1');
  return `${url.pathname}${url.search}${url.hash}`;
}

function _generateCode(): string {
  const length = Math.max(4, Math.min(8, _config.codeLength ?? 6));
  const max = 10 ** length;
  return String(Math.floor(Math.random() * max)).padStart(length, '0');
}

async function _sendOneTimeCodeEmail(params: {
  email: string;
  code: string;
  verifyUrl: string;
  expiresAt: number;
  organizationId?: string;
  userId?: string;
}): Promise<void> {
  if (_config.sendOneTimeCodeEmail) {
    await _config.sendOneTimeCodeEmail(params);
    return;
  }

  const runtimeEnv = _getEnv();
  const bindingName = _config.emailBinding || 'EMAIL';
  const emailBinding = runtimeEnv[bindingName];
  if (!emailBinding?.send) {
    console.warn(`[kuratchi/auth] No ${bindingName} email binding found. Verification code: ${params.code}. Verify at: ${params.verifyUrl}`);
    return;
  }

  const from = _config.from || runtimeEnv.EMAIL_FROM;
  if (!from) {
    console.warn(`[kuratchi/auth] No sender configured for one-time codes. Verification code: ${params.code}. Verify at: ${params.verifyUrl}`);
    return;
  }

  const appName = _config.appName || 'your account';
  const linkLabel = _config.linkLabel || 'Verify sign in';
  const subject = _config.subject || `Your ${appName} sign in code`;
  const minutes = Math.max(1, Math.round((params.expiresAt - Date.now()) / 60000));

  try {
    await emailBinding.send({
      to: params.email,
      from: _config.fromName ? { email: from, name: _config.fromName } : from,
      subject,
      html: `<p>Use this one-time code to sign in to ${appName}:</p>
<p style="font-size:32px;font-weight:700;letter-spacing:0.35em;margin:16px 0;">${params.code}</p>
<p>Enter the code on the verification screen, or continue here:</p>
<p><a href="${params.verifyUrl}">${linkLabel}</a></p>
<p>This code expires in ${minutes} minute${minutes === 1 ? '' : 's'}.</p>`,
      text: `Your ${appName} sign in code is: ${params.code}\n\nEnter it on the verification screen: ${params.verifyUrl}\n\nThis code expires in ${minutes} minute${minutes === 1 ? '' : 's'}.`,
    });
  } catch (err) {
    const shouldFallback = _config.fallbackToConsoleOnSendFailure ?? _isLocalLikeRequest();
    if (shouldFallback) {
      console.warn(`[kuratchi/auth] One-time code email send failed (${err instanceof Error ? err.message : String(err)}). Verification code: ${params.code}. Verify at: ${params.verifyUrl}`);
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

async function _resolveUserForEmail(email: string): Promise<{
  shouldSend: boolean;
  organizationId?: string;
  userId?: string;
  doName: string;
}> {
  const db = _getDb();
  const requireExistingUser = _config.requireExistingUser !== false;
  let organizationId: string | undefined;
  let userId: string | undefined;
  let doName = 'default';
  let shouldSend = true;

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

  return { shouldSend, organizationId, userId, doName };
}

async function _resolveRecordUser(record: Record<string, any>): Promise<{ userId: string; doName: string }> {
  const db = _getDb();
  let userId = record.userId ? String(record.userId) : '';
  let doName = 'default';

  if (isOrgAvailable() && record.organizationId) {
    const orgResult = await db.organizations.where({ id: record.organizationId }).first();
    const org = orgResult.data as Record<string, any> | undefined;
    doName = org?.doName ?? 'default';
    if (!doName || doName === 'default') {
      throw new Error('Organization record not found for this sign-in code.');
    }

    const stub = getOrgStubByName(doName);
    if (!stub) throw new Error('Organization session backend is unavailable.');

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

  if (!userId) throw new Error('No active user account matches this sign-in code.');
  return { userId, doName };
}

export function configureOneTime(config: OneTimeConfig): void {
  _config = { ..._config, ...config };
  setAuthDbBinding(_config.binding);
}

export async function requestOneTimeCode({ formData }: ActionInput): Promise<void> {
  const email = (formData.get('email') as string)?.trim().toLowerCase();
  if (!email) throw new Error('Email is required');

  const db = _getDb();

  try {
    const { shouldSend, organizationId, userId } = await _resolveUserForEmail(email);

    if (shouldSend) {
      const code = _generateCode();
      const tokenHash = await hashToken(code);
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

      await _sendOneTimeCodeEmail({
        email,
        code,
        verifyUrl: _buildVerifyUrl(email),
        expiresAt,
        organizationId,
        userId,
      });
    }

    await _safeLogActivity('auth.one_time_requested', {
      userId: userId ?? null,
      detail: { email, delivered: shouldSend },
    });
  } catch (err) {
    await _safeLogActivity('auth.failed', {
      detail: { phase: 'one_time_request', email, error: _errorMessage(err) },
    });
    throw err;
  }

  _setRedirect(_buildRequestRedirect(email));
}

export async function verifyOneTimeCode(code: string, email: string): Promise<{ success: boolean; error?: string; email?: string }> {
  const normalizedCode = code.trim();
  const normalizedEmail = email.trim().toLowerCase();
  if (!normalizedCode) return { success: false, error: 'Enter the verification code from your email.' };
  if (!normalizedEmail) return { success: false, error: 'Email is required.' };

  const db = _getDb();
  const tokenHash = await hashToken(normalizedCode);
  const result = await db.magicLinks.where({ email: normalizedEmail, tokenHash }).first();
  const record = result.data as Record<string, any> | undefined;

  if (!record) {
    return { success: false, error: 'That code is invalid. Check your email and try again.', email: normalizedEmail };
  }
  if (record.consumedAt) return { success: false, error: 'This sign-in code has already been used.', email: normalizedEmail };
  if (Number(record.expiresAt) < Date.now()) {
    await db.magicLinks.where({ id: record.id }).delete();
    return { success: false, error: 'This sign-in code has expired. Please request a new one.', email: normalizedEmail };
  }

  try {
    const { userId, doName } = await _resolveRecordUser(record);
    await _createSession({ doName, userId });

    await db.magicLinks.where({ id: record.id }).update({
      consumedAt: Date.now(),
      updatedAt: new Date().toISOString(),
    });
    await db.magicLinks.where({ email: String(record.email) }).delete();

    await _safeLogActivity('user.login', {
      userId,
      detail: { email: record.email, method: 'one_time_code' },
    });

    return { success: true, email: normalizedEmail };
  } catch (err) {
    await _safeLogActivity('auth.failed', {
      detail: { phase: 'one_time_verify', email: normalizedEmail, error: _errorMessage(err) },
    });
    return { success: false, error: _errorMessage(err), email: normalizedEmail };
  }
}
