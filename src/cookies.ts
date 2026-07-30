export const KYZEN_SESSION_COOKIE = 'kyzen_session';
export const KURATCHI_LEGACY_SESSION_COOKIE = 'kuratchi_session';

export interface AuthCookieState {
  cookies: Record<string, string>;
  sessionCookie: string | null;
  cookieName: string;
  legacyCookieName: string | null;
  sessionCookieSource: string | null;
}

export function resolveAuthCookieState(options: {
  configuredCookieName?: string;
  cookies: Record<string, string>;
  sessionEnabled: boolean;
}): AuthCookieState {
  const cookieName = options.configuredCookieName ?? KYZEN_SESSION_COOKIE;
  const legacyCookieName = options.configuredCookieName == null
    ? KURATCHI_LEGACY_SESSION_COOKIE
    : null;

  if (!options.sessionEnabled) {
    return {
      cookies: options.cookies,
      sessionCookie: null,
      cookieName,
      legacyCookieName,
      sessionCookieSource: null,
    };
  }

  const canonicalCookie = options.cookies[cookieName] ?? null;
  if (canonicalCookie) {
    return {
      cookies: options.cookies,
      sessionCookie: canonicalCookie,
      cookieName,
      legacyCookieName,
      sessionCookieSource: cookieName,
    };
  }

  const legacyCookie = legacyCookieName ? (options.cookies[legacyCookieName] ?? null) : null;
  return {
    cookies: options.cookies,
    sessionCookie: legacyCookie,
    cookieName,
    legacyCookieName,
    sessionCookieSource: legacyCookie ? legacyCookieName : null,
  };
}

export function getAuthCookieName(locals: Record<string, any>): string {
  return locals.auth?.cookieName || KYZEN_SESSION_COOKIE;
}

export function getLegacyAuthCookieName(locals: Record<string, any>): string | null {
  const legacyCookieName = locals.auth?.legacyCookieName;
  return typeof legacyCookieName === 'string' && legacyCookieName.length > 0
    ? legacyCookieName
    : null;
}

export function isUsingLegacySessionCookie(locals: Record<string, any>): boolean {
  const legacyCookieName = getLegacyAuthCookieName(locals);
  return legacyCookieName != null && locals.auth?.sessionCookieSource === legacyCookieName;
}

export function buildSetCookieHeader(name: string, value: string, opts: {
  expires?: Date;
  httpOnly?: boolean;
  secure?: boolean;
  sameSite?: string;
  path?: string;
  maxAge?: number;
} = {}): string {
  const parts = [`${name}=${value}`];
  parts.push(`Path=${opts.path || '/'}`);
  if (opts.httpOnly !== false) parts.push('HttpOnly');
  if (opts.secure !== false) parts.push('Secure');
  parts.push(`SameSite=${opts.sameSite || 'Lax'}`);
  if (opts.expires) parts.push(`Expires=${opts.expires.toUTCString()}`);
  if (opts.maxAge !== undefined) parts.push(`Max-Age=${opts.maxAge}`);
  return parts.join('; ');
}

export function buildClearCookieHeader(name: string): string {
  return buildSetCookieHeader(name, '', { maxAge: 0 });
}

export function pushSetCookie(locals: Record<string, any>, header: string): void {
  if (!locals.__setCookieHeaders) locals.__setCookieHeaders = [];
  locals.__setCookieHeaders.push(header);
}

export function refreshLegacySessionCookie(locals: Record<string, any>): void {
  if (!isUsingLegacySessionCookie(locals)) return;
  const sessionCookie = locals.auth?.sessionCookie;
  if (!sessionCookie) return;
  pushSetCookie(locals, buildSetCookieHeader(getAuthCookieName(locals), sessionCookie, {
    httpOnly: true,
    secure: true,
    sameSite: 'lax',
  }));
  locals.auth.sessionCookieSource = getAuthCookieName(locals);
}
