import { getAuthRuntimeContext } from '../runtime.js';

export interface CsrfConfig {
  /**
   * Routes that should reject cross-site top-level POST navigations before
   * credential handling runs. Defaults to common auth form endpoints.
   */
  paths?: string[];
  /**
   * Allowed origins for credential POSTs with cookies, or as a fallback when
   * Fetch Metadata headers are absent. Relative same-origin requests are
   * allowed automatically.
   */
  trustedOrigins?: string[] | ((request: Request) => string[] | Promise<string[]>);
  /** Disable only the Fetch Metadata navigation check. */
  disableFetchMetadataCheck?: boolean;
  /** Disable origin validation for cookie-bearing unsafe requests. */
  disableOriginCheck?: boolean;
}

let _config: CsrfConfig | null = null;

export function configureCsrf(config: CsrfConfig): void {
  _config = config;
}

function _getContext() {
  return getAuthRuntimeContext();
}

function _matchPath(pathname: string, pattern: string): boolean {
  if (pattern.endsWith('/*')) {
    const base = pattern.slice(0, -2);
    return pathname === base || pathname.startsWith(base + '/');
  }

  const escaped = pattern
    .replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    .replace(/\\\*/g, '.*');
  return new RegExp(`^${escaped}$`).test(pathname);
}

function _isUnsafeMethod(method: string): boolean {
  return !['GET', 'HEAD', 'OPTIONS', 'TRACE'].includes(method.toUpperCase());
}

function _hasCookies(request: Request): boolean {
  const cookie = request.headers.get('cookie');
  return cookie !== null && cookie.trim().length > 0;
}

function _isCrossSiteNavigation(request: Request): boolean {
  const site = request.headers.get('sec-fetch-site')?.toLowerCase();
  const mode = request.headers.get('sec-fetch-mode')?.toLowerCase();
  const dest = request.headers.get('sec-fetch-dest')?.toLowerCase();

  return site === 'cross-site'
    && mode === 'navigate'
    && (dest === null || dest === 'document' || dest === 'iframe');
}

function _originMatches(pattern: string, origin: string): boolean {
  if (pattern === origin) return true;

  try {
    const trusted = new URL(pattern);
    const candidate = new URL(origin);
    if (trusted.protocol !== candidate.protocol) return false;
    if (!trusted.hostname.startsWith('*.')) return false;

    const suffix = trusted.hostname.slice(1);
    return candidate.hostname.endsWith(suffix)
      && candidate.hostname !== trusted.hostname.slice(2)
      && trusted.port === candidate.port;
  } catch {
    return false;
  }
}

async function _getTrustedOrigins(request: Request): Promise<string[]> {
  const configured = _config?.trustedOrigins;
  const origins = typeof configured === 'function'
    ? await configured(request)
    : configured ?? [];

  return origins.filter((origin): origin is string => typeof origin === 'string' && origin.length > 0);
}

async function _isTrustedOrigin(request: Request): Promise<boolean> {
  const origin = request.headers.get('origin');
  if (!origin) return true;

  const requestOrigin = new URL(request.url).origin;
  if (origin === requestOrigin) return true;

  const trustedOrigins = await _getTrustedOrigins(request);
  return trustedOrigins.some((trusted) => _originMatches(trusted, origin));
}

function _forbidden(message: string): Response {
  return new Response(JSON.stringify({ error: 'forbidden', message }), {
    status: 403,
    headers: { 'Content-Type': 'application/json' },
  });
}

export async function checkCsrf(): Promise<Response | null> {
  if (!_config) return null;

  const { request } = _getContext();
  if (!request || !_isUnsafeMethod(request.method)) return null;

  const pathname = new URL(request.url).pathname;
  const paths = _config.paths ?? [
    '/auth/signin',
    '/auth/signup',
    '/auth/login',
    '/auth/register',
  ];
  if (!paths.some((path) => _matchPath(pathname, path))) return null;

  if (!_config.disableFetchMetadataCheck && !_hasCookies(request) && _isCrossSiteNavigation(request)) {
    return _forbidden('Cross-site navigation login blocked. This request appears to be a CSRF attack.');
  }

  if (!_config.disableOriginCheck && _hasCookies(request) && !(await _isTrustedOrigin(request))) {
    return _forbidden('Invalid origin');
  }

  return null;
}
