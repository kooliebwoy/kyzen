import { getAuthRuntimeContext } from '../runtime.js';

export interface GuardsConfig {
  paths?: string[];
  exclude?: string[];
  redirectTo?: string;
}

let _config: GuardsConfig | null = null;

export function configureGuards(config: GuardsConfig): void {
  _config = config;
}

function _getContext() {
  return getAuthRuntimeContext();
}

function _matchPattern(pathname: string, pattern: string): boolean {
  if (pattern.endsWith('/*')) {
    const base = pattern.slice(0, -2);
    return pathname === base || pathname.startsWith(base + '/');
  }

  const regexStr = pattern
    .replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    .replace(/\\\*/g, '.*');
  return new RegExp(`^${regexStr}$`).test(pathname);
}

export function checkGuard(): Response | null {
  if (!_config) return null;

  const { request, locals } = _getContext();
  const pathname = new URL(request.url).pathname;

  if (pathname.startsWith('/_assets/')) return null;

  const paths = _config.paths || [];
  const exclude = _config.exclude || [];

  if (paths.length > 0 && !paths.some((path) => _matchPattern(pathname, path))) {
    return null;
  }

  if (exclude.length > 0 && exclude.some((path) => _matchPattern(pathname, path))) {
    return null;
  }

  if (locals.auth?.sessionCookie) return null;

  return new Response(null, {
    status: 302,
    headers: { Location: _config.redirectTo || '/auth/login' },
  });
}

export async function requireAuth(options?: {
  redirectTo?: string;
}): Promise<Record<string, any>> {
  const { getCurrentUser } = await import('./credentials.js');
  const user = await getCurrentUser();

  if (!user) {
    const { locals } = _getContext();
    locals.__redirectTo = options?.redirectTo || _config?.redirectTo || '/auth/login';
    throw new Error('Authentication required');
  }

  return user;
}
