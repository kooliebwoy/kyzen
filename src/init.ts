import { configureCredentials, type CredentialsConfig } from './core/credentials.js';
import { configureMagicLinks, type MagicLinksConfig } from './core/magic-links.js';
import { configureOneTime, type OneTimeConfig } from './core/one-time.js';
import { defineActivities } from './core/activity.js';
import type { ActivityTypeDefinition } from './core/activity.js';
import { defineRoles, type RoleDefinitions } from './core/roles.js';
import { configureOAuth, type OAuthConfig } from './core/oauth.js';
import { configureGuards, checkGuard, type GuardsConfig } from './core/guards.js';
import { configureRateLimit, checkRateLimit, type RateLimitConfig } from './core/rate-limit.js';
import { configureCsrf, checkCsrf, type CsrfConfig } from './core/csrf.js';
import { configureTurnstile, checkTurnstile, type TurnstileConfig } from './core/turnstile.js';
import { configureOrganization, type OrganizationConfig } from './core/organization.js';
import { bindAuthRuntimeContext } from './runtime.js';
import { KYZEN_SESSION_COOKIE, resolveAuthCookieState } from './cookies.js';

export interface KyzenAuthConfig {
  cookieName?: string;
  /** Auth secret env binding name (default: 'AUTH_SECRET') */
  secretEnvKey?: string;
  sessionEnabled?: boolean;
  credentials?: CredentialsConfig;
  magicLinks?: MagicLinksConfig;
  oneTime?: OneTimeConfig;
  activity?: Record<string, ActivityTypeDefinition>;
  roles?: RoleDefinitions;
  oauth?: OAuthConfig;
  guards?: GuardsConfig;
  rateLimit?: RateLimitConfig;
  csrf?: CsrfConfig;
  turnstile?: TurnstileConfig;
  organizations?: OrganizationConfig;
}

/**
 * @deprecated Use `KyzenAuthConfig`.
 */
export type KuratchiAuthConfig = KyzenAuthConfig;

export interface AuthRequestContext {
  request: Request;
  env?: Record<string, any>;
  locals?: Record<string, any>;
}

export const DEFAULT_COOKIE_NAME = KYZEN_SESSION_COOKIE;

function parseCookies(header: string | null): Record<string, string> {
  const map: Record<string, string> = {};
  if (!header) return map;
  for (const pair of header.split(';')) {
    const eq = pair.indexOf('=');
    if (eq === -1) continue;
    const name = pair.slice(0, eq).trim();
    let value = pair.slice(eq + 1).trim();
    if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) {
      value = value.slice(1, -1);
    }
    if (name) map[name] = value;
  }
  return map;
}

export function initKyzenAuth(config: KyzenAuthConfig = {}) {
  let configured = false;

  function applyConfiguration(authConfig: KyzenAuthConfig): void {
    if (configured) return;
    configured = true;
    if (authConfig.credentials) configureCredentials(authConfig.credentials);
    if (authConfig.magicLinks) configureMagicLinks(authConfig.magicLinks);
    if (authConfig.oneTime) configureOneTime(authConfig.oneTime);
    if (authConfig.activity) defineActivities(authConfig.activity);
    if (authConfig.roles) defineRoles(authConfig.roles);
    if (authConfig.oauth) configureOAuth(authConfig.oauth);
    if (authConfig.guards) configureGuards(authConfig.guards);
    if (authConfig.rateLimit) configureRateLimit(authConfig.rateLimit);
    if (authConfig.csrf) configureCsrf(authConfig.csrf);
    if (authConfig.turnstile) configureTurnstile(authConfig.turnstile);
    if (authConfig.organizations) configureOrganization(authConfig.organizations);
  }

  function initialize(context: AuthRequestContext): {
    request: Request;
    env: Record<string, any>;
    locals: Record<string, any>;
  } {
    const normalized = {
      request: context.request,
      env: context.env ?? {},
      locals: context.locals ?? {},
    };
    const secretEnvKey = config.secretEnvKey ?? 'AUTH_SECRET';
    if (secretEnvKey !== 'AUTH_SECRET' && normalized.env.AUTH_SECRET == null && normalized.env[secretEnvKey] != null) {
      normalized.env = {
        ...normalized.env,
        AUTH_SECRET: normalized.env[secretEnvKey],
      };
    }

    bindAuthRuntimeContext(normalized);
    applyConfiguration(config);

    const cookies = parseCookies(normalized.request.headers.get('cookie'));
    const authCookie = resolveAuthCookieState({
      configuredCookieName: config.cookieName,
      cookies,
      sessionEnabled: config.sessionEnabled !== false,
    });

    normalized.locals.session = null;
    normalized.locals.user = null;
    normalized.locals.auth = authCookie;

    return normalized;
  }

  async function handle<T>(
    context: AuthRequestContext,
    next: () => Promise<T>,
  ): Promise<T | Response> {
    initialize(context);

    if (config.rateLimit) {
      const rl = await checkRateLimit();
      if (rl) return rl;
    }
    if (config.csrf) {
      const csrf = await checkCsrf();
      if (csrf) return csrf;
    }
    if (config.turnstile) {
      const ts = await checkTurnstile();
      if (ts) return ts;
    }
    if (config.guards) {
      const g = checkGuard();
      if (g) return g;
    }

    return next();
  }

  return {
    configure() {
      applyConfiguration(config);
    },
    bind(context: AuthRequestContext) {
      return bindAuthRuntimeContext({
        request: context.request,
        env: context.env ?? {},
        locals: context.locals ?? {},
      });
    },
    initialize,
    handle,
  };
}

/**
 * @deprecated Use `initKyzenAuth`.
 */
export const initKuratchiAuth = initKyzenAuth;
