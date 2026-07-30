/**
 * Kyzen � middleware-driven auth for Workers apps
 *
 * Wire `kyzenAuthMiddleware` into your `src/middleware.ts`, then
 * import callable functions directly inside routes/actions/server modules:
 *
 * @example
 * ```ts
 * // src/middleware.ts
 * import { defineMiddleware } from '@kuratchi/koze';
 * import { kyzenAuthMiddleware } from '@kuratchi/kyzen/middleware';
 *
 * export default defineMiddleware({
 *   auth: kyzenAuthMiddleware({
 *     cookieName: 'app_session',
 *     credentials: { binding: 'DB' },
 *     guards: { paths: ['/admin/*'], redirectTo: '/auth/login' },
 *   }),
 * });
 *
 * // anywhere in route/server code:
 * import { signUp, signIn, getCurrentUser, logActivity } from '@kuratchi/kyzen';
 * const user = await getCurrentUser();
 * await logActivity('user.login', { detail: 'Logged in' });
 * ```
 */

export {
  DEFAULT_COOKIE_NAME,
  initKyzenAuth,
  initKuratchiAuth,
} from './init.js';
export type { AuthRequestContext, KyzenAuthConfig, KuratchiAuthConfig } from './init.js';
export {
  KURATCHI_LEGACY_SESSION_COOKIE,
  KYZEN_SESSION_COOKIE,
} from './cookies.js';
export {
  kyzenAuthMiddleware,
  kuratchiAuthMiddleware,
} from './middleware.js';
export type { KyzenAuthMiddlewareConfig, KuratchiAuthMiddlewareConfig } from './middleware.js';
export {
  bindAuthRuntimeContext,
  clearAuthRuntimeContext,
  getClientIp,
  getAuthRuntimeContext,
  getAuthRuntimeEnv,
  getAuthRuntimeLocals,
  getAuthRuntimeRequest,
  getRequestMetadata,
  setAuthRuntimeResolver,
  getUserAgent,
} from './runtime.js';
export type { AuthRequestMetadata, AuthRuntimeContext, AuthRuntimeResolver } from './runtime.js';

// Core — low-level auth context (cookie/session access)
export { getAuth } from './core/auth.js';
export type { AuthContext, AuthSession, CookieOptions, GetAuthOptions } from './core/auth.js';

// Credentials — signup, signin, signout, session lookup, password reset,
// email verification, invitations
export {
  signUp,
  signIn,
  signOut,
  getCurrentUser,
  configureCredentials,
  requestPasswordReset,
  resetPassword,
  verifyEmail,
  resendEmailVerification,
  inviteMember,
  acceptInvite,
} from './core/credentials.js';
export type {
  CredentialsConfig,
  KyzenCompleteInviteInput,
  KyzenCompletePasswordResetInput,
  KyzenCompletePasswordResetResult,
  KyzenCreatePasswordResetInput,
  KyzenCreateSessionInput,
  KyzenCreateUserInput,
  KyzenOrgAuthContract,
} from './core/credentials.js';

// Magic links � passwordless email login
export {
  configureMagicLinks,
  requestMagicLink,
  consumeMagicLink,
} from './core/magic-links.js';
export type { MagicLinksConfig } from './core/magic-links.js';

// One-time codes � email a short verification code and consume it server-side
export {
  configureOneTime,
  requestOneTimeCode,
  verifyOneTimeCode,
} from './core/one-time.js';
export type { OneTimeConfig } from './core/one-time.js';

// Activity — structured audit logging
export { logActivity, getActivity, defineActivities, getActivityDefinitions } from './core/activity.js';
export type { LogActivityOptions, GetActivityOptions, ActivityConfig } from './core/activity.js';

// Roles — RBAC with permission wildcards
export { defineRoles, hasRole, hasPermission, getPermissionsForRole, assignRole, getRolesData, getRoleDefinitions, getAllRoles, getDefaultRole } from './core/roles.js';

// OAuth — provider-based authentication
export { configureOAuth, getOAuthData, startOAuth, handleOAuthCallback, getOAuthProviders } from './core/oauth.js';
export type { OAuthConfig } from './core/oauth.js';

// Guards — route protection (compiler interceptor)
export { configureGuards, checkGuard, requireAuth as requireAuthGuard } from './core/guards.js';
export type { GuardsConfig } from './core/guards.js';

// Rate Limiting — per-route throttling (compiler interceptor)
export { configureRateLimit, checkRateLimit, getRateLimitInfo } from './core/rate-limit.js';
export type { RateLimitConfig, RateLimitRouteConfig as RateLimitRoute } from './core/rate-limit.js';

// CSRF/origin protection � unsafe credential route hardening
export { configureCsrf, checkCsrf } from './core/csrf.js';
export type { CsrfConfig } from './core/csrf.js';

// Turnstile — Cloudflare bot protection (compiler interceptor)
export { configureTurnstile, checkTurnstile, verifyTurnstile } from './core/turnstile.js';
export type { TurnstileConfig, TurnstileRouteConfig as TurnstileRoute } from './core/turnstile.js';

// Organization — multi-tenant DO orchestration
export { configureOrganization, getOrgClient, getOrgStubByName, createOrgDatabase, getOrgDatabaseInfo, resolveOrgDatabaseName, isOrgAvailable } from './core/organization.js';
export type { OrganizationConfig } from './core/organization.js';
export { authAdminTables, authOrgTables } from './schema.js';

// Activity action constants
export { ActivityAction, getActivityActions, isValidAction } from './utils/activity-actions.js';

// Crypto utilities
export {
  generateSessionToken,
  hashPassword,
  comparePassword,
  hashToken,
  buildSessionCookie,
  parseSessionCookie,
  signState,
  verifyState,
  toBase64Url,
  fromBase64Url,
  encryptValue,
  decryptValue,
} from './utils/crypto.js';



