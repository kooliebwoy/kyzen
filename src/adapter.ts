/**
 * `kyzen/adapter` — typed config helper for `kyzenAuthMiddleware`.
 *
 * Wrap your auth options with `kyzenAuthConfig({...})` to get sensible
 * defaults (`secretEnvKey: 'AUTH_SECRET'`, `sessionEnabled: true`) plus type-checking against the middleware's
 * accepted shape. Optional — you can pass a plain object directly to
 * `kyzenAuthMiddleware` if you'd rather not use the helper.
 *
 * @example
 * ```ts
 * // src/server/auth-config.ts
 * import { kyzenAuthConfig } from '@kuratchi/kyzen/adapter';
 *
 * export const authConfig = kyzenAuthConfig({
 *   guards: { paths: ['/admin/*'], redirectTo: '/auth/login' },
 *   credentials: { binding: 'DB' },
 * });
 *
 * // src/middleware.ts
 * import { kyzenAuthMiddleware } from '@kuratchi/kyzen/middleware';
 * import { authConfig } from '$server/auth-config';
 *
 * export default defineMiddleware({
 *   auth: kyzenAuthMiddleware(authConfig),
 * });
 * ```
 */

import type { KyzenAuthConfig } from './init.js';

export type kyzenAuthAdapterConfig = KyzenAuthConfig;

export function kyzenAuthConfig(config: kyzenAuthAdapterConfig = {}): kyzenAuthAdapterConfig {
  return {
    secretEnvKey: 'AUTH_SECRET',
    sessionEnabled: true,
    ...config,
  };
}

/**
 * @deprecated Use `kyzenAuthAdapterConfig`.
 */
export type kuratchiAuthAdapterConfig = kyzenAuthAdapterConfig;

/**
 * @deprecated Use `kyzenAuthConfig`.
 */
export const kuratchiAuthConfig = kyzenAuthConfig;
