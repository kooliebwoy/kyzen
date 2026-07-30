/**
 * `kyzen/middleware` - declarative middleware integration for Koze-style middleware.
 *
 * Wraps the imperative `configureX` / `checkX` API in a single
 * `MiddlewareStep` factory that:
 *
 *   1. Accepts an inline configuration object describing which auth
 *      subsystems to enable.
 *   2. Configures every enabled subsystem ONCE per worker isolate.
 *   3. Initializes request auth context and runs pre-route checks.
 */

import type { MiddlewareContext, MiddlewareNext, MiddlewareStep } from '@kuratchi/koze';
import { initKyzenAuth, type KyzenAuthConfig } from './init.js';

export type KyzenAuthMiddlewareConfig = KyzenAuthConfig;

export function kyzenAuthMiddleware(
  config: KyzenAuthMiddlewareConfig = {},
): MiddlewareStep {
  const runtime = initKyzenAuth(config);

  return {
    async request(ctx: MiddlewareContext, next: MiddlewareNext) {
      return runtime.handle({
        request: ctx.request,
        env: (ctx as any).env ?? {},
        locals: ctx.locals,
      }, next);
    },
  };
}

/**
 * @deprecated Use `KyzenAuthMiddlewareConfig`.
 */
export type KuratchiAuthMiddlewareConfig = KyzenAuthMiddlewareConfig;

/**
 * @deprecated Use `kyzenAuthMiddleware`.
 */
export const kuratchiAuthMiddleware = kyzenAuthMiddleware;
