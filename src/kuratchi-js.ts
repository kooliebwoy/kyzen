import type { MiddlewareContext, MiddlewareNext } from '@kuratchi/koze';
import { initKyzenAuth as initBaseAuth, type KyzenAuthConfig } from './init.js';

export function initKyzenAuth(config: KyzenAuthConfig = {}) {
  const runtime = initBaseAuth(config);

  return {
    ...runtime,
    middleware() {
      return {
        async request(ctx: MiddlewareContext, next: MiddlewareNext): Promise<Response> {
          const response = await runtime.handle({
            request: ctx.request,
            env: (ctx as MiddlewareContext & { env?: Record<string, any> }).env ?? {},
            locals: ctx.locals ?? (ctx.locals = {}),
          }, next);
          return response as Response;
        },
      };
    },
  };
}

/**
 * @deprecated Use `initKyzenAuth`.
 */
export const initKuratchiAuth = initKyzenAuth;
