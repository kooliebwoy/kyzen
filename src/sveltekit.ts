import { initKyzenAuth as initBaseAuth, type KyzenAuthConfig } from './init.js';

export function initKyzenAuth(config: KyzenAuthConfig = {}) {
  const runtime = initBaseAuth(config);

  return {
    ...runtime,
    handle() {
      return async ({ event, resolve }: any): Promise<Response> => {
        event.locals ??= {};
        const response = await runtime.handle({
          request: event.request,
          env: event?.platform?.env ?? {},
          locals: event.locals,
        }, async () => resolve(event));
        return response as Response;
      };
    },
  };
}

/**
 * @deprecated Use `initKyzenAuth`.
 */
export const initKuratchiAuth = initKyzenAuth;
