import { initKyzenAuth as initBaseAuth, type KyzenAuthConfig } from './init.js';

function toRequest(event: any): Request {
  if (event?.request instanceof Request) return event.request;

  const headers = new Headers();
  const rawHeaders = event?.node?.req?.headers ?? event?.req?.headers ?? {};
  for (const [key, value] of Object.entries(rawHeaders)) {
    if (Array.isArray(value)) {
      for (const item of value) headers.append(key, String(item));
      continue;
    }
    if (value != null) headers.set(key, String(value));
  }

  const proto = headers.get('x-forwarded-proto') ?? 'https';
  const host = headers.get('x-forwarded-host') ?? headers.get('host') ?? 'localhost';
  const path = event?.path ?? event?.node?.req?.url ?? event?.req?.url ?? '/';

  return new Request(`${proto}://${host}${path}`, {
    method: event?.method ?? event?.node?.req?.method ?? event?.req?.method ?? 'GET',
    headers,
  });
}

export function initKyzenAuth(config: KyzenAuthConfig = {}) {
  const runtime = initBaseAuth(config);

  return {
    ...runtime,
    eventHandler() {
      return async (event: any): Promise<Response | void> => {
        event.context ??= {};
        const response = await runtime.handle({
          request: toRequest(event),
          env: event?.context?.cloudflare?.env ?? {},
          locals: event.context,
        }, async () => undefined);
        if (response instanceof Response) return response;
      };
    },
  };
}

/**
 * @deprecated Use `initKyzenAuth`.
 */
export const initKuratchiAuth = initKyzenAuth;
