import { describe, expect, it } from 'vitest';
import { getAuth, initKyzenAuth, initKuratchiAuth } from '../src/index.js';
import { initKyzenAuth as initKozeAuth } from '../src/koze.js';
import { initKyzenAuth as initKuratchiJsAuth } from '../src/kuratchi-js.js';
import { initKyzenAuth as initNextAuth } from '../src/next.js';

describe('auth runtime adapters', () => {
  it('binds env, request, and locals through the shared runtime', async () => {
    const runtime = initKyzenAuth({ cookieName: 'sid' });
    const locals: Record<string, any> = {};

    const response = await runtime.handle({
      request: new Request('https://example.com/account', {
        headers: { cookie: 'sid=session-token; theme=light' },
      }),
      env: { AUTH_SECRET: 'secret', DB: { name: 'db' } },
      locals,
    }, async () => {
      const auth = getAuth();
      expect(auth.getRequest().url).toBe('https://example.com/account');
      expect(auth.getEnv()).toEqual({ AUTH_SECRET: 'secret', DB: { name: 'db' } });
      expect(auth.getLocals()).toBe(locals);
      expect(auth.getSessionCookie()).toBe('session-token');
      return new Response('ok');
    });

    expect(response.status).toBe(200);
    expect(locals.auth.cookies).toEqual({ sid: 'session-token', theme: 'light' });
  });

  it('keeps deprecated root init as an alias', () => {
    expect(initKuratchiAuth).toBe(initKyzenAuth);
  });

  it('wraps Next route handlers with explicit env resolution', async () => {
    const auth = initNextAuth({
      cookieName: 'sid',
      bindings: async () => ({ AUTH_SECRET: 'secret', DB: 'binding' }),
    });

    const handler = auth.route(async ({ env, locals, request }) => {
      expect(env.DB).toBe('binding');
      expect(locals.auth.sessionCookie).toBe('next-session');
      expect(request.url).toBe('https://example.com/api/me');
      return new Response('next-ok');
    });

    const response = await handler(new Request('https://example.com/api/me', {
      headers: { cookie: 'sid=next-session' },
    }));

    expect(await response.text()).toBe('next-ok');
  });

  it('exposes a first-class Koze middleware adapter', async () => {
    const auth = initKuratchiJsAuth({ cookieName: 'sid' });
    const middleware = auth.middleware();
    const locals: Record<string, any> = {};

    const response = await middleware.request({
      request: new Request('https://example.com/dashboard', {
        headers: { cookie: 'sid=kuratchi-session' },
      }),
      env: { AUTH_SECRET: 'secret' },
      locals,
    }, async () => new Response('ok'));

    expect(response.status).toBe(200);
    expect(locals.auth.sessionCookie).toBe('kuratchi-session');
  });

  it('exposes the Koze adapter subpath', async () => {
    const auth = initKozeAuth({ cookieName: 'sid' });
    const middleware = auth.middleware();
    const locals: Record<string, any> = {};

    await middleware.request({
      request: new Request('https://example.com/dashboard', {
        headers: { cookie: 'sid=koze-session' },
      }),
      env: { AUTH_SECRET: 'secret' },
      locals,
    }, async () => new Response('ok'));

    expect(locals.auth.sessionCookie).toBe('koze-session');
  });
});
