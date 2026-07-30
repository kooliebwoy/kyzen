import { afterEach, describe, expect, it, vi } from 'vitest';
import { kuratchiAuthMiddleware } from '../src/middleware.js';
import {
  defineRoles,
  getAllRoles,
  getDefaultRole,
  getPermissionsForRole,
  hasPermission,
  hasRole,
} from '../src/index.js';

function buildCtx(overrides: Partial<{
  url: string;
  method: string;
  headers: Record<string, string>;
  body: BodyInit;
  env: Record<string, any>;
}> = {}) {
  const url = overrides.url ?? 'https://app.example.com/auth/signup';
  const request = new Request(url, {
    method: overrides.method ?? 'POST',
    headers: overrides.headers,
    body: overrides.body,
  });

  return {
    request,
    env: overrides.env ?? {},
    ctx: {} as any,
    url: new URL(url),
    params: {},
    locals: {},
  };
}

describe('Better Auth-inspired guard and RBAC parity', () => {
  it('redirects unauthenticated protected routes and honors excludes', async () => {
    const middleware = kuratchiAuthMiddleware({
      guards: {
        paths: ['/account/*'],
        exclude: ['/account/public'],
        redirectTo: '/auth/signin',
      },
    });

    const protectedResponse = await middleware.request!(buildCtx({
      url: 'https://app.example.com/account/settings',
      method: 'GET',
    }), async () => new Response('ok'));
    expect(protectedResponse.status).toBe(302);
    expect(protectedResponse.headers.get('Location')).toBe('/auth/signin');

    const excludedResponse = await middleware.request!(buildCtx({
      url: 'https://app.example.com/account/public',
      method: 'GET',
    }), async () => new Response('ok'));
    expect(excludedResponse.status).toBe(200);
  });

  it('allows protected routes when a session cookie is present', async () => {
    const middleware = kuratchiAuthMiddleware({
      cookieName: 'sid',
      guards: {
        paths: ['/account/*'],
        redirectTo: '/auth/signin',
      },
    });

    const response = await middleware.request!(buildCtx({
      url: 'https://app.example.com/account/settings',
      method: 'GET',
      headers: { cookie: 'sid=opaque-session' },
    }), async () => new Response('ok'));

    expect(response.status).toBe(200);
  });

  it('evaluates roles, default role, and wildcard permissions', () => {
    const Roles = defineRoles({
      admin: ['*'],
      editor: ['posts.*', 'assets.read'],
      viewer: ['posts.read'],
    }, { defaultRole: 'viewer' });

    expect(Roles.admin).toBe('admin');
    expect(getAllRoles()).toEqual(['admin', 'editor', 'viewer']);
    expect(getDefaultRole()).toBe('viewer');
    expect(hasRole({ role: 'editor' }, 'editor')).toBe(true);
    expect(hasPermission({ role: 'admin' }, 'anything.delete')).toBe(true);
    expect(hasPermission({ role: 'editor' }, 'posts.update')).toBe(true);
    expect(hasPermission({ role: 'editor' }, 'assets.write')).toBe(false);
    expect(hasPermission({}, 'posts.read')).toBe(true);
    expect(getPermissionsForRole('editor')).toEqual(['assets.read', 'posts.read']);
  });
});

describe('Better Auth-inspired Turnstile/captcha parity', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    (globalThis as any).__koze_DEV__ = undefined;
  });

  it('rejects matched routes with missing Turnstile token', async () => {
    const middleware = kuratchiAuthMiddleware({
      turnstile: {
        skipInDev: false,
        routes: [{ path: '/auth/signup', methods: ['POST'] }],
      },
    });

    const response = await middleware.request!(buildCtx({
      env: { TURNSTILE_SECRET: 'turnstile-secret' },
    }), async () => new Response('ok'));

    expect(response.status).toBe(403);
    await expect(response.json()).resolves.toMatchObject({
      error: 'turnstile_token_missing',
    });
  });

  it('verifies header tokens with Cloudflare connecting IP only', async () => {
    const fetchMock = vi.fn(async (_url: string, init: RequestInit) => {
      const body = init.body as URLSearchParams;
      expect(body.get('secret')).toBe('turnstile-secret');
      expect(body.get('response')).toBe('token-from-header');
      expect(body.get('remoteip')).toBe('203.0.113.20');
      expect(String(body)).not.toContain('198.51.100.20');
      return Response.json({ success: true, action: 'signup' });
    });
    vi.stubGlobal('fetch', fetchMock);

    const middleware = kuratchiAuthMiddleware({
      turnstile: {
        skipInDev: false,
        routes: [{ path: '/auth/signup', methods: ['POST'], expectedAction: 'signup' }],
      },
    });

    const response = await middleware.request!(buildCtx({
      headers: {
        'cf-turnstile-token': 'token-from-header',
        'cf-connecting-ip': '203.0.113.20',
        'x-forwarded-for': '198.51.100.20',
      },
      env: { TURNSTILE_SECRET: 'turnstile-secret' },
    }), async () => new Response('ok'));

    expect(response.status).toBe(200);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('extracts JSON body tokens and rejects action mismatch', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => Response.json({
      success: true,
      action: 'login',
    })));

    const middleware = kuratchiAuthMiddleware({
      turnstile: {
        skipInDev: false,
        routes: [{ path: '/auth/signup', methods: ['POST'], expectedAction: 'signup' }],
      },
    });

    const response = await middleware.request!(buildCtx({
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ turnstileToken: 'json-token' }),
      env: { TURNSTILE_SECRET: 'turnstile-secret' },
    }), async () => new Response('ok'));

    expect(response.status).toBe(403);
    await expect(response.json()).resolves.toMatchObject({
      error: 'turnstile_action_mismatch',
    });
  });

  it('skips Turnstile in dev mode and when no secret is configured', async () => {
    const middleware = kuratchiAuthMiddleware({
      turnstile: {
        routes: [{ path: '/auth/signup', methods: ['POST'] }],
      },
    });

    (globalThis as any).__koze_DEV__ = true;
    const devResponse = await middleware.request!(buildCtx(), async () => new Response('ok'));
    expect(devResponse.status).toBe(200);

    (globalThis as any).__koze_DEV__ = undefined;
    const missingSecretResponse = await middleware.request!(buildCtx(), async () => new Response('ok'));
    expect(missingSecretResponse.status).toBe(200);
  });
});
