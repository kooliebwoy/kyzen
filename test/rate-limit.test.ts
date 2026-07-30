import { describe, expect, it } from 'vitest';
import { getRateLimitInfo } from '../src/core/rate-limit.js';
import { kuratchiAuthMiddleware } from '../src/middleware.js';

function buildCtx(overrides: Partial<{
  url: string;
  method: string;
  headers: Record<string, string>;
  env: Record<string, any>;
}> = {}) {
  const url = overrides.url ?? 'https://app.example.com/auth/signin';
  const request = new Request(url, {
    method: overrides.method ?? 'POST',
    headers: overrides.headers,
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

describe('Better Auth-inspired rate-limit parity', () => {
  it('limits matching route and method with retry headers', async () => {
    const middleware = kuratchiAuthMiddleware({
      rateLimit: {
        routes: [{
          id: 'signin-limit-basic',
          path: '/auth/signin',
          methods: ['POST'],
          maxRequests: 1,
          windowMs: 60_000,
        }],
      },
    });

    const headers = { 'cf-connecting-ip': '203.0.113.10' };
    await middleware.request!(buildCtx({ headers }), async () => new Response('ok'));
    const limited = await middleware.request!(buildCtx({ headers }), async () => new Response('ok'));

    expect(limited.status).toBe(429);
    expect(limited.headers.get('Retry-After')).toBe('60');
    expect(limited.headers.get('X-RateLimit-Limit')).toBe('1');
    expect(limited.headers.get('X-RateLimit-Remaining')).toBe('0');
    await expect(limited.json()).resolves.toMatchObject({
      error: 'too_many_requests',
    });
  });

  it('does not limit non-matching methods', async () => {
    const middleware = kuratchiAuthMiddleware({
      rateLimit: {
        routes: [{
          id: 'signin-limit-method',
          path: '/auth/signin',
          methods: ['POST'],
          maxRequests: 1,
          windowMs: 60_000,
        }],
      },
    });

    const first = await middleware.request!(buildCtx({
      method: 'GET',
      headers: { 'cf-connecting-ip': '203.0.113.11' },
    }), async () => new Response('ok'));
    const second = await middleware.request!(buildCtx({
      method: 'GET',
      headers: { 'cf-connecting-ip': '203.0.113.11' },
    }), async () => new Response('ok'));

    expect(first.status).toBe(200);
    expect(second.status).toBe(200);
  });

  it('uses Cloudflare connecting IP instead of spoofable forwarded-for', async () => {
    const middleware = kuratchiAuthMiddleware({
      rateLimit: {
        routes: [{
          id: 'signin-limit-cf-ip',
          path: '/auth/signin',
          methods: ['POST'],
          maxRequests: 1,
          windowMs: 60_000,
        }],
      },
    });

    await middleware.request!(buildCtx({
      headers: {
        'cf-connecting-ip': '203.0.113.12',
        'x-forwarded-for': '198.51.100.1',
      },
    }), async () => new Response('ok'));

    const limited = await middleware.request!(buildCtx({
      headers: {
        'cf-connecting-ip': '203.0.113.12',
        'x-forwarded-for': '198.51.100.2',
      },
    }), async () => new Response('ok'));

    expect(limited.status).toBe(429);
  });

  it('reports in-memory rate-limit info for the current Cloudflare IP', async () => {
    const middleware = kuratchiAuthMiddleware({
      rateLimit: {
        routes: [{
          id: 'signin-limit-info',
          path: '/auth/signin',
          methods: ['POST'],
          maxRequests: 2,
          windowMs: 60_000,
        }],
      },
    });

    await middleware.request!(buildCtx({
      headers: { 'cf-connecting-ip': '203.0.113.15' },
    }), async () => new Response('ok'));

    expect(getRateLimitInfo('signin-limit-info')).toMatchObject({
      limit: 2,
      remaining: 1,
      reset: expect.any(Number),
    });
  });

  it('stores counters in KV when configured', async () => {
    const writes: Array<{ key: string; value: string; options: any }> = [];
    const store = new Map<string, string>();
    const kv = {
      async get(key: string) {
        const value = store.get(key);
        return value ? JSON.parse(value) : null;
      },
      async put(key: string, value: string, options: any) {
        writes.push({ key, value, options });
        store.set(key, value);
      },
    };

    const middleware = kuratchiAuthMiddleware({
      rateLimit: {
        kvBinding: 'AUTH_KV',
        keyPrefix: 'auth-test',
        routes: [{
          id: 'signin-limit-kv',
          path: '/auth/signin',
          methods: ['POST'],
          maxRequests: 1,
          windowMs: 60_000,
        }],
      },
    });

    const env = { AUTH_KV: kv };
    const headers = { 'cf-connecting-ip': '203.0.113.13' };
    await middleware.request!(buildCtx({ env, headers }), async () => new Response('ok'));
    const limited = await middleware.request!(buildCtx({ env, headers }), async () => new Response('ok'));

    expect(limited.status).toBe(429);
    expect(writes[0]).toMatchObject({
      key: 'auth-test:signin-limit-kv:203.0.113.13',
      options: { expirationTtl: 60 },
    });
    expect(JSON.parse(writes.at(-1)!.value)).toMatchObject({ count: 2 });
  });

  it('falls back to in-memory counters when KV fails', async () => {
    const middleware = kuratchiAuthMiddleware({
      rateLimit: {
        kvBinding: 'BROKEN_KV',
        routes: [{
          id: 'signin-limit-kv-fallback',
          path: '/auth/signin',
          methods: ['POST'],
          maxRequests: 1,
          windowMs: 60_000,
        }],
      },
    });

    const env = {
      BROKEN_KV: {
        async get() {
          throw new Error('kv unavailable');
        },
        async put() {
          throw new Error('kv unavailable');
        },
      },
    };
    const headers = { 'cf-connecting-ip': '203.0.113.14' };

    await middleware.request!(buildCtx({ env, headers }), async () => new Response('ok'));
    const limited = await middleware.request!(buildCtx({ env, headers }), async () => new Response('ok'));

    expect(limited.status).toBe(429);
  });
});
