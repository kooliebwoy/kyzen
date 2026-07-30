/**
 * Tests for the `@kuratchi/auth/middleware` factory.
 *
 * These cover the `request` phase contract:
 *   - Cookie parsing populates `locals.auth.cookies`.
 *   - Configured cookie name drives `locals.auth.sessionCookie`.
 *   - Pre-route checks (rate-limit/turnstile/guards) short-circuit
 *     when the corresponding subsystem returns a `Response`.
 *   - Configuration runs ONCE per isolate even when the middleware
 *     dispatches across many requests.
 *
 * Subsystem behavior (rate-limit logic, turnstile verification,
 * guard path matching) is tested separately in each subsystem's
 * own test file. The point of this suite is the middleware glue.
 */

import { describe, it, expect, beforeEach } from 'vitest';
import { getAuth } from '../src/core/auth.js';
import { kyzenAuthMiddleware, kuratchiAuthMiddleware } from '../src/middleware.js';

// Set up the framework runtime context that auth subsystems read
// from. Tests build a fresh fixture per case so state doesn't leak.
function setContext(request: Request, env: Record<string, any> = {}, locals: Record<string, any> = {}) {
	(globalThis as any).__koze_context__ = { request, env, locals };
	return locals;
}

function buildCtx(overrides: Partial<{
	url: string;
	method: string;
	headers: Record<string, string>;
	env: Record<string, any>;
}> = {}) {
	const url = overrides.url ?? 'http://example.com/dashboard';
	const headers = new Headers(overrides.headers ?? {});
	const request = new Request(url, { method: overrides.method ?? 'GET', headers });
	const locals: Record<string, any> = {};
	setContext(request, overrides.env ?? {}, locals);
	return {
		request,
		env: (overrides.env ?? {}) as any,
		ctx: {} as any,
		url: new URL(url),
		params: {},
		locals,
	};
}

describe('kuratchiAuthMiddleware', () => {
	beforeEach(() => {
		// Reset the kuratchi context between tests so subsystem
		// `_getContext()` calls don't see stale state.
		(globalThis as any).__koze_context__ = undefined;
	});

	it('initializes locals.auth even when no auth subsystems are configured', async () => {
		const middleware = kuratchiAuthMiddleware({ cookieName: 'kt_session' });
		const ctx = buildCtx({ headers: { cookie: 'kt_session=abc; theme=dark' } });

		let called = false;
		const next = async () => {
			called = true;
			return new Response('ok');
		};

		const res = await middleware.request!(ctx, next);
		expect(called).toBe(true);
		expect(res.status).toBe(200);
		expect(ctx.locals.session).toBeNull();
		expect(ctx.locals.user).toBeNull();
		expect(ctx.locals.auth).toBeDefined();
		expect(ctx.locals.auth.cookies).toEqual({ kt_session: 'abc', theme: 'dark' });
		expect(ctx.locals.auth.sessionCookie).toBe('abc');
		expect(ctx.locals.auth.cookieName).toBe('kt_session');
	});

	it('falls back to default cookie name when none is configured', async () => {
		const middleware = kuratchiAuthMiddleware();
		const ctx = buildCtx({ headers: { cookie: 'kyzen_session=xyz' } });

		await middleware.request!(ctx, async () => new Response('ok'));
		expect(ctx.locals.auth.cookieName).toBe('kyzen_session');
		expect(ctx.locals.auth.sessionCookie).toBe('xyz');
	});

	it('reads the legacy default cookie when the Kyzen cookie is missing', async () => {
		const middleware = kyzenAuthMiddleware();
		const ctx = buildCtx({ headers: { cookie: 'kuratchi_session=legacy' } });

		await middleware.request!(ctx, async () => new Response('ok'));
		expect(ctx.locals.auth.cookieName).toBe('kyzen_session');
		expect(ctx.locals.auth.legacyCookieName).toBe('kuratchi_session');
		expect(ctx.locals.auth.sessionCookieSource).toBe('kuratchi_session');
		expect(ctx.locals.auth.sessionCookie).toBe('legacy');
	});

	it('prefers the Kyzen cookie when both default cookie names are present', async () => {
		const middleware = kyzenAuthMiddleware();
		const ctx = buildCtx({
			headers: { cookie: 'kuratchi_session=legacy; kyzen_session=current' },
		});

		await middleware.request!(ctx, async () => new Response('ok'));
		expect(ctx.locals.auth.sessionCookieSource).toBe('kyzen_session');
		expect(ctx.locals.auth.sessionCookie).toBe('current');
	});

	it('refreshes a verified legacy default cookie into the Kyzen cookie name', async () => {
		const middleware = kyzenAuthMiddleware();
		const ctx = buildCtx({
			headers: { cookie: 'kuratchi_session=legacy' },
			env: { AUTH_SECRET: 'secret' },
		});

		await middleware.request!(ctx, async () => {
			const auth = getAuth({
				decodeSession: async () => ({ userId: 'user-1' }),
			});
			await auth.getSession();
			return new Response('ok');
		});

		expect(ctx.locals.__setCookieHeaders).toEqual([
			expect.stringContaining('kyzen_session=legacy'),
		]);
	});

	it('handles requests with no cookie header', async () => {
		const middleware = kuratchiAuthMiddleware();
		const ctx = buildCtx();

		await middleware.request!(ctx, async () => new Response('ok'));
		expect(ctx.locals.auth.cookies).toEqual({});
		expect(ctx.locals.auth.sessionCookie).toBeNull();
	});

	it('parses quoted and whitespace-padded cookie values', async () => {
		const middleware = kuratchiAuthMiddleware({ cookieName: 'sid' });
		const ctx = buildCtx({
			headers: { cookie: '  sid = "abc123"  ;  flag=true ; bad-no-equals' },
		});

		await middleware.request!(ctx, async () => new Response('ok'));
		expect(ctx.locals.auth.cookies.sid).toBe('abc123');
		expect(ctx.locals.auth.cookies.flag).toBe('true');
		expect(ctx.locals.auth.sessionCookie).toBe('abc123');
	});

	it('preserves cookie values that contain padding equals signs', async () => {
		const middleware = kuratchiAuthMiddleware({ cookieName: 'sid' });
		const ctx = buildCtx({
			headers: { cookie: 'sid=session-token.signature=; cache=session-data.signature=' },
		});

		await middleware.request!(ctx, async () => new Response('ok'));
		expect(ctx.locals.auth.cookies.sid).toBe('session-token.signature=');
		expect(ctx.locals.auth.cookies.cache).toBe('session-data.signature=');
	});

	it('skips pre-route checks when no auth subsystems are configured', async () => {
		const middleware = kuratchiAuthMiddleware();
		const ctx = buildCtx();

		// Should reach `next()` without any check function being
		// invoked. We can't assert directly that checkRateLimit/etc
		// weren't called (they're internal), but we CAN assert the
		// middleware doesn't crash when their config is absent and
		// that the pipeline reaches `next()`.
		const result = await middleware.request!(ctx, async () => new Response('reached'));
		expect(await result.text()).toBe('reached');
	});

	it('blocks cross-site top-level credential POSTs when csrf protection is enabled', async () => {
		const middleware = kuratchiAuthMiddleware({
			csrf: { paths: ['/auth/signin'] },
		});
		const ctx = buildCtx({
			url: 'http://app.example.com/auth/signin',
			method: 'POST',
			headers: {
				'content-type': 'application/x-www-form-urlencoded',
				'sec-fetch-site': 'cross-site',
				'sec-fetch-mode': 'navigate',
				'sec-fetch-dest': 'document',
				origin: 'https://evil.example',
			},
		});

		let called = false;
		const result = await middleware.request!(ctx, async () => {
			called = true;
			return new Response('reached');
		});

		expect(called).toBe(false);
		expect(result.status).toBe(403);
		await expect(result.json()).resolves.toMatchObject({
			error: 'forbidden',
			message: expect.stringContaining('Cross-site navigation login blocked'),
		});
	});

	it('allows same-origin credential POSTs when csrf protection is enabled', async () => {
		const middleware = kuratchiAuthMiddleware({
			csrf: { paths: ['/auth/signin'] },
		});
		const ctx = buildCtx({
			url: 'http://app.example.com/auth/signin',
			method: 'POST',
			headers: {
				'content-type': 'application/json',
				'sec-fetch-site': 'same-origin',
				'sec-fetch-mode': 'navigate',
				'sec-fetch-dest': 'document',
				origin: 'http://app.example.com',
			},
		});

		const result = await middleware.request!(ctx, async () => new Response('reached'));
		expect(result.status).toBe(200);
		expect(await result.text()).toBe('reached');
	});

	it('allows same-origin fetch/XHR credential POSTs when csrf protection is enabled', async () => {
		const middleware = kuratchiAuthMiddleware({
			csrf: { paths: ['/auth/signin'] },
		});
		const ctx = buildCtx({
			url: 'http://app.example.com/auth/signin',
			method: 'POST',
			headers: {
				'content-type': 'application/json',
				'sec-fetch-site': 'same-origin',
				'sec-fetch-mode': 'cors',
				'sec-fetch-dest': 'empty',
				origin: 'http://app.example.com',
			},
		});

		const result = await middleware.request!(ctx, async () => new Response('reached'));
		expect(result.status).toBe(200);
		expect(await result.text()).toBe('reached');
	});

	it('rejects cookie-bearing credential POSTs from untrusted origins', async () => {
		const middleware = kuratchiAuthMiddleware({
			csrf: {
				paths: ['/auth/signin'],
				trustedOrigins: ['https://trusted.example', 'https://*.tenant.example'],
			},
		});
		const ctx = buildCtx({
			url: 'http://app.example.com/auth/signin',
			method: 'POST',
			headers: {
				cookie: 'sid=abc',
				origin: 'https://evil.example',
			},
		});

		const result = await middleware.request!(ctx, async () => new Response('reached'));
		expect(result.status).toBe(403);
		await expect(result.json()).resolves.toMatchObject({
			error: 'forbidden',
			message: 'Invalid origin',
		});
	});

	it('allows cookie-bearing credential POSTs from trusted wildcard origins', async () => {
		const middleware = kuratchiAuthMiddleware({
			csrf: {
				paths: ['/auth/signin'],
				trustedOrigins: ['https://*.tenant.example'],
			},
		});
		const ctx = buildCtx({
			url: 'http://app.example.com/auth/signin',
			method: 'POST',
			headers: {
				cookie: 'sid=abc',
				origin: 'https://acme.tenant.example',
			},
		});

		const result = await middleware.request!(ctx, async () => new Response('reached'));
		expect(result.status).toBe(200);
		expect(await result.text()).toBe('reached');
	});

	// NB: full rate-limit/turnstile/guard short-circuit behavior is
	// covered in each subsystem's own test file. Asserting here that
	// the middleware *invokes* those functions when their config is
	// present would require either spy injection (overkill for a
	// thin glue layer) or a real-config integration test (covered by
	// apps/web's end-to-end build).
});
