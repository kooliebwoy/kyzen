/**
 * Vitest setup — provides a fake `cloudflare:workers` module so the
 * auth subsystems (which import `env` from there) can be loaded in
 * the Node pool. Each test bootstraps `__koze_context__` with the
 * actual env it wants to assert against; the fake module just gives
 * the bare resolution target so `import { env } from 'cloudflare:workers'`
 * doesn't blow up at module evaluation time.
 */

import { vi } from 'vitest';

vi.mock('cloudflare:workers', () => ({
	env: new Proxy(
		{},
		{
			get(_target, prop) {
				const ctx = (globalThis as any).__koze_context__;
				return ctx?.env?.[prop as string];
			},
			has(_target, prop) {
				const ctx = (globalThis as any).__koze_context__;
				return ctx?.env != null && (prop as string) in ctx.env;
			},
		},
	),
}));
