/**
 * Vitest config for `kyzen`.
 *
 * Auth tests are pure JS — they mock out the `__koze_context__`
 * global the framework runtime sets and assert on cookie parsing,
 * session-init shape, and pre-route check dispatch. No D1 / no
 * workerd needed.
 */

import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['test/**/*.test.ts'],
    setupFiles: ['./test/setup.ts'],
  },
});
