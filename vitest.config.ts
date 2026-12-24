import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    globals: true,
    include: ['tests/**/*.test.ts'],
    testTimeout: 30_000, // ML-DSA and X-Wing in JavaScript: seconds per test on a busy machine
  },
});
