import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: './e2e',
  testMatch: 'authorized-live-site-evidence.spec.ts',
  timeout: 360_000,
  expect: { timeout: 30_000 },
  fullyParallel: false,
  workers: 1,
  reporter: 'line',
  use: {
    baseURL: process.env.BASE_URL || 'https://sentinelscope-web-security-scanner.onrender.com',
    viewport: { width: 1920, height: 1200 },
    deviceScaleFactor: 2,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  projects: [{ name: 'chromium-authorized-real-site', use: { browserName: 'chromium' } }],
});
