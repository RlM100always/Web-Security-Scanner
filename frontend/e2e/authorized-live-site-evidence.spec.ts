import { test, expect } from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const BASE_URL = (process.env.BASE_URL || 'https://sentinelscope-web-security-scanner.onrender.com').replace(/\/$/, '');
const EVIDENCE_DIR = path.resolve(process.cwd(), '../presentation-evidence');

async function writeJson(name: string, value: unknown) {
  fs.writeFileSync(path.join(EVIDENCE_DIR, name), JSON.stringify(value, null, 2));
}

async function resetAllScroll(page: any) {
  await page.evaluate(() => {
    window.scrollTo(0, 0);
    document.querySelectorAll('*').forEach((node) => {
      const element = node as HTMLElement;
      element.scrollTop = 0;
      element.scrollLeft = 0;
    });
  });
}

test('capture authorised real-site scanner evidence for the thesis presentation', async ({ browser }) => {
  test.skip(process.env.CAPTURE_AUTHORIZED_REAL_EVIDENCE !== '1', 'Runs only in the authorised real-site evidence workflow.');
  test.setTimeout(360_000);
  if (process.env.EVIDENCE_AUTHORIZATION_CONFIRMED !== 'true') throw new Error('The user must explicitly confirm ownership or written permission.');
  if (process.env.EVIDENCE_PUBLICATION_APPROVED !== 'true') throw new Error('The user must explicitly approve publishing evidence in this public repository.');
  const targetUrl = new URL(process.env.EVIDENCE_TARGET_URL || '');
  const appOrigin = new URL(BASE_URL).origin;
  if (targetUrl.protocol !== 'https:') throw new Error('Only HTTPS targets are accepted for presentation evidence.');
  if (targetUrl.origin === appOrigin) throw new Error('The scanner application itself cannot be used as the external target.');
  if (targetUrl.pathname.toLowerCase().includes('/lab-demo')) throw new Error('Built-in demo fixture paths are not accepted.');
  if (['example.com', 'example.org', 'example.net', 'localhost'].includes(targetUrl.hostname.toLowerCase())) throw new Error('Placeholder and localhost targets are not accepted.');
  if (targetUrl.username || targetUrl.password) throw new Error('Credentials must not be embedded in the target URL.');
  const targetName = process.env.EVIDENCE_TARGET_NAME || targetUrl.hostname;
  const normalizedTargetUrl = targetUrl.href;
  fs.mkdirSync(EVIDENCE_DIR, { recursive: true });

  const context = await browser.newContext({
    viewport: { width: 1920, height: 1200 },
    deviceScaleFactor: 2,
  });
  const page = await context.newPage();
  page.setDefaultTimeout(20_000);

  const runKey = [
    process.env.GITHUB_RUN_ID || Date.now().toString(),
    process.env.GITHUB_RUN_ATTEMPT || '1',
    crypto.randomUUID().slice(0, 8),
  ].join('-');
  const email = `presentation-evidence-${runKey}@example.com`;
  const password = `Evidence-${crypto.randomUUID()}-Secure9!`;
  let accountCreated = false;
  let csrf = '';
  let projectId = '';
  let targetId = '';
  let scanId = '';
  let cleanupStatus = 'not attempted';
  let evidence: Record<string, unknown> = {
    captured_at_utc: new Date().toISOString(),
    base_url: BASE_URL,
    purpose: 'Authorised, non-destructive Standard-profile assessment of the user-supplied external website. No built-in fixture is used.',
  };

  try {
    // Create a disposable workspace through the real signup screen.
    await page.goto(`${BASE_URL}/signup`, { waitUntil: 'domcontentloaded' });
    await page.getByLabel('Full name').fill('Presentation Evidence Runner');
    await page.getByLabel('Workspace name').fill(`Presentation Evidence ${runKey.slice(0, 12)}`);
    await page.getByLabel('Email address').fill(email);
    await page.getByLabel('Password', { exact: true }).fill(password);
    await page.getByLabel('Confirm password').fill(password);

    const signupResponse = page.waitForResponse((response) =>
      response.url().includes('/api/v1/auth/signup') && response.request().method() === 'POST'
    );
    await page.getByRole('button', { name: 'Create secure workspace' }).click();
    const signup = await signupResponse;
    expect(signup.status(), 'Workspace signup should succeed on the live app').toBe(201);
    accountCreated = true;
    await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible();

    const meResponse = await page.request.get(`${BASE_URL}/api/v1/auth/me`);
    expect(meResponse.ok(), 'Authenticated session should be available to the browser').toBeTruthy();
    const me = await meResponse.json();
    csrf = me.csrf_token;
    expect(csrf).toBeTruthy();

    // Verify the disposable account when the deployment exposes its development verification link.
    const verificationRequest = await page.request.post(`${BASE_URL}/api/v1/auth/email-verification/request`, {
      headers: { 'X-CSRF-Token': csrf },
      data: {},
    });
    if (verificationRequest.ok()) {
      const verification = await verificationRequest.json();
      const link = verification.development_verification_link;
      if (link) {
        const token = new URL(link).searchParams.get('token');
        if (token) {
          const confirmed = await page.request.post(`${BASE_URL}/api/v1/auth/email-verification/confirm`, {
            data: { token },
          });
          expect(confirmed.ok(), 'Disposable test account email verification should succeed').toBeTruthy();
        }
      }
    }

    const refreshedMeResponse = await page.request.get(`${BASE_URL}/api/v1/auth/me`);
    expect(refreshedMeResponse.ok()).toBeTruthy();
    const refreshedMe = await refreshedMeResponse.json();
    csrf = refreshedMe.csrf_token || csrf;
    const headers = { 'X-CSRF-Token': csrf };

    // Create a disposable workspace and a user-authorised external target.
    const projectResponse = await page.request.post(`${BASE_URL}/api/v1/projects`, {
      headers,
      data: {
        name: `Authorised Site Evidence ${runKey.slice(0, 8)}`,
        description: 'Disposable workspace for a user-authorised external website assessment. No built-in fixture is used.',
        tags: ['thesis-evidence', 'authorised-real-site'],
      },
    });
    expect(projectResponse.status(), 'Project creation should succeed').toBe(201);
    const project = await projectResponse.json();
    projectId = project.id;

    const targetResponse = await page.request.post(`${BASE_URL}/api/v1/targets`, {
      headers,
      data: {
        project_id: projectId,
        name: targetName,
        url: normalizedTargetUrl,
        authorized: true,
        criticality: 'medium',
        environment: process.env.EVIDENCE_TARGET_ENVIRONMENT || 'production',
        tags: ['thesis-evidence', 'authorised-real-site'],
        notes: 'The user explicitly confirmed ownership or written permission in the workflow run. The assessment is limited to the Standard profile and bounded, non-destructive HTTP/TLS checks.',
      },
    });
    expect(targetResponse.status(), 'Authorised external target creation should succeed').toBe(201);
    const target = await targetResponse.json();
    targetId = target.id;
    expect(Boolean(target.authorized)).toBeTruthy();
    expect(new URL(target.url).origin).toBe(targetUrl.origin);

    // Run a bounded Standard assessment. This profile does not use the Lab-only input probes.
    const scanResponse = await page.request.post(`${BASE_URL}/api/v1/scans`, {
      headers,
      data: {
        target_id: targetId,
        profile: 'standard',
        policy: {
          max_pages: 10,
          max_depth: 2,
          request_delay_ms: 500,
          include_paths: [],
          exclude_paths: [],
          disabled_checks: [],
        },
      },
    });
    expect(scanResponse.status(), 'The app should accept the bounded Standard assessment').toBe(202);
    const queuedScan = await scanResponse.json();
    scanId = queuedScan.id;
    expect(scanId).toBeTruthy();

    let completedScan: any = null;
    for (let attempt = 0; attempt < 100; attempt += 1) {
      const listResponse = await page.request.get(`${BASE_URL}/api/v1/scans`);
      expect(listResponse.ok()).toBeTruthy();
      const scans = await listResponse.json();
      completedScan = scans.find((item: any) => item.id === scanId) || null;
      if (completedScan?.status === 'COMPLETED') break;
      if (completedScan?.status === 'FAILED') {
        throw new Error(`Live scan failed: ${completedScan.error || completedScan.stage || 'unknown error'}`);
      }
      await page.waitForTimeout(2_000);
    }
    expect(completedScan?.status, 'The Render worker should complete the scan within 200 seconds').toBe('COMPLETED');

    const detailResponse = await page.request.get(`${BASE_URL}/api/v1/scans/${scanId}`);
    expect(detailResponse.ok()).toBeTruthy();
    const detail = await detailResponse.json();
    expect(Array.isArray(detail.findings)).toBeTruthy();
    expect(Array.isArray(detail.assets)).toBeTruthy();
    expect(String(detail.profile).toLowerCase(), 'The real-site evidence run must use the Standard profile').toBe('standard');
    expect(new URL(detail.target_url).origin, 'The completed scan must match the authorised external target').toBe(targetUrl.origin);
    expect(detail.assets.length, 'The crawler should persist discovered assets from the authorised target').toBeGreaterThan(0);

    const issueResponse = await page.request.get(`${BASE_URL}/api/v1/portfolio/issues`);
    expect(issueResponse.ok()).toBeTruthy();
    const issueData = await issueResponse.json();

    const assetResponse = await page.request.get(`${BASE_URL}/api/v1/assets`);
    expect(assetResponse.ok()).toBeTruthy();
    const assetData = await assetResponse.json();

    // Generate a real PDF export; the API records its size and SHA-256 provenance.
    const pdfResponse = await page.request.get(`${BASE_URL}/api/v1/scans/${scanId}/report.pdf`);
    expect(pdfResponse.ok(), 'PDF report export should succeed').toBeTruthy();
    const pdfBytes = await pdfResponse.body();
    fs.writeFileSync(path.join(EVIDENCE_DIR, 'live-scan-report.pdf'), pdfBytes);
    const reportSha256 = pdfResponse.headers()['x-sentinelscope-sha256'] || '';
    expect(reportSha256, 'PDF export should expose a SHA-256 evidence digest').toMatch(/^[a-f0-9]{64}$/i);

    const jsonReportResponse = await page.request.get(`${BASE_URL}/api/v1/scans/${scanId}/report.json`);
    expect(jsonReportResponse.ok(), 'JSON report export should succeed').toBeTruthy();
    const jsonReport = await jsonReportResponse.json();
    writeJson('live-scan-report.json', jsonReport);

    // Refresh the workspace after the API-created scan so portfolio views load its persisted records.
    await page.reload({ waitUntil: 'domcontentloaded' });
    await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible();

    evidence = {
      ...evidence,
      project_id: projectId,
      target_id: targetId,
      target_url: target.url,
      target_name: target.name,
      target_authorized: Boolean(target.authorized),
      target_verified: Boolean(target.verified),
      authorization_confirmed_by_user: true,
      public_evidence_publication_approved: true,
      target_environment: target.environment,
      scan_policy: { max_pages: 10, max_depth: 2, request_delay_ms: 500 },
      scan_id: scanId,
      scan_status: detail.status,
      scan_profile: detail.profile,
      scan_profile_name: detail.scan_profile_name || null,
      pages_scanned: detail.pages_scanned,
      duration_ms: detail.duration_ms,
      score: detail.score,
      assets_found_in_scan: detail.assets.length,
      findings_in_scan: detail.findings.length,
      persistent_issue_count: issueData.items?.length ?? 0,
      workspace_asset_count: assetData.items?.length ?? 0,
      pdf_export_status: pdfResponse.status(),
      pdf_export_bytes: pdfBytes.length,
      pdf_sha256: reportSha256,
    };
    writeJson('live-ui-evidence.json', evidence);

    // Capture only the real external-target assessment. Screenshots use device-scale pixels (DPR 2).
    const screenshotFiles: string[] = [];
    const capture = async (name: string) => {
      await resetAllScroll(page);
      await page.waitForTimeout(450);
      await page.screenshot({ path: path.join(EVIDENCE_DIR, name), scale: 'device', animations: 'disabled' });
      screenshotFiles.push(name);
    };

    await page.goto(`${BASE_URL}/#/scans`, { waitUntil: 'domcontentloaded' });
    await expect(page.getByRole('heading', { name: 'Scans', exact: true })).toBeVisible();
    const scanRow = page.locator('.scanOpsTable .tableRow').filter({ hasText: scanId.slice(0, 12) });
    await scanRow.waitFor({ state: 'visible', timeout: 30_000 });
    const scanTableDisplay = await page.locator('.scanOpsTable .tableHeader').evaluate((el) => getComputedStyle(el).display);
    expect(scanTableDisplay, 'The Scans table must use its readable grid layout').toBe('grid');
    await capture('01-live-scan-summary.png');

    await scanRow.getByRole('button', { name: 'Open' }).click();
    await page.locator('.scanTop').waitFor({ state: 'visible', timeout: 40_000 });
    await expect(page.locator('.scanTop h2')).toContainText(targetUrl.hostname);
    await expect(page.locator('.scanTop')).toContainText('STANDARD');
    await capture('02-live-scan-detail.png');

    const firstFinding = page.locator('.findings details').first();
    if (await firstFinding.count()) {
      await firstFinding.locator('summary').click();
      await capture('03-live-finding-evidence.png');
    }

    await page.goto(`${BASE_URL}/#/issues`, { waitUntil: 'domcontentloaded' });
    const issueHeading = page.getByRole('heading', { name: 'Security issues', exact: true });
    await expect(issueHeading).toBeVisible();
    const issueRows = page.locator('.issueTable .tableRow');
    if (await issueRows.count()) await issueRows.first().waitFor({ state: 'visible', timeout: 30_000 });
    await capture('04-live-issue-inbox.png');

    await page.goto(`${BASE_URL}/#/assets`, { waitUntil: 'domcontentloaded' });
    const assetHeading = page.getByRole('heading', { name: 'Asset inventory', exact: true });
    await expect(assetHeading).toBeVisible();
    await page.locator('.assetTable .tableRow').first().waitFor({ state: 'visible', timeout: 30_000 });
    await capture('05-live-asset-inventory.png');

    await page.goto(`${BASE_URL}/#/exposure`, { waitUntil: 'domcontentloaded' });
    await expect(page.getByRole('heading', { name: 'Exposure map', exact: true })).toBeVisible();
    const exposureRows = page.locator('.exposureRow');
    if (await exposureRows.count()) {
      const exposureDisplay = await exposureRows.first().evaluate((el) => getComputedStyle(el).display);
      expect(exposureDisplay, 'Exposure relationships must use a readable grid layout').toBe('grid');
    }
    await capture('06-live-exposure-map.png');

    await page.goto(`${BASE_URL}/#/reports`, { waitUntil: 'domcontentloaded' });
    await expect(page.getByRole('heading', { name: 'Report center', exact: true })).toBeVisible();
    await page.locator('.reportCard').first().waitFor({ state: 'visible', timeout: 30_000 });
    await page.locator('.exportLedgerRow').first().waitFor({ state: 'visible', timeout: 30_000 });
    await capture('07-live-report-centre.png');

    evidence = {
      ...evidence,
      screenshot_files: screenshotFiles,
      screenshot_viewport_css_px: { width: 1920, height: 1200 },
      screenshot_device_scale_factor: 2,
      screenshot_pixel_dimensions: { width: 3840, height: 2400 },
    };
    writeJson('live-ui-evidence.json', evidence);
  } finally {
    if (accountCreated && csrf) {
      try {
        const deleted = await page.request.delete(`${BASE_URL}/api/v1/auth/account`, {
          headers: { 'X-CSRF-Token': csrf },
          data: { password },
        });
        cleanupStatus = `HTTP ${deleted.status()}`;
      } catch (error) {
        cleanupStatus = `cleanup request failed: ${String(error)}`;
      }
    }
    evidence = { ...evidence, disposable_account_cleanup: cleanupStatus };
    writeJson('live-ui-evidence.json', evidence);
    await context.close();
  }
});
