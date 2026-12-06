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

test('capture verified live Render scanner evidence for the thesis presentation', async ({ browser }) => {
  test.skip(process.env.CAPTURE_LIVE_EVIDENCE !== '1', 'Runs only in the dedicated live-evidence workflow.');
  test.setTimeout(240_000);
  fs.mkdirSync(EVIDENCE_DIR, { recursive: true });

  const context = await browser.newContext({
    viewport: { width: 1600, height: 1050 },
    deviceScaleFactor: 1,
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
    purpose: 'Live Render application feature evidence using the built-in isolated demo target',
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

    // Create a real project and an explicitly authorised built-in lab target.
    const projectResponse = await page.request.post(`${BASE_URL}/api/v1/projects`, {
      headers,
      data: {
        name: `Live Evidence Project ${runKey.slice(0, 8)}`,
        description: 'Disposable test project for live presentation evidence. Uses only the built-in isolated demo fixture.',
        tags: ['thesis-evidence', 'test-only'],
      },
    });
    expect(projectResponse.status(), 'Project creation should succeed').toBe(201);
    const project = await projectResponse.json();
    projectId = project.id;

    const targetResponse = await page.request.post(`${BASE_URL}/api/v1/targets`, {
      headers,
      data: {
        project_id: projectId,
        name: 'Built-in Intentionally Insecure Demo',
        url: `${BASE_URL}/lab-demo/insecure`,
        authorized: true,
        criticality: 'high',
        environment: 'test',
        tags: ['built-in-demo', 'isolated-fixture'],
        notes: 'Disposable evidence run. This is the application’s own intentionally insecure educational fixture; no third-party site is scanned.',
      },
    });
    expect(targetResponse.status(), 'Authorised built-in target creation should succeed').toBe(201);
    const target = await targetResponse.json();
    targetId = target.id;
    expect(Boolean(target.authorized)).toBeTruthy();
    expect(Boolean(target.verified), 'The exact built-in lab fixture should be ownership-verified').toBeTruthy();

    // Queue a bounded Lab scan of the built-in fixture and wait for the real worker.
    const scanResponse = await page.request.post(`${BASE_URL}/api/v1/scans`, {
      headers,
      data: {
        target_id: targetId,
        profile: 'lab',
        policy: {
          max_pages: 20,
          max_depth: 2,
          request_delay_ms: 100,
          include_paths: [],
          exclude_paths: [],
          disabled_checks: [],
        },
      },
    });
    expect(scanResponse.status(), 'The live app should accept the bounded Lab assessment').toBe(202);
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
    expect(detail.findings.length, 'The intentionally insecure fixture should produce stored findings').toBeGreaterThan(0);
    expect(detail.assets.length, 'The crawler should persist discovered assets').toBeGreaterThan(0);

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
      target_authorized: Boolean(target.authorized),
      target_verified: Boolean(target.verified),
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

    // Capture scan history first: this is the live proof that the queued scan completed.
    await page.goto(`${BASE_URL}/#/scans`, { waitUntil: 'domcontentloaded' });
    await expect(page.getByRole('heading', { name: 'Scans', exact: true })).toBeVisible();
    const scanRow = page.locator('.scanOpsTable .tableRow').filter({ hasText: scanId.slice(0, 12) });
    await scanRow.waitFor({ state: 'visible', timeout: 30_000 });
    await page.getByRole('heading', { name: 'Scans', exact: true }).scrollIntoViewIfNeeded();
    await page.screenshot({ path: path.join(EVIDENCE_DIR, '01-live-scan-summary.png') });

    // Open the exact scan from history, then expand a real finding with its evidence and fix.
    await scanRow.getByRole('button', { name: 'Open' }).click();
    await page.locator('.scanTop').waitFor({ state: 'visible', timeout: 40_000 });
    await expect(page.locator('.scanTop h2')).toContainText('/lab-demo/insecure');
    await expect(page.locator('.scanTop')).toContainText('LAB');
    await page.locator('.scanTop').scrollIntoViewIfNeeded();
    const firstFinding = page.locator('.findings details').first();
    await firstFinding.waitFor({ state: 'visible', timeout: 30_000 });
    await firstFinding.locator('summary').click();
    await firstFinding.scrollIntoViewIfNeeded();
    await page.screenshot({ path: path.join(EVIDENCE_DIR, '02-live-finding-evidence.png') });

    // Issue triage, assets, exposure and exports are loaded from this same completed scan.
    await page.goto(`${BASE_URL}/#/issues`, { waitUntil: 'domcontentloaded' });
    await expect(page.getByRole('heading', { name: 'Security issues', exact: true })).toBeVisible();
    const firstIssue = page.locator('.issueTable .tableRow').first();
    await firstIssue.waitFor({ state: 'visible', timeout: 30_000 });
    await firstIssue.scrollIntoViewIfNeeded();
    await page.waitForTimeout(400);
    await page.screenshot({ path: path.join(EVIDENCE_DIR, '03-live-issue-inbox.png') });

    await page.goto(`${BASE_URL}/#/assets`, { waitUntil: 'domcontentloaded' });
    const assetHeading = page.getByRole('heading', { name: 'Asset inventory', exact: true });
    await expect(assetHeading).toBeVisible();
    await page.locator('.assetTable .tableRow').first().waitFor({ state: 'visible', timeout: 30_000 });
    await assetHeading.scrollIntoViewIfNeeded();
    await page.screenshot({ path: path.join(EVIDENCE_DIR, '04-live-asset-inventory.png') });

    await page.goto(`${BASE_URL}/#/exposure`, { waitUntil: 'domcontentloaded' });
    const exposureHeading = page.getByRole('heading', { name: 'Exposure map', exact: true });
    await expect(exposureHeading).toBeVisible();
    await page.locator('.exposureRow').first().waitFor({ state: 'visible', timeout: 30_000 });
    await exposureHeading.scrollIntoViewIfNeeded();
    await page.screenshot({ path: path.join(EVIDENCE_DIR, '05-live-exposure-map.png') });

    await page.goto(`${BASE_URL}/#/reports`, { waitUntil: 'domcontentloaded' });
    const reportsHeading = page.getByRole('heading', { name: 'Report center', exact: true });
    await expect(reportsHeading).toBeVisible();
    await page.locator('.reportCard').first().waitFor({ state: 'visible', timeout: 30_000 });
    await page.locator('.exportLedgerRow').first().waitFor({ state: 'visible', timeout: 30_000 });
    await reportsHeading.scrollIntoViewIfNeeded();
    await page.screenshot({ path: path.join(EVIDENCE_DIR, '06-live-report-centre.png') });

    // Capture the two isolated demo fixtures as context for the evaluation slides.
    await page.goto(`${BASE_URL}/lab-demo/secure`, { waitUntil: 'domcontentloaded' });
    await expect(page.getByRole('heading', { name: 'Secure demonstration site' })).toBeVisible();
    await page.screenshot({ path: path.join(EVIDENCE_DIR, '07-secure-demo-fixture.png') });

    await page.goto(`${BASE_URL}/lab-demo/insecure`, { waitUntil: 'domcontentloaded' });
    await expect(page.getByRole('heading', { name: 'Intentionally Insecure demonstration site' })).toBeVisible();
    await page.screenshot({ path: path.join(EVIDENCE_DIR, '08-insecure-demo-fixture.png') });

    evidence = {
      ...evidence,
      screenshot_files: [
        '01-live-scan-summary.png',
        '02-live-finding-evidence.png',
        '03-live-issue-inbox.png',
        '04-live-asset-inventory.png',
        '05-live-exposure-map.png',
        '06-live-report-centre.png',
        '07-secure-demo-fixture.png',
        '08-insecure-demo-fixture.png',
      ],
    };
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
