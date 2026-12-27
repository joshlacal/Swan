import { expect, test, type Page } from '@playwright/test';

const codes = Array.from({ length: 10 }, (_, index) => `SAMPLE-TEST-${index + 1}`);

async function openCodes(page: Page) {
  await page.route('**/account/api/factors/recovery-codes/rotate', route =>
    route.fulfill({ json: { recoveryCodes: codes } }));
  const opener = page.getByRole('button', { name: 'Generate recovery codes' });
  await opener.press('Enter');
  const dialog = page.getByRole('dialog');
  await expect(dialog.getByRole('button', { name: 'Cancel' })).toBeFocused();
  await dialog.getByRole('button', { name: 'Rotate recovery codes' }).press('Enter');
  await expect(dialog.getByRole('region', { name: 'Recovery codes list' })).toBeVisible();
  return { opener, dialog };
}

for (const width of [320, 1100]) {
  test(`keep the only copy until saving is acknowledged at ${width}px`, async ({ page }, info) => {
    await page.setViewportSize({ width, height: width === 320 ? 640 : 820 });
    await page.emulateMedia({ colorScheme: width === 320 ? 'dark' : 'light' });
    await page.goto('/account/#recovery');
    const { opener, dialog } = await openCodes(page);
    const done = dialog.getByRole('button', { name: 'Done' });
    await expect(done).toBeDisabled();
    await expect(dialog).toBeFocused();
    await page.screenshot({ animations: 'disabled', path: info.outputPath('codes.png') });
    await page.keyboard.press('Escape');
    await page.mouse.click(3, 3);
    await expect(dialog.locator('code')).toHaveText(codes);
    await expect(dialog.getByRole('button', { name: 'Close dialog' })).toHaveCount(0);
    await expect(dialog.getByRole('button', { name: 'Copy all codes' })).toBeEnabled();
    await expect(dialog.getByRole('button', { name: 'Download .txt file' })).toBeEnabled();
    expect(await dialog.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);

    const saved = dialog.getByRole('checkbox', { name: /I have saved/ });
    await saved.press('Space');
    await expect(done).toBeEnabled();
    await expect(dialog.getByRole('button', { name: 'Close dialog' })).toBeVisible();
    await done.focus();
    await page.screenshot({ animations: 'disabled', path: info.outputPath('saved.png') });
    await page.keyboard.press(width === 320 ? 'Enter' : 'Escape');
    await expect(dialog).toHaveCount(0);
    await expect(opener).toBeFocused();
    await opener.press('Enter');
    await expect(dialog.getByRole('button', { name: 'Cancel' })).toBeVisible();
    await expect(dialog.locator('code')).toHaveCount(0);
    await page.keyboard.press('Escape');
    await expect(dialog).toHaveCount(0);
  });
}

test('an expired session dismisses unsaved codes even during refresh', async ({ page }) => {
  await page.goto('/account/#recovery');
  const refresh = page.getByRole('button', { name: 'Refresh data' });
  await expect(refresh).toBeVisible();
  let expire!: () => void;
  const pending = new Promise<void>(resolve => { expire = resolve; });
  let release!: () => void;
  const held = new Promise<void>(resolve => { release = resolve; });
  let reads = 0;
  await page.route('**/account/api/portal', async route => {
    if (++reads === 1) {
      await pending;
      return route.fulfill({ status: 401, json: { code: 'authentication_required' } });
    }
    await held;
    return route.continue();
  });
  await refresh.click();
  await expect.poll(() => reads).toBe(1);
  const handle = page.getByLabel('Handle or DID');
  try {
    await openCodes(page);
    await expect.poll(() => reads).toBe(2);
    expire();
    await expect(handle).toBeFocused();
  } finally {
    expire();
    release();
  }
  // Completing the older post-rotation read must not remount the account.
  await page.waitForLoadState('networkidle');
  await expect(handle).toBeFocused();
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await expect(page.getByText(codes[0], { exact: true })).toHaveCount(0);
});
