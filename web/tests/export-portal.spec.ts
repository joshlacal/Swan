import { expect, test } from '@playwright/test';
import { readFile } from 'node:fs/promises';

const endpoint = '**/xrpc/com.atproto.sync.getRepo?*';
const archive = { contentType: 'application/vnd.ipld.car', body: Buffer.from([0, 1, 2, 255]) };

test('public records can be saved after retrying a failed download on a phone', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 640 });
  await page.emulateMedia({ colorScheme: 'dark' });
  let attempts = 0;
  await page.route(endpoint, (route) => {
    const request = route.request();
    expect(request.method()).toBe('GET');
    expect(new URL(request.url()).searchParams.get('did')).toBe('did:plc:fixture');
    return route.fulfill(++attempts === 1 ? { json: { error: 'unavailable' } } : archive);
  });
  await page.goto('/account#export');
  const trigger = page.getByRole('button', { name: 'Export public records' });
  await trigger.press('Enter');
  const dialog = page.getByRole('dialog');
  await expect(dialog.getByText(/excludes media files/)).toBeVisible();
  await dialog.getByRole('button', { name: 'Prepare file' }).press('Enter');
  await expect(dialog.getByRole('alert')).toBeVisible();
  await expect(dialog.getByRole('link')).toHaveCount(0);
  await dialog.getByRole('button', { name: 'Try again' }).press('Enter');
  const save = dialog.getByRole('link', { name: 'Save .car file' });
  await expect(save).toBeFocused();
  await expect(save).toBeInViewport({ ratio: 1 });
  expect(await dialog.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(true);
  const pending = page.waitForEvent('download');
  await save.press('Enter');
  const download = await pending;
  expect(download.suggestedFilename()).toBe('reader.test.car');
  expect(await readFile(await download.path())).toEqual(archive.body);
  await page.keyboard.press('Escape');
  await expect(trigger).toBeFocused();
  await trigger.press('Enter');
  await expect(dialog.getByRole('button', { name: 'Prepare file' })).toBeVisible();
  await expect(dialog.getByRole('link')).toHaveCount(0);
  expect(attempts).toBe(2);
});

test('closing the overview export cancels the transfer and allows a fresh request', async ({ page }) => {
  let attempts = 0;
  await page.route(endpoint, (route) => {
    if (++attempts === 1) return;
    return route.fulfill(archive);
  });
  await page.goto('/account');
  const trigger = page.getByRole('button', { name: 'Export data' });
  await trigger.press('Enter');
  const prepare = page.getByRole('button', { name: 'Prepare file' });
  const aborted = page.waitForEvent('requestfailed', (request) => request.url().includes('sync.getRepo'));
  await prepare.click();
  await expect.poll(() => attempts).toBe(1);
  await page.getByRole('button', { name: 'Cancel' }).click();
  await aborted;
  await expect(trigger).toBeFocused();
  await trigger.press('Enter');
  await prepare.click();
  await expect(page.getByRole('link', { name: 'Save .car file' })).toBeVisible();
});

test('inactive accounts have no repository download action', async ({ page }) => {
  await page.route('**/account/api/portal', (route) => route.fulfill({ json: {
    account: { did: 'did:plc:fixture', handle: 'reader.test', lifecycle: 'deactivated' },
    factors: [], sessions: [], apps: [], passwords: [], strength: 'password'
  } }));
  await page.goto('/account#export');
  await page.getByRole('button', { name: 'Export public records' }).click();
  await expect(page.getByRole('dialog')).toContainText('active account');
  await expect(page.getByRole('button', { name: 'Prepare file' })).toHaveCount(0);
});
