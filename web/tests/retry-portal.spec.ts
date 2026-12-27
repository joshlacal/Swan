import { expect, test } from '@playwright/test';

test.use({ viewport: { width: 320, height: 640 } });

for (const [path, section, label] of [
  ['/account/#export', 'export', 'Export & migrate'],
  ['/account/', 'overview', 'Overview']
]) {
  test(`keyboard retry after a failed first load opens ${label}`, async ({ page }) => {
    await page.route('**/account/api/portal', (route) => route.fulfill({ status: 503, json: {} }), { times: 1 });
    await page.goto(path);
    const retry = page.getByRole('button', { name: 'Retry' });
    await expect(retry).toBeInViewport();
    await page.keyboard.press('Tab');
    await expect(retry).toBeFocused();
    await page.keyboard.press('Enter');

    const heading = page.getByRole('heading', { level: 1 });
    await expect(heading).toHaveText(label);
    await expect(heading).toBeFocused();
    await expect(heading).toBeInViewport();
    await expect(page.getByRole('combobox', { name: 'Account section' })).toHaveValue(section);
    await expect(page).toHaveURL(path);
    await page.keyboard.press('Tab');
    await expect(page.getByRole('button', { name: 'Refresh data' })).toBeFocused();
    if (section === 'export') {
      await page.keyboard.press('Tab');
      await expect(page.getByRole('main').getByRole('button', { name: /export/i })).toBeFocused();
    }
  });
}

test('refresh retry keeps the selected section and the last available session', async ({ page }) => {
  await page.goto('/account/#sessions');
  const current = page.getByText('This session');
  await expect(current).toBeVisible();
  await page.route('**/account/api/portal', (route) => route.fulfill({ status: 503, json: {} }), { times: 1 });
  await page.getByRole('button', { name: 'Refresh data' }).press('Enter');
  await expect(page.getByRole('alert')).toContainText('last available details');
  await expect(current).toBeVisible();
  await page.getByRole('button', { name: 'Retry' }).press('Enter');
  await expect(page.getByRole('alert')).toHaveCount(0);
  await expect(current).toBeVisible();
  await expect(page.getByRole('combobox', { name: 'Account section' })).toHaveValue('sessions');
  await expect(page).toHaveURL('/account/#sessions');
});
