import { expect, test } from '@playwright/test';

function snapshot(label: string) {
  return {
    account: { did: 'did:plc:fixture', handle: 'reader.test', lifecycle: 'active' },
    sessions: [{ id: 'here', label, kind: 'management', current: true, lastSeen: 'now' }],
    factors: [], passwords: [], apps: [], strength: 'password'
  };
}

for (const status of [200, 503]) {
  test(`a late ${status} cannot replace a newer refresh after keyboard navigation`, async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 640 });
    await page.goto('/account/#profile');
    const picker = page.getByRole('combobox', { name: 'Account section' });
    await expect(picker).toHaveValue('profile');

    let release!: () => void;
    const pending = new Promise<void>((resolve) => { release = resolve; });
    let requests = 0;
    await page.route('**/account/api/portal', async (route) => {
      if (++requests === 1) {
        await pending;
        await route.fulfill({ status, json: status === 200 ? snapshot('Previous name') : {} });
      } else {
        await route.fulfill({ json: snapshot('Current name') });
      }
    });
    const refresh = page.getByRole('button', { name: 'Refresh data' });
    const firstRequest = page.waitForRequest('**/account/api/portal');
    await refresh.press('Enter');
    const first = await firstRequest;
    await expect(refresh).toHaveAttribute('aria-busy', 'true');

    await page.keyboard.press('Shift+Tab');
    await expect(picker).toBeFocused();
    await page.keyboard.type('sessions');
    await expect(picker).toHaveValue('sessions');
    await page.keyboard.press('Tab');
    await expect(refresh).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.getByText('Current name')).toBeVisible();
    await expect(refresh).toHaveAttribute('aria-busy', 'false');

    await page.keyboard.press('Shift+Tab');
    const finished = page.waitForEvent('requestfinished', (request) => request === first);
    release();
    await finished;
    await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
    await expect(page.getByText('Current name')).toBeVisible();
    await expect(page.getByRole('alert')).toHaveCount(0);
    await expect(picker).toBeFocused();
    await expect(page).toHaveURL(/#sessions$/);
  });
}
