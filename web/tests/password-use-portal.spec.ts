import { expect, test } from '@playwright/test';

test.use({ locale: 'en-US', timezoneId: 'America/Los_Angeles' });

for (const [width, textSize] of [[320, 200], [1200, 100]]) {
  test(`app passwords distinguish missing usage from a reported last use at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 });
    await page.emulateMedia({ colorScheme: width === 320 ? 'dark' : 'light' });
    const createdAt = '2026-12-01T08:15:00Z';
    const lastUsedAt = '2026-12-20T12:35:00Z';
    await page.route('**/account/api/portal', (route) => route.fulfill({ json: {
      account: { did: 'did:plc:fixture', handle: 'reader.test', lifecycle: 'active' },
      strength: 'password', factors: [], sessions: [], apps: [],
      passwords: [
        { name: 'Feed reader', scopes: ['atproto'], createdAt },
        { name: 'Tablet', scopes: [], createdAt, lastUsedAt: null },
        { name: 'Phone', scopes: [], createdAt, lastUsedAt }
      ]
    } }));
    await page.goto('/account/#passwords');
    await page.evaluate((size) => { document.documentElement.style.fontSize = size + '%'; }, textSize);
    const main = page.getByRole('main');
    const row = (name: string) => main.getByRole('listitem').filter({ has: page.getByRole('heading', { name }) });
    await expect(row('Feed reader')).toBeVisible();
    await expect(main.getByText(/last used never/i)).toHaveCount(0);
    for (const name of ['Feed reader', 'Tablet']) {
      await expect(row(name)).toContainText('Last use unavailable');
      await expect(row(name).locator('time')).toHaveAttribute('datetime', createdAt);
    }
    await expect(row('Phone')).toContainText('Last used');
    await expect(row('Phone').locator('time').last()).toHaveText('Dec 20, 2026, 4:35 AM');
    await expect(row('Phone').locator('time').last()).toHaveAttribute('datetime', lastUsedAt);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
  });
}
