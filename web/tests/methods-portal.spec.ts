import { expect, test } from '@playwright/test';

for (const [name, width, scale, colorScheme, passkey] of [
  ['phone', 320, 1, 'light', false],
  ['enlarged phone', 320, 2, 'dark', true],
  ['desktop', 1280, 1, 'dark', true],
  ['high contrast', 1280, 1, 'light', false]
] as const) {
  test(`verification method labels stay readable on ${name}`, async ({ page }) => {
    await page.setViewportSize({ width, height: width === 320 ? 640 : 850 });
    await page.emulateMedia({ colorScheme, forcedColors: name === 'high contrast' ? 'active' : 'none' });
    await page.route('**/account/api/portal', (route) => route.fulfill({ json: {
      account: { did: 'did:plc:fixture', handle: 'reader.test', lifecycle: 'active' },
      factors: [
        { id: 'otp', kind: 'totp', enabled: true },
        ...(passkey ? [{ id: 'key', kind: 'passkey', enabled: true }] : [])
      ],
      apps: [{ id: 'sample', name: 'Sample app', scopes: [], createdAt: '2026-01-01' }],
      sessions: [], passwords: [], strength: 'password'
    } }));
    await page.route('**/account/api/connected-apps/sample', (route) => route.fulfill({
      status: 403, json: { code: 'step_up_required' }
    }));
    await page.goto('/account/#apps');
    await page.evaluate((size) => { document.documentElement.style.fontSize = size; }, `${scale * 100}%`);
    await page.getByRole('button', { name: /Revoke access for Sample app/ }).press('Enter');
    const dialog = page.getByRole('dialog', { name: 'Confirm identity' });
    const methods = dialog.getByRole('tablist', { name: 'Verification method' });
    const tabs = methods.getByRole('tab');
    await expect(tabs).toHaveCount(passkey ? 4 : 3);
    await methods.scrollIntoViewIfNeeded();
    for (const tab of await tabs.all()) {
      await tab.scrollIntoViewIfNeeded();
      await expect(tab).toBeInViewport({ ratio: 1 });
      expect(await tab.evaluate((button) => {
        const label = document.createRange();
        label.selectNodeContents(button);
        return label.getClientRects().length === 1 &&
          button.scrollWidth <= button.clientWidth && button.scrollHeight <= button.clientHeight &&
          button.getBoundingClientRect().height >= 44;
      }), await tab.innerText()).toBe(true);
      await tab.press('Enter');
      await expect(tab).toHaveAttribute('aria-selected', 'true');
    }
  });
}
