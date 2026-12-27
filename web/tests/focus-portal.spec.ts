import { expect, test } from '@playwright/test';

test.use({ viewport: { width: 320, height: 640 } });

test('an early keyboard choice inside a dialog keeps focus', async ({ page }) => {
  await page.goto('/account');
  const trigger = page.getByRole('button', { name: 'Add app password' });
  await expect(trigger).toBeVisible();
  // Keep the opening interval deterministic even on slow runners.
  await page.clock.install({ time: new Date('2026-01-01T12:00:00Z') });
  await page.clock.pauseAt(new Date('2026-01-01T12:01:00Z'));
  await trigger.press('Enter');
  const dialog = page.getByRole('dialog', { name: 'Create app password' });
  const cancel = dialog.getByRole('button', { name: 'Cancel' });
  await cancel.focus();
  await page.clock.runFor(100);
  await expect(cancel).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(trigger).toBeFocused();
  await trigger.press('Enter');
  await page.clock.runFor(100);
  await expect(dialog.getByRole('textbox')).toBeFocused();
});

test('identity confirmation keeps focus on the selected authenticator input', async ({ page }) => {
  await page.route('**/account/api/portal', (route) => route.fulfill({ json: {
    account: { did: 'did:plc:fixture', handle: 'reader.test', lifecycle: 'active' },
    factors: [{ id: 'otp', kind: 'totp', enabled: true }],
    apps: [{ id: 'sample', name: 'Sample app', scopes: [], createdAt: '2026-01-01' }],
    sessions: [], passwords: [], strength: 'password'
  } }));
  await page.route('**/account/api/connected-apps/sample', (route) => route.fulfill({
    status: 403, json: { code: 'step_up_required' }
  }));
  await page.goto('/account/#apps');
  await page.getByRole('button', { name: /Revoke access for Sample app/ }).press('Enter');
  const dialog = page.getByRole('dialog', { name: 'Confirm identity' });
  await expect(dialog.getByRole('tab', { name: 'Authenticator' })).toHaveAttribute('aria-selected', 'true');
  const input = dialog.getByPlaceholder('123456');
  await expect(input).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(dialog.getByRole('button', { name: 'Cancel' })).toBeFocused();
});
