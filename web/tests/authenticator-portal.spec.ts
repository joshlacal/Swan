import { expect, test } from '@playwright/test';

test('the rendered authenticator field accepts exactly six ASCII digits', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 640 });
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
  const field = page.getByRole('dialog', { name: 'Confirm identity' }).getByPlaceholder('123456');
  // Check native form constraints without firing input events or submitting a code.
  const valid = await field.evaluate((input: HTMLInputElement) => {
    return ['', '16', '12345', '012345', '123456', '1234567', '12345a', '１２３４５６'].filter((value) => {
      input.value = value;
      return input.validity.valid;
    });
  });
  expect(valid).toEqual(['012345', '123456']);
});
