import { expect, test } from '@playwright/test';

for (const key of ['Tab', 'Shift+Tab']) {
  test(`${key} stays in the dialog through a pending submit and retry`, async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 640 });
    let release!: () => void;
    const pending = new Promise<void>((resolve) => { release = resolve; });
    await page.route('**/account/api/app-passwords', async (route) => {
      await pending;
      await route.fulfill({ status: 400, json: { message: 'Use another label.' } });
    });

    await page.goto('/account/#passwords');
    await page.evaluate(() => { document.documentElement.style.fontSize = '200%'; });
    const opener = page.getByRole('button', { name: 'Create password' });
    await opener.press('Enter');
    const dialog = page.getByRole('dialog', { name: 'Create app password' });
    const name = dialog.getByRole('textbox');
    await expect(name).toBeFocused();
    await page.keyboard.type('Feed reader');
    await page.keyboard.press('Enter');
    try {
      await expect(name).toBeDisabled();
      await page.keyboard.press(key);
      await expect(dialog).toBeFocused();
    } finally {
      release();
    }

    await expect(dialog.getByRole('alert')).toHaveText('Use another label.');
    await expect(name).toHaveValue('Feed reader');
    await page.keyboard.press(key);
    await expect(dialog.getByRole('button', {
      name: key === 'Tab' ? 'Close dialog' : 'Create password'
    })).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(opener).toBeFocused();
  });
}

test('the submitting form leaves Tab to the verification dialog above it', async ({ page }) => {
  await page.route('**/account/api/app-passwords', (route) =>
    route.fulfill({ status: 403, json: { code: 'step_up_required' } }));
  await page.goto('/account/#passwords');
  await page.getByRole('button', { name: 'Create password' }).press('Enter');
  const form = page.getByRole('dialog', { name: 'Create app password' });
  await expect(form.getByRole('textbox')).toBeFocused();
  await page.keyboard.type('Feed reader');
  await page.keyboard.press('Enter');
  const verification = page.getByRole('dialog', { name: 'Confirm identity' });
  await expect(verification.locator('input[type="password"]')).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(verification.getByRole('button', { name: 'Cancel' })).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(verification.getByRole('button', { name: 'Close dialog' })).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(verification).toHaveCount(0);
  await expect(form.getByRole('textbox')).toBeEnabled();
  await page.keyboard.press('Tab');
  await expect(form.getByRole('button', { name: 'Close dialog' })).toBeFocused();
});
