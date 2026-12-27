import { expect, test } from '@playwright/test';

test('Back keeps a draft dialog focused until Escape returns to the requested section', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 640 });
  await page.goto('/account/#profile');
  await page.evaluate(() => { document.documentElement.style.fontSize = '200%'; });
  const picker = page.getByRole('combobox', { name: 'Account section' });
  await expect(picker).toHaveValue('profile');
  await picker.selectOption('passwords');
  await page.getByRole('button', { name: 'Create password' }).press('Enter');
  const dialog = page.getByRole('dialog', { name: 'Create app password' });
  const name = dialog.getByRole('textbox');
  await expect(name).toBeFocused();
  await name.fill('Reader on phone');

  await page.goBack();
  await expect(page).toHaveURL(/#profile$/);
  await expect(name).toHaveValue('Reader on phone');
  await expect(name).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(dialog).toHaveCount(0);
  await expect(picker).toHaveValue('profile');
  await expect(page.getByRole('heading', { level: 1, name: 'Profile' })).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(page.getByRole('button', { name: 'Refresh data' })).toBeFocused();
  await page.goForward();
  await expect(picker).toHaveValue('passwords');
  await expect(page.getByRole('heading', { level: 1, name: 'App passwords' })).toBeFocused();
});

test('Back followed by Forward inside a dialog still restores its original trigger', async ({ page }) => {
  await page.goto('/account/#sessions');
  const nav = page.getByRole('navigation');
  await nav.getByRole('button', { name: 'App passwords' }).press('Enter');
  const trigger = page.getByRole('button', { name: 'Create password' });
  await trigger.press('Enter');
  const dialog = page.getByRole('dialog', { name: 'Create app password' });
  const name = dialog.getByRole('textbox');
  await expect(name).toBeFocused();
  await page.goBack();
  await expect(page).toHaveURL(/#sessions$/);
  await page.goForward();
  await expect(page).toHaveURL(/#passwords$/);
  await expect(name).toBeFocused();
  await dialog.getByRole('button', { name: 'Cancel' }).press('Enter');
  await expect(trigger).toBeFocused();
  await expect(page.getByRole('heading', { level: 1, name: 'App passwords' })).toBeVisible();
});
