import { expect, test } from '@playwright/test';

test('section picker and history keep keyboard focus in view in landscape', async ({ page }) => {
  await page.setViewportSize({ width: 560, height: 320 });
  await page.goto('/account/#profile');
  const picker = page.getByRole('combobox', { name: 'Account section' });
  const heading = page.getByRole('heading', { level: 1 });
  await expect(heading).toBeFocused();
  await page.evaluate(() => { document.documentElement.style.fontSize = '200%'; });

  await page.keyboard.press('Shift+Tab');
  await expect(picker).toBeFocused();
  await page.keyboard.type('s');
  await expect(picker).toHaveValue('security');
  await expect(picker).toBeFocused();
  await expect(picker).toBeInViewport({ ratio: 1 });

  await page.goBack();
  await expect(heading).toHaveText('Profile');
  await expect(heading).toBeFocused();
  await expect(heading).toBeInViewport({ ratio: 1 });
  await page.goForward();
  await expect(heading).toHaveText('Security');
  await expect(heading).toBeFocused();
  await expect(heading).toBeInViewport({ ratio: 1 });
});
