import { expect, test } from '@playwright/test';

for (const [width, height] of [[320, 640], [560, 320]]) {
  test(`sign-in fits enlarged text and keyboard navigation at ${width}×${height}`, async ({ page }) => {
    await page.setViewportSize({ width, height });
    await page.route('**/account/api/portal', route =>
      route.fulfill({ status: 401, json: { code: 'authentication_required' } }));
    await page.goto('/account/');
    const handle = page.getByLabel('Handle or DID');
    await expect(handle).toBeVisible();
    await page.evaluate(() => { document.documentElement.style.fontSize = '200%'; });

    // Measure the example at its actual font size, excluding the field's padding.
    const layout = await handle.evaluate((input: HTMLInputElement) => {
      const style = getComputedStyle(input);
      const canvas = document.createElement('canvas').getContext('2d')!;
      canvas.font = style.font;
      const label = document.createRange();
      label.selectNodeContents(input.labels![0]);
      return {
        example: canvas.measureText(input.placeholder).width,
        available: input.getBoundingClientRect().width
          - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight)
          - parseFloat(style.borderLeftWidth) - parseFloat(style.borderRightWidth),
        labelLines: label.getClientRects().length,
        pageWidth: document.documentElement.scrollWidth
      };
    });
    expect(layout.available).toBeGreaterThanOrEqual(layout.example);
    expect(layout.labelLines).toBe(1);
    expect(layout.pageWidth).toBeLessThanOrEqual(width);

    await page.keyboard.press('Tab');
    await expect(handle).toBeFocused();
    await expect(handle).toBeInViewport({ ratio: 1 });
    await handle.fill('reader.test');
    await page.keyboard.press('Tab');
    const password = page.getByLabel('Password', { exact: true });
    await expect(password).toBeFocused();
    await expect(password).toBeInViewport({ ratio: 1 });
    await password.fill('fixture');
    const macWebKit = process.platform === 'darwin' && page.context().browser()?.browserType().name() === 'webkit';
    await page.keyboard.press(macWebKit ? 'Alt+Tab' : 'Tab');
    const submit = page.getByRole('button', { name: 'Sign in', exact: true });
    await expect(submit).toBeFocused();
    await expect(submit).toBeInViewport({ ratio: 1 });
  });
}
