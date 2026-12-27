import { expect, test } from '@playwright/test';

for (const failure of ['denied', 'unsupported', 'exception'] as const) {
  test(`copying a DID recovers from ${failure} without losing keyboard focus`, async ({ page, browserName }) => {
    await page.setViewportSize({ width: 320, height: 640 });
    await page.emulateMedia({ colorScheme: failure === 'denied' ? 'dark' : 'light' });
    await page.addInitScript((failure) => {
      let attempts = 0;
      const record = (text: string) => {
        if (++attempts === 1) return false;
        document.documentElement.dataset.lastCopy = text;
        return true;
      };
      Object.defineProperty(navigator, 'clipboard', {
        value: failure === 'denied' ? {
          async writeText(text: string) {
            if (!record(text)) throw new DOMException('Blocked', 'NotAllowedError');
          }
        } : undefined
      });
      document.execCommand = () => {
        if (failure === 'denied') throw new Error('Unexpected fallback');
        const ok = record((document.activeElement as HTMLTextAreaElement).value);
        if (!ok && failure === 'exception') throw new Error('Unavailable');
        return ok;
      };
    }, failure);
    await page.goto('/account');
    if (failure === 'unsupported') await page.evaluate(() => { document.documentElement.style.fontSize = '125%'; });
    const identity = page.getByRole('region', { name: 'Account identity' });
    await identity.getByRole('button', { name: 'View profile' }).focus();
    await page.keyboard.press(process.platform === 'darwin' && browserName === 'webkit' ? 'Alt+Tab' : 'Tab');
    const copy = identity.getByRole('button', { name: 'Copy DID' });
    await expect(copy).toBeFocused();
    await page.keyboard.press('Enter');
    const error = identity.getByRole('alert').filter({ hasText: 'Couldn’t copy' });
    await expect(error).toBeInViewport({ ratio: 1 });
    await copy.click({ trial: true });
    await expect(error).not.toContainText('did:plc:fixture');
    await expect(copy).toBeFocused();
    await expect(page.locator('textarea')).toHaveCount(0);
    await expect(identity.getByText('did:plc:fixture')).toBeVisible();
    await expect(identity.getByRole('button', { name: 'Copied' })).toHaveCount(0);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
    if (process.env.COPY_CAPTURE) {
      await page.screenshot({
        path: `${process.env.COPY_CAPTURE}/${failure}-${browserName}.png`,
        animations: 'disabled'
      });
    }
    await page.keyboard.press('Space');
    await expect(identity.getByRole('button', { name: 'Copied' })).toBeFocused();
    await expect(page.locator('html')).toHaveAttribute('data-last-copy', 'did:plc:fixture');
    await expect(error).toHaveCount(0);
    await expect(page.locator('textarea')).toHaveCount(0);
  });
}

test('a late copy failure cannot overwrite a successful profile retry', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 640 });
  await page.addInitScript(() => {
    let attempts = 0;
    Object.defineProperty(navigator, 'clipboard', {
      value: {
        async writeText() {
          if (++attempts === 1) {
            await new Promise<void>((resolve) => window.addEventListener('finish-first', () => resolve(), { once: true }));
            throw new Error('Too late');
          }
          if (attempts === 2) throw new Error('Unavailable');
        }
      }
    });
  });
  await page.goto('/account');
  await page.getByRole('button', { name: 'View profile' }).click();
  const copy = page.getByRole('button', { name: 'Copy handle' });
  await copy.focus();
  await page.keyboard.press('Enter');
  await page.keyboard.press('Enter');
  const alert = page.getByRole('alert').filter({ hasText: 'Couldn’t copy' });
  await expect(alert).toBeInViewport({ ratio: 1 });
  await expect(copy).toBeFocused();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
  await page.keyboard.press('Enter');
  const copied = page.getByRole('button', { name: 'Copied' });
  await expect(copied).toBeFocused();
  await page.evaluate(() => window.dispatchEvent(new Event('finish-first')));
  await expect(copied).toBeFocused();
  await expect(alert).toHaveCount(0);
});
