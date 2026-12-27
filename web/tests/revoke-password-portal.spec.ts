import { expect, test } from '@playwright/test';

const reader = 'News reader with a very long client name';
const action = `Revoke app password ${reader}`;
const snapshot = {
  account: { did: 'did:plc:fixture', handle: 'reader.test', lifecycle: 'active' },
  strength: 'password', factors: [], sessions: [], apps: [],
  passwords: [reader, 'Laptop'].map(name => ({ name, scopes: ['atproto'], createdAt: '2026-12-01' }))
};

test('a failed refresh after revocation offers a safe recovery on a phone', async ({ page }, info) => {
  await page.setViewportSize({ width: 320, height: 640 });
  await page.emulateMedia({ colorScheme: 'dark' });
  let mutations = 0;
  let reads = 0;
  await page.route('**/account/api/portal', route => {
    reads++;
    if (reads === 2) return route.fulfill({ status: 503, json: { message: 'Read failed' } });
    return route.fulfill({ json: reads === 1 ? snapshot : { ...snapshot, passwords: snapshot.passwords.slice(1) } });
  });
  await page.route('**/account/api/app-passwords/*', route => {
    expect(route.request().method()).toBe('DELETE');
    mutations++;
    return route.fulfill({ status: 204 });
  });
  await page.goto('/account/#passwords');
  const revoke = page.getByRole('button', { name: action });
  await revoke.press('Enter');
  await expect.poll(() => reads).toBe(2);
  const result = page.getByRole('status', { name: 'App password update' });
  await expect(result).toBeFocused();
  await expect(result).toContainText(reader);
  await expect(result).toContainText('revoked');
  await expect(result).toContainText('Could not refresh');
  await expect(revoke).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Revoke app password Laptop' })).toBeEnabled();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
  await page.screenshot({ animations: 'disabled', path: info.outputPath('confirmed.png') });

  const refresh = page.getByRole('button', { name: 'Refresh list' });
  await refresh.press('Enter');
  await expect(refresh).toHaveCount(0);
  await expect(result).not.toContainText('Could not refresh');
  await expect(result).toBeFocused();
  await expect(revoke).toHaveCount(0);
  expect(mutations).toBe(1);
});

test('a rejected revocation restores its button and permits an explicit retry', async ({ page }, info) => {
  let mutations = 0;
  await page.route('**/account/api/portal', route => route.fulfill({
    json: mutations < 2 ? snapshot : { ...snapshot, passwords: snapshot.passwords.slice(1) }
  }));
  await page.route('**/account/api/app-passwords/*', route => ++mutations === 1
    ? route.fulfill({ status: 400, json: { message: 'Please try again.' } })
    : route.fulfill({ status: 204 }));
  await page.goto('/account/#passwords');
  const revoke = page.getByRole('button', { name: action });
  const result = page.getByRole('status', { name: 'App password update' });
  await revoke.press('Enter');
  await expect(result).toContainText('Please try again.');
  await expect(revoke).toBeFocused();
  await page.screenshot({ animations: 'disabled', path: info.outputPath('retry.png') });
  await page.keyboard.press('Enter');
  await expect(revoke).toHaveCount(0);
  await expect(result).toBeFocused();
  await expect(result).not.toContainText('Please try again.');
  expect(mutations).toBe(2);
});

test('a delayed result respects focus that has moved elsewhere', async ({ page }) => {
  let resume!: () => void;
  const held = new Promise<void>(resolve => { resume = resolve; });
  let removed = false;
  await page.route('**/account/api/portal', route =>
    route.fulfill({ json: removed ? { ...snapshot, passwords: [] } : snapshot }));
  await page.route('**/account/api/app-passwords/*', async route => {
    await held;
    removed = true;
    await route.fulfill({ status: 204 });
  });
  await page.goto('/account/#passwords');
  const create = page.getByRole('button', { name: 'Create password' });
  await page.getByRole('button', { name: action }).press('Enter');
  try {
    await expect(page.getByRole('button', { name: 'Revoke app password Laptop' })).toBeDisabled();
    await create.focus();
  } finally {
    resume();
  }
  await expect(page.getByText('No app passwords configured.')).toBeVisible();
  await expect(create).toBeFocused();
});

test('a late read cannot remove a newly created password with the same name', async ({ page }) => {
  const replacement = { ...snapshot.passwords[0], scopes: ['transition:chat.bsky'] };
  let finish!: () => void;
  const held = new Promise<void>(resolve => { finish = resolve; });
  let reads = 0;
  await page.route('**/account/api/portal', async route => {
    reads++;
    if (reads === 1) return route.fulfill({ json: snapshot });
    if (reads === 2) {
      await held;
      return route.fulfill({ json: { ...snapshot, passwords: [] } });
    }
    return route.fulfill({ json: { ...snapshot, passwords: [replacement] } });
  });
  await page.route('**/account/api/app-passwords/*', route => route.fulfill({ status: 204 }));
  await page.goto('/account/#passwords');
  const revoke = page.getByRole('button', { name: action });
  await revoke.press('Enter');
  try {
    await expect.poll(() => reads).toBe(2);
    await page.getByRole('button', { name: 'Refresh data' }).press('Enter');
    await expect(page.getByText('transition:chat.bsky')).toBeVisible();
  } finally {
    finish();
  }
  await expect(revoke).toBeEnabled();
  await expect(page.getByText('transition:chat.bsky')).toBeVisible();
});
