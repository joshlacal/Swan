import { expect, test, type Page } from '@playwright/test';

async function tabToButton(page: Page) {
  // macOS WebKit uses Option-Tab to include buttons in keyboard navigation.
  const macWebKit = process.platform === 'darwin' && page.context().browser()?.browserType().name() === 'webkit';
  await page.keyboard.press(macWebKit ? 'Alt+Tab' : 'Tab');
}

test.describe('account portal over local HTTPS', () => {
  test('renders an accessible account shell and does not expose secrets in storage', async ({ page }) => {
    await page.goto('/account');
    await expect(page).toHaveTitle(/Swan/);
    await expect(page.locator('main')).toBeVisible();
    expect(await page.evaluate(() => Object.keys(localStorage))).toEqual([]);
    expect(await page.evaluate(() => document.querySelector('script'))).toBeTruthy();
  });

  test('keeps the OAuth page script-free and self-contained', async ({ page }) => {
    await page.goto('/oauth/authorize');
    // The OAuth pages inline their daisyUI stylesheet under a CSP hash, so they
    // fetch no stylesheet and run no script.
    await expect(page.locator('link[rel="stylesheet"]')).toHaveCount(0);
    await expect(page.locator('script')).toHaveCount(0);
  });
});

test.describe('account settings using fixture snapshots', () => {
  const account = {
    did: 'did:plc:abcdefghijklmnopqrstuvwx',
    handle: 'reader.example.test',
    lifecycle: 'active'
  };
  const snapshot = {
    account,
    factors: [
      { id: 'one', kind: 'passkey', label: 'Laptop', enabled: 'true' },
      { id: 'two', kind: 'totp', label: 'Old phone', enabled: 'false' },
      { id: 'three', kind: 'recoveryCode', label: 'Codes', enabled: true }
    ],
    sessions: [{ id: 'here', label: 'This browser', kind: 'management', lastSeen: 'now', current: true }],
    apps: [{ id: 'example', name: 'Example client', scopes: ['atproto'], createdAt: '2026-12-01' }],
    passwords: [{ name: 'Long-running example client', scopes: ['com.example.long.permission.name'], createdAt: '2026-12-01' }],
    strength: 'password'
  };

  test('reports missing identity and enabled methods without inventing recovery counts', async ({ page }) => {
    await page.route('**/account/api/portal', (route) => route.fulfill({ json: snapshot }));
    await page.goto('/account');
    const main = page.getByRole('main');
    await expect(main.getByText('Unavailable')).toBeVisible();
    await expect(main.getByText('Verified')).toHaveCount(0);
    await main.getByRole('button', { name: 'Passkeys & authenticators 1' }).click();
    await expect(page.getByRole('heading', { level: 1, name: 'Security' })).toBeFocused();
    await expect(main.getByText('Laptop')).toBeVisible();
    await expect(main.getByText('No authenticator app enrolled.')).toBeVisible();
    await page.getByRole('navigation').getByRole('button', { name: 'Overview' }).click();
    await main.getByRole('button', { name: 'Recovery codes Configured' }).click();
    await expect(main.getByText('Recovery codes set up')).toBeVisible();
    await expect(main.getByText(/10 single-use|••••-/)).toHaveCount(0);
    await page.getByRole('navigation').getByRole('button', { name: 'Profile' }).click();
    await expect(main.getByText(/Verified|PLC directory/)).toHaveCount(0);
  });

  test('all nine sections fit on a small phone with a long handle', async ({ page }) => {
    await page.setViewportSize({ width: 360, height: 780 });
    await page.emulateMedia({ colorScheme: 'dark' });
    const handle = 'a-very-long-account-name-on-a-personal-domain.example.test';
    await page.route('**/account/api/portal', (route) => route.fulfill({ json: {
      ...snapshot, account: { ...account, handle },
      identity: { method: 'didWeb', handle, state: 'suspended' }
    } }));
    await page.goto('/account');
    const picker = page.getByRole('combobox', { name: 'Account section' });
    await expect(picker.getByRole('option')).toHaveCount(9);
    await expect(page.getByText('suspended', { exact: true })).toBeVisible();
    await page.getByRole('button', { name: 'Active sessions 1' }).click();
    await expect(picker).toHaveValue('sessions');
    await expect(page.getByText('This session')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Sign out others' })).toBeDisabled();
    await picker.selectOption('passwords');
    await expect(page.getByRole('button', { name: /Revoke app password/ })).toBeInViewport();
    for (const label of await picker.getByRole('option').allTextContents()) {
      await picker.selectOption({ label });
      await expect(page.getByRole('heading', { level: 1 })).toHaveText(label);
      expect(await page.evaluate(() => document.documentElement.scrollWidth), label).toBeLessThanOrEqual(360);
    }
  });

  for (const [section, opener, action] of [
    ['recovery', 'Replace recovery codes', 'Rotate recovery codes'],
    ['passwords', 'Create password', 'Create password']
  ]) {
    test(`${section} dialog keeps Cancel and the primary action reachable with enlarged text`, async ({ page }) => {
      await page.setViewportSize({ width: 320, height: 568 });
      await page.route('**/account/api/portal', (route) => route.fulfill({ json: snapshot }));
      await page.goto('/account#' + section);
      const trigger = page.getByRole('main').getByRole('button', { name: opener });
      for (const size of ['100%', '200%']) {
        await page.evaluate((value) => { document.documentElement.style.fontSize = value; }, size);
        await trigger.press('Enter');
        const dialog = page.getByRole('dialog');
        const cancel = dialog.getByRole('button', { name: 'Cancel' });
        if (section === 'passwords') {
          const field = dialog.getByRole('textbox', { name: 'App name or device' });
          await expect(field).toBeFocused();
          await field.fill('My reader');
        } else {
          await expect(cancel).toBeFocused();
        }
        for (const button of [dialog.getByRole('button', { name: action }), cancel]) {
          await button.focus();
          await expect(button).toBeInViewport({ ratio: 1 });
          expect(await button.evaluate((el) => el.scrollHeight <= el.clientHeight)).toBe(true);
        }
        expect(await dialog.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(true);
        await page.keyboard.press('Enter');
        await expect(dialog).toHaveCount(0);
        await expect(trigger).toBeFocused();
      }
    });
  }

  test('shows the complete account and identifies it on the keyboard sign-out action', async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 568 });
    const handle = 'reader.personal-account-with-a-very-long-name.example.test';
    await page.route('**/account/api/portal', (route) => route.fulfill({ json: {
      ...snapshot, account: { ...account, handle }
    } }));
    await page.goto('/account#sessions');
    const header = page.getByRole('banner');
    const identity = header.getByText('@' + handle, { exact: true });
    await expect(identity).toBeInViewport();
    expect(await identity.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(true);
    const signOut = header.getByRole('button', { name: 'Sign out', exact: true });
    await page.getByRole('button', { name: 'Skip to account content' }).focus();
    await tabToButton(page);
    await expect(signOut).toBeFocused();
    await expect(signOut).toHaveAccessibleDescription('@' + handle);
    await tabToButton(page);
    await expect(page.getByRole('combobox', { name: 'Account section' })).toBeFocused();
  });

  test('compact section picker keeps focus through native typeahead', async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 568 });
    await page.route('**/account/api/portal', (route) => route.fulfill({ json: snapshot }));
    await page.goto('/account');
    const picker = page.getByRole('combobox', { name: 'Account section' });
    await picker.focus();
    // The first letter selects Security. The remaining letters must still reach the picker.
    await page.keyboard.type('ses');
    await expect(picker).toBeFocused();
    await expect(picker).toHaveValue('sessions');
    await expect(page).toHaveURL(/#sessions$/);
    await expect(page.getByRole('heading', { level: 1 })).toHaveText('Sessions');
    await tabToButton(page);
    await expect(page.getByRole('button', { name: 'Refresh data' })).toBeFocused();
  });

  const phone = { id: 'phone', label: 'Phone', kind: 'oauth', lastSeen: 'yesterday', current: false };

  test('keyboard revocation identifies the individual grant even for the same client and date', async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 568 });
    const name = 'https://reader.example.test/oauth/client-metadata.json';
    const first = { ...snapshot.apps[0], name, id: '12345678-1234-1234-1234-123456789012' };
    const second = { ...first, id: '23456789-1234-1234-1234-123456789012' };
    let apps = [first, second];
    await page.route('**/account/api/portal', (route) => route.fulfill({ json: { ...snapshot, apps } }));
    await page.route('**/account/api/connected-apps/*', (route) => {
      if (route.request().method() !== 'DELETE' || !route.request().url().endsWith('/' + first.id)) {
        return route.abort();
      }
      apps = [second];
      return route.fulfill({ json: {} });
    });
    await page.goto('/account#apps');
    const actions = page.getByRole('button', { name: 'Revoke access for ' + name });
    await expect(actions).toHaveCount(2);
    await expect(actions.first()).toHaveAccessibleName(new RegExp(first.id));
    await expect(actions.last()).toHaveAccessibleName(new RegExp(second.id));
    await actions.first().press('Enter');
    await expect(actions).toHaveCount(1);
    const result = page.getByRole('main').getByRole('status');
    await expect(result).toBeFocused();
    await expect(result).toContainText('Grant revoked.');
    await expect(result).toContainText(first.id);
    await expect(result).toContainText(name);
    await expect(result).toBeInViewport();
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
    await tabToButton(page);
    await expect(actions).toBeFocused();
  });

  test('revoke failure allows keyboard retry and refresh failure preserves the successful outcome', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 800 });
    let revoked = false;
    await page.route('**/account/api/portal', (route) => revoked
      ? route.fulfill({ status: 500, json: { message: 'Unavailable' } })
      : route.fulfill({ json: snapshot }));
    let release!: () => void;
    const pending = new Promise<void>((resolve) => { release = resolve; });
    let attempts = 0;
    await page.route('**/account/api/connected-apps/example', async (route) => {
      if (++attempts === 1) return route.fulfill({ status: 500, json: { message: 'Please retry.' } });
      await pending;
      revoked = true;
      return route.fulfill({ json: {} });
    });
    await page.goto('/account#apps');
    const revoke = page.getByRole('button', { name: /Revoke access for Example client/ });
    const result = page.getByRole('main').getByRole('status');
    await revoke.press('Enter');
    await expect(result).toContainText('Please retry.');
    await expect(revoke).toBeFocused();
    await revoke.press('Enter');
    await expect(revoke).toBeDisabled();
    const picker = page.getByRole('combobox', { name: 'Account section' });
    await picker.focus();
    release();
    await expect(result).toContainText('Grant revoked.');
    await expect(result).toContainText('Refresh to see the current list.');
    await expect(page.getByRole('button', { name: 'Revoked grant example' })).toBeDisabled();
    await expect(picker).toBeFocused();
  });

  test('keyboard sign-out keeps long device names clear of the next action', async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 740 });
    await page.emulateMedia({ colorScheme: 'light' });
    const label = 'Office laptop ' + 'x'.repeat(120);
    let sessions = [...snapshot.sessions, { ...phone, id: 'laptop', label }, phone];
    await page.route('**/account/api/portal', (route) => route.fulfill({ json: { ...snapshot, sessions } }));
    await page.route('**/account/api/sessions/*', (route) => {
      const target = new URL(route.request().url()).pathname.split('/').pop();
      if (target === 'laptop' && route.request().method() === 'DELETE') {
        sessions = sessions.filter((s) => s.id !== 'laptop');
      } else if (target === 'revoke-others' && route.request().method() === 'POST') {
        sessions = sessions.filter((s) => s.current);
      } else {
        return route.abort();
      }
      return route.fulfill({ json: {} });
    });
    await page.goto('/account#sessions');
    const laptop = page.getByRole('button', { name: 'Revoke session ' + label });
    const next = page.getByRole('button', { name: 'Revoke session Phone' });
    const result = page.getByRole('main').getByRole('status');
    // Keep the live region mounted without showing a blank notification.
    expect((await result.boundingBox())!.height).toBeLessThanOrEqual(1);
    await laptop.press('Enter');
    await expect(laptop).toHaveCount(0);
    await expect(result).toBeFocused();
    await expect(result).toContainText(label);
    await expect(next).toBeInViewport({ ratio: 1 });
    const box = await result.boundingBox();
    const button = await next.boundingBox();
    expect(box!.y + box!.height).toBeLessThanOrEqual(button!.y);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
    await tabToButton(page);
    await expect(next).toBeFocused();

    const others = page.getByRole('button', { name: 'Sign out others' });
    await others.press('Enter');
    await expect(next).toHaveCount(0);
    await expect(others).toBeDisabled();
    await expect(result).toBeFocused();
    await expect(result).toHaveText('All other sessions were signed out.');
    await expect(page.getByText('This session')).toBeVisible();
  });

  test('a failed sign-out restores the retry button without taking focus back from navigation', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 800 });
    await page.emulateMedia({ colorScheme: 'dark' });
    await page.route('**/account/api/portal', (route) => route.fulfill({ json: {
      ...snapshot, sessions: [...snapshot.sessions, phone]
    } }));
    let release!: () => void;
    const pending = new Promise<void>((resolve) => { release = resolve; });
    let attempts = 0;
    await page.route('**/account/api/sessions/*', async (route) => {
      attempts++;
      if (attempts === 2) await pending;
      await route.fulfill({ status: 500, json: { message: 'Please retry.' } });
    });
    await page.goto('/account#sessions');
    const retry = page.getByRole('button', { name: 'Revoke session Phone' });
    await retry.press('Enter');
    await expect(page.getByText('Please retry.')).toBeVisible();
    await expect(retry).toBeFocused();
    await retry.press('Enter');
    await expect(retry).toBeDisabled();
    const picker = page.getByRole('combobox', { name: 'Account section' });
    await picker.focus();
    release();
    await expect(retry).toBeEnabled();
    await expect(picker).toBeFocused();
  });

  test('section history and refresh errors preserve the last available settings', async ({ page }) => {
    await page.route('**/account/api/portal', (route) => route.fulfill({ json: snapshot }));
    await page.goto('/account#sessions');
    const title = page.getByRole('heading', { level: 1 });
    await expect(title).toHaveText('Sessions');
    await page.getByRole('button', { name: 'Skip to account content' }).focus();
    await page.keyboard.press('Enter');
    await expect(title).toBeFocused();
    await page.getByRole('navigation').getByRole('button', { name: 'Profile' }).click();
    await expect(page).toHaveURL(/#profile$/);
    await page.goBack();
    await expect(title).toHaveText('Sessions');
    await page.route('**/account/api/portal', (route) => route.fulfill({ status: 503, json: {} }), { times: 1 });
    await page.getByRole('button', { name: 'Refresh data' }).click();
    await expect(page.getByRole('alert')).toContainText('last available details');
    await expect(page.getByText('This session')).toBeVisible();
    await page.getByRole('button', { name: 'Retry' }).click();
    await expect(page.getByRole('button', { name: 'Refresh data' })).toBeVisible();
    await expect(page.getByRole('alert')).toHaveCount(0);
  });

  test('refreshing an expired session clears the old account and returns to sign-in', async ({ page }) => {
    await page.route('**/account/api/portal', (route) => route.fulfill({ json: snapshot }));
    await page.goto('/account');
    await expect(page.getByRole('button', { name: 'Sign out' })).toBeVisible();
    await page.route('**/account/api/portal', (route) => route.fulfill({
      status: 401, json: { code: 'authentication_required' }
    }));
    await page.getByRole('button', { name: 'Refresh data' }).click();
    await expect(page.getByLabel('Handle or DID')).toBeVisible();
    await expect(page.getByText(account.handle, { exact: false })).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Sign out' })).toHaveCount(0);
    await expect(page.getByRole('alert')).toHaveCount(0);
  });

  test('sign-in fields are named and do not capitalize handles on phones', async ({ page }) => {
    await page.route('**/account/api/portal', (route) => route.fulfill({
      status: 401, json: { code: 'authentication_required' }
    }));
    await page.goto('/account');
    await expect(page.getByLabel('Handle or DID')).toHaveAttribute('autocapitalize', 'none');
    await expect(page.getByLabel('Password')).toHaveAttribute('autocomplete', 'current-password');
    await expect(page.getByRole('alert')).toHaveCount(0);
  });
});
