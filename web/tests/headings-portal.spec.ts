import { expect, test } from '@playwright/test';

test('account headings wrap between words with doubled text on a narrow phone', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 640 });
  await page.goto('/account/');
  const picker = page.getByRole('combobox', { name: 'Account section' });
  await expect(picker).toBeVisible();
  await page.evaluate(() => { document.documentElement.style.fontSize = '200%'; });

  for (const [section, title] of [
    ['overview', '@reader.test'],
    ['apps', 'Connected apps'],
    ['profile', 'Account details'],
    ['security', 'Multi-factor authentication'],
    ['lifecycle', 'Deactivate account']
  ]) {
    await picker.selectOption(section);
    const headings = page.getByRole('main').getByRole('heading', { name: title, exact: true });
    await expect(headings.first()).toBeVisible();
    // A title can span lines. Each individual word should still fit on one.
    const labels = section === 'overview' ? headings.or(page.locator('.access-row > span')) : headings;
    for (const heading of await labels.all()) {
      const breaks = await heading.evaluate((element) => {
        const nodes = document.createTreeWalker(element, NodeFilter.SHOW_TEXT);
        const split: string[] = [];
        const range = document.createRange();
        while (nodes.nextNode()) {
          const node = nodes.currentNode;
          for (const match of (node.textContent ?? '').matchAll(/[a-z]+/gi)) {
            range.setStart(node, match.index);
            range.setEnd(node, match.index + match[0].length);
            if (range.getClientRects().length > 1) split.push(match[0]);
          }
        }
        return split;
      });
      expect(breaks, title).toEqual([]);
    }
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
  }
});
