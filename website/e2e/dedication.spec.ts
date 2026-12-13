// The dedication in the footer of every page, and the asterisks that point
// to it: one by the logo in the header of every page, one by the lockup on
// the home page.

import { expect, test } from '@playwright/test';

for (const path of ['./', './try.html']) {
  test(`${path}: every asterisk reaches the dedication`, async ({ page }) => {
    await page.goto(path);
    const dedication = page.locator('footer #dedication');
    // The dedication is in French: \u00e9 is e-acute, \u00e0 a-grave.
    await expect(dedication).toContainText(
      'D\u00e9dicace \u00e0 mon poto Maxime',
    );
    const links = page.getByRole('link', { name: 'Dedication' });
    const count = await links.count();
    expect(count).toBeGreaterThan(0);
    for (let i = 0; i < count; i += 1) {
      await expect(links.nth(i)).toHaveAttribute('href', '#dedication');
    }
    await links.first().click();
    await expect(page).toHaveURL(/#dedication$/);
    await expect(dedication).toBeInViewport();
  });
}
