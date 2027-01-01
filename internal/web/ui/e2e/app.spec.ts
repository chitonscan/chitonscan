import { expect, test, type Page } from '@playwright/test';
import { totp } from './totp';

interface Login {
  Username: string;
  Password: string;
}
const seed = JSON.parse(process.env.E2E_SEED ?? '{}') as { ann: Login; bob: Login; admin: Login };

// The page's policy allows nothing but its own files: any violation of it, or any error thrown in the page, fails the
// test. (The browser also logs each refused request, such as a 401 for a wrong password, which is not a fault.)
test.beforeEach(async ({ page }) => {
  page.on('console', (m) => {
    if (/Content Security Policy/i.test(m.text())) throw new Error(`console: ${m.text()}`);
  });
  page.on('pageerror', (e) => {
    throw e;
  });
});

async function signIn(page: Page, who: Login, to = '/') {
  await page.goto(to);
  await page.getByLabel('Username').fill(who.Username);
  await page.getByLabel('Password').fill(who.Password);
  await page.getByRole('button', { name: 'Sign in' }).click();
}

async function signOut(page: Page) {
  await page.getByRole('button', { name: 'Sign out' }).click();
  await expect(page.getByRole('heading', { name: 'Sign in to ChitonScan' })).toBeVisible();
}

test('the page comes with the security headers and no inline script', async ({ page }) => {
  const res = await page.goto('/');
  const h = res?.headers() ?? {};
  expect(h['content-security-policy']).toContain("default-src 'self'");
  expect(h['x-frame-options']).toBe('DENY');
  expect(h['referrer-policy']).toBe('no-referrer');
  expect(await page.locator('script:not([src])').count()).toBe(0);
});

test('a user who owes a new password must choose one, then comes to the scans', async ({ page }) => {
  await signIn(page, seed.ann);
  await expect(page.getByRole('heading', { name: 'Choose a new password' })).toBeVisible();
  await page.getByLabel('Current password').fill(seed.ann.Password);
  await page.getByLabel('New password', { exact: true }).fill('a brand new password');
  await page.getByLabel('New password again').fill('a different one');
  await expect(page.getByText('The two new passwords differ.')).toBeVisible();
  await page.getByLabel('New password again').fill('a brand new password');
  await page.getByRole('button', { name: 'Change password' }).click();
  await expect(page.getByRole('heading', { name: 'Scans' })).toBeVisible();
  await expect(page.getByText('No scans match.')).toBeVisible();
  await signOut(page);
  await signIn(page, { Username: seed.ann.Username, Password: 'a brand new password' });
  await expect(page.getByRole('heading', { name: 'Scans' })).toBeVisible();
});

test('the version is shown when signed in, also at phone width, and not on the sign-in page', async ({ page }) => {
  const version = page.getByText(/^ChitonScan (v\d|\(devel\))/);
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'Sign in to ChitonScan' })).toBeVisible();
  await expect(version).toHaveCount(0);
  await signIn(page, seed.bob);
  await expect(version).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(version).toBeVisible();
  await signOut(page);
});

test('the side column stays in view while a long page scrolls', async ({ page }) => {
  await page.setViewportSize({ width: 1000, height: 600 });
  await signIn(page, seed.bob);
  await expect(page.getByRole('heading', { name: 'Scans' })).toBeVisible();
  // Longer than the window, whatever the seed holds.
  await page.locator('main').evaluate((m: HTMLElement) => (m.style.minHeight = '3000px'));
  await page.mouse.wheel(0, 1200);
  await expect.poll(() => page.evaluate(() => window.scrollY)).toBeGreaterThan(1000);
  await expect(page.getByRole('link', { name: 'Scans', exact: true })).toBeInViewport({ ratio: 1 });
  const version = page.getByText(/^ChitonScan (v\d|\(devel\))/);
  await expect(version).toBeInViewport({ ratio: 1 });
  const box = (await version.boundingBox())!;
  expect(box.y + box.height).toBeGreaterThan(590); // at the foot
  await signOut(page);
});

test('in a short window the links scroll and the version does not cover them', async ({ page }) => {
  await page.setViewportSize({ width: 1000, height: 300 });
  await signIn(page, seed.bob);
  const nav = page.getByRole('navigation', { name: 'Main' });
  const version = page.getByText(/^ChitonScan (v\d|\(devel\))/);
  await expect(version).toBeInViewport({ ratio: 1 });
  expect(await nav.evaluate((n) => n.scrollHeight > n.clientHeight)).toBe(true);
  const apart = async () => {
    const links = (await nav.boundingBox())!;
    expect(links.y + links.height).toBeLessThanOrEqual((await version.boundingBox())!.y);
  };
  await apart();
  const last = nav.getByRole('link').last();
  await last.scrollIntoViewIfNeeded();
  await expect(last).toBeInViewport({ ratio: 1 });
  await apart();
  await signOut(page);
});

test('a wrong password is refused and nothing else is shown', async ({ page }) => {
  await signIn(page, { Username: seed.bob.Username, Password: 'not the password' });
  await expect(page.getByRole('alert')).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Sign in to ChitonScan' })).toBeVisible();
});

test('a page asked for while signed out is shown after signing in', async ({ page }) => {
  await page.goto('/keys');
  await expect(page.getByRole('heading', { name: 'Sign in to ChitonScan' })).toBeVisible();
  await page.getByLabel('Username').fill(seed.bob.Username);
  await page.getByLabel('Password').fill(seed.bob.Password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'API keys' })).toBeVisible();
  await expect(page).toHaveURL(/\/keys$/);
  await signOut(page);
});

test('the scan list shows the results, the parts and the wait for a password, and a scan opens', async ({ page }) => {
  await signIn(page, seed.bob);
  const row = (name: string) => page.getByRole('row').filter({ has: page.getByRole('link', { name, exact: true }) });
  await expect(row('clean.zip').locator('.badge')).toHaveText('clean');
  await expect(row('evil.zip').locator('.badge')).toHaveText('infected');
  await expect(row('parts.zip').getByRole('progressbar')).toHaveAttribute('value', '1');
  await expect(row('parts.zip').getByText('1 / 3')).toBeVisible();
  await expect(row('locked.zip').getByText('awaiting password')).toBeVisible();

  await expect(row('evil.zip').getByText('example/app / web / 1.4.2')).toBeVisible();
  await expect(row('evil.zip').getByText('sha256:0123456789ab')).toBeVisible();
  await expect(row('clean.zip').locator('.belongs')).toHaveCount(0);

  await page.getByLabel('Search').fill('EXAMPLE/app');
  await page.getByRole('button', { name: 'Show' }).click();
  await expect(page.getByRole('link', { name: 'evil.zip' })).toBeVisible();
  await expect(page.getByRole('link', { name: 'clean.zip' })).toHaveCount(0);
  await page.getByLabel('Search').fill('');

  await page.getByLabel('Outcome').selectOption('infected');
  await page.getByRole('button', { name: 'Show' }).click();
  await expect(page.getByRole('link', { name: 'evil.zip' })).toBeVisible();
  await expect(page.getByRole('link', { name: 'clean.zip' })).toHaveCount(0);

  await page.getByRole('link', { name: 'evil.zip' }).click();
  await expect(page).toHaveURL(/\/scans\/[0-9a-f-]{36}$/);
  await expect(page.getByRole('heading', { name: 'evil.zip' })).toBeVisible();
  await expect(page.getByRole('cell', { name: 'Eicar-Signature' })).toBeVisible();
  await expect(page.getByRole('cell', { name: 'evil.zip › inner.txt' })).toBeVisible();
  await expect(page.getByText('Belongs to')).toBeVisible();
  await expect(page.getByText('digest: sha256:0123456789abcdef0123')).toBeVisible();
  await page.reload(); // a client route comes back on reload
  await expect(page.getByRole('cell', { name: 'Eicar-Signature' })).toBeVisible();
  await page.goBack();
  await expect(page.getByRole('heading', { name: 'Scans' })).toBeVisible();
});

test('a scan that waits for a password asks its submitter for it', async ({ page }) => {
  await signIn(page, seed.bob);
  await page.getByRole('link', { name: 'locked.zip' }).click();
  await expect(page.getByRole('heading', { name: 'This archive needs a password' })).toBeVisible();
  await expect(page.getByLabel('Archive password')).toHaveAttribute('type', 'password');
});

test('a scan is cancelled after a confirmation', async ({ page }) => {
  await signIn(page, seed.bob);
  await page.getByRole('link', { name: 'cancel-me.zip' }).click();
  await page.getByRole('button', { name: 'Cancel scan' }).click();
  await expect(page.getByText('Cancel this scan?')).toBeVisible();
  await page.getByRole('button', { name: 'Yes, cancel it' }).click();
  await expect(page.getByText('Cancelling. The scan ends')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Cancel scan' })).toHaveCount(0);
});

test('an API key is made, shown once and revoked', async ({ page }) => {
  await signIn(page, seed.bob, '/keys');
  await page.getByLabel('Label').fill('ci key');
  await page.getByRole('button', { name: 'Make key' }).click();
  await expect(page.getByText('Keep these now')).toBeVisible();
  const key = await page.locator('.secret .mono').first().innerText();
  expect(key.length).toBeGreaterThan(20);
  await page.getByRole('button', { name: 'I have kept them' }).click();
  await expect(page.getByText(key)).toHaveCount(0);
  await expect(page.getByRole('row', { name: /ci key/ })).toBeVisible();
  await page.getByRole('button', { name: 'Revoke ci key' }).click();
  await expect(page.getByRole('row', { name: /ci key/ })).toHaveCount(0); // a revoked key is no longer listed
});

test('the default administrator sets up a second factor, then signs in with a recovery code', async ({ page }) => {
  // The second factor is the operator's choice (auth.require_mfa), so the administrator signs in with the password
  // alone and sets one up from the Account page.
  await signIn(page, seed.admin);
  await expect(page.getByRole('heading', { name: 'Scans' })).toBeVisible();
  await expect(page.getByRole('link', { name: 'Operations' })).toBeVisible(); // an administrator's pages
  await page.getByRole('link', { name: 'Account' }).click();
  await expect(page.getByText('No second factor is set up.')).toBeVisible();
  await page.getByRole('button', { name: 'Set one up' }).click();
  await expect(page.getByRole('img', { name: /QR code/ })).toBeVisible();
  const secret = await page.locator('span.mono').first().innerText();
  await page.getByLabel('Code', { exact: true }).fill(totp(secret));
  await page.getByRole('button', { name: 'Confirm' }).click();
  await expect(page.getByText('Keep your recovery codes.')).toBeVisible();
  const codes = (await page.locator('ul.mono li').allInnerTexts()).map((c) => c.trim());
  expect(codes.length).toBeGreaterThan(1);
  await page.getByRole('button', { name: 'I have kept them' }).click();
  await expect(page.getByText('A second factor is on.')).toBeVisible();
  await signOut(page);

  await signIn(page, seed.admin);
  await expect(page.getByRole('heading', { name: 'Second factor' })).toBeVisible();
  await page.getByLabel('Code', { exact: true }).fill('000000');
  await page.getByRole('button', { name: 'Verify' }).click();
  await expect(page.getByRole('alert')).toBeVisible();
  await page.getByLabel('Code', { exact: true }).fill(codes[0] as string);
  await page.getByRole('button', { name: 'Verify' }).click();
  await expect(page.getByRole('heading', { name: 'Scans' })).toBeVisible();

  // The administrator's pages answer, and show what the service has.
  await page.getByRole('link', { name: 'Operations' }).click();
  await expect(page.getByRole('heading', { name: 'Operations' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Queues' })).toBeVisible();

  await page.getByRole('link', { name: 'Configuration' }).click();
  const retention = page.getByRole('row', { name: /audit\.retention_days/ }).getByRole('textbox');
  await expect(retention).toHaveValue('30');
  await retention.fill('45');
  await page.getByRole('button', { name: 'Save 1 change' }).click();
  await expect(page.getByText('Saved.')).toBeVisible();
  await expect(retention).toHaveValue('45');
  await page.getByRole('button', { name: 'Put audit.retention_days back to its default' }).click();
  await expect(retention).toHaveValue('30');
  await retention.fill('0'); // a value that breaks a rule is refused, with the rule named
  await page.getByRole('button', { name: 'Save 1 change' }).click();
  await expect(page.getByRole('alert')).toContainText('audit_retention');

  await page.getByRole('link', { name: 'Administration' }).click();
  await expect(page.getByRole('row', { name: /bob/ })).toBeVisible();
  await page.getByRole('tab', { name: 'Groups' }).click();
  await page.getByLabel('New group').fill('e2e-team');
  await page.getByRole('button', { name: 'Make group' }).click();
  await expect(page.getByRole('heading', { name: 'e2e-team' })).toBeVisible();
  await page.getByRole('tab', { name: 'Audit log' }).click();
  await expect(page.getByRole('cell', { name: 'group.create' })).toBeVisible();

  await page.getByRole('link', { name: 'Account' }).click();
  await expect(page.getByRole('heading', { name: 'Account' })).toBeVisible();
  await expect(page.getByText('this session')).toBeVisible();
});
